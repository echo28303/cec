//! Same enrollment01 at committed20 with one unsigned, retained request21.
//! Recovery opens original custody and never recreates a key or payment.
use super::*;
use cec_core::pndr_dpos_b10_a6_binding as a6;
use cec_nam::dpos::{
    self,
    admin::{ControlAction, ControlRequest},
};
use cec_store::ArtifactKind;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) async fn run(audit_only: bool) {
    let started = Instant::now();
    assert_eq!(
        std::env::var("CEC_B10_A6_ENROLLMENT_CONTINUE_H20").unwrap(),
        "1"
    );
    let root = PathBuf::from(std::env::var_os("CEC_B10_A6_ENROLLMENT_AREA").unwrap());
    assert_eq!(root, Path::new(a6::ENROLLMENT_RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let meta = fs::symlink_metadata(&root).unwrap();
    assert!(meta.is_dir() && !meta.file_type().is_symlink());
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    assert_eq!(meta.mode() & 0o777, 0o700);
    let raw = resume::private_file(&root.join("continuation-h20-pending21-01.json"), 8192);
    let permit_sha: [u8; 32] =
        hex::decode(std::env::var("CEC_B10_A6_ENROLLMENT_H20_PERMIT_SHA256").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&raw)), permit_sha);
    let permit = cec_core::cj::parse(&raw, 8192).unwrap();
    assert_eq!(cec_core::cj::encode(&permit).unwrap(), raw);
    cec_core::cj::exact_fields(
        &permit,
        &[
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
            "pending_request_sha256",
        ],
    )
    .unwrap();
    assert_eq!(
        permit["schema"],
        "cec-dpos-b10-a6-enrollment-h20-pending21-continuation-v1"
    );
    assert_eq!(permit["run_root"], a6::ENROLLMENT_RUN_ROOT);
    assert_eq!(
        permit["local_profile_hex"],
        hex::encode(a6::owner_frontier_profile())
    );
    for (field, value) in [
        ("height", 20),
        ("known_originals", 3),
        ("original_fresh_work_used", 3),
        ("max_native_height", 64),
        ("max_fresh_work", 3),
        ("max_originals", 12),
        ("max_admission_markers", 8),
        ("max_handovers", 8),
    ] {
        assert_eq!(permit[field].as_u64(), Some(value));
    }
    let source_commit: [u8; 20] =
        hex::decode(std::env::var("CEC_B10_A6_ENROLLMENT_H20_SOURCE_COMMIT").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(permit["source_commit"], hex::encode(source_commit));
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
            let value = cec_core::cj::parse(&bytes, 262144).unwrap();
            assert_eq!(cec_core::cj::encode(&value).unwrap(), bytes);
            assert_eq!(
                value["source_commit"],
                std::env::var("CEC_B10_A6_ENROLLMENT_SOURCE_COMMIT").unwrap()
            );
        }
    }
    assert_eq!(
        PathBuf::from(std::env::var_os("CEC_B10_A6_ENROLLMENT_INVOCATION_PATH").unwrap()),
        root.join("invocations/01.json")
    );
    assert_eq!(
        permit["original_invocation_sha256"],
        std::env::var("CEC_B10_A6_ENROLLMENT_INVOCATION_SHA256").unwrap()
    );
    let pending_bytes =
        resume::private_file(&root.join("driver-decisions/0021-request.json"), 8192);
    assert_eq!(
        hex::encode(Sha256::digest(&pending_bytes)),
        permit["pending_request_sha256"]
    );
    let pending: Value = serde_json::from_slice(&pending_bytes).unwrap();
    assert!(!root.join("driver-decisions/0021-response.json").exists());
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
    for name in ["block-21.json", "commit-21.json", "validators-22.json"] {
        assert!(!root.join("public/blocks").join(name).exists());
    }
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A6_ENROLLMENT_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_A6_ENROLLMENT_FIXTURE_BIN").unwrap());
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
    assert!(
        loaded
            .ledger()
            .descriptor()
            .dpos_b10_retained_frontier_local()
    );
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
        assert_eq!(state.height(), 20);
        assert_eq!(hex::encode(state.state_hash()), permit["state_hash_hex"]);
        assert_eq!(state.payment_count(), 3);
        assert_eq!(state.root_count(), 21);
        assert_eq!(
            hex::encode(
                writer
                    .checkpoint_record(20)
                    .unwrap()
                    .unwrap()
                    .engine_block_hash
            ),
            permit["tip_block_hash_hex"]
        );
        let financial = writer.financial_handover_status().unwrap();
        assert_eq!(financial.lifetime_known_originals, 3);
        let status = writer.status().unwrap();
        assert_eq!(
            (status.active_verifications, status.queued_verifications),
            (0, 0)
        );
        writer_audit.push(json!({"writer":index,"height":20,"state_hash":hex::encode(state.state_hash()),"known_originals":3,"durable_sequence":status.durable_sequence,"reserve_count":status.reserve_count,"ready":financial.ready,"sealed":financial.sealed,"completed_handovers":financial.completed_handovers}));
        before.push((status, financial, state.state_hash()));
        writers.push(writer);
    }
    let identity = ProvisionedIdentity::open_unbound(&config(&root, 4).identity).unwrap();
    let deposit_source = check_originals(&root, &writers, identity.public_key());
    let (driver, saved_pending) = signed::Driver::with_a6_enrollment_h20_pending21_continuation(
        &producer,
        &root.join("public"),
        Duration::from_secs(remaining.as_secs().max(1)),
        id(&permit["engine_genesis_sha256"]),
        id(&permit["tip_block_hash_hex"]),
        permit_sha,
        source_commit,
        work,
        expires,
    );
    assert_eq!(saved_pending, pending);
    let h = A1History {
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
    assert_eq!(current_fixture::request(&h, &[], seconds(21, 0)), pending);
    for (writer, (status, financial, state)) in h.inner.writers.iter().zip(&before) {
        assert_eq!(&writer.status().unwrap(), status);
        assert_eq!(&writer.financial_handover_status().unwrap(), financial);
        assert_eq!(&writer.snapshot().unwrap().state_hash(), state);
    }
    assert!(!root.join("driver-decisions/0021-response.json").exists());
    if audit_only {
        let path = root.join("h20-pending21-no-signing-recovery-audit.json");
        let record = json!({"status":"A6_ENROLLMENT_H20_PENDING21_RECOVERY_NO_SIGNING_PASS","root":root,
            "native_height":20,"first_new_signature_must_be":21,"retained_originals":3,"applied_original_heights":[12,14,18],
            "pending_request_sha256":permit["pending_request_sha256"],"pending21_still_unsigned":true,
            "original_slot4_identity_opened":true,"original_deposit_claim_authenticated":true,
            "original_invocation_unchanged":true,"goal_authorized_operational_continuation":true,
            "new_signatures":0,"new_plans":0,"proofs_generated":0,"writers":writer_audit});
        if path.exists() {
            assert_eq!(
                serde_json::from_slice::<Value>(&resume::private_file(&path, 65536)).unwrap(),
                record
            );
        } else {
            retain_json(&path, &record);
        }
        drop(identity);
        drop(h);
        return;
    }
    enrollment_fixture::resume_after_deposit(h, identity, deposit_source, started).await;
}

/// Each native row was cryptographically admitted by the normal full replay.
/// Check retained transport and private availability against those same bytes.
fn check_originals(root: &Path, writers: &[Arc<DurableWriter>], joining: [u8; 32]) -> [u8; 32] {
    let snapshot = writers[0].snapshot().unwrap();
    let roster = snapshot.cec_roster_at(21).unwrap();
    let mut registration = None;
    let mut deposit = None;
    for (position, (name, height)) in [("register", 12), ("enroll", 14), ("deposit", 18)]
        .into_iter()
        .enumerate()
    {
        let raw = resume::private_file(
            &root.join(format!("requests/{name}.candidate")),
            cec_nam::operation::MAX_CANDIDATE,
        );
        let candidate = Candidate::decode(&raw).unwrap();
        assert!(candidate.body.context == *snapshot.descriptor().nam_context());
        let tx = candidate.identity().unwrap();
        assert_eq!(candidate.body.admission, AdmissionPolicy::NoExpiration);
        assert_eq!(candidate.body.fee, 0);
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
                let historical = snapshot
                    .cec_roster_at(tag.effective_height)
                    .map_err(|_| cec_core::Error::InvalidCertificate)?;
                if historical.authority_tag() != Some(tag) {
                    return Err(cec_core::Error::InvalidCertificate);
                }
                Ok(historical)
            },
        )
        .unwrap();
        assert!(receipt.payment == raw);
        assert_eq!(receipt.reserve.tx_id(), tx);
        assert_eq!(receipt.publish.tx_id(), tx);
        assert_eq!(receipt.reserve.certificate().signature_count(), 4);
        assert_eq!(receipt.publish.certificate().signature_count(), 4);
        let reserve = receipt.reserve.certificate().encode().unwrap();
        for writer in writers {
            let state = writer.snapshot().unwrap();
            assert_eq!(state.applied_checked(&tx).unwrap(), Some((height, 0)));
            let payment = state.public_payment(position as u64).unwrap();
            assert!(payment.payment == raw);
            assert_eq!((payment.height, payment.index), (height, 0));
            let duty = writer.historical_payment_duties(tx).unwrap();
            assert!(duty.has_duty());
            assert_eq!(duty.ordinary_votes, 2);
            assert_eq!(
                (
                    duty.ordinary_unsigned_intents,
                    duty.financial_unsigned_continuations
                ),
                (0, 0)
            );
            assert!(writer.artifacts(ArtifactKind::Payment, tx, 1).unwrap() == vec![raw.clone()]);
            assert!(
                writer
                    .artifacts(ArtifactKind::ReservationCertificate, tx, 64)
                    .unwrap()
                    .contains(&reserve)
            );
        }
        match (&candidate.body.kind, name) {
            (Kind::DposAdmin { statement }, "register" | "enroll") => {
                let request = ControlRequest::decode(statement).unwrap();
                for writer in writers {
                    let state = writer.snapshot().unwrap();
                    let row = state
                        .staking()
                        .unwrap()
                        .checked_control_receipt(tx)
                        .unwrap()
                        .unwrap();
                    assert!(row.candidate == raw && row.request().unwrap() == request);
                    assert_eq!((row.accepted_height, row.accepted_operation), (height, 0));
                }
                if name == "register" {
                    assert_eq!(request.sequence, 1);
                    let ControlAction::Register {
                        registration: registered,
                        ..
                    } = request.action
                    else {
                        panic!("original Register")
                    };
                    assert_eq!(registered.pool, request.pool);
                    assert_eq!(
                        registered.pool,
                        cec_nam::genesis_partition::stable_pool_id(
                            snapshot.descriptor().network_id(),
                            registered.operator
                        )
                    );
                    assert!(
                        snapshot
                            .staking()
                            .unwrap()
                            .registration(registered.pool)
                            .unwrap()
                            == &registered
                    );
                    registration = Some(registered);
                } else {
                    assert_eq!(request.sequence, 2);
                    assert_eq!(request.pool, registration.as_ref().unwrap().pool);
                    let ControlAction::FinancialEnroll { financial_key, .. } = request.action
                    else {
                        panic!("original FinancialEnroll")
                    };
                    assert_eq!(financial_key, joining);
                }
            }
            (Kind::DposClaim { statement }, "deposit") => {
                let statement = dpos::Statement::decode(statement).unwrap();
                assert_eq!(statement.action, dpos::Action::Deposit);
                assert_eq!(statement.outputs.len(), 1);
                assert_eq!(
                    statement.outputs[0].1.pool,
                    registration.as_ref().unwrap().pool
                );
                assert!(statement.outputs[0].1.class == dpos::Class::PendingEntry);
                assert!(statement.outputs[0].1.role == cec_nam::genesis_partition::Role::SelfBond);
                assert_eq!(
                    statement.outputs[0].1.units.get(),
                    u128::from(dpos::Units::from_atoms(100_000_000).unwrap().get())
                );
                deposit = Some(statement);
            }
            _ => panic!("unexpected original enrollment candidate"),
        }
    }
    let mapping = snapshot.financial_mapping_at(21).unwrap();
    assert_eq!(mapping.len(), 5);
    assert_eq!(mapping[4], (registration.as_ref().unwrap().pool, joining));
    let deposit = deposit.unwrap();
    // The normal bounded private reader checks ownership/mode/no-follow. The
    // secret claim is decoded, commitment-bound and zeroized; never exported.
    let bytes = zeroize::Zeroizing::new(
        crate::secret_store::read_private(
            &root.join("custody/enrollment-deposit.claim"),
            dpos::MAX_CLAIM_BYTES,
        )
        .unwrap(),
    );
    let claim = dpos::Claim::decode(&bytes).unwrap();
    assert!(claim.metadata == deposit.outputs[0].1);
    assert!(claim.owner() == registration.as_ref().unwrap().financial_owner);
    assert_eq!(claim.origin(), deposit.entitlement);
    assert!(
        claim.commitment(deposit.binding, deposit.profile).unwrap() == deposit.outputs[0].0
    );
    let source = deposit.entitlement;
    assert_eq!(claim.metadata.reservation, source);
    for writer in writers {
        let state = writer.snapshot().unwrap();
        let entry = state
            .staking()
            .unwrap()
            .entry_record_checked(source)
            .unwrap()
            .unwrap();
        assert_eq!((entry.accepted_height, entry.accepted_operation), (18, 0));
        assert!(entry.pending == claim.metadata);
        assert!(entry.realized_height.is_none() && entry.refunded_height.is_none());
    }
    source
}
