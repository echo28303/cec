//! Same Wide01 at committed/signed20, before its first owner original.
//! Normal private openers own recovery; this file creates no seed or plan.
use super::*;
use cec_core::pndr_dpos_b10_a6_binding as a6;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) async fn run(audit_only: bool) {
    let started = Instant::now();
    assert_eq!(std::env::var("CEC_B10_A6_WIDE_CONTINUE_H20").unwrap(), "1");
    let root = PathBuf::from(std::env::var_os("CEC_B10_A6_WIDE_AREA").unwrap());
    assert_eq!(root, Path::new(a6::WIDE_RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let meta = fs::symlink_metadata(&root).unwrap();
    assert!(meta.is_dir() && !meta.file_type().is_symlink());
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    assert_eq!(meta.mode() & 0o777, 0o700);
    let raw = resume::private_file(&root.join("continuation-h20-01.json"), 8192);
    let permit_sha: [u8; 32] =
        hex::decode(std::env::var("CEC_B10_A6_WIDE_H20_PERMIT_SHA256").unwrap())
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
        ],
    )
    .unwrap();
    assert_eq!(permit["schema"], "cec-dpos-b10-a6-wide-h20-continuation-v1");
    assert_eq!(permit["run_root"], a6::WIDE_RUN_ROOT);
    assert_eq!(permit["height"], 20);
    assert_eq!(permit["known_originals"], 0);
    assert_eq!(permit["original_fresh_work_used"], 0);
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
    let source: [u8; 20] = hex::decode(std::env::var("CEC_B10_A6_WIDE_H20_SOURCE_COMMIT").unwrap())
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
        assert_eq!(state.height(), 20);
        assert_eq!(hex::encode(state.state_hash()), permit["state_hash_hex"]);
        assert_eq!(state.payment_count(), 0);
        assert_eq!(state.root_count(), 21);
        let financial = writer.financial_handover_status().unwrap();
        assert_eq!(financial.lifetime_known_originals, 0);
        let status = writer.status().unwrap();
        assert_eq!(status.active_verifications, 0);
        assert_eq!(status.queued_verifications, 0);
        let tip = writer.checkpoint_record(20).unwrap().unwrap();
        assert_eq!(
            hex::encode(tip.engine_block_hash),
            permit["tip_block_hash_hex"]
        );
        writer_audit.push(json!({"writer":index,"height":20,"state_hash":hex::encode(state.state_hash()),
            "known_originals":0,"durable_sequence":status.durable_sequence,"reserve_count":status.reserve_count,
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
    assert_eq!(owner.view.height(), 9);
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
    let plans = owner.wallet.store.dpos_history_page(None, 1).unwrap();
    assert!(plans.plans.is_empty() && plans.next.is_none());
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
    for (writer, (status, financial, state)) in h.inner.writers.iter().zip(&before) {
        assert_eq!(&writer.status().unwrap(), status);
        assert_eq!(&writer.financial_handover_status().unwrap(), financial);
        assert_eq!(&writer.snapshot().unwrap().state_hash(), state);
    }
    assert_eq!(owner.wallet.store.generation(), generation);
    assert_eq!(owner.view.height(), 9);
    if audit_only {
        let path = root.join("h20-no-signing-recovery-audit.json");
        let record = json!({"status":"A6_WIDE_H20_ORIGINAL_RECOVERY_NO_SIGNING_PASS","root":root,
            "native_height":20,"protected_owner_height":9,"first_new_signature_must_be":21,
            "retained_plans":0,"owner_receipts":0,"owner_locks":0,"new_signatures":0,
            "new_plans":0,"proofs_generated":0,"original_invocation_unchanged":true,
            "goal_authorized_operational_continuation":true,"writers":writer_audit});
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
    wide_fixture::resume_owner_trace(h, owner, started).await;
}
