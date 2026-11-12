//! Ordinary-library S06 consumer. The explicit fixture controller supplies one
//! fresh recovered destination; this binary has no cfg(test) wallet internals.
#![cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
use cec_wallet::{
    native_catalog::{NativeCatalog, RecoveredOperationEffect},
    native_restore_staging::RestoreOpening,
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::{ArchiveCodecSettings, OwnerOutcome, OwnerRuntimeConfig},
    pndr_recovery_kit::{ArchiveWorkerPin, KitCheckRequest, RecoveryFactor},
    protected_setup::Credential,
    runtime_ipc::ResponseStatus,
    wallet_recovery_package::OfflineChecker,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s1";
fn is_r5() -> bool {
    std::env::var("CEC_W06_W10_S06_R5").as_deref() == Ok("1")
}
fn is_r4() -> bool {
    std::env::var("CEC_W06_W10_S06_R4").as_deref() == Ok("1")
}
fn r2_route() -> Option<cec_core::pndr_wallet_w06_s06_r2_binding::Route> {
    if let Ok(selected) = std::env::var("CEC_W06_W10_S06_R5") {
        assert_eq!(selected, "1");
        assert!(std::env::var_os("CEC_W06_W10_S06_R3").is_none());
        assert!(std::env::var_os("CEC_W06_W10_S06_R4").is_none());
        let attempt = std::env::var("CEC_W06_W10_S06_R2_ATTEMPT").unwrap();
        return Some(match attempt.as_str() {
            "r5-primary" => cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY,
            "r5-replacement" => cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT,
            "r5-final" => cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL,
            _ => panic!("exact uncrossed S06-R5 route required"),
        });
    }
    use cec_core::pndr_wallet_w06_s06_r2_binding::{
        PRIMARY, R3, R4_FINAL, R4_PRIMARY, R4_REPLACEMENT, REPLACEMENT,
    };
    match (
        std::env::var("CEC_W06_W10_S06_R2_ATTEMPT").as_deref(),
        std::env::var("CEC_W06_W10_S06_R3").as_deref(),
        std::env::var("CEC_W06_W10_S06_R4").as_deref(),
    ) {
        (
            Ok("primary"),
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
        ) => Some(PRIMARY),
        (
            Ok("replacement"),
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
        ) => Some(REPLACEMENT),
        (Ok("r3"), Ok("1"), Err(std::env::VarError::NotPresent)) => Some(R3),
        (Ok("r4-primary"), Err(std::env::VarError::NotPresent), Ok("1")) => Some(R4_PRIMARY),
        (Ok("r4-replacement"), Err(std::env::VarError::NotPresent), Ok("1")) => {
            Some(R4_REPLACEMENT)
        }
        (Ok("r4-final"), Err(std::env::VarError::NotPresent), Ok("1")) => Some(R4_FINAL),
        (
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
        ) => None,
        _ => panic!("exact uncrossed S06 route selection required"),
    }
}

fn hash(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn id(value: &Value) -> [u8; 32] {
    if let Some(text) = value.as_str() {
        hex::decode(text).unwrap().try_into().unwrap()
    } else {
        serde_json::from_value(value.clone()).unwrap()
    }
}
fn credential(secret: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: [0x5b; 16],
        password: secret,
    }
}
fn deadline() -> Instant {
    let limit: u64 = std::env::var("CEC_W06_W10_S06_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut current = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut current) },
        0
    );
    let now = current.tv_sec as u64 * 1_000_000_000 + current.tv_nsec as u64;
    assert!(limit > now && limit - now <= 7800 * 1_000_000_000);
    Instant::now() + Duration::from_nanos(limit - now)
}
fn save(path: &Path, value: Value) {
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    output
        .write_all(&serde_json::to_vec(&value).unwrap())
        .unwrap();
    output.sync_all().unwrap();
}

#[test]
#[ignore = "one exact fresh S06 controller; real original payment; never run standalone"]
fn recovered_original_review_native() {
    let route = r2_route();
    let child_attempt = route.map(|_| {
        let attempt: u32 = std::env::var("CEC_W06_W10_S06_R2_CHILD_ATTEMPT")
            .unwrap()
            .parse()
            .unwrap();
        assert!(attempt > 0);
        attempt
    });
    let root = Path::new(route.map_or(ROOT, |route| route.root));
    let phase = std::env::var("CEC_W06_W10_S06_PHASE").unwrap();
    assert!(matches!(
        phase.as_str(),
        "observe" | "continue" | "terminal"
    ));
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    assert!(!root.join("a").exists() && !root.join("b").exists());
    assert!(!Path::new("/inputs/a").exists() && !Path::new("/inputs/package").exists());
    let end = deadline();
    let input: Value =
        serde_json::from_slice(&fs::read(root.join("c/external-input.json")).unwrap()).unwrap();
    let roles: Value =
        serde_json::from_slice(&fs::read(std::env::var_os("CEC_S01B_ROLES").unwrap()).unwrap())
            .unwrap();
    if is_r5() {
        assert_eq!(roles["schema"], "cec-wallet-w06-w10-s06-r5-artifacts-v1");
    } else if is_r4() {
        assert_eq!(roles["schema"], "cec-wallet-w06-w10-s06-r4-artifacts-v1");
    }
    let pin = |name: &str| ArchiveWorkerPin {
        path: PathBuf::from(roles["roles"][name]["path"].as_str().unwrap()),
        sha256: id(&roles["roles"][name]["sha256_hex"]),
    };
    let crypto = pin("view_crypto");
    let scopes = pin("view_scopes");
    let helpers = cec_disclosure::account_view::PinnedHelpers::pin(
        &crypto.path,
        crypto.sha256,
        &scopes.path,
        scopes.sha256,
    )
    .unwrap()
    .with_deadline(end);
    let checker = OfflineChecker {
        worker: pin("archive"),
        workspace: root.join("check"),
    };
    // The ordinary checker creates bounded private children beneath an existing
    // selected directory; the fresh source-denied sandbox supplies this parent.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&checker.workspace)
        .unwrap();
    assert_eq!(checker.workspace.canonicalize().unwrap(), checker.workspace);
    let checking = fs::File::open(&checker.workspace).unwrap();
    let metadata = checking.metadata().unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o7777, 0o700);
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::fstatfs(checking.as_raw_fd(), &mut filesystem) },
        0
    );
    assert_eq!(filesystem.f_type, libc::TMPFS_MAGIC);
    drop(checking);
    let secret = Zeroizing::new(fs::read("/inputs/c").unwrap());
    assert_eq!(secret.len(), 32);
    let staged = RestoreOpening::begin(
        &root.join("c/vault"),
        id(&input["master_id"]),
        id(&input["stage_operation"]),
    )
    .unwrap()
    .open_password([0x5b; 16], &secret, &checker, &helpers)
    .unwrap();
    let progress = staged.progress().unwrap();
    assert_eq!(progress.rows.len(), 2);
    assert!(matches!(
        progress.rows[1].material,
        cec_wallet::native_restore_staging::RestoreMaterial::Missing
    ));
    assert_eq!(input["derivation_path"]["version"], 1);
    assert_eq!(input["derivation_path"]["purpose"], 1);
    let derivation_path = cec_wallet_keys::DerivationPath {
        version: cec_wallet_keys::DerivationVersion::DevV1,
        network_namespace: id(&input["derivation_path"]["network_namespace"]),
        account_index: u32::try_from(input["derivation_path"]["account_index"].as_u64().unwrap())
            .unwrap(),
        purpose: cec_wallet_keys::Purpose::FinancialSeed,
    };
    let original_trust = cec_wallet::pndr_recovery_kit::KitTrust {
        original: hex::decode(input["trust"]["original"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        receive_root: id(&input["trust"]["receive_root"]),
        change_root: id(&input["trust"]["change_root"]),
        required_until: input["trust"]["required_until"].as_u64().unwrap(),
        transport: serde_json::from_value(input["trust"]["transport"].clone()).unwrap(),
    };
    let endpoints = [root.join("p/sa/m.sock"), root.join("p/sb/m.sock")];
    let (catalog, session) = NativeCatalog::begin_opening()
        .open_staged_catalog(&staged, credential(&secret), endpoints.clone())
        .unwrap();
    let current = catalog.current_snapshot(&session).unwrap();
    drop(catalog);
    let request = OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust: original_trust,
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: root.join("recovery/full-wallet.cec"),
            worker: pin("archive"),
            workspace: root.join("check"),
        },
        destination: root.join("c/recovered"),
        coordinator: root.join("p/c.sock"),
        archive_verifier: pin("verifier"),
        envelope_worker: pin("envelope"),
        provider_worker: pin("provider"),
        history_helper: pin("helper"),
        engine_genesis: root.join("native/public/engine-genesis.json"),
        clock: root.join("clock"),
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        timeout_seconds: 900,
    };
    let mut restore = NativeCatalog::begin_opening()
        .preview_staged_owner_restore(
            &staged,
            credential(&secret),
            derivation_path,
            &checker,
            &helpers,
            current,
            endpoints,
            id(&input["owner_operation"]),
            request,
        )
        .unwrap();
    let fence = fs::read(root.join("c/recovered/same-pair-fence")).unwrap();
    let owner = restore.restore(credential(&secret)).unwrap();
    assert_eq!(
        fs::read(root.join("c/recovered/same-pair-fence")).unwrap(),
        fence
    );
    let authorization = fs::read(root.join("native/pndr-local-authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    if let Some(route) = route {
        assert_eq!(permit["schema_version"], route.authorization);
        assert_eq!(permit["pndr_binding"]["schema_version"], route.schema);
        cec_core::pndr_wallet_w06_s06_r2_binding::verify_manifest(&permit).unwrap();
    } else {
        cec_core::pndr_wallet_w06_s06_binding::verify(&permit["pndr_binding"]).unwrap();
    }
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("native/profile")).unwrap();
    let genesis = Arc::new(
        cec_abci::genesis::ApplicationGenesis::load_dpos_s06_local(
            &pin("helper").path,
            &root.join("native/public/engine-genesis.json"),
            id(&permit["engine_genesis_sha256_hex"]),
            id(&permit["config_hash_hex"]),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap(),
    );
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    let mut config: OwnerRuntimeConfig = serde_json::from_value(input["runtime"].clone()).unwrap();
    if phase == "terminal" {
        config.history_target = Some(4);
    }
    let config = owner.configure_runtime(config).unwrap();
    assert!(config.history_target.is_some_and(|height| height >= 2));
    if phase == "terminal" {
        assert_eq!(
            config.history_target,
            Some(4),
            "cold target survives historical restore floor"
        );
    }
    let terminal_accounting = if phase == "terminal" {
        let ready = owner
            .recovery_readiness(&config, genesis.clone(), end)
            .unwrap();
        assert!(ready.obligations_complete_and_empty);
        assert_eq!(ready.verified_height, 4);
        assert_eq!(ready.eligible_native_notes, 2);
        assert_eq!(ready.eligible_native_amount, 999);
        Some(json!({"eligible_native_notes":ready.eligible_native_notes,
            "eligible_native_amount":ready.eligible_native_amount.to_string(),
            "verified_height":ready.verified_height,"obligations_complete_and_empty":true}))
    } else if is_r5() && phase == "continue" {
        // A retry may find the exact original already terminal. Capture owning
        // recipient readiness before open consumes the owner. Pending originals
        // remain guarded here; this observation grants no Start or Continue.
        owner
            .recovery_readiness(&config, genesis.clone(), end)
            .ok()
            .map(|ready| {
                json!({"eligible_native_notes":ready.eligible_native_notes,
                "eligible_native_amount":ready.eligible_native_amount.to_string(),
                "verified_height":ready.verified_height,
                "obligations_complete_and_empty":ready.obligations_complete_and_empty,
                "owning_pre_start_recovery_readiness":true,"new_financial_dispatches":0})
            })
    } else {
        None
    };
    let socket = config.socket.clone();
    let state = PathBuf::from(input["client_state"].as_str().unwrap());
    let command = input["command_id"].as_str().unwrap();
    if is_r5() {
        assert_eq!(command, hex::encode([0xbf; 16]));
        assert_ne!(command, hex::encode([0xbe; 16]));
    } else if is_r4() {
        assert_eq!(command, hex::encode([0xbe; 16]));
        assert_ne!(command, hex::encode([0xbd; 16]));
        assert_ne!(command, hex::encode([0xbc; 16]));
    } else if std::env::var("CEC_W06_W10_S06_R3").as_deref() == Ok("1") {
        assert_eq!(command, hex::encode([0xbd; 16]));
        assert_ne!(command, hex::encode([0xbc; 16]));
    }
    let mut wallet = owner.open(credential(&secret)).unwrap();
    let start = wallet
        .recovered_observation_preview(&config, genesis.clone(), false, end)
        .unwrap();
    let start_grant = wallet
        .approve_recovered_start(credential(&secret), &start)
        .unwrap();
    wallet
        .start_recovered(start, &start_grant, config, genesis, end)
        .unwrap();
    let client = wallet.client(&socket, &state).unwrap();
    if phase == "terminal" {
        assert_eq!(client.status_details().unwrap().verified_height, 4);
    }
    let original = client.load(command).unwrap();
    let request_path = client.request_file(&original).unwrap();
    let receipt_path = client.receipt_file(&original).unwrap();
    let request_bytes = fs::read(&request_path).unwrap();
    let receipt_bytes = fs::read(&receipt_path).unwrap();
    if !is_r5() {
        let query = client.query_original(&original).unwrap();
        assert!(matches!(query.status, ResponseStatus::Observed));
    }
    // The native review below already authenticates this exact retained original.
    // A preceding restricted Query would run the same complete audit twice.
    let review = wallet
        .review_original_contact_payment(&client, &original)
        .unwrap();
    let first = wallet.recovered_operation_view(&review).unwrap();
    let pure = serde_json::to_vec(&first).unwrap();
    for _ in 0..3 {
        assert_eq!(
            serde_json::to_vec(&wallet.recovered_operation_view(&review).unwrap()).unwrap(),
            pure
        );
    }
    assert_eq!(fs::read(&request_path).unwrap(), request_bytes);
    assert_eq!(fs::read(&receipt_path).unwrap(), receipt_bytes);
    assert!(first.inventory_complete && first.one_original_only && first.whole_wallet_partial);
    assert_eq!(first.fee, "1");
    assert_eq!(first.payments.len(), 1);
    assert_eq!(first.payments[0].amount, "5");
    assert!(client.continue_original_contact_payment(&original).is_err());
    let initial_effect = first.next_effect;
    let mut terminal = matches!(initial_effect, RecoveredOperationEffect::Terminal);
    let terminal_only_reply_loss = is_r5() && phase == "continue" && terminal;
    let admitted_continuation = phase == "continue" && !terminal;
    let expected_proof_jobs = u64::from(
        admitted_continuation && matches!(initial_effect, RecoveredOperationEffect::FirstProof),
    );
    let mut transaction = first.transaction.clone();
    let mut continuation_failure: Option<&str> = None;
    let mut last_pre_dispatch_review = None;
    let mut dispatch_response = None;
    let mut completion_reply_loss = None;
    let mut repeated_terminal_observations = 0u64;
    let mut status_polls = 0u64;
    let mut last_poll_status = None;

    if admitted_continuation {
        assert!(matches!(
            initial_effect,
            RecoveredOperationEffect::FirstProof
                | RecoveredOperationEffect::SubmitCandidate
                | RecoveredOperationEffect::FinishOriginal
        ));
        let duplicate = wallet
            .review_original_contact_payment(&client, &original)
            .unwrap();
        let grant = wallet.approve_recovered_operation(&review).unwrap();
        // Record the real dispatch result. A refusal or missing endpoint is
        // not the deliberate terminal-completion reply-loss boundary below.
        dispatch_response = Some(
            match wallet.continue_recovered_operation(&client, &original, review, &grant) {
                Ok(response) => {
                    json!({"status":response.status,"error_code":response.error_code,"command_id":response.command_id})
                }
                Err(error) => json!({"transport_error":error.to_string()}),
            },
        );
        assert!(
            wallet
                .continue_recovered_operation(&client, &original, duplicate, &grant)
                .is_err()
        );
        let pre_dispatch_end = end.min(Instant::now() + Duration::from_secs(120));
        let mut pre_dispatch_checked = false;
        loop {
            if Instant::now() >= end {
                continuation_failure =
                    Some("original continuation deadline reached; original preserved");
                break;
            }
            // Restricted Query and Activity both run the complete recovered
            // inventory audit. Poll ordinary Status instead so the serial actor
            // can finish the already approved original's protection/intake tail.
            // Status is only a hint to acquire a fresh full native review; it
            // cannot establish terminality, authorize work or discard a reply.
            let ready_for_review = if is_r5() {
                status_polls += 1;
                if let Ok(status) = client.status_details() {
                    let ready = status.verified_height >= 4
                        && status.private_scan_height == status.verified_height
                        && status.pending_commands == 0
                        && !status.seed_only_guard
                        && !status.contradiction_guard;
                    last_poll_status = Some(serde_json::to_value(&status).unwrap());
                    ready
                } else {
                    false
                }
            } else {
                let _ = client.query_original(&original);
                true
            };
            // Preserve the existing bounded pre-dispatch diagnosis, once. A
            // nonterminal post-dispatch review is not polled repeatedly: only a
            // later coherent completed status causes another full review.
            let check_pre_dispatch = !pre_dispatch_checked && Instant::now() >= pre_dispatch_end;
            if ready_for_review || check_pre_dispatch {
                pre_dispatch_checked |= check_pre_dispatch;
                if let Ok(current) = wallet.review_original_contact_payment(&client, &original) {
                    let view = wallet.recovered_operation_view(&current).unwrap();
                    // An owning FirstProof review is unavailable after durable proof
                    // dispatch. Repeated Preparing/FirstProof with no candidate is
                    // therefore a bounded pre-dispatch stall, not an uncertain proof
                    // outcome. Stop cleanly and preserve this exact reservation.
                    if matches!(view.next_effect, RecoveredOperationEffect::FirstProof)
                        && matches!(
                            view.financial,
                            cec_wallet::pndr_api::FinancialState::Preparing
                        )
                        && view.transaction.is_none()
                        && Instant::now() >= pre_dispatch_end
                    {
                        last_pre_dispatch_review = Some(serde_json::to_value(&view).unwrap());
                        continuation_failure = Some(
                            "authenticated original remains prepared before proof dispatch after bounded admission wait",
                        );
                        break;
                    }
                    if matches!(view.next_effect, RecoveredOperationEffect::Terminal) {
                        assert!(matches!(
                            view.financial,
                            cec_wallet::pndr_api::FinancialState::VerifiedFinal
                        ));
                        assert!(view.verified_height >= 4);
                        assert!(view.transaction.is_some());
                        transaction = view.transaction;
                        // Only now does the owner establish durable terminal state.
                        // Capture actual status before discarding this completion
                        // reply. Later exact-original queries and a cold process
                        // independently recover it without another Continue.
                        let completed = client.query_original(&original).unwrap();
                        assert!(matches!(completed.status, ResponseStatus::Observed));
                        completion_reply_loss = Some(json!({
                        "durable_terminal_review_height":view.verified_height,
                        "status_before_discard":completed.status,
                        "error_code_before_discard":completed.error_code,
                        "command_id":completed.command_id,
                        "transaction":transaction,
                        "reply_discarded_after_durable_terminal":true}));
                        drop(completed);
                        terminal = true;
                        // Terminal taps are owning observations even with the old
                        // consumed grant; they cannot admit a financial dispatch.
                        for _ in 0..3 {
                            let current = wallet
                                .review_original_contact_payment(&client, &original)
                                .unwrap();
                            assert!(wallet.approve_recovered_operation(&current).is_err());
                            let observed = wallet
                                .continue_recovered_operation(&client, &original, current, &grant)
                                .unwrap();
                            assert!(matches!(observed.status, ResponseStatus::Observed));
                            repeated_terminal_observations += 1;
                        }
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(if is_r5() { 1000 } else { 250 }));
        }
    } else if terminal_only_reply_loss {
        // This fresh full native review, never Status, established the retained
        // original's actual terminal cut. A departed process's grant is neither
        // recreated nor approved again. Exact original queries are read-only.
        assert!(matches!(
            first.financial,
            cec_wallet::pndr_api::FinancialState::VerifiedFinal
        ));
        assert!(first.verified_height >= 4 && transaction.is_some());
        assert!(wallet.approve_recovered_operation(&review).is_err());
        let query_terminal = || {
            let observed = client.query_original(&original).unwrap();
            assert!(matches!(observed.status, ResponseStatus::Observed));
            assert!(observed.error_code.is_none());
            assert_eq!(observed.command_id.as_deref(), Some(command));
            let result = observed.contact_payment.as_ref().unwrap();
            assert!(result.valid_for(&cec_wallet::pndr_api::Command::Query {
                command_id: command.into()
            }));
            let cec_wallet::pndr_api::Response::Operation { operation } = result else {
                panic!("exact original terminal operation required");
            };
            assert!(matches!(
                operation.financial,
                cec_wallet::pndr_api::FinancialState::VerifiedFinal
            ));
            assert!(matches!(
                operation.initial_protection,
                cec_wallet::pndr_api::InitialProtection::Established
            ));
            assert!(operation.verified_height >= 4);
            assert_eq!(operation.transaction_id_hex, transaction);
            observed
        };
        let completed = query_terminal();
        completion_reply_loss = Some(json!({
            "durable_terminal_review_height":first.verified_height,
            "status_before_discard":completed.status,
            "error_code_before_discard":completed.error_code,
            "command_id":completed.command_id,"transaction":transaction,
            "reply_discarded_after_durable_terminal":true,
            "fresh_terminal_only_query":true,"new_approval_or_continue":false,
        }));
        drop(completed);
        for _ in 0..3 {
            drop(query_terminal());
            repeated_terminal_observations += 1;
        }
    } else if phase == "terminal" {
        assert!(matches!(
            first.next_effect,
            RecoveredOperationEffect::Terminal
        ));
        assert!(wallet.approve_recovered_operation(&review).is_err());
    } else if phase == "observe" {
        assert!(matches!(
            first.next_effect,
            RecoveredOperationEffect::FirstProof
        ));
        // Deliberately no continuation approval on this cold observation.
    } else {
        assert!(
            terminal,
            "a terminal original is observed without new effect admission"
        );
        assert!(wallet.approve_recovered_operation(&review).is_err());
    }
    // Spendability is scoped to the approved live original. The cold process
    // independently checks owning recovery readiness, accounting and terminal review.
    if terminal && admitted_continuation {
        assert!(completion_reply_loss.is_some());
        let recovered = client.query_original(&original).unwrap();
        assert!(matches!(recovered.status, ResponseStatus::Observed));
        let intake_end = end.min(Instant::now() + Duration::from_secs(120));
        loop {
            // Sender terminal recognition does not imply recipient intake.
            // Observe only this transaction while the approved existing tail
            // finishes; this call cannot queue another Continue or payment.
            if let Ok(spendability) = client.received_spendability(transaction.as_deref().unwrap())
            {
                assert!(spendability.owned_output_count <= 2);
                if spendability.included
                    && spendability.owned_output_count == 2
                    && spendability.witness_verified_output_count == 2
                {
                    break;
                }
            }
            assert!(
                Instant::now() < intake_end,
                "exact original recipient intake incomplete; preserve original state"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    let report = wallet.close().unwrap().unwrap();
    let report_output = match child_attempt {
        Some(attempt) => format!("c/external-{phase}-attempt-{attempt}-actor-report.json"),
        None => format!("c/external-{phase}-actor-report.json"),
    };
    // Retain actual actor diagnostics before any health/counter assertion can
    // fail. This record does not label a failed actor healthy or completed.
    save(
        &root.join(report_output),
        serde_json::to_value(&report).unwrap(),
    );
    if terminal_only_reply_loss {
        assert!(completion_reply_loss.is_some());
        // ReceivedSpendability stays restricted to an approved live original.
        // The captured owning readiness and later cold process check recipient
        // eligibility without inventing another original/approval/dispatch.
        let ready = terminal_accounting
            .as_ref()
            .expect("terminal recipient readiness required");
        assert_eq!(ready["verified_height"], 4);
        assert_eq!(ready["eligible_native_notes"], 2);
        assert_eq!(ready["eligible_native_amount"], "999");
        assert_eq!(ready["obligations_complete_and_empty"], true);
    }
    assert!(matches!(report.outcome, OwnerOutcome::Stopped));
    assert!(report.terminal_error.is_none());
    assert_eq!(report.worker_failures, 0);
    if continuation_failure.is_none() {
        assert_eq!(report.proof_jobs_started, expected_proof_jobs);
    }
    if !admitted_continuation {
        assert_eq!(report.network_jobs_started, 0);
    }
    assert_eq!(fs::read(&request_path).unwrap(), request_bytes);
    assert_eq!(fs::read(&receipt_path).unwrap(), receipt_bytes);
    let output = match child_attempt {
        Some(attempt) => format!("c/external-{phase}-attempt-{attempt}.json"),
        None => format!("c/external-{phase}.json"),
    };
    save(
        &root.join(output),
        json!({"phase":phase,"normal_library":true,"child_attempt":child_attempt,
        "initial_effect":initial_effect,"admitted_continuation":admitted_continuation,"terminal_only_reply_loss":terminal_only_reply_loss,
        "original_request_sha256":original.request_sha256_hex(),"request_cipher_sha256":hash(&request_bytes),
        "receipt_cipher_sha256":hash(&receipt_bytes),"fence_sha256":hash(&fence),"terminal":terminal,
        "transaction":transaction,"terminal_accounting":terminal_accounting,"runtime":report,
        "approved_continue_calls":u64::from(admitted_continuation),"dispatch_response":dispatch_response,
        "completion_reply_loss":completion_reply_loss,"repeated_terminal_observations":repeated_terminal_observations,
        "status_polls":status_polls,"last_poll_status":last_poll_status,
        "continuation_failure":continuation_failure,"last_pre_dispatch_review":last_pre_dispatch_review,
        "original_records_unchanged":true,"healthy_closed":true}),
    );
    if last_pre_dispatch_review.is_some() {
        assert_eq!(report.proof_jobs_started, 0);
        assert_eq!(report.network_jobs_started, 0);
    }
    assert!(
        continuation_failure.is_none(),
        "{}",
        continuation_failure.unwrap_or_default()
    );
}
