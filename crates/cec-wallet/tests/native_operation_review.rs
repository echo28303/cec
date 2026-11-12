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
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w6s1";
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
    let root = Path::new(ROOT);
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
    cec_core::pndr_wallet_w06_s06_binding::verify(&permit["pndr_binding"]).unwrap();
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
    } else {
        None
    };
    let socket = config.socket.clone();
    let state = PathBuf::from(input["client_state"].as_str().unwrap());
    let command = input["command_id"].as_str().unwrap();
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
    let query = client.query_original(&original).unwrap();
    assert!(matches!(query.status, ResponseStatus::Observed));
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
    let mut terminal = phase == "terminal";
    let mut transaction = first.transaction.clone();
    if phase == "continue" {
        assert!(matches!(
            first.next_effect,
            RecoveredOperationEffect::FirstProof
        ));
        let duplicate = wallet
            .review_original_contact_payment(&client, &original)
            .unwrap();
        let grant = wallet.approve_recovered_operation(&review).unwrap();
        // The transport outcome is deliberately discarded. Subsequent facts
        // come only from exact-original query and a fresh owning review.
        let _lost = wallet.continue_recovered_operation(&client, &original, review, &grant);
        assert!(
            wallet
                .continue_recovered_operation(&client, &original, duplicate, &grant)
                .is_err()
        );
        loop {
            assert!(
                Instant::now() < end,
                "original continuation deadline reached; preserve UNKNOWN"
            );
            let _ = client.query_original(&original);
            if let Ok(current) = wallet.review_original_contact_payment(&client, &original) {
                let view = wallet.recovered_operation_view(&current).unwrap();
                if matches!(view.next_effect, RecoveredOperationEffect::Terminal) {
                    transaction = view.transaction;
                    // Discard a genuine completion reply after durable finality;
                    // a later query and cold process must recover this same original.
                    drop(client.query_original(&original).unwrap());
                    terminal = true;
                    // Terminal invocation is an owning observation, with no new effect.
                    let observed = wallet
                        .continue_recovered_operation(&client, &original, current, &grant)
                        .unwrap();
                    assert!(matches!(observed.status, ResponseStatus::Observed));
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    } else if phase == "terminal" {
        assert!(matches!(
            first.next_effect,
            RecoveredOperationEffect::Terminal
        ));
        assert!(wallet.approve_recovered_operation(&review).is_err());
    } else {
        assert!(matches!(
            first.next_effect,
            RecoveredOperationEffect::FirstProof
        ));
        // Deliberately no continuation approval on this cold observation.
    }
    // Spendability is scoped to the approved live original. The cold process
    // independently checks owning recovery readiness, accounting and terminal review.
    if terminal && phase == "continue" {
        let spendability = client
            .received_spendability(transaction.as_deref().unwrap())
            .unwrap();
        assert!(spendability.included && spendability.owned_output_count > 0);
        assert_eq!(
            spendability.owned_output_count,
            spendability.witness_verified_output_count
        );
    }
    let report = wallet.close().unwrap().unwrap();
    assert!(matches!(report.outcome, OwnerOutcome::Stopped));
    assert!(report.terminal_error.is_none());
    assert_eq!(report.worker_failures, 0);
    assert_eq!(report.proof_jobs_started, u64::from(phase == "continue"));
    if phase != "continue" {
        assert_eq!(report.network_jobs_started, 0);
    }
    assert_eq!(fs::read(&request_path).unwrap(), request_bytes);
    assert_eq!(fs::read(&receipt_path).unwrap(), receipt_bytes);
    save(
        &root.join(format!("c/external-{phase}.json")),
        json!({"phase":phase,"normal_library":true,
        "original_request_sha256":original.request_sha256_hex(),"request_cipher_sha256":hash(&request_bytes),
        "receipt_cipher_sha256":hash(&receipt_bytes),"fence_sha256":hash(&fence),"terminal":terminal,
        "transaction":transaction,"terminal_accounting":terminal_accounting,"runtime":report}),
    );
}
