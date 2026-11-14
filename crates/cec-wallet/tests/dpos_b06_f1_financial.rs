//! Ordinary linked B06-F1 caller. No wallet source inclusion, fake clock or
//! test-only wallet constructor is present in this executable.
#![cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
use cec_abci::{cli::NamProfileFiles, client_trust::GuardMode, genesis::ApplicationGenesis};
use cec_wallet::{
    native_chain_trust::NativeTrustInput,
    native_session::NativeWallet,
    pndr_owner_runtime::OwnerRuntimeConfig,
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::Credential,
    runtime_client::OperatorResult,
    runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: [u8; 32],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    vault_id: [u8; 32],
    backend_id: [u8; 32],
    setup_command_id: [u8; 16],
    engine_sha256: [u8; 32],
    config_hash: [u8; 32],
    archive: Pin,
    authorization: Pin,
    helper: PathBuf,
    helper_sha256: [u8; 32],
    pin: PathBuf,
    pin_sha256: [u8; 32],
    guard_mode: String,
    // Exact current configuration is native-selected, never supplied by an IPC
    // request or the downloaded pin/history carrier.
    runtime_config: Value,
    phase: String,
    command: Option<Value>,
    original_request_id: Option<String>,
    output_name: String,
}
fn checked_file(path: &Path, maximum: usize) -> Vec<u8> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .unwrap();
    let m = f.metadata().unwrap();
    assert!(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && m.len() <= maximum as u64
    );
    use std::io::Read;
    let mut out = Vec::new();
    f.take(maximum as u64 + 1).read_to_end(&mut out).unwrap();
    assert!(out.len() <= maximum);
    out
}
fn account_bytes(root: &Path) -> std::collections::BTreeMap<PathBuf, [u8; 32]> {
    fn walk(base: &Path, path: &Path, rows: &mut std::collections::BTreeMap<PathBuf, [u8; 32]>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(!metadata.file_type().is_symlink());
            if metadata.is_dir() {
                walk(base, &path, rows);
            } else {
                assert!(metadata.is_file());
                let mut input = fs::File::open(&path).unwrap();
                let mut hash = Sha256::new();
                let mut buffer = [0; 65536];
                use std::io::Read;
                loop {
                    let n = input.read(&mut buffer).unwrap();
                    if n == 0 {
                        break;
                    }
                    hash.update(&buffer[..n]);
                }
                rows.insert(
                    path.strip_prefix(base).unwrap().to_owned(),
                    hash.finalize().into(),
                );
            }
        }
    }
    let mut rows = std::collections::BTreeMap::new();
    walk(root, root, &mut rows);
    rows
}
fn no_actor_sockets(socket: &Path) {
    for path in [
        socket.to_owned(),
        PathBuf::from(format!("{}.control", socket.display())),
    ] {
        assert!(
            fs::symlink_metadata(path).is_err(),
            "refused Start created an actor endpoint"
        );
    }
}

fn deadline() -> Instant {
    let limit: u64 = std::env::var("CEC_B06_F1_ACTION_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) },
        0
    );
    let now = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
    assert!(limit > now && limit - now <= 540_000_000_000);
    Instant::now() + Duration::from_nanos(limit - now)
}
#[test]
#[ignore = "exact reviewed F1 controller, retained protected account and isolated genuine services required"]
fn selected_real_clock_financial_phase() {
    use cec_core::pndr_dpos_b06_binding as binding;
    let root = Path::new(binding::RUN_ROOT);
    assert_eq!(std::env::var("CEC_B06_F1_ISOLATED").as_deref(), Ok("1"));
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    let end = deadline();
    let bytes = checked_file(Path::new("/inputs/f1-caller.json"), 262144);
    // Independent native controller expectation precedes parsing the candidate.
    let expected = hex::decode(std::env::var("CEC_B06_F1_CALLER_SHA256").unwrap()).unwrap();
    assert_eq!(Sha256::digest(&bytes).as_slice(), expected.as_slice());
    let input: Input = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(input.schema, "cec-dpos-b06-f1-selected-caller-v1");
    assert!(matches!(
        input.phase.as_str(),
        "prepare" | "prove" | "submit" | "query" | "continue-submit"
    ));
    assert!(
        !input.output_name.is_empty()
            && input
                .output_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    );
    // Executables are immutable selected public artifacts, distinct from
    // owner-private carrier/custody files. They may have read/execute bits.
    let mut executable = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&input.helper)
        .unwrap();
    let metadata = executable.metadata().unwrap();
    assert!(
        metadata.is_file() && metadata.mode() & 0o022 == 0 && metadata.len() <= 512 * 1024 * 1024
    );
    let mut executable_bytes = Vec::new();
    use std::io::Read;
    executable.read_to_end(&mut executable_bytes).unwrap();
    assert_eq!(
        Sha256::digest(&executable_bytes).as_slice(),
        input.helper_sha256
    );
    let native = root.join("native");
    let profile = NamProfileFiles::load(&native.join("profile")).unwrap();
    assert!(
        input.authorization.path == native.join("pndr-local-authorization.json")
            || input.authorization.path == native.join("pndr-local-authorization-verifier-02.json")
    );
    let authorization = checked_file(&input.authorization.path, 262144);
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&authorization)),
        input.authorization.sha256
    );
    assert_eq!(
        input.runtime_config["release"]["authorization"]["path"],
        serde_json::json!(input.authorization.path)
    );
    assert_eq!(
        input.runtime_config["release"]["authorization"]["sha256_hex"],
        hex::encode(input.authorization.sha256)
    );
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_b06_local_with_cancel(
            &input.helper,
            &native.join("engine-genesis.json"),
            input.engine_sha256,
            input.config_hash,
            profile.artifacts(),
            profile.trust(),
            &authorization,
            Arc::new(AtomicBool::new(false)),
            end,
        )
        .unwrap(),
    );
    assert!(genesis.ledger().descriptor().dpos_authority_continuity());
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: &input.helper,
        engine_genesis: &native.join("engine-genesis.json"),
        history_blocks: &native.join("public/blocks"),
        original_height: 1,
        archive_worker: ArchiveWorkerPin {
            path: input.archive.path,
            sha256: input.archive.sha256,
        },
    };
    let account = AccountBinding {
        context: AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: input.backend_id,
            version: 1,
            genesis: genesis.ledger().genesis_hash(),
            configuration: input.config_hash,
            profile: genesis.ledger().context().profile,
        },
    };
    let request = CreateWallet {
        command_id: input.setup_command_id,
        directory: PathBuf::from(binding::OWNER_ROOT),
        transport: TransportMode::Off,
    };
    let secret = Zeroizing::new(checked_file(Path::new("/inputs/f1-password"), 32));
    assert_eq!(secret.len(), 32);
    if input.phase == "prepare" {
        let before = account_bytes(&root.join("vault"));
        let mut crossed = input.backend_id;
        crossed[0] ^= 1;
        let wrong = AccountBinding {
            context: AccountContext::from_setup(&env),
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: crossed,
                version: 1,
                genesis: env.genesis.ledger().genesis_hash(),
                configuration: input.config_hash,
                profile: env.genesis.ledger().context().profile,
            },
        };
        assert!(matches!(
            NativeWallet::begin_open(&root.join("vault"), input.vault_id)
                .unwrap()
                .open(
                    Credential::Password {
                        slot: [0xb6; 16],
                        password: &secret
                    },
                    &wrong,
                    &request,
                    &env
                ),
            Err(cec_wallet::WalletError::Network)
        ));
        assert!(
            before == account_bytes(&root.join("vault")),
            "wrong account changed original protected custody"
        );
    }
    let started = Instant::now();
    let (mut wallet, session) = NativeWallet::begin_open(&root.join("vault"), input.vault_id)
        .unwrap()
        .open(
            Credential::Password {
                slot: [0xb6; 16],
                password: &secret,
            },
            &account,
            &request,
            &env,
        )
        .unwrap();
    eprintln!(
        "B06_F1_PHASE wallet_open_ms={}",
        started.elapsed().as_millis()
    );
    let runtime_value = input.runtime_config;
    let runtime: OwnerRuntimeConfig = serde_json::from_value(runtime_value.clone()).unwrap();
    let socket = runtime.socket.clone();
    let guard_mode = match input.guard_mode.as_str() {
        "create" => GuardMode::Create,
        "open" => GuardMode::Open,
        _ => panic!("exact retained continuity mode required"),
    };
    let trust = NativeTrustInput::new(
        input.pin_sha256,
        "B06-F1 independent selected producer transcript".to_owned(),
        input.pin,
        input.helper.clone(),
        env.engine_genesis.to_owned(),
        env.history_blocks.to_owned(),
        root.join("host-continuity"),
        guard_mode,
    )
    .unwrap();
    let started = Instant::now();
    wallet
        .provision_chain_trust(&session, genesis, &trust, end)
        .unwrap();
    let observation =
        serde_json::to_value(wallet.current_chain_observation(&session).unwrap()).unwrap();
    assert_eq!(observation["state_height"], runtime.history_target.unwrap());
    eprintln!(
        "B06_F1_PHASE trust_bootstrap_ms={}",
        started.elapsed().as_millis()
    );
    if input.phase == "prepare" {
        // Each changed fact reaches the actual normal Start boundary. Startup
        // checks selected paths/context/permit/worker pins and LocalSelection
        // BEFORE reopening financial state or constructing the actor/socket.
        let before = account_bytes(&request.directory);
        no_actor_sockets(&socket);
        for case in [
            "missing-selection",
            "wrong-context",
            "nonlocal-api",
            "crossed-worker",
        ] {
            let mut crossed = runtime_value.clone();
            match case {
                "missing-selection" => {
                    crossed["release"]["authorization"]["path"] =
                        serde_json::json!(root.join("native/missing-local-selection.json"))
                }
                "wrong-context" => {
                    crossed["expected"]["network_hex"] = serde_json::json!("00".repeat(32))
                }
                "nonlocal-api" => {
                    crossed["release"]["api_address"] = serde_json::json!("192.0.2.1:29300")
                }
                "crossed-worker" => {
                    crossed["services"]["archive_worker"] =
                        crossed["contact_history_worker"].clone()
                }
                _ => unreachable!(),
            }
            let config: OwnerRuntimeConfig = serde_json::from_value(crossed).unwrap();
            assert!(
                wallet.start(&session, config, end).is_err(),
                "selected actual Start admitted invalid boundary {case}"
            );
            no_actor_sockets(&socket);
            assert!(
                before == account_bytes(&request.directory),
                "refused actual Start changed original durable account at {case}"
            );
        }
        eprintln!(
            "B06_F1_ADMISSION_REFUSALS_PASS wrong_account=true missing_selection=true wrong_context=true nonlocal_api=true crossed_worker=true durable_account_unchanged=true"
        );
    }
    let started = Instant::now();
    wallet.start(&session, runtime, end).unwrap();
    eprintln!(
        "B06_F1_PHASE runtime_start_ms={}",
        started.elapsed().as_millis()
    );
    let client = wallet
        .runtime_client(&session, &socket, &request.directory.join("runtime-client"))
        .unwrap();
    let started = Instant::now();
    let response = if input.phase == "query" {
        assert!(input.command.is_none());
        let original = client
            .load(
                input
                    .original_request_id
                    .as_deref()
                    .expect("same original retained request"),
            )
            .unwrap();
        client.query_original(&original).unwrap()
    } else if input.phase == "continue-submit" {
        assert_eq!(input.guard_mode, "open");
        let selected = input.command.as_ref().unwrap();
        let plan = selected["plan"].as_str().unwrap();
        let transaction = selected["transaction"].as_str().unwrap();
        let candidate = selected["candidate_sha256"].as_str().unwrap();
        let correction = selected["correction_id"].as_str().unwrap();
        for hash in [plan, transaction, candidate, correction] {
            cec_api::id(hash).unwrap();
        }
        let original = client
            .load(input.original_request_id.as_deref().unwrap())
            .unwrap();
        let request_path = client.request_file(&original).unwrap();
        let receipt_path = client.receipt_file(&original).unwrap();
        let original_ticket = (
            fs::read(&request_path).unwrap(),
            fs::read(&receipt_path).unwrap(),
        );
        let before = client.query_original(&original).unwrap();
        assert!(matches!(before.status, ResponseStatus::Observed));
        let before = before.staking.unwrap();
        assert_eq!(before["plan"], plan);
        assert_eq!(before["transaction"], transaction);
        assert_eq!(before["candidate_sha256"], candidate);
        assert_eq!(
            before["submission_reply"]["submission"]["status"],
            "UNKNOWN"
        );
        assert!(before["submission_continuation"].is_null());
        let original_unknown = before["submission_reply"].clone();
        let command = client
            .original_staking_submission_continuation_command(
                &original,
                correction,
                plan,
                transaction,
                candidate,
            )
            .unwrap();
        let preview = wallet.preview_command(&session, &command).unwrap();
        let approval = wallet.approve(&session, &preview).unwrap();
        // Real API readiness and exact original status immediately precede the
        // one-shot marker. These read responses grant no send authority.
        let address = "127.0.0.1:29300".parse().unwrap();
        let health = loop {
            assert!(
                Instant::now() < end,
                "actual Node readiness exceeded parent"
            );
            let health = cec_api::http::post_blocking(
                address,
                &cec_api::Request::GetHealth,
                65536,
                Duration::from_secs(2),
            )
            .unwrap()
            .into_result()
            .unwrap();
            if health["ready"] == true
                && health["financial"]["ready"] == true
                && health["signing_halted"] == false
            {
                break health;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(health["ready"], true);
        assert_eq!(health["financial"]["ready"], true);
        assert_eq!(health["signing_halted"], false);
        assert_eq!(health["readiness_source"], "b06-independent-signed-history");
        assert_eq!(health["height"], observation["state_height"]);
        assert_eq!(health["state_hash_hex"], observation["state_hash"]);
        assert_eq!(health["config_hash_hex"], hex::encode(input.config_hash));
        assert_eq!(
            health["profile_id_hex"],
            runtime_value["expected"]["profile_hex"]
        );
        let status = cec_api::http::post_blocking(
            address,
            &cec_api::Request::GetPaymentStatus {
                tx_id_hex: transaction.into(),
            },
            65536,
            Duration::from_secs(2),
        )
        .unwrap()
        .into_result()
        .unwrap();
        assert_eq!(status["tx_id_hex"], transaction);
        assert_eq!(status["status"], "UNKNOWN");
        assert!(
            status["receipt_b64"].is_null()
                && status["checkpoint_height"].is_null()
                && status["last_error"].is_null()
        );
        let mut result = OperatorResult::before_delivery(&client, &original).unwrap();
        let output = client
            .reserve_output(
                &request
                    .directory
                    .join("saved")
                    .join(format!("{}.cec", input.output_name)),
                &result,
            )
            .unwrap();
        result.response = client
            .continue_original_staking_submission_authorized(
                &original,
                correction,
                plan,
                transaction,
                candidate,
                &approval,
            )
            .unwrap();
        assert!(matches!(
            result.response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Unknown
        ));
        output.finish(&result).unwrap();
        let response = loop {
            assert!(
                Instant::now() < end,
                "exact original continuation remains unresolved"
            );
            let observed = client.query_original(&original).unwrap();
            if observed.status == ResponseStatus::Observed {
                if let Some(data) = &observed.staking {
                    assert_eq!(data["plan"], plan);
                    assert_eq!(data["transaction"], transaction);
                    assert_eq!(data["candidate_sha256"], candidate);
                    assert_eq!(data["submission_reply"], original_unknown);
                    let continuation = &data["submission_continuation"];
                    if !continuation.is_null() {
                        assert_eq!(continuation["binding"]["correction_id"], correction);
                        assert_eq!(
                            continuation["binding"]["original_request_sha256"],
                            original.request_sha256_hex()
                        );
                        if !continuation["result"].is_null() {
                            let result = &continuation["result"];
                            assert_eq!(result["plan"], plan);
                            assert_eq!(result["transaction"], transaction);
                            assert_eq!(result["candidate_sha256"], candidate);
                            break observed;
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        // Keep this SAME normal SystemClock actor in the original observation
        // stage. The real proxy already accepted and retained a real receipt;
        // the 30-second HTTP uncertainty remains unchanged. Expiry is observed
        // here, before lifecycle Lock, never through a later reopened wallet.
        let actual = cec_api::http::post_blocking(
            address,
            &cec_api::Request::GetPaymentStatus {
                tx_id_hex: transaction.into(),
            },
            65536,
            Duration::from_secs(2),
        )
        .unwrap()
        .into_result()
        .unwrap();
        assert_eq!(actual["tx_id_hex"], transaction);
        assert!(matches!(
            actual["status"].as_str(),
            Some("FINAL_NOT_YET_SPENDABLE" | "PENDING_UNKNOWN" | "CHECKPOINTED")
        ));
        assert!(
            actual["receipt_b64"]
                .as_str()
                .is_some_and(|v| cec_api::decode(v, 64 * 1024).is_ok_and(|b| !b.is_empty()))
        );
        let expires = observation["expires_at"]["seconds"].as_i64().unwrap();
        while std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            < expires as u64
        {
            assert!(
                Instant::now() < end,
                "same-actor expiry observation exceeded parent cutoff"
            );
            let observed = client.query_original(&original).unwrap();
            if observed.status == ResponseStatus::Observed {
                let retained = observed.staking.unwrap();
                assert_eq!(retained["submission_reply"], original_unknown);
                assert_eq!(
                    retained["submission_continuation"]["binding"],
                    response.staking.as_ref().unwrap()["submission_continuation"]["binding"]
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(matches!(
            wallet.current_chain_observation(&session),
            Err(
                cec_wallet::native_chain_trust::NativeTrustError::Verification(
                    cec_abci::client_trust::ClientTrustError::Expired
                )
            )
        ));
        let response = client.query_original(&original).unwrap();
        assert!(matches!(response.status, ResponseStatus::Observed));
        let retained = response.staking.as_ref().unwrap();
        assert_eq!(retained["plan"], plan);
        assert_eq!(retained["transaction"], transaction);
        assert_eq!(retained["candidate_sha256"], candidate);
        assert_eq!(retained["audited"], true);
        assert_eq!(retained["proof_started"], true);
        assert!(retained["confirmed"].is_null());
        assert_eq!(retained["submission_reply"], original_unknown);
        assert!(!retained["submission_continuation"].is_null());
        assert_eq!(
            retained["submission_continuation"]["result"]["submission"]["status"],
            "UNKNOWN"
        );
        eprintln!(
            "B06_F1_POST_EFFECT_EXPIRY_PASS boundary=same_live_original_observation real_clock=true durable_node_receipt=true intended_expired=true http_timeout_unchanged=true"
        );
        assert_eq!(
            (
                fs::read(&request_path).unwrap(),
                fs::read(&receipt_path).unwrap()
            ),
            original_ticket
        );
        let mut terminal = OperatorResult::before_delivery(&client, &original).unwrap();
        terminal.response = response.clone();
        let output = client
            .reserve_output(
                &request
                    .directory
                    .join("saved")
                    .join(format!("{}-observation.cec", input.output_name)),
                &terminal,
            )
            .unwrap();
        output.finish(&terminal).unwrap();
        response
    } else {
        assert!(input.original_request_id.is_none());
        let operation: cec_wallet::dpos_owner::Command =
            serde_json::from_value(input.command.unwrap()).unwrap();
        assert!(match (&*input.phase, &operation) {
            ("prepare", cec_wallet::dpos_owner::Command::Adopt { fee: 0, .. }) => true,
            ("prove", cec_wallet::dpos_owner::Command::Prove { .. }) => true,
            ("submit", cec_wallet::dpos_owner::Command::Submit { .. }) => true,
            _ => false,
        });
        let selected_plan = match &operation {
            cec_wallet::dpos_owner::Command::Prove { plan }
            | cec_wallet::dpos_owner::Command::Submit { plan } => Some(plan.clone()),
            _ => None,
        };
        let command = TypedRuntimeCommand::Staking { operation };
        let original = client.retain(command.clone()).unwrap();
        if input.phase == "prove" {
            let retained = client.query_original(&original).unwrap();
            assert!(matches!(retained.status, ResponseStatus::Observed));
        }
        let preview = wallet.preview_command(&session, &command).unwrap();
        let approval = wallet.approve(&session, &preview).unwrap();
        let mut result = OperatorResult::before_delivery(&client, &original).unwrap();
        let output = client
            .reserve_output(
                &request
                    .directory
                    .join("saved")
                    .join(format!("{}.cec", input.output_name)),
                &result,
            )
            .unwrap();
        result.response = client
            .deliver_once_authorized(&original, &approval)
            .unwrap();
        let first = result.response.clone();
        output.finish(&result).unwrap();
        assert!(
            matches!(
                first.status,
                ResponseStatus::Observed | ResponseStatus::Accepted | ResponseStatus::Unknown
            ),
            "actor refused original request"
        );
        let response = loop {
            assert!(
                Instant::now() < end,
                "original phase remains unresolved at parent deadline"
            );
            // These are DATA reads of the SAME retained command. No second
            // prepare, proof dispatch, publication or Submit is issued.
            let observed = client.query_original(&original).unwrap();
            if observed.status == ResponseStatus::Observed {
                if let Some(data) = &observed.staking {
                    if input.phase == "prepare" {
                        if data["retained"] == true
                            && data["audited"] == true
                            && data["fee"] == 0
                            && data["plan"]
                                .as_str()
                                .is_some_and(|p| cec_api::id(p).is_ok())
                        {
                            break observed;
                        }
                    } else if data["schema"] == "cec-dpos-retained-plan-v2"
                        && data["audited"] == true
                        && data["plan"].as_str() == selected_plan.as_deref()
                    {
                        if data["proof_started"] == true
                            && data["transaction"]
                                .as_str()
                                .is_some_and(|tx| cec_api::id(tx).is_ok())
                            && data["candidate_sha256"]
                                .as_str()
                                .is_some_and(|hash| cec_api::id(hash).is_ok())
                        {
                            if input.phase == "prove" {
                                break observed;
                            }
                            let status = data["submission_reply"]["submission"]["status"].as_str();
                            if matches!(status, Some("PENDING_UNKNOWN" | "CHECKPOINTED"))
                                || (matches!(status, Some("UNKNOWN" | "DEFERRED"))
                                    && data["submission_reply"]["submission"]["observation"]
                                        .as_str()
                                        .is_some_and(|v| v != "SUBMIT_INTENT_RETAINED"))
                            {
                                break observed;
                            }
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut terminal = OperatorResult::before_delivery(&client, &original).unwrap();
        terminal.response = response.clone();
        let output = client
            .reserve_output(
                &request
                    .directory
                    .join("saved")
                    .join(format!("{}-observation.cec", input.output_name)),
                &terminal,
            )
            .unwrap();
        output.finish(&terminal).unwrap();
        response
    };
    let elapsed = started.elapsed().as_millis();
    assert!(
        matches!(response.status, ResponseStatus::Observed),
        "genuine actor did not observe original durable phase"
    );
    assert!(response.staking.as_ref().is_some_and(Value::is_object));
    // Private response bytes remain in the protected RuntimeClient result. This
    // marker distinguishes local acceptance from scripted/native inclusion.
    eprintln!(
        "B06_F1_PHASE operation={} elapsed_ms={} durable_original_observed=true native_consensus=false",
        input.phase, elapsed
    );
    let report = if input.phase == "submit" || input.phase == "continue-submit" {
        let report = wallet
            .lock()
            .unwrap()
            .expect("actual managed actor stopped");
        assert!(matches!(
            wallet.current_chain_observation(&session),
            Err(cec_wallet::native_chain_trust::NativeTrustError::Session)
        ));
        assert!(
            wallet
                .runtime_client(&session, &socket, &request.directory.join("runtime-client"))
                .is_err()
        );
        assert!(wallet.close().unwrap().is_none());
        eprintln!(
            "B06_F1_FINANCIAL_LIFECYCLE_PASS revoked_session=true original_result_retained=true"
        );
        report
    } else {
        wallet
            .close()
            .unwrap()
            .expect("actual managed actor stopped")
    };
    assert!(report.terminal_error.is_none());
    if input.phase == "continue-submit" {
        assert_eq!(report.proof_jobs_started, 0);
        assert_eq!(report.network_jobs_started, 1);
    }
    println!(
        "B06_F1_NORMAL_CALLER_PASS phase={} real_clock=true normal_library=true",
        input.phase
    );
}
