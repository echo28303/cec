//! Ordinary linked B04 caller. No wallet source inclusion, fake clock or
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
#[path = "support/dpos_b04_recovery.rs"]
mod recovery;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: [u8; 32],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KitExpected {
    owner: [u8; 32],
    network: [u8; 32],
    config: [u8; 32],
    profile: [u8; 32],
    genesis: [u8; 32],
    association: [u8; 32],
}
impl KitExpected {
    fn checked(&self) -> cec_wallet::pndr_recovery_kit::ExpectedKitAccount {
        cec_wallet::pndr_recovery_kit::ExpectedKitAccount {
            owner: self.owner,
            network: self.network,
            config: self.config,
            profile: self.profile,
            genesis: self.genesis,
            association: self.association,
        }
    }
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
    coordinator: Pin,
    kit_expected: Option<KitExpected>,
    authorization: Pin,
    helper: PathBuf,
    helper_sha256: [u8; 32],
    pin: PathBuf,
    pin_sha256: [u8; 32],
    guard_mode: String,
    // Exact current configuration is native-selected, never supplied by an IPC
    // request or the downloaded pin/history carrier.
    runtime_config: Value,
    role: String,
    phase: String,
    completion: Completion,
    command: Option<TypedRuntimeCommand>,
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
#[allow(dead_code)]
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
#[allow(dead_code)]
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
    let limit: u64 = std::env::var("CEC_B04_ACTION_DEADLINE_NS")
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
    assert!(limit > now && limit - now <= 1_020_000_000_000);
    Instant::now() + Duration::from_nanos(limit - now)
}
#[derive(Deserialize, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Completion {
    Observed,
    StakingPreparation,
    StakingProof {
        plan: String,
    },
    StakingSubmission {
        plan: String,
    },
    StakingConfirmation {
        plan: String,
    },
    ContactSubmitted {
        receipt_path: PathBuf,
    },
    ContactFinal,
    ContactPayment {
        result: String,
    },
    DiscoveryPayment {
        transaction: String,
        root: String,
        amount: u64,
        limit: u16,
    },
}
fn complete(want: &Completion, response: &cec_wallet::runtime_ipc::RuntimeResponse) -> bool {
    if response.status != ResponseStatus::Observed {
        return false;
    }
    match want {
        Completion::ContactSubmitted { receipt_path } => {
            if !receipt_path.exists() {
                false
            } else {
                assert!(receipt_path.starts_with(
                    Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT).join("native")
                ));
                let Ok(receipt) = serde_json::from_slice::<Value>(&checked_file(
                    receipt_path,
                    2 * cec_nam::operation::MAX_CANDIDATE + 131072,
                )) else {
                    return false;
                };
                matches!(response.contact_payment.as_ref(),Some(cec_wallet::pndr_api::Response::Operation{operation}) if operation.transaction_id_hex.is_some() && operation.initial_protection==cec_wallet::pndr_api::InitialProtection::Established && receipt["tx_id_hex"].as_str()==operation.transaction_id_hex.as_deref())
            }
        }
        Completion::ContactFinal => {
            matches!(response.contact_payment.as_ref(),Some(cec_wallet::pndr_api::Response::Operation{operation}) if operation.financial==cec_wallet::pndr_api::FinancialState::VerifiedFinal)
        }
        Completion::ContactPayment { result } => response
            .contact_payment
            .as_ref()
            .is_some_and(|p| serde_json::to_value(p).unwrap()["result"] == *result),
        Completion::Observed => true,
        Completion::DiscoveryPayment { .. } => {
            panic!("exact original Discover requires its owning Activity read")
        }
        Completion::StakingPreparation => response.staking.as_ref().is_some_and(|data| {
            data["retained"] == true
                && data["audited"] == true
                && data["plan"]
                    .as_str()
                    .is_some_and(|p| cec_api::id(p).is_ok())
        }),
        Completion::StakingProof { plan } => response.staking.as_ref().is_some_and(|data| {
            data["plan"] == *plan
                && data["audited"] == true
                && data["proof_started"] == true
                && data["transaction"]
                    .as_str()
                    .is_some_and(|p| cec_api::id(p).is_ok())
        }),
        Completion::StakingSubmission { plan } => response.staking.as_ref().is_some_and(|data| {
            data["plan"] == *plan
                && data["submission_reply"]["submission"]["status"]
                    .as_str()
                    .is_some_and(|s| matches!(s, "UNKNOWN" | "PENDING_UNKNOWN" | "CHECKPOINTED"))
        }),
        Completion::StakingConfirmation { plan } => response.staking.as_ref().is_some_and(|data| {
            data["plan"] == *plan && (data["completed"] == true || data["confirmed"].is_array())
        }),
    }
}
#[test]
#[ignore = "exact B04 controller; real protected account, independent recent pin and local services required"]
fn selected_real_clock_financial_phase() {
    use cec_core::pndr_dpos_b04_binding as binding;
    let root = Path::new(binding::RUN_ROOT);
    assert_eq!(std::env::var("CEC_B04_ISOLATED").as_deref(), Ok("1"));
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    let end = deadline();
    let _parent_deadline = cec_abci::pndr_transport::request_deadline_scope(end);
    let bytes = checked_file(Path::new("/inputs/b04-caller.json"), 262144);
    let expected = hex::decode(std::env::var("CEC_B04_CALLER_SHA256").unwrap()).unwrap();
    assert_eq!(Sha256::digest(&bytes).as_slice(), expected.as_slice());
    let input: Input = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(input.schema, "cec-dpos-b04-selected-caller-v1");
    assert!(matches!(input.phase.as_str(), "execute" | "query"));
    assert!(
        !input.output_name.is_empty()
            && input
                .output_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    );
    let (vault_root, account_root, continuity) = match input.role.as_str() {
        "alice" => (
            root.join("vault"),
            PathBuf::from(binding::OWNER_ROOT),
            root.join("host-continuity"),
        ),
        "bob" => (
            root.join("recipient"),
            PathBuf::from(binding::RECIPIENT_ROOT),
            root.join("recipient-continuity"),
        ),
        // Recovered Start needs its explicit native preview/consent path. The
        // separate saved-package support caller owns that lifecycle.
        _ => panic!("exact original or independent recipient role required"),
    };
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
        input.authorization.path.as_os_str()
            == native.join("pndr-local-authorization.json").as_os_str()
            || input.authorization.path.as_os_str()
                == native
                    .join("pndr-local-authorization-current-01.json")
                    .as_os_str()
            || input.authorization.path.as_os_str()
                == native
                    .join("pndr-local-authorization-current-02.json")
                    .as_os_str()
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
        ApplicationGenesis::load_dpos_b04_local_with_cancel(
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
            path: input.archive.path.clone(),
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
        directory: PathBuf::from(account_root),
        transport: TransportMode::Off,
    };
    let secret = Zeroizing::new(checked_file(Path::new("/inputs/b04-password"), 32));
    assert_eq!(secret.len(), 32);
    let started = Instant::now();
    let (mut wallet, session) = NativeWallet::begin_open(&vault_root, input.vault_id)
        .unwrap()
        .open(
            Credential::Password {
                slot: [0xb4; 16],
                password: &secret,
            },
            &account,
            &request,
            &env,
        )
        .unwrap();
    eprintln!("B04_PHASE wallet_open_ms={}", started.elapsed().as_millis());
    // Tail invocations own providers only. Bob starts only his independently
    // checked original coordinator from his own authenticated native custody;
    // this neither restores an owner nor publishes a FENCE or payment.
    let bob_coordinator =
        if input.role == "bob" && root.join("native/provider-services.plan").exists() {
            let expected = input
                .kit_expected
                .as_ref()
                .expect("native-selected Bob account expectation")
                .checked();
            assert_eq!(expected.network, account.context.network);
            assert_eq!(expected.config, account.context.configuration);
            assert_eq!(expected.profile, account.context.profile);
            assert_eq!(expected.genesis, account.context.genesis);
            assert!(expected.owner != [0; 32] && expected.association != [0; 32]);
            let invocation = std::env::var("CEC_B04_INVOCATION").unwrap();
            assert!(invocation.len() == 4 && invocation.bytes().all(|b| b.is_ascii_digit()));
            // Coordinator captures are per invocation; command/output identity
            // stays bound to the original input and retained requests.
            let coordinator_label = format!("{}-{invocation}", input.output_name);
            Some(recovery::SavedCoordinator::start_bob(
                &wallet,
                &session,
                [0xb4; 16],
                &secret,
                &account,
                &request,
                &env,
                &expected,
                ArchiveWorkerPin {
                    path: input.coordinator.path.clone(),
                    sha256: input.coordinator.sha256,
                },
                &coordinator_label,
                end,
            ))
        } else {
            None
        };

    let runtime_value = input.runtime_config;
    let runtime: OwnerRuntimeConfig = serde_json::from_value(runtime_value.clone()).unwrap();
    let selected_target = runtime
        .history_target
        .expect("independent pinned runtime target");
    let socket = runtime.socket.clone();
    let guard_mode = match input.guard_mode.as_str() {
        "create" => GuardMode::Create,
        "open" => GuardMode::Open,
        _ => panic!("exact retained continuity mode required"),
    };
    let trust = NativeTrustInput::new(
        input.pin_sha256,
        "B04 independent selected producer transcript".to_owned(),
        input.pin,
        input.helper.clone(),
        env.engine_genesis.to_owned(),
        env.history_blocks.to_owned(),
        continuity,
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
        "B04_PHASE trust_bootstrap_ms={}",
        started.elapsed().as_millis()
    );
    let started = Instant::now();
    eprintln!("B04_PHASE stage=START phase=BEGIN");
    wallet.start(&session, runtime, end).unwrap();
    eprintln!(
        "B04_PHASE stage=START phase=COMPLETE elapsed_ms={}",
        started.elapsed().as_millis()
    );
    let client = wallet
        .runtime_client(&session, &socket, &request.directory.join("runtime-client"))
        .unwrap();
    let original = if input.phase == "query" {
        assert!(input.command.is_none());
        client
            .load(
                input
                    .original_request_id
                    .as_deref()
                    .expect("exact original request"),
            )
            .unwrap()
    } else {
        assert!(input.original_request_id.is_none());
        client.retain(input.command.clone().unwrap()).unwrap()
    };
    let mut result = OperatorResult::before_delivery(&client, &original).unwrap();
    let original_output = request
        .directory
        .join("saved")
        .join(format!("{}.cec", input.output_name));
    let capture_label = if input.phase == "query" {
        let invocation = std::env::var("CEC_B04_INVOCATION").unwrap();
        assert!(invocation.len() == 4 && invocation.bytes().all(|b| b.is_ascii_digit()));
        format!("{}-query-{invocation}", input.output_name)
    } else {
        input.output_name.clone()
    };
    // The parent authenticated the original OperatorResult and independently
    // selected its request ID. client.load authenticates that RuntimeRecord.
    // These ciphertext checks only preserve original files; they do not decrypt
    // the output or turn its initial reply into current completion authority.
    let preserved = (input.phase == "query").then(|| {
        [
            original_output.clone(),
            client.request_file(&original).unwrap(),
            client.receipt_file(&original).unwrap(),
        ]
        .map(|path| {
            let bytes = checked_file(&path, 256 * 1024);
            assert!(!bytes.is_empty());
            (path, bytes)
        })
    });
    let output = (input.phase == "execute")
        .then(|| client.reserve_output(&original_output, &result).unwrap());
    let command_started = Instant::now();
    eprintln!("B04_PHASE stage=COMMAND phase=BEGIN");
    if input.phase == "execute" {
        result.response = if recovery::selected_read(original.command()) {
            // The managed client applies the production read gate. This does
            // not mint consent or authorize any nested preparation effect.
            client.deliver_once(&original).unwrap()
        } else {
            let preview = wallet
                .preview_command(&session, original.command())
                .unwrap();
            let approval = wallet.approve(&session, &preview).unwrap();
            client
                .deliver_once_authorized(&original, &approval)
                .unwrap()
        };
    } else if !recovery::has_selected_observation(original.command()) {
        result.response = client.query_original(&original).unwrap();
    }
    if let Some(output) = output {
        output.finish(&result).unwrap();
    }
    eprintln!(
        "B04_PHASE stage=COMMAND phase=COMPLETE elapsed_ms={}",
        command_started.elapsed().as_millis()
    );
    let observation_started = Instant::now();
    eprintln!("B04_PHASE stage=OBSERVATION phase=BEGIN");
    let selected_observed = recovery::observe_selected_original(
        &client,
        &original,
        &request.directory,
        &capture_label,
        &serde_json::to_value(&input.completion).unwrap(),
        selected_target,
        (input.phase == "execute").then_some(&result.response),
        end,
    );
    let separate_observation = selected_observed.is_some();
    if let Some(observed) = selected_observed {
        result = observed;
    }
    // Keep the historical original-ID query contract for effect commands.
    if !separate_observation {
        result.response = client.query_original(&original).unwrap();
    }
    loop {
        assert!(
            Instant::now() < end,
            "original request unresolved; retained original identity forbids implicit redelivery"
        );
        assert!(
            !matches!(result.response.status, ResponseStatus::Refused),
            "actual owner refused command"
        );
        if separate_observation || complete(&input.completion, &result.response) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        result.response = client.query_original(&original).unwrap();
    }
    if let Some(preserved) = preserved {
        for (path, before) in preserved {
            assert_eq!(
                checked_file(&path, 256 * 1024),
                before,
                "query changed an original protected record"
            );
        }
    }
    let output = client
        .reserve_output(
            &request
                .directory
                .join("saved")
                .join(format!("{}-observation.cec", input.output_name)),
            &result,
        )
        .unwrap();
    output.finish(&result).unwrap();
    drop(client);
    eprintln!(
        "B04_PHASE stage=OBSERVATION phase=COMPLETE elapsed_ms={}",
        observation_started.elapsed().as_millis()
    );
    let close_started = Instant::now();
    eprintln!("B04_PHASE stage=CLOSE phase=BEGIN");
    let report = wallet.close().unwrap().expect("managed actor closed");
    eprintln!(
        "B04_PHASE stage=CLOSE phase=COMPLETE elapsed_ms={}",
        close_started.elapsed().as_millis()
    );
    assert!(report.terminal_error.is_none());
    if let Some(coordinator) = bob_coordinator {
        coordinator.close();
    }
    println!(
        "B04_NORMAL_CALLER_PASS role={} real_clock=true elapsed_ms={}",
        input.role,
        started.elapsed().as_millis()
    );
}
