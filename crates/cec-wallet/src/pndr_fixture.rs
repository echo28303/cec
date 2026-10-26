//! S12h producer-only adapter to the actual native wallet/runtime interfaces.
//! This worker never creates a network, fabricates rows, or constructs replay
//! authority. Its source paths and private projections are not restorer inputs.
use crate::{
    Id, WalletError,
    cli::Config,
    runtime_actor::{Apply, Backend, DeferReason, Pool, WorkJob, WorkerResult},
    runtime_backend::{
        NativeNetworkJob, NativeNetworkResult, RuntimeBackend, RuntimeBackendConfig,
    },
    runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
    runtime_history::{self, HistoryConfig},
    runtime_ipc::{
        CommandProgress, ResponseStatus, RuntimeRequest, SyncPhase, TypedRuntimeCommand,
    },
    wallet_store::{
        IntentState, WalletStore,
        pndr_recovery::{self, Original},
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context, OpenedJointHead},
    observer::VerifiedReplay,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const PRIVATE_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S12h/attempt-01";
type Result<T> = std::result::Result<T, WalletError>;
fn need(value: bool, error: WalletError) -> Result<()> {
    if value { Ok(()) } else { Err(error) }
}
fn alive(deadline: Instant) -> Result<()> {
    need(Instant::now() < deadline, WalletError::Limit)
}
fn actor<T>(value: std::result::Result<T, crate::runtime_actor::ActorError>) -> Result<T> {
    value.map_err(|_| WalletError::RecoveryGuarded)
}
fn inside(path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path.starts_with(PRIVATE_ROOT)
            && path.components().all(|p| {
                matches!(
                    p,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            }),
        WalletError::Permissions,
    )
}
fn directory(path: &Path) -> Result<()> {
    inside(path)?;
    let m = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
    need(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o700,
        WalletError::Permissions,
    )?;
    for p in path.ancestors() {
        need(
            !fs::symlink_metadata(p)
                .map_err(|_| WalletError::Io)?
                .file_type()
                .is_symlink(),
            WalletError::Permissions,
        )?;
    }
    Ok(())
}
fn read_private(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    inside(path)?;
    directory(path.parent().ok_or(WalletError::Permissions)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let m = file.metadata().map_err(|_| WalletError::Io)?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.nlink() == 1
            && matches!(m.mode() & 0o7777, 0o600 | 0o400)
            && m.len() <= cap as u64,
        WalletError::Permissions,
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(cap as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| WalletError::Io)?;
    need(raw.len() <= cap, WalletError::Limit)?;
    Ok(raw)
}
fn absent(path: &Path) -> Result<()> {
    inside(path)?;
    directory(path.parent().ok_or(WalletError::Permissions)?)?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(WalletError::Artifact),
    }
}
fn write_private(path: &Path, raw: &[u8]) -> Result<()> {
    absent(path)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    file.write_all(raw).map_err(|_| WalletError::Io)?;
    file.sync_all().map_err(|_| WalletError::Io)?;
    File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|p| p.sync_all())
        .map_err(|_| WalletError::Io)
}
fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let raw = Zeroizing::new(serde_json::to_vec(value).map_err(|_| WalletError::Artifact)?);
    write_private(path, &raw)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    configuration: PathBuf,
    deadline_seconds: u64,
    expected_fee: u64,
    action: Role,
}
#[derive(Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
enum Role {
    EnrollCurrent {
        height: u64,
        socket: PathBuf,
        original_out: PathBuf,
        owner_seed_out: PathBuf,
    },
    Receive {
        command_id: String,
        address_out: PathBuf,
    },
    Stage {
        command_id: String,
        address: String,
        amount: u64,
        state: Stage,
        original: PathBuf,
        descriptor_out: PathBuf,
        archive_out: PathBuf,
        evidence_out: PathBuf,
        outbox_out: Option<PathBuf>,
    },
    SyncAudit {
        minimum_height: u64,
        included_transactions: Vec<Id>,
        recipient_transaction: Option<Id>,
        evidence_out: PathBuf,
    },
    Capture {
        original: PathBuf,
        descriptor_out: PathBuf,
        archive_out: PathBuf,
    },
    VerifyAccounting {
        oracles: Vec<Oracle>,
        height: Option<u64>,
        baseline: Option<PathBuf>,
        committed_transactions: Vec<Id>,
        forbidden_transactions: Vec<Id>,
        evidence_out: PathBuf,
    },
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Unproved,
    SignedUnreleased,
    SubmittedDiscard,
}
fn validate_plan(plan: &Plan) -> Result<()> {
    need(
        plan.schema == "cec-pndr-s12h-native-fixture-plan-v1"
            && (30..=2700).contains(&plan.deadline_seconds)
            && plan.expected_fee > 0,
        WalletError::Artifact,
    )?;
    inside(&plan.configuration)?;
    let mut outputs: Vec<&Path> = Vec::new();
    let mut inputs: Vec<&Path> = vec![&plan.configuration];
    let local_id = |id: &str| {
        need(
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            WalletError::Artifact,
        )
    };
    match &plan.action {
        Role::EnrollCurrent {
            height,
            socket,
            original_out,
            owner_seed_out,
        } => {
            need(*height <= i64::MAX as u64, WalletError::Limit)?;
            need(
                socket.as_os_str().as_bytes().len() <= 100,
                WalletError::Limit,
            )?;
            outputs.extend([
                socket.as_path(),
                original_out.as_path(),
                owner_seed_out.as_path(),
            ]);
        }
        Role::Receive {
            command_id,
            address_out,
        } => {
            local_id(command_id)?;
            outputs.push(address_out);
        }
        Role::Stage {
            command_id,
            address,
            amount,
            state,
            original,
            descriptor_out,
            archive_out,
            evidence_out,
            outbox_out,
        } => {
            local_id(command_id)?;
            need(
                *amount > 0
                    && !address.is_empty()
                    && address.len() <= 1024
                    && (*state == Stage::Unproved) == outbox_out.is_none(),
                WalletError::Artifact,
            )?;
            inputs.push(original);
            outputs.extend([
                descriptor_out.as_path(),
                archive_out.as_path(),
                evidence_out.as_path(),
            ]);
            if let Some(path) = outbox_out {
                outputs.push(path);
            }
        }
        Role::SyncAudit {
            minimum_height,
            included_transactions,
            evidence_out,
            ..
        } => {
            need(
                *minimum_height <= i64::MAX as u64 && included_transactions.len() <= 32,
                WalletError::Limit,
            )?;
            outputs.push(evidence_out);
        }
        Role::Capture {
            original,
            descriptor_out,
            archive_out,
        } => {
            inputs.push(original);
            outputs.extend([descriptor_out.as_path(), archive_out.as_path()]);
        }
        Role::VerifyAccounting {
            oracles,
            height,
            baseline,
            committed_transactions,
            forbidden_transactions,
            evidence_out,
        } => {
            need(
                oracles.len() == 4
                    && height.is_none_or(|h| h > 0 && h <= i64::MAX as u64)
                    && committed_transactions.len() <= 32
                    && forbidden_transactions.len() <= 32
                    && committed_transactions
                        .iter()
                        .all(|t| !forbidden_transactions.contains(t)),
                WalletError::Artifact,
            )?;
            for oracle in oracles {
                inside(&oracle.cache)?;
                need(
                    oracle.address.ip().is_loopback() && oracle.address.port() > 0,
                    WalletError::Network,
                )?;
            }
            if let Some(path) = baseline {
                inputs.push(path);
            }
            outputs.push(evidence_out);
        }
    }
    for path in &inputs {
        inside(path)?;
    }
    let mut unique = BTreeSet::new();
    for path in outputs {
        inside(path)?;
        need(
            unique.insert(path) && !inputs.contains(&path),
            WalletError::Artifact,
        )?;
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Oracle {
    address: SocketAddr,
    cache: PathBuf,
}

fn environment(plan: &Plan, deadline: Instant) -> Result<(Config, Arc<ApplicationGenesis>)> {
    directory(Path::new(PRIVATE_ROOT))?;
    inside(&plan.configuration)?;
    directory(
        plan.configuration
            .parent()
            .ok_or(WalletError::Permissions)?,
    )?;
    let c = Config::read(&plan.configuration).map_err(|_| WalletError::Artifact)?;
    for path in [&c.wallet_dir, &c.keyring_dir] {
        directory(path)?;
    }
    inside(&c.history_cache)?;
    match fs::symlink_metadata(&c.history_cache) {
        Ok(_) => directory(&c.history_cache)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            directory(c.history_cache.parent().ok_or(WalletError::Permissions)?)?;
        }
        Err(_) => return Err(WalletError::Io),
    }
    if let Some(path) = &c.public_pages_v2 {
        inside(path)?;
    }
    let g = c
        .bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), deadline)
        .map_err(|_| WalletError::Network)?;
    need(
        g.ledger().descriptor().roster().len() == 4
            && g.ledger().payment_context().fee == plan.expected_fee
            && plan.expected_fee > 0,
        WalletError::Network,
    )?;
    Ok((c, Arc::new(g)))
}
fn backend(c: &Config, g: Arc<ApplicationGenesis>, deadline: Instant) -> Result<RuntimeBackend> {
    alive(deadline)?;
    let objects = c.wallet_dir.join("indexed-objects-v2");
    directory(&objects)?;
    let public = c
        .public_pages_v2
        .clone()
        .unwrap_or_else(|| c.wallet_dir.join("public-pages-v2"));
    directory(&public)?;
    let wallet: Id = read_private(&c.keyring_dir.join("llwr-wallet-id"), 32)?
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let context = g.ledger().context();
    let head = OpenedJointHead::open(
        &c.keyring_dir,
        &objects.join("objects"),
        Context {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: g.ledger().genesis_hash(),
        },
        wallet,
    )
    .map_err(|_| WalletError::Artifact)?;
    let store = WalletStore::open_joint(&objects, head)?;
    let view = VerifiedIncremental::restore(&g, store.joint_head()?, &public)
        .map_err(|_| WalletError::History)?;
    let rpc = Duration::from_secs(30).min(deadline.saturating_duration_since(Instant::now()));
    let mut b = actor(RuntimeBackend::new(
        WalletV2::from_store(store),
        view,
        RuntimeBackendConfig {
            private_network: None,
            endpoints: vec![c.api_address],
            rpc_timeout: rpc,
            job_timeout: Duration::from_secs(1800)
                .min(deadline.saturating_duration_since(Instant::now())),
            max_response: 64 * 1024 * 1024,
            max_sync_blocks: runtime_history::MAX_TURN,
            genesis: g.clone(),
            observer: c.native_observer.clone(),
            engine_genesis: c.engine_genesis_file.clone(),
            block_cache: c.history_cache.clone(),
            public_pages: public,
        },
        g.crypto(),
    ))?;
    b.set_proof_pool(Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(c.proof_threads)
            .build()
            .map_err(|_| WalletError::Limit)?,
    ));
    Ok(b)
}
fn command(
    b: &mut RuntimeBackend,
    command: TypedRuntimeCommand,
) -> Result<crate::runtime_ipc::RuntimeResponse> {
    let response = actor(b.execute(RuntimeRequest {
        schema: "cec-wallet-runtime-ipc-v1".into(),
        command,
    }))?;
    need(
        response.status != ResponseStatus::Refused,
        WalletError::RecoveryGuarded,
    )?;
    Ok(response)
}
fn original(path: &Path) -> Result<Original> {
    Ok(Original(
        read_private(path, 160)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    ))
}
fn capture(
    b: &mut RuntimeBackend,
    original: &Original,
    descriptor: &Path,
    archive: &Path,
) -> Result<()> {
    absent(descriptor)?;
    absent(archive)?;
    let (wallet, _) = b.protected_fixture_wallet_view();
    let d = pndr_recovery::export_joint(&mut wallet.store, original, archive)?;
    write_private(descriptor, &d.encode()?)?;
    println!("FIXTURE_CAPTURE_COMPLETE=true");
    Ok(())
}
fn reserve_requested(
    b: &mut RuntimeBackend,
    intent: Id,
    deadline: Instant,
) -> Result<(
    crate::runtime_actor::JobTicket,
    crate::runtime_backend::NativeProofJob,
)> {
    for _ in 0..1024 {
        alive(deadline)?;
        match actor(b.select_work(Pool::Proof))? {
            Some(WorkJob::Proof { ticket, job }) if ticket.id == intent => {
                return Ok((ticket, job));
            }
            Some(WorkJob::Proof { ticket, job }) => {
                drop(job);
                actor(b.defer(ticket, DeferReason::Stopping))?;
            }
            Some(_) => return Err(WalletError::Artifact),
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    Err(WalletError::NotSynchronized)
}
#[derive(Serialize)]
struct StageEvidence {
    schema: &'static str,
    state: Stage,
    local_command: String,
    native_intent: Id,
    native_transaction: Option<Id>,
    complete_intent: crate::wallet_store::IntentData,
    native_builder_completed: bool,
    submit_invoked: bool,
    node_admission_reported: Option<bool>,
    controlled_client_completion_discard: bool,
    physical_transport_failure: bool,
    exact_locks_preserved: bool,
    private_generation: u64,
    public_height: u64,
    public_inclusion_observed: bool,
}
fn stage(
    b: &mut RuntimeBackend,
    g: &ApplicationGenesis,
    local: &str,
    address: &str,
    amount: u64,
    state: Stage,
    outbox_out: Option<&Path>,
    deadline: Instant,
) -> Result<StageEvidence> {
    alive(deadline)?;
    let intent = actor(b.protected_fixture_command_intent(local))?;
    let query = command(
        b,
        TypedRuntimeCommand::CommandStatus {
            command_id: local.into(),
        },
    )?;
    need(
        query.command_progress == Some(CommandProgress::Unknown),
        WalletError::Artifact,
    )?;
    command(
        b,
        if state == Stage::SubmittedDiscard {
            TypedRuntimeCommand::Send {
                command_id: local.into(),
                address: address.into(),
                amount,
            }
        } else {
            TypedRuntimeCommand::Prepare {
                command_id: local.into(),
                address: address.into(),
                amount,
            }
        },
    )?;
    let (ticket, job) = reserve_requested(b, intent, deadline)?;
    println!("FIXTURE_NATIVE_INTENT_RESERVED=true");
    let mut tx = None;
    let mut dispatched = false;
    let mut acknowledged = None;
    if state == Stage::Unproved {
        need(outbox_out.is_none(), WalletError::Artifact)?;
        drop(job);
        actor(b.defer(ticket, DeferReason::Stopping))?;
    } else {
        let result = RuntimeBackend::prove(job);
        alive(deadline)?;
        need(result.is_ok(), WalletError::Crypto)?;
        need(
            actor(b.apply_result(ticket, WorkerResult::Proof(result)))? == Apply::Applied,
            WalletError::RecoveryGuarded,
        )?;
        println!("FIXTURE_NATIVE_PROOF_APPLIED=true");
        let (wallet, view) = b.protected_fixture_wallet_view();
        let outbox = wallet.selected_outbox(&g.crypto(), view, intent)?;
        tx = Some(*outbox.tx_id());
        write_private(outbox_out.ok_or(WalletError::Artifact)?, outbox.bytes())?;
        if state == Stage::SubmittedDiscard {
            let wanted = tx.ok_or(WalletError::Artifact)?;
            for _ in 0..1024 {
                alive(deadline)?;
                match actor(b.select_work(Pool::Network))? {
                    Some(WorkJob::Network { ticket, job }) => {
                        let selected = matches!(&job, NativeNetworkJob::Outbox { submit: true, tx, recovery: false, .. }
                            if ticket.id == intent && *tx == wanted);
                        if !selected {
                            drop(job);
                            actor(b.defer(ticket, DeferReason::Stopping))?;
                            continue;
                        }
                        let result = RuntimeBackend::network(job);
                        alive(deadline)?;
                        let completion = result.map_err(|_| WalletError::Io)?;
                        match &completion {
                            NativeNetworkResult::Outbox {
                                tx,
                                admission_reported,
                                submit_invoked_ns,
                                ..
                            } if *tx == wanted => {
                                dispatched = submit_invoked_ns.is_some();
                                acknowledged = Some(*admission_reported);
                            }
                            _ => return Err(WalletError::Artifact),
                        }
                        // Actual native network worker ran. Its actual completion
                        // is deliberately lost before durable result application.
                        drop(completion);
                        actor(b.defer(ticket, DeferReason::WorkerFailure))?;
                        break;
                    }
                    Some(_) => return Err(WalletError::Artifact),
                    None => std::thread::sleep(Duration::from_millis(10)),
                }
            }
            need(dispatched, WalletError::Io)?;
            println!("FIXTURE_NATIVE_NETWORK_COMPLETION_DISCARDED=true");
        }
    }
    let (wallet, view) = b.protected_fixture_wallet_view();
    let complete_intent = wallet.store.intent_data(&intent)?;
    let expected_state = wallet.store.intent_state(&intent)?;
    need(
        match (state, expected_state) {
            (Stage::Unproved, Some(IntentState::Prepared)) => true,
            (
                Stage::SignedUnreleased | Stage::SubmittedDiscard,
                Some(IntentState::Proved { tx: native }),
            ) => Some(native) == tx,
            _ => false,
        },
        WalletError::Artifact,
    )?;
    let lock_owner = tx.unwrap_or(intent);
    for nf in &complete_intent.inputs {
        let lock = wallet
            .store
            .lock_data(nf)?
            .ok_or(WalletError::RecoveryGuarded)?;
        need(
            lock.original == lock_owner && lock.current_child.is_none(),
            WalletError::RecoveryGuarded,
        )?;
    }
    let included = if let Some(tx) = &tx {
        view.applied(tx)
            .map_err(|_| WalletError::History)?
            .is_some()
    } else {
        false
    };
    wallet.store.audit()?;
    Ok(StageEvidence {
        schema: "cec-pndr-s12h-native-fixture-state-v1",
        state,
        local_command: local.into(),
        native_intent: intent,
        native_transaction: tx,
        complete_intent,
        native_builder_completed: state != Stage::Unproved,
        submit_invoked: dispatched,
        node_admission_reported: acknowledged,
        controlled_client_completion_discard: state == Stage::SubmittedDiscard,
        physical_transport_failure: false,
        exact_locks_preserved: true,
        private_generation: wallet.store.generation(),
        public_height: view.height(),
        public_inclusion_observed: included,
    })
}

fn sync_audit(
    b: &mut RuntimeBackend,
    g: &ApplicationGenesis,
    minimum: u64,
    included: &[Id],
    recipient: Option<Id>,
    deadline: Instant,
) -> Result<serde_json::Value> {
    println!("FIXTURE_SYNC_STAGE=10");
    command(b, TypedRuntimeCommand::Sync)?;
    for _ in 0..4096 {
        println!("FIXTURE_SYNC_STAGE=20");
        alive(deadline)?;
        println!("FIXTURE_SYNC_STAGE=30");
        match actor(b.select_work(Pool::Network))? {
            Some(WorkJob::Network { ticket, job }) => {
                if !matches!(job, NativeNetworkJob::Sync { .. }) {
                    drop(job);
                    println!("FIXTURE_SYNC_STAGE=31");
                    actor(b.defer(ticket, DeferReason::Stopping))?;
                } else {
                    println!("FIXTURE_SYNC_STAGE=40");
                    let result = RuntimeBackend::network(job);
                    println!("FIXTURE_SYNC_STAGE=41");
                    alive(deadline)?;
                    println!(
                        "FIXTURE_SYNC_COMPLETION_CLASS={}",
                        match &result {
                            Ok(NativeNetworkResult::Sync { .. }) => 1,
                            Ok(NativeNetworkResult::SyncNoChange { .. }) => 2,
                            Ok(NativeNetworkResult::SyncFailed {
                                native_work_unknown: false,
                                ..
                            }) => 3,
                            Ok(NativeNetworkResult::SyncFailed {
                                native_work_unknown: true,
                                ..
                            }) => 4,
                            Ok(_) => 5,
                            Err(_) => 6,
                        }
                    );
                    println!("FIXTURE_SYNC_STAGE=42");
                    need(
                        result.is_ok()
                            && !matches!(&result, Ok(NativeNetworkResult::SyncFailed { .. })),
                        WalletError::History,
                    )?;
                    println!("FIXTURE_SYNC_STAGE=50");
                    need(
                        actor(b.apply_result(ticket, WorkerResult::Network(result)))?
                            == Apply::Applied,
                        WalletError::RecoveryGuarded,
                    )?;
                }
            }
            Some(_) => return Err(WalletError::Artifact),
            None => { /* Real scheduler advances bounded coherent scans here. */ }
        }
        println!("FIXTURE_SYNC_STAGE=60");
        let response = command(b, TypedRuntimeCommand::Status)?;
        println!("FIXTURE_SYNC_STAGE=61");
        let status = response.payload.ok_or(WalletError::Artifact)?;
        let coherent = !status.seed_only_guard
            && !status.contradiction_guard
            && status.sync_phase == SyncPhase::VerifiedTarget
            && status.verified_height == status.private_scan_height
            && status.verified_height >= minimum;
        if coherent {
            let (wallet, view) = b.protected_fixture_wallet_view();
            let mut complete = true;
            for tx in included {
                println!("FIXTURE_SYNC_STAGE=70");
                complete &= view
                    .applied(tx)
                    .map_err(|_| WalletError::History)?
                    .is_some();
            }
            println!("FIXTURE_SYNC_STAGE=71");
            let observed = recipient
                .map(|tx| wallet.received_spendability(view, &g.crypto(), tx))
                .transpose()?;
            complete &= observed.as_ref().is_none_or(|r| {
                r.included
                    && r.owned_output_count > 0
                    && r.witness_verified_output_count == r.owned_output_count
            });
            if complete {
                println!("FIXTURE_SYNC_STAGE=80");
                wallet.store.audit()?;
                println!("FIXTURE_SYNC_STAGE=100");
                return Ok(serde_json::json!({"schema":"cec-pndr-s12h-native-sync-v1",
                    "verified_height":status.verified_height,"private_scan_height":status.private_scan_height,
                    "private_generation":wallet.store.generation(),"included_transactions":included,
                    "recipient_transaction":recipient,"recipient_owned_outputs":observed.as_ref().map(|r|r.owned_output_count),
                    "recipient_spendable_outputs":observed.as_ref().map(|r|r.witness_verified_output_count)}));
            }
        }
        // A new live checkpoint may still be pending. Each poll obtains fresh
        // authenticated evidence; it never retries monetary submission/proving.
        std::thread::sleep(Duration::from_millis(250));
        println!("FIXTURE_SYNC_STAGE=90");
        command(b, TypedRuntimeCommand::Sync)?;
    }
    Err(WalletError::NotSynchronized)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Projection {
    schema: String,
    height: u64,
    native_tip: Id,
    state_hash: Id,
    root: Id,
    issued_atomic: String,
    collected_fees_atomic: String,
    tree_size: u64,
    spent_count: u64,
    applied: Vec<Id>,
}
fn verify_accounting(
    c: &Config,
    g: &ApplicationGenesis,
    oracles: &[Oracle],
    height: Option<u64>,
    baseline: Option<&Path>,
    committed: &[Id],
    forbidden: &[Id],
    deadline: Instant,
) -> Result<Projection> {
    need(
        oracles.len() == 4
            && oracles
                .iter()
                .map(|o| o.address)
                .collect::<BTreeSet<_>>()
                .len()
                == 4
            && oracles
                .iter()
                .map(|o| &o.cache)
                .collect::<BTreeSet<_>>()
                .len()
                == 4,
        WalletError::Artifact,
    )?;
    let mut selected = height;
    let mut agreed: Option<Projection> = None;
    for oracle in oracles {
        alive(deadline)?;
        directory(&oracle.cache)?;
        need(
            oracle.address.ip().is_loopback() && oracle.address.port() > 0,
            WalletError::Network,
        )?;
        let mut after = 0;
        loop {
            let downloaded = runtime_history::download_suffix(
                &HistoryConfig {
                    private_network: None,
                    address: oracle.address,
                    cache: oracle.cache.clone(),
                    request_timeout: Duration::from_secs(30),
                },
                after,
                runtime_history::MAX_TURN,
                Arc::new(AtomicBool::new(false)),
                deadline,
            )
            .map_err(|_| WalletError::History)?;
            let target = *selected.get_or_insert(downloaded.observed_tip);
            need(
                downloaded.observed_tip >= target && downloaded.target_height >= after,
                WalletError::History,
            )?;
            after = downloaded.target_height;
            if after < target {
                drop(downloaded);
                continue;
            }
            let full = VerifiedReplay::replay_until(
                g,
                &c.native_observer,
                &c.engine_genesis_file,
                &oracle.cache,
                target,
                deadline,
            )
            .map_err(|_| WalletError::History)?;
            let ledger = full.ledger();
            let projection = Projection {
                schema: "cec-pndr-s12h-native-accounting-v1".into(),
                height: ledger.height(),
                native_tip: full.native_tip(),
                state_hash: ledger.state_hash(),
                root: ledger.root(),
                issued_atomic: ledger.issued().to_string(),
                collected_fees_atomic: ledger.collected_fees().to_string(),
                tree_size: ledger.tree_size(),
                spent_count: ledger.spends().len() as u64,
                applied: ledger.applied().keys().copied().collect(),
            };
            if let Some(other) = &agreed {
                need(other == &projection, WalletError::History)?;
            } else {
                agreed = Some(projection);
            }
            drop(full);
            drop(downloaded);
            break;
        }
    }
    let actual = agreed.ok_or(WalletError::History)?;
    let exact: BTreeSet<Id> = committed.iter().copied().collect();
    need(
        exact.len() == committed.len()
            && forbidden.iter().all(|tx| !actual.applied.contains(tx))
            && exact.iter().all(|tx| actual.applied.contains(tx)),
        WalletError::History,
    )?;
    if let Some(path) = baseline {
        let prior: Projection = serde_json::from_slice(&read_private(path, 1048576)?)
            .map_err(|_| WalletError::Artifact)?;
        need(
            prior.height <= actual.height && prior.schema == actual.schema,
            WalletError::History,
        )?;
        let old: BTreeSet<Id> = prior.applied.into_iter().collect();
        let now: BTreeSet<Id> = actual.applied.iter().copied().collect();
        let old_collected_fees = prior
            .collected_fees_atomic
            .parse::<u128>()
            .map_err(|_| WalletError::Artifact)?;
        let delta = (exact.len() as u128)
            .checked_mul(g.ledger().payment_context().fee as u128)
            .ok_or(WalletError::Arithmetic)?;
        let growth = (exact.len() as u64)
            .checked_mul(2)
            .ok_or(WalletError::Arithmetic)?;
        need(
            old.is_subset(&now)
                && now.difference(&old).copied().collect::<BTreeSet<_>>() == exact
                && actual.issued_atomic == prior.issued_atomic
                && actual
                    .collected_fees_atomic
                    .parse::<u128>()
                    .map_err(|_| WalletError::Artifact)?
                    == old_collected_fees
                        .checked_add(delta)
                        .ok_or(WalletError::Arithmetic)?
                && actual.tree_size
                    == prior
                        .tree_size
                        .checked_add(growth)
                        .ok_or(WalletError::Arithmetic)?
                && actual.spent_count
                    == prior
                        .spent_count
                        .checked_add(growth)
                        .ok_or(WalletError::Arithmetic)?,
            WalletError::History,
        )?;
    }
    Ok(actual)
}

fn worker() -> Result<()> {
    let path =
        PathBuf::from(std::env::var_os("PNDR_S12H_FIXTURE_PLAN").ok_or(WalletError::Permissions)?);
    let raw = read_private(&path, 65536)?;
    need(
        fs::symlink_metadata(&path)
            .map_err(|_| WalletError::Io)?
            .mode()
            & 0o7777
            == 0o600,
        WalletError::Permissions,
    )?;
    let plan: Plan = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    validate_plan(&plan)?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(plan.deadline_seconds))
        .ok_or(WalletError::Limit)?;
    let (c, g) = environment(&plan, deadline)?;
    match plan.action {
        Role::EnrollCurrent {
            height,
            socket,
            original_out,
            owner_seed_out,
        } => {
            absent(&original_out)?;
            absent(&owner_seed_out)?;
            absent(&socket)?;
            need(
                socket.as_os_str().as_bytes().len() <= 100,
                WalletError::Limit,
            )?;
            let environment = RuntimeEnvironment::load_until(&plan.configuration, deadline)
                .map_err(|_| WalletError::Network)?;
            environment
                .initialize_fresh(&plan.configuration, height)
                .map_err(|_| WalletError::History)?;
            let handle = environment
                .start_until(
                    &plan.configuration,
                    &socket,
                    RuntimeOpenOptions::default(),
                    deadline,
                )
                .map_err(|_| WalletError::History)?;
            handle.shutdown().map_err(|_| WalletError::Io)?;
            let mut b = backend(&c, g, deadline)?;
            let (wallet, _) = b.protected_fixture_wallet_view();
            let m = wallet.store.metadata()?;
            need(
                m.intent_count == 0 && m.operation_count == 0 && m.receipt_count == 0,
                WalletError::Artifact,
            )?;
            let original = pndr_recovery::joint_enrollment(&mut wallet.store)?;
            // Exact original native owner material, exported once to the
            // private protected-kit constructor before any financial stage.
            // The fresh restorer receives the declared protected kit only.
            let seed = wallet.store.seed_copy()?;
            write_private(&owner_seed_out, &*seed)?;
            write_private(&original_out, &original.0)?;
            println!("FIXTURE_ORIGINAL_ENROLLMENT_COMPLETE=true");
        }
        Role::Receive {
            command_id,
            address_out,
        } => {
            absent(&address_out)?;
            let mut b = backend(&c, g, deadline)?;
            let response = command(&mut b, TypedRuntimeCommand::Receive { command_id })?;
            let address = response.receive_address.ok_or(WalletError::Artifact)?;
            write_json(
                &address_out,
                &serde_json::json!({"schema":"cec-pndr-s12h-fixture-address-v1","address":address}),
            )?;
            println!("FIXTURE_RECEIVE_ALLOCATED=true");
        }
        Role::Stage {
            command_id,
            address,
            amount,
            state,
            original: retained,
            descriptor_out,
            archive_out,
            evidence_out,
            outbox_out,
        } => {
            for p in [&descriptor_out, &archive_out, &evidence_out] {
                absent(p)?;
            }
            if let Some(p) = &outbox_out {
                absent(p)?;
            }
            need(
                (state == Stage::Unproved) == outbox_out.is_none(),
                WalletError::Artifact,
            )?;
            let retained = original(&retained)?;
            let mut b = backend(&c, g.clone(), deadline)?;
            let (wallet, _) = b.protected_fixture_wallet_view();
            need(
                pndr_recovery::joint_enrollment(&mut wallet.store)?.0 == retained.0,
                WalletError::Network,
            )?;
            println!("FIXTURE_ORIGINAL_ENROLLMENT_MATCH=true");
            let evidence = stage(
                &mut b,
                &g,
                &command_id,
                &address,
                amount,
                state,
                outbox_out.as_deref(),
                deadline,
            )?;
            write_json(&evidence_out, &evidence)?;
            capture(&mut b, &retained, &descriptor_out, &archive_out)?;
            println!(
                "FIXTURE_NATIVE_BUILDER_COMPLETED={}",
                evidence.native_builder_completed
            );
            println!("FIXTURE_SUBMIT_INVOKED={}", evidence.submit_invoked);
            println!(
                "FIXTURE_CLIENT_COMPLETION_DISCARDED={}",
                evidence.controlled_client_completion_discard
            );
            println!("FIXTURE_LOCKS_PRESERVED={}", evidence.exact_locks_preserved);
        }
        Role::SyncAudit {
            minimum_height,
            included_transactions,
            recipient_transaction,
            evidence_out,
        } => {
            println!("FIXTURE_SYNC_STAGE=1");
            absent(&evidence_out)?;
            println!("FIXTURE_SYNC_STAGE=2");
            let mut b = backend(&c, g.clone(), deadline)?;
            println!("FIXTURE_SYNC_STAGE=3");
            let evidence = sync_audit(
                &mut b,
                &g,
                minimum_height,
                &included_transactions,
                recipient_transaction,
                deadline,
            )?;
            println!("FIXTURE_SYNC_STAGE=4");
            write_json(&evidence_out, &evidence)?;
            println!("FIXTURE_AUTHENTICATED_SYNC_COMPLETE=true");
        }
        Role::Capture {
            original: retained,
            descriptor_out,
            archive_out,
        } => {
            let retained = original(&retained)?;
            let mut b = backend(&c, g, deadline)?;
            capture(&mut b, &retained, &descriptor_out, &archive_out)?;
        }
        Role::VerifyAccounting {
            oracles,
            height,
            baseline,
            committed_transactions,
            forbidden_transactions,
            evidence_out,
        } => {
            absent(&evidence_out)?;
            let projection = verify_accounting(
                &c,
                &g,
                &oracles,
                height,
                baseline.as_deref(),
                &committed_transactions,
                &forbidden_transactions,
                deadline,
            )?;
            write_json(&evidence_out, &projection)?;
            println!("FIXTURE_ORACLES_AGREE=true");
            println!("FIXTURE_HISTORY_HEIGHT={}", projection.height);
            println!(
                "FIXTURE_DECLARED_COMMITTED_COUNT={}",
                committed_transactions.len()
            );
        }
    }
    alive(deadline)
}

#[test]
fn fixture_preflight_refuses_aliases_before_native_admission() {
    let p = |name: &str| PathBuf::from(PRIVATE_ROOT).join(name);
    let mut plan = Plan {
        schema: "cec-pndr-s12h-native-fixture-plan-v1".into(),
        configuration: p("config"),
        deadline_seconds: 600,
        expected_fee: 1,
        action: Role::Stage {
            command_id: "aabbccddeeff00112233445566778899".into(),
            address: "synthetic parser data".into(),
            amount: 1,
            state: Stage::Unproved,
            original: p("original"),
            descriptor_out: p("same"),
            archive_out: p("same"),
            evidence_out: p("evidence"),
            outbox_out: None,
        },
    };
    assert!(validate_plan(&plan).is_err());
    if let Role::Stage { archive_out, .. } = &mut plan.action {
        *archive_out = p("archive");
    }
    assert!(validate_plan(&plan).is_ok());
    if let Role::Stage { outbox_out, .. } = &mut plan.action {
        *outbox_out = Some(p("outbox"));
    }
    assert!(validate_plan(&plan).is_err());
}

#[test]
fn fixture_plan_refuses_unknown_privilege_and_outside_paths() {
    let raw = br#"{"schema":"cec-pndr-s12h-native-fixture-plan-v1","configuration":"/unused","deadline_seconds":600,"expected_fee":1,"action":{"role":"receive","command_id":"aabbccddeeff00112233445566778899","address_out":"/unused","force_current":true}}"#;
    assert!(serde_json::from_slice::<Plan>(raw).is_err());
    let mut plan = Plan {
        schema: "cec-pndr-s12h-native-fixture-plan-v1".into(),
        configuration: PathBuf::from(PRIVATE_ROOT).join("config"),
        deadline_seconds: 600,
        expected_fee: 1,
        action: Role::Receive {
            command_id: "aabbccddeeff00112233445566778899".into(),
            address_out: PathBuf::from("/tmp/outside"),
        },
    };
    assert!(validate_plan(&plan).is_err());
    if let Role::Receive { address_out, .. } = &mut plan.action {
        *address_out = PathBuf::from(PRIVATE_ROOT).join("receive");
    }
    assert!(validate_plan(&plan).is_ok());
}
#[test]
#[ignore = "primary-authorized S12h producer; requires genuine owned four-validator fixture"]
fn ipc_fixture_driver() {
    // Panic payloads are fixed stage classes; no private JSON/paths/identities.
    if let Err(error) = worker() {
        match error {
            WalletError::History | WalletError::NotSynchronized => {
                panic!("FIXTURE_NATIVE_HISTORY_REFUSED")
            }
            WalletError::Crypto => panic!("FIXTURE_NATIVE_PROOF_REFUSED"),
            WalletError::Permissions | WalletError::Io => panic!("FIXTURE_PRIVATE_IO_REFUSED"),
            WalletError::Limit => panic!("FIXTURE_BOUND_REFUSED"),
            _ => panic!("FIXTURE_NATIVE_STATE_REFUSED"),
        }
    }
}
