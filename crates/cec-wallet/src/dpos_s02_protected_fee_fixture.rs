//! Disposable continuation through the actual protected wallet actor and its
//! selected provider archive. The controller owns the independent native node.
use super::{
    PROTECTED, PROTECTED_OMITTED, RESPONSE_LIMIT, Request, TARGET, candidate, candidate_id,
    fee_file, hash, id, pinned, read, reserve_bytes, retain,
};
use crate::{
    WalletAdmissionPolicy,
    native_chain_trust::NativeTrustInput,
    native_session::NativeWallet,
    pndr_api::{self, Command, ContributionLimits, ContributionRequest, FinancialState, Response},
    pndr_owner_restore::{
        CURRENT_HISTORY_SOURCE_SCHEMA, DPOS_S02_HISTORY_SOURCE_SCHEMA, HISTORY_SOURCE_SCHEMA,
        OwnerRestoreRequest,
    },
    pndr_owner_runtime::{
        ArchiveCodecSettings, ContextBinding, OpenMode, OwnerRuntimeConfig, PinnedFile,
        RecipientServiceSettings, ReleaseSettings, ServiceSettings,
    },
    pndr_owner_setup::{CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{
        ArchiveWorkerPin, KitCheckRequest, KitTrust, RecoveryFactor, TransportMode,
    },
    protected_setup::{Credential, ProtectedSetup, SelectedOwner},
    runtime_client::{RetainedCommand, RuntimeClient},
    runtime_ipc::{ResponseCode, ResponseStatus, RuntimeResponse, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_w04_w05_s01b_native::{Role, ServiceProcess, path_blob, random},
};
use cec_abci::client_trust::{GuardMode, IndependentHeaderPin};
use cec_core::{Id, conditional::FeeGroup, pndr_dpos_s02_binding as binding};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    process::Command as ChildCommand,
    sync::Mutex,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const SLOT: [u8; 16] = [0xa7; 16];
const OFFER_FEE: u64 = 2;
const OMIT_FEE: u64 = 1;
const ATTEMPTED_PROBE_FILES: [&str; 3] = [".request.json", ".delivery.lock", ".receipt.json"];

// One observation from the real wallet actor's checked history and store.
static BUDGET_OBSERVATION: Mutex<Option<Option<(u128, u64, u64)>>> = Mutex::new(None);

thread_local! {
    static BEFORE_FENCE: RefCell<Option<Option<String>>> = const { RefCell::new(None) };
}

pub(crate) fn observe_before_fence(kind: u8, current: Option<&[u8]>) {
    BEFORE_FENCE.with(|slot| {
        let mut slot = slot.borrow_mut();
        if matches!(*slot, Some(None)) {
            assert_eq!(kind, cec_core::pndr_publication::PUBLISH);
            *slot = Some(Some(hash(
                current.expect("authenticated pre-FENCE CURRENT"),
            )));
        }
    });
}

pub(crate) fn observe_exposure(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    selection: Option<pndr_api::ContributionLimitsSelection>,
) -> crate::Result<()> {
    let mut observation = BUDGET_OBSERVATION.lock().unwrap();
    if matches!(*observation, Some(None)) {
        let selection = selection.ok_or(crate::WalletError::ContributionLimitsRequired)?;
        *observation = Some(Some(store.test_contribution_exposure(view, selection)?));
    }
    Ok(())
}

enum RetainedProbe {
    Preview(String),
    UnknownNoPolicy(Vec<AttemptedProbe>),
    CertifiedOriginal,
}

struct AttemptedProbe {
    id: String,
    records: [Vec<u8>; 3],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalHistory {
    group_height: u64,
    history_height: u64,
    history_pin: PinnedFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedHistory {
    history_height: u64,
    history_pin: PinnedFile,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RecoveryOriginal {
    command: String,
    transaction: String,
    request_id: Option<String>,
    request: ContributionRequest,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TerminalLookup {
    original: RecoveryOriginal,
    policy: pndr_api::ContributionLimitsSelection,
    remaining_seconds: u64,
}

fn physical_pin(path: &Path, maximum: usize) -> PinnedFile {
    let bytes = read(path, maximum);
    PinnedFile {
        path: path.into(),
        sha256_hex: hash(&bytes),
    }
}

fn selected_pin(selected: &SelectedOwner, name: &str, maximum: usize) -> PinnedFile {
    let path = selected.directory().join(name);
    let bytes = selected.read(&path, maximum).unwrap_or_else(|error| {
        let size = fs::symlink_metadata(&path).ok().map(|metadata| metadata.len());
        panic!("S02 protected fixture pin path={} file_bytes={size:?} plaintext_limit={maximum} error={error}",path.display());
    });
    PinnedFile {
        path,
        sha256_hex: hash(&bytes),
    }
}

fn role(services: &cec_core::pndr_p6_binding::Binding, name: &str) -> PinnedFile {
    let selected = &services.workers[name];
    PinnedFile {
        path: selected.path.clone(),
        sha256_hex: hex::encode(selected.sha256),
    }
}

fn services(
    root: &Path,
    selected: &SelectedOwner,
    coordinator: &PinnedFile,
    provider: &cec_core::pndr_p6_binding::Binding,
    resume: bool,
    deadline: Instant,
) -> (ServiceProcess, ServiceSettings) {
    let endpoint = binding::endpoint_root(root);
    let staging = root.join("w/p");
    assert!(staging.is_dir() && endpoint.is_dir());
    assert_eq!(
        hash(&fs::read(&coordinator.path).unwrap()),
        coordinator.sha256_hex
    );
    let clock = root.join("clock");
    let origin_path = root.join("funding-origin");
    let origin = if origin_path.is_file() {
        u64::from_be_bytes(read(&origin_path, 8).try_into().unwrap())
    } else {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    for path in [&clock, &root.join("funding-origin")] {
        retain(path, &origin.to_be_bytes());
    }
    selected
        .with_service_bootstrap(|original, backend, receive, change, _| {
            for (label, bytes) in [
                ("original", original.as_slice()),
                ("recovery-backend", backend.as_slice()),
                ("receive-key.cipher", receive),
                ("change-key.cipher", change),
            ] {
                retain(&staging.join(label), bytes);
            }
            Ok(())
        })
        .unwrap();
    let archive = role(provider, "archive");
    let mut plan = b"PNDRW03STAGE\x01".to_vec();
    plan.push(1);
    for path in [root, &clock, &archive.path] {
        path_blob(&mut plan, path);
    }
    plan.extend(id(&archive.sha256_hex));
    plan.extend([1, 0]);
    let plan_path = root.join("services.plan");
    retain(&plan_path, &plan);
    let socket = endpoint.join("c.sock");
    let label = if resume {
        format!(
            "s02-protected-coordinator-resumed-{}",
            hex::encode(&random()[..8])
        )
    } else {
        "s02-protected-coordinator".to_owned()
    };
    let mut process = ServiceProcess::start_at(
        root,
        &Role {
            path: coordinator.path.clone(),
            sha256_hex: coordinator.sha256_hex.clone(),
        },
        &[
            std::ffi::OsStr::new("--local-current"),
            plan_path.as_os_str(),
        ],
        &label,
        selected,
        true,
    );
    let ready_deadline = deadline.min(Instant::now() + Duration::from_secs(180));
    process.wait_path(&endpoint.join("bootstrap-ready"), ready_deadline);
    coordinator_ready(&mut process, &socket, ready_deadline);
    (process, service_settings(root, selected, provider))
}

fn coordinator_ready(process: &mut ServiceProcess, socket: &Path, ready_deadline: Instant) -> u32 {
    loop {
        process.wait_path(&socket, ready_deadline);
        match UnixStream::connect(&socket) {
            Ok(mut stream) => {
                // As in the maintained NAM launcher, an empty framed op 25
                // receives DENIED before any driver dispatch. An empty TCP/Unix
                // connect-and-close would instead interrupt the frame reader.
                let timeout = ready_deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(5));
                stream.set_read_timeout(Some(timeout)).unwrap();
                stream.set_write_timeout(Some(timeout)).unwrap();
                stream
                    .write_all(b"PNDR-NATIVE-COORD-v1\n\x19\0\0\0\0\0\0\0\0")
                    .unwrap();
                let expected = b"PNDR-NATIVE-COORD-RESULT-v1\n\x06\0\0\0\0\0\0\0\0";
                let mut received = [0; b"PNDR-NATIVE-COORD-RESULT-v1\n\x06\0\0\0\0\0\0\0\0".len()];
                stream.read_exact(&mut received).unwrap();
                assert!(
                    received == *expected,
                    "S02 coordinator readiness response framing"
                );
                let mut peer = libc::ucred {
                    pid: 0,
                    uid: 0,
                    gid: 0,
                };
                let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
                // SAFETY: the socket and correctly sized output storage remain live.
                let status = unsafe {
                    libc::getsockopt(
                        stream.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_PEERCRED,
                        (&mut peer as *mut libc::ucred).cast(),
                        &mut len,
                    )
                };
                assert_eq!(status, 0);
                assert_eq!(len as usize, std::mem::size_of::<libc::ucred>());
                assert_eq!(peer.uid, unsafe { libc::geteuid() });
                assert!(peer.pid > 0);
                return peer.pid as u32;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                assert!(
                    Instant::now() < ready_deadline,
                    "S02 coordinator socket did not become live: {}",
                    socket.display()
                );
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!(
                "S02 coordinator socket readiness path={} error={error}",
                socket.display()
            ),
        }
    }
}

fn service_settings(
    root: &Path,
    selected: &SelectedOwner,
    provider: &cec_core::pndr_p6_binding::Binding,
) -> ServiceSettings {
    let endpoint = binding::endpoint_root(root);
    let origin = u64::from_be_bytes(read(&root.join("funding-origin"), 8).try_into().unwrap());
    let archive = role(provider, "archive");
    let receive = selected_pin(selected, "receive-key.cipher", 65536);
    let receive_enrollment = physical_pin(&endpoint.join("own-receive-enrollment"), 16384);
    ServiceSettings {
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        current_local_plan: Some(physical_pin(&root.join("provider-setup-plan-p"), 16384)),
        endpoint_root: endpoint.clone(),
        enrollment: physical_pin(&endpoint.join("enrollment"), 16384),
        receive_enrollment: receive_enrollment.clone(),
        writer_context: physical_pin(&endpoint.join("writer-context"), 16384),
        original: selected_pin(selected, "original", 160),
        replacement_bootstrap: None,
        recovery_backend: selected_pin(selected, "recovery-backend", 234),
        clock: root.join("clock"),
        recipients: BTreeMap::from([(
            receive.sha256_hex.clone(),
            RecipientServiceSettings {
                enrollment: receive_enrollment,
                key_cipher: receive.clone(),
            },
        )]),
        sender_key_cipher: selected_pin(selected, "change-key.cipher", 65536),
        discovery_original: physical_pin(&endpoint.join("own-receive-original"), 16384),
        discovery_key_cipher: receive,
        archive_worker: archive,
        archive_verifier: role(provider, "verifier"),
        envelope_worker: role(provider, "envelope"),
        provider_worker: role(provider, "provider"),
        current_discovery_worker: Some(role(provider, "current_discovery")),
        required_until: origin + cec_core::pndr_publication::S28Local::FUNDED_SECONDS - 1,
    }
}

fn process_start(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)
        .map(str::to_owned)
}

fn coordinator_identity(pid: u32, executable: &Path) -> Value {
    let actual = fs::metadata(format!("/proc/{pid}/exe")).unwrap();
    let expected = fs::metadata(executable).unwrap();
    assert_eq!(
        (actual.dev(), actual.ino()),
        (expected.dev(), expected.ino())
    );
    json!({"pid": pid, "start_ticks": process_start(pid).unwrap()})
}

fn restart_coordinator(
    fixture: &Fixture<'_>,
    mut original: ServiceProcess,
    coordinator: &PinnedFile,
    fence: &[u8],
    prior_publication: &str,
    selected: &SelectedOwner,
    deadline: Instant,
) -> (ServiceProcess, Value) {
    let root = &fixture.native.root;
    let endpoint = binding::endpoint_root(root);
    let socket = endpoint.join("c.sock");
    let store_identity = || {
        ["sa", "sb", "ra", "rb"].map(|provider| {
            let entry = fs::metadata(endpoint.join(provider)).unwrap();
            assert!(entry.is_dir());
            (entry.dev(), entry.ino())
        })
    };
    let stores = store_identity();
    let pid = coordinator_ready(&mut original, &socket, deadline);
    let old = coordinator_identity(pid, &coordinator.path);
    let stop_started = Instant::now();
    original.stop_peer(pid, stop_started + Duration::from_secs(30));
    drop(original);
    assert_ne!(process_start(pid).as_deref(), old["start_ticks"].as_str());
    let listeners_stopped = || {
        for name in ["c.sock", "sa/m.sock", "sb/m.sock", "ra/m.sock", "rb/m.sock"] {
            assert!(
                matches!(UnixStream::connect(endpoint.join(name)), Err(error) if matches!(error.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound))
            );
        }
    };
    listeners_stopped();
    let stop_ms = stop_started.elapsed().as_millis();

    let mut plan = b"PNDRW03STAGE\x01".to_vec();
    plan.push(4);
    let archive = role(&fixture.provider, "archive");
    for path in [
        root.as_path(),
        fixture.services.clock.as_path(),
        archive.path.as_path(),
    ] {
        path_blob(&mut plan, path);
    }
    plan.extend(id(&archive.sha256_hex));
    plan.extend([1, 0]);
    let fence_digest = hash(fence);
    assert_ne!(prior_publication, fence_digest);
    let launch = |path: &Path, label, extra_mask| {
        let mut hidden = vec![
            "w",
            "owner",
            "restore-workspace",
            "owner-password.bin",
            "services.plan",
            "provider-setup-plan-p",
            "provider-setup-inputs-p",
            "catalog-provider-enrollment",
            "service-a",
            "service-b",
            "session-a",
            "domain-a",
            "domain-b",
            "p/original-recovery-kit",
        ];
        hidden.extend(extra_mask);
        ServiceProcess::start_in_view(
            root,
            &Role {
                path: coordinator.path.clone(),
                sha256_hex: coordinator.sha256_hex.clone(),
            },
            &[std::ffi::OsStr::new("--local-current"), path.as_os_str()],
            label,
            selected,
            true,
            &hidden,
        )
    };
    let refused_started = Instant::now();
    let stale = endpoint.join("services-pre-fence.plan");
    let mut stale_plan = plan.clone();
    stale_plan.extend(id(prior_publication));
    crate::pndr_owner_setup::write_new(&stale, &stale_plan).unwrap();
    let before = |path: &Path, label, extra_mask| {
        let mut process = launch(path, label, extra_mask);
        process.expect_startup_refusal(
            "stage=S02_RESTORED_FACTORS",
            deadline.min(Instant::now() + Duration::from_secs(30)),
        );
        drop(process);
        listeners_stopped();
        assert_eq!(stores, store_identity());
    };
    before(&stale, "s03-refused-pre-fence", None);
    plan.extend(id(&fence_digest));
    let path = endpoint.join("services-restored.plan");
    crate::pndr_owner_setup::write_new(&path, &plan).unwrap();
    let plan_digest = hash(&plan);
    before(
        &path,
        "s03-refused-missing-factor",
        Some("p/restore-inputs/service-recovery"),
    );
    let refusal_ms = refused_started.elapsed().as_millis();

    let startup = Instant::now();
    // Captures use the restored owner's protected records. The child sees only
    // the provider's retained view and factors transferred during recovery.
    let mut process = launch(&path, "s03-restored-coordinator", None);
    let pid = coordinator_ready(
        &mut process,
        &socket,
        deadline.min(startup + Duration::from_secs(180)),
    );
    let new = coordinator_identity(pid, &coordinator.path);
    assert_ne!(old, new);
    assert_eq!(stores, store_identity());
    let evidence = json!({"original": old, "replacement": new,
        "executable_sha256": coordinator.sha256_hex, "plan_sha256": plan_digest,
        "original_listener_closed": true, "same_provider_stores": stores,
        "stop_ms": stop_ms, "stale_selection_refused":true, "missing_factor_refused":true,
        "refusal_checks_ms":refusal_ms, "replacement_start_and_readiness_ms": startup.elapsed().as_millis()});
    eprintln!("S03_COORDINATOR_RESTART {evidence}");
    (process, evidence)
}

fn check_pre_protection_continuation(root: &Path) {
    let owner = binding::owner_root(root);
    for path in [
        owner.join("protection-context"),
        owner.join("saved"),
        owner.join("runtime-client"),
        owner.join("runtime-client-concurrent"),
        root.join("protected-history-trust.json"),
        root.join("owner-chain-guard"),
        binding::restored_root(root),
        root.join("fee-protected/await-settlement.json"),
    ] {
        assert!(
            matches!(fs::symlink_metadata(&path),Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S02 pre-protection continuation encountered a later-stage record: {}",
            path.display()
        );
    }
    check_retained_service_inputs(root);
}

fn check_retained_service_inputs(root: &Path) {
    for relative in [
        "clock",
        "funding-origin",
        "services.plan",
        "provider-setup-plan-p",
        "provider-setup-inputs-p",
        "service-a",
        "service-b",
        "domain-a",
        "domain-b",
        "session-a",
        "catalog-provider-enrollment",
        "p/bootstrap-ready",
        "p/archive-worker-pin",
        "p/own-receive-original",
        "w/p/original",
        "w/p/recovery-backend",
        "w/p/receive-key.cipher",
        "w/p/change-key.cipher",
    ] {
        let path = root.join(relative);
        let metadata = fs::symlink_metadata(&path).unwrap_or_else(|error| {
            panic!(
                "S02 retained pre-protection input path={} error={error}",
                path.display()
            )
        });
        assert!(
            metadata.is_file(),
            "S02 retained provider input kind: {}",
            path.display()
        );
    }
}

fn require_empty_private_directory(path: &Path) {
    crate::pndr_owner_setup::private_directory(path).unwrap();
    assert!(
        fs::read_dir(path).unwrap().next().is_none(),
        "S02 saved-ready continuation requires an empty private directory: {}",
        path.display()
    );
}

fn attempted_probe_records(client: &Path, id: &str) -> [Vec<u8>; 3] {
    let maximum = crate::runtime_client::RECORD_BYTES + crate::protected_records::OVERHEAD;
    let records =
        ATTEMPTED_PROBE_FILES.map(|suffix| read(&client.join(format!("{id}{suffix}")), maximum));
    assert!(
        records[1].is_empty(),
        "S02 original delivery lock is not empty"
    );
    records
}

fn private_client_files(directory: &Path) -> BTreeSet<String> {
    crate::pndr_owner_setup::private_directory(directory).unwrap();
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let metadata = fs::symlink_metadata(entry.path()).unwrap();
            assert!(metadata.is_file());
            // SAFETY: geteuid takes no arguments and has no preconditions.
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.mode() & 0o7777, 0o600);
            assert_eq!(metadata.nlink(), 1);
            entry.file_name().into_string().unwrap()
        })
        .collect()
}

fn retained_client_original(owner: &Path, attempted: bool) -> RetainedProbe {
    let client = owner.join("runtime-client");
    assert!(
        private_client_files(&owner.join("runtime-client-concurrent"))
            == ["context.json".to_owned()].into()
    );
    let mut retained = private_client_files(&client);
    assert!(retained.remove("context.json"));
    let originals = retained
        .iter()
        .filter_map(|name| name.strip_suffix(".request.json"))
        .collect::<Vec<_>>();
    assert!(originals.iter().all(|id| pndr_api::hex_id(id, 32)));
    if attempted {
        assert!((1..=2).contains(&originals.len()));
        assert_eq!(
            retained.len(),
            originals.len() * ATTEMPTED_PROBE_FILES.len()
        );
        RetainedProbe::UnknownNoPolicy(
            originals
                .into_iter()
                .map(|id| {
                    assert!(
                        ATTEMPTED_PROBE_FILES
                            .iter()
                            .all(|suffix| retained.contains(&format!("{id}{suffix}")))
                    );
                    AttemptedProbe {
                        id: id.to_owned(),
                        records: attempted_probe_records(&client, id),
                    }
                })
                .collect(),
        )
    } else {
        assert_eq!(retained.len(), 1);
        RetainedProbe::Preview(originals.first().unwrap().to_string())
    }
}

fn check_saved_ready_continuation(
    root: &Path,
    open_guard: bool,
    resume_preview: bool,
    resume_unknown_no_policy: bool,
    resume_certified_original: bool,
) -> Option<RetainedProbe> {
    let owner = binding::owner_root(root);
    let custody = root.join("fee-custody");
    let guard = root.join("owner-chain-guard");
    let trust_binding = root.join("owner/chain-trust-binding");
    if open_guard {
        crate::pndr_owner_setup::private_directory(&guard).unwrap();
        assert!(fs::symlink_metadata(&trust_binding).unwrap().is_file());
    } else {
        for path in [&guard, &trust_binding] {
            assert!(
                matches!(fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
                "S02 saved-ready continuation already has a trust binding: {}",
                path.display()
            );
        }
    }
    for path in [
        root.join("o"),
        root.join("o.control"),
        root.join("r"),
        root.join("r.control"),
        binding::restored_root(root),
        fee_file(&custody, PROTECTED, "group"),
        fee_file(&custody, PROTECTED, "candidate"),
        fee_file(&custody, PROTECTED_OMITTED, "group"),
        fee_file(&custody, PROTECTED_OMITTED, "candidate"),
    ] {
        assert!(
            matches!(fs::symlink_metadata(&path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S02 saved-ready continuation encountered a later-stage record: {}",
            path.display()
        );
    }
    let original = if resume_certified_original {
        let client = private_client_files(&owner.join("runtime-client"));
        assert!(client.contains("context.json") && client.len() > 1);
        assert!(
            private_client_files(&owner.join("runtime-client-concurrent"))
                == ["context.json".to_owned()].into()
        );
        Some(RetainedProbe::CertifiedOriginal)
    } else if resume_preview || resume_unknown_no_policy {
        Some(retained_client_original(&owner, resume_unknown_no_policy))
    } else {
        for state in ["runtime-client", "runtime-client-concurrent"] {
            let path = owner.join(state);
            match fs::symlink_metadata(&path) {
                Ok(_) => require_empty_private_directory(&path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => panic!("S02 retained client state metadata: {error}"),
            }
        }
        None
    };
    require_empty_private_directory(&root.join("fee-protected"));
    assert!(
        fs::symlink_metadata(root.join("protected-history-trust.json"))
            .unwrap()
            .is_file()
    );
    check_retained_service_inputs(root);
    original
}

struct Fixture<'a> {
    native: &'a Request,
    environment: SetupEnvironment<'a>,
    account: AccountBinding,
    request: CreateWallet,
    vault: Id,
    secret: Zeroizing<Vec<u8>>,
    helper: PinnedFile,
    services: ServiceSettings,
    provider: cec_core::pndr_p6_binding::Binding,
    card: KitTrust,
}
impl Fixture<'_> {
    fn credential(&self) -> Credential<'_> {
        Credential::Password {
            slot: SLOT,
            password: &self.secret,
        }
    }

    fn runtime_config(&self) -> OwnerRuntimeConfig {
        let root = &self.native.root;
        let ledger = self.environment.genesis.ledger();
        let context = ledger.context();
        let owner = &self.request.directory;
        OwnerRuntimeConfig {
            schema: crate::pndr_owner_runtime::SCHEMA.into(),
            owner_root: owner.clone(),
            wallet_directory: owner.join("wallet"),
            restored_indexed_directory: None,
            keyring_directory: owner.join("keyring"),
            socket: root.join("o"),
            open_mode: OpenMode::Published,
            receive_only: false,
            receive_only_external_abort_trade_hex: None,
            expected: ContextBinding {
                network_hex: hex::encode(context.network),
                config_hex: hex::encode(context.config),
                profile_hex: hex::encode(context.profile),
                genesis_hex: hex::encode(ledger.genesis_hash()),
            },
            own_contact_root_hex: hex::encode(self.card.receive_root),
            own_change_root_hex: hex::encode(self.card.change_root),
            engine_genesis: PinnedFile {
                path: self.native.engine_genesis.clone().unwrap(),
                sha256_hex: self.native.engine_genesis_sha256_hex.clone().unwrap(),
            },
            profile_directory: self.native.profile_directory.clone().unwrap(),
            history_helper: self.helper.clone(),
            history_blocks: self.environment.history_blocks.into(),
            public_pages: owner.join("public-pages"),
            contact_history_worker: role(&self.provider, "contact"),
            seal_worker: role(&self.provider, "seal"),
            escrow_worker: None,
            swap_external: None,
            swap_claim_continuation: None,
            swap_fund_continuation: None,
            services: self.services.clone(),
            release: ReleaseSettings::Local {
                authorization: self.native.authorization.clone().unwrap(),
                api_address: self.native.api().to_string(),
                maximum_response_bytes: RESPONSE_LIMIT,
                timeout_ms: 30_000,
            },
            requests: None,
            startup_timeout_seconds: 300,
            proof_timeout_seconds: 300,
            seal_timeout_ms: 30_000,
            history_target: self.native.history_height,
            gui_s18_receiver_discovery: None,
            s22_initial_funding: None,
        }
    }

    fn trust_input(&self, pin: &PinnedFile, mode: GuardMode) -> NativeTrustInput {
        NativeTrustInput::new(
            id(&pin.sha256_hex),
            "S02 signed and independently captured successor".into(),
            pin.path.clone(),
            self.environment.history_helper.into(),
            self.environment.engine_genesis.into(),
            self.environment.history_blocks.into(),
            self.native.root.join("owner-chain-guard"),
            mode,
        )
        .unwrap()
    }

    fn open_at(
        &self,
        deadline: Instant,
        mode: GuardMode,
        history: Option<&SignedHistory>,
    ) -> (NativeWallet, crate::interactive_authority::Session) {
        let (mut wallet, session) =
            NativeWallet::begin_open(&self.native.root.join("owner"), self.vault)
                .unwrap()
                .open(
                    self.credential(),
                    &self.account,
                    &self.request,
                    &self.environment,
                )
                .unwrap();
        let mut config = self.runtime_config();
        let pin = if let Some(history) = history {
            config.history_target = Some(history.history_height);
            &history.history_pin
        } else {
            self.native.history_pin.as_ref().unwrap()
        };
        wallet
            .provision_chain_trust(
                &session,
                self.environment.genesis.clone(),
                &self.trust_input(pin, mode),
                deadline,
            )
            .unwrap();
        wallet.start(&session, config, deadline).unwrap();
        (wallet, session)
    }

    fn open_restored(
        &self,
        history: Option<(u64, &PinnedFile)>,
        deadline: Instant,
    ) -> (NativeWallet, crate::interactive_authority::Session, u64) {
        self.open_restored_with(history, deadline, |_| {})
    }

    fn open_restored_with(
        &self,
        history: Option<(u64, &PinnedFile)>,
        deadline: Instant,
        start_services: impl FnOnce(&SelectedOwner),
    ) -> (NativeWallet, crate::interactive_authority::Session, u64) {
        let root = &self.native.root;
        let (mut wallet, session) = NativeWallet::begin_open(&root.join("owner"), self.vault)
            .unwrap()
            .open_recovered(
                self.credential(),
                &self.account,
                &self.request,
                &self.environment,
            )
            .unwrap();
        let selected = wallet.selected(&session).unwrap();
        let mut config = selected.configure_restored(self.runtime_config()).unwrap();
        start_services(selected);
        let settings = config.services.clone();
        assert_eq!(config.socket, root.join("r"));
        let restored_floor = config.history_target.unwrap();
        let fresh;
        let (height, pin) = match history {
            Some(target) => target,
            None => {
                let output = root.join("fee-protected");
                crate::pndr_owner_setup::write_new(
                    &output.join("await-restored-history.json"),
                    &serde_json::to_vec(&json!({"restored_floor":restored_floor})).unwrap(),
                )
                .unwrap();
                fresh = wait_for_history::<SignedHistory>(
                    &output.join("restored-history.json"),
                    deadline,
                );
                check_history_pin(root, "restored", fresh.history_height, &fresh.history_pin);
                (fresh.history_height, &fresh.history_pin)
            }
        };
        assert!(
            height >= restored_floor,
            "S02 restored history must cover its authenticated floor"
        );
        config.history_target = Some(height);
        wallet
            .provision_chain_trust(
                &session,
                self.environment.genesis.clone(),
                &self.trust_input(pin, GuardMode::Open),
                deadline,
            )
            .unwrap();
        let start = wallet
            .recovered_start_preview(
                &session,
                &self.request,
                &self.environment,
                &settings,
                false,
                deadline,
            )
            .unwrap();
        let grant = wallet
            .authorize_sensitive(&session, start.authorization_preview(), self.credential())
            .unwrap();
        wallet
            .start_recovered(
                &session,
                start,
                &grant,
                &self.request,
                &self.environment,
                &settings,
                config,
                deadline,
            )
            .unwrap();
        (wallet, session, height)
    }

    fn restore_request(&self, deadline: Instant) -> OwnerRestoreRequest {
        let root = &self.native.root;
        let timeout_seconds = deadline.saturating_duration_since(Instant::now()).as_secs();
        assert!(timeout_seconds > 0);
        let worker = |name: &str| {
            let worker = &self.provider.workers[name];
            ArchiveWorkerPin {
                path: worker.path.clone(),
                sha256: worker.sha256,
            }
        };
        OwnerRestoreRequest {
            kit: KitCheckRequest {
                trust: self.card.clone(),
                factor: RecoveryFactor::SoftwareRecoveryKitV1,
                kit: self.request.directory.join("saved/original-kit.cec"),
                worker: worker("archive"),
                workspace: root.join("restore-workspace"),
            },
            destination: binding::restored_root(root),
            coordinator: root.join("p/c.sock"),
            archive_verifier: worker("verifier"),
            envelope_worker: worker("envelope"),
            provider_worker: worker("provider"),
            history_helper: ArchiveWorkerPin {
                path: self.helper.path.clone(),
                sha256: id(&self.helper.sha256_hex),
            },
            engine_genesis: self.environment.engine_genesis.into(),
            clock: self.services.clock.clone(),
            archive_codec: ArchiveCodecSettings::DposI5LocalV1,
            timeout_seconds,
        }
    }
}

fn typed(operation: Command) -> TypedRuntimeCommand {
    TypedRuntimeCommand::ContactPayment { operation }
}

fn approve(
    wallet: &NativeWallet,
    session: &crate::interactive_authority::Session,
    command: &TypedRuntimeCommand,
) -> crate::interactive_authority::WireAuthorization {
    let preview = wallet.preview_command(session, command).unwrap();
    if let TypedRuntimeCommand::ContactPayment {
        operation: Command::Contribute { request, .. },
    } = command
    {
        let terms = preview.contribution_terms().unwrap();
        let target = request.target().unwrap();
        assert_eq!(terms.target_id_hex, hex::encode(target.identity().unwrap()));
        assert_eq!(terms.added_fee_atoms, request.fee);
        assert_eq!(terms.profile_hex, hex::encode(target.body.context.proof));
        assert!(wallet.approve(session, &preview).is_err());
        wallet
            .approve_contribution(session, &preview, terms)
            .unwrap()
    } else {
        wallet.approve(session, &preview).unwrap()
    }
}

fn deliver(
    wallet: &NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    command: Command,
) -> (RetainedCommand, RuntimeResponse) {
    let retained = client.retain(typed(command)).unwrap();
    let approval = approve(wallet, session, retained.command());
    let response = client
        .deliver_once_authorized(&retained, &approval)
        .unwrap();
    (retained, response)
}

fn contribution(
    funding: &Id,
    fee: u64,
    slot: u8,
    target: &[u8],
    reserve: &[u8],
) -> ContributionRequest {
    ContributionRequest {
        admission: WalletAdmissionPolicy::NoExpiration,
        target_b64: cec_api::encode(target),
        reserve_b64: cec_api::encode(reserve),
        slot,
        certify_only: true,
        funding: vec![hex::encode(funding)],
        review: None,
        fee,
    }
}

struct PayerFunding {
    notes: [Id; 2],
    reserved_original: Option<Id>,
}

fn selected_funding(
    selected: &SelectedOwner,
    request: &CreateWallet,
    environment: &SetupEnvironment<'_>,
    settings: &ServiceSettings,
    resume_certified_original: bool,
    deadline: Instant,
) -> PayerFunding {
    let mut current = selected
        .open_current(request, environment, settings, deadline)
        .unwrap();
    let genesis = environment.genesis.ledger().genesis_hash();
    let mut funding = Vec::new();
    for note in current.wallet.store.nam_notes(None, 64).unwrap() {
        let opening = note.opening().unwrap();
        if note.origin == genesis && opening.asset == cec_nam::note::NATIVE && opening.amount == 300
        {
            funding.push(note.nullifier);
        }
    }
    funding.sort_unstable();
    let notes: [Id; 2] = funding
        .try_into()
        .ok()
        .expect("S02 payer funding count changed");
    let reserved_original = if resume_certified_original {
        Some(
            current
                .wallet
                .store
                .lock_data(&notes[0])
                .unwrap()
                .unwrap()
                .original,
        )
    } else {
        current
            .wallet
            .pndr_nam_eligible_data(&mut current.view, notes[0])
            .unwrap();
        None
    };
    current
        .wallet
        .pndr_nam_eligible_data(&mut current.view, notes[1])
        .unwrap();
    PayerFunding {
        notes,
        reserved_original,
    }
}

fn fee_evidence(
    client: &RuntimeClient,
    retained: &RetainedCommand,
    command: &str,
    deadline: Instant,
) -> pndr_api::FeeReleaseEvidence {
    let mut last = String::new();
    let mut last_report = Instant::now();
    eprintln!("S02_FEE_EVIDENCE status=OBSERVING");
    while Instant::now() < deadline {
        let status = match client.query_original(retained) {
            Ok(response) => {
                assert!(
                    response.status != ResponseStatus::Refused,
                    "S02 approved original refused: {}",
                    response_code(&response)
                );
                match observe_fee_evidence(client, command) {
                    Ok(evidence) => {
                        eprintln!("S02_FEE_EVIDENCE status=OBSERVED");
                        return evidence;
                    }
                    Err(error) => format!("EVIDENCE_{error}"),
                }
            }
            Err(error) => format!("QUERY_{error}"),
        };
        if status != last || last_report.elapsed() >= Duration::from_secs(10) {
            eprintln!("S02_FEE_EVIDENCE status={status}");
            last = status;
            last_report = Instant::now();
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!("S02 original protected contribution never acquired exact fee evidence ({last})");
}

fn observe_fee_evidence(
    client: &RuntimeClient,
    command: &str,
) -> std::result::Result<pndr_api::FeeReleaseEvidence, String> {
    let response = client
        .managed_call(
            typed(Command::FeeEvidence {
                command_id: command.into(),
            }),
            None,
        )
        .map_err(|error| error.to_string())?;
    if response.status != ResponseStatus::Observed {
        return Err(format!(
            "{}/{}",
            serde_json::to_string(&response.status).unwrap(),
            response_code(&response)
        ));
    }
    assert!(response.error_code.is_none() && response.command_id.as_deref() == Some(command));
    let Some(Response::FeeEvidence {
        command_id,
        evidence,
    }) = response.contact_payment
    else {
        panic!("wrong S02 fee evidence response");
    };
    assert!(command_id == command && evidence.valid());
    if evidence.group_b64.is_none() {
        return Err("NO_GROUP".into());
    }
    Ok(evidence)
}

fn response_code(response: &RuntimeResponse) -> String {
    serde_json::to_string(&response.error_code).unwrap()
}

fn check_refusal(response: &RuntimeResponse, expected: ResponseCode) {
    assert!(
        matches!(response.status, ResponseStatus::Refused) && response.error_code == Some(expected),
        "S02 unexpected refusal: {}",
        response_code(response)
    );
}

fn check_policy(client: &RuntimeClient, expected: Option<pndr_api::ContributionLimitsSelection>) {
    let Response::ContributionLimits { selection } =
        client.contact_payment(Command::ContributionLimits).unwrap()
    else {
        panic!("wrong native payer limits response");
    };
    assert_eq!(selection, expected);
}

fn retain_contribution(
    custody: &Path,
    evidence: &pndr_api::FeeReleaseEvidence,
    request: &ContributionRequest,
    label: &str,
) -> Vec<u8> {
    let raw = cec_api::decode(evidence.group_b64.as_deref().unwrap(), RESPONSE_LIMIT).unwrap();
    let group = FeeGroup::decode(&raw).unwrap();
    assert_eq!(cec_api::encode(&group.target), request.target_b64);
    assert_eq!(cec_api::encode(&group.reserve), request.reserve_b64);
    assert_eq!(group.additions.len(), 1);
    let addition = &group.additions[0];
    assert_eq!(addition.binding.slot, request.slot);
    let offered = cec_nam::operation::Candidate::decode(&addition.payment).unwrap();
    assert_eq!(offered.body.fee, request.fee);
    assert_eq!(offered.body.nullifiers.len(), 1);
    assert_eq!(
        hex::encode(offered.body.nullifiers[0].bytes()),
        request.funding[0]
    );
    assert_eq!(candidate_id(&addition.payment), evidence.transaction_id_hex);
    retain(&fee_file(custody, label, "group"), &raw);
    retain(&fee_file(custody, label, "candidate"), &addition.payment);
    raw
}

fn wait_for_history<T: serde::de::DeserializeOwned>(path: &Path, deadline: Instant) -> T {
    while Instant::now() < deadline {
        match fs::symlink_metadata(path) {
            Ok(_) => return serde_json::from_slice(&read(path, 4096)).unwrap(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                thread::sleep(Duration::from_millis(200))
            }
            Err(error) => panic!("S02 signed history selection: {error}"),
        }
    }
    panic!("S02 signed history never acquired: {}", path.display());
}

fn check_history_pin(root: &Path, label: &str, height: u64, pin: &PinnedFile) {
    assert_eq!(
        pin.path,
        root.join("fee-protected").join(format!("{label}-pin.json"))
    );
    let pin = IndependentHeaderPin::from_json(&pinned(pin, root, 4096)).unwrap();
    assert_eq!(Some(pin.header_height()), height.checked_add(1));
}

fn request_fee_history(root: &Path, offer: &str, floor: u64) {
    crate::pndr_owner_setup::write_new(
        &root
            .join("fee-protected")
            .join(format!("await-{offer}-history.json")),
        &serde_json::to_vec(&json!({"restored_floor":floor})).unwrap(),
    )
    .unwrap();
}

fn wait_for_fee_history(root: &Path, offer: &str, floor: u64, deadline: Instant) -> SignedHistory {
    let history: SignedHistory = wait_for_history(
        &root
            .join("fee-protected")
            .join(format!("{offer}-history.json")),
        deadline,
    );
    assert!(history.history_height >= floor);
    check_history_pin(root, offer, history.history_height, &history.history_pin);
    history
}

fn watch_terminal_history(root: &Path, deadline: Instant) -> TerminalHistory {
    let facts = wait_for_history::<TerminalHistory>(
        &root.join("fee-protected/terminal-history.json"),
        deadline,
    );
    assert!(facts.group_height > 0 && facts.history_height >= facts.group_height);
    check_history_pin(root, "terminal", facts.history_height, &facts.history_pin);
    facts
}

fn owned_operation(client: &RuntimeClient, command: &str) -> pndr_api::ActivityItem {
    let Response::Operation { operation } = client
        .contact_payment(Command::Query {
            command_id: command.into(),
        })
        .unwrap()
    else {
        panic!("S02 owning original operation unavailable");
    };
    assert_eq!(operation.command_id.as_deref(), Some(command));
    operation
}

struct FeeArtifactHint {
    transaction: String,
    authority_height: u64,
    group_digest: String,
}

impl FeeArtifactHint {
    fn check_evidence(&self, evidence: &pndr_api::FeeReleaseEvidence) {
        assert!(evidence.transaction_id_hex == self.transaction);
        let group = cec_api::decode(
            evidence.group_b64.as_deref().unwrap(),
            cec_core::conditional::MAX_GROUP_BYTES,
        )
        .unwrap();
        assert!(hash(&group) == self.group_digest);
    }
}

fn wait_for_fee_artifact(
    fixture: &Fixture<'_>,
    client: &RuntimeClient,
    original: &RetainedCommand,
    request: &ContributionRequest,
    offer: &'static str,
    deadline: Instant,
) -> FeeArtifactHint {
    let command = original.command_id().unwrap();
    let mut transaction: Option<String> = None;
    let mut last_report = Instant::now();
    eprintln!("S02_FEE_ARTIFACT offer={offer} status=OBSERVING");
    while Instant::now() < deadline {
        let status = if let Some(tx) = &transaction {
            let (result, observation) = fixture.native.node(
                cec_api::Request::GetFeeContribution {
                    tx_id_hex: tx.clone(),
                },
                deadline.min(Instant::now() + Duration::from_secs(8)),
            );
            match result {
                Ok(value) => {
                    let target = request.target_id_hex().unwrap();
                    assert!(value["tx_id_hex"].as_str() == Some(tx.as_str()));
                    assert!(value["target_id_hex"].as_str() == Some(target.as_str()));
                    let raw = cec_api::decode(
                        value["group_b64"].as_str().unwrap(),
                        cec_core::conditional::MAX_GROUP_BYTES,
                    )
                    .unwrap();
                    let group = FeeGroup::decode(&raw).unwrap();
                    assert!(cec_api::encode(&group.target) == request.target_b64);
                    assert!(cec_api::encode(&group.reserve) == request.reserve_b64);
                    assert!(group.publish.is_none() && group.additions.len() == 1);
                    let addition = &group.additions[0];
                    assert!(candidate_id(&addition.payment).as_str() == tx);
                    assert!(addition.binding.target == id(&target));
                    assert!(addition.binding.contribution == id(tx));
                    assert_eq!(addition.binding.slot, request.slot);
                    let tag = cec_core::certificate::Certificate::authority_tag_from_bytes(
                        &addition.certificate,
                    )
                    .unwrap()
                    .unwrap();
                    eprintln!(
                        "S02_FEE_ARTIFACT offer={offer} status=RETAINED_HINT authority_height={}",
                        tag.effective_height
                    );
                    return FeeArtifactHint {
                        transaction: tx.clone(),
                        authority_height: tag.effective_height,
                        group_digest: hash(&raw),
                    };
                }
                Err(code) => format!("{observation}_{}", code as u16),
            }
        } else {
            match client.query_original(original) {
                Ok(response) if response.status == ResponseStatus::Observed => {
                    let Some(Response::Operation { operation }) = response.contact_payment else {
                        panic!("wrong S02 {offer} original observation");
                    };
                    assert!(operation.command_id.as_deref() == Some(command));
                    assert!(operation.contribution.as_ref() == Some(request));
                    transaction = operation.transaction_id_hex;
                    "OWING_ORIGINAL".into()
                }
                Ok(response) => {
                    assert!(
                        response.status != ResponseStatus::Refused,
                        "S02 {offer} original refused: {}",
                        response_code(&response)
                    );
                    response_code(&response)
                }
                Err(error) => error.to_string(),
            }
        };
        if last_report.elapsed() >= Duration::from_secs(10) {
            eprintln!("S02_FEE_ARTIFACT offer={offer} status={status}");
            last_report = Instant::now();
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!("S02 exact {offer} original node artifact was unavailable");
}

fn reserved_atoms(client: &RuntimeClient) -> u128 {
    let balances = client.ordinary_balances().unwrap();
    balances
        .assets
        .iter()
        .find(|balance| balance.asset == cec_nam::note::NATIVE)
        .unwrap()
        .reserved_inputs
        .atomic()
        .0
}

fn verify_wallet_disposition(
    fixture: &Fixture<'_>,
    client_root: &Path,
    selection: pndr_api::ContributionLimitsSelection,
    originals: [(&str, &str, FinancialState); 2],
    facts: &TerminalHistory,
    deadline: Instant,
) -> Value {
    let started = Instant::now();
    let root = &fixture.native.root;
    let (wallet, session, _) =
        fixture.open_restored(Some((facts.history_height, &facts.history_pin)), deadline);
    let client = wallet
        .runtime_client(&session, &root.join("r"), client_root)
        .unwrap();
    reach_terminal_cut(&wallet, &session, &client, facts, deadline);
    for (command, transaction, disposition) in originals {
        let operation = owned_operation(&client, command);
        assert_eq!(operation.transaction_id_hex.as_deref(), Some(transaction));
        assert!(operation.verified_height >= facts.group_height);
        assert!(
            operation.financial == disposition,
            "S02 unexpected authenticated wallet contribution disposition"
        );
        assert!(operation.initial_protection == pndr_api::InitialProtection::Established);
    }
    check_policy(&client, Some(selection));
    let after = reserved_atoms(&client);
    assert_eq!(after, 0);
    wallet.close().unwrap();
    json!({"winner_verified_final":true,"omitted_retired_uncollected":true,
           "reserved_input_atoms_after":after.to_string(), "wallet_disposition_ms":started.elapsed().as_millis(),
           "group_height":facts.group_height,"verified_height":facts.history_height, "signed_height":facts.history_height+1})
}

fn reach_terminal_cut(
    wallet: &NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    facts: &TerminalHistory,
    deadline: Instant,
) {
    if client.status_details().unwrap().verified_height < facts.history_height {
        let sync = client.sync().unwrap();
        let approval = approve(wallet, session, sync.command());
        assert!(matches!(
            client
                .deliver_once_authorized(&sync, &approval)
                .unwrap()
                .status,
            ResponseStatus::Accepted
        ));
        while client.status_details().unwrap().verified_height < facts.history_height {
            assert!(
                Instant::now() < deadline,
                "S02 protected wallet never reached the signed terminal cut"
            );
            thread::sleep(Duration::from_millis(200));
        }
    }
}

fn handoff(fixture: &Fixture<'_>, deadline: Instant) -> Vec<u8> {
    let root = &fixture.native.root;
    let owner_root = root.join("owner");
    let restored = binding::restored_root(root);
    crate::pndr_owner_setup::private_directory(restored.parent().unwrap()).unwrap();
    let (mut recovery, session) = NativeWallet::begin_open(&owner_root, fixture.vault)
        .unwrap()
        .open_recovery(fixture.credential())
        .unwrap();
    let action = recovery
        .recovery_preview(
            &session,
            &fixture.account,
            &fixture.request,
            &fixture.environment,
            fixture.restore_request(deadline),
            &fixture.request.directory.join("saved/original-card.cec"),
            false,
        )
        .unwrap();
    recovery
        .restore(
            &session,
            action,
            fixture.credential(),
            &fixture.account,
            &fixture.request,
            &fixture.environment,
        )
        .unwrap();
    recovery.close().unwrap();
    let fence = read(&restored.join("same-pair-fence"), 262144);
    assert!(!fence.is_empty());
    assert!(restored.join("restore-complete").is_file());
    fence
}

fn recovered_budget(
    fixture: &Fixture<'_>,
    selection: pndr_api::ContributionLimitsSelection,
    original_command: &str,
    winner: &pndr_api::FeeReleaseEvidence,
    target_id: &str,
    winning_group: &[u8],
    blocked: ContributionRequest,
    deadline: Instant,
) -> Value {
    let started = Instant::now();
    let root = &fixture.native.root;
    let restored = binding::restored_root(root);
    let fence = handoff(fixture, deadline);
    let source_recovery_ms = started.elapsed().as_millis();
    let opened = Instant::now();
    let (wallet, session, restored_started_at) = fixture.open_restored(None, deadline);
    let client_root = restored.join("runtime-client");
    crate::pndr_owner_setup::new_directory(&client_root).unwrap();
    let client = wallet
        .runtime_client(&session, &root.join("r"), &client_root)
        .unwrap();
    check_policy(&client, Some(selection));
    let operation = owned_operation(&client, original_command);
    assert_eq!(
        operation.transaction_id_hex.as_deref(),
        Some(winner.transaction_id_hex.as_str())
    );
    let refused = deliver(
        &wallet,
        &session,
        &client,
        Command::Contribute {
            command_id: client.new_contact_command_id().unwrap(),
            request: blocked.clone(),
        },
    )
    .1;
    check_refusal(&refused, ResponseCode::ContributionLimitExceeded);
    let reopened_ms = opened.elapsed().as_millis();

    // The fixture operator makes a new selection through normal exact consent.
    // The earlier command retains its own V1 terms while the second input
    // funds a distinct V2 offer that will be omitted from the submitted group.
    let selected = pndr_api::ContributionLimitsSelection {
        generation: selection.generation + 1,
        limits: ContributionLimits {
            window_blocks: selection.limits.window_blocks,
            max_fee_atoms: OFFER_FEE + OMIT_FEE,
            max_offers: 2,
            max_pending: 2,
        },
    };
    let policy_response = deliver(
        &wallet,
        &session,
        &client,
        Command::SetContributionLimits {
            expected_generation: selection.generation,
            limits: selected.limits,
        },
    )
    .1;
    assert!(
        !matches!(policy_response.status, ResponseStatus::Refused),
        "S02 second payer policy refusal: {}",
        response_code(&policy_response)
    );
    check_policy(&client, Some(selected));
    let omitted_command = client.new_contact_command_id().unwrap();
    let prepared = Instant::now();
    let (omitted_request, response) = deliver(
        &wallet,
        &session,
        &client,
        Command::Contribute {
            command_id: omitted_command.clone(),
            request: blocked.clone(),
        },
    );
    assert!(
        matches!(response.status, ResponseStatus::Accepted),
        "S02 omitted offer refusal: {}",
        response_code(&response)
    );
    let hint = wait_for_fee_artifact(
        fixture,
        &client,
        &omitted_request,
        &blocked,
        "omitted",
        deadline,
    );
    let (wallet, client, omitted, omitted_history_reconciliation_ms) =
        match observe_fee_evidence(&client, &omitted_command) {
            Ok(evidence) => (wallet, client, evidence, None),
            Err(reason) => {
                let started = Instant::now();
                let floor = restored_started_at.max(hint.authority_height);
                eprintln!("S02_OMITTED_HISTORY status=REQUESTED floor={floor} reason={reason}");
                request_fee_history(root, "omitted", floor);
                let receipt = client.receipt_file(&omitted_request).unwrap();
                let original_bytes = fs::read(&receipt).unwrap();
                let request_digest = omitted_request.request_sha256_hex();
                drop(client);
                wallet.close().unwrap();
                let history = wait_for_fee_history(root, "omitted", floor, deadline);
                let (wallet, session, _) = fixture.open_restored(
                    Some((history.history_height, &history.history_pin)),
                    deadline,
                );
                let client = wallet
                    .runtime_client(&session, &root.join("r"), &client_root)
                    .unwrap();
                check_policy(&client, Some(selected));
                let original = load_exact_contribution(&client, &omitted_command, &blocked);
                assert!(original.request_sha256_hex() == request_digest);
                let evidence = fee_evidence(&client, &original, &omitted_command, deadline);
                assert!(fs::read(&receipt).unwrap() == original_bytes);
                (
                    wallet,
                    client,
                    evidence,
                    Some(started.elapsed().as_millis()),
                )
            }
        };
    hint.check_evidence(&omitted);
    let omitted_certified_ms = prepared.elapsed().as_millis();
    assert_ne!(winner.transaction_id_hex, omitted.transaction_id_hex);
    let before = reserved_atoms(&client);
    assert_eq!(before, 600);
    wallet.close().unwrap();

    let custody = root.join("fee-custody");
    let omitted_group = retain_contribution(&custody, &omitted, &blocked, PROTECTED_OMITTED);
    let output = root.join("fee-protected");
    let settlement_started = Instant::now();
    crate::pndr_owner_setup::write_new(&output.join("await-settlement.json"), &serde_json::to_vec(&json!({
         "target_id":target_id, "winning_id":winner.transaction_id_hex, "omitted_id":omitted.transaction_id_hex,
         "group_sha256":hash(winning_group), "group_bytes":winning_group.len(),
    })).unwrap()).unwrap();
    let terminal = watch_terminal_history(root, deadline);
    let settlement_to_signed_ms = settlement_started.elapsed().as_millis();
    let disposition = verify_wallet_disposition(
        fixture,
        &client_root,
        selected,
        [
            (
                original_command,
                &winner.transaction_id_hex,
                FinancialState::VerifiedFinal,
            ),
            (
                &omitted_command,
                &omitted.transaction_id_hex,
                FinancialState::RetiredUncollected,
            ),
        ],
        &terminal,
        deadline,
    );
    json!({"same_pair_fence_sha256":hash(&fence),"restoration_ms":source_recovery_ms,
           "recovered_actor_open_and_budget_ms":reopened_ms, "recovered_actor_start_history_height":restored_started_at,
           "policy_generation":selection.generation,
           "selected_terminal_policy_generation":selected.generation,
           "exact_original_restored":true,"independently_funded_new_offer_refused":true,
           "omitted_id":omitted.transaction_id_hex, "omitted_offer_atoms":OMIT_FEE,
           "omitted_group_sha256":hash(&omitted_group),
           "omitted_approval_and_certificate_ms":omitted_history_reconciliation_ms.is_none().then_some(omitted_certified_ms),
           "omitted_history_reconciliation_ms":omitted_history_reconciliation_ms,
           "reserved_input_atoms_before":before.to_string(),
           "settlement_to_signed_ms":settlement_to_signed_ms,
           "disposition":disposition})
}

fn check_recovered_original(
    client: &RuntimeClient,
    expected: &RecoveryOriginal,
    disposition: FinancialState,
) -> pndr_api::ActivityItem {
    let operation = owned_operation(client, &expected.command);
    assert!(operation.contribution.as_ref() == Some(&expected.request));
    assert_eq!(
        operation.transaction_id_hex.as_deref(),
        Some(expected.transaction.as_str())
    );
    assert_eq!(operation.request_id, expected.request_id);
    assert_eq!(operation.fee, Some(expected.request.fee));
    assert!(operation.financial == disposition);
    assert!(operation.initial_protection == pndr_api::InitialProtection::Established);
    let Response::Activity { items, next_after } = client
        .contact_payment(Command::Activity {
            after: None,
            limit: pndr_api::MAX_ACTIVITY,
        })
        .unwrap()
    else {
        panic!("S03 restored activity unavailable");
    };
    assert!(next_after.is_none());
    let mut outgoing = items
        .iter()
        .filter(|item| item.direction == pndr_api::ActivityDirection::Outgoing);
    assert!(
        outgoing
            .next()
            .is_some_and(|item| item.command_id == operation.command_id)
    );
    assert!(outgoing.next().is_none());
    operation
}

fn recover_with_coordinator_restart(
    fixture: &Fixture<'_>,
    coordinator: &PinnedFile,
    original_process: ServiceProcess,
    mut lookup: TerminalLookup,
    excess: ContributionRequest,
    winning_group: &[u8],
    deadline: Instant,
) -> Value {
    let root = &fixture.native.root;
    let output = root.join("fee-protected");
    let restored = binding::restored_root(root);
    let handoff_started = Instant::now();
    BEFORE_FENCE.with(|slot| *slot.borrow_mut() = Some(None));
    let fence = handoff(fixture, deadline);
    let prior_publication = BEFORE_FENCE
        .with(|slot| slot.borrow_mut().take().flatten())
        .unwrap();
    let handoff_ms = handoff_started.elapsed().as_millis();
    let mut replacement = None;
    let opened = Instant::now();
    let mut checked_start = None;
    let (wallet, session, restored_height) =
        fixture.open_restored_with(None, deadline, |selected| {
            let (process, evidence) = restart_coordinator(
                fixture,
                original_process,
                coordinator,
                &fence,
                &prior_publication,
                selected,
                deadline,
            );
            replacement = Some(process);
            checked_start = Some(evidence);
        });
    let actor_started_ms = opened.elapsed().as_millis();
    let mut replacement = replacement.unwrap();
    let client_root = restored.join("runtime-client");
    crate::pndr_owner_setup::new_directory(&client_root).unwrap();
    let client = wallet
        .runtime_client(&session, &root.join("r"), &client_root)
        .unwrap();
    *BUDGET_OBSERVATION.lock().unwrap() = Some(None);
    check_policy(&client, Some(lookup.policy));
    assert_eq!(
        BUDGET_OBSERVATION.lock().unwrap().take(),
        Some(Some((u128::from(OFFER_FEE), 1, 1)))
    );
    let original = &lookup.original;
    let verification_started = Instant::now();
    check_recovered_original(&client, original, FinancialState::OutcomeUncertain);
    let recovered =
        observe_fee_evidence(&client, &original.command).expect("S03 exact certified original");
    assert_eq!(recovered.transaction_id_hex, original.transaction);
    let group = cec_api::decode(recovered.group_b64.as_ref().unwrap(), RESPONSE_LIMIT).unwrap();
    assert!(
        group == winning_group,
        "S03 original group bytes changed after restart"
    );
    let before = reserved_atoms(&client);
    assert_eq!(before, 300);
    let response = deliver(
        &wallet,
        &session,
        &client,
        new_contribution(&client, excess.clone()),
    )
    .1;
    check_refusal(&response, ResponseCode::ContributionLimitExceeded);
    check_recovered_original(&client, original, FinancialState::OutcomeUncertain);
    assert_eq!(reserved_atoms(&client), before);
    drop(client);
    wallet.close().unwrap();
    let verification_ms = verification_started.elapsed().as_millis();

    let excess = id(&excess.funding[0]);
    retain(&root.join("fee-custody/s03-excess-nullifier"), &excess);
    crate::pndr_owner_setup::write_new(&output.join("await-settlement.json"), &serde_json::to_vec(&json!({
        "target_id":candidate_id(&FeeGroup::decode(winning_group).unwrap().target),
        "winning_id":original.transaction, "group_sha256":hash(winning_group), "group_bytes":winning_group.len(),
    })).unwrap()).unwrap();
    let settlement = Instant::now();
    let terminal = watch_terminal_history(root, deadline);
    let settlement_ms = settlement.elapsed().as_millis();

    lookup.remaining_seconds = deadline.saturating_duration_since(Instant::now()).as_secs();
    assert!(lookup.remaining_seconds > 0);
    let lookup_path = root.join("terminal-lookup-request.json");
    crate::pndr_owner_setup::write_new(&lookup_path, &serde_json::to_vec(&lookup).unwrap())
        .unwrap();
    let child = ChildCommand::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "dpos_s02_fee_fixture::protected::phase",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_DPOS_S03_TERMINAL_LOOKUP", &lookup_path)
        .output()
        .unwrap();
    for (label, bytes) in [("stdout", &child.stdout), ("stderr", &child.stderr)] {
        retain(
            &root.join(format!("runtime-captures/s03-terminal-lookup.{label}")),
            bytes,
        );
    }
    assert!(
        child.status.success(),
        "S03 separate terminal lookup failed: {}",
        child.status
    );
    let stdout = std::str::from_utf8(&child.stdout).unwrap();
    let disposition: Value = serde_json::from_str(
        stdout
            .lines()
            .find_map(|line| {
                line.split_once("S03_TERMINAL_LOOKUP ")
                    .map(|(_, result)| result)
            })
            .unwrap(),
    )
    .unwrap();
    assert_ne!(disposition["pid"], json!(std::process::id()));
    assert_eq!(disposition["verified_height"], terminal.history_height);
    let mut restart = checked_start.unwrap();
    let peer = u32::try_from(restart["replacement"]["pid"].as_u64().unwrap()).unwrap();
    assert_eq!(
        coordinator_identity(peer, &coordinator.path),
        restart["replacement"]
    );
    let stopping = Instant::now();
    replacement.stop_peer(peer, stopping + Duration::from_secs(30));
    drop(replacement);
    assert_ne!(
        process_start(peer).as_deref(),
        restart["replacement"]["start_ticks"].as_str()
    );
    restart["replacement_stop_ms"] = json!(stopping.elapsed().as_millis());
    json!({"same_pair_fence_sha256":hash(&fence), "restoration_ms":handoff_ms,
        "coordinator_restart":restart, "recovered_actor_start_history_height":restored_height,
        "recovered_start_and_history_ms":actor_started_ms, "pending_original_and_budget_ms":verification_ms,
        "policy_generation":lookup.policy.generation, "exact_original_restored":true,
        "independently_funded_new_offer_refused":true, "reserved_input_atoms_before":before.to_string(),
        "settlement_to_signed_ms":settlement_ms, "disposition":disposition})
}

fn terminal_lookup(fixture: &Fixture<'_>, lookup: TerminalLookup, deadline: Instant) -> Value {
    let began = Instant::now();
    let root = &fixture.native.root;
    let facts = watch_terminal_history(root, deadline);
    let client_root = binding::restored_root(root).join("runtime-client");
    let (wallet, session, _) =
        fixture.open_restored(Some((facts.history_height, &facts.history_pin)), deadline);
    let client = wallet
        .runtime_client(&session, &root.join("r"), &client_root)
        .unwrap();
    reach_terminal_cut(&wallet, &session, &client, &facts, deadline);
    let operation =
        check_recovered_original(&client, &lookup.original, FinancialState::VerifiedFinal);
    assert!(operation.verified_height >= facts.group_height);
    *BUDGET_OBSERVATION.lock().unwrap() = Some(None);
    check_policy(&client, Some(lookup.policy));
    assert_eq!(
        BUDGET_OBSERVATION.lock().unwrap().take(),
        Some(Some((u128::from(OFFER_FEE), 1, 0)))
    );
    let after = reserved_atoms(&client);
    assert_eq!(after, 0);
    wallet.close().unwrap();
    json!({"pid":std::process::id(), "winner_verified_final":true, "settled_fee_still_counts":true,
        "reserved_input_atoms_after":after.to_string(), "wallet_disposition_ms":began.elapsed().as_millis(),
        "group_height":facts.group_height, "verified_height":facts.history_height,
        "signed_height":facts.history_height+1})
}

fn new_contribution(client: &RuntimeClient, request: ContributionRequest) -> Command {
    Command::Contribute {
        command_id: client.new_contact_command_id().unwrap(),
        request,
    }
}

fn load_exact_contribution(
    client: &RuntimeClient,
    id: &str,
    request: &ContributionRequest,
) -> RetainedCommand {
    let original = client.load(id).unwrap();
    assert!(matches!(original.command(),
        TypedRuntimeCommand::ContactPayment { operation: Command::Contribute { command_id, request: saved } }
        if command_id == id && saved == request));
    original
}

fn start_protected_offer(
    wallet: &NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    state: &Path,
    request: &ContributionRequest,
    retained_probe: Option<RetainedProbe>,
    selected: pndr_api::ContributionLimitsSelection,
) -> (RetainedCommand, Instant) {
    check_policy(client, None);
    let no_policy = match retained_probe {
        Some(RetainedProbe::Preview(id)) => {
            let original = load_exact_contribution(client, &id, request);
            assert!(client.recorded_response(&original).unwrap().is_none());
            assert!(matches!(
                client.query_original(&original).unwrap().status,
                ResponseStatus::Refused
            ));
            let grant = approve(wallet, session, original.command());
            client.deliver_once_authorized(&original, &grant).unwrap()
        }
        Some(RetainedProbe::UnknownNoPolicy(probes)) => {
            let mut unknown = 0;
            for probe in &probes {
                let original = load_exact_contribution(client, &probe.id, request);
                if client.test_original_receipt_is_unknown(&original).unwrap() {
                    unknown += 1;
                } else {
                    check_refusal(
                        &client.recorded_response(&original).unwrap().unwrap(),
                        ResponseCode::AuthorityGuarded,
                    );
                }
                check_refusal(
                    &client.query_original(&original).unwrap(),
                    ResponseCode::RuntimeRefused,
                );
            }
            assert_eq!(unknown, 1);
            let Response::Activity { items, next_after } = client
                .contact_payment(Command::Activity {
                    after: None,
                    limit: pndr_api::MAX_ACTIVITY,
                })
                .unwrap()
            else {
                panic!("wrong S02 owning activity response");
            };
            assert!(
                next_after.is_none()
                    && items.iter().all(|item| {
                        item.direction == pndr_api::ActivityDirection::Incoming
                            && item.command_id.is_none()
                            && item.contribution.is_none()
                    }),
                "S02 retained no-policy probe has incomplete or outgoing owning activity"
            );
            eprintln!("S02_ORIGINAL_EFFECTS outgoing=0 incoming={}", items.len());
            // The retained receipts preserve their original observations. Only
            // a new command ID can exercise the refusal after these owning reads.
            let new_probe = new_contribution(client, request.clone());
            assert!(
                probes
                    .iter()
                    .all(|probe| new_probe.command_id() != Some(probe.id.as_str()))
            );
            let response = deliver(wallet, session, client, new_probe).1;
            for probe in probes {
                assert!(attempted_probe_records(state, &probe.id) == probe.records);
            }
            response
        }
        None => {
            deliver(
                wallet,
                session,
                client,
                new_contribution(client, request.clone()),
            )
            .1
        }
        Some(RetainedProbe::CertifiedOriginal) => unreachable!(),
    };
    check_refusal(&no_policy, ResponseCode::ContributionLimitsRequired);
    let set = deliver(
        wallet,
        session,
        client,
        Command::SetContributionLimits {
            expected_generation: 0,
            limits: selected.limits,
        },
    )
    .1;
    assert!(
        !matches!(set.status, ResponseStatus::Refused),
        "S02 payer policy refusal: {}",
        response_code(&set)
    );
    check_policy(client, Some(selected));
    let mut changed = request.clone();
    changed.fee += 1;
    let command = new_contribution(client, request.clone());
    let command_id = command.command_id().unwrap().to_owned();
    let original = client.retain(typed(command)).unwrap();
    assert!(client.deliver_once(&original).is_err());
    let wrong_grant = approve(
        wallet,
        session,
        &typed(Command::Contribute {
            command_id: command_id.clone(),
            request: changed,
        }),
    );
    assert!(
        client
            .deliver_once_authorized(&original, &wrong_grant)
            .is_err()
    );
    let grant = approve(wallet, session, original.command());
    let started = Instant::now();
    let cut =
        crate::runtime_client::test_drop_contact_reply_after_workflow(command_id.clone()).unwrap();
    let unknown = client.deliver_once_authorized(&original, &grant).unwrap();
    assert!(matches!(unknown.status, ResponseStatus::Unknown));
    let accepted = cut.lock().unwrap().take().unwrap();
    assert!(
        matches!(accepted.status, ResponseStatus::Accepted),
        "S02 protected offer refusal: {}",
        response_code(&accepted)
    );
    (original, started)
}

fn query_certified_original(
    client: &RuntimeClient,
    request: &ContributionRequest,
    reserved_original: Id,
) -> RetainedCommand {
    let Response::Activity { items, next_after } = client
        .contact_payment(Command::Activity {
            after: None,
            limit: pndr_api::MAX_ACTIVITY,
        })
        .unwrap()
    else {
        panic!("wrong S02 owning activity response");
    };
    assert!(
        next_after.is_none(),
        "S02 original owning activity is incomplete"
    );
    let mut outgoing = items
        .iter()
        .filter(|item| item.direction == pndr_api::ActivityDirection::Outgoing);
    let item = outgoing.next().expect("S02 certified original is absent");
    assert!(
        outgoing.next().is_none(),
        "S02 has multiple owning originals"
    );
    let transaction = hex::encode(reserved_original);
    assert!(
        item.contribution.as_ref() == Some(request)
            && item.transaction_id_hex.as_deref() == Some(transaction.as_str())
            && item.financial == FinancialState::OutcomeUncertain
            && item.initial_protection == pndr_api::InitialProtection::Established,
        "S02 original is not the exact reserved and protected contribution"
    );
    let command_id = item.command_id.as_deref().unwrap();
    let original = load_exact_contribution(client, command_id, request);
    assert!(client.test_original_receipt_is_unknown(&original).unwrap());
    let response = client.query_original(&original).unwrap();
    assert!(
        response.status == ResponseStatus::Observed
            && response.error_code.is_none()
            && response.command_id.as_deref() == Some(command_id)
            && matches!(&response.contact_payment, Some(Response::Operation { operation })
                if operation.command_id.as_deref() == Some(command_id)
                    && operation.transaction_id_hex.as_deref() == Some(transaction.as_str())
                    && operation.contribution.as_ref() == Some(request)),
        "S02 exact original owning query refused or changed: {}",
        response_code(&response)
    );
    eprintln!("S02_CERTIFIED_CONTINUATION status=ORIGINAL_OBSERVED");
    original
}

fn exercise(
    fixture: &Fixture<'_>,
    funding: &PayerFunding,
    resume_saved: bool,
    initial_guard: GuardMode,
    retained_probe: Option<RetainedProbe>,
    restart: Option<(ServiceProcess, &PinnedFile)>,
    deadline: Instant,
) -> Value {
    let root = &fixture.native.root;
    let custody = root.join("fee-custody");
    let target = candidate(&custody, TARGET);
    let reserve = reserve_bytes(&custody);
    let state_a = fixture.request.directory.join("runtime-client");
    let state_b = fixture.request.directory.join("runtime-client-concurrent");
    if retained_probe.is_none() {
        for state in [&state_a, &state_b] {
            if resume_saved && fs::symlink_metadata(state).is_ok() {
                require_empty_private_directory(state);
            } else {
                crate::pndr_owner_setup::new_directory(state).unwrap();
            }
        }
    }
    let (wallet, session) = fixture.open_at(deadline, initial_guard, None);
    let client = wallet
        .runtime_client(&session, &root.join("o"), &state_a)
        .unwrap();
    let concurrent = wallet
        .runtime_client(&session, &root.join("o"), &state_b)
        .unwrap();
    let selected = pndr_api::ContributionLimitsSelection {
        generation: 1,
        limits: ContributionLimits {
            window_blocks: 256,
            max_fee_atoms: OFFER_FEE,
            max_offers: 1,
            max_pending: 1,
        },
    };
    let request = contribution(&funding.notes[0], OFFER_FEE, 0, &target, &reserve);
    let resumed_certified_original =
        matches!(&retained_probe, Some(RetainedProbe::CertifiedOriginal));
    let retained_unknown_no_policy_unchanged = resumed_certified_original
        || matches!(&retained_probe, Some(RetainedProbe::UnknownNoPolicy(_)));
    let (original, started, evidence_deadline) = if resumed_certified_original {
        let started = Instant::now();
        check_policy(&client, Some(selected));
        let original =
            query_certified_original(&client, &request, funding.reserved_original.unwrap());
        (
            original,
            started,
            deadline.min(started + Duration::from_secs(90)),
        )
    } else {
        let (original, started) = start_protected_offer(
            &wallet,
            &session,
            &client,
            &state_a,
            &request,
            retained_probe,
            selected,
        );
        (original, started, deadline)
    };
    let command_id = original.command_id().unwrap().to_owned();
    let receipt = client.receipt_file(&original).unwrap();
    let unknown_cipher = fs::read(&receipt).unwrap();
    let mut winner_history = None;
    let mut winner_hint = None;
    let mut winner_reconciling = None;
    let (wallet, session, client, concurrent) = if resumed_certified_original {
        (wallet, session, client, concurrent)
    } else {
        let hint = wait_for_fee_artifact(fixture, &client, &original, &request, "winner", deadline);
        winner_reconciling = Some(Instant::now());
        let floor = fixture
            .native
            .history_height
            .unwrap()
            .max(hint.authority_height);
        eprintln!("S02_WINNER_HISTORY status=REQUESTED floor={floor}");
        request_fee_history(root, "winner", floor);
        drop(concurrent);
        drop(client);
        wallet.close().unwrap();
        let history = wait_for_fee_history(root, "winner", floor, deadline);
        let (wallet, session) = fixture.open_at(deadline, GuardMode::Open, Some(&history));
        let client = wallet
            .runtime_client(&session, &root.join("o"), &state_a)
            .unwrap();
        check_policy(&client, Some(selected));
        let reopened = load_exact_contribution(&client, &command_id, &request);
        assert!(reopened.request_sha256_hex() == original.request_sha256_hex());
        assert!(client.test_original_receipt_is_unknown(&reopened).unwrap());
        assert!(fs::read(&receipt).unwrap() == unknown_cipher);
        let concurrent = wallet
            .runtime_client(&session, &root.join("o"), &state_b)
            .unwrap();
        winner_history = Some(history);
        winner_hint = Some(hint);
        (wallet, session, client, concurrent)
    };
    // The owning actor serializes network jobs. Observe the exact certificate
    // first so the next refusal demonstrates the durable cap while the first
    // offer remains collectible, independent of the in-flight job limit.
    let evidence = fee_evidence(&client, &original, &command_id, evidence_deadline);
    let certificate_ms = started.elapsed().as_millis();
    let winner_history_reconciliation_ms =
        winner_reconciling.map(|time| time.elapsed().as_millis());
    if let Some(hint) = winner_hint {
        hint.check_evidence(&evidence);
    }
    assert!(fs::read(&receipt).unwrap() == unknown_cipher);
    if let Some(expected) = funding.reserved_original {
        assert!(evidence.transaction_id_hex == hex::encode(expected));
    }
    let next = contribution(&funding.notes[1], OMIT_FEE, 1, &target, &reserve);
    let denied = deliver(
        &wallet,
        &session,
        &concurrent,
        new_contribution(&concurrent, next.clone()),
    )
    .1;
    check_refusal(&denied, ResponseCode::ContributionLimitExceeded);
    let request_id = original.local_request_id().to_owned();
    let digest = original.request_sha256_hex().to_owned();
    let pending = restart.as_ref().map(|_| {
        let operation = owned_operation(&client, &command_id);
        assert!(operation.financial == FinancialState::OutcomeUncertain);
        assert!(operation.contribution.as_ref() == Some(&request));
        assert_eq!(
            operation.transaction_id_hex.as_deref(),
            Some(evidence.transaction_id_hex.as_str())
        );
        assert_eq!(reserved_atoms(&client), 300);
        RecoveryOriginal {
            command: command_id.clone(),
            transaction: evidence.transaction_id_hex.clone(),
            request_id: operation.request_id,
            request: request.clone(),
        }
    });
    drop(concurrent);
    drop(client);
    wallet.close().unwrap();
    let reopen_started = Instant::now();
    let (wallet, session) = fixture.open_at(deadline, GuardMode::Open, winner_history.as_ref());
    let client = wallet
        .runtime_client(&session, &root.join("o"), &state_a)
        .unwrap();
    let reopened = client.load(&request_id).unwrap();
    assert_eq!(reopened.request_sha256_hex(), digest);
    assert!(fs::read(&receipt).unwrap() == unknown_cipher);
    check_policy(&client, Some(selected));
    let after = fee_evidence(&client, &reopened, &command_id, deadline);
    assert_eq!(after.transaction_id_hex, evidence.transaction_id_hex);
    assert_eq!(after.group_b64, evidence.group_b64);
    assert!(client.deliver_once(&reopened).is_err());
    let denied = deliver(
        &wallet,
        &session,
        &client,
        new_contribution(&client, next.clone()),
    )
    .1;
    check_refusal(&denied, ResponseCode::ContributionLimitExceeded);
    let reopened_ms = reopen_started.elapsed().as_millis();
    wallet.close().unwrap();
    let target_id = candidate_id(&target);
    let raw = retain_contribution(&custody, &evidence, &request, PROTECTED);
    let restoration = match (restart, pending) {
        (Some((process, executable)), Some(original)) => {
            let group = FeeGroup::decode(&raw).unwrap();
            let offer = cec_nam::operation::Candidate::decode(&group.additions[0].payment).unwrap();
            let receipt_digest = hash(&unknown_cipher);
            let mut recovery = recover_with_coordinator_restart(
                fixture,
                executable,
                process,
                TerminalLookup {
                    original,
                    policy: selected,
                    remaining_seconds: 0,
                },
                next,
                &raw,
                deadline,
            );
            assert!(fs::read(&receipt).unwrap() == unknown_cipher);
            recovery["retained_original"] = json!({
                "request_sha256": digest, "unknown_receipt_sha256": receipt_digest,
                "target_id": target_id, "reserve_sha256": hash(&group.reserve),
                "candidate_sha256": hash(&group.additions[0].payment), "proof_sha256": hash(&offer.proof),
                "group_sha256": hash(&raw), "added_fee_atoms": request.fee,
                "admission": request.admission, "required_until": fixture.services.required_until,
            });
            recovery
        }
        (None, None) => recovered_budget(
            fixture,
            selected,
            &command_id,
            &evidence,
            &target_id,
            &raw,
            next,
            deadline,
        ),
        _ => unreachable!(),
    };
    json!({"phase":"protected","ok":true,"approval_and_certificate_ms":(!resumed_certified_original).then_some(certificate_ms),"same_runtime_reopen_ms":reopened_ms,
           "resumed_certified_original":resumed_certified_original,"certificate_reconciliation_ms":resumed_certified_original.then_some(certificate_ms),
           "winner_history_reconciliation_ms":winner_history_reconciliation_ms,
           "target_id":target_id,"protected_id":evidence.transaction_id_hex,
           "group_sha256":hash(&raw),"group_bytes":raw.len(),"fee_atoms":OFFER_FEE,
           "presented_s02_terms":{"target_id":target_id,"profile_hex":hex::encode(request.target().unwrap().body.context.proof),"added_fee_atoms":OFFER_FEE},
           "no_policy_refused":true,"retained_unknown_no_policy_unchanged":retained_unknown_no_policy_unchanged,
           "no_approval_refused":true,"changed_fee_grant_refused":true,
           "second_client_limit_refused":true,"reopened_actor_limit_refused":true,"same_original_retained":true,
           "original_reply_suppressed_after_accepted_workflow":true,"unknown_receipt_unchanged":true,
           "group_height":restoration["disposition"]["group_height"],"winner_verified_final":restoration["disposition"]["winner_verified_final"],
           "omitted_retired_uncollected":restoration["disposition"]["omitted_retired_uncollected"],"restored_generation":restoration})
}

#[test]
#[ignore = "requires selected S02 live chain and correctly isolated protected provider roles"]
fn phase() {
    let file =
        std::path::PathBuf::from(std::env::var_os("CEC_DPOS_S02_PROTECTED_REQUEST").unwrap());
    let mut value: Value = serde_json::from_slice(&read(&file, 64 * 1024)).unwrap();
    let fields = value.as_object_mut().unwrap();
    let coordinator: PinnedFile =
        serde_json::from_value(fields.remove("coordinator").unwrap()).unwrap();
    let coordinator_recovery: bool = fields
        .remove("coordinator_recovery")
        .map(|value| serde_json::from_value(value).unwrap())
        .unwrap_or(false);
    let resume_enrolled: bool = fields
        .remove("resume_enrolled_before_protection")
        .map(|value| serde_json::from_value(value).unwrap())
        .unwrap_or(false);
    let resume_saved: bool = fields
        .remove("resume_saved_before_contribution")
        .map(|value| serde_json::from_value(value).unwrap())
        .unwrap_or(false);
    let open_guard: bool = fields
        .remove("open_retained_chain_guard")
        .map(|value| serde_json::from_value(value).unwrap())
        .unwrap_or(false);
    let resume_preview: bool = fields
        .remove("resume_retained_preview")
        .map(|value| serde_json::from_value(value).unwrap())
        .unwrap_or(false);
    let resume_unknown_no_policy: bool = fields
        .remove("resume_unknown_no_policy")
        .map(|value| serde_json::from_value(value).unwrap())
        .unwrap_or(false);
    let resume_certified_original: bool = fields
        .remove("resume_certified_original")
        .map(|value| serde_json::from_value(value).unwrap())
        .unwrap_or(false);
    assert!(!(resume_enrolled && resume_saved));
    assert!(!open_guard || resume_saved);
    let retained_modes = [
        resume_preview,
        resume_unknown_no_policy,
        resume_certified_original,
    ]
    .into_iter()
    .filter(|selected| *selected)
    .count();
    assert!(retained_modes <= 1);
    assert!(retained_modes == 0 || open_guard);
    let resume = resume_enrolled || resume_saved;
    assert!(
        !coordinator_recovery || !resume,
        "S03 selection must be fresh"
    );
    let setup_height: Option<u64> = fields
        .remove("setup_history_height")
        .map(|value| serde_json::from_value(value).unwrap());
    assert_eq!(setup_height.is_some(), resume);
    let native: Request = serde_json::from_value(value).unwrap();
    let root = &native.root;
    assert_eq!(native.phase, "protected");
    assert!(cec_core::dpos_s02_candidate::checked_run_root(root));
    assert!(file.starts_with(root) && file.canonicalize().unwrap() == file);
    crate::pndr_owner_setup::private_directory(root).unwrap();
    let terminal: Option<TerminalLookup> =
        std::env::var_os("CEC_DPOS_S03_TERMINAL_LOOKUP").map(|path| {
            let path = PathBuf::from(path);
            assert!(coordinator_recovery && path == root.join("terminal-lookup-request.json"));
            serde_json::from_slice(&read(&path, 64 * 1024)).unwrap()
        });
    if resume_enrolled {
        check_pre_protection_continuation(root);
    }
    let retained_probe = resume_saved
        .then(|| {
            check_saved_ready_continuation(
                root,
                open_guard,
                resume_preview,
                resume_unknown_no_policy,
                resume_certified_original,
            )
        })
        .flatten();
    let configured_timeout = native.timeout_seconds.unwrap_or(900);
    let timeout = terminal.as_ref().map_or(configured_timeout, |request| {
        request.remaining_seconds.min(configured_timeout)
    });
    assert!((1..=1800).contains(&timeout));
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let (genesis, profile) = native.load_genesis(deadline);
    let genesis = std::sync::Arc::new(genesis);
    assert!(genesis.ledger().descriptor().dpos_s02_candidate());
    let authorization = pinned(native.authorization.as_ref().unwrap(), root, 64 * 1024);
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let provider = binding::verify_manifest(&manifest).unwrap();
    let history = root.join("history");
    let helper_path = native.history_helper.as_deref().unwrap();
    let helper = PinnedFile {
        path: helper_path.into(),
        sha256_hex: manifest["native_artifacts"]["observer_sha256_hex"]
            .as_str()
            .unwrap()
            .to_owned(),
    };
    let archive = &provider.workers["archive"];
    let current_height = native.history_height.unwrap();
    let original_height = setup_height.unwrap_or(current_height);
    assert!(original_height > 0 && original_height <= current_height);
    let environment = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: helper_path,
        engine_genesis: native.engine_genesis.as_deref().unwrap(),
        history_blocks: &history,
        original_height,
        archive_worker: ArchiveWorkerPin {
            path: archive.path.clone(),
            sha256: archive.sha256,
        },
    };
    let owner = root.join("owner");
    let identity: Value =
        serde_json::from_slice(&read(&root.join("owner-identity.json"), 2048)).unwrap();
    let key = id(identity["owner_key_hex"].as_str().unwrap());
    assert_eq!(key, provider.owners[0].owner_key);
    assert_eq!(
        identity["network_id_hex"],
        hex::encode(genesis.ledger().context().network)
    );
    let secret = Zeroizing::new(read(&root.join("owner-password.bin"), 32));
    let credential = || Credential::Password {
        slot: SLOT,
        password: &secret,
    };
    let vault = id(identity["vault_id_hex"].as_str().unwrap());
    let mut setup = ProtectedSetup::open(&owner, vault, credential()).unwrap();
    let context = genesis.ledger().context();
    let account = AccountBinding {
        context: AccountContext::from_setup(&environment),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: id(identity["backend_id_hex"].as_str().unwrap()),
            version: 1,
            genesis: genesis.ledger().genesis_hash(),
            configuration: context.config,
            profile: context.profile,
        },
    };
    let create = CreateWallet {
        command_id: hex::decode(identity["setup_command_id_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        directory: binding::owner_root(root),
        transport: TransportMode::Off,
    };
    let selected = if resume || terminal.is_some() {
        setup
            .selected_owner(credential(), &account, &create, &environment)
            .unwrap()
    } else {
        setup
            .initialize(credential(), &account, &create, &environment)
            .unwrap();
        setup
            .enroll(credential(), &account, &create, &environment)
            .unwrap()
    };
    assert_eq!(selected.public_owner().unwrap(), key);
    let (mut process, service_settings) = if terminal.is_some() {
        (None, service_settings(root, &selected, &provider))
    } else {
        let (process, settings) =
            services(root, &selected, &coordinator, &provider, resume, deadline);
        (Some(process), settings)
    };
    let history_trust = root.join("protected-history-trust.json");
    let trust = profile.trust();
    if terminal.is_none() {
        retain(&history_trust,&serde_json::to_vec(&json!({"schema":DPOS_S02_HISTORY_SOURCE_SCHEMA,
        "history":{"schema":CURRENT_HISTORY_SOURCE_SCHEMA,"profile":binding::PROFILE,
            "source":{"schema":HISTORY_SOURCE_SCHEMA,"address":native.api(),"engine_genesis_sha256_hex":native.engine_genesis_sha256_hex},
            "genesis_artifact_hex":hex::encode(trust.genesis.artifact),"proof_hex":hex::encode(trust.genesis.proof),
            "policy_hex":hex::encode(trust.genesis.policy),"descriptor_hex":hex::encode(trust.descriptor),
            "local_authorization_b64":cec_api::encode(&authorization)},
        "history_helper_path":helper.path,"history_helper_sha256_hex":helper.sha256_hex,"binding":manifest["pndr_binding"],
        })).unwrap());
    }
    let card = if resume_saved || terminal.is_some() {
        selected.retained_recovery_trust().unwrap()
    } else {
        let ready = selected
            .protect(
                &create,
                &environment,
                service_settings.clone(),
                history_trust,
            )
            .unwrap();
        let saved = create.directory.join("saved");
        crate::pndr_owner_setup::new_directory(&saved).unwrap();
        let checked = selected
            .save_recovery(
                &ready,
                &saved.join("original-kit.cec"),
                &saved.join("original-card.cec"),
            )
            .unwrap();
        assert!(checked.report.read_back_authenticated);
        let status = selected.protection_status(&ready).unwrap();
        assert_eq!(status.state, SetupState::ReadyToReceive);
        assert!(status.service_protection_verified);
        ready.recovery_card()
    };
    assert_eq!(card.required_until, service_settings.required_until);
    let funding = terminal.is_none().then(|| {
        selected_funding(
            &selected,
            &create,
            &environment,
            &service_settings,
            resume_certified_original,
            deadline,
        )
    });
    drop(setup);
    let fixture = Fixture {
        native: &native,
        environment,
        account,
        request: create,
        vault,
        secret,
        helper,
        services: service_settings,
        provider,
        card,
    };
    if let Some(request) = terminal {
        println!(
            "S03_TERMINAL_LOOKUP {}",
            terminal_lookup(&fixture, request, deadline)
        );
        return;
    }
    let initial_guard = if open_guard {
        GuardMode::Open
    } else {
        GuardMode::Create
    };
    let result = exercise(
        &fixture,
        funding.as_ref().unwrap(),
        resume_saved,
        initial_guard,
        retained_probe,
        coordinator_recovery.then(|| (process.take().unwrap(), &coordinator)),
        deadline,
    );
    println!("S02_FEE_RESULT {result}");
}
