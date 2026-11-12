//! Fresh S09 original-factor fixture, independently signed current history and
//! exact source-denied recovery process. This fixture creates no new payments.
use crate::{
    pndr_api::{Command, PaymentLeg, Quote, Response},
    pndr_owner_runtime::{OwnerRuntimeConfig, PinnedFile},
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::{KitTrust, TransportMode},
    protected_setup::{Credential, ProtectedSetup, Protection, SelectedOwner},
    runtime_client::RuntimeClient,
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_w04_w05_s01b_native::{self as base, NativeFixture, ServiceProcess},
};
use cec_core::{Id, cj, pndr_wallet_s09_binding as binding};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(crate) const ROLES_SCHEMA: &str = "cec-wallet-w04-w05-s09-artifacts-v1";
pub(crate) const SLOT: [u8; 16] = [0x59; 16];
pub(crate) fn root() -> &'static Path {
    Path::new(binding::RUN_ROOT)
}
pub(crate) fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}
pub(crate) fn password(device: &str) -> Zeroizing<Vec<u8>> {
    assert!(matches!(device, "a" | "b" | "c"));
    let bytes = Zeroizing::new(
        crate::secret_store::read_private(&Path::new("/inputs").join(device), 32).unwrap(),
    );
    assert_eq!(bytes.len(), 32);
    bytes
}
pub(crate) fn deadline() -> Instant {
    let raw: u64 = std::env::var("CEC_W04_W05_S09_DEADLINE_NS")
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
    assert!(raw > now && raw - now <= 3600 * 1_000_000_000);
    Instant::now() + Duration::from_nanos(raw - now)
}
fn pin(path: PathBuf) -> PinnedFile {
    PinnedFile {
        sha256_hex: hex::encode(Sha256::digest(fs::read(&path).unwrap())),
        path,
    }
}

pub(crate) struct Source {
    pub fixture: NativeFixture,
    pub vault: ProtectedSetup,
    pub account: AccountBinding,
    pub request: CreateWallet,
    pub selected: SelectedOwner,
}
impl Source {
    pub(crate) fn fresh() -> Self {
        assert!(std::env::var_os("CEC_W04_W05_S09_RESUME_INITIALIZED").is_none());
        assert_eq!(std::env::var("CEC_W04_W05_S09").as_deref(), Ok("1"));
        assert!(unsafe { libc::getpid() } <= 2);
        crate::protected_worker::require_tmpfs(Path::new("/")).unwrap();
        crate::protected_worker::require_tmpfs(root()).unwrap();
        assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
        let secret = password("a");
        let mut vault = ProtectedSetup::create(
            &root().join("a/vault"),
            base::random(),
            Protection::Password {
                slot: SLOT,
                password: &secret,
            },
            base::random(),
            base::random(),
            "S09 original master",
        )
        .unwrap();
        let fixture = NativeFixture::build_s09(
            base::selected_roles(ROLES_SCHEMA),
            vault.public_owner().unwrap(),
        );
        assert_eq!(
            fixture
                .genesis
                .ledger()
                .staking()
                .unwrap()
                .config()
                .epoch_blocks(),
            5
        );
        assert_eq!(
            cec_core::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS,
            12000
        );
        let env = fixture.environment();
        let context = fixture.genesis.ledger().context();
        let account = AccountBinding {
            context: AccountContext::from_setup(&env),
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: base::random(),
                version: 1,
                genesis: fixture.genesis.ledger().genesis_hash(),
                configuration: context.config,
                profile: context.profile,
            },
        };
        let request = CreateWallet {
            command_id: [0x59; 16],
            directory: PathBuf::from(binding::OWNER_ROOT),
            transport: TransportMode::Off,
        };
        vault
            .initialize(credential(&secret), &account, &request, &env)
            .unwrap();
        let selected = vault
            .enroll(credential(&secret), &account, &request, &env)
            .unwrap();
        Self {
            fixture,
            vault,
            account,
            request,
            selected,
        }
    }
    /// Continue only the authenticated original Keys/no-backend boundary. The
    /// public genesis/history, original Catalog, stored leaf and operation keys
    /// are retained; no create/initialize or replacement identity is available.
    pub(crate) fn resume_initialized() -> Self {
        assert_eq!(
            std::env::var("CEC_W04_W05_S09_RESUME_INITIALIZED").as_deref(),
            Ok("1")
        );
        assert_eq!(std::env::var("CEC_W04_W05_S09").as_deref(), Ok("1"));
        assert!(unsafe { libc::getpid() } <= 2);
        crate::protected_worker::require_tmpfs(Path::new("/")).unwrap();
        crate::protected_worker::require_tmpfs(root()).unwrap();
        assert!(!root().join("w").exists() && !root().join("p").exists());
        assert!(!root().join("a/vault/account/saved").exists());
        let fixture = recovered_fixture();
        let secret = password("a");
        let directory = root().join("a/vault");
        let id = cec_abci::local_custody::read_marker(&directory)
            .unwrap()
            .unwrap();
        let mut vault = ProtectedSetup::open(&directory, id, credential(&secret)).unwrap();
        let request = CreateWallet {
            command_id: [0x59; 16],
            directory: PathBuf::from(binding::OWNER_ROOT),
            transport: TransportMode::Off,
        };
        let account = vault
            .resume_pre_enrollment_binding(&request, &fixture.environment())
            .unwrap();
        let selected = vault
            .enroll(
                credential(&secret),
                &account,
                &request,
                &fixture.environment(),
            )
            .unwrap();
        eprintln!("S09_PHASE_ORIGINAL_INITIALIZED_ENROLLMENT_CONTINUED");
        Self {
            fixture,
            vault,
            account,
            request,
            selected,
        }
    }
    /// Open only the original enrolled/saved-kit checkpoint. This issues no
    /// enrollment, protection job, archive or saved package replacement.
    pub(crate) fn resume_protected() -> Self {
        assert!(
            std::env::var("CEC_W04_W05_S09_RESUME_PROTECTED").as_deref() == Ok("1")
                || std::env::var("CEC_W04_W05_S09_RESUME_OWNER").as_deref() == Ok("1")
        );
        assert!(std::env::var_os("CEC_W04_W05_S09_RESUME_INITIALIZED").is_none());
        assert!(unsafe { libc::getpid() } <= 2);
        crate::protected_worker::require_tmpfs(root()).unwrap();
        let fixture = recovered_fixture();
        let secret = password("a");
        let directory = root().join("a/vault");
        let id = cec_abci::local_custody::read_marker(&directory)
            .unwrap()
            .unwrap();
        let vault = ProtectedSetup::open(&directory, id, credential(&secret)).unwrap();
        let request = CreateWallet {
            command_id: [0x59; 16],
            directory: PathBuf::from(binding::OWNER_ROOT),
            transport: TransportMode::Off,
        };
        let account = vault
            .verifier_diagnostic_account_binding(&fixture.environment())
            .unwrap();
        let selected = vault
            .recovery_custody(
                credential(&secret),
                &account,
                &request,
                &fixture.environment(),
            )
            .unwrap();
        if std::env::var("CEC_W04_W05_S09_RESUME_OWNER").as_deref() != Ok("1") {
            assert!(
                !directory
                    .join("native-catalog-0000000000000000.enc")
                    .exists()
            );
        }
        eprintln!("S09_PHASE_ORIGINAL_PROTECTED_SOURCE_REOPENED");
        Self {
            fixture,
            vault,
            account,
            request,
            selected,
        }
    }
    pub(crate) fn services(&self) -> (ServiceProcess, ServiceProcess) {
        let resume = std::env::var("CEC_W04_W05_S09_RESUME_PROTECTED").as_deref() == Ok("1")
            || std::env::var("CEC_W04_W05_S09_RESUME_OWNER").as_deref() == Ok("1");
        if resume {
            // The original process group is stopped. Dispose only its checked
            // stale transport inode; every provider DB/plan/certificate remains.
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let socket = root().join("p/c.sock");
            if let Ok(before) = fs::symlink_metadata(&socket) {
                assert!(before.file_type().is_socket());
                assert_eq!(before.uid(), unsafe { libc::geteuid() });
                assert_eq!(before.mode() & 0o7777, 0o600);
                let error = std::os::unix::net::UnixStream::connect(&socket)
                    .expect_err("live original coordinator cannot be replaced");
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
                let after = fs::symlink_metadata(&socket).unwrap();
                assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
                fs::remove_file(&socket).unwrap();
            }
        }
        let services = (
            self.fixture.services(&self.selected),
            self.fixture.history_service(&self.selected),
        );
        if resume {
            let expected = Zeroizing::new(
                crate::secret_store::read_private(
                    Path::new("/inputs/catalog-provider-enrollment-before-protected-continuation"),
                    4096,
                )
                .unwrap(),
            );
            let emitted =
                Zeroizing::new(fs::read(root().join("catalog-provider-enrollment")).unwrap());
            assert!(
                emitted.as_slice() == expected.as_slice(),
                "original provider enrollment export changed"
            );
        }
        services
    }
    /// Save the real independent original kit before any source-denied phase.
    pub(crate) fn protect(&self) -> KitTrust {
        let protection = self
            .selected
            .protect(
                &self.request,
                &self.fixture.environment(),
                self.fixture.settings(&self.selected),
                self.fixture.history_trust.clone(),
            )
            .unwrap();
        let saved = self.selected.directory().join("saved");
        base::directory(&saved);
        self.selected
            .save_recovery(
                &protection,
                &saved.join("original-kit.cec"),
                &saved.join("original-card.cec"),
            )
            .unwrap();
        protection.recovery_card()
    }
}

/// Public bootstrap only: this loader never opens a source vault or Catalog.
pub(crate) fn recovered_fixture() -> NativeFixture {
    let native = root().join("native");
    let authorization = fs::read(native.join("pndr-local-authorization.json")).unwrap();
    let permit = cj::parse(&authorization, 262144).unwrap();
    assert_eq!(permit["schema_version"], binding::AUTHORIZATION_SCHEMA);
    let selected = binding::verify(&permit["pndr_binding"]).unwrap();
    let roles = base::selected_roles(ROLES_SCHEMA);
    for (name, worker) in &selected.workers {
        assert_eq!(worker.path, roles[name].path);
        assert_eq!(hex::encode(worker.sha256), roles[name].sha256_hex);
    }
    for (name, field) in [
        ("helper", "observer_sha256_hex"),
        ("engine", "engine_sha256_hex"),
        ("engine_guard", "guard_sha256_hex"),
    ] {
        assert_eq!(permit["native_artifacts"][field], roles[name].sha256_hex);
    }
    let engine = native.join("public/engine-genesis.json");
    let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
    let id = |name| {
        hex::decode(permit[name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let genesis = cec_abci::genesis::ApplicationGenesis::load_dpos_s06_local(
        &roles["helper"].path,
        &engine,
        id("engine_genesis_sha256_hex"),
        id("config_hash_hex"),
        profile.artifacts(),
        profile.trust(),
        &authorization,
    )
    .unwrap();
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    NativeFixture {
        certificates: std::cell::RefCell::new(None),
        run: root().to_owned(),
        genesis: std::sync::Arc::new(genesis),
        engine,
        history: native.join("public/blocks"),
        history_trust: native.join("history-trust"),
        roles,
    }
}

pub(crate) fn restored_config(
    fixture: &NativeFixture,
    owner: &crate::protected_recovered_owner::RecoveredOwner,
    card: &KitTrust,
    socket: &Path,
) -> OwnerRuntimeConfig {
    let report = owner.report();
    let inputs = &report.original_inputs;
    let endpoint = root().join("p");
    let receive = owner
        .pin(&inputs.join("receive-key-cipher"), 65536)
        .unwrap();
    let recipients = BTreeMap::from([(
        receive.sha256_hex.clone(),
        json!({"enrollment":pin(endpoint.join("own-receive-enrollment")),"key_cipher":receive}),
    )]);
    let services = json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":null,
        "endpoint_root":endpoint,"enrollment":pin(endpoint.join("enrollment")),
        "receive_enrollment":owner.pin(&inputs.join("enrollment"),16384).unwrap(),
        "writer_context":owner.pin(&report.writer_context,40).unwrap(),"original":owner.pin(&inputs.join("original"),160).unwrap(),
        "recovery_backend":owner.pin(&inputs.join("software-backend"),234).unwrap(),"clock":root().join("clock"),"recipients":recipients,
        "sender_key_cipher":owner.pin(&inputs.join("change-key-cipher"),65536).unwrap(),
        "discovery_original":owner.pin(&inputs.join("receive-discovery"),4096).unwrap(),"discovery_key_cipher":receive,
        "archive_worker":fixture.roles["archive"].pin(),"archive_verifier":fixture.roles["verifier"].pin(),
        "envelope_worker":fixture.roles["envelope"].pin(),"provider_worker":fixture.roles["provider"].pin(),
        "current_discovery_worker":fixture.roles["current_discovery"].pin(),"required_until":card.required_until});
    let c = fixture.genesis.ledger().context();
    serde_json::from_value(json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":report.destination,
        "wallet_directory":report.indexed_wallet.parent().unwrap(),"keyring_directory":report.keyring,"socket":socket,
        "open_mode":"published","restored_indexed_directory":report.indexed_wallet,
        "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),
            "genesis_hex":hex::encode(fixture.genesis.ledger().genesis_hash())},
        "own_contact_root_hex":hex::encode(card.receive_root),"own_change_root_hex":hex::encode(card.change_root),
        "engine_genesis":pin(fixture.engine.clone()),"profile_directory":root().join("native/profile"),
        "history_helper":fixture.roles["helper"].pin(),"history_blocks":report.history_cache,"public_pages":report.public_pages,
        "contact_history_worker":fixture.roles["contact"].pin(),"seal_worker":fixture.roles["seal"].pin(),"escrow_worker":null,
        "services":services,"release":{"mode":"local","authorization":pin(root().join("native/pndr-local-authorization.json")),
        "api_address":"127.0.0.1:29300","maximum_response_bytes":65536,"timeout_ms":30000},"requests":null,
        "startup_timeout_seconds":300,"proof_timeout_seconds":300,"seal_timeout_ms":30000,"history_target":2})).unwrap()
}

pub(crate) fn usable_quote(client: &RuntimeClient, recipient: Id) -> Quote {
    let Response::Quote { quote } = client
        .contact_payment(Command::Quote {
            legs: vec![PaymentLeg {
                root_hex: hex::encode(recipient),
                asset_hex: hex::encode(cec_nam::note::NATIVE),
                amount: 5,
            }],
            fee: 1,
            memo: "S09 recovered owner quote".into(),
            request_id: None,
        })
        .unwrap()
    else {
        panic!("ordinary quote required")
    };
    assert!(quote.valid());
    quote
}

#[test]
#[ignore = "fresh exact S09 empty-filesystem launcher and immutable roles required"]
fn fresh_fixture_services() {
    let source = Source::fresh();
    let _services = source.services();
    let card = source.protect();
    assert_eq!(
        source.fixture.genesis.ledger().genesis_hash(),
        card.original[96..128]
    );
    assert!(root().join("p/c.sock").exists());
    assert!(Instant::now() < deadline());
}

/// Spawn the fixed recovery peer while the original provider/history actors
/// remain alive. Every readable file is selected explicitly; A/B, source
/// credentials, source Catalogs, aliases and inherited descriptors are absent.
pub(crate) fn source_denied_peer(fixture: &NativeFixture, reopen: bool) -> u32 {
    let executable = std::env::current_exe().unwrap();
    let roles_path = PathBuf::from(std::env::var_os("CEC_S01B_ROLES").unwrap());
    let mut files: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    for role in fixture.roles.values() {
        files.insert(role.path.clone(), role.path.clone());
    }
    for path in ["/usr/bin/bwrap", "/bin/bash", "/usr/bin/ldd"] {
        files.insert(path.into(), path.into());
    }
    for path in [
        "native/public/engine-genesis.json",
        "native/pndr-local-authorization.json",
        "native/history-trust",
        "clock",
        "funding-origin",
        "p/enrollment",
        "p/original-recovery-kit",
        "p/own-receive-enrollment",
        "p/own-receive-original",
        "p/sender-original",
        "p/sa/config",
        "p/sb/config",
        "p/ra/config",
        "p/rb/config",
        "p/c.sock",
        "p/sa/m.sock",
        "p/sb/m.sock",
        "p/ra/m.sock",
        "p/rb/m.sock",
        "recovery/full-wallet.cec",
        "recovery/catalog-continuity.cec",
        "recovery/intended",
        "recovery/approval",
        "recovery/receive-bundle",
        "recovery/change-bundle",
        "recovery/expected-latest",
    ] {
        files.insert(root().join(path), root().join(path));
    }
    // These node configuration hashes are part of the independent fresh permit.
    let permit = cj::parse(
        &fs::read(root().join("native/pndr-local-authorization.json")).unwrap(),
        262144,
    )
    .unwrap();
    assert_eq!(permit["schema_version"], binding::AUTHORIZATION_SCHEMA);
    binding::verify(&permit["pndr_binding"]).unwrap();
    for node in permit["nodes"].as_array().unwrap() {
        let path = PathBuf::from(node["engine_config_path"].as_str().unwrap());
        assert!(path.starts_with(root().join("native/validators")));
        assert_eq!(
            pin(path.clone()).sha256_hex,
            node["engine_config_sha256_hex"]
        );
        files.insert(path.clone(), path);
    }
    let mut command = ProcessCommand::new("/usr/bin/bwrap");
    command.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--tmpfs",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]);
    let mut parents = std::collections::BTreeSet::new();
    for path in files.keys().chain(
        [
            root().join("c"),
            root().join("recovery"),
            root().join("native/profile"),
            root().join("native/public/blocks"),
            PathBuf::from("/inputs/s09-roles.json"),
        ]
        .iter(),
    ) {
        parents.extend(
            path.ancestors()
                .skip(1)
                .filter(|parent| {
                    ![
                        Path::new("/"),
                        Path::new("/proc"),
                        Path::new("/dev"),
                        Path::new("/tmp"),
                    ]
                    .contains(parent)
                })
                .map(Path::to_owned),
        );
    }
    let mut parents: Vec<_> = parents.into_iter().collect();
    parents.sort_by_key(|path| path.components().count());
    for parent in parents {
        command.args(["--perms", "0700", "--dir"]).arg(&parent);
        if parent == root() {
            command.args(["--perms", "0700", "--tmpfs"]).arg(root());
        }
    }
    // These contain only exact ELF dependencies selected by the enclosing
    // empty-filesystem launcher, never the host library/source tree.
    for path in ["/usr/lib", "/lib", "/lib64"] {
        if Path::new(path).exists() {
            command.args(["--ro-bind", path, path]);
        }
    }
    for (destination, source) in files {
        command.arg("--ro-bind").arg(source).arg(destination);
    }
    for (source, destination) in [
        (
            root().join("public-retained/profile"),
            root().join("native/profile"),
        ),
        (
            root().join("public-retained/history"),
            root().join("native/public/blocks"),
        ),
        (roles_path, PathBuf::from("/inputs/s09-roles.json")),
        (PathBuf::from("/inputs/c"), PathBuf::from("/inputs/c")),
        (
            PathBuf::from("/inputs/package"),
            PathBuf::from("/inputs/package"),
        ),
        (
            PathBuf::from("/inputs/companion"),
            PathBuf::from("/inputs/companion"),
        ),
    ] {
        command.arg("--ro-bind").arg(source).arg(destination);
    }
    command
        .arg("--bind")
        .arg(root().join("c"))
        .arg(root().join("c"))
        .args(["--dir", "/dev/shm", "--tmpfs", "/dev/shm"]);
    for (name, value) in [
        ("HOME", "/tmp".to_owned()),
        ("TMPDIR", "/tmp".to_owned()),
        ("LANG", "C".to_owned()),
        ("LC_ALL", "C".to_owned()),
        ("RAYON_NUM_THREADS", "4".to_owned()),
        ("CEC_S01B_ROLES", "/inputs/s09-roles.json".to_owned()),
        ("CEC_W04_W05_S09", "1".to_owned()),
        ("CEC_W04_W05_S09_RECOVERY_PEER", "1".to_owned()),
        (
            "CEC_W04_W05_S09_DEADLINE_NS",
            std::env::var("CEC_W04_W05_S09_DEADLINE_NS").unwrap(),
        ),
    ] {
        command.args(["--setenv", name, &value]);
    }
    if reopen || std::env::var("CEC_W04_W05_S09_RESUME_OWNER").as_deref() == Ok("1") {
        command.args(["--setenv", "CEC_W04_W05_S09_RESUME_OWNER", "1"]);
    }
    if reopen {
        command.args(["--setenv", "CEC_W04_W05_S09_REOPEN_OWNER", "1"]);
    }
    if std::env::var("CEC_W04_W05_S09_RESUME_OWNER_FENCED").as_deref() == Ok("1") {
        command.args(["--setenv", "CEC_W04_W05_S09_RESUME_OWNER_FENCED", "1"]);
    }
    command
        .args(["--remount-ro", "/", "--chdir"])
        .arg(root())
        .arg("--")
        .arg(executable)
        .args([
            "--exact",
            "wallet_w04_w05_s09_native::journey::source_denied_recovered_owner",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null());
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o077);
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let tail = if reopen {
        "-owner-cold-reopen"
    } else if std::env::var("CEC_W04_W05_S09_RESUME_OWNER").as_deref() == Ok("1") {
        "-owner-continuation"
    } else {
        ""
    };
    let output_path = root().join(format!("recovery-peer{tail}.stdout"));
    let error_path = root().join(format!("recovery-peer{tail}.stderr"));
    let capture = |path: &Path| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
    };
    let mut child = command
        .stdout(capture(&output_path))
        .stderr(capture(&error_path))
        .spawn()
        .unwrap();
    let process_id = child.id();
    base::save(
        &root().join(format!("recovery-peer{tail}.process")),
        &json!({"parent_namespace_pid":process_id,"opening":if reopen {1}else{0},"fresh_empty_filesystem":true}),
    );
    let end = deadline();
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("S09 recovery peer deadline expired");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = child.wait().unwrap();
    assert!(status.success(), "S09 source-denied recovery peer failed");
    let output = crate::secret_store::read_private(&output_path, 1024 * 1024).unwrap();
    assert!(
        output
            .windows(b"1 passed; 0 failed".len())
            .any(|bytes| bytes == b"1 passed; 0 failed")
    );
    process_id
}

pub(crate) fn require_source_denied() {
    assert_eq!(
        std::env::var("CEC_W04_W05_S09_RECOVERY_PEER").as_deref(),
        Ok("1")
    );
    assert!(unsafe { libc::getpid() } <= 2);
    for source in ["a", "b", "w", "public-retained"] {
        assert!(!root().join(source).exists());
    }
    assert!(!Path::new("/inputs/a").exists() && !Path::new("/inputs/b").exists());
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        if let Ok(target) = fs::read_link(entry.unwrap().path()) {
            for source in ["a", "b", "w"] {
                assert!(!target.starts_with(root().join(source)));
            }
        }
    }
}

#[path = "wallet_w04_w05_s09_journey.rs"]
mod journey;
