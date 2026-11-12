//! Fresh S10 Linux fixture and source-denied password-free recovery host.
//! Uses the maintained two-block verifier/FENCE engine; no historical retries.
use crate::native_desktop_lifecycle::{InheritedDesktopLifecycle, LifecyclePipeIdentity};
use crate::{
    pndr_api::{Command, PaymentLeg, Quote, Response},
    pndr_owner_runtime::{OwnerRuntimeConfig, PinnedFile},
    pndr_recovery_kit::KitTrust,
    runtime_client::RuntimeClient,
    wallet_w04_w05_s01b_native::{self as base, NativeFixture, Role},
};
use cec_core::{Id, cj, pndr_wallet_s10_binding as binding};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::os::fd::{FromRawFd, OwnedFd};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command as ProcessCommand, Stdio},
    time::{Duration, Instant},
};

pub(crate) const ROLES_SCHEMA: &str = "cec-wallet-w04-w05-s10-artifacts-v1";
pub(crate) fn root() -> &'static Path {
    Path::new(binding::RUN_ROOT)
}
/// A public artifact manifest, never secret material or factor authorization.
fn selected_roles() -> BTreeMap<String, Role> {
    let path = PathBuf::from(std::env::var_os("CEC_S01B_ROLES").unwrap());
    let raw = crate::secret_store::read_private(&path, 262144).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(value["schema"], ROLES_SCHEMA);
    let roles: BTreeMap<String, Role> = serde_json::from_value(value["roles"].clone()).unwrap();
    for role in roles.values() {
        assert_eq!(
            hex::encode(Sha256::digest(fs::read(&role.path).unwrap())),
            role.sha256_hex
        );
        assert_eq!(
            role.path.file_name().unwrap().to_str().unwrap(),
            role.sha256_hex
        );
    }
    roles
}
fn lifecycle_identity() -> LifecyclePipeIdentity {
    LifecyclePipeIdentity {
        dev: std::env::var("CEC_S10_LIFECYCLE_DEV")
            .unwrap()
            .parse()
            .unwrap(),
        ino: std::env::var("CEC_S10_LIFECYCLE_INO")
            .unwrap()
            .parse()
            .unwrap(),
        uid: std::env::var("CEC_S10_LIFECYCLE_UID")
            .unwrap()
            .parse()
            .unwrap(),
    }
}
fn inherited_stdin() -> OwnedFd {
    let descriptor = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    assert!(descriptor >= 0);
    // Transfer the pipe while keeping all standard descriptors occupied. Leaving
    // FD0 vacant lets a later pinned executable take it; Command::stdin(null)
    // would then replace that executable before bubblewrap mounts its descriptor.
    // Atomic replacement also closes the original relay writer, preserving EOF.
    let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    assert!(null >= 0);
    assert_eq!(unsafe { libc::dup2(null, 0) }, 0);
    assert_eq!(unsafe { libc::close(null) }, 0);
    unsafe { OwnedFd::from_raw_fd(descriptor) }
}
#[test]
fn inherited_lifecycle_pipe_keeps_standard_input_occupied() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    const MODE: &str = "CEC_S10_FD_TRANSFER_TEST";
    if let Ok(mode) = std::env::var(MODE) {
        let pipe = inherited_stdin();
        let expected = if mode == "reader" {
            libc::O_RDONLY
        } else {
            libc::O_WRONLY
        };
        assert_eq!(
            unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE,
            expected
        );
        assert_eq!(
            unsafe { libc::fcntl(0, libc::F_GETFL) } & libc::O_ACCMODE,
            libc::O_RDONLY
        );
        let mut actual: libc::stat = unsafe { std::mem::zeroed() };
        let mut expected_null: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(0, &mut actual) }, 0);
        assert_eq!(
            unsafe { libc::stat(c"/dev/null".as_ptr(), &mut expected_null) },
            0
        );
        assert_eq!(
            (actual.st_dev, actual.st_ino, actual.st_rdev),
            (
                expected_null.st_dev,
                expected_null.st_ino,
                expected_null.st_rdev
            )
        );
        let public = fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(public.as_raw_fd() >= 3);
        if mode == "writer" {
            fs::File::from(pipe).write_all(&[0xa1]).unwrap();
            // The parent must see EOF while this process remains alive.
            std::thread::sleep(Duration::from_secs(2));
        }
        return;
    }
    for mode in ["reader", "writer"] {
        let mut descriptors = [0; 2];
        assert_eq!(
            unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let read = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(descriptors[1]) };
        let mut command = ProcessCommand::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "wallet_w04_w05_s10_native::inherited_lifecycle_pipe_keeps_standard_input_occupied",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(MODE, mode)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if mode == "reader" {
            drop(write);
            assert!(command.stdin(Stdio::from(read)).status().unwrap().success());
        } else {
            let mut child = command.stdin(Stdio::from(write)).spawn().unwrap();
            drop(command);
            let mut reader = fs::File::from(read);
            let mut byte = [0];
            let first = reader.read_exact(&mut byte);
            let mut ready = libc::pollfd {
                fd: reader.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ended = unsafe { libc::poll(&mut ready, 1, 1000) } == 1
                && ready.revents & libc::POLLHUP != 0;
            let eof = first.is_ok() && ended && reader.read(&mut [0]).unwrap() == 0;
            let alive = child.try_wait().unwrap().is_none();
            let _ = child.kill();
            let _ = child.wait();
            assert!(first.is_ok() && byte == [0xa1] && eof && alive);
        }
    }
}

pub(crate) fn lifecycle() -> InheritedDesktopLifecycle {
    InheritedDesktopLifecycle::from_inherited_fd(inherited_stdin(), lifecycle_identity()).unwrap()
}
#[test]
#[ignore = "trusted host-side S10 lifecycle pipe launcher required"]
fn desktop_lifecycle_relay() {
    assert_eq!(std::env::var("CEC_W04_W05_S10_RELAY").as_deref(), Ok("1"));
    crate::native_desktop_lifecycle::serve_native_lifecycle_relay(
        inherited_stdin(),
        lifecycle_identity(),
        deadline().saturating_duration_since(Instant::now()),
    )
    .unwrap();
}

pub(crate) fn require_ready() {
    assert_eq!(std::env::var("CEC_W04_W05_S10").as_deref(), Ok("1"));
    assert_eq!(std::env::var("CEC_W04_W05_S10_READY").as_deref(), Ok("1"));
    assert!(unsafe { libc::getpid() } <= 2);
    crate::protected_worker::require_tmpfs(Path::new("/")).unwrap();
    crate::protected_worker::require_tmpfs(root()).unwrap();
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
}
pub(crate) fn fresh_fixture(owner: Id) -> NativeFixture {
    require_ready();
    let fixture = NativeFixture::build_s10(selected_roles(), owner);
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
    fixture
}

pub(crate) fn deadline() -> Instant {
    let raw: u64 = std::env::var("CEC_W04_W05_S10_DEADLINE_NS")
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

pub(crate) fn recovered_fixture() -> NativeFixture {
    let native = root().join("native");
    let authorization = fs::read(native.join("pndr-local-authorization.json")).unwrap();
    let permit = cj::parse(&authorization, 262144).unwrap();
    assert_eq!(permit["schema_version"], binding::AUTHORIZATION_SCHEMA);
    let selected = binding::verify(&permit["pndr_binding"]).unwrap();
    let roles = selected_roles();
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
            memo: "S10 recovered owner quote".into(),
            request_id: None,
        })
        .unwrap()
    else {
        panic!("ordinary quote required")
    };
    assert!(quote.valid());
    quote
}

pub(crate) fn source_denied_peer(
    fixture: &NativeFixture,
    reopen: bool,
    lifecycle: &InheritedDesktopLifecycle,
) -> u32 {
    let (reader, identity) = lifecycle.forward_child().unwrap();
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
        "recovery/fullwallet.cec",
        "recovery/continuity.cec",
        "recovery/opening.cec",
        "recovery/enrollment",
        "recovery/set-expectation",
        "recovery/intended",
        "recovery/approval",
        "recovery/receive-bundle",
        "recovery/change-bundle",
        "recovery/expected-latest",
    ] {
        files.insert(root().join(path), root().join(path));
    }
    if !reopen && std::env::var("CEC_W04_W05_S10_RESUME_PRE_FENCE").as_deref() == Ok("1") {
        let checkpoint = PathBuf::from("/inputs/s10-pre-fence-checkpoint.json");
        files.insert(checkpoint.clone(), checkpoint);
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
            PathBuf::from("/inputs/s10-roles.json"),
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
        (roles_path, PathBuf::from("/inputs/s10-roles.json")),
    ] {
        command.arg("--ro-bind").arg(source).arg(destination);
    }
    let device = PathBuf::from(std::env::var_os("CEC_W04_W05_S10_DEVICE").unwrap());
    assert!(device.parent() == Some(Path::new("/dev")));
    command
        .arg("--dev-bind")
        .arg(&device)
        .arg(&device)
        .args(["--dev-bind", "/dev/tty", "/dev/tty"])
        .args(["--setenv", "CEC_W04_W05_S10_DEVICE"])
        .arg(&device);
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
        ("CEC_S01B_ROLES", "/inputs/s10-roles.json".to_owned()),
        ("CEC_W04_W05_S10", "1".to_owned()),
        ("CEC_W04_W05_S10_READY", "1".to_owned()),
        ("CEC_W04_W05_S10_RECOVERY_PEER", "1".to_owned()),
        (
            "CEC_W04_W05_S10_DEADLINE_NS",
            std::env::var("CEC_W04_W05_S10_DEADLINE_NS").unwrap(),
        ),
    ] {
        command.args(["--setenv", name, &value]);
    }
    if reopen {
        command.args(["--setenv", "CEC_W04_W05_S10_REOPEN_OWNER", "1"]);
    } else if std::env::var("CEC_W04_W05_S10_RESUME_PRE_FENCE").as_deref() == Ok("1") {
        command.args(["--setenv", "CEC_W04_W05_S10_PRE_FENCE_OWNER", "1"]);
    }
    for (key, value) in [
        ("CEC_S10_LIFECYCLE_DEV", identity.dev.to_string()),
        ("CEC_S10_LIFECYCLE_INO", identity.ino.to_string()),
        ("CEC_S10_LIFECYCLE_UID", identity.uid.to_string()),
    ] {
        command.args(["--setenv", key, &value]);
    }
    command
        .args(["--remount-ro", "/", "--chdir"])
        .arg(root())
        .arg("--")
        .arg(executable)
        .args([
            "--exact",
            "wallet_w04_w05_s10_native::journey::source_denied_recovered_owner",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::from(reader));
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o077);
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let complete_set = std::env::var("CEC_W04_W05_S10_RESUME_COMPLETE_SET").as_deref() == Ok("1");
    let pre_fence = std::env::var("CEC_W04_W05_S10_RESUME_PRE_FENCE").as_deref() == Ok("1");
    let tail = match (pre_fence, complete_set, reopen) {
        (true, false, false) => "-pre-fence-owner",
        (true, false, true) => "-pre-fence-owner-cold-reopen",
        (false, true, false) => "-complete-set",
        (false, true, true) => "-complete-set-owner-cold-reopen",
        (false, false, true) => "-owner-cold-reopen",
        (false, false, false) => "",
        (true, true, _) => panic!("mixed continuation stages"),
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
            panic!("S10 recovery peer deadline expired");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = child.wait().unwrap();
    assert!(status.success(), "S10 source-denied recovery peer failed");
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
        std::env::var("CEC_W04_W05_S10_RECOVERY_PEER").as_deref(),
        Ok("1")
    );
    assert!(unsafe { libc::getpid() } <= 2);
    for source in ["a", "b", "w", "public-retained"] {
        assert!(!root().join(source).exists());
    }
    for name in [
        "a",
        "b",
        "c",
        "package",
        "companion",
        "s10-hardware-descriptor",
    ] {
        assert!(!Path::new("/inputs").join(name).exists());
    }
    assert!(!root().join("recovery/local-hardware-descriptor").exists());
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        if let Ok(target) = fs::read_link(entry.unwrap().path()) {
            for source in ["a", "b", "w"] {
                assert!(!target.starts_with(root().join(source)));
            }
        }
    }
}

#[path = "wallet_w04_w05_s10_journey.rs"]
mod journey;

/// Select only public credential metadata from the retained qualified second
/// key's S03 vault. No authentication, write, credential creation or private
/// payload opening occurs; the fresh S10 assertion still verifies possession.
#[test]
#[ignore = "explicit read-only selection of retained public hardware metadata"]
fn select_qualified_public_hardware_descriptor() {
    assert_eq!(
        std::env::var("CEC_S10_SELECT_PUBLIC_DESCRIPTOR").as_deref(),
        Ok("1")
    );
    let source = Path::new(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/s03-build/physical-02/wallet",
    );
    let destination = PathBuf::from(
        std::env::var_os("CEC_S10_PUBLIC_DESCRIPTOR_OUTPUT").expect("explicit public output"),
    );
    assert!(destination.is_absolute());
    let current = source
        .join(cec_abci::local_custody::VAULT_DIRECTORY)
        .join("CURRENT");
    let before: Id =
        Sha256::digest(crate::secret_store::read_private(&current, 2 * 1024 * 1024).unwrap())
            .into();
    let descriptor = crate::protected_setup::ProtectedSetup::locked_hardware_descriptor(
        source, [81; 32], [82; 16], false,
    )
    .unwrap();
    crate::native_hardware::HardwareDescriptor::decode(&descriptor.encode()).unwrap();
    crate::wallet_recovery_package::files::publish_new(&destination, &descriptor.encode()).unwrap();
    crate::wallet_recovery_package::files::resync(&destination, &descriptor.encode()).unwrap();
    let after: Id =
        Sha256::digest(crate::secret_store::read_private(&current, 2 * 1024 * 1024).unwrap())
            .into();
    assert_eq!(before, after);
    eprintln!("S10 public descriptor selected; retained CURRENT unchanged; no PIN or token effect");
}
