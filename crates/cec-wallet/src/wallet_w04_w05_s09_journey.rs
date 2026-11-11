//! One bounded current Catalog lineage and source-unavailable original account.
use super::*;
use crate::{
    native_catalog::{CatalogProviders, NativeCatalog},
    native_session::NativeWallet,
    native_session_recovered_master::{NativeOwnerRestore, NativeRecoveredWallet},
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::ArchiveCodecSettings,
    pndr_recovery_kit::{KitCheckRequest, RecoveryFactor},
    protected_master_recovery::ProtectedMasterRecovery,
    runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    wallet_recovery_package::{
        self as recovery, OfflineChecker,
        portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
        records::{ApprovalRecord, IntendedRecord},
    },
};
use age::{secrecy::ExposeSecret, x25519};
use cec_core::pndr_catalog_authority as a;
use cec_wallet_catalog::{Action, Command as CatalogCommand, Receipt};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

const PACKAGE: &str = "full-wallet.cec";
const COMPANION: &str = "catalog-continuity.cec";
const OWNER_OPERATION: Id = [0x91; 32];
fn endpoints() -> [PathBuf; 2] {
    [root().join("p/sa/m.sock"), root().join("p/sb/m.sock")]
}
fn source_id() -> Id {
    cec_abci::local_custody::read_marker(&root().join("a/vault"))
        .unwrap()
        .unwrap()
}
fn package_secret() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(crate::secret_store::read_private(Path::new("/inputs/package"), 32).unwrap())
}
fn method() -> MethodMaterial {
    MethodMaterial::Password {
        slot: SLOT,
        password: package_secret(),
    }
}
fn checker(fixture: &NativeFixture) -> OfflineChecker {
    OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: root().join("check"),
    }
}
fn allocate(namespace: Id, label: &str) -> Action {
    Action::Allocate {
        version: cec_wallet_keys::DerivationVersion::DevV1,
        namespace,
        label: label.into(),
    }
}
fn save<T: Serialize>(path: &Path, value: &T) {
    base::save(path, &serde_json::to_value(value).unwrap());
}
fn read<T: for<'a> Deserialize<'a>>(path: &Path) -> T {
    serde_json::from_slice(&crate::secret_store::read_private(path, 1024 * 1024).unwrap()).unwrap()
}
fn providers() -> CatalogProviders {
    let raw = crate::secret_store::read_private(&root().join("catalog-provider-enrollment"), 4096)
        .unwrap();
    let mut cursor = raw.as_slice();
    assert!(cursor.starts_with(b"PNDRW09CATS\x01"));
    cursor = &cursor[b"PNDRW09CATS\x01".len()..];
    let mut identities = Vec::new();
    let mut networks = Vec::new();
    let mut caps = Vec::new();
    for _ in 0..2 {
        assert!(cursor.len() >= 98);
        identities.push(a::Provider {
            service: cursor[..32].try_into().unwrap(),
            key: cursor[32..64].try_into().unwrap(),
        });
        networks.push(<Id>::try_from(&cursor[64..96]).unwrap());
        let n = u16::from_be_bytes(cursor[96..98].try_into().unwrap()) as usize;
        cursor = &cursor[98..];
        assert!(n <= 492 && cursor.len() >= n);
        caps.push(cursor[..n].to_vec());
        cursor = &cursor[n..];
    }
    assert!(cursor.is_empty());
    assert_eq!(networks[0], networks[1]);
    CatalogProviders {
        endpoints: endpoints(),
        identities: identities.try_into().unwrap(),
        network: networks[0],
        capabilities: caps.try_into().unwrap(),
    }
}
fn copy_private(from: &Path, to: &Path) {
    assert!(!to.exists());
    base::directory(to);
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let src = entry.path();
        let dst = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        assert!(!kind.is_symlink());
        if kind.is_dir() {
            copy_private(&src, &dst);
        } else {
            assert!(kind.is_file());
            base::write(&dst, &fs::read(&src).unwrap());
            fs::set_permissions(&dst, fs::metadata(&src).unwrap().permissions()).unwrap();
        }
    }
}
fn device_child(phase: &str, backing: &Path) {
    assert!(matches!(
        phase,
        "key" | "enroll" | "allocate" | "stale-stage" | "stale"
    ));
    let capture = root().join(format!("device-{phase}"));
    let stdout = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(capture.with_extension("stdout"))
        .unwrap();
    let stderr = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(capture.with_extension("stderr"))
        .unwrap();
    let mut cmd = ProcessCommand::new("/usr/bin/bwrap");
    cmd.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--die-with-parent",
        "--new-session",
        "--bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ])
    .arg("--bind")
    .arg(backing)
    .arg(root().join("a"))
    .arg("--tmpfs")
    .arg(root().join("b"))
    .arg("--tmpfs")
    .arg(root().join("c"))
    .arg("--tmpfs")
    .arg(root().join("stale"))
    .args(["--tmpfs", "/tmp", "--tmpfs", "/dev/shm", "--"])
    .arg(std::env::current_exe().unwrap())
    .args([
        "--exact",
        "wallet_w04_w05_s09_native::journey::same_master_device_peer",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("CEC_W04_W05_S09_DEVICE", phase)
    .stdin(Stdio::null())
    .stdout(stdout)
    .stderr(stderr);
    unsafe {
        cmd.pre_exec(|| {
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let end = deadline();
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("S09 device phase expired");
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        child.wait().unwrap().success(),
        "S09 independent device phase failed"
    );
}

/// Test-only transport fault: forward the exact original request to its genuine
/// provider, receive its durable decision, then lose exactly that one reply.
struct LostReply {
    path: PathBuf,
    armed: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl LostReply {
    fn start(real: PathBuf) -> Self {
        let path = root().join("p/loss.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (a, s) = (armed.clone(), stop.clone());
        let worker = thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut input, _)) => {
                        input
                            .set_read_timeout(Some(Duration::from_secs(15)))
                            .unwrap();
                        let mut length = [0; 4];
                        input.read_exact(&mut length).unwrap();
                        let n = u32::from_be_bytes(length) as usize;
                        assert!(n <= a::MAX_FRAME);
                        let mut frame = vec![0; n + 4];
                        frame[..4].copy_from_slice(&length);
                        input.read_exact(&mut frame[4..]).unwrap();
                        let mut upstream = UnixStream::connect(&real).unwrap();
                        upstream
                            .set_read_timeout(Some(Duration::from_secs(15)))
                            .unwrap();
                        upstream.write_all(&frame).unwrap();
                        upstream.read_exact(&mut length).unwrap();
                        let n = u32::from_be_bytes(length) as usize;
                        assert!(n <= a::MAX_FRAME);
                        let mut reply = vec![0; n + 4];
                        reply[..4].copy_from_slice(&length);
                        upstream.read_exact(&mut reply[4..]).unwrap();
                        if frame.get(13) == Some(&a::DECIDE) && a.swap(false, Ordering::SeqCst) {
                            a::Reply::parse(&reply)
                                .expect("successful durable provider decision before reply loss");
                            base::save(
                                &root().join("lost-reply-durable"),
                                &json!({"request_sha256":hex::encode(Sha256::digest(&frame)),"reply_sha256":hex::encode(Sha256::digest(&reply))}),
                            );
                        } else {
                            input.write_all(&reply).unwrap();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => panic!("S09 loss proxy"),
                }
            }
        });
        Self {
            path,
            armed,
            stop,
            thread: Some(worker),
        }
    }
}
impl Drop for LostReply {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.thread.take() {
            worker.join().unwrap();
        }
        fs::remove_file(&self.path).unwrap();
    }
}

#[test]
#[ignore = "fresh bounded S09 native fixture and immutable roles"]
fn catalog_and_full_master_recovery() {
    if std::env::var("CEC_W04_W05_S09_RESUME_OWNER").as_deref() == Ok("1") {
        let source = Source::resume_protected();
        let services = source.services();
        let first = source_denied_peer(&source.fixture, false);
        let second = source_denied_peer(&source.fixture, true);
        assert_ne!(first, second);
        let result: serde_json::Value = read(&root().join("c/s09-result"));
        assert_eq!(result["next_index"], 7);
        assert_eq!(result["new_payments"], 0);
        drop(services);
        drop(source);
        eprintln!(
            "S09_PHASE_ORIGINAL_OWNER_TAIL_COMPLETE catalog_prior_result_reused=true new_payments=0"
        );
        return;
    }
    let protected_resume = std::env::var("CEC_W04_W05_S09_RESUME_PROTECTED").as_deref() == Ok("1");
    let initialized_resume =
        std::env::var("CEC_W04_W05_S09_RESUME_INITIALIZED").as_deref() == Ok("1");
    assert!(!(protected_resume && initialized_resume));
    let source = if protected_resume {
        Source::resume_protected()
    } else if initialized_resume {
        Source::resume_initialized()
    } else {
        Source::fresh()
    };
    let services = source.services();
    let card = if protected_resume {
        source.selected.retained_recovery_trust().unwrap()
    } else {
        source.protect()
    };
    let Source {
        fixture,
        vault,
        account,
        request,
        selected,
    } = source;
    let id = source_id();
    drop(vault);
    base::write(
        &root().join("recovery/receive-bundle"),
        &selected
            .read(
                &selected.directory().join("receive-bundle"),
                cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
            )
            .unwrap(),
    );
    base::write(
        &root().join("recovery/change-bundle"),
        &selected
            .read(
                &selected.directory().join("change-bundle"),
                cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
            )
            .unwrap(),
    );
    // Same master and original independent Catalog key, before any native
    // enrollment. B is a private canonical-path copy in a distinct process.
    copy_private(&root().join("a/vault"), &root().join("b/vault"));
    base::directory(&root().join("stale"));
    device_child("key", &root().join("b"));
    let b_key: Id = read(&root().join("b/peer-key"));
    let secret = password("a");
    let (mut native, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    let action = native
        .preview_enrollment(&session, providers(), b_key)
        .unwrap();
    let (session, signed) = native
        .enroll(&session, action, credential(&secret), false)
        .unwrap();
    base::write(&root().join("recovery/enrollment"), &signed);
    drop(native);
    device_child("enroll", &root().join("b"));
    let check = checker(&fixture);
    base::directory(&check.workspace);
    // Genuine saved protected package, captured only after lineage enrollment.
    let (wallet, w_session) = NativeWallet::open(
        &root().join("a/vault"),
        id,
        credential(&secret),
        &account,
        &request,
        &fixture.environment(),
    )
    .unwrap();
    let plan =
        PortablePlan::new([0x93; 32], vec![MethodDescriptor::password(SLOT).unwrap()]).unwrap();
    let action = wallet
        .prepare_portable_recovery(
            &w_session,
            credential(&secret),
            &request,
            plan,
            &root().join("recovery").join(PACKAGE),
            &check,
        )
        .unwrap();
    let intended = action.intended_capture().clone();
    let approval = action.recovery_preview().clone();
    save(
        &root().join("recovery/intended"),
        &IntendedRecord::new(&intended),
    );
    save(
        &root().join("recovery/approval"),
        &ApprovalRecord::new(&approval),
    );
    wallet
        .export_portable_recovery(
            &w_session,
            action,
            credential(&secret),
            &request,
            &check,
            |_, _, _| Ok(vec![method()]),
        )
        .unwrap();
    wallet.close().unwrap();
    let identity = x25519::Identity::generate();
    base::write(
        Path::new("/inputs/companion"),
        identity.to_string().expose_secret().as_bytes(),
    );
    let (mut native, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    let action = native
        .preview_companion(
            &session,
            &root().join("recovery").join(COMPANION),
            identity.to_public(),
        )
        .unwrap();
    native
        .save_companion(&session, action, &identity, credential(&secret), false)
        .unwrap();
    let initial = native.current_snapshot(&session).unwrap();
    assert_eq!(
        initial.decision().state().generation,
        intended.catalog.generation
    );
    copy_private(&root().join("a/vault"), &root().join("stale/vault"));
    device_child("stale-stage", &root().join("stale"));
    let namespace = intended.accounts[0].allocation.path.network_namespace;
    let one = native
        .apply(
            &session,
            [1; 32],
            allocate(namespace, "later original account"),
        )
        .unwrap();
    assert_eq!(one.path.account_index, 1);
    native
        .apply(
            &session,
            [2; 32],
            Action::Rename {
                path: one.path,
                label: "retained renamed account".into(),
            },
        )
        .unwrap();
    native
        .apply(
            &session,
            [3; 32],
            Action::SetArchived {
                path: one.path,
                archived: true,
            },
        )
        .unwrap();
    drop(native);
    device_child("allocate", &root().join("b"));
    let b: Receipt = read(&root().join("b/allocation"));
    assert_eq!(b.path.account_index, 2);
    let (observation, observation_session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    let before_stale = observation
        .current_snapshot(&observation_session)
        .unwrap()
        .decision()
        .head();
    drop(observation);
    device_child("stale", &root().join("stale"));
    let (observation, observation_session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    assert_eq!(
        observation
            .current_snapshot(&observation_session)
            .unwrap()
            .decision()
            .head(),
        before_stale
    );
    drop(observation);
    let (mut native, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    let three = native
        .apply(
            &session,
            [4; 32],
            allocate(namespace, "ordinary original device return"),
        )
        .unwrap();
    assert_eq!(three.path.account_index, 3);
    drop(native);
    let proxy = LostReply::start(endpoints()[0].clone());
    let via = [proxy.path.clone(), endpoints()[1].clone()];
    let (mut native, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            via.clone(),
        )
        .unwrap();
    proxy.armed.store(true, Ordering::SeqCst);
    assert!(
        native
            .apply(
                &session,
                [5; 32],
                allocate(namespace, "original lost reply allocation")
            )
            .is_err()
    );
    assert!(root().join("lost-reply-durable").exists());
    drop(native);
    let (mut native, session) = NativeCatalog::begin_opening()
        .open_source(&root().join("a/vault"), id, credential(&secret), via)
        .unwrap();
    native.reconcile(&session).unwrap();
    let four = native
        .apply(
            &session,
            [5; 32],
            allocate(namespace, "original lost reply allocation"),
        )
        .unwrap();
    assert_eq!(four.path.account_index, 4);
    assert!(
        native
            .apply(
                &session,
                [5; 32],
                allocate(namespace, "changed original payload")
            )
            .is_err()
    );
    drop(native);
    drop(proxy);
    // The two genuine local persistence boundaries preserve the original
    // durable candidate even when no native pending record was published.
    for (offset, hook) in [
        crate::native_catalog::stop_after_candidate_for_test as fn(),
        crate::native_catalog::fail_pending_publication_for_test as fn(),
    ]
    .into_iter()
    .enumerate()
    {
        let request_id = [6 + offset as u8; 32];
        let label = format!("original local persistence cut {offset}");
        let (mut cut, cut_session) = NativeCatalog::begin_opening()
            .open_source(
                &root().join("a/vault"),
                id,
                credential(&secret),
                endpoints(),
            )
            .unwrap();
        hook();
        assert!(
            cut.apply(&cut_session, request_id, allocate(namespace, &label))
                .is_err()
        );
        if offset == 1 {
            assert!(cut.reconcile(&cut_session).is_err());
        }
        drop(cut);
        let (mut resumed, resumed_session) = NativeCatalog::begin_opening()
            .open_source(
                &root().join("a/vault"),
                id,
                credential(&secret),
                endpoints(),
            )
            .unwrap();
        resumed.reconcile(&resumed_session).unwrap();
        let original = resumed
            .apply(&resumed_session, request_id, allocate(namespace, &label))
            .unwrap();
        assert_eq!(original.path.account_index, 5 + offset as u32);
    }
    let (native, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    let before = native.current_snapshot(&session).unwrap();
    drop(native);
    save(
        &root().join("recovery/expected-latest"),
        &json!({"generation":before.decision().state().generation,"digest":before.decision().state().digest,
        "next_index":7,"original_owner":intended.accounts[0].expected.owner,"namespace":namespace}),
    );
    let first = source_denied_peer(&fixture, false);
    let second = source_denied_peer(&fixture, true);
    assert_ne!(first, second);
    let result: serde_json::Value = read(&root().join("c/s09-result"));
    assert_eq!(result["next_index"], 7);
    assert_eq!(result["owner"], json!(intended.accounts[0].expected.owner));
    // Recovery invalidates every old writer at the provider serialization point.
    let stale = ProtectedSetup::open(&root().join("a/vault"), id, credential(&secret)).unwrap();
    let mut catalog = stale.continuity_catalog().unwrap();
    let old = catalog.identity().unwrap();
    let command = CatalogCommand {
        scope: old.scope,
        request_id: [0xf0; 32],
        expected_generation: old.generation,
        action: allocate(namespace, "stale after recovery"),
    };
    assert!(catalog.execute(&command).is_err());
    drop(catalog);
    drop(stale);
    drop(services);
    drop(selected);
    eprintln!(
        "S09_PHASE_COMPLETE catalog_lineage=true source_denied=true next_index=7 financial_reopen_quote=true payments=0"
    );
    let _ = card;
}

#[test]
#[ignore = "fixed independent canonical-path same-master device phase"]
fn same_master_device_peer() {
    let phase = std::env::var("CEC_W04_W05_S09_DEVICE").unwrap();
    let secret = password("a");
    let id = source_id();
    if phase == "stale-stage" {
        let (mut native, session) = NativeCatalog::begin_opening()
            .open_source(
                &root().join("a/vault"),
                id,
                credential(&secret),
                endpoints(),
            )
            .unwrap();
        let intended: IntendedRecord = read(&root().join("recovery/intended"));
        let intended = intended.intended().unwrap();
        crate::native_catalog::stop_after_candidate_for_test();
        assert!(
            native
                .apply(
                    &session,
                    [0xef; 32],
                    allocate(
                        intended.accounts[0].allocation.path.network_namespace,
                        "stale full copy"
                    )
                )
                .is_err()
        );
        return;
    }
    if phase == "stale" {
        let setup = ProtectedSetup::open(&root().join("a/vault"), id, credential(&secret)).unwrap();
        let c = setup.continuity_catalog().unwrap();
        let before = c.identity().unwrap();
        let namespace = c.accounts().unwrap()[0].path.network_namespace;
        drop(c);
        drop(setup);
        let (mut native, session) = NativeCatalog::begin_opening()
            .open_source(
                &root().join("a/vault"),
                id,
                credential(&secret),
                endpoints(),
            )
            .unwrap();
        assert!(
            native.reconcile(&session).is_err(),
            "old-epoch staged native Allocate must refuse"
        );
        drop(native);
        let setup = ProtectedSetup::open(&root().join("a/vault"), id, credential(&secret)).unwrap();
        let mut c = setup.continuity_catalog().unwrap();
        assert_eq!(c.identity().unwrap().digest, before.digest);
        assert!(c.lookup_request([0xef; 32]).unwrap().is_none());
        assert!(
            c.execute(&CatalogCommand {
                scope: before.scope,
                request_id: [0xf1; 32],
                expected_generation: before.generation,
                action: allocate(namespace, "raw mutation bypass")
            })
            .is_err()
        );
        return;
    }
    let (mut native, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("a/vault"),
            id,
            credential(&secret),
            endpoints(),
        )
        .unwrap();
    match phase.as_str() {
        "key" => save(
            &root().join("a/peer-key"),
            &native.peer_key(&session).unwrap(),
        ),
        "enroll" => {
            let signed = fs::read(root().join("recovery/enrollment")).unwrap();
            let action = native.preview_peer_enrollment(&session, signed).unwrap();
            native
                .enroll_peer(&session, action, credential(&secret), false)
                .unwrap();
        }
        "allocate" => {
            let setup_generation = native.refresh(&session).unwrap();
            let original_namespace: serde_json::Value = read(&root().join("recovery/intended"));
            let intended: IntendedRecord = serde_json::from_value(original_namespace).unwrap();
            let intended = intended.intended().unwrap();
            let receipt = native
                .apply(
                    &session,
                    [0xb2; 32],
                    allocate(
                        intended.accounts[0].allocation.path.network_namespace,
                        "normal second device account",
                    ),
                )
                .unwrap();
            assert!(receipt.generation > setup_generation.generation);
            save(&root().join("a/allocation"), &receipt);
        }
        _ => panic!("unknown S09 device phase"),
    }
}

#[test]
#[ignore = "fixed source-denied checked FullWallet recovery peer"]
fn source_denied_recovered_owner() {
    require_source_denied();
    let fixture = recovered_fixture();
    let check = checker(&fixture);
    base::directory(&check.workspace);
    let intended: IntendedRecord = read(&root().join("recovery/intended"));
    let intended = intended.intended().unwrap();
    let approval: ApprovalRecord = read(&root().join("recovery/approval"));
    let approval = approval.approval().unwrap();
    let package = root().join("recovery").join(PACKAGE);
    let plan = portable::saved_plan(&package).unwrap();
    let inactive =
        portable::import_file(&package, &plan, method(), &intended, &approval, &check).unwrap();
    assert_eq!(inactive.later_account_count(), None);
    let identity_raw = Zeroizing::new(
        crate::secret_store::read_private(Path::new("/inputs/companion"), 4096).unwrap(),
    );
    let identity: x25519::Identity = std::str::from_utf8(&identity_raw).unwrap().parse().unwrap();
    let secret = password("c");
    let owner_resume = std::env::var("CEC_W04_W05_S09_RESUME_OWNER").as_deref() == Ok("1");
    let reopen = std::env::var("CEC_W04_W05_S09_REOPEN_OWNER").as_deref() == Ok("1");
    let fenced_resume = std::env::var("CEC_W04_W05_S09_RESUME_OWNER_FENCED").as_deref() == Ok("1");
    let directory = root().join("c/vault");
    let master_id = if owner_resume {
        cec_abci::local_custody::read_marker(&directory)
            .unwrap()
            .unwrap()
    } else {
        base::random()
    };
    let (current, next, latest) = if owner_resume {
        // Authenticate the same old package/companion without acquiring any new
        // Catalog authority. The existing C writer and original C5 receipt win.
        let material = inactive.into_validated_master().unwrap();
        let continuity = crate::protected_master_recovery::open_companion(
            &root().join("recovery").join(COMPANION),
            &identity,
            &material,
        )
        .unwrap();
        let enrollment = a::Enrollment::authenticate(&continuity.enrollment).unwrap();
        let (native, session) = NativeCatalog::begin_opening()
            .open_recovered(&directory, master_id, credential(&secret), endpoints())
            .unwrap();
        let current = native.current_snapshot(&session).unwrap();
        assert_eq!(current.decision().enrollment(), &enrollment);
        drop(native);
        drop(continuity);
        drop(material);
        let master =
            ProtectedMasterRecovery::open(&directory, master_id, credential(&secret)).unwrap();
        let catalog = master.catalog(&current).unwrap();
        let latest = catalog.identity().unwrap();
        let next = catalog.lookup_request([0xc5; 32]).unwrap().unwrap().clone();
        assert_eq!(next.path.account_index, 7);
        assert!(
            next.command.action
                == allocate(
                    intended.accounts[0].allocation.path.network_namespace,
                    "recovered next account"
                )
        );
        assert!(catalog.lookup_request([0xc9; 32]).unwrap().is_none());
        let expected: serde_json::Value = read(&root().join("recovery/expected-latest"));
        assert_eq!(
            latest.generation,
            expected["generation"].as_u64().unwrap() + 1
        );
        assert_eq!(catalog.accounts().unwrap().len(), 8);
        drop(catalog);
        drop(master);
        assert!(
            Path::new(binding::RESTORED_OWNER_ROOT)
                .join("recovered-owner-pending")
                .is_file()
        );
        if !reopen && !fenced_resume {
            assert!(
                !Path::new(binding::RESTORED_OWNER_ROOT)
                    .join("same-pair-fence")
                    .exists()
            );
        } else {
            assert!(
                Path::new(binding::RESTORED_OWNER_ROOT)
                    .join("same-pair-fence")
                    .is_file()
            );
        }
        eprintln!("S09_PHASE_ORIGINAL_CATALOG_C5_RECEIPT_REOPENED");
        (current, next, latest)
    } else {
        let companion = root().join("recovery").join(COMPANION);
        let original_package: Id = Sha256::digest(fs::read(&package).unwrap()).into();
        let original_companion: Id = Sha256::digest(fs::read(&companion).unwrap()).into();
        assert!(
            NativeCatalog::begin_opening()
                .begin_recovery(
                    inactive,
                    &root().join("recovery/missing-independent-companion"),
                    &identity,
                    &directory,
                    master_id,
                    endpoints(),
                    Protection::Password {
                        slot: SLOT,
                        password: &secret
                    }
                )
                .is_err()
        );
        assert!(!directory.exists());
        assert_eq!(
            <Id>::from(Sha256::digest(fs::read(&package).unwrap())),
            original_package
        );
        assert_eq!(
            <Id>::from(Sha256::digest(fs::read(&companion).unwrap())),
            original_companion
        );
        let inactive =
            portable::import_file(&package, &plan, method(), &intended, &approval, &check).unwrap();
        let (mut native, session) = NativeCatalog::begin_opening()
            .begin_recovery(
                inactive,
                &root().join("recovery").join(COMPANION),
                &identity,
                &directory,
                master_id,
                endpoints(),
                Protection::Password {
                    slot: SLOT,
                    password: &secret,
                },
            )
            .unwrap();
        let action = native.preview_recovery(&session).unwrap();
        assert!(
            native
                .recover(
                    &session,
                    action,
                    credential(b"incorrect destination password"),
                    false
                )
                .is_err()
        );
        let action = native.preview_recovery(&session).unwrap();
        native
            .recover(&session, action, credential(&secret), false)
            .unwrap();
        let latest = native.refresh(&session).unwrap();
        let expected: serde_json::Value = read(&root().join("recovery/expected-latest"));
        assert_eq!(json!(latest.digest), expected["digest"]);
        assert!(latest.generation > intended.catalog.generation);
        let namespace = intended.accounts[0].allocation.path.network_namespace;
        let next = native
            .apply(
                &session,
                [0xc5; 32],
                allocate(namespace, "recovered next account"),
            )
            .unwrap();
        assert_eq!(next.path.account_index, 7);
        let current = native.current_snapshot(&session).unwrap();
        assert_eq!(
            native.timers(),
            crate::native_session::SessionTimers::default()
        );
        let locked_head = current.decision().head();
        let lifecycle = native.lifecycle_handle();
        assert!(
            lifecycle
                .notify(crate::native_session::LifecycleEvent::ManualLock)
                .unwrap()
        );
        assert!(native.refresh(&session).is_err());
        assert!(
            native
                .apply(
                    &session,
                    [0xc9; 32],
                    allocate(namespace, "locked interaction refusal")
                )
                .is_err()
        );
        drop(native);
        let (reopened, reopened_session) = NativeCatalog::begin_opening()
            .open_recovered(&directory, master_id, credential(&secret), endpoints())
            .unwrap();
        assert_eq!(
            reopened
                .current_snapshot(&reopened_session)
                .unwrap()
                .decision()
                .head(),
            locked_head
        );
        drop(reopened);
        (current, next, latest)
    };
    let mut master =
        ProtectedMasterRecovery::open(&directory, master_id, credential(&secret)).unwrap();
    let catalog = master.catalog(&current).unwrap();
    assert_eq!(catalog.accounts().unwrap().len(), 8);
    let archived = catalog
        .accounts()
        .unwrap()
        .iter()
        .find(|row| row.path.account_index == 1)
        .unwrap();
    assert!(archived.archived);
    assert_eq!(archived.label, "retained renamed account");
    drop(catalog);
    let owner_path = intended.accounts[0].allocation.path;
    let restore_request = || OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust: intended.accounts[0].trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: package.clone(),
            worker: fixture.roles["archive"].archive(),
            workspace: root().join("check"),
        },
        destination: PathBuf::from(binding::RESTORED_OWNER_ROOT),
        coordinator: root().join("p/c.sock"),
        archive_verifier: fixture.roles["verifier"].archive(),
        envelope_worker: fixture.roles["envelope"].archive(),
        provider_worker: fixture.roles["provider"].archive(),
        history_helper: fixture.roles["helper"].archive(),
        engine_genesis: fixture.engine.clone(),
        clock: root().join("clock"),
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        timeout_seconds: 900,
    };
    let mut first_fence = None;
    let mut writer_generation = None;
    {
        let opening = if reopen { 1 } else { 0 };
        let selected = master
            .select_covered_account(owner_path, &intended, &check, None, &current)
            .unwrap();
        assert_eq!(
            selected.summary().owner,
            intended.accounts[0].expected.owner
        );
        let (admission, restore_session, mut restore_action) = NativeOwnerRestore::preview(
            &master,
            credential(&secret),
            selected,
            OWNER_OPERATION,
            restore_request(),
            &current,
        )
        .unwrap();
        let prior_fence =
            fs::read(Path::new(binding::RESTORED_OWNER_ROOT).join("same-pair-fence")).ok();
        assert!(
            admission
                .restore(
                    &mut master,
                    credential(b"wrong recovery factor"),
                    &restore_session,
                    &mut restore_action,
                    &current
                )
                .is_err()
        );
        if opening == 0 && !owner_resume {
            assert!(!Path::new(binding::RESTORED_OWNER_ROOT).exists());
        }
        assert_eq!(
            fs::read(Path::new(binding::RESTORED_OWNER_ROOT).join("same-pair-fence")).ok(),
            prior_fence
        );
        let owner = admission
            .restore(
                &mut master,
                credential(&secret),
                &restore_session,
                &mut restore_action,
                &current,
            )
            .unwrap();
        let admitted_fence =
            fs::read(Path::new(binding::RESTORED_OWNER_ROOT).join("same-pair-fence")).unwrap();
        if fenced_resume {
            assert!(
                prior_fence.as_ref() == Some(&admitted_fence),
                "original retained FENCE changed"
            );
        }
        assert!(
            admission
                .restore(
                    &mut master,
                    credential(&secret),
                    &restore_session,
                    &mut restore_action,
                    &current
                )
                .is_err()
        );
        assert_eq!(
            fs::read(Path::new(binding::RESTORED_OWNER_ROOT).join("same-pair-fence")).unwrap(),
            admitted_fence
        );
        drop(admission);
        assert!(owner.report().disk_reopened);
        assert_eq!(owner.report().verified_height, 2);
        assert!(owner.report().writer_generation > 0);
        if let Some(generation) = writer_generation {
            assert_eq!(owner.report().writer_generation, generation);
        } else {
            writer_generation = Some(owner.report().writer_generation);
        }
        let fence =
            fs::read(Path::new(binding::RESTORED_OWNER_ROOT).join("same-pair-fence")).unwrap();
        if reopen {
            let first: serde_json::Value = read(&root().join("c/s09-opening-0"));
            assert_eq!(first["fence_sha256"], hex::encode(Sha256::digest(&fence)));
            assert_eq!(first["writer_generation"], owner.report().writer_generation);
        }
        if let Some(first) = &first_fence {
            assert_eq!(&fence, first);
        } else {
            first_fence = Some(fence);
        }
        let socket = root().join(format!("c/owner-{opening}.sock"));
        let config = owner
            .configure_restored(restored_config(
                &fixture,
                &owner,
                &intended.accounts[0].trust,
                &socket,
            ))
            .unwrap();
        let socket = config.socket.clone();
        let mut observed = owner
            .open_current(&config, fixture.genesis.clone(), deadline())
            .unwrap();
        let notes = observed.wallet.store.nam_notes(None, 32).unwrap();
        let native_total: u64 = notes
            .iter()
            .map(|note| note.opening().unwrap())
            .filter(|opening| opening.asset == cec_nam::note::NATIVE)
            .map(|opening| opening.amount)
            .sum();
        assert_eq!(native_total, 1000);
        assert!(observed.wallet.store.inspection_locks().unwrap().is_empty());
        assert!(
            observed
                .wallet
                .store
                .pndr_workflow_operations(None, 32)
                .unwrap()
                .is_empty()
        );
        drop(observed);
        let (mut wallet, session) =
            NativeRecoveredWallet::open(&master, credential(&secret), owner).unwrap();
        let action = wallet
            .recovered_start_preview(
                &session,
                &config,
                fixture.genesis.clone(),
                false,
                deadline(),
            )
            .unwrap();
        assert!(action.local_pause_was_not_restored());
        assert!(!action.pause_first());
        assert!(
            wallet
                .approve_recovered_start(&master, credential(b"wrong password"), &session, &action)
                .is_err()
        );
        let grant = wallet
            .approve_recovered_start(&master, credential(&secret), &session, &action)
            .unwrap();
        wallet
            .start_recovered(
                &session,
                action,
                &grant,
                config,
                fixture.genesis.clone(),
                deadline(),
            )
            .unwrap();
        let client_path = Path::new(binding::RESTORED_OWNER_ROOT).join(format!("client-{opening}"));
        base::directory(&client_path);
        let client = wallet.client(&session, &socket, &client_path).unwrap();
        for (root_id, name) in [
            (intended.accounts[0].trust.receive_root, "receive-bundle"),
            (intended.accounts[0].trust.change_root, "change-bundle"),
        ] {
            let root_hex = hex::encode(root_id);
            if !matches!(
                client.contact_payment(Command::Contact {
                    root_hex: root_hex.clone()
                }),
                Ok(Response::Contact { .. })
            ) {
                let raw = fs::read(root().join("recovery").join(name)).unwrap();
                let retained = client
                    .retain(TypedRuntimeCommand::ContactPayment {
                        operation: Command::VerifyContact {
                            root_hex: root_hex.clone(),
                            label: "Original recovered account".into(),
                            history_b64: vec![cec_api::encode(&raw)],
                        },
                    })
                    .unwrap();
                let preview = wallet
                    .preview_command(&session, retained.command())
                    .unwrap();
                let grant = wallet.approve(&session, &preview).unwrap();
                let response = client.deliver_once_authorized(&retained, &grant).unwrap();
                assert!(matches!(
                    response.status,
                    ResponseStatus::Observed | ResponseStatus::Unknown
                ));
                let end = deadline();
                loop {
                    if matches!(client.contact_payment(Command::Contact{root_hex:root_hex.clone()}),Ok(Response::Contact{contact}) if contact.root_hex==root_hex)
                    {
                        break;
                    }
                    assert!(Instant::now() < end, "original contact lookup expired");
                    thread::sleep(Duration::from_millis(250));
                }
            }
        }
        let quote = usable_quote(&client, intended.accounts[0].trust.receive_root);
        assert_eq!(quote.fee, 1);
        assert!(quote.valid_until > 112);
        assert!(5 + quote.fee <= native_total);
        assert_eq!(quote.legs[0].payment.amount, 5);
        assert_eq!(
            quote.genesis_hex,
            hex::encode(intended.accounts[0].expected.genesis)
        );
        drop(client);
        let report = wallet.close().unwrap().unwrap();
        base::healthy(&report);
    }
    if !reopen {
        save(
            &root().join("c/s09-opening-0"),
            &json!({"fence_sha256":hex::encode(Sha256::digest(first_fence.as_ref().unwrap())),
            "writer_generation":writer_generation.unwrap(),"history_height":2,"quote_amount":5,"quote_fee":1,"healthy_closed":true}),
        );
        return;
    }
    save(
        &root().join("c/s09-result"),
        &json!({"next_index":next.path.account_index,"owner":intended.accounts[0].expected.owner,
        "captured_generation":intended.catalog.generation,"latest_generation":latest.generation,"owner_history":2,"cold_process_openings":2,"quote_amount":5,"quote_fee":1,"native_available":1000,"new_payments":0,
            "captured_accounts":1,"latest_inventory":8,"later_accounts_without_saved_factors":7,"writer_generation":writer_generation.unwrap(),
            "catalog_epoch":current.decision().epoch()}),
    );
}
