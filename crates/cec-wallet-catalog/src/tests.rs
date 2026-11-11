use super::*;
use crate::{envelope::Kind, fault::Point, files::SELECTED};
use cec_wallet_keys::{DerivationVersion, RootSecret};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
    process::{Child, Command as ProcessCommand, Stdio},
    time::{Duration, Instant},
};

const KEY: [u8; 32] = *b"W03-S02-SYNTHETIC-STORAGE-KEY!!!";
const LABEL: &str = "S02 distinctive synthetic private label sentinel never intended for financial enrollment or operational credentials";
pub(crate) fn key() -> StorageKey {
    StorageKey::from_bytes(KEY)
}
pub(crate) fn scope() -> Scope {
    Scope {
        wallet_id: [0x81; 32],
        root_ref: [0x92; 32],
    }
}

pub(crate) struct Temp(pub(crate) PathBuf);
impl Temp {
    pub(crate) fn new() -> Self {
        use rand_core::RngCore;
        let mut bytes = [0; 16];
        rand_core::OsRng.try_fill_bytes(&mut bytes).unwrap();
        let path = std::env::temp_dir().join(format!("cec-w03-s02-{}", hex::encode(bytes)));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    pub(crate) fn live(&self) -> PathBuf {
        self.0.join("live")
    }
    pub(crate) fn checkpoint(&self) -> PathBuf {
        self.0.join("checkpoint.enc")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        // Keep synthetic failure evidence if an assertion fails.
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
pub(crate) fn error<T>(result: Result<T>, expected: Error) {
    assert_eq!(result.err(), Some(expected));
}
pub(crate) fn command(store: &Catalog, id: u8, action: Action) -> Command {
    Command {
        scope: scope(),
        request_id: [id; 32],
        expected_generation: store.identity().unwrap().generation,
        action,
    }
}
pub(crate) fn allocate(store: &Catalog, id: u8, namespace: u8) -> Command {
    command(
        store,
        id,
        Action::Allocate {
            version: DerivationVersion::DevV1,
            namespace: [namespace; 32],
            label: LABEL.into(),
        },
    )
}

#[test]
fn real_files_identity_lifecycle_exact_retry_and_backend_separation() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    let original = allocate(&c, 1, 0);
    let receipt = c.execute(&original).unwrap();
    let first = receipt.path;
    let second_namespace = c.execute(&allocate(&c, 2, 255)).unwrap().path;
    assert_eq!(first.account_index, 0);
    assert_eq!(second_namespace.account_index, 0);
    let synthetic_root = RootSecret::from_bytes([0x53; 32]);
    let original_leaf = synthetic_root.derive_nam_account_seed(first);
    assert!(
        original_leaf.borrow_for_nam()
            != synthetic_root
                .derive_nam_account_seed(second_namespace)
                .borrow_for_nam()
    );

    let rename = command(
        &c,
        3,
        Action::Rename {
            path: first,
            label: "renamed\0exact UTF-8 π".into(),
        },
    );
    c.execute(&rename).unwrap();
    let archive = command(
        &c,
        4,
        Action::SetArchived {
            path: first,
            archived: true,
        },
    );
    c.execute(&archive).unwrap();
    let before_retry = c.identity().unwrap();
    assert!(c.execute(&original).unwrap() == receipt);
    assert!(c.identity().unwrap() == before_retry);
    assert_eq!(c.accounts().unwrap()[0].label, "renamed\0exact UTF-8 π");
    assert!(c.accounts().unwrap()[0].archived);
    let mut changed = original.clone();
    changed.expected_generation += 1;
    error(c.execute(&changed), Error::Conflict);
    changed = original.clone();
    if let Action::Allocate { label, .. } = &mut changed.action {
        label.push('x');
    }
    error(c.execute(&changed), Error::Conflict);
    let mut stale = original.clone();
    stale.request_id = [99; 32];
    error(c.execute(&stale), Error::Stale);
    let next = c.execute(&allocate(&c, 5, 0)).unwrap().path;
    assert_eq!(next.account_index, 1);
    c.execute(&command(
        &c,
        6,
        Action::SetArchived {
            path: first,
            archived: false,
        },
    ))
    .unwrap();
    let backend = BackendReference {
        opaque_id: [31; 32],
        version: 1,
        genesis: [32; 32],
        configuration: [33; 32],
        profile: [34; 32],
    };
    c.execute(&command(
        &c,
        7,
        Action::DeclareBackend {
            path: first,
            backend: backend.clone(),
        },
    ))
    .unwrap();
    let mut moved = backend;
    moved.genesis = [35; 32];
    error(
        c.execute(&command(
            &c,
            8,
            Action::DeclareBackend {
                path: first,
                backend: moved,
            },
        )),
        Error::Conflict,
    );
    let latest = c.identity().unwrap();
    drop(c);
    let mut c = Catalog::open(&t.live(), key(), scope(), Some(&latest)).unwrap();
    assert!(c.execute(&original).unwrap() == receipt);
    assert!(c.lookup_request([1; 32]).unwrap() == Some(&receipt));
    assert!(c.accounts().unwrap()[0].path == first);
    assert!(!c.accounts().unwrap()[0].archived);
    assert!(c.accounts().unwrap()[0].enrollment == Enrollment::Unenrolled);
    assert!(c.accounts().unwrap()[0].independent_material == MaterialStatus::Pending);
    assert!(
        synthetic_root
            .derive_nam_account_seed(c.accounts().unwrap()[0].path)
            .borrow_for_nam()
            == original_leaf.borrow_for_nam()
    );
    assert_eq!(
        c.execute(&allocate(&c, 9, 0)).unwrap().path.account_index,
        2
    );

    let other_scope = Scope {
        wallet_id: [0x83; 32],
        root_ref: [0x94; 32],
    };
    let mut other = Catalog::create_new(&t.0.join("other"), key(), other_scope).unwrap();
    let mut other_command = original;
    other_command.scope = other_scope;
    let other_path = other.execute(&other_command).unwrap().path;
    assert!(other_path == first);
    assert!(
        RootSecret::from_bytes([0x54; 32])
            .derive_nam_account_seed(other_path)
            .borrow_for_nam()
            != original_leaf.borrow_for_nam()
    );
    error(
        other.execute(&command(
            &c,
            10,
            Action::Rename {
                path: first,
                label: "wrong wallet".into(),
            },
        )),
        Error::Invalid,
    );
}

#[test]
fn preselection_entropy_uncertainty_resync_and_ciphertext_only_files() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    let initial = fs::read(t.live().join(SELECTED)).unwrap();
    let cmd = allocate(&c, 1, 0);
    fault::fail(Point::Nonce, Error::Entropy);
    error(c.execute(&cmd), Error::Entropy);
    assert_eq!(fs::read(t.live().join(SELECTED)).unwrap(), initial);
    fault::fail(Point::BeforeSelection, Error::Io);
    error(c.execute(&cmd), Error::Io);
    assert!(c.accounts().unwrap().is_empty());
    assert_eq!(fs::read(t.live().join(SELECTED)).unwrap(), initial);
    assert!(c.lookup_request([1; 32]).unwrap().is_none());
    // A leftover temporary is genuine encrypted candidate bytes, never raw data.
    assert!(fs::read_dir(t.live()).unwrap().count() > 2);
    for entry in fs::read_dir(t.live()).unwrap() {
        let p = entry.unwrap().path();
        let bytes = fs::read(&p).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().mode() & 0o7777, 0o600);
        assert!(!bytes.windows(KEY.len()).any(|w| w == KEY));
        assert!(!bytes.windows(LABEL.len()).any(|w| w == LABEL.as_bytes()));
    }
    assert_eq!(fs::metadata(t.live()).unwrap().mode() & 0o7777, 0o700);
    fault::fail(Point::AfterSelection, Error::Uncertain);
    error(c.execute(&cmd), Error::Uncertain);
    error(c.accounts(), Error::Poisoned);
    error(c.execute(&cmd), Error::Poisoned);
    drop(c);
    // These faults occur on newly constructed handles with no inherited flag.
    fault::fail(Point::ResyncFile, Error::Io);
    error(Catalog::open(&t.live(), key(), scope(), None), Error::Io);
    fault::fail(Point::ResyncDirectory, Error::Io);
    error(Catalog::open(&t.live(), key(), scope(), None), Error::Io);
    let mut c = Catalog::open(&t.live(), key(), scope(), None).unwrap();
    let result = c.execute(&cmd).unwrap();
    assert_eq!(result.path.account_index, 0);
    assert_eq!(c.accounts().unwrap().len(), 1);
    assert_eq!(
        c.execute(&allocate(&c, 2, 0)).unwrap().path.account_index,
        1
    );
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn spawn_child(t: &Temp, mode: &str) -> OwnedChild {
    OwnedChild(
        ProcessCommand::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("tests::child_process")
            .arg("--nocapture")
            .env("CEC_W03_S02_TEST_DIR", &t.0)
            .env("CEC_W03_S02_TEST_MODE", mode)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    )
}
fn wait_success(child: &mut OwnedChild) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            return;
        }
        assert!(Instant::now() < deadline, "owned test child deadline");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn real_child_lost_reply_and_stable_cross_process_lease() {
    let t = Temp::new();
    let c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    let inode = fs::metadata(t.live().join(files::LOCK)).unwrap().ino();
    wait_success(&mut spawn_child(&t, "busy"));
    drop(c);
    wait_success(&mut spawn_child(&t, "open"));
    let reopened = Catalog::open(&t.live(), key(), scope(), None).unwrap();
    wait_success(&mut spawn_child(&t, "busy"));
    drop(reopened);
    assert_eq!(
        fs::metadata(t.live().join(files::LOCK)).unwrap().ino(),
        inode
    );
    let mut child = spawn_child(&t, "lost-reply");
    let marker = t.0.join("after-durable.marker");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !marker.exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "child exited before publication"
        );
        assert!(Instant::now() < deadline, "publication boundary deadline");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!t.0.join("reply.marker").exists());
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    let mut c = Catalog::open(&t.live(), key(), scope(), None).unwrap();
    let cmd = Command {
        scope: scope(),
        request_id: [1; 32],
        expected_generation: 0,
        action: Action::Allocate {
            version: DerivationVersion::DevV1,
            namespace: [0; 32],
            label: LABEL.into(),
        },
    };
    assert_eq!(c.execute(&cmd).unwrap().path.account_index, 0);
    assert_eq!(c.identity().unwrap().generation, 1);
    assert_eq!(c.accounts().unwrap().len(), 1);
    assert_eq!(
        c.execute(&allocate(&c, 2, 0)).unwrap().path.account_index,
        1
    );
    assert_eq!(
        fs::metadata(t.live().join(files::LOCK)).unwrap().ino(),
        inode
    );
}

#[test]
fn child_process() {
    let Ok(dir) = std::env::var("CEC_W03_S02_TEST_DIR") else {
        return;
    };
    let base = PathBuf::from(dir);
    let live = base.join("live");
    match std::env::var("CEC_W03_S02_TEST_MODE").unwrap().as_str() {
        "busy" => error(Catalog::open(&live, key(), scope(), None), Error::Busy),
        "open" => {
            Catalog::open(&live, key(), scope(), None).unwrap();
        }
        "lost-reply" => {
            let mut c = Catalog::open(&live, key(), scope(), None).unwrap();
            fault::stop_after_durable(base.join("after-durable.marker"));
            c.execute(&allocate(&c, 1, 0)).unwrap();
            fs::write(base.join("reply.marker"), b"unexpected reply").unwrap();
        }
        _ => panic!("unsupported test child mode"),
    }
}

#[test]
fn checked_checkpoint_freshness_coverage_exact_retry_and_old_import() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    assert!(c.coverage().unwrap().metadata == MetadataFreshness::NeverCaptured);
    let first = c.execute(&allocate(&c, 1, 0)).unwrap().path;
    c.execute(&command(
        &c,
        2,
        Action::SetArchived {
            path: first,
            archived: true,
        },
    ))
    .unwrap();
    let captured = c.identity().unwrap();
    let coverage = c.checkpoint(&t.checkpoint()).unwrap();
    assert!(coverage.metadata == MetadataFreshness::CatalogMetadataChecked);
    assert!(coverage.known == KnownCoverage::CompleteForKnownDeclarations);
    assert!(coverage.independent_material == IndependentMaterialStatus::Unknown);
    assert!(coverage.full_recovery == FullRecoveryStatus::FullRecoveryExportNotImplemented);
    assert!(c.identity().unwrap() == captured);
    let checkpoint_bytes = fs::read(t.checkpoint()).unwrap();
    let live_bytes = fs::read(t.live().join(SELECTED)).unwrap();
    c.checkpoint(&t.checkpoint()).unwrap();
    assert_eq!(fs::read(t.checkpoint()).unwrap(), checkpoint_bytes);
    assert_eq!(fs::read(t.live().join(SELECTED)).unwrap(), live_bytes);
    drop(c);
    let mut c = Catalog::open(&t.live(), key(), scope(), None).unwrap();
    assert!(c.coverage().unwrap().metadata == MetadataFreshness::CatalogMetadataChecked);
    c.execute(&command(
        &c,
        3,
        Action::Rename {
            path: first,
            label: "new metadata".into(),
        },
    ))
    .unwrap();
    assert!(c.coverage().unwrap().metadata == MetadataFreshness::MetadataOlder);
    assert!(c.coverage().unwrap().known == KnownCoverage::CompleteForKnownDeclarations);
    let dep = Dependency {
        role: DependencyRole::Recovery,
        opaque_id: [17; 32],
        version: 1,
    };
    c.execute(&command(
        &c,
        4,
        Action::DeclareDependencies {
            path: first,
            dependencies: vec![dep.clone()],
        },
    ))
    .unwrap();
    assert!(
        c.coverage().unwrap().known
            == KnownCoverage::MissingKnownAccountsOrDependencies {
                accounts: 0,
                dependencies: 1
            }
    );
    let checkpoint2 = t.0.join("checkpoint2.enc");
    c.checkpoint(&checkpoint2).unwrap();
    let mut changed = dep;
    changed.version = 2;
    c.execute(&command(
        &c,
        5,
        Action::DeclareDependencies {
            path: first,
            dependencies: vec![changed],
        },
    ))
    .unwrap();
    c.execute(&allocate(&c, 6, 0)).unwrap(); // later explicit empty account despite archived first
    assert!(
        c.coverage().unwrap().known
            == KnownCoverage::MissingKnownAccountsOrDependencies {
                accounts: 1,
                dependencies: 1
            }
    );
    let latest = c.identity().unwrap();
    error(c.checkpoint(&t.checkpoint()), Error::Conflict);
    assert_eq!(fs::read(t.checkpoint()).unwrap(), checkpoint_bytes);
    let old = ImportedSnapshot::read(&t.checkpoint(), &key(), scope(), None).unwrap();
    assert_eq!(old.accounts().len(), 1);
    assert!(old.accounts()[0].archived);
    assert!(old.identity().unwrap() == captured);
    assert_eq!(old.later_accounts(), LaterAccounts::Unknown);
    assert_eq!(old.later_account_count(), None);
    error(
        ImportedSnapshot::read(&t.checkpoint(), &key(), scope(), Some(&latest)),
        Error::Stale,
    );
    let checkpoint3 = t.0.join("checkpoint3.enc");
    c.checkpoint(&checkpoint3).unwrap();
    assert_eq!(
        ImportedSnapshot::read(&checkpoint3, &key(), scope(), None)
            .unwrap()
            .accounts()
            .len(),
        2
    );
    error(
        ImportedSnapshot::read(&t.live().join(SELECTED), &key(), scope(), None),
        Error::Invalid,
    );
}

#[test]
fn aggregate_checkpoint_capture_is_read_only_and_contains_every_original_receipt() {
    let t = Temp::new();
    let mut catalog = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    let first = catalog.execute(&allocate(&catalog, 1, 0)).unwrap();
    let second = catalog.execute(&allocate(&catalog, 2, 1)).unwrap();
    let before = fs::read(t.live().join(SELECTED)).unwrap();
    let source_binding = catalog.capture_source_binding().unwrap();
    let identity = catalog.identity().unwrap();
    let captured = catalog.capture_checkpoint_bytes().unwrap();
    let snapshot =
        ImportedSnapshot::from_bytes(&captured, &key(), scope(), Some(&identity)).unwrap();
    assert!(snapshot.accounts() == catalog.accounts().unwrap());
    assert!(snapshot.allocation_receipt(first.path) == Some(&first));
    assert!(snapshot.allocation_receipt(second.path) == Some(&second));
    assert_eq!(fs::read(t.live().join(SELECTED)).unwrap(), before);
    assert_eq!(catalog.capture_source_binding().unwrap(), source_binding);
    assert!(catalog.coverage().unwrap().metadata == MetadataFreshness::NeverCaptured);
    let mut damaged = captured;
    *damaged.last_mut().unwrap() ^= 1;
    error(
        ImportedSnapshot::from_bytes(&damaged, &key(), scope(), Some(&identity)),
        Error::Authentication,
    );
    let replacement = t.live().join("identical-replacement");
    fs::write(&replacement, &before).unwrap();
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(replacement, t.live().join(SELECTED)).unwrap();
    assert_ne!(catalog.capture_source_binding().unwrap(), source_binding);
    fs::write(t.live().join(SELECTED), b"changed source").unwrap();
    error(catalog.capture_checkpoint_bytes(), Error::Conflict);
}

#[test]
fn checkpoint_readback_failure_and_receipt_publication_reconcile() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    c.execute(&allocate(&c, 1, 0)).unwrap();
    fault::fail(Point::CheckpointReadback, Error::Io);
    error(c.checkpoint(&t.checkpoint()), Error::Io);
    assert!(c.coverage().unwrap().metadata == MetadataFreshness::NeverCaptured);
    let correct = fs::read(t.checkpoint()).unwrap();
    fs::write(t.checkpoint(), &correct[..correct.len() - 1]).unwrap();
    error(c.checkpoint(&t.checkpoint()), Error::Invalid);
    assert!(c.coverage().unwrap().metadata == MetadataFreshness::NeverCaptured);
    let raw = envelope::open(&key(), scope(), Kind::Checkpoint, &correct).unwrap();
    let foreign = Scope {
        root_ref: [0x31; 32],
        ..scope()
    };
    let wrong_scope = envelope::seal(&key(), foreign, Kind::Checkpoint, &raw).unwrap();
    fs::write(t.checkpoint(), &wrong_scope).unwrap();
    error(c.checkpoint(&t.checkpoint()), Error::Authentication);
    assert!(c.coverage().unwrap().metadata == MetadataFreshness::NeverCaptured);
    assert_eq!(fs::read(t.checkpoint()).unwrap(), wrong_scope);
    fs::write(t.checkpoint(), &correct).unwrap();
    fault::fail(Point::ReceiptPublish, Error::Io);
    error(c.checkpoint(&t.checkpoint()), Error::Io);
    assert_eq!(fs::read(t.checkpoint()).unwrap(), correct);
    assert!(c.coverage().unwrap().metadata == MetadataFreshness::NeverCaptured);
    c.checkpoint(&t.checkpoint()).unwrap();
    assert!(c.coverage().unwrap().metadata == MetadataFreshness::CatalogMetadataChecked);
    // Existing checkpoint avoids a write, so AfterSelection targets receipt
    // publication exactly after replacing the live file and before parent sync.
    c.execute(&command(
        &c,
        2,
        Action::Rename {
            path: c.accounts().unwrap()[0].path,
            label: "later".into(),
        },
    ))
    .unwrap();
    let second = t.0.join("second.enc");
    fault::fail(Point::ReceiptPublish, Error::Io);
    error(c.checkpoint(&second), Error::Io);
    fault::fail(Point::AfterSelection, Error::Uncertain);
    error(c.checkpoint(&second), Error::Uncertain);
    error(c.coverage(), Error::Poisoned);
    drop(c);
    let mut c = Catalog::open(&t.live(), key(), scope(), None).unwrap();
    assert!(c.coverage().unwrap().metadata == MetadataFreshness::CatalogMetadataChecked);
    c.checkpoint(&second).unwrap();
}

#[test]
fn authenticated_envelope_private_modes_missing_state_and_kind_refusals() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    c.execute(&allocate(&c, 1, 0)).unwrap();
    c.checkpoint(&t.checkpoint()).unwrap();
    let latest = c.identity().unwrap();
    drop(c);
    let selected = t.live().join(SELECTED);
    let live = fs::read(&selected).unwrap();
    error(
        Catalog::open(&t.live(), StorageKey::from_bytes([9; 32]), scope(), None),
        Error::Authentication,
    );
    for wrong in [
        Scope {
            wallet_id: [1; 32],
            ..scope()
        },
        Scope {
            root_ref: [2; 32],
            ..scope()
        },
    ] {
        error(
            Catalog::open(&t.live(), key(), wrong, None),
            Error::Authentication,
        );
    }
    let mut conflict = latest.clone();
    conflict.digest[0] ^= 1;
    error(
        Catalog::open(&t.live(), key(), scope(), Some(&conflict)),
        Error::Conflict,
    );
    let mut tampered = live.clone();
    *tampered.last_mut().unwrap() ^= 1;
    fs::write(&selected, &tampered).unwrap();
    error(
        Catalog::open(&t.live(), key(), scope(), None),
        Error::Authentication,
    );
    assert_eq!(fs::read(&selected).unwrap(), tampered);
    fs::write(&selected, &live[..live.len() - 1]).unwrap();
    error(
        Catalog::open(&t.live(), key(), scope(), None),
        Error::Invalid,
    );
    fs::write(&selected, fs::read(t.checkpoint()).unwrap()).unwrap();
    error(
        Catalog::open(&t.live(), key(), scope(), None),
        Error::Invalid,
    );
    fs::write(&selected, &live).unwrap();
    fs::set_permissions(&selected, fs::Permissions::from_mode(0o644)).unwrap();
    error(
        Catalog::open(&t.live(), key(), scope(), None),
        Error::Permissions,
    );
    fs::set_permissions(&selected, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(t.live(), fs::Permissions::from_mode(0o755)).unwrap();
    error(
        Catalog::open(&t.live(), key(), scope(), None),
        Error::Permissions,
    );
    fs::set_permissions(t.live(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&selected, t.0.join("retained-live.enc")).unwrap();
    error(Catalog::open(&t.live(), key(), scope(), None), Error::Io);
    error(Catalog::create_new(&t.live(), key(), scope()), Error::Io);
    symlink(t.0.join("retained-live.enc"), &selected).unwrap();
    assert!(Catalog::open(&t.live(), key(), scope(), None).is_err());
    fs::remove_file(&selected).unwrap();
    fs::rename(t.0.join("retained-live.enc"), &selected).unwrap();
    let lock = t.live().join(files::LOCK);
    fs::rename(&lock, t.0.join("retained-lock")).unwrap();
    error(Catalog::open(&t.live(), key(), scope(), None), Error::Io);
    assert!(!lock.exists());
    symlink(t.0.join("retained-lock"), &lock).unwrap();
    assert!(Catalog::open(&t.live(), key(), scope(), None).is_err());
    fs::remove_file(&lock).unwrap();
    fs::rename(t.0.join("retained-lock"), &lock).unwrap();
    symlink(t.live(), t.0.join("alias")).unwrap();
    error(
        Catalog::open(&t.0.join("alias"), key(), scope(), None),
        Error::Permissions,
    );
    Catalog::open(&t.live(), key(), scope(), None).unwrap();
    assert_eq!(fs::read(&selected).unwrap(), live);
}

#[test]
fn authenticated_malformed_schema_refuses_without_reinitialization() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    c.execute(&allocate(&c, 1, 0)).unwrap();
    drop(c);
    let selected = t.live().join(SELECTED);
    let good = fs::read(&selected).unwrap();
    let plain = envelope::open(&key(), scope(), Kind::Live, &good).unwrap();
    let text = String::from_utf8(plain.to_vec()).unwrap();
    for bad in [
        text.replacen("\"schema\":1", "\"schema\":2", 1),
        text.replacen("\"schema\":1", "\"schema\":1,\"schema\":1", 1),
        text.replace("\"purpose\":1", "\"purpose\":2"),
        text.replacen("\"next_index\":1", "\"next_index\":0", 1),
        text.replacen("\"version\":1", "\"version\":2", 1),
    ] {
        assert_ne!(bad, text);
        let cipher = envelope::seal(&key(), scope(), Kind::Live, bad.as_bytes()).unwrap();
        fs::write(&selected, &cipher).unwrap();
        assert!(Catalog::open(&t.live(), key(), scope(), None).is_err());
        assert_eq!(fs::read(&selected).unwrap(), cipher);
    }
    // Sparse over-limit ciphertext rejects before an unbounded allocation/read.
    let file = fs::OpenOptions::new().write(true).open(&selected).unwrap();
    file.set_len(envelope::MAX_CIPHERTEXT as u64 + 1).unwrap();
    error(Catalog::open(&t.live(), key(), scope(), None), Error::Limit);
    fs::write(&selected, &good).unwrap();
    Catalog::open(&t.live(), key(), scope(), None).unwrap();
}

#[test]
fn byte_checkpoint_import_matches_file_and_retains_exact_allocation_without_writes() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    let original = allocate(&c, 1, 77);
    let allocation = c.execute(&original).unwrap();
    c.execute(&command(
        &c,
        2,
        Action::Rename {
            path: allocation.path,
            label: "captured later label".into(),
        },
    ))
    .unwrap();
    c.execute(&command(
        &c,
        3,
        Action::SetArchived {
            path: allocation.path,
            archived: true,
        },
    ))
    .unwrap();
    c.checkpoint(&t.checkpoint()).unwrap();
    let expected = c.identity().unwrap();
    let selected = fs::read(t.live().join(SELECTED)).unwrap();
    let checkpoint = fs::read(t.checkpoint()).unwrap();
    let from_file =
        ImportedSnapshot::read(&t.checkpoint(), &key(), scope(), Some(&expected)).unwrap();
    let from_bytes =
        ImportedSnapshot::from_bytes(&checkpoint, &key(), scope(), Some(&expected)).unwrap();
    assert!(from_file.accounts() == from_bytes.accounts());
    assert!(from_file.identity().unwrap() == from_bytes.identity().unwrap());
    for imported in [&from_file, &from_bytes] {
        assert!(imported.identity().unwrap() == expected);
        assert!(imported.allocation_receipt(allocation.path) == Some(&allocation));
        let mut absent = allocation.path;
        absent.account_index += 1;
        assert!(imported.allocation_receipt(absent).is_none());
        assert_eq!(imported.accounts()[0].label, "captured later label");
        assert!(imported.accounts()[0].archived);
        assert!(imported.accounts()[0].enrollment == Enrollment::Unenrolled);
        assert!(imported.accounts()[0].independent_material == MaterialStatus::Pending);
        assert_eq!(imported.later_accounts(), LaterAccounts::Unknown);
        assert_eq!(imported.later_account_count(), None);
    }
    // Import neither changes live selection/coverage nor needs the writer lease.
    assert_eq!(fs::read(t.live().join(SELECTED)).unwrap(), selected);
    assert_eq!(fs::read(t.checkpoint()).unwrap(), checkpoint);
    assert!(c.identity().unwrap() == expected);
    error(Catalog::open(&t.live(), key(), scope(), None), Error::Busy);
    error(
        ImportedSnapshot::from_bytes(&selected, &key(), scope(), None),
        Error::Invalid,
    );
}

#[test]
fn byte_checkpoint_import_shares_authentication_replay_expectation_and_bounds() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    c.execute(&allocate(&c, 1, 77)).unwrap();
    c.checkpoint(&t.checkpoint()).unwrap();
    let bytes = fs::read(t.checkpoint()).unwrap();
    let expected = c.identity().unwrap();
    error(
        ImportedSnapshot::from_bytes(&bytes, &StorageKey::from_bytes([9; 32]), scope(), None),
        Error::Authentication,
    );
    for wrong in [
        Scope {
            wallet_id: [1; 32],
            ..scope()
        },
        Scope {
            root_ref: [2; 32],
            ..scope()
        },
    ] {
        error(
            ImportedSnapshot::from_bytes(&bytes, &key(), wrong, None),
            Error::Authentication,
        );
    }
    let mut conflict = expected.clone();
    conflict.digest[0] ^= 1;
    let mut stale = expected.clone();
    stale.generation += 1;
    let mut foreign = expected.clone();
    foreign.scope.root_ref[0] ^= 1;
    for (floor, failure) in [
        (conflict, Error::Conflict),
        (stale, Error::Stale),
        (foreign, Error::Invalid),
    ] {
        error(
            ImportedSnapshot::from_bytes(&bytes, &key(), scope(), Some(&floor)),
            failure,
        );
        error(
            ImportedSnapshot::read(&t.checkpoint(), &key(), scope(), Some(&floor)),
            failure,
        );
    }
    let mut older_floor = expected.clone();
    older_floor.generation -= 1;
    ImportedSnapshot::from_bytes(&bytes, &key(), scope(), Some(&older_floor)).unwrap();
    let mut tampered = bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let mut trailing = bytes.clone();
    trailing.push(0);
    for (bad, failure) in [
        (tampered, Error::Authentication),
        (bytes[..bytes.len() - 1].to_vec(), Error::Invalid),
        (trailing, Error::Invalid),
        (vec![0; MAX_CHECKPOINT_CIPHERTEXT_BYTES + 1], Error::Limit),
    ] {
        error(
            ImportedSnapshot::from_bytes(&bad, &key(), scope(), None),
            failure,
        );
    }
    let raw = envelope::open(&key(), scope(), Kind::Checkpoint, &bytes).unwrap();
    let text = String::from_utf8(raw.to_vec()).unwrap();
    for bad in [
        format!("{text} "), // authenticated but not canonical
        text.replacen("\"next_index\":1", "\"next_index\":0", 1), // replay mismatch
    ] {
        assert_ne!(bad, text);
        let cipher = envelope::seal(&key(), scope(), Kind::Checkpoint, bad.as_bytes()).unwrap();
        error(
            ImportedSnapshot::from_bytes(&cipher, &key(), scope(), None),
            Error::Invalid,
        );
        fs::write(t.checkpoint(), &cipher).unwrap();
        error(
            ImportedSnapshot::read(&t.checkpoint(), &key(), scope(), None),
            Error::Invalid,
        );
    }
    assert_eq!(MAX_CHECKPOINT_CIPHERTEXT_BYTES, 8_388_663);
}

#[test]
fn empty_import_never_promotes_and_whole_directory_replay_needs_external_floor() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    c.checkpoint(&t.checkpoint()).unwrap();
    let old_live = fs::read(t.live().join(SELECTED)).unwrap();
    let imported = ImportedSnapshot::read(&t.checkpoint(), &key(), scope(), None).unwrap();
    assert!(imported.accounts().is_empty());
    assert_eq!(imported.later_accounts(), LaterAccounts::Unknown);
    c.execute(&allocate(&c, 1, 77)).unwrap(); // namespace absent from old capture
    let independently_retained = c.identity().unwrap();
    drop(c);
    fs::write(t.live().join(SELECTED), old_live).unwrap();
    error(
        Catalog::open(&t.live(), key(), scope(), Some(&independently_retained)),
        Error::Stale,
    );
    // This is the explicit limitation, NOT a claim of rollback safety. No write
    // follows the old open; no external floor survives in this call.
    let old = Catalog::open(&t.live(), key(), scope(), None).unwrap();
    assert!(old.accounts().unwrap().is_empty());
    drop(old);
    let cloned_checkpoint_as_live = t.0.join("cannot-promote");
    DirBuilder::new()
        .mode(0o700)
        .create(&cloned_checkpoint_as_live)
        .unwrap();
    fs::copy(
        t.live().join(files::LOCK),
        cloned_checkpoint_as_live.join(files::LOCK),
    )
    .unwrap();
    fs::copy(t.checkpoint(), cloned_checkpoint_as_live.join(SELECTED)).unwrap();
    error(
        Catalog::open(&cloned_checkpoint_as_live, key(), scope(), None),
        Error::Invalid,
    );
}

#[test]
fn replaced_lock_or_selected_file_invalidates_existing_handle() {
    let t = Temp::new();
    let c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    let lock = t.live().join(files::LOCK);
    fs::rename(&lock, t.live().join("original-lock")).unwrap();
    fs::copy(t.live().join("original-lock"), &lock).unwrap();
    error(c.accounts(), Error::Conflict);
    error(c.identity(), Error::Poisoned);
    drop(c);
    fs::remove_file(lock).unwrap();
    fs::rename(t.live().join("original-lock"), t.live().join(files::LOCK)).unwrap();
    let c = Catalog::open(&t.live(), key(), scope(), None).unwrap();
    let mut bytes = fs::read(t.live().join(SELECTED)).unwrap();
    bytes[20] ^= 1;
    fs::write(t.live().join(SELECTED), bytes).unwrap();
    error(c.accounts(), Error::Conflict);
    error(c.coverage(), Error::Poisoned);
}

#[test]
fn imported_origin_durable_lost_reply_reopens_original_and_checkpoints_without_allocation() {
    let t = Temp::new();
    let mut c = Catalog::create_new(&t.live(), key(), scope()).unwrap();
    let original = c.execute(&allocate(&c, 1, 7)).unwrap();
    let command = ImportCommand {
        scope: scope(),
        request_id: [2; 32],
        expected_generation: 1,
        metadata: ImportMetadata {
            identity: ImportedIdentity {
                owner: [3; 32],
                network: [4; 32],
                configuration: [5; 32],
                profile: [6; 32],
                genesis: [7; 32],
            },
            origin: ImportedOrigin::Spending,
            authority_digest: [8; 32],
            scope_digest: [9; 32],
            material_id: [10; 32],
            coverage_digest: [11; 32],
        },
        approval_digest: [12; 32],
    };
    fault::fail(Point::AfterDurable, Error::Uncertain);
    error(c.execute_import(&command), Error::Uncertain);
    error(c.imports(), Error::Poisoned);
    drop(c);
    let mut c = Catalog::open(&t.live(), key(), scope(), None).unwrap();
    let receipt = c.execute_import(&command).unwrap();
    assert!(receipt.command == command && receipt.generation == 2);
    assert!(c.imports().unwrap().len() == 1);
    assert!(c.lookup_import_request(command.request_id).unwrap() == Some(&receipt));
    let next = c.execute(&allocate(&c, 3, 7)).unwrap();
    assert!(next.path.account_index == 1);
    assert!(c.accounts().unwrap()[0].path == original.path);
    c.checkpoint(&t.checkpoint()).unwrap();
    let identity = c.identity().unwrap();
    let snapshot =
        ImportedSnapshot::read(&t.checkpoint(), &key(), scope(), Some(&identity)).unwrap();
    assert!(snapshot.imports() == [receipt.clone()]);
    assert!(snapshot.import_receipt(&command.metadata.identity).unwrap() == Some(&receipt));
    assert!(snapshot.lookup_import_request(command.request_id) == Some(&receipt));
    assert!(snapshot.allocation_receipt(original.path) == Some(&original));
    assert!(snapshot.accounts().len() == 2);
}
