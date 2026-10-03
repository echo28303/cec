//! Read-only forensic I/O tests with synthetic private records, not valid payment
//! or signing-authority evidence. Original files remain retained after testing.
use super::*;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    process::Command,
};

fn directory(label: &str) -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/forensic-store-tests");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let root = parent.join(format!(
        "{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    fs::write(root.join("RUN-SENTINEL.json"),
        br#"{"purpose":"bounded read-only original DB forensic tests","private_runtime":true,"disposable":false}"#).unwrap();
    root
}

#[derive(Debug, PartialEq, Eq)]
struct Fingerprint {
    directory: bool,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    inode: u64,
    links: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    sha256: Option<[u8; 32]>,
}
fn fingerprint(root: &Path) -> BTreeMap<PathBuf, Fingerprint> {
    fn visit(root: &Path, path: &Path, result: &mut BTreeMap<PathBuf, Fingerprint>) {
        let m = fs::symlink_metadata(path).unwrap();
        assert!(!m.file_type().is_symlink());
        assert!(m.is_dir() || m.is_file());
        let sha256 = if m.is_file() {
            Some(Sha256::digest(fs::read(path).unwrap()).into())
        } else {
            None
        };
        result.insert(
            path.strip_prefix(root).unwrap().to_path_buf(),
            Fingerprint {
                directory: m.is_dir(),
                size: m.len(),
                mode: m.mode(),
                uid: m.uid(),
                gid: m.gid(),
                inode: m.ino(),
                links: m.nlink(),
                modified: (m.mtime(), m.mtime_nsec()),
                changed: (m.ctime(), m.ctime_nsec()),
                sha256,
            },
        );
        if m.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                visit(root, &entry.unwrap().path(), result);
            }
        }
    }
    let mut result = BTreeMap::new();
    visit(root, root, &mut result);
    result
}

#[test]
fn forensic_wal_fixture_child() {
    let Some(path) = std::env::var_os("CEC_FORENSIC_WAL_FIXTURE_DATABASE") else {
        return;
    };
    let mut store = Store::create(Path::new(&path)).unwrap();
    let records = vec![
        codec::Record::new("tx", [0x22; 32], b"synthetic-payment"),
        codec::Record::new("reserve_history", [0x11; 32], [0x22; 32]),
        codec::Record::new("reserve_votes", [0x22; 32], b"synthetic-immutable-intent"),
        codec::Record::new("outbox", 17u64.to_be_bytes(), b"synthetic-pending-vote"),
        codec::Record::new("meta", b"event/00000017", b"synthetic-event"),
    ];
    store.write_records(&records, 17, [0x33; 32]).unwrap();
    // Exit without destructors so the original durable WAL remains unflushed.
    // This is a synthetic RocksDB fixture, not a native initializer or signer.
    std::process::exit(0);
}

#[test]
fn forensic_read_only_original_wal_files_and_private_records_are_unchanged() {
    let root = directory("original-wal");
    let database = root.join("database");
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "forensic_tests::forensic_wal_fixture_child",
            "--nocapture",
        ])
        .env("CEC_FORENSIC_WAL_FIXTURE_DATABASE", &database)
        .status()
        .unwrap();
    assert!(status.success());
    let before = fingerprint(&database);
    assert!(
        before
            .iter()
            .any(|(path, data)| path.extension().is_some_and(|ext| ext == "log") && data.size > 0)
    );
    assert!(before.contains_key(Path::new("LOCK")));
    let diagnostic = root.join("read-only-diagnostics");
    {
        let reader = ForensicStore::open_existing(&database, &diagnostic).unwrap();
        assert_eq!(
            reader.continuity().unwrap(),
            Some(ForensicContinuity {
                sequence: 17,
                hash: [0x33; 32],
            })
        );
        assert_eq!(
            reader.get("tx", &[0x22; 32]).unwrap(),
            Some(b"synthetic-payment".to_vec())
        );
        assert_eq!(reader.get("tx", &[0x23; 32]).unwrap(), None);
        assert_eq!(
            reader.get("reserve_history", &[0x11; 32]).unwrap(),
            Some(vec![0x22; 32])
        );
        assert_eq!(reader.rows("reserve_votes", 1, 64).unwrap().len(), 1);
        assert_eq!(reader.rows("outbox", 1, 64).unwrap().len(), 1);
        assert_eq!(reader.rows("meta", 2, 128).unwrap().len(), 2);
        assert_eq!(reader.rows("default", 0, 0).unwrap(), ForensicRows::new());
        for name in COLUMN_FAMILIES {
            let rows = reader
                .rows(name, FORENSIC_MAX_ROWS, FORENSIC_MAX_BYTES)
                .unwrap();
            assert!(rows.len() <= 2);
        }
        assert!(matches!(
            reader.rows("meta", 1, 128),
            Err(StoreError::Limit)
        ));
        assert!(matches!(reader.rows("tx", 1, 1), Err(StoreError::Limit)));
        assert!(matches!(reader.rows("tx", 0, 64), Err(StoreError::Limit)));
        assert!(matches!(
            reader.rows("meta", FORENSIC_MAX_ROWS + 1, 128),
            Err(StoreError::Configuration)
        ));
        assert!(matches!(
            reader.rows("meta", 1, FORENSIC_MAX_BYTES + 1),
            Err(StoreError::Configuration)
        ));
        assert!(matches!(
            reader.rows("unrecognized", 1, 128),
            Err(StoreError::Layout)
        ));
        assert!(matches!(
            reader.get("unrecognized", b"key"),
            Err(StoreError::Layout)
        ));
        assert_eq!(fingerprint(&database), before);
    }
    assert_eq!(fingerprint(&database), before); // includes LOCK, WAL, manifest, options and info LOG
    assert_eq!(
        fs::metadata(&diagnostic).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(matches!(
        ForensicStore::open_existing(&database, &diagnostic),
        Err(StoreError::Io(_))
    ));
    assert_eq!(fingerprint(&database), before);
}

#[test]
fn forensic_open_never_creates_missing_database_or_places_logs_inside_original() {
    let root = directory("reject-open");
    let missing = root.join("missing");
    let diagnostics = root.join("missing-diagnostics");
    assert!(ForensicStore::open_existing(&missing, &diagnostics).is_err());
    assert!(!missing.exists());
    assert!(!diagnostics.exists());
    for mode in [0o700, 0o775] {
        let database = root.join(format!("database-{mode:o}"));
        drop(Store::create(&database).unwrap());
        // Both retained deployment modes live under the same private parent.
        // Set this fresh synthetic fixture's mode before recording its baseline.
        fs::set_permissions(&database, fs::Permissions::from_mode(mode)).unwrap();
        let before = fingerprint(&database);
        let nested = database.join("diagnostics");
        assert!(matches!(
            ForensicStore::open_existing(&database, &nested),
            Err(StoreError::Configuration)
        ));
        assert!(!nested.exists());
        assert_eq!(fingerprint(&database), before);

        let alias = root.join(format!("database-alias-{mode:o}"));
        std::os::unix::fs::symlink(&database, &alias).unwrap();
        assert!(matches!(
            ForensicStore::open_existing(&database, &alias.join("diagnostics")),
            Err(StoreError::Configuration)
        ));
        assert!(!nested.exists());
        assert_eq!(fingerprint(&database), before);

        // An outside destination still needs an owner-only diagnostic parent.
        let outside = root.join(format!("outside-{mode:o}"));
        fs::DirBuilder::new().mode(0o775).create(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o775)).unwrap();
        let destination = outside.join("diagnostics");
        assert!(matches!(
            ForensicStore::open_existing(&database, &destination),
            Err(StoreError::Permissions)
        ));
        assert!(!destination.exists());
        assert_eq!(fingerprint(&database), before);
    }
}

#[test]
fn forensic_corrupt_wal_fails_closed_without_repair_or_truncation() {
    let root = directory("corrupt-wal");
    let database = root.join("database");
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "forensic_tests::forensic_wal_fixture_child",
            "--nocapture",
        ])
        .env("CEC_FORENSIC_WAL_FIXTURE_DATABASE", &database)
        .status()
        .unwrap();
    assert!(status.success());
    let wal = fs::read_dir(&database)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.extension().is_some_and(|ext| ext == "log")
                && fs::metadata(path).unwrap().len() > 0
        })
        .unwrap();
    let mut bytes = fs::read(&wal).unwrap();
    bytes[0] ^= 0xff; // deliberately corrupt this fresh synthetic fixture's CRC
    fs::write(&wal, bytes).unwrap();
    let before = fingerprint(&database);
    assert!(matches!(
        ForensicStore::open_existing(&database, &root.join("diagnostics")),
        Err(StoreError::Storage(_))
    ));
    assert_eq!(fingerprint(&database), before);
}

#[test]
fn forensic_missing_whole_wal_visible_rows_do_not_establish_complete_history() {
    let root = directory("missing-whole-wal");
    let database = root.join("database");
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "forensic_tests::forensic_wal_fixture_child",
            "--nocapture",
        ])
        .env("CEC_FORENSIC_WAL_FIXTURE_DATABASE", &database)
        .status()
        .unwrap();
    assert!(status.success());
    let trusted = ForensicContinuity {
        sequence: 17,
        hash: [0x33; 32],
    };
    {
        let complete_view =
            ForensicStore::open_existing(&database, &root.join("intact-diagnostics")).unwrap();
        assert_eq!(complete_view.continuity().unwrap(), Some(trusted));
        assert_eq!(complete_view.rows("tx", 1, 128).unwrap().len(), 1);
    }
    // Construct a dedicated synthetic loss fixture by quarantining its WAL.
    // Retain every original byte outside the damaged view; never delete history.
    let quarantine = root.join("quarantined-wal");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&quarantine)
        .unwrap();
    let mut retained = Vec::new();
    for entry in fs::read_dir(&database).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|extension| extension == "log") {
            let bytes = fs::read(&path).unwrap();
            let destination = quarantine.join(path.file_name().unwrap());
            fs::rename(path, &destination).unwrap();
            retained.push((destination, bytes));
        }
    }
    assert!(retained.iter().any(|(_, bytes)| !bytes.is_empty()));
    let damaged_before = fingerprint(&database);
    let quarantine_before = fingerprint(&quarantine);
    {
        // AbsoluteConsistency detects present corruption, but this historical
        // manifest cannot independently identify a wholly absent WAL.
        let visible =
            ForensicStore::open_existing(&database, &root.join("missing-diagnostics")).unwrap();
        assert!(visible.rows("tx", 1, 128).unwrap().is_empty());
        assert!(visible.rows("reserve_history", 1, 128).unwrap().is_empty());
        let observed = visible.continuity().unwrap();
        assert_eq!(observed, None);
        assert_ne!(observed, Some(trusted)); // trusted final sequence rejects the gap
        // Visible empty rows therefore remain UNKNOWN for full-history absence.
    }
    assert_eq!(fingerprint(&database), damaged_before);
    assert_eq!(fingerprint(&quarantine), quarantine_before);
    for (path, bytes) in retained {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn forensic_continuity_absence_and_invalid_marker_are_not_trusted_zero() {
    let root = directory("continuity-marker");
    let database = root.join("database");
    let mut store = Store::create(&database).unwrap();
    drop(store);
    let reader = ForensicStore::open_existing(&database, &root.join("empty-diagnostics")).unwrap();
    assert_eq!(reader.continuity().unwrap(), None);
    drop(reader);
    store = Store::open_existing(&database).unwrap();
    store
        .write(&[("meta", b"continuity", b"invalid-synthetic-marker")])
        .unwrap();
    drop(store);
    let before = fingerprint(&database);
    let reader =
        ForensicStore::open_existing(&database, &root.join("invalid-diagnostics")).unwrap();
    assert!(matches!(reader.continuity(), Err(StoreError::Integrity)));
    drop(reader);
    assert_eq!(fingerprint(&database), before);
}
