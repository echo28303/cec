//! Local encrypted-file/profile boundaries only. No proof, node, or RPC runs.
//! The plaintext below is a public synthetic fixture, never retained run data.
use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

struct Fixture {
    root: PathBuf,
    wallet: PathBuf,
    keyring: PathBuf,
    journal: PathBuf,
    seed: PathBuf,
}

fn scratch() -> PathBuf {
    let parent =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/wallet-profile-boundary-tests");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let mut name = [0; 16];
    OsRng.fill_bytes(&mut name);
    let root = parent.join(hex::encode(name));
    secret_store::create_private_dir(&root).unwrap();
    root
}

fn foreign_profile() -> Id {
    let mut profile = cec_crypto::reference_profile_id();
    profile[0] ^= 1;
    profile
}

fn public_disk(profile: Id) -> WalletDisk {
    WalletDisk {
        version: VERSION.into(),
        recovery_v2: false,
        seed: [0x42; 32],
        network: [0x31; 32],
        profile,
        binding: None,
        next_receiver: [0; 11],
        next_change: [0; 11],
        seed_only_guard: false,
        contradiction_guard: false,
        contradiction_evidence: None,
        resolution_cursor: 0,
        observed: None,
        operations: Vec::new(),
        receipts: Vec::new(),
        escrows: Vec::new(),
        escrow_preparations: Vec::new(),
        swap_restore_uncertain: false,
    }
}

fn encrypted_fixture(disk: WalletDisk) -> Fixture {
    let root = scratch();
    let fixture = Fixture {
        wallet: root.join("wallet"),
        keyring: root.join("keyring"),
        journal: root.join("journal.age"),
        seed: root.join("seed.age"),
        root,
    };
    // This test-only encrypted-store seam constructs a historical/unaccepted
    // fixture without allowing Wallet::create to accept a foreign profile.
    let store =
        EncryptedStore::create(&fixture.wallet, &fixture.keyring, &encode(&disk).unwrap()).unwrap();
    store.export_journal(&fixture.journal).unwrap();
    let seed = SeedBackup {
        version: "cec-seed-backup-v1".into(),
        recovery_v2: false,
        seed: disk.seed,
        network: disk.network,
        profile: disk.profile,
        binding: disk.binding.clone(),
    };
    let raw = Zeroizing::new(serde_json::to_vec(&seed).unwrap());
    store.export_secret(&fixture.seed, &raw).unwrap();
    drop(store);
    fixture
}

fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[derive(PartialEq, Eq)]
struct Entry {
    mode: u32,
    bytes: Option<(u64, Id)>,
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Entry> {
    fn visit(root: &Path, path: &Path, entries: &mut BTreeMap<PathBuf, Entry>) {
        let metadata = fs::symlink_metadata(path).unwrap();
        assert!(!metadata.file_type().is_symlink());
        let bytes = if metadata.is_file() {
            assert!(metadata.len() <= 64 * 1024);
            let raw = Zeroizing::new(fs::read(path).unwrap());
            Some((metadata.len(), Sha256::digest(&*raw).into()))
        } else {
            assert!(metadata.is_dir());
            for child in fs::read_dir(path).unwrap() {
                visit(root, &child.unwrap().path(), entries);
            }
            None
        };
        entries.insert(
            path.strip_prefix(root).unwrap().to_path_buf(),
            Entry {
                mode: metadata.mode(),
                bytes,
            },
        );
    }
    let mut entries = BTreeMap::new();
    visit(root, root, &mut entries);
    entries
}

fn cli_config(fixture: &Fixture) -> PathBuf {
    let path = fixture.root.join("cli.json");
    let raw = serde_json::to_vec(&serde_json::json!({
        "schema":"cec-wallet-cli-v1", "wallet_dir":fixture.wallet,
        "keyring_dir":fixture.keyring, "api_address":"127.0.0.1:1",
        "engine_genesis_file":fixture.root.join("unused-engine.json"),
        "expected_engine_sha256":hex::encode([0x33;32]),
        "expected_config_hash":hex::encode([0x34;32]),
        "native_observer":fixture.root.join("unused-helper"),
        "crypto_profile":fixture.root.join("unused-profile"),
        "crypto_lock":fixture.root.join("unused-lock"),
        "verification_key":fixture.root.join("unused-vk"),
        "cargo_lock":fixture.root.join("unused-cargo"),
        "history_cache":fixture.root.join("unused-cache"), "proof_threads":1
    }))
    .unwrap();
    private_write(&path, &raw);
    path
}

#[test]
fn foreign_profile_create_refuses_before_destination_or_parent_creation() {
    let root = scratch();
    let wallet = root.join("absent/wallet");
    let keyring = root.join("absent/keyring");
    let before = snapshot(&root);
    assert!(matches!(
        Wallet::create(&wallet, &keyring, [0x31; 32], foreign_profile()),
        Err(WalletError::Network)
    ));
    let arguments = vec![
        "create".into(),
        "--wallet-dir".into(),
        wallet.to_str().unwrap().into(),
        "--keyring-dir".into(),
        keyring.to_str().unwrap().into(),
        "--network-id".into(),
        hex::encode([0x31; 32]),
        "--profile-id".into(),
        hex::encode(foreign_profile()),
    ];
    assert!(matches!(
        cli::run(&arguments),
        Err(cli::CliError::Wallet(WalletError::Network))
    ));
    assert!(snapshot(&root) == before);
}

#[test]
fn foreign_profile_open_does_not_change_source_ciphertext_or_keyring() {
    let fixture = encrypted_fixture(public_disk(foreign_profile()));
    let before = snapshot(&fixture.root);
    assert!(matches!(
        Wallet::open(&fixture.wallet, &fixture.keyring),
        Err(WalletError::Network)
    ));
    assert!(snapshot(&fixture.root) == before);
}

#[test]
fn foreign_profile_address_and_export_refuse_before_wallet_mutation() {
    let fixture = encrypted_fixture(public_disk(foreign_profile()));
    let config = cli_config(&fixture);
    let before = snapshot(&fixture.root);
    for kind in [None, Some("seed"), Some("journal")] {
        let command = if kind.is_some() { "export" } else { "address" };
        let mut arguments = vec![
            command.into(),
            "--config".into(),
            config.to_str().unwrap().into(),
        ];
        if let Some(kind) = kind {
            arguments.extend([
                "--kind".into(),
                kind.into(),
                "--output".into(),
                fixture.root.join("forbidden.age").to_str().unwrap().into(),
            ]);
        }
        assert!(matches!(
            cli::run(&arguments),
            Err(cli::CliError::Wallet(WalletError::Network))
        ));
        assert!(snapshot(&fixture.root) == before);
    }
}

#[test]
fn foreign_profile_journal_restore_preserves_absent_and_existing_destinations() {
    let fixture = encrypted_fixture(public_disk(foreign_profile()));
    let destination = fixture.root.join("destination");
    for existing in [false, true] {
        if existing {
            secret_store::create_private_dir(&destination).unwrap();
            private_write(&destination.join("keep"), b"public destination marker");
        }
        let before = snapshot(&fixture.root);
        assert!(matches!(
            Wallet::restore_journal(&destination, &fixture.keyring, &fixture.journal),
            Err(WalletError::Network)
        ));
        assert!(snapshot(&fixture.root) == before);
    }
}

#[test]
fn foreign_profile_seed_restore_preserves_sources_and_all_destinations() {
    for backup_only in [false, true] {
        let fixture = encrypted_fixture(public_disk(foreign_profile()));
        if backup_only {
            // Remove only metadata just generated for this public fixture.
            fs::remove_file(fixture.keyring.join("writer.lock")).unwrap();
            fs::remove_file(fixture.keyring.join("current-head")).unwrap();
        }
        let destination = fixture.root.join("destination");
        let new_keyring = fixture.root.join("new-keyring");
        for existing in [false, true] {
            if existing {
                for path in [&destination, &new_keyring] {
                    secret_store::create_private_dir(path).unwrap();
                    private_write(&path.join("keep"), b"public destination marker");
                }
            }
            let before = snapshot(&fixture.root);
            assert!(matches!(
                Wallet::restore_seed(&destination, &new_keyring, &fixture.keyring, &fixture.seed,),
                Err(WalletError::Network)
            ));
            assert!(snapshot(&fixture.root) == before);
        }
    }
}

#[test]
fn active_profile_malformed_journal_is_validated_before_copying() {
    let mut disk = public_disk(cec_crypto::reference_profile_id());
    disk.version = "unsupported-wallet-version".into();
    let fixture = encrypted_fixture(disk);
    let before = snapshot(&fixture.root);
    assert!(matches!(
        Wallet::restore_journal(
            &fixture.root.join("destination"),
            &fixture.keyring,
            &fixture.journal,
        ),
        Err(WalletError::Artifact)
    ));
    assert!(snapshot(&fixture.root) == before);
}

#[test]
fn active_profile_journal_restore_preserves_exact_bytes_and_source_head() {
    let fixture = encrypted_fixture(public_disk(cec_crypto::reference_profile_id()));
    let before_keyring = snapshot(&fixture.keyring);
    let before_wallet = snapshot(&fixture.wallet);
    let destination = fixture.root.join("destination");
    let wallet = Wallet::restore_journal(&destination, &fixture.keyring, &fixture.journal).unwrap();
    assert!(wallet.disk.profile == cec_crypto::reference_profile_id());
    assert!(!wallet.disk.seed_only_guard);
    assert!(wallet.ledger.is_none());
    assert!(
        fs::read(destination.join("wallet.age")).unwrap() == fs::read(&fixture.journal).unwrap()
    );
    assert!(snapshot(&fixture.keyring) == before_keyring);
    assert!(snapshot(&fixture.wallet) == before_wallet);
}

#[test]
fn active_profile_seed_backup_without_journal_stays_guarded_and_source_read_only() {
    let fixture = encrypted_fixture(public_disk(cec_crypto::reference_profile_id()));
    fs::remove_file(fixture.keyring.join("writer.lock")).unwrap();
    fs::remove_file(fixture.keyring.join("current-head")).unwrap();
    let before = snapshot(&fixture.keyring);
    let wallet = Wallet::restore_seed(
        &fixture.root.join("destination"),
        &fixture.root.join("new-keyring"),
        &fixture.keyring,
        &fixture.seed,
    )
    .unwrap();
    assert!(wallet.disk.profile == cec_crypto::reference_profile_id());
    assert!(wallet.disk.seed == [0x42; 32]);
    assert!(wallet.disk.seed_only_guard);
    assert!(wallet.disk.operations.is_empty() && wallet.ledger.is_none());
    assert!(snapshot(&fixture.keyring) == before);
}

#[test]
fn active_profile_seed_restore_still_respects_existing_writer_lock() {
    let fixture = encrypted_fixture(public_disk(cec_crypto::reference_profile_id()));
    let _wallet = Wallet::open(&fixture.wallet, &fixture.keyring).unwrap();
    let before = snapshot(&fixture.root);
    assert!(matches!(
        Wallet::restore_seed(
            &fixture.root.join("destination"),
            &fixture.root.join("new-keyring"),
            &fixture.keyring,
            &fixture.seed,
        ),
        Err(WalletError::Busy)
    ));
    assert!(snapshot(&fixture.root) == before);
}

#[test]
fn seed_restore_does_not_treat_dangling_lock_symlink_as_absent_metadata() {
    let fixture = encrypted_fixture(public_disk(cec_crypto::reference_profile_id()));
    let lock = fixture.keyring.join("writer.lock");
    fs::remove_file(&lock).unwrap();
    let missing = fixture.root.join("missing-lock-target");
    std::os::unix::fs::symlink(&missing, &lock).unwrap();
    let destination = fixture.root.join("destination");
    let new_keyring = fixture.root.join("new-keyring");
    let before_wallet = snapshot(&fixture.wallet);
    assert!(matches!(
        Wallet::restore_seed(&destination, &new_keyring, &fixture.keyring, &fixture.seed),
        Err(WalletError::Io)
    ));
    assert!(!destination.exists() && !new_keyring.exists() && !missing.exists());
    assert!(fs::read_link(&lock).unwrap() == missing);
    assert!(snapshot(&fixture.wallet) == before_wallet);
}
