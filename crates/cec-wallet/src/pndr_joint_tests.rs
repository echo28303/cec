//! W03 component prerequisites and native process adapter. The ordinary tests
//! do not qualify native history: the ignored worker uses genuine joined-fixture
//! history when explicitly launched by the primary's final qualification.
use super::*;
use age::secrecy::ExposeSecret;
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};
fn checked<T, E>(value: std::result::Result<T, E>) -> T {
    value.unwrap_or_else(|_| panic!("W03_COMPONENT_FAILURE"))
}
fn descriptor() -> JointDescriptor {
    let original = Original([7; 160]);
    let identity = age::x25519::Identity::generate();
    JointDescriptor {
        fee: 7,
        selection: Selection {
            wallet: [7; 32],
            context: checked(joint_context_hash(&original)),
            generation: 9,
            head: Zeroizing::new(b"synthetic component DATA".to_vec()),
            identity: Zeroizing::new(identity.to_string().expose_secret().as_bytes().to_vec()),
        },
        inspection: Inspection {
            metadata: [1; 32],
            rows: [2; 32],
            archive: [3; 32],
            generation: 9,
            row_count: 7,
        },
        archive_length: 11,
        original,
    }
}
#[test]
fn w03_g1_distinct_joint_descriptor_roundtrip() {
    let d = descriptor();
    let raw = checked(d.encode());
    let decoded = checked(JointDescriptor::decode(&raw, &d.original));
    assert!(decoded.selection.same(&d.selection));
    assert!(equal_inspection(&decoded.inspection, &d.inspection));
    assert!(JointDescriptor::decode(b"PNDRS12N\x01", &d.original).is_err());
}
#[test]
fn w03_fault_outer_rebind_keeps_all_semantic_descriptor_bytes() {
    let mut d = descriptor();
    let before = checked(d.encode());
    let actual = b"structural malformed stream DATA";
    checked(d.rebind_archive_data(actual));
    let after = checked(d.encode());
    assert!(before[..before.len() - 48] == after[..after.len() - 48]);
    assert!(
        before[before.len() - 16..before.len() - 8] == after[after.len() - 16..after.len() - 8]
    );
    assert!(after[after.len() - 48..after.len() - 16] == Sha256::digest(actual)[..]);
    assert!(after[after.len() - 8..] == (actual.len() as u64).to_be_bytes());
}
#[test]
fn w03_fault_empty_rebind_refuses_without_descriptor_change() {
    let mut d = descriptor();
    let before = checked(d.encode());
    assert!(matches!(
        d.rebind_archive_data(&[]),
        Err(WalletError::Limit)
    ));
    assert!(checked(d.encode()) == before);
}
#[test]
fn w03_g1_independent_enrollment_binding() {
    let d = descriptor();
    let raw = checked(d.encode());
    for slot in 0..5 {
        let mut original = Original(d.original.0);
        original.0[slot * 32] ^= 1;
        assert!(matches!(
            JointDescriptor::decode(&raw, &original),
            Err(WalletError::Network)
        ));
    }
}
#[test]
fn w03_g2_required_identity_refuses_invalid_material() {
    let mut d = descriptor();
    d.selection.identity = Zeroizing::new(b"not an age identity".to_vec());
    assert!(matches!(
        JointDescriptor::decode(&checked(d.encode()), &d.original),
        Err(WalletError::Encryption)
    ));
}
#[test]
fn w03_g2_missing_and_extra_descriptor_bytes_refuse() {
    let d = descriptor();
    let mut raw = checked(d.encode());
    for size in [0, JOINT_TAG.len(), raw.len() - 1] {
        assert!(JointDescriptor::decode(&raw[..size], &d.original).is_err());
    }
    raw.push(0);
    assert!(JointDescriptor::decode(&raw, &d.original).is_err());
}
#[test]
fn w03_g3_archive_has_no_history_authority() {
    let mut d = descriptor();
    // Even a well-shaped descriptor cannot turn a missing history/archive into
    // a completion. Its hashes are DATA; a genuine worker is separately required.
    d.archive_length = pndr_native::CAP + 1;
    assert!(JointDescriptor::decode(&checked(d.encode()), &d.original).is_err());
    assert!(pndr_native::archive_digest(Path::new("/nonexistent-w03-archive")).is_err());
}
#[test]
fn w03_g3_anti_rewind_and_same_generation_equivocation() {
    let d = descriptor();
    let raw = checked(d.encode());
    for (generation, head) in [
        (10, d.selection.head.as_slice()),
        (9, b"other head".as_slice()),
    ] {
        assert!(matches!(
            import_joint(
                &d.original,
                &raw,
                Path::new("/nonexistent-w03-archive"),
                Path::new("/nonexistent-w03-quarantine"),
                Some((generation, head))
            ),
            Err(WalletError::JournalRollback)
        ));
    }
}
#[test]
fn w03_g4_missing_archive_never_creates_quarantine() {
    let d = descriptor();
    let root = std::env::temp_dir().join(format!("cec-w03-absent-{}", std::process::id()));
    assert!(!root.exists());
    assert!(
        import_joint(
            &d.original,
            &checked(d.encode()),
            Path::new("/nonexistent-w03-archive"),
            &root,
            None
        )
        .is_err()
    );
    assert!(!root.exists());
}
#[test]
fn w03_g4_existing_destination_refuses_before_identity_install() {
    let d = descriptor();
    assert!(
        pndr_native::reconstruct_joint(
            Path::new("/tmp"),
            Path::new("/nonexistent-w03-archive"),
            &d.selection,
            joint_context(&d.original)
        )
        .is_err()
    );
    use std::os::unix::fs::DirBuilderExt;
    let root = std::env::temp_dir().join(format!("cec-w03-guard-{}", std::process::id()));
    checked(fs::DirBuilder::new().mode(0o700).create(&root));
    let keyring = root.join("keyring");
    let objects = root.join("objects");
    checked(fs::DirBuilder::new().mode(0o700).create(&keyring));
    checked(fs::DirBuilder::new().mode(0o700).create(&objects));
    checked(cec_abci::joint_head::OpenedJointHead::initialize_recovery_guard(&keyring));
    // A crash before identity/head publication still leaves a persistent gate.
    assert!(matches!(
        cec_abci::joint_head::OpenedJointHead::open(
            &keyring,
            &objects,
            joint_context(&d.original),
            d.selection.wallet
        ),
        Err(cec_abci::joint_head::Error::Poisoned)
    ));
    assert!(cec_abci::joint_head::OpenedJointHead::initialize_recovery_guard(&keyring).is_err());
}

// These exercise actual persisted storage pages and selected mutations. Row
// payloads are structural canaries; they claim neither valid runtime commands
// nor native history/financial acceptance.
#[cfg(feature = "pndr-send-candidate")]
fn runtime_pair() -> (
    WalletStore,
    WalletStore,
    Vec<(Vec<u8>, Option<Zeroizing<Vec<u8>>>)>,
) {
    let fixture = checked(crate::pndr_current_state_tests::load());
    let current = checked(fixture.fresh("current", 2, 3));
    let candidate = checked(fixture.fresh("candidate", 2, 3));
    let mut current = current.wallet.store;
    let mut candidate = candidate.wallet.store;
    let mut rows = vec![(b"meta".to_vec(), Some(Zeroizing::new(vec![1; 17])))];
    for prefix in [b"active/".as_slice(), b"budget/", b"recovery-reason/"] {
        let mut key = prefix.to_vec();
        key.extend([3; 32]);
        rows.push((key, Some(Zeroizing::new(vec![2; 13]))));
    }
    for i in 0u8..40 {
        let mut key = b"command/".to_vec();
        key.extend([i; 32]);
        rows.push((key, Some(Zeroizing::new(vec![i; 19]))));
    }
    checked(current.runtime_commit(&rows));
    checked(candidate.runtime_commit(&rows));
    (current, candidate, rows)
}
#[cfg(feature = "pndr-send-candidate")]
#[test]
#[ignore = "S27b fresh scratch and existing genuine offline signed fixture required"]
fn w03_t04_runtime_comparison_traverses_all_actual_pages() {
    let (mut current, mut candidate, _) = runtime_pair();
    checked(audit_prepared_runtime_unchanged(
        &mut current,
        &mut candidate,
    ));
}
#[cfg(feature = "pndr-send-candidate")]
#[test]
#[ignore = "S27b fresh scratch and existing genuine offline signed fixture required"]
fn w03_t04_runtime_comparison_refuses_actual_changed_late_row() {
    let (mut current, mut candidate, rows) = runtime_pair();
    let key = rows.last().expect("W03_RUNTIME_ROW").0.clone();
    checked(candidate.runtime_commit(&[(key, Some(Zeroizing::new(vec![99; 19])))]));
    assert!(matches!(
        audit_prepared_runtime_unchanged(&mut current, &mut candidate),
        Err(WalletError::JournalRollback)
    ));
}
#[cfg(feature = "pndr-send-candidate")]
#[test]
#[ignore = "S27b fresh scratch and existing genuine offline signed fixture required"]
fn w03_t04_runtime_comparison_refuses_actual_erased_namespace() {
    let (mut current, mut candidate, rows) = runtime_pair();
    let mut transaction = checked(candidate.engine.transaction());
    for (key, _) in rows {
        assert!(checked(
            transaction.remove_current(&checked(runtime_key(&key)))
        ));
    }
    checked(transaction.commit());
    assert!(checked(candidate.runtime_page(None, 1)).is_empty());
    assert!(matches!(
        audit_prepared_runtime_unchanged(&mut current, &mut candidate),
        Err(WalletError::JournalRollback)
    ));
}

#[cfg(feature = "pndr-send-candidate")]
#[test]
#[ignore = "S27b fresh scratch and existing genuine offline signed fixture required"]
fn w03_refusal_data_missing_command_is_actual_absence() {
    let (mut current, _, _) = runtime_pair();
    let (phase, released) = checked(
        crate::runtime_backend::RuntimeBackend::protected_fixture_command_data(
            &mut current,
            [250; 32],
        ),
    );
    assert_eq!(phase, 0);
    assert!(released.is_none());
}

#[cfg(feature = "pndr-send-candidate")]
#[test]
#[ignore = "S27b fresh scratch and existing genuine offline signed fixture required"]
fn w03_refusal_data_malformed_command_is_not_authority_denial() {
    let (mut current, _, _) = runtime_pair();
    assert!(matches!(
        crate::runtime_backend::RuntimeBackend::protected_fixture_command_data(
            &mut current,
            [39; 32],
        ),
        Err(WalletError::Artifact)
    ));
}

#[derive(serde::Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
enum Worker {
    Enroll {
        data: PathBuf,
        keyring: PathBuf,
        original_out: PathBuf,
        public: PublicInputs,
    },
    Capture {
        data: PathBuf,
        keyring: PathBuf,
        original: PathBuf,
        descriptor_out: PathBuf,
        archive_out: PathBuf,
        public: PublicInputs,
    },
    Restore {
        original: PathBuf,
        descriptor: PathBuf,
        archive: PathBuf,
        quarantine: PathBuf,
        public_directory: PathBuf,
        public: PublicInputs,
    },
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicInputs {
    observer: PathBuf,
    engine_genesis: PathBuf,
    engine_sha256: Id,
    config_hash: Id,
    profile: PathBuf,
    crypto_lock: PathBuf,
    verification_key: PathBuf,
    cargo_lock: PathBuf,
    blocks: PathBuf,
}
fn read_private(path: &Path, cap: u64) -> Result<Zeroizing<Vec<u8>>> {
    let metadata = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
    if !path.is_absolute()
        || !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > cap
    {
        return Err(WalletError::Permissions);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let opened = file.metadata().map_err(|_| WalletError::Io)?;
    if metadata.dev() != opened.dev() || metadata.ino() != opened.ino() {
        return Err(WalletError::Permissions);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| WalletError::Io)?;
    if bytes.len() as u64 > cap {
        return Err(WalletError::Limit);
    }
    Ok(bytes)
}
fn write_private(path: &Path, raw: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    file.write_all(raw).map_err(|_| WalletError::Io)?;
    file.sync_all().map_err(|_| WalletError::Io)?;
    File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}
fn public_genesis(
    p: &PublicInputs,
    deadline: std::time::Instant,
) -> Result<cec_abci::genesis::ApplicationGenesis> {
    let read = |path: &Path, cap| -> Result<Vec<u8>> {
        if !path.is_absolute() {
            return Err(WalletError::Permissions);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| WalletError::Io)?;
        let mut raw = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(cap + 1)
            .read_to_end(&mut raw)
            .map_err(|_| WalletError::Io)?;
        if raw.len() as u64 > cap {
            return Err(WalletError::Limit);
        }
        Ok(raw)
    };
    let profile = read(&p.profile, 1024 * 1024)?;
    let lock = read(&p.crypto_lock, 1024 * 1024)?;
    let vk = read(&p.verification_key, 1024 * 1024)?;
    let cargo = read(&p.cargo_lock, 4 * 1024 * 1024)?;
    cec_abci::genesis::ApplicationGenesis::load_with_cancel(
        &p.observer,
        &p.engine_genesis,
        p.engine_sha256,
        p.config_hash,
        cec_crypto::ProfileArtifacts {
            profile: Some(&profile),
            lock: Some(&lock),
            verification_key: Some(&vk),
            cargo_lock: Some(&cargo),
        },
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        deadline,
    )
    .map_err(|_| WalletError::Network)
}
fn open_source(
    data: &Path,
    keyring: &Path,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<WalletStore> {
    let context = genesis.ledger().context();
    // Source roles are the fresh enrolled owner only. Restore has no source fields.
    let original_head = read_private(&keyring.join("current-head"), 4096)?;
    let head_json = original_head
        .strip_prefix(b"CEC-WALLET-JOINT-HEAD-v2\n")
        .ok_or(WalletError::Artifact)?;
    let value: serde_json::Value =
        serde_json::from_slice(head_json).map_err(|_| WalletError::Artifact)?;
    let wallet: Id =
        serde_json::from_value(value.get("wallet").ok_or(WalletError::Artifact)?.clone())
            .map_err(|_| WalletError::Artifact)?;
    let head = cec_abci::joint_head::OpenedJointHead::open(
        keyring,
        &data.join("objects"),
        cec_abci::joint_head::Context {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: genesis.ledger().genesis_hash(),
        },
        wallet,
    )
    .map_err(|_| WalletError::Artifact)?;
    WalletStore::open_joint(data, head)
}
fn worker() -> Result<()> {
    let path =
        PathBuf::from(std::env::var_os("PNDR_S12H_JOINT_PLAN").ok_or(WalletError::Permissions)?);
    let role: Worker =
        serde_json::from_slice(&read_private(&path, 65536)?).map_err(|_| WalletError::Artifact)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(480);
    match role {
        Worker::Enroll {
            data,
            keyring,
            original_out,
            public,
        } => {
            let genesis = public_genesis(&public, deadline)?;
            let mut store = open_source(&data, &keyring, &genesis)?;
            write_private(&original_out, &joint_enrollment(&mut store)?.0)?;
            println!("W03_ENROLL_PASS=true");
        }
        Worker::Capture {
            data,
            keyring,
            original,
            descriptor_out,
            archive_out,
            public,
        } => {
            let original = Original(
                read_private(&original, 160)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            );
            let genesis = public_genesis(&public, deadline)?;
            let mut store = open_source(&data, &keyring, &genesis)?;
            let d = export_joint(&mut store, &original, &archive_out)?;
            write_private(&descriptor_out, &d.encode()?)?;
            println!("W03_CAPTURE_PASS=true");
            println!("W03_ROW_COUNT={}", d.inspection.row_count);
            println!("W03_ARCHIVE_BYTES={}", d.archive_length);
        }
        Worker::Restore {
            original,
            descriptor,
            archive,
            quarantine,
            public_directory,
            public,
        } => {
            let original = Original(
                read_private(&original, 160)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            );
            let descriptor = read_private(&descriptor, DESCRIPTOR_CAP as u64)?;
            let guarded = import_joint(&original, &descriptor, &archive, &quarantine, None)?;
            let rows = guarded.inspection().row_count;
            let genesis = public_genesis(&public, deadline)?;
            let bound = guarded.verify_history(
                &genesis,
                &public_directory,
                &public.observer,
                &public.engine_genesis,
                &public.blocks,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                deadline,
            )?;
            bound.check_current()?;
            println!("W03_RESTORE_PASS=true");
            println!("W03_HISTORY_HEIGHT={}", bound.height());
            println!("W03_ROW_COUNT={rows}");
        }
    }
    Ok(())
}
#[test]
#[ignore = "primary-authorized S12h native process adapter; genuine observer history only"]
fn ipc_joint_driver() {
    if let Err(error) = worker() {
        match error {
            WalletError::JournalRollback => panic!("W03_NATIVE_BINDING_FAILURE"),
            WalletError::NotSynchronized | WalletError::History => {
                panic!("W03_NATIVE_HISTORY_FAILURE")
            }
            WalletError::Encryption | WalletError::Note => panic!("W03_NATIVE_KEY_FAILURE"),
            WalletError::Network => panic!("W03_NATIVE_CONTEXT_FAILURE"),
            WalletError::Crypto => panic!("W03_NATIVE_CRYPTO_FAILURE"),
            WalletError::Receipt => panic!("W03_NATIVE_RECEIPT_FAILURE"),
            WalletError::RecoveryGuarded => panic!("W03_NATIVE_GUARDED_FAILURE"),
            WalletError::Limit => panic!("W03_NATIVE_LIMIT_FAILURE"),
            WalletError::Busy | WalletError::Permissions => panic!("W03_NATIVE_OWNER_FAILURE"),
            _ => panic!("W03_NATIVE_ARCHIVE_FAILURE"),
        }
    }
}
