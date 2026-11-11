//! One password-free Linux recovery set and two source-denied financial openings.
//! No payment, device registration, second-device campaign or historical retry.
use super::*;
use crate::{
    native_catalog::{CatalogOpening, CatalogProviders, NativeCatalog},
    native_desktop_lifecycle::InheritedDesktopLifecycle,
    native_hardware::{
        self as hardware, DeviceHint, HardwareDescriptor, HardwareMaterial, HardwareReadback,
        HardwareWorker, NativeHardware, PackageHardwareDescriptor, PackageHardwareWorker,
        RecoverySetHardwareWorker,
    },
    native_session::NativeWallet,
    native_session_recovered_master::{NativeOwnerRestore, NativeRecoveredWallet},
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::ArchiveCodecSettings,
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::{KitCheckRequest, RecoveryFactor, TransportMode},
    protected_master_recovery::ProtectedMasterRecovery,
    protected_setup::{Credential, ProtectedSetup, Protection, SelectedOwner},
    runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::{
        IntendedCapture, OfflineChecker, RecoveryPreview,
        portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
        records::{ApprovalRecord, IntendedRecord},
    },
    wallet_recovery_set::{RecoverySetEnvelope, RecoverySetExpectation},
};
use age::x25519;
use cec_core::pndr_catalog_authority as a;
use cec_wallet_catalog::Action;
use serde::{Deserialize, Serialize};
use std::io::Write;

const PACKAGE: &str = "fullwallet.cec";
const COMPANION: &str = "continuity.cec";
const OPENING: &str = "opening.cec";
const SOURCE_SLOT: [u8; 16] = [0xa1; 16];
const PACKAGE_SLOT: [u8; 16] = [0xa2; 16];
const DESTINATION_SLOT: [u8; 16] = [0xa3; 16];
const OPENING_SLOT: [u8; 16] = [0xa4; 16];
const OWNER_OPERATION: Id = [0xa5; 32];

fn endpoints() -> [PathBuf; 2] {
    [root().join("p/sa/m.sock"), root().join("p/sb/m.sock")]
}
fn save<T: Serialize>(path: &Path, value: &T) {
    base::save(path, &serde_json::to_value(value).unwrap());
}
fn read<T: for<'a> Deserialize<'a>>(path: &Path) -> T {
    serde_json::from_slice(&crate::secret_store::read_private(path, 8 * 1024 * 1024).unwrap())
        .unwrap()
}
fn checker(fixture: &NativeFixture) -> OfflineChecker {
    OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: root().join("check"),
    }
}
fn providers() -> CatalogProviders {
    // The genuine services emit their independent original identities and caps.
    // These bytes never come from the package or its companion-opening envelope.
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

/// Only public purpose/count reaches the terminal. The provider owns hidden PIN
/// input; no PIN, cached factor or package key is accepted by this fixture.
fn ceremony(life: &InheritedDesktopLifecycle, purpose: &str, number: usize, total: usize) {
    assert!(!life.revoked(), "native desktop lifecycle revoked");
    assert_eq!(std::env::var("CEC_W04_W05_S10_READY").as_deref(), Ok("1"));
    assert!(Instant::now() < deadline());
    assert!(number > 0 && number <= total);
    let mut terminal = fs::OpenOptions::new().write(true).open("/dev/tty").unwrap();
    writeln!(
        terminal,
        "\nS10 {purpose}: assertion {number} of {total}. Use the selected second key; enter its existing PIN only at the hidden local prompt, then touch it."
    )
    .unwrap();
    terminal.flush().unwrap();
}
fn hint() -> DeviceHint {
    // The launcher exposes this exact selected character device, without host
    // sysfs/device discovery or any second authenticator route.
    let path = std::env::var_os("CEC_W04_W05_S10_DEVICE").unwrap();
    let hint = NativeHardware::selected_device(Path::new(&path)).unwrap();
    let capabilities = NativeHardware::inspect(&hint).unwrap();
    assert!(capabilities.ctap2 && capabilities.hmac_secret && capabilities.client_pin_set);
    assert!(capabilities.es256);
    hint
}
fn factor_deadline() -> Instant {
    deadline().min(Instant::now() + hardware::MAX_OPERATION)
}
fn catalog_opening(life: &InheritedDesktopLifecycle) -> CatalogOpening {
    let opening = NativeCatalog::begin_opening();
    life.bind_catalog(opening.lifecycle_handle()).unwrap();
    opening
}
fn wait_factor<T: Send + 'static>(
    life: &InheritedDesktopLifecycle,
    worker: hardware::OwnedWorker<T>,
) -> hardware::Result<T> {
    loop {
        if life.revoked() {
            worker.cancel();
            let _ = worker.join();
            return Err(hardware::Error::Cancelled);
        }
        if worker.is_finished() {
            let result = worker.join()?;
            if life.revoked() {
                return Err(hardware::Error::Cancelled);
            }
            return Ok(result);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
struct Authentication {
    material: HardwareMaterial,
    operation: Id,
}
impl Authentication {
    fn credential(&self) -> Credential<'_> {
        Credential::Hardware {
            material: &self.material,
            operation_id: self.operation,
        }
    }
}
fn authenticate(
    life: &InheritedDesktopLifecycle,
    descriptor: &HardwareDescriptor,
    purpose: &str,
) -> Authentication {
    ceremony(life, purpose, 1, 1);
    let operation = base::random();
    let material = wait_factor(
        life,
        HardwareWorker::authenticate(descriptor.clone(), operation, factor_deadline(), hint())
            .unwrap(),
    )
    .unwrap();
    Authentication {
        material,
        operation,
    }
}
struct Readback<'a> {
    life: &'a InheritedDesktopLifecycle,
    operation: Id,
    end: Instant,
    purpose: &'static str,
}
impl HardwareReadback for Readback<'_> {
    fn check_current(&self) -> hardware::Result<()> {
        if self.life.revoked() {
            Err(hardware::Error::Cancelled)
        } else if Instant::now() >= self.end {
            Err(hardware::Error::Deadline)
        } else {
            Ok(())
        }
    }
    fn authenticate(&self, descriptor: &HardwareDescriptor) -> hardware::Result<HardwareMaterial> {
        self.check_current()?;
        ceremony(self.life, self.purpose, 2, 2);
        wait_factor(
            self.life,
            HardwareWorker::authenticate(descriptor.clone(), self.operation, self.end, hint())?,
        )
    }
}
fn package_descriptor(plan: &PortablePlan) -> PackageHardwareDescriptor {
    let mut methods = plan.methods();
    let Some(MethodDescriptor::Hardware(descriptor)) = methods.next() else {
        panic!("hardware-only saved FullWallet required")
    };
    assert!(
        methods.next().is_none(),
        "no hidden fallback method permitted"
    );
    descriptor.clone()
}
fn package_method(
    life: &InheritedDesktopLifecycle,
    plan: &PortablePlan,
    end: Instant,
    purpose: &str,
) -> MethodMaterial {
    let descriptor = package_descriptor(plan);
    ceremony(life, purpose, 1, 1);
    let operation = base::random();
    let material = wait_factor(
        life,
        PackageHardwareWorker::authenticate(
            descriptor.clone(),
            operation,
            end.min(factor_deadline()),
            hint(),
            plan.context_commitment(),
        )
        .unwrap(),
    )
    .unwrap();
    MethodMaterial::Hardware {
        descriptor,
        material,
        operation,
    }
}
fn imported(
    life: &InheritedDesktopLifecycle,
    check: &OfflineChecker,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
) -> portable::InactiveImport {
    let path = root().join("recovery").join(PACKAGE);
    let plan = portable::saved_plan(&path).unwrap();
    let opening = NativeWallet::begin_portable_open(plan.package_id()).unwrap();
    life.bind_opening(opening.lifecycle_handle()).unwrap();
    opening
        .finish(|opening| {
            opening.check_pending()?;
            let method =
                package_method(life, &plan, opening.deadline(), "open the saved FullWallet");
            opening.check_pending()?;
            portable::import_file(&path, &plan, method, intended, approval, check)
        })
        .unwrap()
}

#[test]
#[ignore = "fresh bounded S10 native fixture, selected USB key and ready terminal required"]
fn password_free_master_recovery() {
    let life = lifecycle();
    assert_eq!(std::env::var("CEC_W04_W05_S10").as_deref(), Ok("1"));
    assert!(unsafe { libc::getpid() } <= 2);
    crate::protected_worker::require_tmpfs(Path::new("/")).unwrap();
    crate::protected_worker::require_tmpfs(root()).unwrap();
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    for forbidden in ["a", "b", "c", "package", "companion"] {
        assert!(!Path::new("/inputs").join(forbidden).exists());
    }
    let original = HardwareDescriptor::decode(
        &crate::secret_store::read_private(
            Path::new("/inputs/s10-hardware-descriptor"),
            hardware::MAX_DESCRIPTOR_BYTES,
        )
        .unwrap(),
    )
    .unwrap();
    let id = base::random();
    let directory = root().join("a/vault");
    // Explicit credential reuse, fresh local vault/slot/HMAC/KDF context. No
    // device registration or source payload/signing-history import takes place.
    let local = PackageHardwareDescriptor::reuse(&original, base::random(), PACKAGE_SLOT)
        .unwrap()
        .reuse_for_local(id, SOURCE_SLOT)
        .unwrap();
    let operation = base::random();
    ProtectedSetup::begin_hardware_create(&directory, id, SOURCE_SLOT, operation).unwrap();
    ProtectedSetup::record_hardware_create_descriptor(&directory, id, &local, operation).unwrap();
    ceremony(
        &life,
        "create source-local hardware custody and saved readback",
        1,
        2,
    );
    let end = factor_deadline();
    let material = wait_factor(
        &life,
        HardwareWorker::authenticate(local.clone(), operation, end, hint()).unwrap(),
    )
    .unwrap();
    let readback = Readback {
        life: &life,
        operation,
        end,
        purpose: "source-local saved custody readback",
    };
    let mut vault = ProtectedSetup::create(
        &directory,
        id,
        Protection::Hardware {
            enrollment: &material,
            operation_id: operation,
            readback: &readback,
        },
        base::random(),
        base::random(),
        "S10 original master",
    )
    .unwrap();
    drop(material);
    let fixture = fresh_fixture(vault.public_owner().unwrap());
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
        command_id: [0xa0; 16],
        directory: PathBuf::from(binding::OWNER_ROOT),
        transport: TransportMode::Off,
    };
    let auth = authenticate(&life, &local, "initialize the original financial owner");
    vault
        .initialize(auth.credential(), &account, &request, &env)
        .unwrap();
    drop(auth);
    let auth = authenticate(&life, &local, "enroll the original financial owner");
    let selected = vault
        .enroll(auth.credential(), &account, &request, &env)
        .unwrap();
    drop(auth);
    let services = (
        fixture.services(&selected),
        fixture.history_service(&selected),
    );
    let protection = selected
        .protect(
            &request,
            &env,
            fixture.settings(&selected),
            fixture.history_trust.clone(),
        )
        .unwrap();
    let saved = selected.directory().join("saved");
    base::directory(&saved);
    selected
        .save_recovery(
            &protection,
            &saved.join("original-kit.cec"),
            &saved.join("original-card.cec"),
        )
        .unwrap();
    for name in ["receive-bundle", "change-bundle"] {
        base::write(
            &root().join("recovery").join(name),
            &selected
                .read(
                    &selected.directory().join(name),
                    cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
                )
                .unwrap(),
        );
    }
    drop(vault);
    let opening = catalog_opening(&life);
    let auth = authenticate(&life, &local, "open original Catalog enrollment");
    let (mut native, session) = opening
        .open_source(&directory, id, auth.credential(), endpoints())
        .unwrap();
    drop(auth);
    // Enrollment requires a second public peer. It is never activated or handed
    // off: this journey covers recovery, reusing S09's unchanged peer evidence.
    let unused_peer = ed25519_dalek::SigningKey::from_bytes(&base::random())
        .verifying_key()
        .to_bytes();
    let action = native
        .preview_enrollment(&session, providers(), unused_peer)
        .unwrap();
    let auth = authenticate(&life, &local, "approve exact current Catalog enrollment");
    let (_, enrollment) = native
        .enroll(&session, action, auth.credential(), false)
        .unwrap();
    base::write(&root().join("recovery/enrollment"), &enrollment);
    drop(auth);
    drop(native);

    let check = checker(&fixture);
    base::directory(&check.workspace);
    let opening = NativeWallet::begin_open(&directory, id).unwrap();
    life.bind_opening(opening.lifecycle_handle()).unwrap();
    ceremony(&life, "open the original FullWallet capture", 1, 1);
    let (wallet, session) = opening
        .open_hardware(SOURCE_SLOT, hint(), &account, &request, &env)
        .unwrap();
    life.bind_session(wallet.lifecycle_handle()).unwrap();
    let auth = authenticate(&life, &local, "prepare exact FullWallet recovery capture");
    let descriptor =
        PackageHardwareDescriptor::reuse(&local, base::random(), PACKAGE_SLOT).unwrap();
    let plan = PortablePlan::new(
        descriptor.package_id(),
        vec![MethodDescriptor::Hardware(descriptor)],
    )
    .unwrap();
    let action = wallet
        .prepare_portable_recovery(
            &session,
            auth.credential(),
            &request,
            plan,
            &root().join("recovery").join(PACKAGE),
            &check,
        )
        .unwrap();
    drop(auth);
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
    let auth = authenticate(&life, &local, "approve exact saved FullWallet export");
    wallet
        .export_portable_recovery(
            &session,
            action,
            auth.credential(),
            &request,
            &check,
            |plan, end, check_current| {
                check_current()?;
                let result =
                    package_method(&life, plan, end, "seal FullWallet hardware protection");
                check_current()?;
                Ok(vec![result])
            },
        )
        .unwrap();
    drop(auth);
    wallet.close().unwrap();

    finish_saved_fullwallet(
        &life, &fixture, &local, &directory, id, &check, &intended, &approval,
    );
    drop(services);
    drop(selected);
    eprintln!(
        "S10_PHASE_COMPLETE password_free_set=true source_denied=true financial_reopen_quote=true new_payments=0"
    );
}

/// The shared tail never captures or replaces the saved FullWallet. The stopped
/// continuation enters here only after checking its original exact checkpoint.
#[allow(clippy::too_many_arguments)]
fn finish_saved_fullwallet(
    life: &InheritedDesktopLifecycle,
    fixture: &NativeFixture,
    local: &HardwareDescriptor,
    directory: &Path,
    id: Id,
    check: &OfflineChecker,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
) {
    // Fresh functional readback consumes only saved bytes after the capture
    // material and native source session have both been dropped.
    let inactive = imported(life, check, intended, approval);
    let identity = x25519::Identity::generate();
    let opening = catalog_opening(life);
    let auth = authenticate(life, local, "open original continuity companion export");
    let (mut native, session) = opening
        .open_source(directory, id, auth.credential(), endpoints())
        .unwrap();
    drop(auth);
    let action = native
        .preview_companion(
            &session,
            &root().join("recovery").join(COMPANION),
            identity.to_public(),
        )
        .unwrap();
    let auth = authenticate(life, local, "approve exact continuity companion export");
    native
        .save_companion(&session, action, &identity, auth.credential(), false)
        .unwrap();
    let action = native
        .prepare_hardware_recovery_set(
            &session,
            auth.credential(),
            base::random(),
            OPENING_SLOT,
            local,
            &root().join("recovery").join(PACKAGE),
            &root().join("recovery").join(COMPANION),
            &root().join("recovery").join(OPENING),
            identity,
            inactive,
        )
        .unwrap();
    save(
        &root().join("recovery/set-expectation"),
        action.expectation(),
    );
    drop(auth);
    let auth = authenticate(
        life,
        local,
        "approve exact complete hardware recovery set export",
    );
    ceremony(
        life,
        "protect companion opening then fresh saved-set readback (two prompts)",
        1,
        2,
    );
    let verified = native
        .export_hardware_recovery_set(&session, action, auth.credential(), hint())
        .unwrap();
    let expected: RecoverySetExpectation = read(&root().join("recovery/set-expectation"));
    assert!(verified.expectation() == &expected);
    drop(auth);
    let current = native.current_snapshot(&session).unwrap();
    save(
        &root().join("recovery/expected-latest"),
        &json!({
            "generation":current.decision().state().generation,"digest":current.decision().state().digest,
            "next_index":1,"owner":intended.accounts[0].expected.owner,
            "namespace":intended.accounts[0].allocation.path.network_namespace,
        }),
    );
    drop(native);
    let first = source_denied_peer(fixture, false, life);
    let second = source_denied_peer(fixture, true, life);
    assert_ne!(first, second);
    let result: serde_json::Value = read(&root().join("c/s10-result"));
    assert_eq!(result["new_payments"], 0);
    assert_eq!(result["cold_process_openings"], 2);
    assert_eq!(result["owner"], json!(intended.accounts[0].expected.owner));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedCheckpointFile {
    sha256_hex: String,
    length: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedCheckpoint {
    schema: String,
    files: BTreeMap<String, SavedCheckpointFile>,
}
impl SavedCheckpoint {
    /// The launcher supplies this independent stopped-attempt identity. Reading
    /// the current directory alone cannot establish that these are original bytes.
    fn load() -> Self {
        let checkpoint: Self = read(Path::new("/inputs/s10-saved-checkpoint.json"));
        assert_eq!(checkpoint.schema, "cec-w10-saved-fullwallet-checkpoint-v1");
        assert!(
            checkpoint
                .files
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
                == Self::original_files()
        );
        checkpoint.check();
        checkpoint
    }
    fn original_files() -> std::collections::BTreeSet<String> {
        let plan = portable::saved_plan(&root().join("recovery").join(PACKAGE)).unwrap();
        let stem = format!(
            "recovery/portable-recovery-{}",
            hex::encode(plan.package_id())
        );
        [
            format!("recovery/{PACKAGE}"),
            "recovery/intended".into(),
            "recovery/approval".into(),
            "recovery/enrollment".into(),
            "recovery/receive-bundle".into(),
            "recovery/change-bundle".into(),
            format!("{stem}.plan"),
            format!("{stem}.candidate"),
            format!("{stem}.seal-attempt"),
            "catalog-provider-enrollment".into(),
            "services.plan".into(),
        ]
        .into_iter()
        .collect()
    }
    fn load_complete() -> Self {
        let checkpoint: Self = read(Path::new("/inputs/s10-complete-set-checkpoint.json"));
        assert_eq!(
            checkpoint.schema,
            "cec-w10-complete-saved-set-checkpoint-v1"
        );
        assert!(
            checkpoint
                .files
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
                == Self::complete_files()
        );
        checkpoint.check();
        checkpoint
    }
    fn complete_files() -> std::collections::BTreeSet<String> {
        let expected: RecoverySetExpectation = read(&root().join("recovery/set-expectation"));
        let stem = format!(
            "recovery/complete-recovery-{}",
            hex::encode(expected.set_id)
        );
        let mut required = Self::original_files();
        required.extend([
            format!("recovery/{COMPANION}"),
            format!("recovery/{OPENING}"),
            "recovery/set-expectation".into(),
            "recovery/expected-latest".into(),
            format!("{stem}.plan"),
            format!("{stem}.candidate"),
            format!("{stem}.seal-attempt"),
        ]);
        required
    }
    fn destination_files() -> std::collections::BTreeSet<String> {
        let mut required: std::collections::BTreeSet<String> = [
            "c/recovered/custody-v1",
            "c/vault/captured-master",
            "c/vault/custody-v1",
            "c/vault/catalog/lineage.enc",
            "c/vault/catalog/catalog.enc",
            "c/vault/catalog/writer.lock",
            "c/vault/vault-v1/CURRENT",
            "c/vault/vault-v1/LOCK",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        required.extend((0..8).map(|i| format!("c/vault/native-catalog-{i:016x}.enc")));
        required
    }
    fn read_pre_fence() -> Self {
        let checkpoint: Self = read(Path::new("/inputs/s10-pre-fence-checkpoint.json"));
        assert_eq!(checkpoint.schema, "cec-w10-pre-fence-owner-checkpoint-v1");
        let mut required = Self::complete_files();
        required.extend(Self::destination_files());
        assert!(
            checkpoint
                .files
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
                == required
        );
        checkpoint
    }
    fn check_file(name: &str, expected: &SavedCheckpointFile) {
        let empty_lock = matches!(
            name,
            "c/vault/catalog/writer.lock" | "c/vault/vault-v1/LOCK"
        );
        assert!((expected.length > 0 || empty_lock) && expected.length <= 16 * 1024 * 1024);
        let path = root().join(name);
        let bytes = crate::secret_store::read_private(&path, expected.length as usize).unwrap();
        assert_eq!(
            bytes.len() as u64,
            expected.length,
            "original checkpoint length changed: {name}"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            expected.sha256_hex,
            "original checkpoint identity changed: {name}"
        );
    }
    fn check_destination(&self) {
        for (name, expected) in &self.files {
            if name.starts_with("c/") {
                Self::check_file(name, expected);
            }
        }
        require_marker_only_destination();
    }
    fn check(&self) {
        let recovery_names: std::collections::BTreeSet<_> = self
            .files
            .keys()
            .filter_map(|name| name.strip_prefix("recovery/").map(str::to_owned))
            .collect();
        let actual: std::collections::BTreeSet<_> = fs::read_dir(root().join("recovery"))
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                assert!(entry.file_type().unwrap().is_file());
                entry.file_name().into_string().unwrap()
            })
            .collect();
        assert!(
            actual == recovery_names,
            "unexpected saved recovery continuation state"
        );
        for (name, expected) in &self.files {
            Self::check_file(name, expected);
        }
        if self.files.keys().any(|name| name.starts_with("c/")) {
            require_marker_only_destination();
        }
    }
}

fn require_marker_only_destination() {
    fn inventory(
        directory: &Path,
        files: &mut std::collections::BTreeSet<String>,
        dirs: &mut std::collections::BTreeSet<String>,
    ) {
        let name = directory
            .strip_prefix(root())
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            fs::symlink_metadata(directory)
                .unwrap()
                .file_type()
                .is_dir()
        );
        dirs.insert(name);
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                inventory(&entry.path(), files, dirs);
            } else {
                assert!(
                    kind.is_file(),
                    "unexpected destination link or special file"
                );
                files.insert(
                    entry
                        .path()
                        .strip_prefix(root())
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                );
            }
        }
    }
    let mut files = std::collections::BTreeSet::new();
    let mut dirs = std::collections::BTreeSet::new();
    inventory(&root().join("c"), &mut files, &mut dirs);
    assert!(
        files == SavedCheckpoint::destination_files(),
        "unexpected pre-FENCE destination state"
    );
    let expected_dirs = [
        "c",
        "c/vault",
        "c/vault/catalog",
        "c/vault/vault-v1",
        "c/recovered",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<std::collections::BTreeSet<_>>();
    assert!(dirs == expected_dirs);
    let id = cec_abci::local_custody::read_marker(&root().join("c/vault"))
        .unwrap()
        .unwrap();
    assert_eq!(
        cec_abci::local_custody::read_marker(Path::new(binding::RESTORED_OWNER_ROOT)).unwrap(),
        Some(id)
    );
    assert!(Instant::now() < deadline());
}
fn require_saved_readback_boundary() {
    require_ready();
    assert_eq!(
        std::env::var("CEC_W04_W05_S10_RESUME_SAVED").as_deref(),
        Ok("1")
    );
    // This is one exact pre-companion boundary, never a generic recovery retry.
    for name in [COMPANION, OPENING, "set-expectation", "expected-latest"] {
        assert!(
            matches!(fs::symlink_metadata(root().join("recovery").join(name)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        );
    }
    assert!(fs::read_dir(root().join("c")).unwrap().next().is_none());
    assert!(!Path::new(binding::RESTORED_OWNER_ROOT).exists());
    assert!(Instant::now() < deadline());
}
fn remove_stopped_coordinator_socket() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let socket = root().join("p/c.sock");
    if let Ok(before) = fs::symlink_metadata(&socket) {
        assert!(before.file_type().is_socket());
        assert_eq!(before.uid(), unsafe { libc::geteuid() });
        assert_eq!(before.mode() & 0o7777, 0o600);
        let error = std::os::unix::net::UnixStream::connect(&socket)
            .expect_err("a live original coordinator cannot be replaced");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        let after = fs::symlink_metadata(&socket).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        fs::remove_file(&socket).unwrap();
    }
}

/// Reopen only the retained original owner and saved kit. This helper cannot
/// initialize, enroll, protect, capture or replace any financial identity.
fn reopen_source_recovery(
    life: &InheritedDesktopLifecycle,
    fixture: &NativeFixture,
) -> (SelectedOwner, Id, HardwareDescriptor) {
    let directory = root().join("a/vault");
    let id = cec_abci::local_custody::read_marker(&directory)
        .unwrap()
        .unwrap();
    let local =
        ProtectedSetup::locked_hardware_descriptor(&directory, id, SOURCE_SLOT, false).unwrap();
    let auth = authenticate(
        life,
        &local,
        "reopen the exact stopped source recovery custody",
    );
    let vault = ProtectedSetup::open(&directory, id, auth.credential()).unwrap();
    let env = fixture.environment();
    let account = vault.verifier_diagnostic_account_binding(&env).unwrap();
    let request = CreateWallet {
        command_id: [0xa0; 16],
        directory: PathBuf::from(binding::OWNER_ROOT),
        transport: TransportMode::Off,
    };
    let selected = vault
        .recovery_custody(auth.credential(), &account, &request, &env)
        .unwrap();
    (selected, id, local)
}

#[test]
#[ignore = "exact original S10 saved-FullWallet stopped checkpoint and unexpired deadline required"]
fn continue_saved_fullwallet_readback() {
    let life = lifecycle();
    require_saved_readback_boundary();
    let checkpoint = SavedCheckpoint::load();
    let fixture = recovered_fixture();
    let directory = root().join("a/vault");
    let (selected, id, local) = reopen_source_recovery(&life, &fixture);
    let intended: IntendedRecord = read(&root().join("recovery/intended"));
    let intended = intended.intended().unwrap();
    let approval: ApprovalRecord = read(&root().join("recovery/approval"));
    let approval = approval.approval().unwrap();
    assert!(selected.retained_recovery_trust().unwrap() == intended.accounts[0].trust);
    let check = checker(&fixture);
    crate::pndr_owner_setup::private_directory(&check.workspace).unwrap();
    remove_stopped_coordinator_socket();
    let services = (
        fixture.services(&selected),
        fixture.history_service(&selected),
    );
    // Fresh actors use the exact retained plans, provider identities and factor
    // custody. No source initialization, protection or capture is reissued.
    checkpoint.check();
    require_saved_readback_boundary();
    finish_saved_fullwallet(
        &life, &fixture, &local, &directory, id, &check, &intended, &approval,
    );
    drop(services);
    drop(selected);
    eprintln!(
        "S10_PHASE_ORIGINAL_SAVED_FULLWALLET_CONTINUED original_checkpoint=true source_denied=true financial_reopen_quote=true new_payments=0"
    );
}

fn require_complete_saved_set_boundary() {
    require_ready();
    assert_eq!(
        std::env::var("CEC_W04_W05_S10_RESUME_COMPLETE_SET").as_deref(),
        Ok("1")
    );
    assert!(fs::read_dir(root().join("c")).unwrap().next().is_none());
    assert!(!Path::new(binding::RESTORED_OWNER_ROOT).exists());
    assert!(Instant::now() < deadline());
}

#[test]
#[ignore = "exact complete original S10 saved set, empty destination and original unexpired deadline required"]
fn continue_complete_saved_set() {
    let life = lifecycle();
    require_complete_saved_set_boundary();
    let checkpoint = SavedCheckpoint::load_complete();
    let fixture = recovered_fixture();
    let intended: IntendedRecord = read(&root().join("recovery/intended"));
    let intended = intended.intended().unwrap();
    let expected: RecoverySetExpectation = read(&root().join("recovery/set-expectation"));
    let enrollment = a::Enrollment::authenticate(
        &crate::secret_store::read_private(&root().join("recovery/enrollment"), a::MAX_FRAME)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(expected.enrollment, enrollment.identity().unwrap());
    assert_eq!(expected.root_binding, enrollment.root);
    assert!(expected.scope == intended.catalog.scope);
    let package = crate::secret_store::read_private(
        &root().join("recovery").join(PACKAGE),
        crate::wallet_recovery_package::MAX_CIPHERTEXT,
    )
    .unwrap();
    let companion =
        crate::secret_store::read_private(&root().join("recovery").join(COMPANION), 128 * 1024)
            .unwrap();
    RecoverySetEnvelope::inspect(
        &root().join("recovery").join(OPENING),
        &expected,
        &package,
        &companion,
    )
    .unwrap();
    let (selected, _, _) = reopen_source_recovery(&life, &fixture);
    assert!(selected.retained_recovery_trust().unwrap() == intended.accounts[0].trust);
    remove_stopped_coordinator_socket();
    let services = (
        fixture.services(&selected),
        fixture.history_service(&selected),
    );
    checkpoint.check();
    require_complete_saved_set_boundary();
    // The complete saved set already passed functional source readback. Only
    // the original source-denied destination path resumes; nothing is exported.
    let first = source_denied_peer(&fixture, false, &life);
    let second = source_denied_peer(&fixture, true, &life);
    assert_ne!(first, second);
    let result: serde_json::Value = read(&root().join("c/s10-result"));
    assert_eq!(result["new_payments"], 0);
    assert_eq!(result["cold_process_openings"], 2);
    assert_eq!(result["owner"], json!(intended.accounts[0].expected.owner));
    drop(services);
    drop(selected);
    eprintln!(
        "S10_PHASE_ORIGINAL_COMPLETE_SAVED_SET_CONTINUED original_checkpoint=true source_denied=true financial_reopen_quote=true new_payments=0"
    );
}

#[test]
#[ignore = "exact marker-only original OwnerCustody, saved set and original unexpired deadline required"]
fn continue_pre_fence_owner() {
    let life = lifecycle();
    require_ready();
    assert_eq!(
        std::env::var("CEC_W04_W05_S10_RESUME_PRE_FENCE").as_deref(),
        Ok("1")
    );
    let checkpoint = SavedCheckpoint::read_pre_fence();
    checkpoint.check();
    let fixture = recovered_fixture();
    let intended: IntendedRecord = read(&root().join("recovery/intended"));
    let intended = intended.intended().unwrap();
    let (selected, _, _) = reopen_source_recovery(&life, &fixture);
    assert!(selected.retained_recovery_trust().unwrap() == intended.accounts[0].trust);
    remove_stopped_coordinator_socket();
    let services = (
        fixture.services(&selected),
        fixture.history_service(&selected),
    );
    checkpoint.check();
    let first = source_denied_peer(&fixture, false, &life);
    let second = source_denied_peer(&fixture, true, &life);
    assert_ne!(first, second);
    let result: serde_json::Value = read(&root().join("c/s10-result"));
    assert_eq!(result["new_payments"], 0);
    assert_eq!(result["cold_process_openings"], 2);
    assert_eq!(result["owner"], json!(intended.accounts[0].expected.owner));
    drop(services);
    drop(selected);
    eprintln!(
        "S10_PHASE_ORIGINAL_PRE_FENCE_OWNER_CONTINUED original_checkpoint=true original_operation=true source_denied=true financial_reopen_quote=true new_payments=0"
    );
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum DiagnosticReceiptPhase {
    DeliveryAttemptedUnknown,
    ReplyObserved,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnosticReceipt {
    schema: String,
    local_request_id: String,
    request_sha256_hex: String,
    phase: DiagnosticReceiptPhase,
    response: crate::runtime_ipc::RuntimeResponse,
}
/// Hash bytes only; never open a wallet store, acquire financial authority or
/// print private filenames/content. The owned runtime must already be stopped.
fn diagnostic_destination_snapshot() -> BTreeMap<PathBuf, Id> {
    fn visit(path: &Path, snapshot: &mut BTreeMap<PathBuf, Id>) {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let meta = fs::symlink_metadata(path).unwrap();
        if meta.is_dir() {
            crate::pndr_owner_setup::private_directory(path).unwrap();
            for entry in fs::read_dir(path).unwrap() {
                visit(&entry.unwrap().path(), snapshot);
            }
        } else if meta.is_file() {
            use std::io::Read;
            let public_page = path.starts_with(root().join("c/recovered/public-pages"))
                && matches!(meta.mode() & 0o7777, 0o400 | 0o444);
            let mut file = if public_page {
                assert_eq!(meta.uid(), unsafe { libc::geteuid() });
                fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path)
                    .unwrap()
            } else {
                crate::secret_store::open_private(path).unwrap()
            };
            let held = file.metadata().unwrap();
            assert!(
                held.is_file()
                    && held.uid() == meta.uid()
                    && held.dev() == meta.dev()
                    && held.ino() == meta.ino()
                    && held.mode() == meta.mode()
            );
            let mut hash = Sha256::new();
            let mut bytes = zeroize::Zeroizing::new([0u8; 65536]);
            loop {
                let n = file.read(bytes.as_mut()).unwrap();
                if n == 0 {
                    break;
                }
                hash.update(&bytes[..n]);
            }
            snapshot.insert(path.to_owned(), hash.finalize().into());
        } else {
            use std::os::unix::fs::FileTypeExt;
            // A stopped runtime may retain its endpoint inode. It is never
            // connected or opened; retain only its kernel identity as evidence.
            assert!(meta.file_type().is_socket() && path == root().join("c/owner-0.sock"));
            assert_eq!(meta.uid(), unsafe { libc::geteuid() });
            assert_eq!(meta.mode() & 0o7777, 0o600);
            let mut hash = Sha256::new();
            hash.update(b"CEC-S10-DIAGNOSTIC-STOPPED-SOCKET\0");
            for value in [
                meta.dev(),
                meta.ino(),
                meta.mode() as u64,
                meta.uid() as u64,
            ] {
                hash.update(value.to_be_bytes());
            }
            snapshot.insert(path.to_owned(), hash.finalize().into());
        }
    }
    let mut snapshot = BTreeMap::new();
    visit(&root().join("c"), &mut snapshot);
    snapshot
}

#[test]
#[ignore = "one fresh local hardware assertion for read-only original receipt diagnosis; no financial run"]
fn inspect_original_verify_contact_receipt() {
    assert_eq!(
        std::env::var("CEC_W04_W05_S10_LOCAL_AUDIT").as_deref(),
        Ok("1")
    );
    assert_eq!(std::env::var("CEC_W04_W05_S10_READY").as_deref(), Ok("1"));
    let before = diagnostic_destination_snapshot();
    let directory = root().join("c/vault");
    let id = cec_abci::local_custody::read_marker(&directory)
        .unwrap()
        .unwrap();
    let descriptor =
        ProtectedSetup::locked_hardware_descriptor(&directory, id, DESTINATION_SLOT, false)
            .unwrap();
    let state = Path::new(binding::RESTORED_OWNER_ROOT).join("client-0");
    assert!(
        fs::symlink_metadata(state.join("context.json"))
            .unwrap()
            .is_file()
    );
    let requests: Vec<_> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .ends_with(".request.json")
        })
        .collect();
    assert_eq!(
        requests.len(),
        1,
        "exactly one original retained request required"
    );
    let stem = requests[0]
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .strip_suffix(".request.json")
        .unwrap();
    assert!(
        stem.len() == 32
            && stem
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    for suffix in ["receipt.json", "delivery.lock"] {
        assert!(
            fs::symlink_metadata(state.join(format!("{stem}.{suffix}")))
                .unwrap()
                .is_file()
        );
    }
    if std::env::var("CEC_W04_W05_S10_LOCAL_AUDIT_PREFLIGHT").as_deref() == Ok("1") {
        assert!(
            diagnostic_destination_snapshot() == before,
            "read-only audit preflight changed destination bytes"
        );
        eprintln!("S10_LOCAL_RECEIPT_AUDIT_PREFLIGHT_PASS");
        return;
    }
    let life = lifecycle();
    let operation = base::random();
    // This independent 120-second local factor bound authorizes diagnosis only.
    // It neither replaces nor extends the expired financial fixture deadline.
    let end = Instant::now() + hardware::MAX_OPERATION;
    assert!(!life.revoked());
    let mut terminal = fs::OpenOptions::new().write(true).open("/dev/tty").unwrap();
    writeln!(terminal, "\nS10 read-only original receipt audit: assertion 1 of 1. Enter the selected key's existing PIN only at its hidden local prompt, then touch it.").unwrap();
    terminal.flush().unwrap();
    let material = wait_factor(
        &life,
        HardwareWorker::authenticate(descriptor, operation, end, hint()).unwrap(),
    )
    .unwrap();
    let master = ProtectedMasterRecovery::open(
        &directory,
        id,
        Credential::Hardware {
            material: &material,
            operation_id: operation,
        },
    )
    .unwrap();
    drop(material);
    let records = master
        .diagnostic_owner_records(OWNER_OPERATION, Path::new(binding::RESTORED_OWNER_ROOT))
        .unwrap();
    let socket = root().join("c/owner-0.sock");
    // The existing encrypted context is required above. This constructor opens
    // client DATA only and neither connects to nor starts the old socket.
    let client =
        crate::runtime_client::RuntimeClient::open_protected(&socket, &state, records.clone())
            .unwrap();
    let retained = client.load_retained_file(&requests[0]).unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: original @ Command::VerifyContact { .. },
    } = retained.command()
    else {
        panic!("original request is not VerifyContact")
    };
    let receipt_path = client.receipt_file(&retained).unwrap();
    let ciphertext = crate::secret_store::read_private(
        &receipt_path,
        crate::runtime_client::RECORD_BYTES + crate::protected_records::OVERHEAD,
    )
    .unwrap();
    let plaintext = records
        .open(
            &receipt_path,
            crate::protected_records::RecordPurpose::RuntimeRecord,
            &ciphertext,
            crate::runtime_client::RECORD_BYTES,
        )
        .unwrap();
    let receipt: DiagnosticReceipt = serde_json::from_slice(&plaintext)
        .unwrap_or_else(|_| panic!("original receipt codec refused"));
    assert!(receipt.schema == "cec-wallet-runtime-client-receipt-v1");
    assert!(receipt.local_request_id == retained.local_request_id());
    assert!(receipt.request_sha256_hex == retained.request_sha256_hex());
    assert!(receipt.response.schema == crate::runtime_ipc::SCHEMA);
    match receipt.phase {
        DiagnosticReceiptPhase::DeliveryAttemptedUnknown => {
            assert!(receipt.response.status == ResponseStatus::Unknown)
        }
        DiagnosticReceiptPhase::ReplyObserved => {
            assert!(receipt.response.status != ResponseStatus::Unknown)
        }
    }
    let kind = match receipt.response.contact_payment.as_ref() {
        Some(Response::Contact { .. }) => {
            assert!(
                receipt
                    .response
                    .contact_payment
                    .as_ref()
                    .unwrap()
                    .valid_for(original)
            );
            "contact"
        }
        Some(_) => "other_contact_response",
        None if receipt.response.payload.is_none()
            && receipt.response.received_spendability.is_none()
            && receipt.response.staking.is_none()
            && receipt.response.disclosure_preview.is_none()
            && receipt.response.disclosure_export.is_none()
            && receipt.response.control_preview.is_none()
            && receipt.response.control_job.is_none()
            && receipt.response.snapshot_preview.is_none()
            && receipt.response.snapshot_job.is_none()
            && receipt.response.swap.is_none() =>
        {
            "no_payload"
        }
        None => "other_runtime_response",
    };
    assert!(!life.revoked() && Instant::now() < end);
    assert!(
        diagnostic_destination_snapshot() == before,
        "read-only audit changed destination bytes"
    );
    // Closed enums and a fixed response-kind vocabulary are the only projection.
    eprintln!("S10_ORIGINAL_VERIFY_CONTACT {}", serde_json::to_string(&json!({
        "status":receipt.response.status,"error_code":receipt.response.error_code,"response_kind":kind,
    })).unwrap());
}

#[test]
#[ignore = "fixed S10 source-denied hardware recovery peer"]
fn source_denied_recovered_owner() {
    let life = lifecycle();
    require_source_denied();
    let fixture = recovered_fixture();
    let check = checker(&fixture);
    base::directory(&check.workspace);
    let intended: IntendedRecord = read(&root().join("recovery/intended"));
    let intended = intended.intended().unwrap();
    let approval: ApprovalRecord = read(&root().join("recovery/approval"));
    let approval = approval.approval().unwrap();
    let expected: RecoverySetExpectation = read(&root().join("recovery/set-expectation"));
    let public_enrollment = a::Enrollment::authenticate(
        &crate::secret_store::read_private(&root().join("recovery/enrollment"), a::MAX_FRAME)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(expected.enrollment, public_enrollment.identity().unwrap());
    assert_eq!(expected.root_binding, public_enrollment.root);
    assert!(expected.scope == intended.catalog.scope);
    let latest: serde_json::Value = read(&root().join("recovery/expected-latest"));
    let reopen = std::env::var("CEC_W04_W05_S10_REOPEN_OWNER").as_deref() == Ok("1");
    let pre_fence = std::env::var("CEC_W04_W05_S10_PRE_FENCE_OWNER").as_deref() == Ok("1");
    assert!(!(pre_fence && reopen));
    if pre_fence {
        let checkpoint = SavedCheckpoint::read_pre_fence();
        checkpoint.check_destination();
    }
    let opening = usize::from(reopen);
    let directory = root().join("c/vault");
    let package = root().join("recovery").join(PACKAGE);
    let companion = root().join("recovery").join(COMPANION);
    let opener = root().join("recovery").join(OPENING);
    let namespace = intended.accounts[0].allocation.path.network_namespace;
    let allocation = || Action::Allocate {
        version: cec_wallet_keys::DerivationVersion::DevV1,
        namespace,
        label: "S10 recovered next account".into(),
    };
    let mut reopened_master = None;
    let mut reopened_auth = None;
    let (id, current, next) = if !reopen && !pre_fence {
        assert!(!directory.exists());
        let opening = catalog_opening(&life);
        let package_bytes = crate::secret_store::read_private(
            &package,
            crate::wallet_recovery_package::MAX_CIPHERTEXT,
        )
        .unwrap();
        let companion_bytes = crate::secret_store::read_private(&companion, 128 * 1024).unwrap();
        // Wrong independent set context refuses before a prompt or destination
        // mutation, while preserving every original saved component.
        let mut wrong = expected.clone();
        wrong.set_id[0] ^= 1;
        assert!(
            RecoverySetEnvelope::inspect(&opener, &wrong, &package_bytes, &companion_bytes)
                .is_err()
        );
        assert!(!directory.exists());
        let envelope =
            RecoverySetEnvelope::inspect(&opener, &expected, &package_bytes, &companion_bytes)
                .unwrap();
        ceremony(&life, "open the protected saved companion identity", 1, 1);
        let operation = base::random();
        let material = wait_factor(
            &life,
            RecoverySetHardwareWorker::authenticate(
                envelope.descriptor().clone(),
                operation,
                factor_deadline(),
                hint(),
                envelope.context(),
            )
            .unwrap(),
        )
        .unwrap();
        let identity = envelope
            .open(
                &opener,
                &package_bytes,
                &companion_bytes,
                &material,
                operation,
            )
            .unwrap();
        drop(material);
        let inactive = imported(&life, &check, &intended, &approval);
        assert_eq!(inactive.later_account_count(), None);
        let descriptor = package_descriptor(&portable::saved_plan(&package).unwrap());
        let id = base::random();
        let action = opening
            .prepare_hardware_recovery(
                inactive,
                &package,
                &companion,
                &identity,
                &expected,
                &descriptor,
                &directory,
                id,
                DESTINATION_SLOT,
                base::random(),
                endpoints(),
            )
            .unwrap();
        // Exact native consent precedes creation of the new local context and
        // its two assertions; no saved package/local factor can replace another.
        ceremony(
            &life,
            "approve destination-local credential reuse and saved readback (two prompts)",
            1,
            2,
        );
        let (mut native, session) = action.confirm(true, hint()).unwrap();
        drop(identity);
        let local =
            ProtectedSetup::locked_hardware_descriptor(&directory, id, DESTINATION_SLOT, false)
                .unwrap();
        assert_eq!(local.vault_id(), id);
        assert_ne!(local.vault_id(), descriptor.package_id());
        assert_ne!(local.slot_id(), descriptor.slot_id());
        let action = native.preview_recovery(&session).unwrap();
        let auth = authenticate(&life, &local, "approve exact current Catalog recovery");
        native
            .recover(&session, action, auth.credential(), false)
            .unwrap();
        drop(auth);
        let observed = native.refresh(&session).unwrap();
        assert_eq!(json!(observed.digest), latest["digest"]);
        let next = native.apply(&session, [0xa6; 32], allocation()).unwrap();
        assert_eq!(next.path.account_index, 1);
        let current = native.current_snapshot(&session).unwrap();
        drop(native);
        (id, current, next)
    } else {
        let id = cec_abci::local_custody::read_marker(&directory)
            .unwrap()
            .unwrap();
        let local =
            ProtectedSetup::locked_hardware_descriptor(&directory, id, DESTINATION_SLOT, false)
                .unwrap();
        let opening = catalog_opening(&life);
        let auth = authenticate(
            &life,
            &local,
            if pre_fence {
                "reopen retained pre-FENCE destination custody"
            } else {
                "cold reopen destination-local Catalog custody"
            },
        );
        let (native, session) = opening
            .open_recovered(&directory, id, auth.credential(), endpoints())
            .unwrap();
        let current = native.current_snapshot(&session).unwrap();
        drop(native);
        let master = ProtectedMasterRecovery::open(&directory, id, auth.credential()).unwrap();
        let catalog = master.catalog(&current).unwrap();
        let next = catalog.lookup_request([0xa6; 32]).unwrap().unwrap().clone();
        assert!(next.command.action == allocation());
        assert_eq!(next.path.account_index, 1);
        assert_eq!(catalog.accounts().unwrap().len(), 2);
        if pre_fence {
            let change = current.decision().change().unwrap();
            assert_eq!(change.kind, a::MUTATE);
            assert_eq!(change.request, [0xa6; 32]);
            assert_eq!(change.after.generation, next.generation);
            assert_eq!(current.decision().records().len(), 3);
        }
        drop(catalog);
        reopened_master = Some(master);
        reopened_auth = Some(auth);
        (id, current, next)
    };
    assert_eq!(current.decision().enrollment(), &public_enrollment);
    assert_eq!(
        current.decision().state().generation,
        latest["generation"].as_u64().unwrap() + 1
    );
    let local = ProtectedSetup::locked_hardware_descriptor(&directory, id, DESTINATION_SLOT, false)
        .unwrap();
    let auth = reopened_auth.unwrap_or_else(|| {
        authenticate(
            &life,
            &local,
            "open destination original-master custody and Restore preview",
        )
    });
    let mut master = reopened_master.unwrap_or_else(|| {
        ProtectedMasterRecovery::open(&directory, id, auth.credential()).unwrap()
    });
    let catalog = master.catalog(&current).unwrap();
    assert_eq!(catalog.accounts().unwrap().len(), 2);
    assert!(catalog.lookup_request([0xa6; 32]).unwrap().unwrap() == &next);
    drop(catalog);
    let selected = master
        .select_covered_account(
            intended.accounts[0].allocation.path,
            &intended,
            &check,
            None,
            &current,
        )
        .unwrap();
    assert_eq!(
        selected.summary().owner,
        intended.accounts[0].expected.owner
    );
    let request = OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust: intended.accounts[0].trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: package,
            worker: fixture.roles["archive"].archive(),
            workspace: check.workspace.clone(),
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
    let (admission, restore_session, mut restore_action) = NativeOwnerRestore::preview(
        &master,
        auth.credential(),
        selected,
        OWNER_OPERATION,
        request,
        &current,
    )
    .unwrap();
    life.bind_authority(admission.lifecycle_authority())
        .unwrap();
    drop(auth);
    let fence_path = Path::new(binding::RESTORED_OWNER_ROOT).join("same-pair-fence");
    let prior_fence = fs::read(&fence_path).ok();
    if !reopen {
        assert!(prior_fence.is_none());
    }
    let auth = authenticate(
        &life,
        &local,
        "approve original financial Restore (no new payment)",
    );
    let owner = admission
        .restore(
            &mut master,
            auth.credential(),
            &restore_session,
            &mut restore_action,
            &current,
        )
        .unwrap();
    drop(auth);
    drop(admission);
    assert!(owner.report().disk_reopened);
    assert_eq!(owner.report().verified_height, 2);
    assert!(owner.report().writer_generation > 0);
    let fence = fs::read(&fence_path).unwrap();
    if reopen {
        assert_eq!(prior_fence.as_ref().unwrap(), &fence);
        let first: serde_json::Value = read(&root().join("c/s10-opening-0"));
        assert_eq!(first["fence_sha256"], hex::encode(Sha256::digest(&fence)));
        assert_eq!(first["writer_generation"], owner.report().writer_generation);
    }
    let writer_generation = owner.report().writer_generation;
    let socket = root().join(format!("c/owner-{opening}.sock"));
    let config = owner
        .configure_restored(restored_config(
            &fixture,
            &owner,
            &intended.accounts[0].trust,
            &socket,
        ))
        .unwrap();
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
    let auth = authenticate(&life, &local, "open recovered owner interactive session");
    let (mut wallet, session) =
        NativeRecoveredWallet::open(&master, auth.credential(), owner).unwrap();
    life.bind_authority(wallet.lifecycle_authority()).unwrap();
    drop(auth);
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
    let auth = authenticate(
        &life,
        &local,
        "approve recovered Start with pause_first=false",
    );
    let grant = wallet
        .approve_recovered_start(&master, auth.credential(), &session, &action)
        .unwrap();
    drop(auth);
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
            // VerifyContact completes synchronously. An unresolved original
            // attempt must preserve its request, receipt and delivery lock.
            let completed = response.status == ResponseStatus::Observed
                && matches!(&response.contact_payment, Some(Response::Contact { contact }) if contact.root_hex == root_hex);
            if !completed {
                let kind = match &response.contact_payment {
                    Some(Response::Contact { .. }) => "contact",
                    Some(_) => "other_contact_response",
                    None => "no_contact_response",
                };
                eprintln!("S10_ORIGINAL_VERIFY_CONTACT_TERMINAL {}", serde_json::to_string(&json!({
                    "status":response.status,"error_code":response.error_code,"response_kind":kind,
                })).unwrap());
                panic!(
                    "original VerifyContact did not complete; original request and receipt retained"
                );
            }
        }
    }
    let quote = usable_quote(&client, intended.accounts[0].trust.receive_root);
    assert_eq!(quote.fee, 1);
    assert_eq!(quote.legs[0].payment.amount, 5);
    assert!(quote.valid_until > 112 && 5 + quote.fee <= native_total);
    assert_eq!(
        quote.genesis_hex,
        hex::encode(intended.accounts[0].expected.genesis)
    );
    drop(client);
    base::healthy(&wallet.close().unwrap().unwrap());
    let result = json!({
        "owner":intended.accounts[0].expected.owner,"next_index":next.path.account_index,
        "fence_sha256":hex::encode(Sha256::digest(&fence)),"writer_generation":writer_generation,
        "history_height":2,"quote_amount":5,"quote_fee":1,"native_available":native_total,
        "healthy_closed":true,"new_payments":0,"cold_process_openings":opening + 1,
        "password_free_set":true,"source_denied":true,
    });
    save(&root().join(format!("c/s10-opening-{opening}")), &result);
    if reopen {
        save(&root().join("c/s10-result"), &result);
        eprintln!(
            "S10_PHASE_COLD_REOPEN_COMPLETE same_fence=true financial_quote=true new_payments=0"
        );
    } else {
        eprintln!("S10_PHASE_FIRST_RECOVERY_COMPLETE financial_quote=true new_payments=0");
    }
}
