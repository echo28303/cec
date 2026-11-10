//! Explicit physical qualification, never part of an ordinary test run.
//!
//! This module is a child of `protected_setup`: the financial assertions reuse
//! the genuine offline initialization seam, without inventing operational state.
//! All private state is retained, including failed candidates. No token credential
//! is deleted. PIN entry belongs exclusively to the provider's native terminal.
use super::*;
use crate::pndr_recovery_kit::{ArchiveWorkerPin, TransportMode};
use crate::{
    native_hardware::{
        DeviceHint, HardwareMaterial, HardwareWorker, MAX_OPERATION, NativeHardware,
    },
    native_session::{HardwareScope, NativeWallet},
};
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use std::{
    process::{Command as ProcessCommand, Stdio},
    sync::Arc,
    time::Instant,
};

const SELECTOR: &str =
    "protected_setup::native_hardware_tests::physical_hardware_financial_custody";
const HELPER_SHA256: &str = "339586ba735a69e781ff08882cded4779832d66cd61219497a4db27cc127418d";
const VAULT: Id = [81; 32];
const HARDWARE_SLOT: [u8; 16] = [82; 16];
const PASSWORD_SLOT: [u8; 16] = [83; 16];
const SECOND_SLOT: [u8; 16] = [84; 16];
const INTERRUPTED_MUTATION: Id = [85; 32];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    wallet_id: Id,
    head: Id,
    generation: u64,
    // Private internal comparisons; never printed or passed in argv/env.
    material: [Id; 5],
    method_generation: u64,
}
struct Offline {
    genesis: Arc<ApplicationGenesis>,
    engine: PathBuf,
    blocks: PathBuf,
    helper: PathBuf,
    archive: PathBuf,
}
impl Offline {
    fn new(root: &Path, create: bool) -> Self {
        let helper =
            PathBuf::from(std::env::var_os("CEC_S01A_NATIVE_HELPER").expect("pinned helper path"));
        assert!(helper.is_absolute());
        assert_eq!(
            hex::encode(Sha256::digest(fs::read(&helper).unwrap())),
            HELPER_SHA256
        );
        let signing = ed25519_dalek::SigningKey::from_bytes(&[71; 32]);
        // Reuse the existing offline NAM fixture. No chain, block production,
        // epoch/maturity rules, service or provider process is started here.
        let fixture = native_fixture::Fixture::new_with_artifacts(
            signing.verifying_key().to_bytes(),
            Arc::new(cec_nam::proof::Artifacts::derive().unwrap()),
        );
        let ledger = fixture.ledger(&cec_crypto::NativeCrypto::new());
        let state = EngineAppState {
            network_descriptor: fixture.descriptor.clone(),
            nam_genesis: fixture.genesis_bytes.clone(),
            config_hash: ledger.context().config,
        };
        let engine = root.join("engine-genesis.json");
        if create {
            let validators = (5..=8).map(|n| {
                let key = ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
                serde_json::json!({"address":hex::encode_upper(&Sha256::digest(key)[..20]),"pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&key)},"power":"10","name":""})
            }).collect::<Vec<_>>();
            let encoded = serde_json::to_vec(&serde_json::json!({
                "genesis_time":"2026-01-01T00:00:00Z","chain_id":state.chain_id(),"initial_height":"1",
                "consensus_params":{"block":{"max_bytes":"33554432","max_gas":"-1"},"evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"1048576"},"validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}},
                "validators":validators,"app_hash":hex::encode(ledger.state_hash()),"app_state":serde_json::from_slice::<serde_json::Value>(&state.encode().unwrap()).unwrap()
            })).unwrap();
            write_metadata(&engine, &encoded).unwrap();
            setup::new_directory(&root.join("empty-history")).unwrap();
        }
        let genesis = Arc::new(
            ApplicationGenesis::load_nam(
                &helper,
                &engine,
                Sha256::digest(fs::read(&engine).unwrap()).into(),
                ledger.context().config,
                fixture.artifacts.clone(),
                &fixture.trust,
            )
            .unwrap(),
        );
        Self {
            genesis,
            engine,
            blocks: root.join("empty-history"),
            helper,
            archive: root.join("not-enrolled-archive-worker"),
        }
    }
    fn environment(&self) -> setup::SetupEnvironment<'_> {
        setup::SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &self.helper,
            engine_genesis: &self.engine,
            history_blocks: &self.blocks,
            original_height: 0,
            archive_worker: ArchiveWorkerPin {
                path: self.archive.clone(),
                sha256: [12; 32],
            },
        }
    }
    fn binding(&self) -> AccountBinding {
        let context = crate::wallet_accounts::AccountContext::from_setup(&self.environment());
        AccountBinding {
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: [4; 32],
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
            context,
        }
    }
}
fn request(directory: &Path) -> setup::CreateWallet {
    setup::CreateWallet {
        command_id: [6; 16],
        directory: directory.join("account"),
        transport: TransportMode::Off,
    }
}
fn hint() -> DeviceHint {
    let mut hints = NativeHardware::discover().expect("native USB HID discovery");
    assert_eq!(
        hints.len(),
        1,
        "qualification requires exactly one selected accessible key"
    );
    hints.remove(0)
}
fn progress(message: &str) {
    use std::io::Write;
    let mut tty = OpenOptions::new()
        .write(true)
        .open("/dev/tty")
        .expect("trusted native terminal");
    writeln!(tty, "\nCEC hardware qualification: {message}").unwrap();
    tty.flush().unwrap();
}

// Non-secret operator instructions go only to the controlling native terminal.
// The PIN prompt is exclusively provider-owned and its input is never read here.
fn operator_until(message: &str, deadline: Instant) {
    use std::{io::Write, os::fd::AsRawFd};
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .expect("trusted native terminal");
    writeln!(tty, "{message}\nPress Enter when ready.").unwrap();
    tty.flush().unwrap();
    loop {
        assert!(
            Instant::now() < deadline,
            "native readiness deadline reached; no further ceremony will start"
        );
        let mut poll = libc::pollfd {
            fd: tty.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut poll, 1, 100) };
        assert!(ready >= 0, "native readiness terminal unavailable");
        if ready == 0 {
            continue;
        }
        let mut byte = [0u8; 1];
        // Read just the polled byte: a partial/noncanonical terminal input must
        // never turn readiness into an unbounded line read past this deadline.
        let count = unsafe { libc::read(tty.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
        assert_eq!(count, 1, "native readiness terminal closed");
        assert!(
            matches!(byte[0], b'\n' | b'\r'),
            "only Enter belongs in this readiness prompt"
        );
        break;
    }
    assert!(
        Instant::now() < deadline,
        "native readiness deadline reached"
    );
}
fn confirmed_absence() {
    let deadline = Instant::now() + MAX_OPERATION;
    loop {
        operator_until(
            "Remove the security key from USB. Discovery must confirm no connected key before the test admits a sensitive action.",
            deadline,
        );
        if NativeHardware::discover().unwrap().is_empty() {
            return;
        }
        progress(
            "The key is still connected. No authentication or method action started; unplug it and confirm again.",
        );
    }
}
fn confirmed_reconnect(profile: &crate::native_hardware::DeviceCapabilities) -> DeviceHint {
    let deadline = Instant::now() + MAX_OPERATION;
    loop {
        operator_until(
            "Reconnect the original key. At the next PIN prompt press Escape immediately; do not enter a PIN for cancellation.",
            deadline,
        );
        let devices = NativeHardware::discover().unwrap();
        if devices.len() == 1 {
            let observed = NativeHardware::inspect(&devices[0]).unwrap();
            if observed.aaguid == profile.aaguid
                && observed.product == profile.product
                && observed.firmware_version == profile.firmware_version
                && observed.ctap2 == profile.ctap2
                && observed.hmac_secret == profile.hmac_secret
                && observed.client_pin_set == profile.client_pin_set
                && observed.es256 == profile.es256
                && observed.pin_protocols == profile.pin_protocols
                && observed.library_path == profile.library_path
            {
                return devices.into_iter().next().unwrap();
            }
        }
        progress(
            "Exactly the original single-key profile must be connected. No PIN attempt started; check the USB connection and confirm again.",
        );
    }
}
// Log only the typed error projection. Successful custody, descriptors and
// native handles are never formatted, even for an unexpected positive result.
fn observed<T>(label: &str, result: Result<T>) -> Result<T> {
    eprintln!(
        "S03_PHYSICAL check={label} result_error={:?}",
        result.as_ref().err()
    );
    result
}
fn expect_absent<T>(result: Result<T>) {
    let error = result.err();
    eprintln!("S03_PHYSICAL absence_result={error:?}");
    assert!(
        matches!(
            error,
            Some(WalletError::Hardware(crate::native_hardware::Error::Absent))
        ),
        "absence did not return its required refusal; preserve actual effects for reconciliation"
    );
}
fn absence_and_cancel(
    native: &mut NativeWallet,
    session: &crate::native_session::Session,
    device: &DeviceHint,
    change: MethodChange<'_>,
) -> (crate::native_session::MethodPreview, DeviceHint) {
    let profile = NativeHardware::inspect(device).unwrap();
    confirmed_absence();
    // Admission happens only after actual empty discovery, never merely Enter.
    let preview = native
        .preview_method(session, random().unwrap(), change)
        .unwrap();
    let original = fs::read(native.directory.join("vault-v1/CURRENT")).unwrap();
    expect_absent(native.change_method_hardware(session, &preview, HARDWARE_SLOT, device.clone()));
    assert!(
        observed(
            "session-survives-factor-refusal",
            native.method_display(session, &preview)
        )
        .is_ok()
    );
    let absent = NativeWallet::begin_open(&native.directory, VAULT).unwrap();
    let _registered_absent_lifecycle = absent.lifecycle_handle();
    expect_absent(absent.open_methods_hardware(HARDWARE_SLOT, device.clone()));
    assert!(
        observed(
            "session-survives-factor-refusal",
            native.method_display(session, &preview)
        )
        .is_ok()
    );
    assert!(fs::read(native.directory.join("vault-v1/CURRENT")).unwrap() == original);
    progress(
        "Completed: actual key absence refused both sensitive authentication and opening; original session and CURRENT remain intact.",
    );
    eprintln!("S03_PHYSICAL stage=REAL_ABSENCE_PRESERVES_VALID_SESSION PASS");
    let device = confirmed_reconnect(&profile);
    assert!(matches!(
        observed(
            "native-cancellation",
            native.change_method_hardware(session, &preview, HARDWARE_SLOT, device.clone())
        ),
        Err(WalletError::Hardware(
            crate::native_hardware::Error::Cancelled
        ))
    ));
    assert!(
        observed(
            "session-survives-factor-refusal",
            native.method_display(session, &preview)
        )
        .is_ok()
    );
    assert!(fs::read(native.directory.join("vault-v1/CURRENT")).unwrap() == original);
    progress(
        "Completed: Escape cancellation preserved the same session and CURRENT. The next request needs the known PIN.",
    );
    eprintln!("S03_PHYSICAL stage=REAL_NATIVE_CANCELLATION_PRESERVES_VALID_SESSION PASS");
    (preview, device)
}
fn current(directory: &Path, slot: [u8; 16], device: &DeviceHint) -> (Id, HardwareMaterial) {
    let descriptor =
        ProtectedSetup::locked_hardware_descriptor(directory, VAULT, slot, false).unwrap();
    let operation = random().unwrap();
    let material = observed(
        "fresh-current-assertion",
        HardwareWorker::authenticate(
            descriptor,
            operation,
            Instant::now() + MAX_OPERATION,
            device.clone(),
        )
        .and_then(|worker| worker.join())
        .map_err(WalletError::Hardware),
    )
    .expect("fresh real CURRENT assertion");
    (operation, material)
}
fn credential(operation_id: Id, material: &HardwareMaterial) -> Credential<'_> {
    Credential::Hardware {
        material,
        operation_id,
    }
}
fn material_ids(data: &Payload) -> [Id; 5] {
    let m = data.material.as_ref().unwrap();
    [
        Sha256::digest(data.root).into(),
        Sha256::digest(data.catalog_key).into(),
        Sha256::digest(&m.secrets).into(),
        Sha256::digest(&m.wrapping).into(),
        Sha256::digest(serde_json::to_vec(&data.allocation_receipt).unwrap()).into(),
    ]
}
/// Inspect actual catalog and joint financial ciphertext through the custody
/// recovered from this hardware-authenticated vault. A method-only session or
/// initialization status alone cannot establish these assertions.
fn financial(
    wallet: &ProtectedSetup,
    binding: &AccountBinding,
    request: &setup::CreateWallet,
) -> Expected {
    let data = wallet.load().unwrap();
    assert!(data.catalog_phase == CatalogPhase::Selected);
    let material = data.material.as_ref().unwrap();
    assert!(material.phase == FinancialPhase::Initialized);
    assert!(
        material.operation.is_none(),
        "offline case must not fabricate operational enrollment"
    );
    let receipt = data.allocation_receipt.as_ref().unwrap();
    let catalog = Catalog::open(
        &wallet.directory.join("catalog"),
        StorageKey::from_bytes(data.catalog_key),
        data.allocation.scope,
        data.catalog_expected.as_ref(),
    )
    .unwrap();
    assert_eq!(catalog.accounts().unwrap().len(), 1);
    assert!(catalog.lookup_request(data.allocation.request_id).unwrap() == Some(receipt));
    let root = RootSecret::from_bytes(data.root);
    let allocated = AllocatedAccount::authenticate(
        &catalog,
        &root,
        data.allocation.scope,
        receipt,
        receipt.path,
    )
    .unwrap();
    drop(allocated);
    drop(catalog);
    let wrap: x25519::Identity = std::str::from_utf8(&material.wrapping)
        .unwrap()
        .parse()
        .unwrap();
    let context = cec_abci::joint_head::Context {
        network: binding.context.network,
        config: binding.context.configuration,
        genesis: binding.context.genesis,
        profile: binding.context.profile,
    };
    let head = crate::financial_custody::open_joint_head(
        &request.directory.join("wallet"),
        &request.directory.join("keyring"),
        context,
        material.wallet_id,
        &wrap,
        false,
        None,
    )
    .unwrap();
    let mut store = crate::wallet_store::WalletStore::open_joint(
        &request.directory.join("wallet/indexed-objects-v2"),
        head,
    )
    .unwrap();
    assert!(store.seed_copy().unwrap().as_slice() == &material.secrets[..32]);
    let metadata = store.metadata().unwrap();
    assert_eq!(metadata.network, binding.context.network);
    assert_eq!(metadata.profile, binding.context.profile);
    assert_eq!(
        metadata.binding.as_ref().unwrap().genesis,
        binding.context.genesis
    );
    assert_eq!(
        metadata.binding.as_ref().unwrap().config,
        binding.context.configuration
    );
    assert!(
        crate::wallet_store::pndr_recovery::joint_enrollment(&mut store)
            .unwrap()
            .0
            .as_slice()
            == material.original.as_ref().unwrap()
    );
    drop(store);
    for name in [
        "identity-ready",
        "setup-secrets",
        "setup-command",
        "original",
        "recovery-backend",
    ] {
        assert!(!request.directory.join(name).exists());
    }
    assert!(!request.directory.join("keyring/identity.txt").exists());
    Expected {
        wallet_id: material.wallet_id,
        head: material.selected_head.unwrap(),
        generation: material.generation.unwrap(),
        material: material_ids(&data),
        method_generation: wallet.generation(),
    }
}
fn matches_expected(actual: &Expected, expected: &Expected) {
    assert!(actual.wallet_id == expected.wallet_id);
    assert!(actual.head == expected.head);
    assert_eq!(actual.generation, expected.generation);
    assert!(actual.material == expected.material);
}
fn save_expected(root: &Path, expected: &Expected) {
    let path = root.join("expected-private.json");
    let updated = serde_json::to_vec(expected).unwrap();
    if !path.exists() {
        write_metadata(&path, &updated).unwrap();
        return;
    }
    let original = fs::read(&path).unwrap();
    let previous: Expected = serde_json::from_slice(&original).unwrap();
    // Only the advisory method base changes after the one admitted fault. The
    // authenticated financial identity and custody comparison must not change.
    matches_expected(expected, &previous);
    if expected.method_generation == previous.method_generation {
        return;
    }
    assert!(expected.method_generation > previous.method_generation);
    write_metadata(
        &root.join("expected-private.before-method-update.json"),
        &original,
    )
    .unwrap();
    let next = root.join("expected-private.next.json");
    write_metadata(&next, &updated).unwrap();
    assert!(fs::read(&path).unwrap() == original);
    fs::rename(&next, &path).unwrap();
    File::open(root).unwrap().sync_all().unwrap();
}
fn load_expected(root: &Path) -> Expected {
    serde_json::from_slice(&fs::read(root.join("expected-private.json")).unwrap()).unwrap()
}

#[test]
fn expected_method_generation_update_preserves_identity_and_original_version() {
    let root = std::env::temp_dir().join(format!(
        "cec-s03-expected-{}-{}",
        std::process::id(),
        hex::encode(random().unwrap())
    ));
    crate::secret_store::create_private_dir(&root).unwrap();
    let initial = Expected {
        wallet_id: [1; 32],
        head: [2; 32],
        generation: 3,
        material: [[4; 32]; 5],
        method_generation: 5,
    };
    save_expected(&root, &initial);
    let original = fs::read(root.join("expected-private.json")).unwrap();
    let mut updated: Expected = serde_json::from_slice(&original).unwrap();
    updated.method_generation = 6;
    save_expected(&root, &updated);
    let selected = fs::read(root.join("expected-private.json")).unwrap();
    let saved: Expected = serde_json::from_slice(&selected).unwrap();
    matches_expected(&saved, &initial);
    assert_eq!(saved.method_generation, 6);
    assert!(fs::read(root.join("expected-private.before-method-update.json")).unwrap() == original);
    save_expected(&root, &updated);
    assert!(fs::read(root.join("expected-private.json")).unwrap() == selected);
    assert!(fs::read(root.join("expected-private.before-method-update.json")).unwrap() == original);
    updated.wallet_id[0] ^= 1;
    assert!(std::panic::catch_unwind(|| save_expected(&root, &updated)).is_err());
    assert!(fs::read(root.join("expected-private.json")).unwrap() == selected);
    assert!(fs::read(root.join("expected-private.before-method-update.json")).unwrap() == original);
    assert!(!root.join("expected-private.next.json").exists());
    fs::remove_dir_all(root).unwrap();
}

fn enroll(root: &Path) {
    let directory = root.join("wallet");
    let offline = Offline::new(root, true);
    let device = hint();
    progress(
        "Create hardware-only custody: registration, first derivation, and saved readback each need their own PIN prompt.",
    );
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    let (native, _session) = observed(
        "direct-hardware-create",
        opening.create_hardware(
            HARDWARE_SLOT,
            device.clone(),
            [9; 32],
            [3; 32],
            "S03 physical offline",
        ),
    )
    .unwrap();
    drop(native);
    eprintln!("S03_PHYSICAL stage=DIRECT_HARDWARE_CREATE_AND_SAVED_READBACK PASS");
    let binding = offline.binding();
    let request = request(&directory);
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    progress(
        "Check 1/12: authenticate and inspect the original financial custody (one PIN prompt; no extra inspection prompt).",
    );
    let (mut native, session, status, expected) = observed(
        "authenticated-financial-constructor",
        opening.initialize_hardware_checked(
            HARDWARE_SLOT,
            device.clone(),
            &binding,
            &request,
            &offline.environment(),
            |wallet, _| Ok(financial(wallet, &binding, &request)),
        ),
    )
    .unwrap();
    assert_eq!(status.state, State::RecoveryEnrollmentRequired);
    assert_eq!(status.verified_height, 0);
    assert!(status.wallet_id == expected.wallet_id && status.selected_head == expected.head);
    save_expected(root, &expected);
    progress(
        "Completed check 1/12: actual original account, root, catalog, financial seed and selected head verified.",
    );
    eprintln!("S03_PHYSICAL stage=GENUINE_OFFLINE_FINANCIAL_INITIALIZATION PASS");
    // An independent password is tested here, then lost at process exit. The
    // second process is never supplied that value and uses hardware only.
    let mut password = Zeroizing::new([0; 32]);
    OsRng.try_fill_bytes(password.as_mut()).unwrap();
    let _registered_lifecycle = native.lifecycle_handle();
    let preview = native
        .preview_method(
            &session,
            random().unwrap(),
            MethodChange::AddPassword {
                slot: PASSWORD_SLOT,
                password: password.as_ref(),
            },
        )
        .unwrap();
    progress(
        "Check 2/12: fresh authorization to add an independent temporary CEC password (one PIN prompt). Password-only custody test follows without the key.",
    );
    native
        .change_method_hardware(&session, &preview, HARDWARE_SLOT, device)
        .unwrap();
    assert!(
        observed(
            "old-session-after-password-add",
            native.method_display(&session, &preview)
        )
        .is_err()
    );
    drop(native);
    let wallet = ProtectedSetup::open(
        &directory,
        VAULT,
        Credential::Password {
            slot: PASSWORD_SLOT,
            password: password.as_ref(),
        },
    )
    .unwrap();
    matches_expected(&financial(&wallet, &binding, &request), &expected);
    drop(wallet);
    drop(password);
    progress("Completed check 2/12: password alone opened unchanged protected financial custody.");
    eprintln!("S03_PHYSICAL stage=PASSWORD_OR_ALTERNATIVE PASS");
}
fn reopen(root: &Path) {
    let offline = Offline::new(root, false);
    let directory = root.join("wallet");
    let expected = load_expected(root);
    let device = hint();
    let binding = offline.binding();
    let request = request(&directory);
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    progress(
        "Check 3/12: new-process key-only financial opening and inspection (one PIN prompt; no CEC password).",
    );
    let (mut native, session, status, actual) = observed(
        "authenticated-financial-constructor",
        opening.initialize_hardware_checked(
            HARDWARE_SLOT,
            device.clone(),
            &binding,
            &request,
            &offline.environment(),
            |wallet, _| Ok(financial(wallet, &binding, &request)),
        ),
    )
    .unwrap();
    assert_eq!(status.state, State::RecoveryEnrollmentRequired);
    assert_eq!(status.verified_height, 0);
    assert!(status.wallet_id == expected.wallet_id && status.selected_head == expected.head);
    assert_eq!(status.private_generation, expected.generation);
    matches_expected(&actual, &expected);
    progress(
        "Completed check 3/12: separate process recovered the same actual financial custody with the key alone.",
    );
    eprintln!("S03_PHYSICAL stage=SEPARATE_PROCESS_KEY_ONLY_FINANCIAL_REOPEN PASS");
    let _registered_lifecycle = native.lifecycle_handle();
    progress(
        "Check 4/12: confirm actual absence, cancel with Escape, then freshly authorize the original password-removal action.",
    );
    let (preview, device) = absence_and_cancel(
        &mut native,
        &session,
        &device,
        MethodChange::RemovePassword {
            slot: PASSWORD_SLOT,
        },
    );
    progress(
        "Check 4/12, final part: absence and cancellation passed. Enter the known PIN now to authorize the exact password removal.",
    );
    native
        .change_method_hardware(&session, &preview, HARDWARE_SLOT, device.clone())
        .unwrap();
    assert!(
        observed(
            "old-session-after-password-remove",
            native.method_display(&session, &preview)
        )
        .is_err()
    );
    assert!(
        observed(
            "reused-password-removal",
            native.change_method_hardware(&session, &preview, HARDWARE_SLOT, device.clone())
        )
        .is_err()
    );
    drop(native);
    assert!(
        observed(
            "unprotected-open-after-removal",
            ProtectedSetup::open(&directory, VAULT, Credential::Unprotected)
        )
        .is_err()
    );
    progress(
        "Completed check 4/12: fresh exact removal succeeded; the old session and reused approval refuse.",
    );
    eprintln!("S03_PHYSICAL stage=FRESH_EXACT_SENSITIVE_REMOVE_PASSWORD PASS");
    progress(
        "Check 5/12: reopen with the sole key (one PIN), then freshly attempt to remove that final method (one more PIN; must refuse).",
    );
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    let (mut native, session) = observed(
        "hardware-method-opening",
        opening.open_methods_hardware(HARDWARE_SLOT, device.clone()),
    )
    .unwrap();
    let _registered_lifecycle = native.lifecycle_handle();
    let preview = native
        .preview_method(
            &session,
            random().unwrap(),
            MethodChange::RemoveHardware {
                slot: HARDWARE_SLOT,
            },
        )
        .unwrap();
    assert!(matches!(
        observed(
            "authenticated-final-slot-refusal",
            native.change_method_hardware(&session, &preview, HARDWARE_SLOT, device.clone())
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    drop(native);
    assert!(
        observed(
            "final-slot-still-present",
            ProtectedSetup::locked_hardware_descriptor(&directory, VAULT, HARDWARE_SLOT, false)
        )
        .is_ok()
    );
    progress(
        "Completed check 5/12: final usable method removal refused. Financial identity will be checked with the final remaining-key opening.",
    );
    eprintln!("S03_PHYSICAL stage=FINAL_METHOD_REMOVAL_REFUSAL PASS");
    add_hardware_fault(root, &directory, device, expected);
}
fn add_hardware_fault(root: &Path, directory: &Path, device: DeviceHint, expected: Expected) {
    progress(
        "Check 6/12, opening: authenticate the original key (one PIN) before staging the dedicated second local credential.",
    );
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    let (mut native, session) = observed(
        "hardware-method-opening",
        opening.open_methods_hardware(HARDWARE_SLOT, device.clone()),
    )
    .unwrap();
    let generation = native.configuration_generation;
    let _registered_lifecycle = native.lifecycle_handle();
    let preview = native
        .preview_hardware_method(
            &session,
            INTERRUPTED_MUTATION,
            SECOND_SLOT,
            false,
            HardwareScope::LocalVault,
        )
        .unwrap();
    progress(
        "Check 6/12, enrollment: three PIN prompts authorize CURRENT, register the dedicated second credential, and derive its wrapping key. The test then deliberately interrupts before saved-candidate readback.",
    );
    vault::fail_next_selection();
    assert!(
        observed(
            "add-hardware-durable-interruption",
            native.change_hardware_method_with_key(
                &session,
                &preview,
                HARDWARE_SLOT,
                device.clone(),
                device
            )
        )
        .is_err()
    );
    drop(native);
    let mut expected = expected;
    expected.method_generation = generation;
    save_expected(root, &expected);
    assert!(directory.join("vault-v1/CANDIDATE").exists());
    assert!(
        observed(
            "unprotected-open-during-candidate",
            ProtectedSetup::open(&directory, VAULT, Credential::Unprotected)
        )
        .is_err()
    );
    progress(
        "Completed check 6/12: exact candidate is saved and guarded. The next process resumes it without creating another credential.",
    );
    eprintln!("S03_PHYSICAL stage=ADD_HARDWARE_INTERRUPTED_AFTER_DURABLE_CANDIDATE PASS");
}
fn resume(root: &Path) {
    let offline = Offline::new(root, false);
    let directory = root.join("wallet");
    let expected = load_expected(root);
    let device = hint();
    let candidate = fs::read(directory.join("vault-v1/CANDIDATE")).unwrap();
    let saved =
        ProtectedSetup::locked_hardware_descriptor(&directory, VAULT, SECOND_SLOT, true).unwrap();
    // CURRENT metadata is readable but cannot confer custody while a candidate
    // is pending. A genuine CURRENT assertion still cannot ordinarily open it.
    progress(
        "Check 7/12: one original-key PIN prompt checks guarded ordinary opening and wrong continuation identity, generation and descriptor.",
    );
    let (operation, material) = current(&directory, HARDWARE_SLOT, &device);
    assert!(
        observed(
            "ordinary-open-guarded-by-candidate",
            ProtectedSetup::open(&directory, VAULT, credential(operation, &material))
        )
        .is_err()
    );
    let readback = crate::native_hardware::NativeHardwareReadback::new(
        device.clone(),
        INTERRUPTED_MUTATION,
        Instant::now() + MAX_OPERATION,
    );
    for (mutation, generation) in [
        ([89; 32], expected.method_generation),
        (INTERRUPTED_MUTATION, expected.method_generation + 1),
    ] {
        assert!(
            observed(
                "wrong-resume-id-or-generation",
                ProtectedSetup::resume_method(
                    &directory,
                    VAULT,
                    mutation,
                    generation,
                    credential(operation, &material),
                    MethodChange::AddHardware {
                        descriptor: &saved,
                        enrollment: None,
                        operation_id: INTERRUPTED_MUTATION,
                        readback: &readback
                    }
                )
            )
            .is_err()
        );
        assert!(fs::read(directory.join("vault-v1/CANDIDATE")).unwrap() == candidate);
    }
    let foreign = material.descriptor();
    assert!(
        observed(
            "wrong-resume-descriptor",
            ProtectedSetup::resume_method(
                &directory,
                VAULT,
                INTERRUPTED_MUTATION,
                expected.method_generation,
                credential(operation, &material),
                MethodChange::AddHardware {
                    descriptor: foreign,
                    enrollment: None,
                    operation_id: INTERRUPTED_MUTATION,
                    readback: &readback
                }
            )
        )
        .is_err()
    );
    assert!(fs::read(directory.join("vault-v1/CANDIDATE")).unwrap() == candidate);
    drop(material);
    eprintln!("S03_PHYSICAL stage=WRONG_CONTINUATION_ID_GENERATION_DESCRIPTOR_REFUSAL PASS");
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    progress(
        "Check 8/12: exact restart continuation needs two PIN prompts: authenticate original CURRENT, then unwrap the already saved candidate with its registered second credential.",
    );
    let (mut native, session) = observed(
        "exact-candidate-restart",
        opening.resume_interrupted_hardware_method_with_key(
            INTERRUPTED_MUTATION,
            expected.method_generation,
            HARDWARE_SLOT,
            device.clone(),
            SECOND_SLOT,
            false,
            device.clone(),
        ),
    )
    .unwrap();
    assert!(!directory.join("vault-v1/CANDIDATE").exists());
    let selected =
        ProtectedSetup::locked_hardware_descriptor(&directory, VAULT, SECOND_SLOT, false).unwrap();
    assert!(
        saved == selected,
        "resume must select original credential without enrolling replacement"
    );
    assert!(fs::read(directory.join("vault-v1/CURRENT")).unwrap() == candidate);
    progress(
        "Completed check 8/12: the exact saved candidate is now CURRENT; no replacement enrollment occurred.",
    );
    eprintln!("S03_PHYSICAL stage=EXACT_INTERRUPTED_ADD_HARDWARE_CONTINUATION PASS");
    progress(
        "Check 9/12: open actual financial custody using the second credential alone (one PIN); the same operation also checks wrong vault and operation refusal.",
    );
    let (operation, material) = current(&directory, SECOND_SLOT, &device);
    let wallet = ProtectedSetup::open(&directory, VAULT, credential(operation, &material)).unwrap();
    matches_expected(
        &financial(&wallet, &offline.binding(), &request(&directory)),
        &expected,
    );
    drop(wallet);
    assert!(
        observed(
            "wrong-vault",
            ProtectedSetup::open(&directory, [86; 32], credential(operation, &material))
        )
        .is_err()
    );
    assert!(
        observed(
            "wrong-operation",
            ProtectedSetup::open(&directory, VAULT, credential([87; 32], &material))
        )
        .is_err()
    );
    drop(material);
    progress(
        "Completed check 9/12: second credential recovered unchanged financial custody; wrong contexts refused.",
    );
    eprintln!("S03_PHYSICAL stage=WRONG_VAULT_AND_OPERATION_REFUSAL PASS");
    let first = ProtectedSetup::locked_hardware_descriptor(&directory, VAULT, HARDWARE_SLOT, false)
        .unwrap()
        .encode();
    let second = saved.encode();
    // Canonical v1 descriptor's bounded credential field, preserving slot A's
    // public key/context but selecting the actual dedicated credential B.
    let length_offset = 8 + 8 + 32 + 16 + 32 + 32 + 32 + crate::native_hardware::RP.len();
    let first_length =
        u16::from_le_bytes(first[length_offset..length_offset + 2].try_into().unwrap()) as usize;
    let second_length =
        u16::from_le_bytes(second[length_offset..length_offset + 2].try_into().unwrap()) as usize;
    let mut wrong = first[..length_offset].to_vec();
    wrong.extend_from_slice(&second[length_offset..length_offset + 2 + second_length]);
    wrong.extend_from_slice(&first[length_offset + 2 + first_length..]);
    let wrong = crate::native_hardware::HardwareDescriptor::decode(&wrong).unwrap();
    progress(
        "Check 10/12: one real assertion requests credential B under credential A's expected public key. Enter the correct known PIN; the signed mismatch must refuse.",
    );
    assert!(matches!(
        observed(
            "real-wrong-credential",
            HardwareWorker::authenticate(
                wrong,
                random().unwrap(),
                Instant::now() + MAX_OPERATION,
                device.clone()
            )
            .and_then(|worker| worker.join())
            .map_err(WalletError::Hardware)
        ),
        Err(WalletError::Hardware(
            crate::native_hardware::Error::WrongCredential
        ))
    ));
    eprintln!("S03_PHYSICAL stage=REAL_SAME_DEVICE_WRONG_CREDENTIAL_REFUSAL PASS");
    progress(
        "Check 11/12: use the existing resumed session, then one fresh original-key PIN prompt removes only the second local method.",
    );
    assert!(
        observed(
            "portable-scope-refusal",
            native.preview_hardware_method(
                &session,
                random().unwrap(),
                [88; 16],
                false,
                HardwareScope::PortableRecovery
            )
        )
        .is_err()
    );
    let _registered_lifecycle = native.lifecycle_handle();
    let preview = native
        .preview_method(
            &session,
            random().unwrap(),
            MethodChange::RemoveHardware { slot: SECOND_SLOT },
        )
        .unwrap();
    native
        .change_method_hardware(&session, &preview, HARDWARE_SLOT, device.clone())
        .unwrap();
    assert!(
        observed(
            "old-session-after-second-method-removal",
            native.method_display(&session, &preview)
        )
        .is_err()
    );
    drop(native);
    assert!(
        observed(
            "removed-second-descriptor",
            ProtectedSetup::locked_hardware_descriptor(&directory, VAULT, SECOND_SLOT, false)
        )
        .is_err()
    );
    progress(
        "Check 12/12, removed method: one PIN tests the removed credential's actual assertion; it must no longer open this vault.",
    );
    let operation = random().unwrap();
    let removed = observed(
        "removed-credential-actual-assertion",
        HardwareWorker::authenticate(
            saved,
            operation,
            Instant::now() + MAX_OPERATION,
            device.clone(),
        )
        .and_then(|worker| worker.join())
        .map_err(WalletError::Hardware),
    )
    .unwrap();
    assert!(
        observed(
            "removed-method-open",
            ProtectedSetup::open(&directory, VAULT, credential(operation, &removed))
        )
        .is_err()
    );
    drop(removed);
    progress(
        "Check 12/12, final custody: one final original-key PIN prompt checks unchanged financial custody after scoped removal.",
    );
    let (operation, material) = current(&directory, HARDWARE_SLOT, &device);
    let wallet = ProtectedSetup::open(&directory, VAULT, credential(operation, &material)).unwrap();
    matches_expected(
        &financial(&wallet, &offline.binding(), &request(&directory)),
        &expected,
    );
    drop(wallet);
    drop(material);
    progress(
        "Completed check 12/12: removed method refused; original key retained the same protected financial custody. No further PIN prompts.",
    );
    eprintln!("S03_PHYSICAL stage=LOCAL_SCOPE_REMOVAL_AND_REMAINING_HARDWARE_CUSTODY PASS");
}

/// Controller executes each phase in an independent process with an empty
/// environment. Only retained encrypted/public fixture paths cross processes.
/// Failure preserves the exact state and stops. The controller requires a new
/// root; retained evidence and qualified historical callers are kept privately.
#[test]
#[ignore = "physical USB key effects and trusted terminal interaction; explicit CEC_S03_PHYSICAL=1 only"]
fn physical_hardware_financial_custody() {
    assert_eq!(std::env::var("CEC_S03_PHYSICAL").as_deref(), Ok("1"));
    let root = PathBuf::from(
        std::env::var_os("CEC_S03_STORAGE").expect("fresh absolute private storage path"),
    );
    assert!(root.is_absolute());
    if let Some(stage) = std::env::var_os("CEC_S03_STAGE") {
        setup::private_directory(&root).unwrap();
        match stage.to_str().unwrap() {
            "enroll" => enroll(&root),
            "reopen" => reopen(&root),
            "resume" => resume(&root),
            _ => panic!("unsupported physical fixture stage"),
        }
        return;
    }
    let helper =
        PathBuf::from(std::env::var_os("CEC_S01A_NATIVE_HELPER").expect("pinned helper path"));
    assert!(helper.is_absolute());
    assert!(
        !root.exists(),
        "refuse reuse of retained physical fixture or failed candidate"
    );
    crate::secret_store::create_private_dir(&root).unwrap();
    for stage in ["enroll", "reopen", "resume"] {
        eprintln!("S03_PHYSICAL stage={stage} START");
        let mut command = ProcessCommand::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                SELECTOR,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env_clear()
            .env("CEC_S03_PHYSICAL", "1")
            .env("CEC_S03_STORAGE", &root)
            .env("CEC_S03_STAGE", stage)
            .env("CEC_S01A_NATIVE_HELPER", &helper)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let status = command.status().unwrap();
        assert!(
            status.success(),
            "physical stage failed; retain original state without automatic retry"
        );
    }
    eprintln!(
        "S03_PHYSICAL PASS scope=offline-pre-recovery-financial-custody physical_wrong_device=NOT_RUN selected_operational_actor=NOT_RUN retained_private_state={}",
        root.display()
    );
}
