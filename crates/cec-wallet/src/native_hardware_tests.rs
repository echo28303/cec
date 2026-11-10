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
// Non-secret operator instructions go only to the controlling native terminal.
// The PIN prompt is exclusively provider-owned and its input is never read here.
fn operator(message: &str) {
    use std::io::{BufRead, Write};
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .expect("trusted native terminal");
    tty.write_all(message.as_bytes()).unwrap();
    tty.write_all(b"\nPress Enter when ready.\n").unwrap();
    tty.flush().unwrap();
    let mut line = String::new();
    std::io::BufReader::new(&tty).read_line(&mut line).unwrap();
    assert!(
        line.trim().is_empty(),
        "only readiness confirmation belongs in this prompt"
    );
}
fn current(directory: &Path, slot: [u8; 16], device: &DeviceHint) -> (Id, HardwareMaterial) {
    let descriptor =
        ProtectedSetup::locked_hardware_descriptor(directory, VAULT, slot, false).unwrap();
    let operation = random().unwrap();
    let material = HardwareWorker::authenticate(
        descriptor,
        operation,
        Instant::now() + MAX_OPERATION,
        device.clone(),
    )
    .unwrap()
    .join()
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
    write_metadata(
        &root.join("expected-private.json"),
        &serde_json::to_vec(expected).unwrap(),
    )
    .unwrap();
}
fn load_expected(root: &Path) -> Expected {
    serde_json::from_slice(&fs::read(root.join("expected-private.json")).unwrap()).unwrap()
}

fn enroll(root: &Path, resume_registered: bool) {
    let directory = root.join("wallet");
    // Continuation accepts only the original known registration, before any
    // vault payload exists. Loading the offline fixture must not rewrite its
    // original public genesis or enroll another device credential.
    let retained = resume_registered.then(|| {
        let genesis = fs::read(root.join("engine-genesis.json")).unwrap();
        let intent = fs::read(directory.join("vault-v1/HARDWARE-INTENT")).unwrap();
        assert_eq!(
            intent.len(),
            128,
            "exact canonical registered-create intent"
        );
        let operation: Id = intent[96..128].try_into().unwrap();
        assert!(
            operation == [9; 32],
            "original allocation operation required"
        );
        let bytes = fs::read(directory.join("vault-v1/HARDWARE-DESCRIPTOR")).unwrap();
        let descriptor = ProtectedSetup::locked_enrollment_descriptor(
            &directory,
            VAULT,
            [0; 32],
            0,
            HARDWARE_SLOT,
            operation,
        )
        .unwrap();
        assert!(descriptor.encode() == bytes);
        (genesis, bytes)
    });
    let offline = Offline::new(root, !resume_registered);
    let device = hint();
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    let (native, _session) = if resume_registered {
        // Existing native preflight refuses CURRENT/CANDIDATE or any other
        // progressed state before an assertion or possible root generation.
        opening.resume_registered_hardware_create(
            HARDWARE_SLOT,
            device.clone(),
            [9; 32],
            [3; 32],
            "S03 physical offline",
        )
    } else {
        opening.create_hardware(
            HARDWARE_SLOT,
            device.clone(),
            [9; 32],
            [3; 32],
            "S03 physical offline",
        )
    }
    .unwrap();
    drop(native);
    if let Some((genesis, descriptor)) = &retained {
        assert!(fs::read(root.join("engine-genesis.json")).unwrap() == *genesis);
        assert!(
            ProtectedSetup::locked_hardware_descriptor(&directory, VAULT, HARDWARE_SLOT, false)
                .unwrap()
                .encode()
                == *descriptor
        );
        eprintln!(
            "S03_PHYSICAL stage=EXACT_REGISTERED_CREATE_AND_SAVED_READBACK_CONTINUATION PASS"
        );
    } else {
        eprintln!("S03_PHYSICAL stage=DIRECT_HARDWARE_CREATE_AND_SAVED_READBACK PASS");
    }
    let binding = offline.binding();
    let request = request(&directory);
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    let (mut native, session, status) = opening
        .initialize_hardware(
            HARDWARE_SLOT,
            device.clone(),
            &binding,
            &request,
            &offline.environment(),
        )
        .unwrap();
    assert_eq!(status.state, State::RecoveryEnrollmentRequired);
    assert_eq!(status.verified_height, 0);
    // Inspect persisted private custody separately after the genuine public
    // native constructor. The returned session contains no financial/root key.
    let (operation, material) = current(&directory, HARDWARE_SLOT, &device);
    let wallet = ProtectedSetup::open(&directory, VAULT, credential(operation, &material)).unwrap();
    let expected = financial(&wallet, &binding, &request);
    assert!(status.wallet_id == expected.wallet_id && status.selected_head == expected.head);
    save_expected(root, &expected);
    drop(wallet);
    drop(material);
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
    native
        .change_method_hardware(&session, &preview, HARDWARE_SLOT, device)
        .unwrap();
    assert!(native.method_display(&session, &preview).is_err());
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
    if let Some((genesis, descriptor)) = &retained {
        assert!(fs::read(root.join("engine-genesis.json")).unwrap() == *genesis);
        assert!(
            ProtectedSetup::locked_hardware_descriptor(&directory, VAULT, HARDWARE_SLOT, false)
                .unwrap()
                .encode()
                == *descriptor
        );
    }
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
    let (mut native, session, status) = opening
        .initialize_hardware(
            HARDWARE_SLOT,
            device.clone(),
            &binding,
            &request,
            &offline.environment(),
        )
        .unwrap();
    assert_eq!(status.state, State::RecoveryEnrollmentRequired);
    assert_eq!(status.verified_height, 0);
    assert!(status.wallet_id == expected.wallet_id && status.selected_head == expected.head);
    assert_eq!(status.private_generation, expected.generation);
    let (operation, material) = current(&directory, HARDWARE_SLOT, &device);
    let wallet = ProtectedSetup::open(&directory, VAULT, credential(operation, &material)).unwrap();
    matches_expected(&financial(&wallet, &binding, &request), &expected);
    drop(wallet);
    drop(material);
    eprintln!("S03_PHYSICAL stage=SEPARATE_PROCESS_KEY_ONLY_FINANCIAL_REOPEN PASS");
    let _registered_lifecycle = native.lifecycle_handle();
    let preview = native
        .preview_method(
            &session,
            random().unwrap(),
            MethodChange::RemovePassword {
                slot: PASSWORD_SLOT,
            },
        )
        .unwrap();
    let original_current = fs::read(directory.join("vault-v1/CURRENT")).unwrap();
    operator(
        "Remove the security key from USB. This tests an actual absent-key sensitive action, without a password fallback.",
    );
    assert!(matches!(
        native.change_method_hardware(&session, &preview, HARDWARE_SLOT, device.clone()),
        Err(WalletError::Hardware(crate::native_hardware::Error::Absent))
    ));
    assert!(native.method_display(&session, &preview).is_ok());
    let absent = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_absent_lifecycle = absent.lifecycle_handle();
    assert!(matches!(
        absent.open_methods_hardware(HARDWARE_SLOT, device.clone()),
        Err(WalletError::Hardware(crate::native_hardware::Error::Absent))
    ));
    assert!(native.method_display(&session, &preview).is_ok());
    assert!(fs::read(directory.join("vault-v1/CURRENT")).unwrap() == original_current);
    eprintln!("S03_PHYSICAL stage=REAL_ABSENCE_PRESERVES_VALID_SESSION PASS");
    operator(
        "Reconnect the same security key. In the next native PIN prompt, press Escape immediately to cancel. Do not enter a PIN for that prompt.",
    );
    // Linux may allocate a different hidraw number after the actual unplug.
    // Discovery is a route hint; the enrolled credential still authenticates it.
    let device = hint();
    assert!(matches!(
        native.change_method_hardware(&session, &preview, HARDWARE_SLOT, device.clone()),
        Err(WalletError::Hardware(
            crate::native_hardware::Error::Cancelled
        ))
    ));
    assert!(native.method_display(&session, &preview).is_ok());
    assert!(fs::read(directory.join("vault-v1/CURRENT")).unwrap() == original_current);
    eprintln!("S03_PHYSICAL stage=REAL_NATIVE_CANCELLATION_PRESERVES_VALID_SESSION PASS");
    native
        .change_method_hardware(&session, &preview, HARDWARE_SLOT, device.clone())
        .unwrap();
    assert!(native.method_display(&session, &preview).is_err());
    assert!(
        native
            .change_method_hardware(&session, &preview, HARDWARE_SLOT, device.clone())
            .is_err()
    );
    drop(native);
    assert!(ProtectedSetup::open(&directory, VAULT, Credential::Unprotected).is_err());
    eprintln!("S03_PHYSICAL stage=FRESH_EXACT_SENSITIVE_REMOVE_PASSWORD PASS");
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    let (mut native, session) = opening
        .open_methods_hardware(HARDWARE_SLOT, device.clone())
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
    assert!(
        native
            .change_method_hardware(&session, &preview, HARDWARE_SLOT, device.clone())
            .is_err()
    );
    drop(native);
    let (operation, material) = current(&directory, HARDWARE_SLOT, &device);
    let wallet = ProtectedSetup::open(&directory, VAULT, credential(operation, &material)).unwrap();
    matches_expected(&financial(&wallet, &binding, &request), &expected);
    drop(wallet);
    drop(material);
    eprintln!("S03_PHYSICAL stage=FINAL_METHOD_REMOVAL_REFUSAL PASS");
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    let (mut native, session) = opening
        .open_methods_hardware(HARDWARE_SLOT, device.clone())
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
    vault::fail_next_selection();
    assert!(
        native
            .change_hardware_method_with_key(
                &session,
                &preview,
                HARDWARE_SLOT,
                device.clone(),
                device
            )
            .is_err()
    );
    drop(native);
    let mut expected = expected;
    expected.method_generation = generation;
    save_expected(root, &expected);
    assert!(directory.join("vault-v1/CANDIDATE").exists());
    assert!(ProtectedSetup::open(&directory, VAULT, Credential::Unprotected).is_err());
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
    let (operation, material) = current(&directory, HARDWARE_SLOT, &device);
    assert!(ProtectedSetup::open(&directory, VAULT, credential(operation, &material)).is_err());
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
            .is_err()
        );
        assert!(fs::read(directory.join("vault-v1/CANDIDATE")).unwrap() == candidate);
    }
    let foreign = material.descriptor();
    assert!(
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
        .is_err()
    );
    assert!(fs::read(directory.join("vault-v1/CANDIDATE")).unwrap() == candidate);
    drop(material);
    eprintln!("S03_PHYSICAL stage=WRONG_CONTINUATION_ID_GENERATION_DESCRIPTOR_REFUSAL PASS");
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    let (native, _session) = opening
        .resume_interrupted_hardware_method_with_key(
            INTERRUPTED_MUTATION,
            expected.method_generation,
            HARDWARE_SLOT,
            device.clone(),
            SECOND_SLOT,
            false,
            device.clone(),
        )
        .unwrap();
    drop(native);
    assert!(!directory.join("vault-v1/CANDIDATE").exists());
    let selected =
        ProtectedSetup::locked_hardware_descriptor(&directory, VAULT, SECOND_SLOT, false).unwrap();
    assert!(
        saved == selected,
        "resume must select original credential without enrolling replacement"
    );
    assert!(fs::read(directory.join("vault-v1/CURRENT")).unwrap() == candidate);
    // Both independently authenticated slots still recover identical custody.
    for slot in [HARDWARE_SLOT, SECOND_SLOT] {
        let (operation, material) = current(&directory, slot, &device);
        let wallet =
            ProtectedSetup::open(&directory, VAULT, credential(operation, &material)).unwrap();
        matches_expected(
            &financial(&wallet, &offline.binding(), &request(&directory)),
            &expected,
        );
        drop(wallet);
        drop(material);
    }
    eprintln!("S03_PHYSICAL stage=EXACT_INTERRUPTED_ADD_HARDWARE_CONTINUATION PASS");
    // A real assertion for credential B is not authority to unwrap slot A or
    // another vault. No provider-output or reusable KEK is projected publicly.
    let (operation, material) = current(&directory, SECOND_SLOT, &device);
    assert!(ProtectedSetup::open(&directory, [86; 32], credential(operation, &material)).is_err());
    assert!(ProtectedSetup::open(&directory, VAULT, credential([87; 32], &material)).is_err());
    drop(material);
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
    assert!(matches!(
        HardwareWorker::authenticate(
            wrong,
            random().unwrap(),
            Instant::now() + MAX_OPERATION,
            device.clone()
        )
        .unwrap()
        .join(),
        Err(crate::native_hardware::Error::WrongCredential)
    ));
    eprintln!("S03_PHYSICAL stage=REAL_SAME_DEVICE_WRONG_CREDENTIAL_REFUSAL PASS");
    let opening = NativeWallet::begin_open(&directory, VAULT).unwrap();
    let _registered_lifecycle = opening.lifecycle_handle();
    let (mut native, session) = opening
        .open_methods_hardware(HARDWARE_SLOT, device.clone())
        .unwrap();
    assert!(
        native
            .preview_hardware_method(
                &session,
                random().unwrap(),
                [88; 16],
                false,
                HardwareScope::PortableRecovery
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
    assert!(native.method_display(&session, &preview).is_err());
    drop(native);
    assert!(
        ProtectedSetup::locked_hardware_descriptor(&directory, VAULT, SECOND_SLOT, false).is_err()
    );
    let operation = random().unwrap();
    let removed = HardwareWorker::authenticate(
        saved,
        operation,
        Instant::now() + MAX_OPERATION,
        device.clone(),
    )
    .unwrap()
    .join()
    .unwrap();
    assert!(ProtectedSetup::open(&directory, VAULT, credential(operation, &removed)).is_err());
    drop(removed);
    let (operation, material) = current(&directory, HARDWARE_SLOT, &device);
    let wallet = ProtectedSetup::open(&directory, VAULT, credential(operation, &material)).unwrap();
    matches_expected(
        &financial(&wallet, &offline.binding(), &request(&directory)),
        &expected,
    );
    drop(wallet);
    drop(material);
    eprintln!("S03_PHYSICAL stage=LOCAL_SCOPE_REMOVAL_AND_REMAINING_HARDWARE_CUSTODY PASS");
}

/// Controller executes each phase in an independent process with an empty
/// environment. Only retained encrypted/public fixture paths cross processes.
/// Failure preserves the exact state and stops. An existing root is accepted
/// only with explicit registered-create continuation, which cannot reenroll.
#[test]
#[ignore = "physical USB key effects and trusted terminal interaction; explicit CEC_S03_PHYSICAL=1 only"]
fn physical_hardware_financial_custody() {
    assert_eq!(std::env::var("CEC_S03_PHYSICAL").as_deref(), Ok("1"));
    let root = PathBuf::from(
        std::env::var_os("CEC_S03_STORAGE").expect("fresh absolute private storage path"),
    );
    assert!(root.is_absolute());
    let resume_registered = match std::env::var_os("CEC_S03_CONTINUE_REGISTERED_CREATE") {
        None => false,
        Some(value) => {
            assert_eq!(value, "1", "explicit registered-create continuation only");
            true
        }
    };
    if let Some(stage) = std::env::var_os("CEC_S03_STAGE") {
        setup::private_directory(&root).unwrap();
        match stage.to_str().unwrap() {
            "enroll" => {
                assert!(!resume_registered);
                enroll(&root, false);
            }
            "resume-registered-create" => {
                assert!(resume_registered);
                enroll(&root, true);
            }
            "reopen" => reopen(&root),
            "resume" => resume(&root),
            _ => panic!("unsupported physical fixture stage"),
        }
        return;
    }
    let helper =
        PathBuf::from(std::env::var_os("CEC_S01A_NATIVE_HELPER").expect("pinned helper path"));
    assert!(helper.is_absolute());
    let stages = if resume_registered {
        setup::private_directory(&root).unwrap();
        ["resume-registered-create", "reopen", "resume"]
    } else {
        assert!(
            !root.exists(),
            "refuse reuse of retained physical fixture or failed candidate"
        );
        crate::secret_store::create_private_dir(&root).unwrap();
        ["enroll", "reopen", "resume"]
    };
    for stage in stages {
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
        if resume_registered {
            command.env("CEC_S03_CONTINUE_REGISTERED_CREATE", "1");
        }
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
