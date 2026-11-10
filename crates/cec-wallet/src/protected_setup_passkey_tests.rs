//! Explicit Chrome/GPM qualification over fresh disposable local custody.
//! Never selected by ordinary tests. Each phase exits before the next phase;
//! no CEC factor material, password or session crosses the process boundary.
//! Failures retain the original enrollment intent, public receipt and candidate.
//! Provider sign-in/readiness happens before this fixture in provider-owned UI.
use super::*;
use crate::pndr_recovery_kit::{ArchiveWorkerPin, TransportMode};
use crate::{
    native_passkey::BrowserProfile,
    native_session::{NativeWallet, PasskeyScope},
};
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use std::{
    process::{Command as ProcessCommand, Stdio},
    sync::Arc,
};

const SELECTOR: &str = "protected_setup::passkey_tests::gpm_passkey_financial_custody";
const HELPER_SHA256: &str = "339586ba735a69e781ff08882cded4779832d66cd61219497a4db27cc127418d";
const VAULT: Id = [91; 32];
const PASSKEY_SLOT: [u8; 16] = [92; 16];
const PASSWORD_SLOT: [u8; 16] = [93; 16];
const SECOND_SLOT: [u8; 16] = [94; 16];
const INTERRUPTED_MUTATION: Id = [95; 32];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    wallet_id: Id,
    head: Id,
    generation: u64,
    // Private internal comparisons; never printed or passed in argv/env.
    material: [Id; 5],
    // Epoch and DEK digest remain private; AddPasskey must preserve both.
    vault_custody: ([u8; 16], Id),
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
        vault_custody: wallet.vault.custody_identity(),
        method_generation: wallet.generation(),
    }
}
fn matches_expected(actual: &Expected, expected: &Expected) {
    assert!(actual.wallet_id == expected.wallet_id);
    assert!(actual.head == expected.head);
    assert_eq!(actual.generation, expected.generation);
    assert!(actual.material == expected.material);
    assert!(actual.vault_custody == expected.vault_custody);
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

fn profile() -> BrowserProfile {
    let executable = PathBuf::from(std::env::var_os("CEC_S04_CHROME").expect("reviewed Chrome"));
    let directory =
        PathBuf::from(std::env::var_os("CEC_S04_PROFILE").expect("dedicated GPM profile"));
    BrowserProfile::new(executable, directory).expect("controlled Chrome profile")
}
fn observed<T>(label: &str, result: Result<T>) -> Result<T> {
    // Only content-free typed errors enter routine output. Never format a
    // descriptor, provider response, financial payload or successful handle.
    eprintln!(
        "S04_GPM check={label} result_error={:?}",
        result.as_ref().err()
    );
    result
}
fn progress(message: &str) {
    eprintln!("S04_GPM operator={message}");
}
fn opening(directory: &Path) -> crate::native_session::NativeOpening {
    let opening = NativeWallet::begin_open(directory, VAULT).unwrap();
    // Register the original endpoint before *every* browser ceremony. The test
    // host has no OS subscription; lifecycle-race component tests cover delivery.
    let _registered_original_lifecycle = opening.lifecycle_handle();
    opening
}
fn initialize(
    root: &Path,
    slot: [u8; 16],
) -> (NativeWallet, crate::native_session::Session, Expected) {
    let offline = Offline::new(root, false);
    let directory = root.join("wallet");
    let binding = offline.binding();
    let request = request(&directory);
    let (native, session, status, actual) = opening(&directory)
        .initialize_passkey_checked(
            slot,
            profile(),
            &binding,
            &request,
            &offline.environment(),
            |wallet, _| Ok(financial(wallet, &binding, &request)),
        )
        .unwrap();
    assert_eq!(status.state, State::RecoveryEnrollmentRequired);
    assert_eq!(status.verified_height, 0);
    assert!(status.wallet_id == actual.wallet_id && status.selected_head == actual.head);
    assert_eq!(status.private_generation, actual.generation);
    (native, session, actual)
}
fn enroll(root: &Path) {
    let directory = root.join("wallet");
    let _offline = Offline::new(root, true);
    progress(
        "Use the ready Google Password Manager provider: register the dedicated disposable CEC passkey, then approve first derivation and fresh saved-candidate readback. No CEC password is requested.",
    );
    let (native, _) = observed(
        "direct-passkey-create",
        opening(&directory).create_passkey(
            PASSKEY_SLOT,
            profile(),
            [19; 32],
            [13; 32],
            "S04 disposable offline",
        ),
    )
    .unwrap();
    drop(native);
    eprintln!("S04_GPM stage=DIRECT_PASSKEY_CREATE_AND_SAVED_READBACK PASS");
    let (mut native, session, expected) = initialize(root, PASSKEY_SLOT);
    save_expected(root, &expected);
    eprintln!("S04_GPM stage=GENUINE_OFFLINE_FINANCIAL_INITIALIZATION PASS");
    let mut password = Zeroizing::new([0; 32]);
    OsRng.try_fill_bytes(password.as_mut()).unwrap();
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
        .change_method_passkey(&session, &preview, PASSKEY_SLOT, profile())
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
    let offline = Offline::new(root, false);
    matches_expected(
        &financial(&wallet, &offline.binding(), &request(&directory)),
        &expected,
    );
    drop(wallet);
    drop(password);
    eprintln!("S04_GPM stage=PASSWORD_OR_SAME_FINANCIAL_CUSTODY PASS");
}
fn reopen(root: &Path) {
    let directory = root.join("wallet");
    let expected = load_expected(root);
    progress(
        "Approve the financial-reopening GPM prompt first. This prompt must succeed; the deliberate cancellation check begins only after the separate native terminal readiness message.",
    );
    let (mut native, session, actual) = initialize(root, PASSKEY_SLOT);
    matches_expected(&actual, &expected);
    eprintln!("S04_GPM stage=SEPARATE_PROCESS_PASSKEY_ONLY_FINANCIAL_CUSTODY PASS");
    // Readiness precedes the action preview, so this bounded operator wait
    // consumes none of the original sensitive action's 120-second allowance.
    operator_ready(
        "Financial reopening succeeded. The NEXT CEC ceremony page is the deliberate cancellation check: click its CANCEL button directly, BEFORE Continue. Do not click Continue or enter any Google prompt for this check. After cancellation finishes, APPROVE the following fresh GPM prompt for the SAME password-removal action. Press Enter when ready for this cancel-then-approve sequence. Enter no PIN or account information here.",
    );
    let preview = native
        .preview_method(
            &session,
            random().unwrap(),
            MethodChange::RemovePassword {
                slot: PASSWORD_SLOT,
            },
        )
        .unwrap();
    let before = fs::read(directory.join("vault-v1/CURRENT")).unwrap();
    progress(
        "On the next CEC ceremony page click CANCEL directly, BEFORE Continue; no Google prompt is needed. The original sensitive action and valid session must survive.",
    );
    assert!(matches!(
        observed(
            "cec-ceremony-page-cancellation",
            native.change_method_passkey(&session, &preview, PASSKEY_SLOT, profile())
        ),
        Err(WalletError::Passkey(
            crate::native_passkey::Error::DeniedOrCancelled
                | crate::native_passkey::Error::Cancelled
        ))
    ));
    assert!(native.method_display(&session, &preview).is_ok());
    assert!(fs::read(directory.join("vault-v1/CURRENT")).unwrap() == before);
    eprintln!("S04_GPM stage=CEC_PAGE_CANCELLATION_PRESERVES_CURRENT_AND_SESSION PASS");
    progress(
        "Approve a fresh GPM assertion for the same original password-removal action. Its original 120-second deadline is unchanged.",
    );
    native
        .change_method_passkey(&session, &preview, PASSKEY_SLOT, profile())
        .unwrap();
    assert!(native.method_display(&session, &preview).is_err());
    assert!(
        native
            .change_method_passkey(&session, &preview, PASSKEY_SLOT, profile())
            .is_err()
    );
    drop(native);
    eprintln!("S04_GPM stage=FRESH_EXACT_SENSITIVE_ACTION_AND_REPLAY_REFUSAL PASS");
    progress(
        "Approve the next passkey opening, then approve a fresh assertion for the final-method-removal check. Authentication should succeed; native custody must refuse removal of its sole remaining method.",
    );
    let (mut native, session) = opening(&directory)
        .open_methods_passkey(PASSKEY_SLOT, profile())
        .unwrap();
    let preview = native
        .preview_method(
            &session,
            random().unwrap(),
            MethodChange::RemovePasskey { slot: PASSKEY_SLOT },
        )
        .unwrap();
    final_method_refusal(&directory, &mut native, &session, &preview);
    drop(native);
    eprintln!("S04_GPM stage=AUTHENTICATED_FINAL_METHOD_REFUSAL PASS");
    add_passkey_interruption(root, &directory, expected);
}
fn final_method_refusal(
    directory: &Path,
    native: &mut NativeWallet,
    session: &crate::native_session::Session,
    preview: &crate::native_session::MethodPreview,
) {
    assert!(matches!(
        observed(
            "authenticated-final-method-refusal",
            native.change_method_passkey(session, preview, PASSKEY_SLOT, profile())
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(
        native.method_attempted_for_test(session, preview).unwrap(),
        "final-slot refusal requires fresh CURRENT authentication and consumption of the original exact grant; expiry is not qualification"
    );
    assert!(
        ProtectedSetup::locked_passkey_descriptor(&directory, VAULT, PASSKEY_SLOT, false).is_ok()
    );
}
fn add_passkey_interruption(root: &Path, directory: &Path, expected: Expected) {
    progress(
        "Approve the original passkey opening for the one AddPasskey interruption. Then approve CURRENT authentication, registration of the dedicated second GPM credential, and its first derivation. The fixture deliberately stops before saved-candidate readback.",
    );
    let (mut native, session) = opening(directory)
        .open_methods_passkey(PASSKEY_SLOT, profile())
        .unwrap();
    let generation = native.configuration_generation;
    let preview = native
        .preview_passkey_method(
            &session,
            INTERRUPTED_MUTATION,
            SECOND_SLOT,
            false,
            PasskeyScope::LocalVault,
        )
        .unwrap();
    vault::fail_next_selection();
    assert!(
        observed(
            "one-add-passkey-durable-candidate-interruption",
            native.change_passkey_method_with_passkey(
                &session,
                &preview,
                PASSKEY_SLOT,
                profile(),
                profile()
            ),
        )
        .is_err()
    );
    drop(native);
    assert!(directory.join("vault-v1/CANDIDATE").exists());
    let mut expected = expected;
    expected.method_generation = generation;
    save_expected(root, &expected);
    eprintln!("S04_GPM stage=ONE_ADD_PASSKEY_DURABLE_CANDIDATE_INTERRUPTION PASS");
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectedCurrentPin {
    sha256: String,
    device: u64,
    inode: u64,
    size: u64,
}
impl SelectedCurrentPin {
    fn load() -> Self {
        use std::os::unix::fs::MetadataExt;
        let path = PathBuf::from(
            std::env::var_os("CEC_S04_SELECTED_CURRENT_PIN")
                .expect("original stopped selected-CURRENT pin"),
        );
        assert!(path.is_absolute());
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file() && !metadata.file_type().is_symlink());
        assert!(metadata.nlink() == 1 && metadata.mode() & 0o077 == 0 && metadata.len() <= 1024);
        let pin: Self = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert!(pin.sha256.len() == 64 && hex::decode(&pin.sha256).is_ok());
        assert!(pin.inode != 0 && pin.size > 0 && pin.size <= 1024 * 1024);
        pin
    }
    fn verify(&self, directory: &Path) {
        use std::{
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        for pending in ["CANDIDATE", "HARDWARE-INTENT", "HARDWARE-DESCRIPTOR"] {
            assert!(
                matches!(fs::symlink_metadata(directory.join("vault-v1").join(pending)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound)
            );
        }
        let path = directory.join("vault-v1/CURRENT");
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .unwrap();
        let held = file.metadata().unwrap();
        assert!(held.is_file() && held.nlink() == 1 && held.mode() & 0o077 == 0);
        assert!((held.dev(), held.ino(), held.len()) == (self.device, self.inode, self.size));
        let mut bytes = Vec::new();
        (&file)
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() as u64 == self.size);
        assert!(hex::encode(Sha256::digest(&bytes)) == self.sha256);
        let named = fs::symlink_metadata(&path).unwrap();
        assert!(!named.file_type().is_symlink() && named.nlink() == 1);
        assert!((named.dev(), named.ino(), named.len()) == (self.device, self.inode, self.size));
    }
}

/// Continue the already selected result from the original stopped GPM03 case.
/// Its password removal succeeded before the expected-cancel assertion failed;
/// neither that mutation nor registration A is repeated or rolled back here.
fn continue_selected(root: &Path) {
    selected_continuation(root, true);
}
/// The retained real-cancellation PASS is reused. This stage admits a new
/// final-removal action; it neither revives nor extends an earlier preview.
fn finish_selected(root: &Path) {
    selected_continuation(root, false);
}
fn selected_continuation(root: &Path, check_cancellation: bool) {
    let directory = root.join("wallet");
    let pin = SelectedCurrentPin::load();
    pin.verify(&directory);
    let expected = load_expected(root);
    let offline = Offline::new(root, false);
    let binding = offline.binding();
    let request = request(&directory);
    progress(
        "Approve the Google PIN prompt for opening the exact retained selected vault. This opening must succeed; instructions for the next action follow in the native terminal. The completed password removal will not run again and no credential is created during this opening.",
    );
    let (mut native, session, status, actual) = opening(&directory)
        .initialize_passkey_checked(
            PASSKEY_SLOT,
            profile(),
            &binding,
            &request,
            &offline.environment(),
            |wallet, _| {
                assert!(wallet.vault.method_inventory().unwrap() == vec![(PASSKEY_SLOT, 3)]);
                Ok(financial(wallet, &binding, &request))
            },
        )
        .unwrap();
    assert_eq!(status.state, State::RecoveryEnrollmentRequired);
    assert_eq!(status.verified_height, 0);
    matches_expected(&actual, &expected);
    assert!(status.wallet_id == expected.wallet_id && status.selected_head == expected.head);
    assert_eq!(status.private_generation, expected.generation);
    assert_eq!(actual.method_generation, native.configuration_generation);
    pin.verify(&directory);
    eprintln!(
        "S04_GPM stage=EXACT_SELECTED_CONTINUATION_UNCHANGED_FINANCIAL_CUSTODY_AND_SOLE_PASSKEY PASS prior_cancellation_assertion=FAIL_PRESERVED password_removal=ALREADY_COMMITTED"
    );
    if check_cancellation {
        operator_ready(
            "Opening succeeded. After pressing Enter here, click Continue on the NEXT CEC ceremony page, then CANCEL the Google PIN prompt without entering a PIN. After cancellation passes, APPROVE the following fresh Google PIN prompt for the SAME original final-method-removal action; native custody must refuse that removal. Press Enter when ready for this cancel-then-approve sequence. Enter no PIN or account information in this terminal.",
        );
    } else {
        progress(
            "Opening succeeded. The earlier real-cancellation PASS remains retained and will NOT run again. APPROVE the next Google PIN prompt for a NEW final-method-removal action. No further deliberate cancellation is requested. Native custody must refuse removal of its sole method. Enter no PIN or account information in this terminal.",
        );
    }
    let preview = native
        .preview_method(
            &session,
            random().unwrap(),
            MethodChange::RemovePasskey { slot: PASSKEY_SLOT },
        )
        .unwrap();
    if check_cancellation {
        let cancellation = observed(
            "real-ceremony-cancellation",
            native.change_method_passkey(&session, &preview, PASSKEY_SLOT, profile()),
        )
        .err();
        assert!(matches!(
            cancellation,
            Some(WalletError::Passkey(
                crate::native_passkey::Error::Cancelled
                    | crate::native_passkey::Error::DeniedOrCancelled
            ))
        ));
        assert!(native.method_display(&session, &preview).is_ok());
        pin.verify(&directory);
        eprintln!(
            "S04_GPM stage=REAL_CEREMONY_CANCELLATION_PRESERVES_CURRENT_SESSION_AND_ORIGINAL_ACTION PASS native_cause={cancellation:?} provider_owned_denial=NOT_INFERRED"
        );
        progress(
            "Real ceremony cancellation passed. Now approve the fresh Google PIN prompt for the same original final-method-removal action; its original 120-second deadline is unchanged.",
        );
    }
    final_method_refusal(&directory, &mut native, &session, &preview);
    pin.verify(&directory);
    drop(native);
    eprintln!("S04_GPM stage=AUTHENTICATED_FINAL_METHOD_REFUSAL PASS");
    add_passkey_interruption(root, &directory, expected);
}
fn resume(root: &Path) {
    let directory = root.join("wallet");
    let expected = load_expected(root);
    let candidate = fs::read(directory.join("vault-v1/CANDIDATE")).unwrap();
    let saved =
        ProtectedSetup::locked_passkey_descriptor(&directory, VAULT, SECOND_SLOT, true).unwrap();
    assert!(
        opening(&directory)
            .open_methods_passkey(PASSKEY_SLOT, profile())
            .is_err()
    );
    assert!(fs::read(directory.join("vault-v1/CANDIDATE")).unwrap() == candidate);
    // Rejected continuations cannot authorize a replacement mutation or credential.
    // Any required CURRENT authentication still belongs to this exact attempt.
    for (mutation, generation) in [
        ([99; 32], expected.method_generation),
        (INTERRUPTED_MUTATION, expected.method_generation + 1),
    ] {
        assert!(
            opening(&directory)
                .resume_interrupted_passkey_method_with_passkey(
                    mutation,
                    generation,
                    PASSKEY_SLOT,
                    profile(),
                    SECOND_SLOT,
                    false,
                    profile(),
                )
                .is_err()
        );
        assert!(fs::read(directory.join("vault-v1/CANDIDATE")).unwrap() == candidate);
    }
    let (native, _) = opening(&directory)
        .resume_interrupted_passkey_method_with_passkey(
            INTERRUPTED_MUTATION,
            expected.method_generation,
            PASSKEY_SLOT,
            profile(),
            SECOND_SLOT,
            false,
            profile(),
        )
        .unwrap();
    drop(native);
    assert!(!directory.join("vault-v1/CANDIDATE").exists());
    assert!(fs::read(directory.join("vault-v1/CURRENT")).unwrap() == candidate);
    assert!(
        saved
            == ProtectedSetup::locked_passkey_descriptor(&directory, VAULT, SECOND_SLOT, false)
                .unwrap()
    );
    let (mut native, session, actual) = initialize(root, SECOND_SLOT);
    matches_expected(&actual, &expected);
    eprintln!("S04_GPM stage=EXACT_CANDIDATE_CONTINUATION_AND_UNCHANGED_FINANCIAL_CUSTODY PASS");
    assert!(
        native
            .preview_passkey_method(
                &session,
                random().unwrap(),
                [98; 16],
                false,
                PasskeyScope::PortableRecovery
            )
            .is_err()
    );
    let preview = native
        .preview_method(
            &session,
            random().unwrap(),
            MethodChange::RemovePasskey { slot: SECOND_SLOT },
        )
        .unwrap();
    native
        .change_method_passkey(&session, &preview, PASSKEY_SLOT, profile())
        .unwrap();
    assert!(native.method_display(&session, &preview).is_err());
    drop(native);
    assert!(
        ProtectedSetup::locked_passkey_descriptor(&directory, VAULT, SECOND_SLOT, false).is_err()
    );
    assert!(
        opening(&directory)
            .open_methods_passkey(SECOND_SLOT, profile())
            .is_err()
    );
    let (native, _, actual) = initialize(root, PASSKEY_SLOT);
    matches_expected(&actual, &expected);
    drop(native);
    eprintln!("S04_GPM stage=SCOPED_REMOVAL_AND_REMAINING_PASSKEY_CUSTODY PASS");
}

/// Provider unavailability must be established independently without changing
/// account security or deleting a credential. A nonexistent Chrome executable
/// is only browser unavailability and cannot qualify selected-provider absence.
/// First authenticate using the ready profile. An optional separate controlled
/// empty signed-out profile is used only for the sensitive ceremony, where the
/// operator observes the selected GPM credential/account unavailable. The result may remain
/// ambiguous DeniedOrCancelled; the observation is separate evidence, never an
/// invented native diagnosis. This stage changes no method or account settings.
fn unavailable(root: &Path) {
    let directory = root.join("wallet");
    progress(
        "First approve the original passkey opening using the ready GPM profile. A separate optional empty signed-out profile is used only for the later unavailable-credential ceremony.",
    );
    let (mut native, session) = opening(&directory)
        .open_methods_passkey(PASSKEY_SLOT, profile())
        .unwrap();
    let action_profile = match std::env::var_os("CEC_S04_UNAVAILABLE_PROFILE") {
        Some(path) => {
            let path = PathBuf::from(path);
            assert!(path.is_absolute());
            let ready = PathBuf::from(std::env::var_os("CEC_S04_PROFILE").unwrap());
            assert!(fs::canonicalize(&path).unwrap() != fs::canonicalize(ready).unwrap());
            let executable = PathBuf::from(std::env::var_os("CEC_S04_CHROME").unwrap());
            BrowserProfile::new(executable, path).expect("controlled empty signed-out profile")
        }
        None => profile(),
    };
    operator_ready(
        "Prepare for the next CEC ceremony in the selected test profile. Click Continue, then inspect the provider chooser: observe that this GPM account/credential is unavailable and cancel the provider chooser. Do not sign in, change account/security settings, delete credentials, or select another provider. This readiness confirmation does not claim the observation already happened. Press Enter when ready; enter no account information here.",
    );
    let preview = native
        .preview_method(
            &session,
            random().unwrap(),
            MethodChange::RemovePasskey { slot: PASSKEY_SLOT },
        )
        .unwrap();
    let before = fs::read(directory.join("vault-v1/CURRENT")).unwrap();
    // Request authentication only. An unexpected valid assertion must never
    // apply the staged method mutation merely to test an unavailable provider.
    let refusal = observed(
        "independently-observed-provider-unavailability",
        native.authorize_sensitive_passkey(
            &session,
            preview.authorization_preview(),
            PASSKEY_SLOT,
            action_profile,
        ),
    )
    .err();
    assert!(matches!(
        refusal,
        Some(WalletError::Passkey(
            crate::native_passkey::Error::Unavailable
                | crate::native_passkey::Error::DeniedOrCancelled
        ))
    ));
    assert!(native.method_display(&session, &preview).is_ok());
    assert!(fs::read(directory.join("vault-v1/CURRENT")).unwrap() == before);
    native.cancel_method(&session, &preview).unwrap();
    operator_ready(
        "Confirm only if you actually observed the selected GPM account/credential unavailable in the just-completed ceremony, then cancelled its chooser. Record the exact observation separately. A generic cancellation alone is insufficient. Press Enter to attest that observation; enter no account information here.",
    );
    assert_eq!(
        std::env::var("CEC_S04_PROVIDER_UNAVAILABLE_OBSERVED").as_deref(),
        Ok("1")
    );
    eprintln!(
        "S04_GPM stage=OBSERVED_SELECTED_PROVIDER_UNAVAILABLE_PRESERVES_SESSION_AND_CURRENT PASS observation=independent native_cause={refusal:?} provider_cause=NOT_INFERRED"
    );
}

fn operator_ready(message: &str) {
    use std::{
        io::Write,
        os::fd::AsRawFd,
        time::{Duration, Instant},
    };
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .expect("trusted operator terminal");
    writeln!(tty, "{message}").unwrap();
    tty.flush().unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        assert!(
            Instant::now() < deadline,
            "operator readiness wait expired; no sensitive action admitted"
        );
        let mut poll = libc::pollfd {
            fd: tty.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut poll, 1, 100) };
        assert!(ready >= 0, "operator terminal unavailable");
        if ready == 0 {
            continue;
        }
        let mut byte = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(tty.as_raw_fd(), byte.as_mut_ptr().cast(), 1) },
            1
        );
        assert!(
            matches!(byte[0], b'\n' | b'\r'),
            "only Enter belongs in operator readiness confirmation"
        );
        assert!(Instant::now() < deadline, "operator readiness wait expired");
        break;
    }
}

#[test]
#[ignore = "real Chrome/GPM credential effects and owner UI; explicit CEC_S04_GPM=1 only"]
fn gpm_passkey_financial_custody() {
    assert_eq!(std::env::var("CEC_S04_GPM").as_deref(), Ok("1"));
    let root =
        PathBuf::from(std::env::var_os("CEC_S04_STORAGE").expect("fresh absolute private root"));
    assert!(root.is_absolute());
    if let Some(stage) = std::env::var_os("CEC_S04_STAGE") {
        setup::private_directory(&root).unwrap();
        match stage.to_str().unwrap() {
            "enroll" => enroll(&root),
            "reopen" => reopen(&root),
            "resume" => resume(&root),
            "continue-selected" => continue_selected(&root),
            "finish-selected" => finish_selected(&root),
            "unavailable" => unavailable(&root),
            _ => panic!("unsupported S04 stage"),
        }
        return;
    }
    assert!(
        !root.exists(),
        "never overwrite retained failed or completed S04 state"
    );
    crate::secret_store::create_private_dir(&root).unwrap();
    for stage in ["enroll", "reopen", "resume"] {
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
            .env("CEC_S04_GPM", "1")
            .env("CEC_S04_STORAGE", &root)
            .env("CEC_S04_STAGE", stage)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        // Public selectors and graphical-session routing only. Never inherit
        // an environment wholesale or pass a password, factor or capability.
        for name in [
            "CEC_S04_CHROME",
            "CEC_S04_PROFILE",
            "CEC_S01A_NATIVE_HELPER",
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "HOME",
            "PATH",
        ] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        assert!(
            command.status().unwrap().success(),
            "S04 stage failed; retain exact state, no automatic retry"
        );
    }
    eprintln!(
        "S04_GPM PASS scope=offline-pre-recovery-financial-custody provider_unavailability=NOT_RUN operational_actor=NOT_RUN destination_decryption=NOT_RUN"
    );
}
