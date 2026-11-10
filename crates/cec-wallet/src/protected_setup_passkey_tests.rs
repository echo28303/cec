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
        "Financial reopening succeeded. The NEXT GPM prompt is the deliberate cancellation check: CANCEL that exact one prompt; do not approve verification. After cancellation finishes, APPROVE the following fresh prompt for the SAME password-removal action. Press Enter when ready for this cancel-then-approve sequence. Enter no PIN or account information here.",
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
        "Cancel the next real Google Password Manager ceremony in its provider-owned UI. Do not complete verification. The original sensitive action and valid session must survive.",
    );
    assert!(matches!(
        observed(
            "real-provider-cancellation",
            native.change_method_passkey(&session, &preview, PASSKEY_SLOT, profile())
        ),
        Err(WalletError::Passkey(
            crate::native_passkey::Error::DeniedOrCancelled
                | crate::native_passkey::Error::Cancelled
        ))
    ));
    assert!(native.method_display(&session, &preview).is_ok());
    assert!(fs::read(directory.join("vault-v1/CURRENT")).unwrap() == before);
    eprintln!("S04_GPM stage=REAL_CANCELLATION_PRESERVES_CURRENT_AND_SESSION PASS");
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
    assert!(matches!(
        native.change_method_passkey(&session, &preview, PASSKEY_SLOT, profile()),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(
        ProtectedSetup::locked_passkey_descriptor(&directory, VAULT, PASSKEY_SLOT, false).is_ok()
    );
    drop(native);
    eprintln!("S04_GPM stage=AUTHENTICATED_FINAL_METHOD_REFUSAL PASS");
    progress(
        "Approve the original passkey opening for the one AddPasskey interruption. Then approve CURRENT authentication, registration of the dedicated second GPM credential, and its first derivation. The fixture deliberately stops before saved-candidate readback.",
    );
    let (mut native, session) = opening(&directory)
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
/// First authenticate while the provider is ready, then observe its unavailable
/// condition outside a CEC action. The native result may truthfully remain
/// ambiguous DeniedOrCancelled; the observation is separate evidence, never an
/// invented native diagnosis. This stage changes no method or account settings.
fn unavailable(root: &Path) {
    assert_eq!(
        std::env::var("CEC_S04_PROVIDER_UNAVAILABLE_OBSERVED").as_deref(),
        Ok("1")
    );
    let directory = root.join("wallet");
    progress(
        "First approve the original passkey opening while GPM is ready. The test then waits for independent provider-unavailability observation before admitting a sensitive action.",
    );
    let (mut native, session) = opening(&directory)
        .open_methods_passkey(PASSKEY_SLOT, profile())
        .unwrap();
    operator_ready(
        "Independently observe the selected GPM provider unavailable without account/security changes or credential deletion. Record that observation separately. Press Enter only after observing it; enter no account information here.",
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
            profile(),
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
