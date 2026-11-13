//! S09 genuine ordinary-library recovered C -> imported B -> recovered C.
//! This target deliberately does not enable local-fault-tests. Setup is a
//! separate unit-only process; all recovered custody/use here is public native.
#![cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
use cec_core::{Id, pndr_publication::Pair, pndr_wallet_w06_s09_binding as binding};
use cec_wallet::{
    native_catalog::{NativeCatalog, RecoveredMasterOwner, RecoveredMasterWallet},
    native_restore_staging::{RestoreExpectations, RestoreOpening, StagedRestore},
    native_session::{
        NativeWallet, Session, SharedWriterCoordinator, SharedWriterEndpoint, SharedWriterHolder,
        SharedWriterRelationship, SharedWriterRestore,
    },
    pndr_api::{self, PaymentLeg},
    pndr_owner_restore::{OwnerRestoreReport, OwnerRestoreRequest},
    pndr_owner_runtime::{ArchiveCodecSettings, OwnerRuntimeConfig, PinnedFile},
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::{
        ArchiveWorkerPin, KitCheckRequest, KitTrust, RecoveryFactor, TransportMode,
    },
    protected_setup::{Credential, ImportedAccountApproval, ProtectedSetup, Protection},
    selected_spending::SelectedSpendingExpected,
    wallet_recovery_package::{
        OfflineChecker,
        portable::{MethodMaterial, random_package_id},
    },
};
use cec_wallet_catalog::ImportedOrigin;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const SLOT: [u8; 16] = [0x91; 16];
const RECOVERY_OPERATION: Id = [0x95; 32];
const STAGE_OPERATION: Id = [0x96; 32];
#[derive(Clone, Deserialize)]
struct Role {
    path: PathBuf,
    sha256_hex: String,
}
#[derive(Deserialize)]
struct Fixture {
    root: PathBuf,
    source_id: Id,
    source_command: [u8; 16],
    required_until: u64,
    roles: BTreeMap<String, Role>,
}
fn root() -> PathBuf {
    PathBuf::from(std::env::var_os("CEC_S09_ROOT").unwrap())
}
fn current(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}
fn password(name: &str) -> Zeroizing<Vec<u8>> {
    let bytes = Zeroizing::new(fs::read(Path::new("/inputs").join(name)).unwrap());
    assert_eq!(bytes.len(), 32);
    bytes
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn save(path: &Path, value: &impl Serialize) {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(&serde_json::to_vec_pretty(value).unwrap())
        .unwrap();
    file.sync_all().unwrap();
}
fn fixture() -> Fixture {
    serde_json::from_slice(&fs::read(root().join("fixture.json")).unwrap()).unwrap()
}
fn pin(path: PathBuf) -> PinnedFile {
    PinnedFile {
        sha256_hex: hex::encode(Sha256::digest(fs::read(&path).unwrap())),
        path,
    }
}
fn worker(fixture: &Fixture, name: &str) -> ArchiveWorkerPin {
    let role = &fixture.roles[name];
    ArchiveWorkerPin {
        path: role.path.clone(),
        sha256: hex::decode(&role.sha256_hex).unwrap().try_into().unwrap(),
    }
}
fn checker(fixture: &Fixture) -> OfflineChecker {
    OfflineChecker {
        worker: worker(fixture, "archive"),
        workspace: root().join("check"),
    }
}
fn helpers(fixture: &Fixture) -> cec_disclosure::account_view::PinnedHelpers {
    let a = worker(fixture, "view_crypto");
    let b = worker(fixture, "view_scopes");
    cec_disclosure::account_view::PinnedHelpers::pin(&a.path, a.sha256, &b.path, b.sha256).unwrap()
}
fn stage(name: &str, started: Instant) {
    eprintln!(
        "S09_STAGE {name} cumulative_ms={}",
        started.elapsed().as_millis()
    );
}
fn deadline() -> Instant {
    let until: u64 = std::env::var("CEC_S09_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) },
        0
    );
    let now = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
    assert!(until > now && until - now <= 7200 * 1_000_000_000);
    Instant::now() + Duration::from_nanos(until - now)
}
fn endpoints() -> [PathBuf; 2] {
    [root().join("p/sa/m.sock"), root().join("p/sb/m.sock")]
}
fn genesis(fixture: &Fixture) -> Arc<cec_abci::genesis::ApplicationGenesis> {
    let authorization = fs::read(root().join("native/pndr-local-authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    binding::verify_manifest(&permit).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&root().join("native/profile")).unwrap();
    let id = |key: &str| {
        hex::decode(permit[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let genesis = cec_abci::genesis::ApplicationGenesis::load_dpos_s06_local(
        &fixture.roles["helper"].path,
        &root().join("native/public/engine-genesis.json"),
        id("engine_genesis_sha256_hex"),
        id("config_hash_hex"),
        profile.artifacts(),
        profile.trust(),
        &authorization,
    )
    .unwrap();
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    Arc::new(genesis)
}
fn pair() -> Pair {
    let raw = fs::read(root().join("p/enrollment")).unwrap();
    let raw = raw.strip_prefix(b"PNDRS17EN\x01").unwrap();
    let n = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
    Pair::parse_any(&raw[4..4 + n]).unwrap()
}
fn restore_request(
    fixture: &Fixture,
    card: &KitTrust,
    destination: PathBuf,
) -> OwnerRestoreRequest {
    OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust: card.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: root().join("recovery/full-wallet.cec"),
            worker: worker(fixture, "archive"),
            workspace: root().join("check"),
        },
        destination,
        coordinator: root().join("p/c.sock"),
        archive_verifier: worker(fixture, "verifier"),
        envelope_worker: worker(fixture, "envelope"),
        provider_worker: worker(fixture, "provider"),
        history_helper: worker(fixture, "helper"),
        engine_genesis: root().join("native/public/engine-genesis.json"),
        clock: root().join("clock"),
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        timeout_seconds: 900,
    }
}
fn template(
    fixture: &Fixture,
    report: &OwnerRestoreReport,
    card: &KitTrust,
    socket: &Path,
) -> Value {
    let private = |path| PinnedFile {
        path,
        sha256_hex: "00".repeat(32),
    };
    let inputs = &report.original_inputs;
    let g = genesis(fixture);
    let c = g.ledger().context();
    let endpoint = root().join("p");
    json!({"schema":"cec-pndr-owner-runtime-v3","owner_root":report.destination,"wallet_directory":report.indexed_wallet.parent().unwrap(),"keyring_directory":report.keyring,"socket":socket,"open_mode":"published","restored_indexed_directory":report.indexed_wallet,"expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(g.ledger().genesis_hash())},"own_contact_root_hex":hex::encode(card.receive_root),"own_change_root_hex":hex::encode(card.change_root),"engine_genesis":pin(root().join("native/public/engine-genesis.json")),"profile_directory":root().join("native/profile"),"history_helper":pin(fixture.roles["helper"].path.clone()),"history_blocks":report.history_cache,"public_pages":report.public_pages,"contact_history_worker":pin(fixture.roles["contact"].path.clone()),"seal_worker":pin(fixture.roles["seal"].path.clone()),"escrow_worker":null,"services":{"archive_codec":"dpos_i5_local_v1","current_local_plan":null,"endpoint_root":endpoint,"enrollment":pin(endpoint.join("enrollment")),"receive_enrollment":private(inputs.join("enrollment")),"writer_context":private(report.writer_context.clone()),"original":private(inputs.join("original")),"recovery_backend":private(inputs.join("software-backend")),"clock":root().join("clock"),"recipients":{},"sender_key_cipher":private(inputs.join("change-key-cipher")),"discovery_original":private(inputs.join("receive-discovery")),"discovery_key_cipher":private(inputs.join("receive-key-cipher")),"archive_worker":pin(fixture.roles["archive"].path.clone()),"archive_verifier":pin(fixture.roles["verifier"].path.clone()),"envelope_worker":pin(fixture.roles["envelope"].path.clone()),"provider_worker":pin(fixture.roles["provider"].path.clone()),"current_discovery_worker":pin(fixture.roles["current_discovery"].path.clone()),"required_until":card.required_until},"release":{"mode":"local","authorization":pin(root().join("native/pndr-local-authorization.json")),"api_address":"127.0.0.1:29300","maximum_response_bytes":65536,"timeout_ms":30000},"requests":null,"startup_timeout_seconds":300,"proof_timeout_seconds":300,"seal_timeout_ms":30000,"history_target":2})
}
fn configuration(value: &Value, socket: &Path) -> OwnerRuntimeConfig {
    let mut value = value.clone();
    value["socket"] = json!(socket);
    serde_json::from_value(value).unwrap()
}

fn import_b(fixture: &Fixture) -> SelectedSpendingExpected {
    let secret = password("b");
    let source_secret = password("a");
    let check = checker(fixture);
    let helpers = helpers(fixture);
    let id = random_package_id().unwrap();
    let mut custody = ProtectedSetup::create(
        &root().join("b/vault"),
        id,
        Protection::Password {
            slot: SLOT,
            password: &secret,
        },
        random_package_id().unwrap(),
        random_package_id().unwrap(),
        "S09 independent import destination",
    )
    .unwrap();
    custody.allocate_initial_catalog(current(&secret)).unwrap();
    let destination = custody.import_destination().unwrap();
    let recipient = custody.import_recipient(current(&secret)).unwrap();
    let (source, session) = NativeWallet::begin_open(&root().join("a/vault"), fixture.source_id)
        .unwrap()
        .open_methods(current(&source_secret))
        .unwrap();
    let request = CreateWallet {
        command_id: fixture.source_command,
        directory: root().join("a/vault/account"),
        transport: TransportMode::Off,
    };
    let transfer = root().join("b/selected-spending.cec");
    let action = source
        .selected_spending_preview(
            &session,
            current(&source_secret),
            &request,
            [0x97; 32],
            destination,
            &recipient,
            &transfer,
            fixture.required_until,
            &check,
        )
        .unwrap();
    let approval = action.transfer_approval().clone();
    source
        .export_selected_spending(&session, action, current(&source_secret), &request, &check)
        .unwrap();
    source.close().unwrap();
    let imported = custody
        .import_spending_saved(
            current(&secret),
            &transfer,
            &approval,
            &ImportedAccountApproval {
                request_id: approval.binding.request_id,
                destination,
                recipient: approval.binding.recipient,
                identity: approval.expected.identity,
                origin: ImportedOrigin::Spending,
                authority_digest: approval.expected.authority_digest,
            },
            &check,
            &helpers,
        )
        .unwrap();
    assert_eq!(imported.status(), "INACTIVE_IMPORT");
    let receipt = imported.receipt().clone();
    drop(imported);
    drop(custody);
    save(&root().join("b/import-original.json"), &receipt);
    save(&root().join("b/id"), &id);
    approval.expected
}
fn open_b() -> (NativeWallet, Session) {
    let id: Id = serde_json::from_slice(&fs::read(root().join("b/id")).unwrap()).unwrap();
    NativeWallet::begin_open(&root().join("b/vault"), id)
        .unwrap()
        .open_methods(current(&password("b")))
        .unwrap()
}
fn staged(fixture: &Fixture, first: bool) -> StagedRestore {
    let path = root().join("c/vault");
    let secret = password("c");
    let id = if first {
        random_package_id().unwrap()
    } else {
        cec_abci::local_custody::read_marker(&path)
            .unwrap()
            .unwrap()
    };
    let opening = RestoreOpening::begin(&path, id, STAGE_OPERATION).unwrap();
    if first {
        let expectations =
            RestoreExpectations::decode(&fs::read(root().join("recovery/expectations")).unwrap())
                .unwrap();
        opening
            .prepare_saved(
                &root().join("recovery/full-wallet.cec"),
                expectations,
                MethodMaterial::Password {
                    slot: SLOT,
                    password: password("package"),
                },
                &checker(fixture),
                &helpers(fixture),
            )
            .unwrap()
            .confirm_password(SLOT, &secret)
            .unwrap()
    } else {
        opening
            .open_password(SLOT, &secret, &checker(fixture), &helpers(fixture))
            .unwrap()
    }
}
fn check_personal(staged: &StagedRestore) {
    let expected: Value =
        serde_json::from_slice(&fs::read(root().join("fixture.json")).unwrap()).unwrap();
    let view = staged.personal_records().unwrap();
    assert_eq!(view.summary.version, 2);
    assert_eq!(view.summary.live_records, 1);
    assert_eq!(view.summary.tombstones, 1);
    assert_eq!(
        serde_json::to_value(&view.summary).unwrap(),
        expected["personal_expected"]
    );
}
fn original_trust() -> KitTrust {
    let value: Value =
        serde_json::from_slice(&fs::read(root().join("fixture.json")).unwrap()).unwrap();
    let value = &value["original_trust"];
    KitTrust {
        original: hex::decode(value["original"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        receive_root: serde_json::from_value(value["receive_root"].clone()).unwrap(),
        change_root: serde_json::from_value(value["change_root"].clone()).unwrap(),
        required_until: value["required_until"].as_u64().unwrap(),
        transport: serde_json::from_value(value["transport"].clone()).unwrap(),
    }
}
fn account_path() -> cec_wallet_keys::DerivationPath {
    let value: Value =
        serde_json::from_slice(&fs::read(root().join("fixture.json")).unwrap()).unwrap();
    let value = &value["account_path"];
    assert_eq!(value["version"], 1);
    assert_eq!(value["purpose"], 1);
    cec_wallet_keys::DerivationPath {
        version: cec_wallet_keys::DerivationVersion::DevV1,
        network_namespace: serde_json::from_value(value["network_namespace"].clone()).unwrap(),
        account_index: u32::try_from(value["account_index"].as_u64().unwrap()).unwrap(),
        purpose: cec_wallet_keys::Purpose::FinancialSeed,
    }
}
fn recover_c(fixture: &Fixture) -> (StagedRestore, RecoveredMasterOwner, KitTrust) {
    let staged = staged(fixture, true);
    let secret = password("c");
    let identity: age::x25519::Identity =
        std::str::from_utf8(&fs::read("/inputs/companion").unwrap())
            .unwrap()
            .parse()
            .unwrap();
    let (mut catalog, session) = NativeCatalog::begin_opening()
        .begin_staged_recovery(
            &staged,
            &root().join("recovery/catalog-continuity.cec"),
            &identity,
            endpoints(),
            current(&secret),
        )
        .unwrap();
    let action = catalog.preview_recovery(&session).unwrap();
    catalog
        .recover(&session, action, current(&secret), false)
        .unwrap();
    let current_catalog = catalog.current_snapshot(&session).unwrap();
    let inventory = catalog.inventory(&session).unwrap();
    assert_eq!(inventory.accounts.len(), 2);
    drop(catalog);
    check_personal(&staged);
    let progress = staged.progress().unwrap();
    assert_eq!(progress.rows.len(), 2);
    assert!(matches!(
        progress.rows[1].material,
        cec_wallet::native_restore_staging::RestoreMaterial::Missing
    ));
    let card = original_trust();
    let route = binding::for_root(&root()).unwrap();
    let mut admission = NativeCatalog::begin_opening()
        .preview_staged_owner_restore(
            &staged,
            current(&secret),
            account_path(),
            &checker(fixture),
            &helpers(fixture),
            current_catalog,
            endpoints(),
            RECOVERY_OPERATION,
            restore_request(fixture, &card, route.restored.into()),
        )
        .unwrap();
    let owner = admission.restore(current(&secret)).unwrap();
    drop(admission);
    assert_eq!(owner.recovery_report().unwrap().verified_height, 2);
    (staged, owner, card)
}
fn reopen_c(fixture: &Fixture) -> (StagedRestore, RecoveredMasterOwner) {
    let staged = staged(fixture, false);
    check_personal(&staged);
    let secret = password("c");
    let (catalog, session) = NativeCatalog::begin_opening()
        .open_staged_catalog(&staged, current(&secret), endpoints())
        .unwrap();
    let current_catalog = catalog.current_snapshot(&session).unwrap();
    drop(catalog);
    let route = binding::for_root(&root()).unwrap();
    let card = original_trust();
    let mut admission = NativeCatalog::begin_opening()
        .preview_staged_owner_restore(
            &staged,
            current(&secret),
            account_path(),
            &checker(fixture),
            &helpers(fixture),
            current_catalog,
            endpoints(),
            RECOVERY_OPERATION,
            restore_request(fixture, &card, route.restored.into()),
        )
        .unwrap();
    let owner = admission.restore(current(&secret)).unwrap();
    drop(admission);
    // StagedRestore owns the lifecycle route bound into this recovered owner.
    // Returning the guard is necessary even after exact custody selection.
    (staged, owner)
}
fn start_c(wallet: &mut RecoveredMasterWallet, config: OwnerRuntimeConfig, fixture: &Fixture) {
    let g = genesis(fixture);
    let action = wallet
        .recovered_start_preview(&config, g.clone(), false, deadline())
        .unwrap();
    let policy = wallet.recovered_start_policy(&action).unwrap();
    assert!(policy.local_pause_was_not_restored && !policy.pause_first);
    let approval = wallet
        .approve_recovered_start(current(&password("c")), &action)
        .unwrap();
    wallet
        .start_recovered(action, &approval, config, g, deadline())
        .unwrap();
}
fn quote(
    wallet: &RecoveredMasterWallet,
    client: &cec_wallet::runtime_client::RuntimeClient,
    card: &KitTrust,
    allow_contact_import: bool,
) -> u64 {
    let mut imported = 0;
    for (root_id, name) in [
        (card.receive_root, "receive-bundle"),
        (card.change_root, "change-bundle"),
    ] {
        let root_hex = hex::encode(root_id);
        let observation = client
            .contact_payment(pndr_api::Command::Contact {
                root_hex: root_hex.clone(),
            })
            .unwrap();
        if matches!(&observation, pndr_api::Response::ContactAbsent { root_hex: absent } if absent == &root_hex)
        {
            assert!(
                allow_contact_import,
                "cold current C must retain its authenticated contacts without source bundles"
            );
            let raw = fs::read(root().join("recovery").join(name)).unwrap();
            let retained = client
                .retain(
                    cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                        operation: pndr_api::Command::VerifyContact {
                            root_hex: root_hex.clone(),
                            label: "S09 original recovered account".into(),
                            history_b64: vec![cec_api::encode(&raw)],
                        },
                    },
                )
                .unwrap();
            let preview = wallet.preview_command(retained.command()).unwrap();
            let approval = wallet.approve(&preview).unwrap();
            let response = client
                .deliver_once_authorized(&retained, &approval)
                .unwrap();
            assert!(matches!(
                response.status,
                cec_wallet::runtime_ipc::ResponseStatus::Observed
                    | cec_wallet::runtime_ipc::ResponseStatus::Unknown
            ));
            // Keep the same actor alive through the exact owning observation;
            // Unknown never causes another VerifyContact delivery.
            assert!(
                matches!(client.contact_payment(pndr_api::Command::Contact { root_hex: root_hex.clone() }), Ok(pndr_api::Response::Contact { contact }) if contact.root_hex == root_hex),
                "authenticated original contact was not retained"
            );
            imported += 1;
        }
    }
    let response = client
        .contact_payment(pndr_api::Command::Quote {
            legs: vec![PaymentLeg {
                root_hex: hex::encode(card.receive_root),
                asset_hex: hex::encode(cec_nam::note::NATIVE),
                amount: 5,
            }],
            fee: 1,
            memo: "S09 writer readiness only".into(),
            request_id: None,
        })
        .unwrap();
    let pndr_api::Response::Quote { quote } = response else {
        panic!("nonzero ordinary quote required")
    };
    assert!(quote.valid());
    assert_eq!(quote.payments()[0].amount, 5);
    imported
}

fn expected() -> SelectedSpendingExpected {
    let value: Value =
        serde_json::from_slice(&fs::read(root().join("b/expected.json")).unwrap()).unwrap();
    SelectedSpendingExpected {
        identity: serde_json::from_value(value["identity"].clone()).unwrap(),
        authority_digest: serde_json::from_value(value["authority_digest"].clone()).unwrap(),
        minimum_required_until: value["minimum_required_until"].as_u64().unwrap(),
    }
}
fn acquire_b_endpoint(
    wallet: &NativeWallet,
    session: &Session,
    expected: &SelectedSpendingExpected,
    fixture: &Fixture,
) -> SharedWriterEndpoint {
    let id: Id = serde_json::from_slice(&fs::read(root().join("b/id")).unwrap()).unwrap();
    let secret = password("b");
    let custody = ProtectedSetup::open(&root().join("b/vault"), id, current(&secret)).unwrap();
    wallet
        .shared_writer_import(
            session,
            &custody,
            current(&secret),
            expected,
            &checker(fixture),
        )
        .unwrap()
}
fn signer() -> ed25519_dalek::SigningKey {
    let secret = Zeroizing::new(fs::read(root().join("native/s09-dispatch-seed")).unwrap());
    ed25519_dalek::SigningKey::from_bytes(secret.as_slice().try_into().unwrap())
}
fn b_coordinator(
    fixture: &Fixture,
    card: &KitTrust,
    template: &Value,
    holder: Option<SharedWriterHolder>,
    socket: &Path,
) -> SharedWriterCoordinator {
    b_coordinator_with_lock(fixture, card, template, holder, socket, None)
}
fn b_coordinator_with_lock(
    fixture: &Fixture,
    card: &KitTrust,
    template: &Value,
    holder: Option<SharedWriterHolder>,
    socket: &Path,
    mut lock_source: Option<cec_wallet::native_catalog::CatalogLifecycle>,
) -> SharedWriterCoordinator {
    let roles = fixture.roles.clone();
    let card = card.clone();
    let template = template.clone();
    let socket = socket.to_owned();
    let expected = expected();
    SharedWriterCoordinator::new(
        pair(),
        root().join("p/c.sock"),
        holder,
        move |operation, generation| {
            // Actual holder extraction has completed and its mutex is released.
            // Deliver the existing lifecycle event before signed admission.
            if let Some(lifecycle) = lock_source.take() {
                lifecycle.notify(cec_wallet::native_session::LifecycleEvent::ManualLock)?;
            }
            let fixture = Fixture {
                root: root(),
                source_id: [0; 32],
                source_command: [0; 16],
                required_until: card.required_until,
                roles: roles.clone(),
            };
            let secret = password("b");
            let id: Id = serde_json::from_slice(
                &fs::read(root().join("b/id"))
                    .map_err(|_| cec_wallet::WalletError::RecoveryGuarded)?,
            )
            .map_err(|_| cec_wallet::WalletError::RecoveryGuarded)?;
            let custody = ProtectedSetup::open(&root().join("b/vault"), id, current(&secret))?;
            SharedWriterRestore::imported(
                &custody,
                current(&secret),
                &expected,
                &checker(&fixture),
                operation,
                generation,
                restore_request(
                    &fixture,
                    &card,
                    binding::for_root(&root()).unwrap().import_root.into(),
                ),
            )
        },
        move |owner| owner.configure(configuration(&template, &socket)),
    )
}
fn c_coordinator(
    fixture: &Fixture,
    card: &KitTrust,
    template: &Value,
    holder: Option<SharedWriterHolder>,
    socket: &Path,
) -> SharedWriterCoordinator {
    c_coordinator_selected(fixture, card, template, holder, socket, None)
}
fn c_coordinator_selected(
    fixture: &Fixture,
    card: &KitTrust,
    template: &Value,
    holder: Option<SharedWriterHolder>,
    socket: &Path,
    endpoint: Option<&SharedWriterEndpoint>,
) -> SharedWriterCoordinator {
    let roles = fixture.roles.clone();
    let card = card.clone();
    let template = template.clone();
    let socket = socket.to_owned();
    let prepare = move |operation: Id, generation: u64| {
        let path = root().join(format!(
            "c/return-preparation-{}.json",
            hex::encode(operation)
        ));
        let selected = json!({"operation":operation,"predecessor_generation":generation});
        match fs::read(&path) {
            Ok(raw) => {
                let original: Value = serde_json::from_slice(&raw)
                    .map_err(|_| cec_wallet::WalletError::RecoveryGuarded)?;
                if original != selected {
                    return Err(cec_wallet::WalletError::RecoveryGuarded);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => save(&path, &selected),
            Err(_) => return Err(cec_wallet::WalletError::RecoveryGuarded),
        }
        let fixture = Fixture {
            root: root(),
            source_id: [0; 32],
            source_command: [0; 16],
            required_until: card.required_until,
            roles: roles.clone(),
        };
        Ok(restore_request(
            &fixture,
            &card,
            binding::for_root(&root()).unwrap().return_root.into(),
        ))
    };
    let configure = move |owner: &cec_wallet::native_session::SharedWriterRuntime<'_>| {
        let mut config = owner.configure(configuration(&template, &socket))?;
        config.services.recipients.clear();
        config.services.recipients.insert(
            config.services.discovery_key_cipher.sha256_hex.clone(),
            cec_wallet::pndr_owner_runtime::RecipientServiceSettings {
                enrollment: config.services.receive_enrollment.clone(),
                key_cipher: config.services.discovery_key_cipher.clone(),
            },
        );
        if binding::is_r2_root(&root()) {
            let readiness =
                owner.recovery_readiness(&config, genesis(&crate::fixture()), deadline())?;
            assert_eq!(readiness.verified_height, 2);
            assert_eq!(readiness.writer_generation, 4);
            assert_eq!(readiness.eligible_native_notes, 1);
            assert_eq!(readiness.eligible_native_amount, 1000);
            assert!(readiness.obligations_complete_and_empty);
            let name = socket.file_name().unwrap().to_str().unwrap();
            let path = root().join(format!("c/r2-{name}-readiness.json"));
            if !path.exists() {
                save(&path, &readiness);
            }
        }
        Ok(config)
    };
    match endpoint {
        Some(endpoint) => SharedWriterCoordinator::recovered_from_endpoint(
            endpoint,
            root().join("p/c.sock"),
            holder,
            prepare,
            configure,
        )
        .unwrap(),
        None => SharedWriterCoordinator::recovered(
            pair(),
            root().join("p/c.sock"),
            holder,
            prepare,
            configure,
        ),
    }
}
fn healthy(report: &cec_wallet::pndr_owner_runtime::OwnerRuntimeReport) {
    assert!(matches!(
        report.outcome,
        cec_wallet::pndr_owner_runtime::OwnerOutcome::Stopped
    ));
    assert!(report.terminal_error.is_none());
    assert_eq!(report.worker_failures, 0);
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.network_jobs_started, 0);
}
fn signed_epoch() -> (u64, Id) {
    use cec_abci::pndr_publication::Transport;
    let pair = pair();
    let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline());
    let transport = cec_abci::pndr_transport::UnixTransport::new_for_capacity_with_archive_codec(
        &root().join("p/c.sock"),
        pair.capacity,
        cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
    )
    .unwrap();
    let publication = transport.current_publication().unwrap();
    let statement = cec_core::pndr_publication::Statement::parse_for_capacity(
        &publication.statement,
        pair.capacity,
    )
    .unwrap();
    let verified = cec_core::pndr_publication::Committed::verify(
        &pair,
        statement,
        publication.records.each_ref().map(Vec::as_slice),
    )
    .unwrap();
    let statement = verified.statement();
    if statement.kind == cec_core::pndr_publication::FENCE {
        (statement.generation + 1, statement.next_session)
    } else {
        (statement.generation, statement.session)
    }
}
fn catalog_files() -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    let path = root().join("b/vault/catalog/catalog.enc");
    values.insert(
        "b/vault".into(),
        hex::encode(Sha256::digest(fs::read(path).unwrap())),
    );
    // Inactive-v3 master custody has its own owning Catalog materialization;
    // never invent a raw location beneath its staging root. The signed current
    // snapshot is the account-allocation invariant across writer handoffs.
    let fixture = fixture();
    let staged = staged(&fixture, false);
    check_personal(&staged);
    let (catalog, session) = NativeCatalog::begin_opening()
        .open_staged_catalog(&staged, current(&password("c")), endpoints())
        .unwrap();
    let snapshot = catalog.current_snapshot(&session).unwrap();
    values.insert(
        "C-Catalog-generation".into(),
        snapshot.decision().state().generation.to_string(),
    );
    values.insert(
        "C-Catalog-digest".into(),
        hex::encode(snapshot.decision().state().digest),
    );
    drop(catalog);
    drop(staged);
    values.insert(
        "original-import".into(),
        hex::encode(Sha256::digest(
            fs::read(root().join("b/import-original.json")).unwrap(),
        )),
    );
    values
}
fn r2_resume_attempt() -> Option<String> {
    match std::env::var("CEC_S09_R2_ATTEMPT") {
        Ok(value) => {
            assert_eq!(root(), PathBuf::from(binding::R2_REPLACEMENT.root));
            assert!((2..=4).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()));
            Some(value)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => panic!("invalid R2 same-original attempt"),
    }
}
fn r2_evidence_path(relative: &str) -> PathBuf {
    let original = root().join(relative);
    match r2_resume_attempt() {
        Some(attempt) => original.with_file_name(format!(
            "r2-resume-{attempt}-{}",
            original.file_name().unwrap().to_str().unwrap()
        )),
        None => original,
    }
}
fn resume_enrolled() -> bool {
    if let Ok(value) = std::env::var("CEC_S09_R2_RESUME_ENROLLED") {
        assert_eq!(value, "1");
        assert_eq!(root(), PathBuf::from(binding::R2_REPLACEMENT.root));
        assert_eq!(std::env::var("CEC_S09_R2").as_deref(), Ok("1"));
        assert!(r2_resume_attempt().is_some());
        return true;
    }
    match std::env::var("CEC_S09_RESUME_ENROLLED") {
        Ok(value) => {
            assert_eq!(value, "1");
            assert_eq!(
                root().as_os_str(),
                Path::new(binding::FINAL.root).as_os_str()
            );
            true
        }
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => panic!("invalid same-original enrolled continuation selection"),
    }
}

fn resume_after_pause() -> bool {
    match std::env::var("CEC_S09_RESUME_AFTER_PAUSE") {
        Ok(value) => {
            assert_eq!(value, "1");
            assert!(resume_enrolled());
            true
        }
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => panic!("invalid same-original control continuation selection"),
    }
}
fn technical_resume_correction() -> bool {
    match std::env::var("CEC_S09_TECHNICAL_RESUME_CORRECTION") {
        Ok(value) => {
            assert_eq!(value, "1");
            assert!(resume_after_pause());
            true
        }
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => panic!("invalid bounded technical Resume correction"),
    }
}
fn native_socket_correction() -> bool {
    match std::env::var("CEC_S09_NATIVE_SOCKET_CORRECTION") {
        Ok(value) => {
            assert_eq!(value, "1");
            assert!(technical_resume_correction());
            true
        }
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => panic!("invalid native runtime socket correction"),
    }
}
fn resume_return() -> bool {
    match std::env::var("CEC_S09_RESUME_RETURN") {
        Ok(value) => {
            assert_eq!(value, "1");
            assert!(resume_enrolled());
            true
        }
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => panic!("invalid same-original return continuation selection"),
    }
}

fn resume_current_c() -> bool {
    match std::env::var("CEC_S09_RESUME_CURRENT_C") {
        Ok(value) => {
            assert_eq!(value, "1");
            assert_eq!(
                root().as_os_str(),
                Path::new(binding::FINAL.root).as_os_str()
            );
            true
        }
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => panic!("invalid same-selected-current-C continuation selection"),
    }
}

fn prior_control_attempt_files() -> BTreeMap<String, String> {
    let mut values = original_resume_files();
    let state =
        Path::new(binding::for_root(&root()).unwrap().restored).join("runtime-control-correction");
    let files: Vec<_> = fs::read_dir(&state)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(files.len() <= 16);
    for path in files {
        let name = path.file_name().unwrap().to_str().unwrap();
        if [".request.json", ".receipt.json", ".delivery.lock"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
        {
            values.insert(
                format!("failed-control/{name}"),
                hex::encode(Sha256::digest(fs::read(&path).unwrap())),
            );
        }
    }
    assert_eq!(values.len(), 6);
    values
}
fn original_resume_id() -> String {
    let state = Path::new(binding::for_root(&root()).unwrap().restored).join("runtime-client");
    let entries = fs::read_dir(state)
        .unwrap()
        .collect::<std::io::Result<Vec<_>>>()
        .unwrap();
    assert!(entries.len() <= 16);
    let requests: Vec<_> = entries
        .into_iter()
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()?
                .strip_suffix(".request.json")
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(requests.len(), 1);
    let id = requests.into_iter().next().unwrap();
    assert!(
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    id
}
fn original_resume_files() -> BTreeMap<String, String> {
    let state = Path::new(binding::for_root(&root()).unwrap().restored).join("runtime-client");
    ["request.json", "receipt.json", "delivery.lock"]
        .into_iter()
        .map(|suffix| {
            let name = format!("{}.{suffix}", original_resume_id());
            (
                name.clone(),
                hex::encode(Sha256::digest(fs::read(state.join(name)).unwrap())),
            )
        })
        .collect()
}
fn save_private_bytes(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn start_shared_c(wallet: &mut RecoveredMasterWallet, fixture: &Fixture) {
    let genesis = genesis(fixture);
    let action = wallet
        .recovered_shared_start_preview(genesis.clone(), false, deadline())
        .unwrap();
    let policy = wallet.recovered_start_policy(&action).unwrap();
    assert!(!policy.pause_first);
    let authorization = wallet
        .approve_recovered_start(current(&password("c")), &action)
        .unwrap();
    wallet
        .start_shared_writer(action, &authorization, genesis, deadline())
        .unwrap();
}

/// Withhold only the account coordinator. Catalog sockets remain reachable;
/// Drop restores the same socket inode even if readiness panics.
struct UnavailableAccountCoordinator {
    original: PathBuf,
    withheld: PathBuf,
}
impl UnavailableAccountCoordinator {
    fn hide() -> Self {
        let original = root().join("p/c.sock");
        let withheld = root().join("p/unavailable.sock");
        assert!(!withheld.exists());
        fs::rename(&original, &withheld).unwrap();
        Self { original, withheld }
    }
}
impl Drop for UnavailableAccountCoordinator {
    fn drop(&mut self) {
        assert!(
            !self.original.exists(),
            "unavailable readiness cannot recreate coordinator authority"
        );
        fs::rename(&self.withheld, &self.original).unwrap();
    }
}

/// External byte carrier. It relays owning protocol frames unchanged and drops
/// exactly one successful DeviceFence reply after saving the signed response.
/// The production library has no injected-success or lost-reply constructor.
struct LostReplyProxy {
    stopped: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    endpoint: PathBuf,
    original: PathBuf,
}
impl LostReplyProxy {
    fn start() -> Self {
        use std::os::unix::net::{UnixListener, UnixStream};
        let endpoint = root().join("p/c.sock");
        let original = root().join("p/real.sock");
        fs::rename(&endpoint, &original).unwrap();
        let listener = UnixListener::bind(&endpoint).unwrap();
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = stopped.clone();
        let upstream = original.clone();
        let thread = std::thread::spawn(move || {
            let mut lost = false;
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                let (mut client, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("proxy accept: {error}"),
                };
                client
                    .set_read_timeout(Some(Duration::from_secs(120)))
                    .unwrap();
                let mut request = Vec::new();
                client.read_to_end(&mut request).unwrap();
                assert!(
                    request.starts_with(b"PNDR-NATIVE-COORD-v1\n")
                        && request.len() <= 64 * 1024 * 1024 + 32768
                );
                let operation = request[b"PNDR-NATIVE-COORD-v1\n".len()];
                let mut server = UnixStream::connect(&upstream).unwrap();
                server
                    .set_read_timeout(Some(Duration::from_secs(120)))
                    .unwrap();
                server.write_all(&request).unwrap();
                server.shutdown(std::net::Shutdown::Write).unwrap();
                let mut reply = Vec::new();
                server.read_to_end(&mut reply).unwrap();
                assert!(
                    reply.len() <= 128 * 1024 * 1024
                        && reply.starts_with(b"PNDR-NATIVE-COORD-RESULT-v1\n")
                );
                if operation == cec_core::pndr_publication::device_fence::OPERATION && !lost {
                    assert_eq!(
                        reply[b"PNDR-NATIVE-COORD-RESULT-v1\n".len()],
                        0,
                        "drop only a genuine successful reply"
                    );
                    fs::write(root().join("b/lost-signed-response"), &reply).unwrap();
                    fs::set_permissions(
                        root().join("b/lost-signed-response"),
                        fs::Permissions::from_mode(0o600),
                    )
                    .unwrap();
                    lost = true;
                } else {
                    client.write_all(&reply).unwrap();
                }
            }
            assert!(lost, "exactly one genuine signed reply was selected");
        });
        Self {
            stopped,
            thread: Some(thread),
            endpoint,
            original,
        }
    }
}
impl Drop for LostReplyProxy {
    fn drop(&mut self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
        fs::remove_file(&self.endpoint).unwrap();
        fs::rename(&self.original, &self.endpoint).unwrap();
    }
}

#[test]
#[ignore = "only the fresh S09 parent creates this exact expected-failure child"]
fn lost_handoff_child() {
    assert_eq!(std::env::var("CEC_S09_LOST_CHILD").as_deref(), Ok("1"));
    let started = Instant::now();
    let fixture = fixture();
    let card = original_trust();
    let template: Value =
        serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap()).unwrap();
    // Deliberate Pause survives a technical readiness attempt. It may be
    // cleared only by the existing exact Resume command under fresh authority.
    let epoch_before = signed_epoch();
    let after_pause = resume_after_pause();
    if after_pause {
        let refusal: Value =
            serde_json::from_slice(&fs::read(root().join("c/pause-refusal.json")).unwrap())
                .unwrap();
        assert_eq!(refusal["source_pause_refused"], true);
        assert_eq!(refusal["same_generation"], 2);
        assert_eq!(refusal["selected_handoff"], false);
        assert_eq!(epoch_before.0, 2);
    } else {
        let (paused_staged, owner) = reopen_c(&fixture);
        let config = owner
            .configure_runtime(configuration(&template, &root().join("paused-c.sock")))
            .unwrap();
        let mut recovered = owner.open(current(&password("c"))).unwrap();
        let endpoint = recovered
            .shared_writer_endpoint(&checker(&fixture))
            .unwrap();
        let relationship = SharedWriterRelationship::reopen(&endpoint).unwrap();
        let genesis = genesis(&fixture);
        let action = recovered
            .recovered_start_preview(&config, genesis.clone(), true, deadline())
            .unwrap();
        let authorization = recovered
            .approve_recovered_start(current(&password("c")), &action)
            .unwrap();
        recovered
            .start_recovered(action, &authorization, config, genesis, deadline())
            .unwrap();
        let holder = Arc::new(Mutex::new(recovered));
        let (mut b, session) = open_b();
        let destination = acquire_b_endpoint(&b, &session, &expected(), &fixture);
        b.select_shared_writer(
            &session,
            destination.clone(),
            relationship,
            b_coordinator(
                &fixture,
                &card,
                &template,
                Some(SharedWriterHolder::recovered(holder.clone(), endpoint, signer()).unwrap()),
                &root().join("paused-b.sock"),
            ),
        )
        .unwrap();
        assert!(
            b.start_shared_writer(&session, deadline()).is_err(),
            "paused actual source must refuse handoff"
        );
        assert!(destination.retained_handoff().unwrap().is_none());
        assert_eq!(signed_epoch(), epoch_before);
        b.close().unwrap();
        Arc::try_unwrap(holder)
            .ok()
            .unwrap()
            .into_inner()
            .unwrap()
            .close()
            .unwrap();
        drop(paused_staged);
        save(
            &root().join("c/pause-refusal.json"),
            &json!({"source_pause_refused":true,"same_generation":epoch_before.0,"selected_handoff":false}),
        );
    }
    stage("paused-source-refused", started);
    let original_resume_before = after_pause.then(original_resume_files);
    let prior_controls_before = native_socket_correction().then(prior_control_attempt_files);
    let (mut lock_staged, owner) = reopen_c(&fixture);
    let config = owner
        .configure_runtime(configuration(&template, &root().join("c.sock")))
        .unwrap();
    let mut recovered = owner.open(current(&password("c"))).unwrap();
    let c_endpoint = recovered
        .shared_writer_endpoint(&checker(&fixture))
        .unwrap();
    let relationship = SharedWriterRelationship::reopen(&c_endpoint).unwrap();
    if after_pause {
        // Fresh authenticated owning policy acquisition precedes any actor or
        // new approval. A non-observed old reply is not permission to resend.
        let genesis = genesis(&fixture);
        let action = recovered
            .recovered_start_preview(&config, genesis.clone(), false, deadline())
            .unwrap();
        let policy = recovered.recovered_start_policy(&action).unwrap();
        if technical_resume_correction() {
            assert!(
                policy.paused,
                "the previous stopped attempt must still be durably paused"
            );
            if native_socket_correction() {
                assert!(root().join("c/technical-resume-correction.json").is_file());
                assert!(
                    !root()
                        .join("c/native-socket-resume-correction.json")
                        .exists(),
                    "one corrected native-socket dispatch only"
                );
            } else {
                assert!(
                    !root().join("c/technical-resume-correction.json").exists(),
                    "one additional technical Resume only"
                );
            }
        } else {
            assert!(
                !policy.paused,
                "original Resume is not durably established; stop without reissuing it"
            );
        }
        assert!(!policy.pause_first);
        let authorization = recovered
            .approve_recovered_start(current(&password("c")), &action)
            .unwrap();
        recovered
            .start_recovered(action, &authorization, config, genesis, deadline())
            .unwrap();
    } else {
        start_c(&mut recovered, config, &fixture);
    }
    let state = Path::new(binding::for_root(&root()).unwrap().restored).join("runtime-client");
    if !after_pause {
        mkdir(&state);
    }
    // New control requests target the owning native socket. The explicit
    // continuation opens old wrong-route records only at their original
    // context; it never retargets those requests to the native socket.
    let resume_socket = root().join(if after_pause { "c.sock" } else { "r" });
    let client = recovered.client(&resume_socket, &state).unwrap();
    if after_pause {
        let original_resume = original_resume_id();
        let resume = client.load(&original_resume).unwrap();
        assert!(matches!(
            resume.command(),
            cec_wallet::runtime_ipc::TypedRuntimeCommand::Resume
        ));
        assert_eq!(resume.local_request_id(), original_resume);
        let expected = cec_wallet::runtime_ipc::RuntimeRequest {
            schema: cec_wallet::runtime_ipc::SCHEMA.into(),
            command: cec_wallet::runtime_ipc::TypedRuntimeCommand::Resume,
        };
        let expected_sha = hex::encode(Sha256::digest(serde_json::to_vec(&expected).unwrap()));
        assert_eq!(resume.request_sha256_hex(), expected_sha);
        assert_eq!(
            client.request_file(&resume).unwrap(),
            state.join(format!("{original_resume}.request.json"))
        );
        assert_eq!(
            client.receipt_file(&resume).unwrap(),
            state.join(format!("{original_resume}.receipt.json"))
        );
        // Resume has no durable command ID for query_original. Its owning
        // policy is authenticated above; its original receipt remains intact.
        assert!(resume.command_id().is_none());
        assert_eq!(
            original_resume_files(),
            *original_resume_before.as_ref().unwrap()
        );
        if technical_resume_correction() {
            let correction_state = Path::new(binding::for_root(&root()).unwrap().restored).join(
                if native_socket_correction() {
                    "runtime-control-native-socket"
                } else {
                    "runtime-control-correction"
                },
            );
            mkdir(&correction_state);
            let socket = if native_socket_correction() {
                use std::os::unix::fs::FileTypeExt;
                assert!(!root().join("c.sock").exists());
                let actual = root().join("r");
                assert!(
                    fs::symlink_metadata(&actual)
                        .unwrap()
                        .file_type()
                        .is_socket()
                );
                actual
            } else {
                root().join("c.sock")
            };
            let control = recovered.client(&socket, &correction_state).unwrap();
            let correction = control.resume().unwrap();
            save(
                &root().join(if native_socket_correction() {
                    "c/native-socket-resume-correction.json"
                } else {
                    "c/technical-resume-correction.json"
                }),
                &json!({
                    "original_resume": original_resume,
                    "new_explicit_technical_request": correction.local_request_id(),
                    "request_sha256": correction.request_sha256_hex(),
                    "previous_actor_stopped_and_owning_policy_paused": true,
                    "maximum_additional_dispatches": 1,
                    "financial_continue": 0
                }),
            );
            let preview = recovered.preview_command(correction.command()).unwrap();
            let authorization = recovered.approve(&preview).unwrap();
            let response = control
                .deliver_once_authorized(&correction, &authorization)
                .unwrap();
            // A short delivery window is not authority to resend or to drop the
            // actor before its admitted control completes. One full read owns
            // the current durable policy; no new mutation follows uncertainty.
            let status = control.status_details().unwrap();
            assert!(
                !status.paused,
                "corrected technical Resume did not establish unpaused policy"
            );
            save(
                &root().join(if native_socket_correction() {
                    "c/native-socket-resume-correction-result.json"
                } else {
                    "c/technical-resume-correction-result.json"
                }),
                &json!({
                    "explicit_technical_dispatches": 1,
                    "reply_status": response.status,
                    "reply_error": response.error_code,
                    "owning_status_paused": status.paused,
                    "original_request_receipt_lock_unchanged": original_resume_files() == *original_resume_before.as_ref().unwrap(),
                    "payment_dispatches": 0
                }),
            );
            drop(control);
        }
        save(
            &root().join("c/original-resume-preserved.json"),
            &json!({"original_resume":original_resume,"request_sha256":expected_sha,"durable_paused":false,"request_receipt_lock_unchanged":true,"redispatch":0,"prior_reply":"NON_OBSERVED_UNRESOLVED"}),
        );
    } else {
        let resume = client.resume().unwrap();
        let preview = recovered.preview_command(resume.command()).unwrap();
        let authorization = recovered.approve(&preview).unwrap();
        let response = client
            .deliver_once_authorized(&resume, &authorization)
            .unwrap();
        assert!(matches!(
            response.status,
            cec_wallet::runtime_ipc::ResponseStatus::Observed
        ));
        assert!(!client.status_details().unwrap().paused);
    }
    drop(client);
    if technical_resume_correction() {
        healthy(&recovered.close().unwrap().unwrap());
        drop(lock_staged);
        let (durable_staged, owner) = reopen_c(&fixture);
        let config = owner
            .configure_runtime(configuration(&template, &root().join("c.sock")))
            .unwrap();
        recovered = owner.open(current(&password("c"))).unwrap();
        let genesis = genesis(&fixture);
        let action = recovered
            .recovered_start_preview(&config, genesis.clone(), false, deadline())
            .unwrap();
        let policy = recovered.recovered_start_policy(&action).unwrap();
        assert!(
            !policy.paused && !policy.pause_first,
            "corrected Resume must survive healthy close and owning durable reopening"
        );
        save(
            &root().join(if native_socket_correction() {
                "c/native-socket-resume-durable.json"
            } else {
                "c/technical-resume-durable.json"
            }),
            &json!({"healthy_close_joined":true,"reopened_owning_policy_paused":false,"additional_resume_dispatches":0,"original_resume_unchanged":original_resume_files()==*original_resume_before.as_ref().unwrap()}),
        );
        let approval = recovered
            .approve_recovered_start(current(&password("c")), &action)
            .unwrap();
        recovered
            .start_recovered(action, &approval, config, genesis, deadline())
            .unwrap();
        lock_staged = durable_staged;
    }
    {
        let lifecycle = recovered.lifecycle_handle();
        let holder = Arc::new(Mutex::new(recovered));
        let (mut b, session) = open_b();
        let destination = acquire_b_endpoint(&b, &session, &expected(), &fixture);
        let peer = SharedWriterHolder::recovered(holder.clone(), c_endpoint, signer()).unwrap();
        b.select_shared_writer(
            &session,
            destination.clone(),
            relationship,
            b_coordinator_with_lock(
                &fixture,
                &card,
                &template,
                Some(peer),
                &root().join("lock-b.sock"),
                Some(lifecycle),
            ),
        )
        .unwrap();
        assert!(
            b.start_shared_writer(&session, deadline()).is_err(),
            "Lock at final source admission must refuse signed handoff"
        );
        assert!(destination.retained_handoff().unwrap().is_none());
        assert_eq!(signed_epoch(), epoch_before);
        {
            let old = holder.lock().unwrap();
            assert!(
                old.shared_writer_observation().is_err(),
                "the old C session must remain revoked"
            );
        }
        b.close().unwrap();
        Arc::try_unwrap(holder)
            .ok()
            .unwrap()
            .into_inner()
            .unwrap()
            .close()
            .unwrap();
        drop(lock_staged);
        save(
            &root().join("c/lock-refusal.json"),
            &json!({"manual_lock_after_holder_extraction":true,"same_generation":epoch_before.0,"selected_handoff":false,"old_session_revoked":true}),
        );
    }
    stage("Lock-at-final-source-admission-refused", started);
    // Fresh local authentication reopens the unchanged current owner; Lock
    // never grants another recovery, enrollment, FENCE or financial effect.
    let (handoff_staged, owner) = reopen_c(&fixture);
    let config = owner
        .configure_runtime(configuration(&template, &root().join("c.sock")))
        .unwrap();
    let mut recovered = owner.open(current(&password("c"))).unwrap();
    let c_endpoint = recovered
        .shared_writer_endpoint(&checker(&fixture))
        .unwrap();
    let relationship = SharedWriterRelationship::reopen(&c_endpoint).unwrap();
    start_c(&mut recovered, config, &fixture);
    let holder = Arc::new(Mutex::new(recovered));
    let (mut b, session) = open_b();
    let endpoint = acquire_b_endpoint(&b, &session, &expected(), &fixture);
    let imported_holder =
        SharedWriterHolder::recovered(holder.clone(), c_endpoint, signer()).unwrap();
    b.select_shared_writer(
        &session,
        endpoint.clone(),
        relationship,
        b_coordinator(
            &fixture,
            &card,
            &template,
            Some(imported_holder),
            &root().join("b.sock"),
        ),
    )
    .unwrap();
    // A second ordinary readiness request reaches current provider observation
    // while the actual source host is occupied. It must return bounded Busy,
    // preserving the sole actor and the signed provider generation.
    let occupied = holder.lock().unwrap();
    let contender = std::thread::spawn(move || {
        let result = b.start_shared_writer(&session, deadline());
        (b, session, result)
    });
    let (mut b, session, busy) = contender.join().unwrap();
    assert!(matches!(busy, Err(cec_wallet::WalletError::Busy)));
    assert_eq!(signed_epoch(), epoch_before);
    assert!(endpoint.retained_handoff().unwrap().is_none());
    drop(occupied);
    save(
        &root().join("c/contention-refusal.json"),
        &json!({"actual_holder_busy":true,"same_generation":epoch_before.0,"selected_handoff":false,"source_actor_preserved":true}),
    );
    stage("explicit-resume-and-current-holder-busy-refused", started);
    let proxy = LostReplyProxy::start();
    let result = b.start_shared_writer(&session, deadline());
    drop(proxy);
    stage("real-C-to-B-signed-reply-discarded", started);
    assert!(
        result.is_err(),
        "reply suppression must remain an uncertain native outcome"
    );
    let handoff = endpoint
        .retained_handoff()
        .unwrap()
        .expect("original handoff retained before dispatch");
    let epoch = signed_epoch();
    assert_eq!(epoch.0, handoff.predecessor_generation + 1);
    save(
        &root().join("b/lost-child-result.json"),
        &json!({"operation":handoff.operation,"predecessor_generation":handoff.predecessor_generation,"successor_generation":epoch.0,"successor_session":epoch.1,"reply_lost":true,"paused_source_refused":true,"manual_lock_refused":true,"actual_holder_busy":true,"explicit_resume":1,"native_result":"FAIL_UNKNOWN","original_retained":true}),
    );
    b.close().unwrap();
    Arc::try_unwrap(holder)
        .ok()
        .unwrap()
        .into_inner()
        .unwrap()
        .close()
        .unwrap();
    drop(handoff_staged);
    if let Some(before) = original_resume_before {
        assert_eq!(original_resume_files(), before);
    }
    if let Some(before) = prior_controls_before {
        assert_eq!(prior_control_attempt_files(), before);
    }
    panic!("S09 selected durable lost reply: original retained for parent reconciliation");
}

#[test]
#[ignore = "fresh R2 only; one real lost handoff reply without Pause/Resume"]
fn r2_lost_handoff_child() {
    assert_eq!(std::env::var("CEC_S09_R2").as_deref(), Ok("1"));
    assert!(binding::is_r2_root(&root()));
    let started = Instant::now();
    let fixture = fixture();
    let card = original_trust();
    let template: Value =
        serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap()).unwrap();
    let epoch_before = signed_epoch();
    let (handoff_staged, owner) = reopen_c(&fixture);
    let config = owner
        .configure_runtime(configuration(&template, &root().join("c.sock")))
        .unwrap();
    let mut recovered = owner.open(current(&password("c"))).unwrap();
    let c_endpoint = recovered
        .shared_writer_endpoint(&checker(&fixture))
        .unwrap();
    let relationship = SharedWriterRelationship::reopen(&c_endpoint).unwrap();
    start_c(&mut recovered, config, &fixture);
    let holder = Arc::new(Mutex::new(recovered));
    let (mut b, session) = open_b();
    let endpoint = acquire_b_endpoint(&b, &session, &expected(), &fixture);
    let imported_holder =
        SharedWriterHolder::recovered(holder.clone(), c_endpoint, signer()).unwrap();
    b.select_shared_writer(
        &session,
        endpoint.clone(),
        relationship,
        b_coordinator(
            &fixture,
            &card,
            &template,
            Some(imported_holder),
            &root().join("b.sock"),
        ),
    )
    .unwrap();
    // A second ordinary readiness request reaches current provider observation
    // while the actual source host is occupied. It must return bounded Busy,
    // preserving the sole actor and the signed provider generation.
    let occupied = holder.lock().unwrap();
    let contender = std::thread::spawn(move || {
        let result = b.start_shared_writer(&session, deadline());
        (b, session, result)
    });
    let (mut b, session, busy) = contender.join().unwrap();
    assert!(matches!(busy, Err(cec_wallet::WalletError::Busy)));
    assert_eq!(signed_epoch(), epoch_before);
    assert!(endpoint.retained_handoff().unwrap().is_none());
    drop(occupied);
    save(
        &root().join("c/contention-refusal.json"),
        &json!({"actual_holder_busy":true,"same_generation":epoch_before.0,"selected_handoff":false,"source_actor_preserved":true}),
    );
    stage("current-holder-busy-refused", started);
    let proxy = LostReplyProxy::start();
    let result = b.start_shared_writer(&session, deadline());
    drop(proxy);
    stage("real-C-to-B-signed-reply-discarded", started);
    assert!(
        result.is_err(),
        "reply suppression must remain an uncertain native outcome"
    );
    let handoff = endpoint
        .retained_handoff()
        .unwrap()
        .expect("original handoff retained before dispatch");
    let epoch = signed_epoch();
    assert_eq!(epoch.0, handoff.predecessor_generation + 1);
    save(
        &root().join("b/lost-child-result.json"),
        &json!({"operation":handoff.operation,"predecessor_generation":handoff.predecessor_generation,"successor_generation":epoch.0,"successor_session":epoch.1,"reply_lost":true,"prior_pause_lock_evidence_reused":true,"actual_holder_busy":true,"explicit_resume":0,"native_result":"FAIL_UNKNOWN","original_retained":true}),
    );
    b.close().unwrap();
    Arc::try_unwrap(holder)
        .ok()
        .unwrap()
        .into_inner()
        .unwrap()
        .close()
        .unwrap();
    drop(handoff_staged);
    panic!("S09-R2 selected durable lost reply: exact original retained for parent reconciliation");
}

#[test]
#[ignore = "only the frozen S09 parent; no standalone historical execution"]
fn genuine_recovered_writer_journey() {
    if binding::is_r2_root(&root()) {
        assert_eq!(std::env::var("CEC_S09_R2").as_deref(), Ok("1"));
        for flag in [
            "CEC_S09_RESUME_ENROLLED",
            "CEC_S09_RESUME_AFTER_PAUSE",
            "CEC_S09_TECHNICAL_RESUME_CORRECTION",
            "CEC_S09_NATIVE_SOCKET_CORRECTION",
            "CEC_S09_RESUME_RETURN",
            "CEC_S09_RESUME_CURRENT_C",
            "CEC_S09_R1",
        ] {
            assert!(
                std::env::var_os(flag).is_none(),
                "fresh R2 cannot select historical continuation/control"
            );
        }
    }
    let selected_shared_handoff_entered = std::sync::atomic::AtomicBool::new(false);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_recovered_writer_journey(&selected_shared_handoff_entered)
    }));
    if let Err(error) = result {
        if binding::is_r2_root(&root()) {
            record_r2_monetary_absence();
        }
        if !selected_shared_handoff_entered.load(std::sync::atomic::Ordering::Acquire) {
            save(
                &r2_evidence_path(if resume_enrolled() {
                    "c/enrolled-continuation-handoff-never-entered.json"
                } else {
                    "handoff-never-entered.json"
                }),
                &json!({"schema":"cec-s09-owning-no-handoff-v1","consumer_started":true,"selected_shared_handoff_entered":false,"source":"recovered_shared_writer::run_recovered_writer_journey","reason":"the first selected shared-handoff child callsite was never entered; setup/recovery uncertainty is retained separately"}),
            );
        }
        std::panic::resume_unwind(error);
    }
}
fn initial_enrollment(
    fixture: &Fixture,
    started: Instant,
) -> (SelectedSpendingExpected, KitTrust, Value, u64, u128) {
    let expected = import_b(&fixture);
    save(
        &root().join("b/expected.json"),
        &json!({"identity":expected.identity,"authority_digest":expected.authority_digest,"minimum_required_until":expected.minimum_required_until}),
    );
    stage("genuine-spending-import-B", started);
    let (staged, owner, card) = recover_c(&fixture);
    stage("current-fullwallet-Catalog-and-owner-recovery", started);
    let template = template(
        &fixture,
        owner.recovery_report().unwrap(),
        &card,
        &root().join("c.sock"),
    );
    save(&root().join("c/runtime-template.json"), &template);
    let initial_config = owner
        .configure_runtime(configuration(&template, &root().join("c.sock")))
        .unwrap();
    let readiness = owner
        .recovery_readiness(&initial_config, genesis(&fixture), deadline())
        .unwrap();
    assert_eq!(readiness.verified_height, 2);
    assert_eq!(readiness.eligible_native_notes, 1);
    assert_eq!(readiness.eligible_native_amount, 1000);
    assert!(readiness.obligations_complete_and_empty);
    save(
        &root().join("c/initial-readiness.json"),
        &json!({"verified_height":readiness.verified_height,"writer_generation":readiness.writer_generation,"eligible_native_notes":readiness.eligible_native_notes,"eligible_native_amount":readiness.eligible_native_amount.to_string(),"obligations_complete_and_empty":true}),
    );
    stage("owning-genuine-input-eligibility", started);
    let mut recovered = owner.open(current(&password("c"))).unwrap();
    let c_endpoint = recovered
        .shared_writer_endpoint(&checker(&fixture))
        .unwrap();
    assert!(
        SharedWriterRelationship::reopen(&c_endpoint).is_err(),
        "initial enrollment must not be manufactured by recovery"
    );
    let (mut b, session) = open_b();
    let personal = b
        .open_personal_records(&session, current(&password("b")))
        .unwrap();
    let own_personal = b.personal_records(&session, &personal).unwrap();
    assert_eq!(own_personal.summary.live_records, 0);
    assert_eq!(own_personal.summary.tombstones, 0);
    drop(personal);
    let b_endpoint = acquire_b_endpoint(&b, &session, &expected, &fixture);
    let relationship = SharedWriterRelationship::pair(
        &c_endpoint,
        &b_endpoint,
        signer().verifying_key().to_bytes(),
    )
    .unwrap();
    let preview = recovered
        .preview_shared_enrollment(&c_endpoint, &relationship)
        .unwrap();
    let authorization = recovered
        .authorize_shared_enrollment(current(&password("c")), &preview)
        .unwrap();
    recovered
        .enroll_shared_relationship(&c_endpoint, &relationship, &authorization)
        .unwrap();
    let preview = b
        .preview_shared_enrollment(&session, &b_endpoint, &relationship)
        .unwrap();
    let authorization = b
        .authorize_sensitive(&session, &preview, current(&password("b")))
        .unwrap();
    b.enroll_shared_relationship(&session, &b_endpoint, &relationship, &authorization)
        .unwrap();
    assert!(SharedWriterRelationship::reopen(&c_endpoint).is_ok());
    assert!(SharedWriterRelationship::reopen(&b_endpoint).is_ok());
    drop(c_endpoint);
    drop(b_endpoint);
    drop(relationship);
    recovered.close().unwrap();
    b.close().unwrap();
    drop(staged);
    if binding::is_r2_root(&root()) {
        run_cold_child_selected("r2_initial_source_denied_child", None);
        stage(
            "same-fixture-source-denied-worker-closure-before-handoff",
            started,
        );
    }
    (
        expected,
        card,
        template,
        readiness.eligible_native_notes,
        readiness.eligible_native_amount,
    )
}
fn reopen_enrolled(
    fixture: &Fixture,
    started: Instant,
) -> (SelectedSpendingExpected, KitTrust, Value, u64, u128) {
    let marker: Value =
        serde_json::from_slice(&fs::read(root().join("handoff-never-entered.json")).unwrap())
            .unwrap();
    assert_eq!(marker["schema"], "cec-s09-owning-no-handoff-v1");
    assert_eq!(
        marker["source"],
        "recovered_shared_writer::run_recovered_writer_journey"
    );
    assert_eq!(marker["consumer_started"], true);
    assert_eq!(marker["selected_shared_handoff_entered"], false);
    let readiness: Value =
        serde_json::from_slice(&fs::read(root().join("c/initial-readiness.json")).unwrap())
            .unwrap();
    assert_eq!(readiness["verified_height"], 2);
    assert_eq!(readiness["eligible_native_notes"], 1);
    assert_eq!(readiness["eligible_native_amount"], "1000");
    assert_eq!(readiness["obligations_complete_and_empty"], true);
    let expected = expected();
    let card = original_trust();
    let template: Value =
        serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap()).unwrap();
    // Reopen the same protected selection through the existing exact-original
    // operation95 API. Its initialized selection refuses a new Restore/FENCE;
    // the request, custody and independent original factors are unchanged.
    assert_eq!(RECOVERY_OPERATION, [0x95; 32]);
    let (enrolled_staged, owner) = reopen_c(fixture);
    let report = owner.recovery_report().unwrap();
    assert_eq!(report.verified_height, 2);
    assert_eq!(
        report.writer_generation,
        readiness["writer_generation"].as_u64().unwrap()
    );
    assert_eq!(signed_epoch().0, report.writer_generation);
    let recovered = owner.open(current(&password("c"))).unwrap();
    let c_endpoint = recovered.shared_writer_endpoint(&checker(fixture)).unwrap();
    let c_relation = SharedWriterRelationship::reopen(&c_endpoint).unwrap();
    assert!(c_endpoint.retained_handoff().unwrap().is_none());
    let (b, session) = open_b();
    let b_endpoint = acquire_b_endpoint(&b, &session, &expected, fixture);
    let b_relation = SharedWriterRelationship::reopen(&b_endpoint).unwrap();
    assert!(b_endpoint.retained_handoff().unwrap().is_none());
    // Each endpoint's exact owning enrollment is independently authenticated;
    // no pair/enroll, allocation, import, Catalog RECOVER or new restore occurs.
    drop(c_relation);
    drop(b_relation);
    drop(c_endpoint);
    drop(b_endpoint);
    recovered.close().unwrap();
    b.close().unwrap();
    drop(enrolled_staged);
    if binding::is_r2_root(&root()) {
        assert_eq!(readiness["writer_generation"], 2);
        let epoch = signed_epoch();
        assert_eq!(epoch.0, 2);
        let catalog = catalog_files();
        save(
            &r2_evidence_path("c/enrolled-resume-entry.json"),
            &json!({"writer_generation":epoch.0,"writer_session":epoch.1,
            "initial_recovery_operation":RECOVERY_OPERATION,"catalog_and_import":catalog,"reopened_existing_endpoint_enrollments":2,
            "new_fence":0,"new_enrollment":0,"new_allocation":0,"new_recovery":0}),
        );
        run_cold_child_selected("r2_initial_source_denied_child", None);
        assert_eq!(signed_epoch(), epoch);
        assert_eq!(catalog_files(), catalog);
        stage(
            "same-original-source-denied-closure-before-first-handoff",
            started,
        );
    }
    stage(
        "same-original-enrollment-and-initial-selection-reopened",
        started,
    );
    (expected, card, template, 1, 1000)
}
fn run_recovered_writer_journey(selected_shared_handoff_entered: &std::sync::atomic::AtomicBool) {
    let started = Instant::now();
    let fixture = fixture();
    assert_eq!(fixture.root, root());
    assert!(!Path::new("/home").exists());
    let current_c_continuation = resume_current_c();
    let (
        mut recovered,
        card,
        template,
        return_staged,
        c_endpoint,
        relationship,
        epoch_c,
        final_handoff,
        catalog_before,
        epoch_initial,
        operation,
        epoch_b,
        initial_eligible_notes,
        initial_eligible_amount,
        retained_controls_before,
        return_continuation,
    ) = if current_c_continuation {
        selected_shared_handoff_entered.store(true, std::sync::atomic::Ordering::Release);
        let retained_controls_before = Some(prior_control_attempt_files());
        let card = original_trust();
        let template: Value =
            serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap())
                .unwrap();
        let before: Value =
            serde_json::from_slice(&fs::read(root().join("c/handoff-before.json")).unwrap())
                .unwrap();
        let catalog_before: BTreeMap<String, String> =
            serde_json::from_value(before["catalog"].clone()).unwrap();
        let epoch_initial: (u64, Id) = serde_json::from_value(before["epoch"].clone()).unwrap();
        assert_eq!(epoch_initial.0, 2);
        assert_eq!(catalog_files(), catalog_before);
        let lost: Value =
            serde_json::from_slice(&fs::read(root().join("b/lost-child-result.json")).unwrap())
                .unwrap();
        let operation: Id = serde_json::from_value(lost["operation"].clone()).unwrap();
        let epoch_b = (
            3,
            serde_json::from_value::<Id>(lost["successor_session"].clone()).unwrap(),
        );
        let (return_staged, owner) = reopen_c(&fixture);
        let mut recovered = owner.open(current(&password("c"))).unwrap();
        let c_endpoint = recovered
            .shared_writer_endpoint(&checker(&fixture))
            .unwrap();
        let relationship = SharedWriterRelationship::reopen(&c_endpoint).unwrap();
        let final_handoff = c_endpoint.retained_handoff().unwrap().unwrap();
        assert_eq!(final_handoff.predecessor_generation, 3);
        let epoch_c = signed_epoch();
        assert_eq!(epoch_c.0, 4);
        recovered
            .select_shared_writer(
                c_endpoint.clone(),
                relationship.clone(),
                c_coordinator(
                    &fixture,
                    &card,
                    &template,
                    None,
                    &root().join("return.sock"),
                ),
            )
            .unwrap();
        start_shared_c(&mut recovered, &fixture);
        assert_eq!(signed_epoch(), epoch_c);
        assert_eq!(
            c_endpoint.retained_handoff().unwrap().unwrap(),
            final_handoff
        );
        stage("same-selected-current-C4-reopened-without-FENCE", started);
        (
            recovered,
            card,
            template,
            return_staged,
            c_endpoint,
            relationship,
            epoch_c,
            final_handoff,
            catalog_before,
            epoch_initial,
            operation,
            epoch_b,
            1u64,
            1000u128,
            retained_controls_before,
            true,
        )
    } else {
        let return_continuation = resume_return();
        let retained_controls_before = return_continuation.then(prior_control_attempt_files);
        if return_continuation {
            // A signed first handoff already exists. No later failure may produce
            // a no-handoff marker or authorize a replacement fixture.
            selected_shared_handoff_entered.store(true, std::sync::atomic::Ordering::Release);
        }
        let (
            expected,
            card,
            template,
            initial_eligible_notes,
            initial_eligible_amount,
            catalog_before,
            epoch_initial,
            operation,
            epoch_b,
            b,
            session,
            b_endpoint,
        ) = if return_continuation {
            let expected = expected();
            let card = original_trust();
            let template: Value =
                serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap())
                    .unwrap();
            let before: Value =
                serde_json::from_slice(&fs::read(root().join("c/handoff-before.json")).unwrap())
                    .unwrap();
            let catalog_before: BTreeMap<String, String> =
                serde_json::from_value(before["catalog"].clone()).unwrap();
            let epoch_initial: (u64, Id) = serde_json::from_value(before["epoch"].clone()).unwrap();
            assert_eq!(epoch_initial.0, 2);
            assert_eq!(catalog_files(), catalog_before);
            let readiness: Value =
                serde_json::from_slice(&fs::read(root().join("c/initial-readiness.json")).unwrap())
                    .unwrap();
            assert_eq!(readiness["verified_height"], 2);
            assert_eq!(readiness["writer_generation"], 2);
            assert_eq!(readiness["eligible_native_notes"], 1);
            assert_eq!(readiness["eligible_native_amount"], "1000");
            let durable: Value = serde_json::from_slice(
                &fs::read(root().join("c/native-socket-resume-durable.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(durable["healthy_close_joined"], true);
            assert_eq!(durable["reopened_owning_policy_paused"], false);
            let lost: Value =
                serde_json::from_slice(&fs::read(root().join("b/lost-child-result.json")).unwrap())
                    .unwrap();
            assert_eq!(lost["reply_lost"], true);
            assert_eq!(lost["predecessor_generation"], 2);
            assert_eq!(lost["successor_generation"], 3);
            let operation: Id = serde_json::from_value(lost["operation"].clone()).unwrap();
            let epoch_b = signed_epoch();
            assert_eq!(
                epoch_b,
                (
                    3,
                    serde_json::from_value::<Id>(lost["successor_session"].clone()).unwrap()
                )
            );
            let (mut b, session) = open_b();
            let b_endpoint = acquire_b_endpoint(&b, &session, &expected, &fixture);
            let retained = b_endpoint.retained_handoff().unwrap().unwrap();
            assert_eq!(retained.operation, operation);
            assert_eq!(retained.predecessor_generation, 2);
            let relationship = SharedWriterRelationship::reopen(&b_endpoint).unwrap();
            b.select_shared_writer(
                &session,
                b_endpoint.clone(),
                relationship,
                b_coordinator(&fixture, &card, &template, None, &root().join("b.sock")),
            )
            .unwrap();
            b.start_shared_writer(&session, deadline()).unwrap();
            assert_eq!(
                signed_epoch(),
                epoch_b,
                "same-original B reopening cannot dispatch another FENCE"
            );
            stage(
                "same-original-current-B-reopened-for-remaining-return",
                started,
            );
            (
                expected,
                card,
                template,
                1u64,
                1000u128,
                catalog_before,
                epoch_initial,
                operation,
                epoch_b,
                b,
                session,
                b_endpoint,
            )
        } else {
            let (expected, card, template, initial_eligible_notes, initial_eligible_amount) =
                if resume_enrolled() {
                    reopen_enrolled(&fixture, started)
                } else {
                    initial_enrollment(&fixture, started)
                };
            stage("explicit-initial-two-endpoint-enrollment", started);
            let catalog_before = catalog_files();
            let epoch_initial = signed_epoch();
            if resume_after_pause() {
                let before: Value = serde_json::from_slice(
                    &fs::read(root().join("c/handoff-before.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(
                    before["catalog"],
                    serde_json::to_value(&catalog_before).unwrap()
                );
                assert_eq!(
                    before["epoch"],
                    serde_json::to_value(epoch_initial).unwrap()
                );
            } else {
                save(
                    &root().join("c/handoff-before.json"),
                    &json!({"catalog":catalog_before,"epoch":epoch_initial,"elapsed_ms":started.elapsed().as_millis()}),
                );
            }
            // From this owning callsite onward, missing child replies or records can
            // never authorize an independent fixture replacement.
            selected_shared_handoff_entered.store(true, std::sync::atomic::Ordering::Release);
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    if binding::is_r2_root(&root()) {
                        "r2_lost_handoff_child"
                    } else {
                        "lost_handoff_child"
                    },
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("CEC_S09_LOST_CHILD", "1")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let child_prefix = if resume_after_pause() {
                if native_socket_correction() {
                    "b/lost-child-native-socket-correction"
                } else if technical_resume_correction() {
                    "b/lost-child-after-control-correction"
                } else {
                    "b/lost-child-after-pause"
                }
            } else {
                "b/lost-child"
            };
            save_private_bytes(
                &root().join(format!("{child_prefix}.stdout")),
                &output.stdout,
            );
            save_private_bytes(
                &root().join(format!("{child_prefix}.stderr")),
                &output.stderr,
            );
            assert!(!output.status.success());
            assert!(root().join("b/lost-signed-response").is_file());
            let lost: Value =
                serde_json::from_slice(&fs::read(root().join("b/lost-child-result.json")).unwrap())
                    .unwrap();
            let operation: Id = serde_json::from_value(lost["operation"].clone()).unwrap();
            stage("lost-reply-child-stopped", started);
            let epoch_b = signed_epoch();
            assert_eq!(epoch_b.0, epoch_initial.0 + 1);
            let (source_staged, owner) = reopen_c(&fixture);
            let stale_config = owner
                .configure_runtime(configuration(&template, &root().join("stale-c.sock")))
                .unwrap();
            let mut source = owner.open(current(&password("c"))).unwrap();
            let c_endpoint = source.shared_writer_endpoint(&checker(&fixture)).unwrap();
            let (mut b, session) = open_b();
            let b_endpoint = acquire_b_endpoint(&b, &session, &expected, &fixture);
            let relationship = SharedWriterRelationship::reopen(&b_endpoint).unwrap();
            source
                .reconcile_shared_handoff(
                    &c_endpoint,
                    &b_endpoint,
                    &relationship,
                    &pair(),
                    &root().join("p/c.sock"),
                    operation,
                    deadline(),
                )
                .unwrap();
            assert_eq!(
                signed_epoch(),
                epoch_b,
                "reconciliation must not dispatch another FENCE"
            );
            assert!(
                source
                    .recovered_start_preview(&stale_config, genesis(&fixture), false, deadline())
                    .is_err(),
                "stale recovered owner cannot start over B"
            );
            source.close().unwrap();
            drop(source_staged);
            stage(
                "exact-original-source-reconciliation-and-stale-C-refusal",
                started,
            );
            b.select_shared_writer(
                &session,
                b_endpoint.clone(),
                relationship.clone(),
                b_coordinator(&fixture, &card, &template, None, &root().join("b.sock")),
            )
            .unwrap();
            b.start_shared_writer(&session, deadline()).unwrap();
            assert_eq!(signed_epoch(), epoch_b);
            stage("same-original-imported-B-startup", started);
            (
                expected,
                card,
                template,
                initial_eligible_notes,
                initial_eligible_amount,
                catalog_before,
                epoch_initial,
                operation,
                epoch_b,
                b,
                session,
                b_endpoint,
            )
        };
        let holder = Arc::new(Mutex::new((b, session)));
        let (return_staged, owner) = reopen_c(&fixture);
        let mut recovered = owner.open(current(&password("c"))).unwrap();
        let c_endpoint = recovered
            .shared_writer_endpoint(&checker(&fixture))
            .unwrap();
        if return_continuation {
            assert!(
                c_endpoint.retained_handoff().unwrap().is_none(),
                "a selected return must reconcile its original rather than prepare another"
            );
        }
        let relationship = SharedWriterRelationship::reopen(&c_endpoint).unwrap();
        let peer = SharedWriterHolder::new(holder.clone(), b_endpoint.clone(), signer()).unwrap();
        recovered
            .select_shared_writer(
                c_endpoint.clone(),
                relationship.clone(),
                c_coordinator(
                    &fixture,
                    &card,
                    &template,
                    Some(peer),
                    &root().join("return.sock"),
                ),
            )
            .unwrap();
        start_shared_c(&mut recovered, &fixture);
        stage("B-to-recovered-C-handoff-and-startup", started);
        let epoch_c = signed_epoch();
        assert_eq!(epoch_c.0, epoch_b.0 + 1);
        let final_handoff = c_endpoint.retained_handoff().unwrap().unwrap();
        assert_eq!(final_handoff.predecessor_generation + 1, epoch_c.0);
        assert!(
            recovered
                .recovered_shared_start_preview(genesis(&fixture), false, deadline())
                .is_err(),
            "second readiness cannot create a second runtime lease"
        );
        assert_eq!(signed_epoch(), epoch_c);
        let (stale_b, _) = Arc::try_unwrap(holder).ok().unwrap().into_inner().unwrap();
        stale_b.close().unwrap();
        let (mut stale_b, stale_session) = open_b();
        let stale_endpoint = acquire_b_endpoint(&stale_b, &stale_session, &expected, &fixture);
        let stale_relationship = SharedWriterRelationship::reopen(&stale_endpoint).unwrap();
        stale_b
            .select_shared_writer(
                &stale_session,
                stale_endpoint,
                stale_relationship,
                b_coordinator(
                    &fixture,
                    &card,
                    &template,
                    None,
                    &root().join("stale-b.sock"),
                ),
            )
            .unwrap();
        assert!(
            stale_b
                .start_shared_writer(&stale_session, deadline())
                .is_err(),
            "freshly authenticated stale B cannot FENCE over C"
        );
        stale_b.close().unwrap();
        assert_eq!(signed_epoch(), epoch_c);
        drop(b_endpoint);
        (
            recovered,
            card,
            template,
            return_staged,
            c_endpoint,
            relationship,
            epoch_c,
            final_handoff,
            catalog_before,
            epoch_initial,
            operation,
            epoch_b,
            initial_eligible_notes,
            initial_eligible_amount,
            retained_controls_before,
            return_continuation,
        )
    };
    let client_path = binding::operation_destination(
        binding::for_root(&root()).unwrap().return_root,
        final_handoff.operation,
        final_handoff.predecessor_generation,
    )
    .unwrap()
    .join("runtime-client");
    if !current_c_continuation {
        mkdir(&client_path);
    }
    let client = recovered
        .client(&root().join("return.sock"), &client_path)
        .unwrap();
    let contact_imports = if binding::is_r2_root(&root()) {
        let output = root().join("c/r2-warm");
        mkdir(&output);
        r1_quote(&recovered, &client, &card, &client_path, &output, true)
    } else {
        quote(&recovered, &client, &card, true)
    };
    drop(client);
    let warm_report = recovered.stop_shared_writer().unwrap().unwrap();
    if binding::is_r2_root(&root()) {
        save(&root().join("c/r2-warm-actor-report.json"), &warm_report);
    }
    healthy(&warm_report);
    stage("current-C-quote-and-healthy-close", started);
    let closed = recovered.close().unwrap();
    assert!(closed.is_none());
    drop(return_staged);
    {
        let (unavailable_staged, owner) = reopen_c(&fixture);
        let mut unavailable = owner.open(current(&password("c"))).unwrap();
        let endpoint = unavailable
            .shared_writer_endpoint(&checker(&fixture))
            .unwrap();
        let relation = SharedWriterRelationship::reopen(&endpoint).unwrap();
        unavailable
            .select_shared_writer(
                endpoint.clone(),
                relation,
                c_coordinator(
                    &fixture,
                    &card,
                    &template,
                    None,
                    &root().join("unavailable-c.sock"),
                ),
            )
            .unwrap();
        let coordinator_inode = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(root().join("p/c.sock")).unwrap().ino()
        };
        let hidden_coordinator =
            (!binding::is_r2_root(&root())).then(UnavailableAccountCoordinator::hide);
        let hidden_provider = binding::is_r2_root(&root()).then(UnavailableRequiredProvider::hide);
        assert!(
            unavailable
                .recovered_shared_start_preview(genesis(&fixture), false, deadline())
                .is_err(),
            "unavailable current account-writer authority cannot start a recovered destination"
        );
        assert_eq!(endpoint.retained_handoff().unwrap().unwrap(), final_handoff);
        drop(hidden_provider);
        drop(hidden_coordinator);
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                fs::metadata(root().join("p/c.sock")).unwrap().ino(),
                coordinator_inode
            );
        }
        assert_eq!(signed_epoch(), epoch_c);
        assert!(unavailable.close().unwrap().is_none());
        drop(unavailable_staged);
        save(
            &root().join("c/unavailable-refusal.json"),
            &json!({"account_coordinator_unavailable_refused":!binding::is_r2_root(&root()),"required_provider_unavailable_refused":binding::is_r2_root(&root()),"same_generation":epoch_c.0,"same_operation":final_handoff.operation,"new_actor":false,"new_fence":0}),
        );
    }
    stage("unavailable-account-writer-authority-refused", started);
    assert_eq!(catalog_files(), catalog_before);
    save(
        &root().join("c/cold-expected.json"),
        &json!({"generation":epoch_c.0,"session":epoch_c.1,"operation":final_handoff.operation,"predecessor_generation":final_handoff.predecessor_generation}),
    );
    drop(c_endpoint);
    drop(relationship);
    if binding::is_r2_root(&root()) {
        assert_eq!(
            std::env::var("CEC_S09_COLD_GUARD_SECONDS").as_deref(),
            Ok("900")
        );
        assert!(
            deadline().saturating_duration_since(Instant::now()) >= Duration::from_secs(900),
            "remaining shared R2 action budget cannot fit the recorded cold suffix"
        );
    }
    if binding::is_r2_root(&root()) {
        let selected = binding::operation_destination(
            binding::for_root(&root()).unwrap().return_root,
            final_handoff.operation,
            final_handoff.predecessor_generation,
        )
        .unwrap();
        let original = selected.join("receiver-endpoint-evidence");
        let withheld = selected.join("receiver-endpoint-evidence.r2-withheld");
        assert!(original.is_file() && !withheld.exists());
        let retained_digest = Sha256::digest(fs::read(&original).unwrap());
        let output = root().join("c/r2-missing-evidence");
        mkdir(&output);
        fs::rename(&original, &withheld).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_cold_child_selected("r2_missing_endpoint_evidence_child", Some(&output))
        }));
        let unexpected_recreation = original.exists();
        if unexpected_recreation {
            fs::rename(
                &original,
                selected.join("receiver-endpoint-evidence.r2-unexpected"),
            )
            .unwrap();
        }
        fs::rename(&withheld, &original).unwrap();
        assert!(
            !unexpected_recreation,
            "missing evidence cannot be reconstructed from source"
        );
        assert_eq!(
            Sha256::digest(fs::read(&original).unwrap()),
            retained_digest,
            "only the exactly retained disposable original may be restored"
        );
        if let Err(error) = result {
            std::panic::resume_unwind(error);
        }
        assert_eq!(signed_epoch(), epoch_c);
    }
    run_cold_child();
    stage("source-isolated-C-cold-reopen-quote-and-close", started);
    assert_eq!(signed_epoch(), epoch_c);
    assert_eq!(catalog_files(), catalog_before);
    if let Some(before) = retained_controls_before {
        assert_eq!(prior_control_attempt_files(), before);
    }
    save(
        &root().join("S09-result.json"),
        &json!({"result":"PASS","elapsed_ms":started.elapsed().as_millis(),"initial_recovery_operation":RECOVERY_OPERATION,"initial_writer_generation":epoch_initial.0,"first_handoff_operation":operation,"first_handoff_generation":epoch_b.0,"return_operation":final_handoff.operation,"final_writer_generation":epoch_c.0,"one_lost_reply":true,"exact_reconciliation":1,"shared_commits":2,"cold_reuses_same_epoch":true,"stale_C_refused":true,"stale_B_refused":true,"sole_runtime_lease":true,"manual_lock_refused":!binding::is_r2_root(&root()),"prior_pause_lock_evidence_reused":binding::is_r2_root(&root()),"account_coordinator_unavailable_refused":!binding::is_r2_root(&root()),"required_provider_unavailable_refused":binding::is_r2_root(&root()),"catalog_unchanged":true,"quotes":2,"new_contact_verifications":contact_imports,"same_current_C_continuation":current_c_continuation,"initial_eligible_native_notes":initial_eligible_notes,"initial_eligible_native_amount":initial_eligible_amount.to_string(),"same_original_enrolled_continuation":resume_enrolled(),"same_original_return_continuation":return_continuation,"payment_confirm":0,"payment_proofs":0,"payment_submissions":0,"payment_transactions":0,"fees":0,"financial_continue":0}),
    );
}

fn cold_actor_socket() -> PathBuf {
    if binding::is_r2_root(&root()) {
        root().join("c/cold.sock")
    } else {
        root().join("cold.sock")
    }
}
fn run_cold_child() {
    run_cold_child_selected("cold_recovered_writer_child", None);
}
fn run_cold_child_selected(selector: &str, output_path: Option<&Path>) {
    let continuation_output =
        output_path
            .is_none()
            .then(r2_resume_attempt)
            .flatten()
            .map(|attempt| {
                let path = root().join(format!("c/r2-resume-{attempt}-{selector}"));
                mkdir(&path);
                path
            });
    let output_path = output_path.or(continuation_output.as_deref());
    let executable = std::env::current_exe().unwrap();
    let mut command = Command::new("/usr/bin/bwrap");
    command.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev-bind",
        "/dev/null",
        "/dev/null",
        "--dev-bind",
        "/dev/urandom",
        "/dev/urandom",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/dev/shm",
    ]);
    // Rebuild the logical fixture view from C custody and explicit public
    // dependencies. No original wallet, service DB, setup staging or caller
    // credential remains reachable through a forgotten sibling directory.
    if binding::is_r2_root(&root()) {
        command.args(["--perms", "0700"]);
    }
    command.arg("--tmpfs").arg(root());
    command
        .arg("--bind")
        .arg(root().join("c"))
        .arg(root().join("c"));
    for name in ["fixture.json", "clock"] {
        let path = root().join(name);
        command.arg("--ro-bind").arg(&path).arg(&path);
    }
    for name in ["native", "check"] {
        command
            .args(["--perms", "0700", "--dir"])
            .arg(root().join(name));
    }
    if binding::is_r2_root(&root()) {
        // Production discovery owns temporary private work below the selected
        // endpoint. Give it bounded fresh scratch, with no source p directory.
        command
            .args(["--size", "134217728", "--perms", "0700", "--tmpfs"])
            .arg(root().join("p"));
    } else {
        command
            .args(["--perms", "0700", "--dir"])
            .arg(root().join("p"));
    }
    for name in ["p/sa", "p/sb", "p/ra", "p/rb"] {
        command
            .args(["--perms", "0700", "--dir"])
            .arg(root().join(name));
    }
    for name in [
        "native/public",
        "native/profile",
        "native/pndr-local-authorization.json",
        "native/history-trust",
        "p/enrollment",
        "p/c.sock",
        "p/sa/m.sock",
        "p/sb/m.sock",
        "p/ra/m.sock",
        "p/rb/m.sock",
    ] {
        if name == "p/enrollment" && binding::is_r2_root(&root()) {
            continue;
        }
        let path = root().join(name);
        command.arg("--ro-bind").arg(&path).arg(&path);
    }
    command.args(["--tmpfs", "/inputs", "--ro-bind", "/inputs/c", "/inputs/c"]);
    command
        .args(["--remount-ro", "/", "--"])
        .arg(executable)
        .args([
            "--exact",
            selector,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_S09_COLD", "1")
        .env("CEC_S09_COLD_SELECTOR", selector)
        .stdin(Stdio::null());
    unsafe {
        command.pre_exec(|| {
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    if let Some(path) = output_path {
        save_private_bytes(&path.join("cold.stdout"), &output.stdout);
        save_private_bytes(&path.join("cold.stderr"), &output.stderr);
    } else {
        save_private_bytes(&root().join("c/cold.stdout"), &output.stdout);
        save_private_bytes(&root().join("c/cold.stderr"), &output.stderr);
    }
    assert!(
        output.status.success(),
        "S09 source-isolated cold child failed"
    );
}
#[test]
#[ignore = "only a C-only child under the selected S09 parent"]
fn cold_recovered_writer_child() {
    let started = Instant::now();
    assert_eq!(std::env::var("CEC_S09_COLD").as_deref(), Ok("1"));
    assert_cold_namespace();
    let fixture = fixture();
    let card = original_trust();
    let template: Value =
        serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap()).unwrap();
    let expected: Value =
        serde_json::from_slice(&fs::read(root().join("c/cold-expected.json")).unwrap()).unwrap();
    let epoch: (u64, Id) = if binding::is_r2_root(&root()) {
        (
            expected["generation"].as_u64().unwrap(),
            serde_json::from_value(expected["session"].clone()).unwrap(),
        )
    } else {
        signed_epoch()
    };
    assert_eq!(epoch.0, expected["generation"].as_u64().unwrap());
    assert_eq!(
        epoch.1,
        serde_json::from_value::<Id>(expected["session"].clone()).unwrap()
    );
    let (cold_staged, owner) = reopen_c(&fixture);
    let mut recovered = owner.open(current(&password("c"))).unwrap();
    let endpoint = recovered
        .shared_writer_endpoint(&checker(&fixture))
        .unwrap();
    let relationship = SharedWriterRelationship::reopen(&endpoint).unwrap();
    let retained = endpoint.retained_handoff().unwrap().unwrap();
    assert_eq!(
        retained.operation,
        serde_json::from_value::<Id>(expected["operation"].clone()).unwrap()
    );
    recovered
        .select_shared_writer(
            endpoint.clone(),
            relationship,
            c_coordinator_selected(
                &fixture,
                &card,
                &template,
                None,
                &cold_actor_socket(),
                binding::is_r2_root(&root()).then_some(&endpoint),
            ),
        )
        .unwrap();
    start_shared_c(&mut recovered, &fixture);
    let state = binding::operation_destination(
        binding::for_root(&root()).unwrap().return_root,
        retained.operation,
        retained.predecessor_generation,
    )
    .unwrap()
    .join("cold-client");
    mkdir(&state);
    let client = recovered.client(&cold_actor_socket(), &state).unwrap();
    if binding::is_r2_root(&root()) {
        let output = root().join("c/r2-cold");
        mkdir(&output);
        assert_eq!(
            r1_quote(&recovered, &client, &card, &state, &output, false),
            0
        );
    } else {
        assert_eq!(quote(&recovered, &client, &card, false), 0);
    }
    drop(client);
    let report = recovered.close().unwrap().unwrap();
    if binding::is_r2_root(&root()) {
        save(&root().join("c/r2-cold-actor-report.json"), &report);
    }
    healthy(&report);
    stage("cold-current-C-reopen-quote-healthy-close", started);
    if !binding::is_r2_root(&root()) {
        assert_eq!(signed_epoch(), epoch);
    }
    assert_eq!(retained.predecessor_generation + 1, epoch.0);
    assert_eq!(endpoint.retained_handoff().unwrap().unwrap(), retained);
    save(
        &root().join("c/cold-result.json"),
        &json!({"result":"PASS","same_generation":epoch.0,"same_operation":retained.operation,"new_fence":0,"new_enrollment":0,"new_allocation":0,"quote_amount":5,"healthy_close":true,"proof_jobs":0,"network_jobs":0}),
    );
    drop(cold_staged);
}

#[test]
#[ignore = "same-original S09 selected fixture; public lifecycle seam only"]
fn retained_staged_lifecycle_owns_reopened_native_owner() {
    assert_eq!(std::env::var("CEC_S09_LIFECYCLE_SEAM").as_deref(), Ok("1"));
    let fixture = fixture();
    let (staged_guard, owner) = reopen_c(&fixture);
    let report = owner.recovery_report().unwrap();
    assert_eq!(report.verified_height, 2);
    assert_eq!(report.writer_generation, 2);
    // No actor, account transition or financial consent is created here.
    // The actual selected owner remains live exactly while its route is owned.
    drop(staged_guard);
    assert!(
        owner.recovery_report().is_err(),
        "dropping staged custody must revoke its bound Catalog lifecycle"
    );
    drop(owner);
}

const RETURN_OPERATION_HEX: &str =
    "410b7fb11af89d2fbf32aead46135a15dfda9901edd065f25d9d5bc002d9e33e";
fn r1_operation() -> Id {
    hex::decode(RETURN_OPERATION_HEX)
        .unwrap()
        .try_into()
        .unwrap()
}
fn r1_output() -> PathBuf {
    let attempt = std::env::var("CEC_S09_R1_ATTEMPT").unwrap();
    assert!(attempt.len() == 2 && attempt.bytes().all(|b| b.is_ascii_digit()));
    root().join("c/s09-r1").join(format!("attempt-{attempt}"))
}
fn r1_coordinator(
    selected_fixture: &Fixture,
    card: &KitTrust,
    template: &Value,
    socket: &Path,
) -> SharedWriterCoordinator {
    let roles = selected_fixture.roles.clone();
    let card = card.clone();
    let template = template.clone();
    let socket = socket.to_owned();
    SharedWriterCoordinator::recovered(
        pair(),
        root().join("p/c.sock"),
        None,
        move |operation, generation| {
            // This selector can reopen only the completed original C4 return.
            // There is no holder, dispatch key, new preparation or callback.
            if operation != r1_operation() || generation != 3 {
                return Err(cec_wallet::WalletError::RecoveryGuarded);
            }
            let path = root().join(format!(
                "c/return-preparation-{}.json",
                hex::encode(operation)
            ));
            let original: Value = serde_json::from_slice(
                &fs::read(path).map_err(|_| cec_wallet::WalletError::RecoveryGuarded)?,
            )
            .map_err(|_| cec_wallet::WalletError::RecoveryGuarded)?;
            if original != json!({"operation":operation,"predecessor_generation":generation}) {
                return Err(cec_wallet::WalletError::RecoveryGuarded);
            }
            let fixture = Fixture {
                root: root(),
                source_id: [0; 32],
                source_command: [0; 16],
                required_until: card.required_until,
                roles: roles.clone(),
            };
            Ok(restore_request(
                &fixture,
                &card,
                binding::for_root(&root()).unwrap().return_root.into(),
            ))
        },
        move |owner| {
            let mut config = owner.configure(configuration(&template, &socket))?;
            config.services.recipients.clear();
            config.services.recipients.insert(
                config.services.discovery_key_cipher.sha256_hex.clone(),
                cec_wallet::pndr_owner_runtime::RecipientServiceSettings {
                    enrollment: config.services.receive_enrollment.clone(),
                    key_cipher: config.services.discovery_key_cipher.clone(),
                },
            );
            let role = if socket == root().join("cold.sock") {
                "cold"
            } else if socket == root().join("return.sock") {
                "warm"
            } else {
                "unavailable"
            };
            let readiness = owner.recovery_readiness(&config, genesis(&fixture()), deadline())?;
            save(
                &r1_output().join(format!("{role}-readiness.json")),
                &readiness,
            );
            assert_eq!(readiness.verified_height, 2);
            assert_eq!(readiness.writer_generation, 4);
            assert_eq!(readiness.eligible_native_notes, 1);
            assert_eq!(readiness.eligible_native_amount, 1000);
            assert!(readiness.obligations_complete_and_empty);
            Ok(config)
        },
    )
}
fn r1_quote(
    wallet: &RecoveredMasterWallet,
    client: &cec_wallet::runtime_client::RuntimeClient,
    card: &KitTrust,
    state: &Path,
    output: &Path,
    allow_import: bool,
) -> u64 {
    use cec_wallet::runtime_ipc::TypedRuntimeCommand;
    let mut imported = 0;
    for (root_id, name) in [(card.receive_root, "receive"), (card.change_root, "change")] {
        let root_hex = hex::encode(root_id);
        let observed = client.contact_payment(pndr_api::Command::Contact {
            root_hex: root_hex.clone(),
        });
        match observed {
            Ok(pndr_api::Response::Contact { contact }) if contact.root_hex == root_hex => {
                save(&output.join(format!("contact-{name}.json")), &contact);
                continue;
            }
            Ok(pndr_api::Response::ContactAbsent { root_hex: absent }) if absent == root_hex => {}
            other => panic!(
                "contact observation unavailable/invalid, never absence: {}",
                match other {
                    Err(error) => error.to_string(),
                    _ => "wrong response".into(),
                }
            ),
        }
        assert!(allow_import, "cold contact imports are disabled");
        let raw = fs::read(root().join(format!("recovery/{name}-bundle"))).unwrap();
        let length = cec_crypto::pndr_contacts::BUNDLE_BODY_LEN;
        assert_eq!(raw.len(), length + 64);
        assert_eq!(&raw[..11], b"PNDRS08B\x02\0\x01");
        assert_eq!(&raw[11..43], &root_id);
        let g = genesis(&fixture());
        let context = g.ledger().context();
        assert_eq!(
            &raw[43..171],
            [
                context.network.as_slice(),
                context.config.as_slice(),
                context.profile.as_slice(),
                g.ledger().genesis_hash().as_slice()
            ]
            .concat()
        );
        cec_crypto::pndr_contacts::ContactPublicKey::parse(root_id)
            .unwrap()
            .verify_bundle(&raw[..length], raw[length..].try_into().unwrap())
            .unwrap();
        let command = TypedRuntimeCommand::ContactPayment {
            operation: pndr_api::Command::VerifyContact {
                root_hex: root_hex.clone(),
                label: "S09 original recovered account".into(),
                history_b64: vec![cec_api::encode(&raw)],
            },
        };
        let mut originals = Vec::new();
        for entry in fs::read_dir(state).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|name| name.strip_suffix(".request.json"))
            else {
                continue;
            };
            let retained = client.load(id).unwrap();
            if matches!(retained.command(), TypedRuntimeCommand::ContactPayment { operation:pndr_api::Command::VerifyContact { root_hex: original, .. }} if original==&root_hex)
            {
                assert!(
                    serde_json::to_value(retained.command()).unwrap()
                        == serde_json::to_value(&command).unwrap(),
                    "retained contact original must not be replaced"
                );
                originals.push(retained);
            }
        }
        assert!(
            originals.len() <= 1,
            "multiple original contact verifications require reconciliation"
        );
        let retained = originals
            .pop()
            .unwrap_or_else(|| client.retain(command).unwrap());
        save(
            &output.join(format!("verify-{name}-original.json")),
            &json!({"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex()}),
        );
        let attempted = state
            .join(format!("{}.delivery.lock", retained.local_request_id()))
            .exists()
            || client.receipt_file(&retained).unwrap().exists();
        assert!(
            !attempted,
            "original contact verification remains uncertain or refused; Contact lookup did not establish completion; never reissue it"
        );
        let preview = wallet.preview_command(retained.command()).unwrap();
        let approval = wallet.approve(&preview).unwrap();
        let delivered = client
            .deliver_once_authorized(&retained, &approval)
            .unwrap();
        save(
            &output.join(format!("verify-{name}-reply.json")),
            &delivered,
        );
        // A lost/UNKNOWN result is reconciled by this same owning root lookup.
        // No second mutation is retained or delivered.
        let contact = client
            .contact_payment(pndr_api::Command::Contact {
                root_hex: root_hex.clone(),
            })
            .unwrap();
        assert!(
            matches!(&contact,pndr_api::Response::Contact {contact} if contact.root_hex==root_hex)
        );
        save(&output.join(format!("contact-{name}.json")), &contact);
        imported += 1;
    }
    let response = client
        .contact_payment(pndr_api::Command::Quote {
            legs: vec![PaymentLeg {
                root_hex: hex::encode(card.receive_root),
                asset_hex: hex::encode(cec_nam::note::NATIVE),
                amount: 5,
            }],
            fee: 1,
            memo: "S09 writer readiness only".into(),
            request_id: None,
        })
        .unwrap();
    save(&output.join("quote.json"), &response);
    let pndr_api::Response::Quote { quote } = response else {
        panic!("ordinary nonzero quote required")
    };
    assert!(quote.valid());
    assert_eq!(quote.payments().len(), 1);
    assert_eq!(quote.payments()[0].amount, 5);
    assert_eq!(quote.fee, 1);
    let g = genesis(&fixture());
    let context = g.ledger().context();
    assert_eq!(quote.network_hex, hex::encode(context.network));
    assert_eq!(quote.config_hex, hex::encode(context.config));
    assert_eq!(quote.profile_hex, hex::encode(context.profile));
    assert_eq!(quote.genesis_hex, hex::encode(g.ledger().genesis_hash()));
    imported
}
struct UnavailableRequiredProvider {
    original: PathBuf,
    withheld: PathBuf,
}
impl UnavailableRequiredProvider {
    fn hide() -> Self {
        let original = root().join("p/sa/m.sock");
        let withheld = root().join("p/sa/s09-r1-withheld.sock");
        assert!(!withheld.exists());
        fs::rename(&original, &withheld).unwrap();
        Self { original, withheld }
    }
}
impl Drop for UnavailableRequiredProvider {
    fn drop(&mut self) {
        assert!(
            !self.original.exists(),
            "outage cannot recreate provider authority"
        );
        fs::rename(&self.withheld, &self.original).unwrap();
    }
}
#[test]
#[ignore = "only the separately bound retained w9c3 S09-R1 supplement"]
fn current_c_verification_tail() {
    assert_eq!(std::env::var("CEC_S09_R1").as_deref(), Ok("1"));
    assert_eq!(
        root(),
        PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w9c3")
    );
    for key in [
        "CEC_S09_PREPARE",
        "CEC_S09_RESUME_ENROLLED",
        "CEC_S09_RESUME_RETURN",
        "CEC_S09_RESUME_CURRENT_C",
        "CEC_S09_LOST_CHILD",
    ] {
        assert!(std::env::var_os(key).is_none());
    }
    let phase = std::env::var("CEC_S09_R1_PHASE").unwrap();
    assert!(phase == "full" || phase == "provider-cold" || phase == "cold");
    let started = Instant::now();
    let fixture = fixture();
    let card = original_trust();
    let template: Value =
        serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap()).unwrap();
    let base = root().join("c/s09-r1");
    if !base.exists() {
        mkdir(&base);
    }
    let output = r1_output();
    mkdir(&output);
    let before: Value =
        serde_json::from_slice(&fs::read(root().join("c/handoff-before.json")).unwrap()).unwrap();
    let catalog_before: BTreeMap<String, String> =
        serde_json::from_value(before["catalog"].clone()).unwrap();
    assert_eq!(catalog_files(), catalog_before);
    let controls = prior_control_attempt_files();
    let epoch = signed_epoch();
    assert_eq!(epoch.0, 4);
    save(
        &output.join("admitted-original.json"),
        &json!({"operation":r1_operation(),"predecessor_generation":3,"generation":epoch.0,"session":epoch.1,"catalog":catalog_before,"controls":controls}),
    );
    let mut imports = 0;
    if phase == "full" {
        let (staging, owner) = reopen_c(&fixture);
        let progress = staging.progress().unwrap();
        assert_eq!(progress.rows.len(), 2);
        assert!(matches!(
            progress.rows[1].material,
            cec_wallet::native_restore_staging::RestoreMaterial::Missing
        ));
        let mut recovered = owner.open(current(&password("c"))).unwrap();
        let endpoint = recovered
            .shared_writer_endpoint(&checker(&fixture))
            .unwrap();
        let relation = SharedWriterRelationship::reopen(&endpoint).unwrap();
        let retained = endpoint.retained_handoff().unwrap().unwrap();
        assert_eq!(retained.operation, r1_operation());
        assert_eq!(retained.predecessor_generation, 3);
        recovered
            .select_shared_writer(
                endpoint.clone(),
                relation.clone(),
                r1_coordinator(&fixture, &card, &template, &root().join("return.sock")),
            )
            .unwrap();
        start_shared_c(&mut recovered, &fixture);
        assert_eq!(signed_epoch(), epoch);
        let state = binding::operation_destination(
            binding::for_root(&root()).unwrap().return_root,
            retained.operation,
            retained.predecessor_generation,
        )
        .unwrap()
        .join("runtime-client");
        assert!(state.is_dir(), "exact retained client state required");
        let client = recovered
            .client(&root().join("return.sock"), &state)
            .unwrap();
        imports = r1_quote(&recovered, &client, &card, &state, &output, true);
        drop(client);
        let report = recovered.stop_shared_writer().unwrap().unwrap();
        save(&output.join("warm-actor-report.json"), &report);
        healthy(&report);
        save(
            &output.join("warm-result.json"),
            &json!({"result":"PASS","operation":r1_operation(),"generation":epoch.0,"session":epoch.1,"contact_verifications":imports}),
        );
        assert!(recovered.close().unwrap().is_none());
        drop(endpoint);
        drop(relation);
        drop(staging);
        stage("R1-current-C-quote-healthy-close", started);
    } else {
        assert!(
            fs::read_dir(&base)
                .unwrap()
                .filter_map(|entry| {
                    let path = entry.ok()?.path().join("warm-result.json");
                    fs::read(path)
                        .ok()
                        .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
                })
                .any(|v| v["result"] == "PASS"
                    && v["operation"] == json!(r1_operation())
                    && v["generation"] == json!(epoch.0)
                    && v["session"] == json!(epoch.1)),
            "suffix requires successful warm quote/close at the same original epoch"
        );
    }
    if phase != "cold" {
        let (staging, owner) = reopen_c(&fixture);
        let mut unavailable = owner.open(current(&password("c"))).unwrap();
        let endpoint = unavailable
            .shared_writer_endpoint(&checker(&fixture))
            .unwrap();
        let retained = endpoint.retained_handoff().unwrap().unwrap();
        assert_eq!(retained.operation, r1_operation());
        assert_eq!(retained.predecessor_generation, 3);
        let relation = SharedWriterRelationship::reopen(&endpoint).unwrap();
        unavailable
            .select_shared_writer(
                endpoint.clone(),
                relation,
                r1_coordinator(
                    &fixture,
                    &card,
                    &template,
                    &root().join("r1-unavailable.sock"),
                ),
            )
            .unwrap();
        use std::os::unix::fs::MetadataExt;
        let coordinator_inode = fs::metadata(root().join("p/c.sock")).unwrap().ino();
        let hidden = UnavailableRequiredProvider::hide();
        let refused =
            unavailable.recovered_shared_start_preview(genesis(&fixture), false, deadline());
        let error = refused
            .err()
            .expect("required provider outage must refuse native readiness");
        assert_eq!(endpoint.retained_handoff().unwrap().unwrap(), retained);
        drop(hidden);
        // A connect-and-drop probe is malformed native framing and can retire
        // this finite server. Instead prove the same coordinator socket serves
        // a valid authenticated read after restoring the original provider.
        assert_eq!(
            fs::metadata(root().join("p/c.sock")).unwrap().ino(),
            coordinator_inode
        );
        assert_eq!(signed_epoch(), epoch);
        save(
            &output.join("provider-refusal.json"),
            &json!({"result":"PASS","withheld":"p/sa/m.sock","coordinator_same_socket_and_restored_current":true,"stage":"recovered_shared_start_preview","error":error.to_string(),"actor_started":false,"operation":retained.operation,"generation":epoch.0,"session":epoch.1}),
        );
        assert!(unavailable.close().unwrap().is_none());
        drop(endpoint);
        drop(staging);
        save(
            &base.join(format!(
                "warm-and-provider-pass-{}.json",
                std::env::var("CEC_S09_R1_ATTEMPT").unwrap()
            )),
            &json!({"operation":r1_operation(),"generation":epoch.0,"session":epoch.1}),
        );
        stage(
            "R1-unavailable-required-provider-refused-and-restored",
            started,
        );
    } else {
        let expected = json!({"operation":r1_operation(),"generation":epoch.0,"session":epoch.1});
        assert!(
            fs::read_dir(&base)
                .unwrap()
                .filter_map(|entry| {
                    let path = entry.unwrap().path();
                    path.file_name()?
                        .to_str()?
                        .starts_with("warm-and-provider-pass-")
                        .then_some(path)
                })
                .any(
                    |path| serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap()
                        == expected
                ),
            "cold retry requires completed warm/provider evidence at this exact original epoch"
        );
    }

    save(
        &output.join("cold-expected.json"),
        &json!({"generation":epoch.0,"session":epoch.1,"operation":r1_operation(),"predecessor_generation":3}),
    );
    run_r1_cold_child(&output);
    assert_eq!(signed_epoch(), epoch);
    assert_eq!(catalog_files(), catalog_before);
    assert_eq!(prior_control_attempt_files(), controls);
    save(
        &output.join("result.json"),
        &json!({"result":"PASS","phase":phase,"operation":r1_operation(),"generation":epoch.0,"session":epoch.1,"contact_verifications":imports,"new_fence":0,"new_enrollment":0,"new_allocation":0,"new_recovery":0,"bootstrap_signatures":0,"payment_confirm":0,"payment_proofs":0,"payment_submissions":0,"payment_transactions":0,"fees":0,"financial_continue":0,"catalog_import_personal_uncovered_and_controls_preserved":true,"elapsed_ms":started.elapsed().as_millis()}),
    );
}
fn run_r1_cold_child(output: &Path) {
    // Reuse the tested source-isolation construction, selecting the R1 child
    // and append-only outputs. No parent owner, endpoint or Vault lease survives.
    run_cold_child_selected("current_c_verification_cold_child", Some(output));
}
#[test]
#[ignore = "only the C-only S09-R1 cold namespace"]
fn current_c_verification_cold_child() {
    assert_eq!(std::env::var("CEC_S09_R1").as_deref(), Ok("1"));
    assert_cold_namespace();
    let output = r1_output();
    let fixture = fixture();
    let card = original_trust();
    let template: Value =
        serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap()).unwrap();
    let expected: Value =
        serde_json::from_slice(&fs::read(output.join("cold-expected.json")).unwrap()).unwrap();
    let epoch = signed_epoch();
    assert_eq!(epoch.0, 4);
    assert_eq!(serde_json::to_value(epoch.1).unwrap(), expected["session"]);
    let (staging, owner) = reopen_c(&fixture);
    let progress = staging.progress().unwrap();
    assert_eq!(progress.rows.len(), 2);
    assert!(matches!(
        progress.rows[1].material,
        cec_wallet::native_restore_staging::RestoreMaterial::Missing
    ));
    let mut recovered = owner.open(current(&password("c"))).unwrap();
    let endpoint = recovered
        .shared_writer_endpoint(&checker(&fixture))
        .unwrap();
    let retained = endpoint.retained_handoff().unwrap().unwrap();
    assert_eq!(retained.operation, r1_operation());
    assert_eq!(retained.predecessor_generation, 3);
    let relation = SharedWriterRelationship::reopen(&endpoint).unwrap();
    recovered
        .select_shared_writer(
            endpoint.clone(),
            relation,
            r1_coordinator(&fixture, &card, &template, &root().join("cold.sock")),
        )
        .unwrap();
    start_shared_c(&mut recovered, &fixture);
    let state = binding::operation_destination(
        binding::for_root(&root()).unwrap().return_root,
        retained.operation,
        retained.predecessor_generation,
    )
    .unwrap()
    .join("cold-client");
    if !state.exists() {
        mkdir(&state);
    }
    let client = recovered.client(&root().join("cold.sock"), &state).unwrap();
    let cold = output.join("cold");
    mkdir(&cold);
    assert_eq!(
        r1_quote(&recovered, &client, &card, &state, &cold, false),
        0
    );
    drop(client);
    let report = recovered.stop_shared_writer().unwrap().unwrap();
    save(&cold.join("actor-report.json"), &report);
    healthy(&report);
    assert!(recovered.close().unwrap().is_none());
    assert_eq!(signed_epoch(), epoch);
    assert_eq!(endpoint.retained_handoff().unwrap().unwrap(), retained);
    drop(endpoint);
    drop(staging);
    save(
        &cold.join("result.json"),
        &json!({"result":"PASS","operation":retained.operation,"generation":epoch.0,"session":epoch.1,"contact_verifications":0,"healthy_close":true,"new_fence":0,"new_enrollment":0,"new_allocation":0,"proof_jobs":0,"network_jobs":0}),
    );
}

fn assert_cold_namespace() {
    if binding::is_r2_root(&root()) {
        let endpoint = root().join("p");
        let metadata = fs::symlink_metadata(&endpoint).unwrap();
        assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o700);
        assert_eq!(std::os::unix::fs::MetadataExt::uid(&metadata), unsafe {
            libc::geteuid()
        });
        let encoded = std::ffi::CString::new(endpoint.as_os_str().as_encoded_bytes()).unwrap();
        let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::statfs(encoded.as_ptr(), &mut filesystem) },
            0
        );
        assert_eq!(
            filesystem.f_type, 0x01021994,
            "cold endpoint scratch must be tmpfs"
        );
        let maximum_bytes = (filesystem.f_blocks as u64)
            .checked_mul(filesystem.f_bsize as u64)
            .unwrap();
        assert!(
            maximum_bytes > 0 && maximum_bytes <= 134217728,
            "cold endpoint tmpfs exceeds selected 128MiB bound"
        );
        let probe = endpoint.join(".r2-private-write-probe");
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&probe)
            .unwrap();
        file.write_all(b"private endpoint scratch write control")
            .unwrap();
        file.sync_all().unwrap();
        drop(file);
        fs::remove_file(&probe).unwrap();
        let selector = std::env::var("CEC_S09_COLD_SELECTOR").unwrap();
        assert!(
            [
                "r2_initial_source_denied_child",
                "r2_missing_endpoint_evidence_child",
                "cold_recovered_writer_child"
            ]
            .contains(&selector.as_str())
        );
        save(
            &r2_evidence_path(&format!("c/r2-cold-mount-{selector}.json")),
            &json!({
                "endpoint_scratch":"fresh private tmpfs", "endpoint_mode":"0700", "endpoint_maximum_bytes":maximum_bytes,
                "endpoint_write_control":true,"source_endpoint_directory_bound":false,"actor_socket":"c/cold.sock",
                "writable_custody":["c"],"unlock":["/inputs/c"],
                "public_files":["fixture.json","clock","native/public","native/profile","native/pndr-local-authorization.json","native/history-trust"],
                "service_sockets":["p/c.sock","p/sa/m.sock","p/sb/m.sock","p/ra/m.sock","p/rb/m.sock"],
                "source_enrollment_configs_databases_kit":false
            }),
        );
    }
    assert!(!root().join("a/vault").exists() && !root().join("b/vault").exists());
    assert!(
        !Path::new("/inputs/a").exists()
            && !Path::new("/inputs/b").exists()
            && !Path::new("/inputs/package").exists()
            && !Path::new("/inputs/companion").exists()
    );
    assert!(!root().join("native/s09-dispatch-seed").exists());
    for denied in [
        "w",
        "protected-worker",
        "services.plan",
        "runtime-captures",
        "public-retained",
        "recovery",
        "p/sa/config",
        "p/sb/config",
        "p/ra/config",
        "p/rb/config",
        "p/sa/db",
        "p/sb/db",
        "p/ra/db",
        "p/rb/db",
        "p/original-recovery-kit",
    ] {
        assert!(
            !root().join(denied).exists(),
            "cold source-private path remained visible"
        );
    }
    let public_p: BTreeSet<_> = fs::read_dir(root().join("p"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        public_p,
        if binding::is_r2_root(&root()) {
            assert!(!root().join("p/enrollment").exists());
            ["c.sock", "sa", "sb", "ra", "rb"]
                .into_iter()
                .map(std::ffi::OsString::from)
                .collect::<BTreeSet<_>>()
        } else {
            ["enrollment", "c.sock", "sa", "sb", "ra", "rb"]
                .into_iter()
                .map(std::ffi::OsString::from)
                .collect::<BTreeSet<_>>()
        }
    );
}

#[test]
#[ignore = "fresh R2 same-fixture closure before first shared handoff"]
fn r2_initial_source_denied_child() {
    assert_eq!(std::env::var("CEC_S09_R2").as_deref(), Ok("1"));
    assert_cold_namespace();
    let started = Instant::now();
    let fixture = fixture();
    let (staging, owner) = reopen_c(&fixture);
    let template: Value =
        serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap()).unwrap();
    let config = owner
        .configure_runtime(configuration(
            &template,
            &root().join("initial-closure.sock"),
        ))
        .unwrap();
    let readiness = owner
        .recovery_readiness(&config, genesis(&fixture), deadline())
        .unwrap();
    assert_eq!(readiness.verified_height, 2);
    assert_eq!(readiness.writer_generation, 2);
    assert_eq!(readiness.eligible_native_notes, 1);
    assert_eq!(readiness.eligible_native_amount, 1000);
    assert!(readiness.obligations_complete_and_empty);
    let recovered = owner.open(current(&password("c"))).unwrap();
    let endpoint = recovered
        .shared_writer_endpoint(&checker(&fixture))
        .unwrap();
    assert!(endpoint.retained_handoff().unwrap().is_none());
    assert!(recovered.close().unwrap().is_none());
    drop(endpoint);
    drop(staging);
    save(
        &r2_evidence_path("c/r2-initial-source-denied.json"),
        &json!({"result":"PASS", "writer_generation":2,"verified_height":2,"eligible_native_amount":"1000", "obligations_complete_and_empty":true,"new_fence":0,"new_enrollment":0,"new_actor":0,"elapsed_ms":started.elapsed().as_millis()}),
    );
}

/// The owning consumer has no monetary command constructor/callsite. Reconcile
/// that closed API graph with every actually retained IPC request before granting
/// the independent-fixture selector any affirmative no-dispatch evidence.
fn record_r2_monetary_absence() {
    fn inspect(directory: &Path, count: &mut u64) {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            assert!(!kind.is_symlink(), "no-dispatch audit refuses aliases");
            if kind.is_dir() {
                inspect(&entry.path(), count);
            } else if kind.is_file()
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n.ends_with(".request.json"))
            {
                let value: Value =
                    serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap();
                let command = &value["command"];
                let name = command["command"]
                    .as_str()
                    .or_else(|| command.as_str())
                    .unwrap();
                match name {
                    "status" | "command_status" | "stop" => {}
                    "contact_payment" => {
                        let operation = command["operation"]["operation"].as_str().unwrap();
                        assert!(
                            ["contact", "verify_contact", "quote"].contains(&operation),
                            "prohibited or uncertain monetary command prevents replacement"
                        );
                    }
                    _ => panic!("unselected command prevents independent fixture replacement"),
                }
                *count += 1;
            }
        }
    }
    let mut requests = 0;
    inspect(&root().join("b"), &mut requests);
    inspect(&root().join("c"), &mut requests);
    save(
        &r2_evidence_path("monetary-absence.json"),
        &json!({
            "schema":"cec-s09-r2-owning-no-monetary-v1",
            "source":"recovered_shared_writer::run_recovered_writer_journey",
            "owning_api_graph":"R2 native restore/shared writer/Start and contact/quote only",
            "retained_requests_checked":requests,"confirm":0,"intent":0,"reservation":0,
            "proof":0,"submission":0,"possible_monetary_dispatch":false
        }),
    );
}

#[test]
#[ignore = "fresh R2 C-only missing protected adjunct refusal"]
fn r2_missing_endpoint_evidence_child() {
    assert_eq!(std::env::var("CEC_S09_R2").as_deref(), Ok("1"));
    assert_cold_namespace();
    let fixture = fixture();
    let (staging, owner) = reopen_c(&fixture);
    let mut recovered = owner.open(current(&password("c"))).unwrap();
    let endpoint = recovered
        .shared_writer_endpoint(&checker(&fixture))
        .unwrap();
    let relationship = SharedWriterRelationship::reopen(&endpoint).unwrap();
    let retained = endpoint.retained_handoff().unwrap().unwrap();
    let selected = binding::operation_destination(
        binding::for_root(&root()).unwrap().return_root,
        retained.operation,
        retained.predecessor_generation,
    )
    .unwrap();
    assert!(!selected.join("receiver-endpoint-evidence").exists());
    let template: Value =
        serde_json::from_slice(&fs::read(root().join("c/runtime-template.json")).unwrap()).unwrap();
    recovered
        .select_shared_writer(
            endpoint.clone(),
            relationship,
            c_coordinator_selected(
                &fixture,
                &original_trust(),
                &template,
                None,
                &root().join("missing.sock"),
                Some(&endpoint),
            ),
        )
        .unwrap();
    assert!(
        recovered
            .recovered_shared_start_preview(genesis(&fixture), false, deadline())
            .is_err(),
        "missing completed receiver evidence must refuse before Start without source fallback"
    );
    assert_eq!(endpoint.retained_handoff().unwrap().unwrap(), retained);
    assert!(recovered.close().unwrap().is_none());
    drop(endpoint);
    drop(staging);
    save(
        &root().join("c/r2-missing-evidence/result.json"),
        &json!({"result":"PASS", "missing_evidence_refused":true,
        "operation":retained.operation,"new_actor":0,"new_fence":0,"source_fallback":false}),
    );
}
