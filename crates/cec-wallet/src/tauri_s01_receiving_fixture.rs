//! Isolated nonmonetary receiver setup for the Tauri S01 webview journey.
//! Reuse the signed stopped history, but enroll an unfunded owner on its
//! disposable mount. Keep the historical accounts and policies untouched.

#[path = "tauri_s04_fixed_request_draft_fixture.rs"]
mod fixed_request;

use crate::{
    Id,
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_share::encode_complete_receiving,
    pndr_owner_setup::{self as setup, CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    pndr_send_protection::EnrolledContactReferences,
    protected_setup::{Credential, ProtectedSetup, Protection},
    receiving_package::ReceivingPackage,
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis};
use cec_crypto::{
    pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer, ContactPublicKey, OwnerRecoveryMaterial},
    pndr_nd1::{Context, Purpose},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const SLOT: [u8; 16] = [0x33; 16];
const BUNDLE_SIZE: usize = BUNDLE_BODY_LEN + 64;
const SELECTION_SHA: &str = "d05316994b3b94c97aab9a0d25fd6982e580d6601a1763eb95165692f8e4a18e";
const PERMIT_SHA: &str = "045ea25ab9091fbe6d8ff7c18500076c3d4da0f74f86c51ed66946e47a5dc63e";
const ENGINE_SHA: &str = "9ae3687f02c891f24c5e7a4d2b14931280e14246383cd4b52d4ae7b596ed448c";
const OBSERVER_SHA: &str = "436e1c95bd48f85b4984358bae3a5d59d363c1e8736d29d625dc6ffeabb87a71";

#[derive(Deserialize)]
struct Selection {
    fixture: PathBuf,
    workers: Workers,
}
#[derive(Deserialize)]
struct Workers {
    archive: Archive,
}
#[derive(Deserialize)]
struct Archive {
    path: PathBuf,
    sha256_hex: String,
}
#[derive(Deserialize)]
struct Permit {
    config_hash_hex: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    vault: Id,
    allocation: Id,
    namespace: Id,
    command_id: [u8; 16],
    backend: cec_wallet_catalog::BackendReference,
}

fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn random() -> Id {
    random_package_id().unwrap()
}

fn checked_bytes(path: &Path, expected: &str) -> Vec<u8> {
    assert_eq!(path.canonicalize().unwrap(), path);
    let bytes = fs::read(path).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&bytes)), expected);
    bytes
}

fn decode_id(hex_id: &str) -> Id {
    hex::decode(hex_id).unwrap().try_into().unwrap()
}

fn private_file(path: &Path, max: usize) -> Vec<u8> {
    crate::secret_store::read_private(path, max).unwrap()
}

fn write_once(path: &Path, bytes: &[u8]) {
    if path.symlink_metadata().is_ok() {
        assert!(
            private_file(path, bytes.len()) == bytes,
            "exact fixture file changed"
        );
        return;
    }
    crate::secret_store::write_new_sync(path, bytes).unwrap();
}

fn with_stopped_fixture(visit: impl FnOnce(&Path, &Path, &SetupEnvironment<'_>)) {
    let interfaces = fs::read_to_string("/proc/net/dev").unwrap();
    assert_eq!(
        interfaces
            .lines()
            .skip(2)
            .filter_map(|line| line.split_once(':'))
            .map(|(name, _)| name.trim())
            .collect::<Vec<_>>(),
        ["lo"],
        "requires isolated network namespace"
    );
    let stage = PathBuf::from(std::env::var_os("CEC_TAURI_S01_STAGE").unwrap());
    setup::private_directory(&stage).unwrap();
    let copy = stage.join("custody-copy");
    setup::private_directory(&copy).unwrap();
    let root = Path::new(cec_core::pndr_dpos_s06_binding::REPEAT_R3_ROOT);
    let selection: Selection =
        serde_json::from_slice(&checked_bytes(&copy.join("selection.json"), SELECTION_SHA))
            .unwrap();
    assert_eq!(selection.fixture, root);
    let (a, b) = (
        copy.symlink_metadata().unwrap(),
        root.symlink_metadata().unwrap(),
    );
    assert_eq!(
        (a.dev(), a.ino()),
        (b.dev(), b.ino()),
        "requires mounted disposable copy"
    );
    assert_ne!(copy, root);
    assert!(!root.join("native/native-signing-guards").exists());
    crate::protected_worker::require_tmpfs(Path::new("/dev/shm")).unwrap();

    let native = root.join("native");
    let helper = native.join("bin/cec-engine-observer");
    checked_bytes(&helper, OBSERVER_SHA);
    let engine = native.join("engine-genesis.json");
    let raw = checked_bytes(&native.join("pndr-local-authorization.json"), PERMIT_SHA);
    let permit: Permit = serde_json::from_slice(&raw).unwrap();
    let profile = NamProfileFiles::load(&native.join("profile")).unwrap();
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_s06_local(
            &helper,
            &engine,
            decode_id(ENGINE_SHA),
            decode_id(&permit.config_hash_hex),
            profile.artifacts(),
            profile.trust(),
            &raw,
        )
        .unwrap(),
    );
    let archive = selection.workers.archive;
    checked_bytes(&archive.path, &archive.sha256_hex);
    let history = root.join("history");
    let env = SetupEnvironment {
        genesis,
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &history,
        original_height: 10,
        archive_worker: ArchiveWorkerPin {
            path: archive.path,
            sha256: decode_id(&archive.sha256_hex),
        },
    };
    visit(&stage, root, &env);
}

#[test]
#[ignore = "Tauri S01 disposable receiver setup inside the prepare-fixture namespace"]
fn prepare_receiving_account() {
    assert!(std::process::id() <= 2, "requires isolated PID namespace");
    with_stopped_fixture(enroll_receiver);
}

fn enroll_receiver(stage: &Path, root: &Path, env: &SetupEnvironment<'_>) {
    let context = AccountContext::from_setup(env);
    let directory = root.join("custody/r");
    let intent_path = stage.join("receiving-intent.json");
    let intent = if intent_path.symlink_metadata().is_ok() {
        serde_json::from_slice(&private_file(&intent_path, 4096)).unwrap()
    } else {
        assert!(
            !directory.exists(),
            "existing receiver requires its original intent"
        );
        let intent = Intent {
            vault: random(),
            allocation: random(),
            namespace: random(),
            command_id: random()[..16].try_into().unwrap(),
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: random(),
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
        };
        write_once(&intent_path, &serde_json::to_vec(&intent).unwrap());
        intent
    };
    let password = Zeroizing::new(private_file(&stage.join("password"), 256));
    let mut custody = if directory.symlink_metadata().is_ok() {
        ProtectedSetup::open(&directory, intent.vault, credential(&password))
    } else {
        ProtectedSetup::create(
            &directory,
            intent.vault,
            Protection::Password {
                slot: SLOT,
                password: &password,
            },
            intent.allocation,
            intent.namespace,
            "Disposable receiving account",
        )
    }
    .expect("open or create exact fixture custody");
    let request = CreateWallet {
        command_id: intent.command_id,
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let binding = AccountBinding {
        backend: intent.backend,
        context,
    };
    let status = custody
        .initialize(credential(&password), &binding, &request, env)
        .expect("initialize genuine protected fixture from signed stopped history");
    assert_eq!(status.verified_height, 10);
    let account = AccountRoute::authenticate(&custody, &binding).unwrap();
    assert!(account.context() == context);
    let destination = custody.public_owner().unwrap();
    let selected = custody
        .enroll(credential(&password), &binding, &request, env)
        .expect("enroll original archive and delivery custody");
    assert_eq!(selected.public_owner().unwrap(), destination);

    let contact_root = selected.secrets()[128..160].try_into().unwrap();
    let contact = ContactPublicKey::parse(contact_root).unwrap();
    let expected = Context::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let package_path = stage.join("receiving-package");
    let package = if package_path.symlink_metadata().is_ok() {
        private_file(&package_path, BUNDLE_SIZE)
    } else {
        let original = selected.original().unwrap();
        let worker = selected.worker(&env.archive_worker).unwrap();
        let cipher = selected
            .read(&request.directory.join("receive-key.cipher"), 65536)
            .unwrap();
        let backend = request.directory.join("recovery-backend");
        let recovered = worker
            .recover_delivery_key(&original, &backend, &cipher, &request.directory)
            .unwrap();
        let recovery = worker
            .recovery_public_key(&original, &backend, &request.directory)
            .unwrap();
        let issuer = ContactIssuer::import_owner_recovery(
            OwnerRecoveryMaterial::from_owner_recovery_bytes(
                selected.secrets()[96..128].try_into().unwrap(),
            ),
            contact,
        )
        .unwrap();
        let time = now();
        // Unserved test policy references make no claim of provider enrollment,
        // retained protection or live availability. Actual keys and destination
        // come from this original enrollment. Retain the exact first signature.
        let bytes = setup::receiving_bundle(
            &original,
            &selected.secrets()[..32],
            &issuer,
            1,
            recovered.delivery_public(),
            &recovery,
            Sha256::digest(&cipher).into(),
            EnrolledContactReferences {
                directory: random(),
                arrangement: random(),
                policy: random(),
            },
            time.saturating_sub(1),
            time + 86_400,
        )
        .unwrap();
        write_once(&package_path, &bytes);
        bytes
    };
    let checked = ReceivingPackage::verify(&package, contact, &expected, destination, now())
        .expect("verify original against independent selected account and current time");
    {
        let _lease = selected.setup_lease().unwrap();
        selected
            .retain(
                &request.directory.join("receive-bundle"),
                checked.export(),
                BUNDLE_SIZE,
            )
            .unwrap();
    }
    let observation = selected.receiving_observation().unwrap();
    assert_eq!(
        observation.setup_state,
        SetupState::AwaitingServiceProtection
    );
    assert!(!observation.protection_retained);
    assert_eq!(
        (observation.root, observation.destination),
        (contact_root, destination)
    );
    assert_eq!(
        observation.bundle.as_ref().unwrap().as_slice(),
        checked.export()
    );
    // Enroll the ordinary installation-local selection before the application
    // captures CURRENT. First initialization advances the encrypted vault.
    drop((observation, selected, account));
    let network_id = [0x33; 32];
    drop(
        NativeNetwork::open(
            &mut custody,
            credential(&password),
            NetworkConfiguration::new(
                vec![InstalledNetwork {
                    id: network_id,
                    label: "Disposable signed CEC fixture".into(),
                    context,
                    kind: NetworkKind::Testnet,
                    enabled: true,
                    release_qualified: true,
                }],
                ReleaseDefault::PublicTestnet {
                    testnet: network_id,
                },
            )
            .unwrap(),
        )
        .unwrap(),
    );
    let share = encode_complete_receiving(checked.export()).unwrap();
    write_once(&stage.join("receiving-share"), &share);
    write_once(
        &stage.join("receiving-evidence.json"),
        &serde_json::to_vec_pretty(&json!({
            "contactRoot": hex::encode(contact_root),
            "destination": hex::encode(destination),
            "network": hex::encode(context.network),
            "configuration": hex::encode(context.configuration),
            "profile": hex::encode(context.profile),
            "genesis": hex::encode(context.genesis),
            "bundleId": hex::encode(checked.bundle_id()),
            "generation": checked.generation().to_string(),
            "deliveryGeneration": checked.delivery_generation().to_string(),
            "issuedAt": checked.issued_at().to_string(),
            "validUntil": checked.valid_until().to_string(),
            "packageSha256": hex::encode(Sha256::digest(checked.export())),
            "shareSha256": hex::encode(Sha256::digest(&share))
        }))
        .unwrap(),
    );
    write_once(
        &root.join("owner-r.json"),
        &serde_json::to_vec(&json!({
            "vault": intent.vault, "command_id": intent.command_id, "backend": binding.backend
        }))
        .unwrap(),
    );
}

#[derive(Deserialize)]
struct ExistingOwner {
    vault: Id,
    command_id: [u8; 16],
    backend: cec_wallet_catalog::BackendReference,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExpectedRecipient {
    contact_root: String,
    destination: String,
    delivery_generation: String,
}

const DRAFT_FAULT_PHASE: &str = "CEC_TAURI_S01_DRAFT_FAULT_PHASE";

#[test]
#[ignore = "requires an owned sandbox copy, genuine signed recipient, and distinct processes"]
fn cold_recovery_of_admitted_drafts() {
    if let Some(phase) = std::env::var_os(DRAFT_FAULT_PHASE) {
        return with_stopped_fixture(|stage, root, env| {
            draft_fault_child(stage, root, env, phase.to_str().unwrap());
        });
    }
    assert!(std::process::id() <= 2, "requires isolated PID namespace");
    let app = std::env::current_exe().unwrap();
    for phase in [
        "edit-interruption",
        "edit-recovery",
        "discard-recovery",
        "unrelated",
    ] {
        let status = std::process::Command::new(&app)
            .args([
                "--exact",
                "tauri_s01_receiving_fixture::cold_recovery_of_admitted_drafts",
                "--ignored",
                "--nocapture",
            ])
            .env(DRAFT_FAULT_PHASE, phase)
            .status()
            .unwrap();
        assert!(status.success(), "cold draft phase {phase}");
    }
}

fn draft_fault_child(stage: &Path, root: &Path, env: &SetupEnvironment<'_>, phase: &str) {
    use crate::{
        WalletError,
        native_network::{DraftFormat, ReceivingDraftEdit},
        native_session::NativeWallet,
        native_share::verify_complete_receiving,
        protected_setup::network_store::fail_after_next_candidate,
    };

    let context = AccountContext::from_setup(env);
    let source: ExistingOwner = serde_json::from_slice(&checked_bytes(
        &root.join("owner-q.json"),
        "c9f6e67e6e4e04ec085ed9904a6d00e7cb7940208a1af603757a04f0f4115370",
    ))
    .unwrap();
    let directory = root.join("custody/q");
    let password = Zeroizing::new(private_file(&stage.join("password"), 256));
    let binding = AccountBinding {
        backend: source.backend,
        context,
    };
    let request = CreateWallet {
        command_id: source.command_id,
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let custody = ProtectedSetup::open(&directory, source.vault, credential(&password)).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&directory, source.vault)
        .unwrap()
        .open(credential(&password), &binding, &request, env)
        .unwrap();
    let network_id = [0x33; 32];
    let configuration = NetworkConfiguration::new(
        vec![InstalledNetwork {
            id: network_id,
            label: "Disposable signed CEC fixture".into(),
            context,
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true,
        }],
        ReleaseDefault::PublicTestnet {
            testnet: network_id,
        },
    )
    .unwrap();
    let selected_file = directory.join("network-view-v1");
    let candidate_file = directory.join("network-view-v1-candidate");
    // This fresh opener receives only the authorized source and its selected
    // network. Test sidecars are read later solely as independent assertions.
    let recovered = NativeNetwork::open_saved_recover_draft(
        &directory,
        source.vault,
        credential(&password),
        configuration,
        &wallet,
        &session,
        &account,
        network_id,
    );
    if phase == "unrelated" {
        assert!(matches!(recovered, Err(WalletError::PersistenceUncertain)));
        let before: (u32, Id, Id) =
            serde_json::from_slice(&private_file(&stage.join("unrelated-expected.json"), 4096))
                .unwrap();
        assert_ne!(before.0, std::process::id());
        assert_eq!(
            before.1,
            <Id>::from(Sha256::digest(fs::read(selected_file).unwrap()))
        );
        assert_eq!(
            before.2,
            <Id>::from(Sha256::digest(fs::read(candidate_file).unwrap()))
        );
        return;
    }
    let (mut network, receipt) = recovered.unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let share = private_file(&stage.join("receiving-share"), 32768);
    let recipient: ExpectedRecipient =
        serde_json::from_slice(&private_file(&stage.join("receiving-evidence.json"), 4096))
            .unwrap();
    let delivery_generation = recipient.delivery_generation.parse().unwrap();
    let delivery = Context::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        Purpose::Delivery,
        1,
        delivery_generation,
    )
    .unwrap();
    let proposal = verify_complete_receiving(
        &share,
        ContactPublicKey::parse(decode_id(&recipient.contact_root)).unwrap(),
        &delivery,
        decode_id(&recipient.destination),
        now(),
    )
    .unwrap();
    let edit = |network: &mut NativeNetwork, id, parent, revision, amount| {
        let intake = network
            .begin_share_intake(&wallet, &session, &account)
            .unwrap();
        let prepared = network
            .prepare_receiving_draft_edit(
                &account,
                &proposal,
                ReceivingDraftEdit {
                    id,
                    parent,
                    revision,
                    asset: [0; 32],
                    amount,
                    memo: "Disposable recipient message".into(),
                    private_note: "Disposable installation note".into(),
                },
            )
            .unwrap();
        network.edit_receiving_draft(
            &intake,
            &wallet,
            &session,
            &account,
            &proposal,
            prepared,
            || Ok(()),
        )
    };
    let selected_draft = |network: &NativeNetwork| {
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
    };
    match phase {
        "edit-interruption" => {
            assert!(receipt.is_none());
            assert!(selected_draft(&network).is_none());
            let (id, first, revision) = (random(), random(), random());
            edit(&mut network, id, None, first, 11).unwrap();
            let before = fs::read(&selected_file).unwrap();
            fail_after_next_candidate();
            assert!(matches!(
                edit(&mut network, id, Some(first), revision, 17),
                Err(WalletError::PersistenceUncertain)
            ));
            assert_eq!(fs::read(&selected_file).unwrap(), before);
            assert!(candidate_file.is_file());
            write_once(
                &stage.join("edit-expected.json"),
                &serde_json::to_vec(&(std::process::id(), id, first, revision)).unwrap(),
            );
            std::process::exit(0);
        }
        "edit-recovery" => {
            let (previous_pid, id, first, revision): (u32, Id, Id, Id) =
                serde_json::from_slice(&private_file(&stage.join("edit-expected.json"), 4096))
                    .unwrap();
            assert_ne!(previous_pid, std::process::id());
            let receipt = receipt.expect("recovered pending draft edit");
            assert_eq!(receipt.operation(), revision);
            let draft = selected_draft(&network).unwrap();
            assert_eq!(
                (draft.id, draft.revision, draft.parent),
                (id, revision, Some(first))
            );
            assert_eq!(draft.fields.rows[0].input, share);
            assert_eq!(draft.fields.rows[0].payment.amount, 17);
            assert_eq!(draft.fields.memo, "Disposable recipient message");
            assert_eq!(draft.fields.private_note, "Disposable installation note");
            assert!(matches!(draft.format, DraftFormat::VerifiedReceiving(_)));
            assert!(!candidate_file.exists());
            let successor = random();
            edit(&mut network, id, Some(revision), successor, 21).unwrap();
            let token = network.token().unwrap();
            assert!(
                network
                    .query_draft_mutation(&token, &account, receipt)
                    .unwrap()
            );
            assert_eq!(selected_draft(&network).unwrap().revision, successor);
            let discard = random();
            fail_after_next_candidate();
            assert!(matches!(
                network.discard_draft(&token, &account, id, successor, discard),
                Err(WalletError::PersistenceUncertain)
            ));
            assert!(candidate_file.is_file());
            write_once(
                &stage.join("discard-expected.json"),
                &serde_json::to_vec(&(std::process::id(), discard)).unwrap(),
            );
            std::process::exit(0);
        }
        "discard-recovery" => {
            let (previous_pid, discard): (u32, Id) =
                serde_json::from_slice(&private_file(&stage.join("discard-expected.json"), 4096))
                    .unwrap();
            assert_ne!(previous_pid, std::process::id());
            let receipt = receipt.expect("recovered pending draft discard");
            assert_eq!(receipt.operation(), discard);
            let token = network.token().unwrap();
            assert!(
                network
                    .query_draft_mutation(&token, &account, receipt)
                    .unwrap()
            );
            assert!(selected_draft(&network).is_none());
            assert!(!candidate_file.exists());

            let before = fs::read(&selected_file).unwrap();
            fail_after_next_candidate();
            assert!(matches!(
                network.set_hide_amounts(random(), true),
                Err(WalletError::PersistenceUncertain)
            ));
            assert_eq!(fs::read(&selected_file).unwrap(), before);
            write_once(
                &stage.join("unrelated-expected.json"),
                &serde_json::to_vec(&(
                    std::process::id(),
                    <Id>::from(Sha256::digest(before)),
                    <Id>::from(Sha256::digest(fs::read(candidate_file).unwrap())),
                ))
                .unwrap(),
            );
            std::process::exit(0);
        }
        _ => panic!("unsupported disposable draft fault phase"),
    }
}
