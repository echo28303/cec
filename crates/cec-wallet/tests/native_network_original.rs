//! S11 normal-library retained-original branch. Confirm is NOT_DISPATCHED DATA;
//! no daemon, quote RPC, proof, signature, submission or financial UNKNOWN exists.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_session::NativeWallet,
    pndr_api::{Command as PaymentCommand, PaymentLeg, Quote, QuoteLeg, ServiceAllowance},
    protected_setup::{Credential, ProtectedSetup, Protection},
    runtime_client::RuntimeClient,
    runtime_ipc::{self, RuntimeRequest, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
};
type Id = [u8; 32];
const SLOT: [u8; 16] = [71; 16];
const PASSWORD: &[u8] = b"S11 fresh password protected local custody";
fn current() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
}
fn random() -> Id {
    random_package_id().unwrap()
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn binding(tag: u8) -> AccountBinding {
    let context = AccountContext {
        network: [tag; 32],
        configuration: [tag + 1; 32],
        profile: [tag + 2; 32],
        genesis: [tag + 3; 32],
    };
    AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: [tag + 4; 32],
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    }
}
fn configuration() -> NetworkConfiguration {
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: [1; 32],
                label: "S11 local A".into(),
                context: binding(10).context,
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: [2; 32],
                label: "S11 local B".into(),
                context: binding(20).context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::Production { mainnet: [1; 32] },
    )
    .unwrap()
}
fn confirmation() -> TypedRuntimeCommand {
    let context = binding(10).context;
    // Offline quote DATA using the maintained Quote and RuntimeRequest validators.
    // These fields claim neither a backend quote response nor settlement.
    let quote = Quote {
        admission: None,
        quote_id: "22".repeat(32),
        legs: vec![QuoteLeg {
            payment: PaymentLeg {
                root_hex: "11".repeat(32),
                asset_hex: "aa".repeat(32),
                amount: 7,
            },
            bundle_id_hex: "33".repeat(32),
            policy_commitment_hex: "44".repeat(32),
            bundle_generation: 1,
        }],
        reviewed_changes: None,
        sender_bundle_id_hex: "33".repeat(32),
        sender_policy_commitment_hex: "44".repeat(32),
        sender_bundle_generation: 1,
        network_hex: hex::encode(context.network),
        config_hex: hex::encode(context.configuration),
        profile_hex: hex::encode(context.profile),
        genesis_hex: hex::encode(context.genesis),
        fee: 1,
        memo: "S11_NOT_DISPATCHED_PRIVATE_CANARY".into(),
        request_id: None,
        valid_until: 100,
        service_allowance: ServiceAllowance::Covered,
    };
    assert!(quote.valid());
    let command = TypedRuntimeCommand::ContactPayment {
        operation: PaymentCommand::Confirm {
            command_id: "55".repeat(16),
            quote,
        },
    };
    let bytes = serde_json::to_vec(&RuntimeRequest {
        schema: runtime_ipc::SCHEMA.into(),
        command: command.clone(),
    })
    .unwrap();
    runtime_ipc::decode_request(&bytes).unwrap();
    command
}
fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
#[derive(Serialize, Deserialize)]
struct Expected {
    vault: Id,
    id: String,
    request: Id,
    adjunct: Id,
    canonical: Id,
}
fn save(path: &Path, value: &Expected) {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(&serde_json::to_vec(value).unwrap()).unwrap();
    file.sync_all().unwrap();
}
fn assert_original_files(root: &Path, expected: &Expected) {
    let state = root.join("custody/original-A");
    let request = fs::read(state.join(format!("{}.request.json", expected.id))).unwrap();
    let adjunct = fs::read(state.join(format!("{}.route.json", expected.id))).unwrap();
    assert_eq!(digest(&request), expected.request);
    assert_eq!(digest(&adjunct), expected.adjunct);
    assert!(!state.join(format!("{}.receipt.json", expected.id)).exists());
    assert!(
        !state
            .join(format!("{}.delivery.lock", expected.id))
            .exists()
    );
    for bytes in [&request, &adjunct] {
        assert!(serde_json::from_slice::<serde_json::Value>(bytes).is_err());
        assert!(
            !bytes
                .windows(b"S11_NOT_DISPATCHED_PRIVATE_CANARY".len())
                .any(|x| x == b"S11_NOT_DISPATCHED_PRIVATE_CANARY")
        );
    }
}
#[test]
fn retained_original_real_selector_and_cold_process() {
    let root = std::env::temp_dir().join(format!(
        "cec-s11-original-{}-{}",
        std::process::id(),
        hex::encode(random())
    ));
    mkdir(&root);
    let directory = root.join("custody");
    let vault = random();
    let mut custody = ProtectedSetup::create(
        &directory,
        vault,
        Protection::Password {
            slot: SLOT,
            password: PASSWORD,
        },
        random(),
        random(),
        "S11 local original",
    )
    .unwrap();
    custody.allocate_initial_catalog(current()).unwrap();
    let mut view = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account_a = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let account_b = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    view.attach_native(&wallet, &session).unwrap();
    view.enable_testnet(random(), true).unwrap();
    let original_token = view.token().unwrap();
    let state = directory.join("original-A");
    mkdir(&state);
    let socket = directory.join("original-A.sock");
    let route = view
        .retain_original(&original_token, &account_a, &socket, &state, confirmation())
        .unwrap();
    let retained = route.load_original().unwrap();
    let expected = Expected {
        vault,
        id: retained.local_request_id().into(),
        request: digest(
            &fs::read(state.join(format!("{}.request.json", retained.local_request_id()))).unwrap(),
        ),
        adjunct: digest(
            &fs::read(state.join(format!("{}.route.json", retained.local_request_id()))).unwrap(),
        ),
        canonical: digest(&serde_json::to_vec(retained.command()).unwrap()),
    };
    assert!(route.context() == binding(10).context);
    assert!(route.account_binding().backend == binding(10).backend);
    // A real controlled owning callback remains pending while selection changes.
    let (release, wait) = mpsc::sync_channel(1);
    let (result, receive) = mpsc::sync_channel(1);
    let delayed = std::thread::spawn(move || {
        wait.recv().unwrap();
        result.send("A-only acquired detail").unwrap();
    });
    view.select(random(), [2; 32]).unwrap();
    assert_eq!(view.cached_view().unwrap().selected, [2; 32]);
    let opened_a = view
        .open_original(&account_a, &socket, &state, &expected.id)
        .unwrap();
    assert!(opened_a.context() == binding(10).context);
    assert_eq!(
        opened_a.load_original().unwrap().request_sha256_hex(),
        route.request_sha256_hex()
    );
    assert!(
        view.open_original(&account_b, &socket, &state, &expected.id)
            .is_err()
    );
    release.send(()).unwrap();
    let detail = receive.recv().unwrap();
    delayed.join().unwrap();
    let mut publications = 0;
    assert!(
        view.publish(&original_token, || {
            publications += 1;
            detail
        })
        .is_err()
    );
    view.select(random(), [1; 32]).unwrap();
    assert!(
        view.publish(&original_token, || {
            publications += 1;
        })
        .is_err()
    );
    assert_eq!(publications, 0);
    // Public wrong-client route boundary refuses before any socket connection.
    let wrong_socket = root.join("wrong.sock");
    let wrong_state = root.join("wrong-state");
    mkdir(&wrong_state);
    let sink = UnixListener::bind(&wrong_socket).unwrap();
    fs::set_permissions(&wrong_socket, fs::Permissions::from_mode(0o600)).unwrap();
    sink.set_nonblocking(true).unwrap();
    let wrong = RuntimeClient::open(&wrong_socket, &wrong_state).unwrap();
    assert!(route.resolve(&wrong).is_err());
    assert!(route.query_with_client(&wrong).is_err());
    assert!(matches!(sink.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    assert!(route.query_original().is_err()); // Data-only route cannot dispatch.
    assert_original_files(&root, &expected);
    view.select(random(), [2; 32]).unwrap();
    save(&root.join("expected.json"), &expected);
    let current_token = view.token().unwrap();
    wallet.lock().unwrap();
    assert!(route.load_original().is_err());
    assert!(opened_a.load_original().is_err());
    assert!(view.publish(&current_token, || ()).is_err());
    drop(wrong);
    drop(sink);
    drop(wallet);
    drop(view);
    drop(account_a);
    drop(account_b);
    drop(route);
    drop(opened_a);
    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("original_cold_process")
        .arg("--nocapture")
        .env("CEC_S11_ORIGINAL_COLD", &root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cold child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_original_files(&root, &expected);
    fs::remove_dir_all(&root).unwrap();
}
#[test]
fn original_cold_process() {
    let Some(root) = std::env::var_os("CEC_S11_ORIGINAL_COLD") else {
        return;
    };
    let root = PathBuf::from(root);
    let expected: Expected =
        serde_json::from_slice(&fs::read(root.join("expected.json")).unwrap()).unwrap();
    let directory = root.join("custody");
    let mut custody = ProtectedSetup::open(&directory, expected.vault, current()).unwrap();
    let mut view = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, expected.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    view.attach_native(&wallet, &session).unwrap();
    assert_eq!(view.cached_view().unwrap().selected, [2; 32]);
    let original = view
        .open_original(
            &account,
            &directory.join("original-A.sock"),
            &directory.join("original-A"),
            &expected.id,
        )
        .unwrap();
    let retained = original.load_original().unwrap();
    assert_eq!(retained.local_request_id(), expected.id);
    assert_eq!(
        digest(&serde_json::to_vec(retained.command()).unwrap()),
        expected.canonical
    );
    assert!(original.context() == binding(10).context);
    assert!(original.query_original().is_err());
    assert_original_files(&root, &expected);
    wallet.lock().unwrap();
    assert!(original.load_original().is_err());
}
