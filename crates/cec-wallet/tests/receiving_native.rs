//! Ordinary dependency consumer. Real protected allocation/cold authentication;
//! the missing operational receiver must refuse, never become a Ready fixture.
#![cfg(all(
    target_os = "linux",
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate"
))]
use cec_wallet::{
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_session::NativeWallet,
    native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
};
type Id = [u8; 32];
const VAULT: Id = [61; 32];
const SLOT: [u8; 16] = [62; 16];
const A: Id = [21; 32];
const B: Id = [22; 32];
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: b"S07 disposable offline custody",
    }
}
fn context(n: u8) -> AccountContext {
    AccountContext {
        network: [n; 32],
        configuration: [2; 32],
        profile: [3; 32],
        genesis: [4; 32],
    }
}
fn binding() -> AccountBinding {
    let c = context(1);
    AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: [23; 32],
            version: 1,
            genesis: c.genesis,
            configuration: c.configuration,
            profile: c.profile,
        },
        context: c,
    }
}
fn configuration() -> NetworkConfiguration {
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: A,
                label: "S07 local A DATA".into(),
                context: context(1),
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: B,
                label: "S07 local B DATA".into(),
                context: context(11),
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::Production { mainnet: A },
    )
    .unwrap()
}
fn put(path: &Path, value: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(value).unwrap();
    f.sync_all().unwrap();
}
fn fresh_root() -> PathBuf {
    let parent =
        PathBuf::from(std::env::var_os("CEC_S07_PRIVATE_ROOT").expect("CEC_S07_PRIVATE_ROOT"));
    assert!(parent.is_absolute());
    assert!(parent.ends_with(".local/w11-w15/s07"));
    let path = parent.join(format!(
        "native-refusal-{}",
        hex::encode(cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap())
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}
#[test]
fn normal_receiving_refuses_uninitialized_owner_and_reauthenticates_cold() {
    let root = fresh_root();
    let directory = root.join("custody");
    let mut setup = NativeSetup::begin(
        &root.join("setup"),
        SetupIntent::create(
            [1; 32],
            VAULT,
            [3; 32],
            [4; 32],
            &directory,
            "S07 disposable original",
            ProtectionChoice::Password { slot: SLOT },
        )
        .unwrap(),
    )
    .unwrap();
    let mut custody = setup
        .create_root(
            Protection::Password {
                slot: SLOT,
                password: b"S07 disposable offline custody",
            },
            credential(),
        )
        .unwrap();
    let receipt = setup.allocate_initial(&mut custody, credential()).unwrap();
    assert_eq!(receipt.command.request_id, [3; 32]);
    let owner = setup.public_owner(&custody).unwrap();
    put(&root.join("expected-owner"), &owner);
    let mut fixed = NativeNetwork::open_read_only(&custody, configuration()).unwrap();
    drop(custody);
    let (fixed_wallet, fixed_session) = NativeWallet::begin_open(&directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    fixed.attach_native(&fixed_wallet, &fixed_session).unwrap();
    let fixed_token = fixed.token().unwrap();
    fixed.publish(&fixed_token, || ()).unwrap();
    let mut custody = ProtectedSetup::open(&directory, VAULT, credential()).unwrap();
    let mut network = NativeNetwork::open(&mut custody, credential(), configuration()).unwrap();
    assert!(fixed.publish(&fixed_token, || ()).is_err());
    assert!(NativeNetwork::open_read_only(&custody, configuration()).is_err());
    drop(fixed);
    fixed_wallet.close().unwrap();
    // Opening the network advances CURRENT; authenticate setup again.
    setup.acquire_custody(&mut custody, credential()).unwrap();
    assert_eq!(setup.public_owner(&custody).unwrap(), owner);
    let account = AccountRoute::authenticate(&custody, &binding()).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(
        wallet
            .acquire_receiving(&session, &network, &account)
            .is_err()
    );
    assert!(
        wallet
            .acquire_receiving_read_only(&session, credential(), &network, &account)
            .is_err()
    );
    // Genuine local A -> B -> A invalidates the captured publication token.
    network.enable_testnet([70; 32], true).unwrap();
    let before = network.token().unwrap();
    network.select([71; 32], B).unwrap();
    assert!(
        wallet
            .acquire_receiving(&session, &network, &account)
            .is_err()
    );
    network.select([72; 32], A).unwrap();
    assert!(network.publish(&before, || ()).is_err());
    assert!(
        wallet
            .acquire_receiving(&session, &network, &account)
            .is_err()
    );
    // An independent normal selector changes A -> B -> A without changing
    // custody CURRENT. The explicit publication gate must detect its revision.
    let held = network.token().unwrap();
    network.publish(&held, || ()).unwrap();
    let (external, external_session) = NativeWallet::begin_open(&directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let mut external_network =
        NativeNetwork::open_saved(&directory, VAULT, credential(), configuration(), None).unwrap();
    external_network
        .attach_native(&external, &external_session)
        .unwrap();
    external_network.select([73; 32], B).unwrap();
    external_network.select([74; 32], A).unwrap();
    assert!(network.publish(&held, || ()).is_err());
    drop(external_network);
    external.close().unwrap();
    // An unrelated authenticated custody/route cannot stand in for this owner.
    let mut foreign = ProtectedSetup::create(
        &root.join("foreign"),
        [81; 32],
        Protection::Password {
            slot: SLOT,
            password: b"S07 disposable offline custody",
        },
        [82; 32],
        [83; 32],
        "S07 foreign original",
    )
    .unwrap();
    foreign.allocate_initial_catalog(credential()).unwrap();
    let foreign_route = AccountRoute::authenticate(&foreign, &binding()).unwrap();
    drop(foreign);
    assert!(
        wallet
            .acquire_receiving(&session, &network, &foreign_route)
            .is_err()
    );
    wallet.lock().unwrap();
    assert!(
        wallet
            .acquire_receiving(&session, &network, &account)
            .is_err()
    );
    wallet.close().unwrap();
    drop(network);
    drop(setup);
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "receiving_uninitialized_cold",
            "--test-threads=1",
        ])
        .env("CEC_S07_NATIVE_COLD_ROOT", &root)
        .output()
        .unwrap();
    assert!(child.status.success(), "cold refusal process failed");
    assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
    // Retain the new original, including failures; no setup reset or allocation retry.
}
#[test]
#[ignore = "invoked only by parent with exact retained original"]
fn receiving_uninitialized_cold() {
    let root = PathBuf::from(std::env::var_os("CEC_S07_NATIVE_COLD_ROOT").expect("cold root"));
    let directory = root.join("custody");
    assert!(
        NativeWallet::begin_open(&directory, VAULT)
            .unwrap()
            .open_methods(Credential::Password {
                slot: SLOT,
                password: b"wrong"
            })
            .is_err()
    );
    let mut custody = ProtectedSetup::open(&directory, VAULT, credential()).unwrap();
    let mut setup = NativeSetup::open(&root.join("setup")).unwrap();
    setup.acquire_custody(&mut custody, credential()).unwrap();
    assert_eq!(
        setup.public_owner(&custody).unwrap().as_slice(),
        fs::read(root.join("expected-owner")).unwrap()
    );
    let account = AccountRoute::authenticate(&custody, &binding()).unwrap();
    drop(custody);
    let mut network =
        NativeNetwork::open_saved(&directory, VAULT, credential(), configuration(), None).unwrap();
    let (wallet, session) = NativeWallet::begin_open(&directory, VAULT)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(
        wallet
            .acquire_receiving(&session, &network, &account)
            .is_err()
    );
    assert!(!directory.join("account/receive-bundle").exists());
    wallet.close().unwrap();
}
