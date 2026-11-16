//! Explicit read-only reuse of the genuine S10 protected receiving original.
//! The external launcher supplies only its RO custody, original credential and
//! public role pins. No service, signing, initialization or monetary profile.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_crypto::{
    pndr_contacts::ContactPublicKey,
    pndr_nd1::{Context, Purpose},
};
use cec_wallet::{
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_receiving::{
        EndpointDependency, OriginalSetup, PolicyValidity, ReceivingView, ServiceAvailability,
    },
    native_session::NativeWallet,
    protected_setup::{Credential, ProtectedSetup},
    receiving_package::ReceivingPackage,
    wallet_accounts::{AccountBinding, AccountContext},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
};
use zeroize::Zeroizing;
type Id = [u8; 32];
const LOGICAL: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec/.local/w10b";
const NETWORK: Id = [0x71; 32];
#[derive(Deserialize)]
struct Fixture {
    source: PathBuf,
    id: Id,
    slot: [u8; 16],
    identity: cec_wallet_catalog::ImportedIdentity,
}
#[derive(Deserialize)]
struct OriginalIds {
    backend: Id,
}
fn fixture() -> Fixture {
    assert_eq!(std::env::var("CEC_S07_RETAINED").unwrap(), LOGICAL);
    let f: Fixture =
        serde_json::from_slice(&fs::read(Path::new(LOGICAL).join("meta.json")).unwrap()).unwrap();
    assert_eq!(f.source, Path::new(LOGICAL).join("source"));
    f
}
fn binding(f: &Fixture) -> AccountBinding {
    let ids: OriginalIds =
        serde_json::from_slice(&fs::read(Path::new(LOGICAL).join("create-ids.json")).unwrap())
            .unwrap();
    AccountBinding {
        context: AccountContext {
            network: f.identity.network,
            configuration: f.identity.configuration,
            profile: f.identity.profile,
            genesis: f.identity.genesis,
        },
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: ids.backend,
            version: 1,
            genesis: f.identity.genesis,
            configuration: f.identity.configuration,
            profile: f.identity.profile,
        },
    }
}
fn configuration(context: AccountContext) -> NetworkConfiguration {
    NetworkConfiguration::new(
        vec![InstalledNetwork {
            id: NETWORK,
            label: "Retained S10 context".into(),
            context,
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true,
        }],
        ReleaseDefault::PublicTestnet { testnet: NETWORK },
    )
    .unwrap()
}
fn credential<'a>(f: &Fixture, password: &'a [u8]) -> Credential<'a> {
    Credential::Password {
        slot: f.slot,
        password,
    }
}
fn identity(view: &ReceivingView, bytes: &[u8]) -> Vec<Id> {
    vec![
        view.account,
        view.network,
        view.configuration,
        view.profile,
        view.genesis,
        view.contact_root,
        view.destination,
        view.bundle_id.unwrap(),
        Sha256::digest(bytes).into(),
    ]
}
fn acquire() -> (
    Fixture,
    Zeroizing<Vec<u8>>,
    NativeWallet,
    cec_wallet::native_session::Session,
    NativeNetwork,
    AccountRoute,
) {
    let f = fixture();
    let password = Zeroizing::new(fs::read("/inputs/source").unwrap());
    let custody = ProtectedSetup::open(&f.source, f.id, credential(&f, &password))
        .expect("RETAINED_CUSTODY_AUTH");
    let account =
        AccountRoute::authenticate(&custody, &binding(&f)).expect("RETAINED_ACCOUNT_AUTH");
    let mut network = NativeNetwork::open_read_only(&custody, configuration(binding(&f).context))
        .expect("READ_ONLY_SELECTION");
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&f.source, f.id)
        .unwrap()
        .open_methods(credential(&f, &password))
        .expect("RETAINED_NATIVE_SESSION");
    network.attach_native(&wallet, &session).unwrap();
    (f, password, wallet, session, network, account)
}
fn checked_identity(cold: bool) -> Vec<Id> {
    let (f, password, mut wallet, session, mut network, account) = acquire();
    let details = wallet
        .acquire_receiving_read_only(&session, credential(&f, &password), &network, &account)
        .expect("GENUINE_RETAINED_RECEIVING");
    let (view, bytes) = details
        .publish(&network, &wallet, &session, &account, |view, bytes| {
            (view.clone(), bytes.unwrap().to_vec())
        })
        .expect("GENUINE_RETAINED_PUBLICATION");
    assert_eq!(view.destination, f.identity.owner);
    assert_eq!(view.original_setup, OriginalSetup::Completed);
    assert!(view.original_protection_retained);
    assert_eq!(view.services, ServiceAvailability::NotChecked);
    assert_eq!(view.receiver_endpoint, EndpointDependency::NotEstablished);
    let expected = Context::new(
        view.network,
        view.configuration,
        view.profile,
        view.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let root = ContactPublicKey::parse(view.contact_root).unwrap();
    // Deliberately historical verification of the genuine original signature;
    // current time/expiry is reported separately, never renewed for this test.
    let package = ReceivingPackage::verify(
        &bytes,
        root,
        &expected,
        view.destination,
        view.issued_at.unwrap(),
    )
    .expect("ORIGINAL_SIGNED_POLICY_AT_ITS_CUT");
    assert_eq!(package.bundle_id(), view.bundle_id.unwrap());
    assert_eq!(package.export(), bytes);
    let current =
        ReceivingPackage::verify(&bytes, root, &expected, view.destination, view.observed_at);
    match view.policy_validity {
        PolicyValidity::Expired => assert!(current.is_err()),
        PolicyValidity::ValidAtObservedTime => assert!(current.is_ok()),
        _ => panic!("AUTHENTIC_POLICY_TIME_CLASSIFICATION"),
    }
    assert!(
        !bytes
            .windows(password.len())
            .any(|w| w == password.as_slice())
    );
    assert_eq!(format!("{details:?}"), "ReceivingDetails([REDACTED])");
    let mut corrupted = bytes.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(
        ReceivingPackage::verify(
            &corrupted,
            root,
            &expected,
            view.destination,
            view.issued_at.unwrap()
        )
        .is_err()
    );
    let stable = identity(&view, &bytes);
    for _ in 0..3 {
        assert_eq!(
            details.cached_view(&network).unwrap().bundle_id,
            view.bundle_id
        );
    }
    // The actual method session holds no runtime/financial owner capability.
    assert!(
        wallet
            .acquire_receiving(&session, &network, &account)
            .is_err()
    );
    assert!(
        wallet
            .acquire_receiving_read_only(&session, credential(&f, b"wrong"), &network, &account)
            .is_err()
    );
    assert!(network.select([1; 32], NETWORK).is_err());
    assert!(network.enable_testnet([2; 32], true).is_err());
    assert!(network.followed_assets().is_err());
    details
        .publish(&network, &wallet, &session, &account, |_, _| ())
        .unwrap();
    if !cold {
        let mut foreign = binding(&f).context;
        foreign.genesis[0] ^= 1;
        network
            .replace_configuration(configuration(foreign))
            .unwrap();
        assert!(
            details
                .publish(&network, &wallet, &session, &account, |_, _| ())
                .is_err()
        );
        network
            .replace_configuration(configuration(binding(&f).context))
            .unwrap();
        // A -> B -> A cannot resurrect the earlier acquired selection token.
        assert!(details.cached_view(&network).is_err());
        assert!(
            details
                .publish(&network, &wallet, &session, &account, |_, _| ())
                .is_err()
        );
    }
    wallet.lock().unwrap();
    assert!(details.cached_view(&network).is_err());
    assert!(
        details
            .publish(&network, &wallet, &session, &account, |_, _| ())
            .is_err()
    );
    wallet.close().unwrap();
    stable
}
#[test]
#[ignore = "explicit approved RO original launcher only"]
fn retained_receiving_and_cold() {
    let expected = checked_identity(false);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open("/tmp/receiving-identity.json")
        .unwrap();
    file.write_all(&serde_json::to_vec(&expected).unwrap())
        .unwrap();
    drop(file);
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "retained_receiving_cold",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    assert!(child.status.success(), "RETAINED_COLD_PROCESS_REFUSED");
    assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
}
#[test]
#[ignore = "parent only, exact same RO original"]
fn retained_receiving_cold() {
    let expected: Vec<Id> =
        serde_json::from_slice(&fs::read("/tmp/receiving-identity.json").unwrap()).unwrap();
    assert_eq!(checked_identity(true), expected);
}
#[test]
#[ignore = "launcher hides only saved kit in private mount namespace"]
fn retained_missing_recovery_factor() {
    let (f, password, wallet, session, network, account) = acquire();
    let details = wallet
        .acquire_receiving_read_only(&session, credential(&f, &password), &network, &account)
        .unwrap();
    details
        .publish(&network, &wallet, &session, &account, |view, package| {
            assert_eq!(view.original_setup, OriginalSetup::MissingRecoveryFactor);
            assert!(view.original_protection_retained);
            assert!(package.is_some());
            assert_eq!(view.services, ServiceAvailability::NotChecked);
        })
        .unwrap();
    wallet.close().unwrap();
}
#[test]
#[ignore = "launcher substitutes corrupt protected ciphertext without changing original"]
fn retained_corrupt_receiving_bundle() {
    let (f, password, wallet, session, network, account) = acquire();
    assert!(
        wallet
            .acquire_receiving_read_only(&session, credential(&f, &password), &network, &account)
            .is_err()
    );
    wallet.close().unwrap();
}
