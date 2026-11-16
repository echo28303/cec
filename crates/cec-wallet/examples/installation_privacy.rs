//! Ordinary non-fault host exercising encrypted installation settings and real
//! NativeWallet lifecycle. No chain, provider, monetary proof or service starts.
use cec_wallet::{
    native_locked_receiving::LockedReceiving,
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_session::NativeWallet,
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};
type Id = [u8; 32];
const SLOT: [u8; 16] = [0x11; 16];
const PASSWORD: &[u8] = b"S11 disposable offline installation privacy";
const A: Id = [1; 32];
const B: Id = [2; 32];
fn random() -> Id {
    random_package_id().unwrap()
}
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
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
                id: A,
                label: "S11 local A".into(),
                context: binding(10).context,
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: B,
                label: "S11 local B".into(),
                context: binding(20).context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::Production { mainnet: A },
    )
    .unwrap()
}
fn private_write(path: &Path, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}
fn fresh_root() -> PathBuf {
    let parent = PathBuf::from(std::env::var_os("CEC_S11_ROOT").expect("CEC_S11_ROOT"));
    assert!(parent.is_absolute() && parent.ends_with(".local/w11-w15/s11"));
    assert_eq!(fs::canonicalize(&parent).unwrap(), parent);
    assert_eq!(
        fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let root = parent.join(format!("installation-{}", hex::encode(random())));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cold {
    vault: Id,
    hidden_operation: Id,
    receive_operation: Id,
}
fn open(
    root: &Path,
    vault: Id,
) -> (
    NativeWallet,
    cec_wallet::native_session::Session,
    NativeNetwork,
    AccountRoute,
) {
    let directory = root.join("custody");
    let custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let mut network =
        NativeNetwork::open_saved(&directory, vault, credential(), configuration(), None).unwrap();
    let (wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    (wallet, session, network, account)
}
fn cold(root: &Path) {
    let data: Cold = serde_json::from_slice(&fs::read(root.join("cold.json")).unwrap()).unwrap();
    let mut public = LockedReceiving::default();
    assert!(
        public.scope().is_err(),
        "cold start must not reconstruct a public snapshot"
    );
    assert!(
        NativeNetwork::open_saved(
            &root.join("custody"),
            data.vault,
            Credential::Password {
                slot: SLOT,
                password: b"wrong"
            },
            configuration(),
            None,
        )
        .is_err()
    );
    assert!(
        NativeWallet::begin_open(&root.join("custody"), data.vault)
            .unwrap()
            .open_methods(Credential::Password {
                slot: SLOT,
                password: b"wrong"
            })
            .is_err()
    );
    let (mut wallet, session, mut network, account) = open(root, data.vault);
    assert!(network.hide_amounts().unwrap());
    assert!(
        network
            .locked_receiving_enabled(&wallet, &session, &account)
            .unwrap()
    );
    let before = fs::read(root.join("custody/network-view-v1")).unwrap();
    network
        .set_hide_amounts(data.hidden_operation, true)
        .unwrap();
    network
        .set_locked_receiving(data.receive_operation, &wallet, &session, &account, true)
        .unwrap();
    assert_eq!(
        fs::read(root.join("custody/network-view-v1")).unwrap(),
        before,
        "exact intent replay must not rewrite selected state"
    );
    assert!(
        public.scope().is_err(),
        "unlock alone never prepares a public snapshot"
    );
    wallet.lock().unwrap();
    assert!(network.hide_amounts().is_err());
    assert!(
        network
            .locked_receiving_enabled(&wallet, &session, &account)
            .is_err()
    );
    wallet.close().unwrap();
    println!("S11_INSTALLATION_COLD PASS");
}
fn run() {
    let root = fresh_root();
    let vault = random();
    let mut custody = ProtectedSetup::create(
        &root.join("custody"),
        vault,
        Protection::Password {
            slot: SLOT,
            password: PASSWORD,
        },
        random(),
        random(),
        "S11 private name must never reach public snapshot",
    )
    .unwrap();
    custody.allocate_initial_catalog(credential()).unwrap();
    let mut network = NativeNetwork::open(&mut custody, credential(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let mut alternative = binding(10);
    alternative.backend.opaque_id = [99; 32];
    let other = AccountRoute::authenticate(&custody, &alternative).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&root.join("custody"), vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(!network.hide_amounts().unwrap());
    assert!(network.select(random(), random()).is_err());
    assert!(!network.hide_amounts().unwrap());
    assert!(
        !network
            .locked_receiving_enabled(&wallet, &session, &account)
            .unwrap()
    );
    let mut public = LockedReceiving::default();
    assert!(public.scope().is_err());
    let hidden_operation = random();
    let receive_operation = random();
    network.set_hide_amounts(hidden_operation, true).unwrap();
    assert!(
        network.set_hide_amounts(hidden_operation, false).is_err(),
        "operation id cannot retarget intent"
    );
    // A mismatched operation intentionally makes this native selector uncertain.
    // Reauthenticate and reconcile the exact original before further effects.
    assert!(network.hide_amounts().is_err());
    drop(network);
    let mut network = NativeNetwork::open_saved(
        &root.join("custody"),
        vault,
        credential(),
        configuration(),
        None,
    )
    .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    network.set_hide_amounts(hidden_operation, true).unwrap();
    assert!(network.hide_amounts().unwrap());
    network
        .set_locked_receiving(receive_operation, &wallet, &session, &account, true)
        .unwrap();
    assert!(
        network
            .locked_receiving_enabled(&wallet, &session, &account)
            .unwrap()
    );
    assert!(
        !network
            .locked_receiving_enabled(&wallet, &session, &other)
            .unwrap()
    );
    // A valid protected installation does not fabricate an operational receiver.
    assert!(
        wallet
            .acquire_receiving_read_only(&session, credential(), &network, &account)
            .is_err()
    );
    network.enable_testnet(random(), true).unwrap();
    network.select(random(), B).unwrap();
    assert!(
        !network
            .locked_receiving_enabled(&wallet, &session, &account)
            .unwrap_or(false)
    );
    network.select(random(), A).unwrap();
    // Selection changes invalidate exposure; explicitly opting in again is required.
    assert!(
        !network
            .locked_receiving_enabled(&wallet, &session, &account)
            .unwrap()
    );
    let receive_operation = random();
    network
        .set_locked_receiving(receive_operation, &wallet, &session, &account, true)
        .unwrap();
    let token = network.token().unwrap();
    network.publish(&token, || ()).unwrap();
    wallet.lock().unwrap();
    assert!(network.publish(&token, || ()).is_err());
    assert!(network.hide_amounts().is_err());
    assert!(network.set_hide_amounts(random(), false).is_err());
    assert!(
        network
            .set_locked_receiving(random(), &wallet, &session, &account, false)
            .is_err()
    );
    assert!(
        wallet
            .acquire_receiving_read_only(&session, credential(), &network, &account)
            .is_err()
    );
    wallet.close().unwrap();
    drop(network);
    private_write(
        &root.join("cold.json"),
        &serde_json::to_vec(&Cold {
            vault,
            hidden_operation,
            receive_operation,
        })
        .unwrap(),
    );
    let result = Command::new(std::env::current_exe().unwrap())
        .arg(&root)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "independent cold process failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("S11_INSTALLATION_COLD PASS"));
    // Independently authenticated selector A -> B -> A invalidates the first
    // native handle even though custody CURRENT has not changed.
    let (mut original, original_session, original_network, original_account) = open(&root, vault);
    let held = original_network.token().unwrap();
    let (external, external_session, mut external_network, external_account) = open(&root, vault);
    external_network.select(random(), B).unwrap();
    external_network.select(random(), A).unwrap();
    assert!(original_network.publish(&held, || ()).is_err());
    assert!(
        original_network
            .locked_receiving_enabled(&original, &original_session, &original_account)
            .is_err()
    );
    assert!(
        !external_network
            .locked_receiving_enabled(&external, &external_session, &external_account)
            .unwrap()
    );
    drop(external_network);
    external.close().unwrap();
    original.lock().unwrap();
    original.close().unwrap();
    // A fresh independent installation starts disabled; no imported global or
    // PersonalValue preference controls either installation-local option.
    let foreign_directory = root.join("foreign");
    let foreign_vault = random();
    let mut foreign = ProtectedSetup::create(
        &foreign_directory,
        foreign_vault,
        Protection::Password {
            slot: SLOT,
            password: PASSWORD,
        },
        random(),
        random(),
        "S11 separate installation",
    )
    .unwrap();
    foreign.allocate_initial_catalog(credential()).unwrap();
    let mut foreign_network =
        NativeNetwork::open(&mut foreign, credential(), configuration()).unwrap();
    let foreign_account = AccountRoute::authenticate(&foreign, &binding(10)).unwrap();
    drop(foreign);
    let (foreign_wallet, foreign_session) =
        NativeWallet::begin_open(&foreign_directory, foreign_vault)
            .unwrap()
            .open_methods(credential())
            .unwrap();
    foreign_network
        .attach_native(&foreign_wallet, &foreign_session)
        .unwrap();
    assert!(!foreign_network.hide_amounts().unwrap());
    assert!(
        !foreign_network
            .locked_receiving_enabled(&foreign_wallet, &foreign_session, &foreign_account)
            .unwrap()
    );
    foreign_wallet.close().unwrap();
    drop(foreign_network);
    // Retain the valid encrypted original; a same-size corrupt selected record
    // must refuse intact rather than reset this already initialized installation.
    let selected = foreign_directory.join("network-view-v1");
    let mut corrupt = fs::read(&selected).unwrap();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    let original = root.join("foreign-network-original");
    fs::rename(&selected, &original).unwrap();
    private_write(&selected, &corrupt);
    assert!(
        NativeNetwork::open_saved(
            &foreign_directory,
            foreign_vault,
            credential(),
            configuration(),
            None,
        )
        .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), corrupt);
    let cipher = fs::read(root.join("custody/network-view-v1")).unwrap();
    assert!(serde_json::from_slice::<serde_json::Value>(&cipher).is_err());
    assert!(!cipher.windows(PASSWORD.len()).any(|w| w == PASSWORD));
    println!("S11_INSTALLATION_PRIVACY PASS");
}
// This fixture is generated by a separately pinned historical-source adapter
// using current-format protected originals. The normal host never opens a
// financial owner or imports its historical proof profile.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceivingFixture {
    directory: PathBuf,
    vault: Id,
    slot: [u8; 16],
    backend: cec_wallet_catalog::BackendReference,
    context: ReceivingContext,
    contact_root: Id,
    destination: Id,
    receiving_sha256: Id,
    issued_at: u64,
    valid_until: u64,
    original_height: u64,
    provider_calls: u64,
    financial_commands: u64,
    new_header_signatures: u64,
    monetary_proofs: u64,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceivingContext {
    network: Id,
    configuration: Id,
    profile: Id,
    genesis: Id,
}
fn receiver_configuration(fixture: &ReceivingFixture) -> NetworkConfiguration {
    let c = fixture.context;
    let context = AccountContext {
        network: c.network,
        configuration: c.configuration,
        profile: c.profile,
        genesis: c.genesis,
    };
    let mut foreign = context;
    foreign.network[0] ^= 0x80;
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: [0x11; 32],
                label: "S11 fresh offline receiver".into(),
                context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: [0x12; 32],
                label: "S11 foreign context".into(),
                context: foreign,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::PublicTestnet {
            testnet: [0x11; 32],
        },
    )
    .unwrap()
}
fn receiving_credential() -> Credential<'static> {
    Credential::Password {
        slot: [0x12; 16],
        password: b"S11 fresh protected receiving fixture",
    }
}
fn receiver(root: &Path, cold: bool) {
    use cec_wallet::native_locked_receiving::PublicReceivingServices;
    use cec_wallet::native_receiving::{OriginalSetup, PolicyValidity, ServiceAvailability};
    use sha2::{Digest, Sha256};
    let logical = Path::new(
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec/.local/w04-w05-s01b-native",
    );
    assert_eq!(root, logical);
    let fixture: ReceivingFixture =
        serde_json::from_slice(&fs::read(root.join("fixture.json")).unwrap()).unwrap();
    assert_eq!(fixture.directory, root.join("retained/v"));
    assert_eq!(fixture.slot, [0x12; 16]);
    assert_eq!(fixture.original_height, 1);
    assert_eq!(
        (
            fixture.provider_calls,
            fixture.financial_commands,
            fixture.new_header_signatures,
            fixture.monetary_proofs
        ),
        (0, 0, 0, 0)
    );
    let mut public = LockedReceiving::default();
    assert!(
        public.scope().is_err(),
        "cold process has no public snapshot before unlock"
    );
    assert!(
        NativeWallet::begin_open(&fixture.directory, fixture.vault)
            .unwrap()
            .open_methods(Credential::Password {
                slot: fixture.slot,
                password: b"wrong"
            })
            .is_err()
    );
    let mut custody =
        ProtectedSetup::open(&fixture.directory, fixture.vault, receiving_credential()).unwrap();
    let saved = fixture.directory.join("network-view-v1").is_file();
    assert!(
        !cold || saved,
        "cold continuation requires the saved original"
    );
    let resuming = !cold && saved;
    // Reuse the already authenticated custody instead of trying to acquire a
    // second exclusive vault lease through open_saved in the cold child.
    let mut network = NativeNetwork::open(
        &mut custody,
        receiving_credential(),
        receiver_configuration(&fixture),
    )
    .unwrap();
    let c = fixture.context;
    let account = AccountRoute::authenticate(
        &custody,
        &AccountBinding {
            backend: fixture.backend.clone(),
            context: AccountContext {
                network: c.network,
                configuration: c.configuration,
                profile: c.profile,
                genesis: c.genesis,
            },
        },
    )
    .unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(receiving_credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert_eq!(network.hide_amounts().unwrap(), cold || resuming);
    assert_eq!(
        network
            .locked_receiving_enabled(&wallet, &session, &account)
            .unwrap(),
        cold || resuming
    );
    let mut details = wallet
        .acquire_receiving_read_only(&session, receiving_credential(), &network, &account)
        .unwrap();
    let view = details.cached_view(&network).unwrap();
    assert_eq!(view.original_setup, OriginalSetup::AwaitingProtection);
    assert!(!view.original_protection_retained);
    assert_eq!(view.policy_validity, PolicyValidity::ValidAtObservedTime);
    assert_eq!(view.services, ServiceAvailability::NotChecked);
    assert_eq!(
        (view.contact_root, view.destination),
        (fixture.contact_root, fixture.destination)
    );
    drop(view);
    if !cold && !resuming {
        assert!(
            public
                .capture(&details, &network, &wallet, &session, &account)
                .is_err(),
            "default exposure is disabled"
        );
        network.set_hide_amounts(random(), true).unwrap();
        network
            .set_locked_receiving(random(), &wallet, &session, &account, true)
            .unwrap();
        // Preferences advance the native selector. Reacquire the same genuine
        // original policy before deliberate publication.
        details = wallet
            .acquire_receiving_read_only(&session, receiving_credential(), &network, &account)
            .unwrap();
    }
    if !cold && !resuming {
        // A partial staged protected source must defeat a late acquired result.
        // Keep the intentionally injected bytes as private refusal evidence;
        // never overwrite the authenticated original or reconcile a fake intent.
        let stage = fixture
            .directory
            .join("account/receive-bundle")
            .with_extension("authority-stage");
        private_write(
            &stage,
            b"S11 deliberately invalid staged public-source bytes",
        );
        assert!(
            public
                .capture(&details, &network, &wallet, &session, &account)
                .is_err()
        );
        assert!(public.scope().is_err());
        fs::rename(&stage, root.join("deliberate-source-stage-refusal")).unwrap();
        details = wallet
            .acquire_receiving_read_only(&session, receiving_credential(), &network, &account)
            .unwrap();
    }
    let mut scope = public
        .capture(&details, &network, &wallet, &session, &account)
        .unwrap();
    if !cold {
        network
            .set_locked_receiving(random(), &wallet, &session, &account, false)
            .unwrap();
        assert!(
            public.scope().is_err(),
            "opt-out revokes an actual captured snapshot"
        );
        network
            .set_locked_receiving(random(), &wallet, &session, &account, true)
            .unwrap();
        let fresh = wallet
            .acquire_receiving_read_only(&session, receiving_credential(), &network, &account)
            .unwrap();
        public
            .capture(&fresh, &network, &wallet, &session, &account)
            .unwrap();
        let (external, external_session) =
            NativeWallet::begin_open(&fixture.directory, fixture.vault)
                .unwrap()
                .open_methods(receiving_credential())
                .unwrap();
        let mut external_network = NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            receiving_credential(),
            receiver_configuration(&fixture),
            None,
        )
        .unwrap();
        external_network
            .attach_native(&external, &external_session)
            .unwrap();
        external_network.select(random(), [0x12; 32]).unwrap();
        external_network.select(random(), [0x11; 32]).unwrap();
        assert!(
            public.scope().is_err(),
            "external account-context A-B-A revokes captured public policy"
        );
        assert!(
            fresh
                .publish(&network, &wallet, &session, &account, |_, _| ())
                .is_err()
        );
        drop((fresh, external_network));
        external.close().unwrap();
        drop(network);
        network = NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            receiving_credential(),
            receiver_configuration(&fixture),
            None,
        )
        .unwrap();
        network.attach_native(&wallet, &session).unwrap();
        assert!(
            !network
                .locked_receiving_enabled(&wallet, &session, &account)
                .unwrap()
        );
        network
            .set_locked_receiving(random(), &wallet, &session, &account, true)
            .unwrap();
        details = wallet
            .acquire_receiving_read_only(&session, receiving_credential(), &network, &account)
            .unwrap();
        scope = public
            .capture(&details, &network, &wallet, &session, &account)
            .unwrap();
    }
    let before = public
        .publish(&scope, |snapshot| {
            assert_eq!(snapshot.services, PublicReceivingServices::NotChecked);
            assert_eq!(
                (snapshot.issued_at, snapshot.valid_until),
                (fixture.issued_at, fixture.valid_until)
            );
            assert_eq!(
                <Id>::from(Sha256::digest(&snapshot.signed_package)),
                fixture.receiving_sha256
            );
            let value = serde_json::to_value(snapshot).unwrap();
            let expected: std::collections::BTreeSet<&str> = [
                "scope",
                "signed_package",
                "bundle_id",
                "generation",
                "parent",
                "issued_at",
                "valid_until",
                "captured_at",
                "observed_at",
                "provenance",
                "services",
            ]
            .into_iter()
            .collect();
            assert_eq!(
                value
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect::<std::collections::BTreeSet<_>>(),
                expected
            );
            let fields: std::collections::BTreeSet<&str> = [
                "network",
                "configuration",
                "profile",
                "genesis",
                "contact_root",
                "destination",
            ]
            .into_iter()
            .collect();
            assert_eq!(
                value["scope"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect::<std::collections::BTreeSet<_>>(),
                fields
            );
            let raw = serde_json::to_vec(snapshot).unwrap();
            for forbidden in [
                b"S11 fresh private label".as_slice(),
                b"S11 fresh protected receiving fixture",
                b"retained/v",
                b"account",
                b"wallet",
                b"vault",
                b"credential",
                b"notes",
                b"memo",
                b"request",
                b"authorization",
            ] {
                assert!(!raw.windows(forbidden.len()).any(|w| w == forbidden));
            }
            snapshot.signed_package.clone()
        })
        .unwrap();
    let token = network.token().unwrap();
    wallet.lock().unwrap();
    assert!(details.cached_view(&network).is_err());
    assert!(
        details
            .publish(&network, &wallet, &session, &account, |_, _| ())
            .is_err()
    );
    assert!(network.publish(&token, || ()).is_err());
    assert!(network.hide_amounts().is_err());
    assert!(
        wallet
            .acquire_receiving_read_only(&session, receiving_credential(), &network, &account)
            .is_err()
    );
    assert_eq!(
        public
            .publish(&scope, |snapshot| snapshot.signed_package.clone())
            .unwrap(),
        before
    );
    drop((details, network, account, session));
    wallet.close().unwrap();
    // The snapshot still renders after every private object and method session
    // has been destroyed. Its manager owns only public bytes and a revocation bit.
    assert_eq!(
        public
            .publish(&scope, |snapshot| snapshot.signed_package.clone())
            .unwrap(),
        before
    );
    let mut wrong = scope.clone();
    wrong.genesis[0] ^= 1;
    assert!(public.publish(&wrong, |_| ()).is_err());
    assert!(
        public.scope().is_err(),
        "wrong selected scope permanently revokes this captured copy"
    );
    if !cold {
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--receiver-cold", root.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "independent receiving cold process failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(String::from_utf8_lossy(&result.stdout).contains("S11_LOCKED_RECEIVING_COLD PASS"));
    }
    println!(
        "{}",
        if cold {
            "S11_LOCKED_RECEIVING_COLD PASS"
        } else {
            "S11_LOCKED_RECEIVING_NATIVE PASS"
        }
    );
}
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.first().and_then(|s| s.to_str()) {
        Some("--receiver") => receiver(Path::new(&args[1]), false),
        Some("--receiver-cold") => receiver(Path::new(&args[1]), true),
        Some(_) => cold(Path::new(&args[0])),
        None => run(),
    }
}
