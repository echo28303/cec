//! Executable ordinary native consumer for S00. Setup writes are confined to a
//! fresh fixture. The passive-read inventory starts after fixture setup.

use cec_wallet::{
    WalletError,
    native_network::{
        AccountRoute, CapabilityEvidence, CapabilityGap, CapabilityRole, DraftFields,
        InstalledNetwork, LocalSelection, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault, SendPrecondition,
    },
    native_session::NativeWallet,
    protected_setup::{Credential, MethodChange, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    time::SystemTime,
};

type Id = [u8; 32];
const A: Id = [11; 32];
const B: Id = [12; 32];
const SLOT: [u8; 16] = [61; 16];
const PASSWORD: &[u8] = b"S00 disposable native host fixture";
const CANARY: &str = "S00 private draft note";
const CONTEXT: AccountContext = AccountContext {
    network: [21; 32],
    configuration: [22; 32],
    profile: [23; 32],
    genesis: [24; 32],
};

fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
}

fn binding(context: AccountContext) -> AccountBinding {
    AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: [31; 32],
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    }
}

fn configuration(a_context: AccountContext) -> NetworkConfiguration {
    let installed = |id, label: &str, context| InstalledNetwork {
        id,
        label: label.into(),
        context,
        kind: NetworkKind::Testnet,
        enabled: true,
        release_qualified: true,
    };
    NetworkConfiguration::new(
        vec![
            installed(A, "S00 offline context A", a_context),
            installed(
                B,
                "S00 offline context B",
                AccountContext {
                    genesis: [25; 32],
                    ..CONTEXT
                },
            ),
        ],
        ReleaseDefault::PublicTestnet { testnet: A },
    )
    .unwrap()
}

fn create(path: &Path, vault: Id) -> (ProtectedSetup, u64) {
    let mut custody = ProtectedSetup::create(
        path,
        vault,
        Protection::Password {
            slot: SLOT,
            password: PASSWORD,
        },
        [32; 32],
        CONTEXT.network,
        "Isolated initial Derived allocation",
    )
    .unwrap();
    let receipt = custody.allocate_initial_catalog(credential()).unwrap();
    (custody, receipt.generation)
}

fn inventory(root: &Path) -> BTreeMap<PathBuf, Option<Id>> {
    fn walk(root: &Path, dir: &Path, entries: &mut BTreeMap<PathBuf, Option<Id>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            let path = entry.path();
            let sha = if kind.is_dir() {
                walk(root, &path, entries);
                None
            } else {
                assert!(
                    kind.is_file(),
                    "fixture must contain only files and directories"
                );
                Some(Sha256::digest(fs::read(&path).unwrap()).into())
            };
            entries.insert(path.strip_prefix(root).unwrap().into(), sha);
        }
    }
    let mut entries = BTreeMap::new();
    walk(root, root, &mut entries);
    entries
}

pub fn run(root: &Path) {
    assert!(root.is_absolute());
    fs::DirBuilder::new().mode(0o700).create(root).unwrap();
    let directory = root.join("selected");
    let vault = [41; 32];
    let (mut custody, revision) = create(&directory, vault);
    let mut fixed = NativeNetwork::open_read_only(&custody, configuration(CONTEXT)).unwrap();
    let fixed_account = AccountRoute::authenticate(&custody, &binding(CONTEXT)).unwrap();
    drop(custody);
    let (fixed_wallet, fixed_session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    fixed.attach_native(&fixed_wallet, &fixed_session).unwrap();
    let fixed_token = fixed.token().unwrap();
    let before_fixed = inventory(root);
    fixed
        .publish_account_capabilities(&fixed_wallet, &fixed_token, &fixed_account, |view| {
            assert_eq!(view.local_selection, LocalSelection::FixedReadOnly);
            assert_eq!(
                view.draft_read,
                CapabilityEvidence::Unavailable(CapabilityGap::FixedReadOnlySelection)
            );
        })
        .unwrap();
    assert_eq!(inventory(root), before_fixed);

    // Initializing the saved selector deliberately advances custody CURRENT.
    custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let mut network =
        NativeNetwork::open(&mut custody, credential(), configuration(CONTEXT)).unwrap();
    let refused = |_| panic!("ineligible capability publication");
    assert!(
        fixed
            .publish_account_capabilities(&fixed_wallet, &fixed_token, &fixed_account, refused)
            .is_err()
    );
    fixed_wallet.close().unwrap();

    let started = SystemTime::now();
    let account = AccountRoute::authenticate(&custody, &binding(CONTEXT)).unwrap();
    let finished = SystemTime::now();
    let wrong_contexts = [
        AccountContext {
            network: [51; 32],
            ..CONTEXT
        },
        AccountContext {
            configuration: [52; 32],
            ..CONTEXT
        },
        AccountContext {
            profile: [53; 32],
            ..CONTEXT
        },
        AccountContext {
            genesis: [54; 32],
            ..CONTEXT
        },
    ];
    let wrong_accounts = wrong_contexts
        .map(|context| AccountRoute::authenticate(&custody, &binding(context)).unwrap());
    let mut wrong_backend = binding(CONTEXT);
    wrong_backend.backend.opaque_id = [55; 32];
    let wrong_backend = AccountRoute::authenticate(&custody, &wrong_backend).unwrap();
    drop(custody);
    let (foreign, _) = create(&root.join("foreign"), [42; 32]);
    let foreign_account = AccountRoute::authenticate(&foreign, &binding(CONTEXT)).unwrap();
    drop(foreign);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let (other_wallet, other_session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let mut other = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(CONTEXT),
        None,
    )
    .unwrap();
    assert!(other.attach_native(&wallet, &other_session).is_err());

    // Retain one real local unapproved draft to check that the capability read
    // preserves it without exporting its exact metadata.
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            [62; 32],
            None,
            [63; 32],
            DraftFields {
                rows: vec![],
                memo: String::new(),
                private_note: CANARY.into(),
                request_id: None,
                fee: 0,
            },
        )
        .unwrap();
    let token = network.token().unwrap();
    let (recovery_wallet, recovery_session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_recovery(credential())
        .unwrap();
    let mut recovery_network = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(CONTEXT),
        None,
    )
    .unwrap();
    recovery_network
        .attach_native(&recovery_wallet, &recovery_session)
        .unwrap();
    let recovery_token = recovery_network.token().unwrap();
    let before = inventory(root);
    assert!(
        recovery_network
            .publish_account_capabilities(&recovery_wallet, &recovery_token, &account, refused)
            .is_err()
    );
    network
        .publish_account_capabilities(&wallet, &token, &account, |view| {
            assert_eq!(view.network_label, "S00 offline context A");
            assert_eq!(view.network_kind, NetworkKind::Testnet);
            assert_eq!(view.local_selection, LocalSelection::Saved);
            let CapabilityEvidence::LastVerifiedDerivedAllocation {
                allocation_revision,
                checked_at,
            } = view.allocation
            else {
                panic!("allocation evidence missing")
            };
            assert_eq!(allocation_revision, revision);
            assert!(started <= checked_at && checked_at <= finished);
            assert_eq!(view.role, CapabilityRole::MethodsOnly);
            assert_eq!(view.draft_read, CapabilityEvidence::Current);
            assert_eq!(
                view.chain,
                CapabilityEvidence::Unavailable(CapabilityGap::AuthenticatedChainEvidenceRequired)
            );
            assert_eq!(
                view.balance_and_asset_read,
                CapabilityEvidence::Unavailable(CapabilityGap::SelectedOwnerRequired)
            );
            assert_eq!(
                view.receiving_read,
                CapabilityEvidence::Partial(CapabilityGap::OnlyReceivingAccountAllocationVerified)
            );
            assert_eq!(view.send_original_read, view.balance_and_asset_read);
            assert_eq!(view.send_review, SendPrecondition::SelectedOwnerRequired);
            assert_eq!(view.send_effect, SendPrecondition::SelectedOwnerRequired);
            assert_eq!(
                view.imported_accounts,
                CapabilityEvidence::Unavailable(CapabilityGap::ImportedRouteUnsupported)
            );
            assert_eq!(
                view.public_activation,
                CapabilityEvidence::ActivationDisabled
            );
            let display = format!("{view:?}");
            assert!(!display.contains(CANARY));
            assert!(!display.contains(root.to_str().unwrap()));
        })
        .unwrap();
    network
        .publish_account_capabilities(&wallet, &token, &wrong_backend, |view| {
            assert_eq!(
                view.draft_read,
                CapabilityEvidence::Unavailable(CapabilityGap::DraftBackendMismatch)
            );
        })
        .unwrap();
    for wrong_account in &wrong_accounts {
        assert!(matches!(
            network.publish_account_capabilities(&wallet, &token, wrong_account, refused),
            Err(WalletError::Network)
        ));
    }
    assert!(
        network
            .publish_account_capabilities(&wallet, &token, &foreign_account, refused)
            .is_err()
    );
    assert!(
        network
            .publish_account_capabilities(&other_wallet, &token, &account, refused)
            .is_err()
    );
    assert!(
        network
            .ordinary_balance_cache(&wallet, &session, &account)
            .is_err()
    );
    assert!(
        wallet
            .acquire_receiving(&session, &network, &account)
            .is_err()
    );
    assert_eq!(inventory(root), before);
    recovery_wallet.close().unwrap();
    assert_eq!(
        network
            .working_draft(&token, &account)
            .unwrap()
            .unwrap()
            .fields
            .private_note,
        CANARY
    );

    network.select([64; 32], B).unwrap();
    assert!(
        network
            .publish_account_capabilities(&wallet, &network.token().unwrap(), &account, refused)
            .is_err()
    );
    network.select([65; 32], A).unwrap();
    assert!(
        network
            .publish_account_capabilities(&wallet, &token, &account, refused)
            .is_err()
    );
    let restored = network.token().unwrap();
    network
        .publish_account_capabilities(&wallet, &restored, &account, |_| ())
        .unwrap();

    other = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(CONTEXT),
        None,
    )
    .unwrap();
    other.attach_native(&other_wallet, &other_session).unwrap();
    other.select([66; 32], B).unwrap();
    other.select([67; 32], A).unwrap();
    assert!(
        network
            .publish_account_capabilities(&wallet, &restored, &account, refused)
            .is_err()
    );

    let current = other.token().unwrap();
    let mut incompatible = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(CONTEXT),
        None,
    )
    .unwrap();
    incompatible.attach_native(&wallet, &session).unwrap();
    let superseded = incompatible.token().unwrap();
    incompatible
        .replace_configuration(configuration(wrong_contexts[2]))
        .unwrap();
    assert!(incompatible.token().is_err());
    assert!(
        incompatible
            .publish_account_capabilities(&wallet, &superseded, &account, refused)
            .is_err()
    );

    // An explicit mutation through a separate session advances the real
    // CURRENT pin and invalidates the held capability publication.
    let password_change = wallet
        .preview_method(
            &session,
            [68; 32],
            MethodChange::AddPassword {
                slot: [69; 16],
                password: b"S00 alternate fixture password",
            },
        )
        .unwrap();
    wallet
        .change_method(&session, &password_change, credential())
        .unwrap();
    assert!(
        other
            .publish_account_capabilities(&other_wallet, &current, &account, refused)
            .is_err()
    );
    wallet.close().unwrap();
    other_wallet.close().unwrap();

    let custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(CONTEXT)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let mut network = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(CONTEXT),
        None,
    )
    .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let token = network.token().unwrap();
    network
        .publish_account_capabilities(&wallet, &token, &account, |_| ())
        .unwrap();
    assert!(wallet.lock().unwrap().is_none());
    assert!(
        network
            .publish_account_capabilities(&wallet, &token, &account, refused)
            .is_err()
    );
    wallet.close().unwrap();

    println!(
        "S00 PASS: selected protected Derived route, capability evidence, scope and lifecycle refusals, unchanged passive-read fixture bytes"
    );
}
