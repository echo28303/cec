//! Focused owning tests for native grants across the real selector and the
//! selector/store candidate cut. All contexts are explicit local test DATA.
use super::*;
use crate::protected_setup::{Credential, Protection};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
const SLOT: [u8; 16] = [73; 16];
fn current() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: b"S11 internal fresh protection",
    }
}
fn random() -> Id {
    crate::wallet_recovery_package::portable::random_package_id().unwrap()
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
                label: "local A".into(),
                context: binding(10).context,
                kind: NetworkKind::Mainnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: [2; 32],
                label: "local B".into(),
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
struct Fixture {
    root: PathBuf,
    directory: PathBuf,
    vault: Id,
}
impl Fixture {
    fn new() -> (Self, ProtectedSetup) {
        let root = std::env::temp_dir().join(format!(
            "cec-s11-native-{}-{}",
            std::process::id(),
            hex::encode(random())
        ));
        Self::at(root)
    }
    fn s04() -> (Self, ProtectedSetup) {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/w11-w15/s04");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&base)
            .unwrap();
        let base = base.canonicalize().unwrap();
        Self::at(base.join(format!(
            "follow-interruption-{}-{}",
            std::process::id(),
            hex::encode(random())
        )))
    }
    fn at(root: PathBuf) -> (Self, ProtectedSetup) {
        mkdir(&root);
        let directory = root.join("custody");
        let vault = random();
        let mut custody = ProtectedSetup::create(
            &directory,
            vault,
            Protection::Password {
                slot: SLOT,
                password: b"S11 internal fresh protection",
            },
            random(),
            random(),
            "S11 local",
        )
        .unwrap();
        custody.allocate_initial_catalog(current()).unwrap();
        (
            Self {
                root,
                directory,
                vault,
            },
            custody,
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }
}
#[test]
fn real_selection_preserves_original_native_grant_and_lock_revokes() {
    let (fixture, mut custody) = Fixture::new();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let enable = random();
    network.enable_testnet(enable, true).unwrap();
    let selected = fs::read(fixture.directory.join("network-view-v1")).unwrap();
    network.enable_testnet(enable, true).unwrap();
    assert_eq!(
        fs::read(fixture.directory.join("network-view-v1")).unwrap(),
        selected
    );
    let stale = network.token().unwrap();
    // Existing internal managed-client harness issues A's exact runtime grant
    // before this closure, observes a Query only, and performs genuine revoke.
    crate::runtime_client::test_network_route_grants(|| {
        let select = random();
        network.select(select, [2; 32]).unwrap();
        let selected = fs::read(fixture.directory.join("network-view-v1")).unwrap();
        network.select(select, [2; 32]).unwrap();
        assert_eq!(
            fs::read(fixture.directory.join("network-view-v1")).unwrap(),
            selected
        );
        assert_eq!(network.cached_view().unwrap().selected, [2; 32]);
        assert!(network.publish(&stale, || ()).is_err());
        network.select(random(), [1; 32]).unwrap();
        assert!(network.publish(&stale, || ()).is_err());
        let newer = fs::read(fixture.directory.join("network-view-v1")).unwrap();
        network.select(select, [2; 32]).unwrap();
        assert_eq!(network.cached_view().unwrap().selected, [1; 32]);
        assert_eq!(
            fs::read(fixture.directory.join("network-view-v1")).unwrap(),
            newer
        );
    });
    let fresh = network.token().unwrap();
    wallet.lock().unwrap();
    assert!(network.publish(&fresh, || ()).is_err());
}
fn draft(text: &str) -> DraftFields {
    DraftFields {
        rows: vec![],
        memo: text.into(),
        request_id: None,
        fee: 1,
    }
}
#[test]
fn selection_candidate_cut_reopens_only_exact_original_and_keeps_both_drafts() {
    let (fixture, mut custody) = Fixture::new();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account_a = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let account_b = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    network.enable_testnet(random(), true).unwrap();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account_a,
            [31; 32],
            None,
            [32; 32],
            draft("S11 A private draft"),
        )
        .unwrap();
    network.select(random(), [2; 32]).unwrap();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account_b,
            [41; 32],
            None,
            [42; 32],
            draft("S11 B private draft"),
        )
        .unwrap();
    network.select(random(), [1; 32]).unwrap();
    let selected_path = fixture.directory.join("network-view-v1");
    let old = fs::read(&selected_path).unwrap();
    let operation = random();
    crate::protected_setup::network_store::fail_after_next_candidate();
    assert!(matches!(
        network.select(operation, [2; 32]),
        Err(WalletError::PersistenceUncertain)
    ));
    assert_eq!(fs::read(&selected_path).unwrap(), old);
    assert!(network.cached_view().is_err());
    assert!(network.token().is_err());
    let pending_path = fixture.directory.join("network-view-v1-candidate");
    let pending = fs::read(&pending_path).unwrap();
    assert!(serde_json::from_slice::<serde_json::Value>(&pending).is_err());
    wallet.lock().unwrap();
    drop(wallet);
    drop(network);
    drop(account_a);
    drop(account_b);
    assert!(
        NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            current(),
            configuration(),
            None
        )
        .is_err()
    );
    assert!(
        NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            current(),
            configuration(),
            Some(random())
        )
        .is_err()
    );
    assert_eq!(fs::read(&pending_path).unwrap(), pending);
    assert_eq!(fs::read(&selected_path).unwrap(), old);
    let mut network = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        Some(operation),
    )
    .unwrap();
    assert!(!pending_path.exists());
    let custody = ProtectedSetup::open(&fixture.directory, fixture.vault, current()).unwrap();
    let account_a = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let account_b = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert_eq!(network.cached_view().unwrap().selected, [2; 32]);
    let b = network
        .draft(&network.token().unwrap(), &account_b, [41; 32])
        .unwrap();
    assert_eq!(b.revision, [42; 32]);
    assert_eq!(b.fields.memo, "S11 B private draft");
    network.select(random(), [1; 32]).unwrap();
    let a = network
        .draft(&network.token().unwrap(), &account_a, [31; 32])
        .unwrap();
    assert_eq!(a.revision, [32; 32]);
    assert_eq!(a.fields.memo, "S11 A private draft");
    wallet.lock().unwrap();
}

#[test]
fn asset_follows_preserve_canonical_old_shape_and_reject_invalid_records() {
    #[derive(Serialize)]
    struct OldState {
        version: u8,
        selected: Selection,
        testnet_enabled: bool,
        drafts: Vec<Draft>,
    }
    let old = OldState {
        version: 1,
        selected: configuration().default_selection(),
        testnet_enabled: false,
        drafts: vec![Draft {
            id: [31; 32],
            revision: [32; 32],
            parent: None,
            account: AccountIdentity {
                custody: [33; 32],
                wallet: [34; 32],
                origin: [35; 32],
                owner: [36; 32],
                allocation: [37; 32],
                backend: binding(10).backend,
                context: binding(10).context.into(),
            },
            fields: draft("old shape private draft"),
        }],
    };
    let bytes = encode(&old).unwrap();
    let mut state: State = serde_json::from_slice(&bytes).unwrap();
    state.validate().unwrap();
    assert!(state.follows.is_empty());
    assert!(!state.hide_amounts);
    assert!(state.locked_receiving.is_none());
    assert_eq!(encode(&state).unwrap(), bytes);
    let initial = OldState {
        version: 1,
        selected: configuration().default_selection(),
        testnet_enabled: false,
        drafts: vec![],
    };
    let initial_bytes = encode(&initial).unwrap();
    let decoded_initial: State = serde_json::from_slice(&initial_bytes).unwrap();
    assert_eq!(encode(&decoded_initial).unwrap(), initial_bytes);
    let follow = AssetFollow {
        context: binding(10).context.into(),
        asset: [0; 32], // CEC is a valid full asset identity.
    };
    state.follows.push(follow.clone());
    state.validate().unwrap();
    state.follows.push(follow);
    assert!(state.validate().is_err());
    state.follows.pop();
    state.follows[0].context.genesis = [0; 32];
    assert!(state.validate().is_err());
    state.follows.clear();
    for index in 0..=MAX_ASSET_FOLLOWS {
        if index == MAX_ASSET_FOLLOWS {
            state.validate().unwrap();
        }
        let mut asset = [0; 32];
        asset[..8].copy_from_slice(&(index as u64).to_le_bytes());
        state.follows.push(AssetFollow {
            context: binding(10).context.into(),
            asset,
        });
    }
    assert!(matches!(state.validate(), Err(WalletError::Limit)));
    state.follows.clear();
    // Stored contexts are bounded together with draft/selection contexts.
    for index in 0..MAX_NETWORKS {
        state.follows.push(AssetFollow {
            context: binding(40 + index as u8 * 5).context.into(),
            asset: [1; 32],
        });
    }
    assert!(state.validate().is_err());
    state.follows.clear();
    assert_eq!(encode(&state).unwrap(), bytes);
}

#[test]
fn installation_privacy_candidate_cut_reconciles_only_exact_original() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/w11-w15/s11");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)
        .unwrap();
    let (fixture, mut custody) = Fixture::at(
        base.canonicalize()
            .unwrap()
            .join(format!("privacy-candidate-{}", hex::encode(random()))),
    );
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(!network.hide_amounts().unwrap());
    let before = fs::read(fixture.directory.join("network-view-v1")).unwrap();
    let original = random();
    crate::protected_setup::network_store::fail_after_next_candidate();
    assert!(matches!(
        network.set_hide_amounts(original, true),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(network.hide_amounts().is_err());
    assert_eq!(
        fs::read(fixture.directory.join("network-view-v1")).unwrap(),
        before
    );
    let candidate = fs::read(fixture.directory.join("network-view-v1-candidate")).unwrap();
    wallet.lock().unwrap();
    drop(wallet);
    drop(network);
    for operation in [None, Some(random())] {
        assert!(
            NativeNetwork::open_saved(
                &fixture.directory,
                fixture.vault,
                current(),
                configuration(),
                operation
            )
            .is_err()
        );
        assert_eq!(
            fs::read(fixture.directory.join("network-view-v1-candidate")).unwrap(),
            candidate
        );
    }
    let mut network = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        Some(original),
    )
    .unwrap();
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(network.hide_amounts().unwrap());
    network.set_hide_amounts(random(), false).unwrap();
    let later = fs::read(fixture.directory.join("network-view-v1")).unwrap();
    network.set_hide_amounts(original, true).unwrap();
    assert!(!network.hide_amounts().unwrap());
    assert_eq!(
        fs::read(fixture.directory.join("network-view-v1")).unwrap(),
        later
    );
    assert!(network.set_hide_amounts(original, false).is_err());
    wallet.lock().unwrap();
    // Keep the exact protected interrupted original and successor as private evidence.
    std::mem::forget(fixture);
}

#[test]
fn asset_follow_candidate_cut_reconciles_exact_original_without_reset() {
    let (fixture, mut custody) = Fixture::s04();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let selected = fixture.directory.join("network-view-v1");
    let before = fs::read(&selected).unwrap();
    let operation = random();
    let token = network.token().unwrap();
    crate::protected_setup::network_store::fail_after_next_candidate();
    assert!(matches!(
        network.set_asset_follow(&token, operation, [77; 32], true),
        Err(WalletError::PersistenceUncertain)
    ));
    assert_eq!(fs::read(&selected).unwrap(), before);
    assert!(network.followed_assets().is_err());
    assert!(network.cached_followed_assets(&token).is_err());
    let pending = fixture.directory.join("network-view-v1-candidate");
    let pending_bytes = fs::read(&pending).unwrap();
    wallet.lock().unwrap();
    drop(wallet);
    drop(network);
    assert!(
        NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            current(),
            configuration(),
            None
        )
        .is_err()
    );
    assert!(
        NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            current(),
            configuration(),
            Some(random())
        )
        .is_err()
    );
    assert_eq!(fs::read(&pending).unwrap(), pending_bytes);
    let mut reopened = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        Some(operation),
    )
    .unwrap();
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    reopened.attach_native(&wallet, &session).unwrap();
    assert!(!pending.exists());
    assert_eq!(reopened.followed_assets().unwrap(), vec![[77; 32]]);
    let selected_bytes = fs::read(&selected).unwrap();
    reopened
        .set_asset_follow(&reopened.token().unwrap(), operation, [77; 32], true)
        .unwrap();
    assert_eq!(fs::read(&selected).unwrap(), selected_bytes);
    wallet.lock().unwrap();
}
