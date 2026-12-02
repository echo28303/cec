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
fn s17_pending_service_selection_recovers_only_exact_account_cas_after_cold_reopen() {
    use crate::protected_setup::network_store::fail_after_next_candidate;

    let (fixture, mut custody) = Fixture::new();
    let mut foreign = binding(10);
    foreign.backend.opaque_id = [99; 32];
    let network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let snapshot = network.snapshot.as_ref().unwrap();
    let store = network.store.as_ref().unwrap();
    let selected_path = fixture.directory.join("network-view-v1");
    let pending_path = fixture.directory.join("network-view-v1-candidate");
    let before = fs::read(&selected_path).unwrap();

    let tor = service_routes::ServicePreference::new(
        &account,
        ServiceTransport::TorRequired,
        [24; 32],
    );
    let operation = random();
    let intent = tor.intent().unwrap();
    let mut after = network.state.clone();
    tor.clone().apply(&mut after);
    fail_after_next_candidate();
    assert!(matches!(
        store.update_intent(operation, snapshot.digest(), intent, &encode(&after).unwrap()),
        Err(WalletError::PersistenceUncertain)
    ));
    let candidate = fs::read(&pending_path).unwrap();
    assert_eq!(fs::read(&selected_path).unwrap(), before);
    drop(network);
    drop(custody);
    drop(account);

    assert!(matches!(
        NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            current(),
            configuration(),
            None,
        ),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(
        NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            current(),
            configuration(),
            Some(random()),
        )
        .is_err()
    );
    let mut custody =
        ProtectedSetup::open_network_view_custody(&fixture.directory, fixture.vault, current())
            .unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let other = AccountRoute::authenticate(&custody, &foreign).unwrap();
    let store = custody
        .open_network_view(
            current(),
            &encode(&NativeNetwork::initial_state(&configuration())).unwrap(),
        )
        .unwrap();
    assert!(store.pending_service_selection(&other, [1; 32]).is_err());
    assert!(store.pending_service_selection(&account, [2; 32]).is_err());
    assert!(store.reconcile_verified_draft(&account, [1; 32], None).is_err());
    assert_eq!(fs::read(&selected_path).unwrap(), before);
    assert_eq!(fs::read(&pending_path).unwrap(), candidate);

    let pending = store
        .pending_service_selection(&account, [1; 32])
        .unwrap()
        .unwrap();
    let retry = store
        .pending_service_selection(&account, [1; 32])
        .unwrap()
        .unwrap();
    let recovered = store.reconcile_service_selection(pending).unwrap();
    assert_eq!(recovered.revision(), 1);
    assert!(recovered.has_intent(operation, intent).unwrap());
    assert_eq!(recovered, store.reconcile_service_selection(retry).unwrap());
    assert_eq!(fs::read(&selected_path).unwrap(), candidate);
    assert!(!pending_path.exists());
    drop(store);
    drop(custody);

    let network = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    assert!(network.state.history_routes == [tor]);

    // A valid selector intent alongside an unrelated body change is not the
    // operation that the route chooser could have admitted.
    let mut wrong_body = network.state.clone();
    let direct = service_routes::ServicePreference::new(
        &account,
        ServiceTransport::Direct,
        [25; 32],
    );
    let direct_intent = direct.intent().unwrap();
    direct.apply(&mut wrong_body);
    wrong_body.hide_amounts = true;
    let store = network.store.as_ref().unwrap();
    fail_after_next_candidate();
    assert!(matches!(
        store.update_intent(
            random(),
            recovered.digest(),
            direct_intent,
            &encode(&wrong_body).unwrap(),
        ),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(store.pending_service_selection(&account, [1; 32]).is_err());
    assert_eq!(fs::read(&selected_path).unwrap(), candidate);
    assert!(pending_path.is_file());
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
        private_note: String::new(),
        request_id: None,
        fee: 1,
    }
}
#[cfg(feature = "pndr-local-network-candidate")]
#[test]
fn installed_direct_binding_survives_draft_save_and_rejects_route_changes() {
    use crate::protected_setup::network_store::ServicePolicyReader;

    let (fixture, mut custody) = Fixture::new();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let reader = ServicePolicyReader::Saved(network.store.as_ref().unwrap().clone());
    let source = &account.identity;
    let binding =
        || reader.installed_direct_binding(source.custody, source.owner, account.context());
    let revision = || reader.direct_revision(source.custody, source.owner, account.context());
    let original = binding().unwrap().unwrap();
    let original_revision = revision().unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let token = network.token().unwrap();
    network
        .edit_draft(
            &token,
            &account,
            random(),
            None,
            random(),
            draft("unapproved"),
        )
        .unwrap();
    assert_eq!(binding().unwrap(), Some(original));
    assert!(revision().unwrap() > original_revision);

    network.enable_testnet(random(), true).unwrap();
    assert_eq!(binding().unwrap(), Some(original));
    network.select(random(), [2; 32]).unwrap();
    assert!(binding().is_err());
    network.select(random(), [1; 32]).unwrap();
    let returned = binding().unwrap().unwrap();
    assert_ne!(returned, original);

    // Use the authenticated selection write in this stopped fixture. Live
    // service route changes already require the stopped-owner writer lease.
    let change = |network: &mut NativeNetwork, transport, route| {
        let preference = service_routes::ServicePreference::new(&account, transport, route);
        let intent = preference.intent().unwrap();
        let mut state = network.state.clone();
        preference.apply(&mut state);
        network.update(random(), intent, state).unwrap();
    };
    change(&mut network, ServiceTransport::Direct, [21; 32]);
    let direct = binding().unwrap().unwrap();
    assert_ne!(direct, returned);
    change(&mut network, ServiceTransport::TorRequired, [22; 32]);
    assert!(matches!(
        binding(),
        Err(WalletError::ServiceTransportRequired)
    ));
    assert!(matches!(
        revision(),
        Err(WalletError::ServiceTransportRequired)
    ));
    change(&mut network, ServiceTransport::Direct, [21; 32]);
    assert_ne!(binding().unwrap(), Some(direct));
}

#[test]
fn activity_publication_requires_same_saved_selection_privacy_and_session() {
    let (fixture, mut custody) = Fixture::new();
    let mut reader = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    reader.attach_native(&wallet, &session).unwrap();
    reader.enable_testnet(random(), true).unwrap();
    let pending = reader.token().unwrap();
    let mut editor = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    editor.attach_native(&wallet, &session).unwrap();
    assert!(!reader.publish_activity(&pending, |hide| hide).unwrap());
    editor.select(random(), [2; 32]).unwrap();
    editor.select(random(), [1; 32]).unwrap();
    assert!(
        reader
            .publish_activity(&pending, |_| panic!("old A result"))
            .is_err()
    );
    let visible = editor.token().unwrap();
    editor.set_hide_amounts(random(), true).unwrap();
    assert!(
        editor
            .publish_activity(&visible, |_| panic!("old privacy result"))
            .is_err()
    );
    let hidden = editor.token().unwrap();
    assert!(editor.publish_activity(&hidden, |hide| hide).unwrap());
    wallet.lock().unwrap();
    assert!(
        editor
            .publish_activity(&hidden, |_| panic!("old session result"))
            .is_err()
    );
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
fn batch_cold_candidate_recovery_binds_exact_owner_and_finish() {
    use crate::protected_setup::network_store::{BatchRecord, fail_after_next_candidate};

    let (fixture, mut custody) = Fixture::new();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let other = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let mut with_draft = network.state.clone();
    let draft_id = random();
    let revision = random();
    with_draft.drafts.push(Draft {
        id: draft_id,
        revision,
        parent: None,
        account: account.identity.clone(),
        fields: DraftFields {
            rows: [32, 33]
                .into_iter()
                .map(|tag| DraftRow {
                    input: vec![tag],
                    payment: PaymentLeg {
                        root_hex: hex::encode([tag; 32]),
                        asset_hex: hex::encode([0; 32]),
                        amount: 1,
                    },
                })
                .collect(),
            ..draft("")
        },
        batch: Some(BatchDraft {
            fee_selected: true,
            receiving_inputs: None,
        }),
        repeat_payment: false,
        repeat_origin: None,
        receiving_input: None,
        fixed_request_input: None,
        composition: None,
    });
    network.commit(revision, random(), with_draft).unwrap();
    let store = network.store.as_ref().unwrap().clone();
    let selected = store.snapshot().unwrap();
    let fields = &network.state.drafts[0].fields;
    let assignments = fields
        .rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let intent = hash(
                &encode(&(
                    "cec-native-batch-part-intent-v1",
                    [&row.payment],
                    &fields.memo,
                ))
                .unwrap(),
            );
            (index..index + 1, intent)
        })
        .collect();
    let record = BatchRecord::new(
        account.digest().unwrap(),
        draft_id,
        revision,
        random(),
        2,
        vec![0, 0],
        assignments,
    )
    .unwrap();
    fail_after_next_candidate();
    assert!(matches!(
        store.fix_batch(selected.digest(), &record),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(
        store
            .reconcile_verified_draft(&other, [1; 32], None)
            .is_err()
    );
    let (fixed, receipt) = store
        .reconcile_verified_draft(&account, [1; 32], None)
        .unwrap();
    assert!(receipt.is_none());
    assert_eq!(fixed.bytes(), selected.bytes());
    assert!(fixed.batch_by_id(record.id) == Some(&record));

    let first_hash = random();
    fail_after_next_candidate();
    assert!(matches!(
        store.associate_batch_original(fixed.digest(), record.id, 0, first_hash),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(
        store
            .reconcile_verified_draft(&account, [2; 32], None)
            .is_err()
    );
    let (associated, receipt) = store
        .reconcile_verified_draft(&account, [1; 32], None)
        .unwrap();
    assert!(receipt.is_none());
    let parts = &associated.batch_by_id(record.id).unwrap().parts;
    assert_eq!(parts[0].request_hash, Some(first_hash));
    assert_eq!(parts[1].request_hash, None);

    drop(network);
    let reopen = || {
        let mut reopened = NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            current(),
            configuration(),
            None,
        )
        .unwrap();
        reopened.attach_native(&wallet, &session).unwrap();
        reopened
    };
    let network = reopen();
    let token = network.token().unwrap();
    assert_eq!(
        network.draft(&token, &account, draft_id).unwrap().revision,
        revision
    );
    assert!(
        network
            .require_batch_unhanded(&account, draft_id, revision)
            .is_err()
    );
    let finish = random();
    assert!(
        network
            .batch_finish_receipt(&token, &account, record.id, draft_id, revision, finish)
            .is_err()
    );
    store
        .associate_batch_original(associated.digest(), record.id, 1, random())
        .unwrap();
    drop(network);
    let mut network = reopen();
    let token = network.token().unwrap();
    let receipt = network
        .batch_finish_receipt(&token, &account, record.id, draft_id, revision, finish)
        .unwrap();
    let mut without_draft = network.state.clone();
    without_draft.drafts.clear();
    // Test the admitted local candidate; the live journey tests the signed gate.
    fail_after_next_candidate();
    assert!(matches!(
        network.commit_guarded(receipt.operation, receipt.intent, without_draft, || Ok(())),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(
        store
            .reconcile_verified_draft(&other, [1; 32], None)
            .is_err()
    );
    let (finished, recovered) = store
        .reconcile_verified_draft(&account, [1; 32], None)
        .unwrap();
    assert_eq!(recovered.unwrap().operation(), finish);
    assert!(finished.batch_by_id(record.id).is_some());
    let mut network = reopen();
    let token = network.token().unwrap();
    assert!(network.working_draft(&token, &account).unwrap().is_none());
    assert!(
        network
            .query_draft_mutation(&token, &account, receipt)
            .unwrap()
    );

    let successor = random();
    network
        .edit_draft(&token, &account, successor, None, random(), draft(""))
        .unwrap();
    assert!(network.replay(receipt.operation, receipt.intent).unwrap());
    let token = network.token().unwrap();
    assert_eq!(
        network.working_draft(&token, &account).unwrap().unwrap().id,
        successor
    );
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
            repeat_payment: false,
            repeat_origin: None,
            batch: None,
            receiving_input: None,
            fixed_request_input: None,
            composition: None,
        }],
    };
    let bytes = encode(&old).unwrap();
    let mut state: State = serde_json::from_slice(&bytes).unwrap();
    state.validate().unwrap();
    assert!(state.follows.is_empty());
    assert!(!state.hide_amounts);
    assert!(state.acceleration.is_default());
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

#[test]
fn s01_old_fields_keep_canonical_bytes_and_edit_intent() {
    #[derive(Serialize)]
    struct OldFields {
        rows: Vec<DraftRow>,
        memo: String,
        request_id: Option<String>,
        fee: u64,
    }
    let old = OldFields {
        rows: vec![],
        memo: "recipient-visible message".into(),
        request_id: None,
        fee: 1,
    };
    let bytes = encode(&old).unwrap();
    let mut decoded: DraftFields = serde_json::from_slice(&bytes).unwrap();
    assert!(decoded.private_note.is_empty());
    assert_eq!(encode(&decoded).unwrap(), bytes);
    let ids = ([1; 32], [2; 32], [3; 32]);
    assert_eq!(
        hash(&encode(&("draft-edit-v1", ids.0, ids.1, ids.2, &old)).unwrap()),
        hash(&encode(&("draft-edit-v1", ids.0, ids.1, ids.2, &decoded)).unwrap())
    );
    decoded.private_note = "S01_LOCAL_PRIVATE_ANNOTATION".into();
    assert_ne!(encode(&decoded).unwrap(), bytes);
    assert!(!format!("{decoded:?}").contains(&decoded.private_note));
}

#[test]
fn s01_duplicate_source_backend_alias_and_old_protected_duplicates_refuse() {
    let (fixture, mut custody) = Fixture::new();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let mut alias_binding = binding(10);
    alias_binding.backend.opaque_id = [99; 32];
    let alias = AccountRoute::authenticate(&custody, &alias_binding).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            [31; 32],
            None,
            [32; 32],
            draft("first"),
        )
        .unwrap();
    let selected = fixture.directory.join("network-view-v1");
    let before = fs::read(&selected).unwrap();
    for route in [&account, &alias] {
        assert!(
            network
                .edit_draft(
                    &network.token().unwrap(),
                    route,
                    [41; 32],
                    None,
                    random(),
                    draft("second")
                )
                .is_err()
        );
        assert_eq!(fs::read(&selected).unwrap(), before);
    }
    assert!(
        network
            .working_draft(&network.token().unwrap(), &alias)
            .is_err()
    );
    assert_eq!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .unwrap()
            .id,
        [31; 32]
    );

    // Model an authenticated saved body admitted by the former multi-draft
    // validator. The encrypted store accepts opaque DATA; the owning decoder
    // must refuse it without selecting one draft and dropping the other.
    let mut legacy = network.state.clone();
    let mut duplicate = legacy.drafts[0].clone();
    duplicate.id = [41; 32];
    duplicate.revision = [42; 32];
    duplicate.account = alias.identity.clone();
    legacy.drafts.push(duplicate);
    assert!(legacy.validate().is_err());
    // Distinct account identities are a separate occupancy scope. This is a
    // schema check only, not an account-authentication fixture.
    let mut distinct = legacy.clone();
    distinct.drafts[1].account.owner = [81; 32];
    distinct.drafts[1].account.allocation = [82; 32];
    distinct.validate().unwrap();
    let bytes = encode(&legacy).unwrap();
    network
        .store
        .as_ref()
        .unwrap()
        .update_intent(
            random(),
            network.snapshot.as_ref().unwrap().digest(),
            hash(b"S01 authenticated legacy duplicate body"),
            &bytes,
        )
        .unwrap();
    let legacy_ciphertext = fs::read(&selected).unwrap();
    assert_ne!(legacy_ciphertext, before);
    wallet.lock().unwrap();
    drop(wallet);
    drop(network);
    drop(account);
    drop(alias);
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
    assert_eq!(fs::read(&selected).unwrap(), legacy_ciphertext);
}

#[test]
fn s01_discard_candidate_reconciles_exact_original_and_replay_preserves_successor() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/w16-w20/s01");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)
        .unwrap();
    let (fixture, mut custody) = Fixture::at(
        base.canonicalize()
            .unwrap()
            .join(format!("discard-candidate-{}", hex::encode(random()))),
    );
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let mut fields = draft("recipient message");
    fields.private_note = "S01 protected annotation before discard".into();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            [31; 32],
            None,
            [32; 32],
            fields,
        )
        .unwrap();
    let selected = fixture.directory.join("network-view-v1");
    let before = fs::read(&selected).unwrap();
    assert!(
        network
            .discard_draft(
                &network.token().unwrap(),
                &account,
                [31; 32],
                [99; 32],
                random()
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), before);
    let operation = random();
    let before_discard_token = network.token().unwrap();
    crate::protected_setup::network_store::fail_after_next_candidate();
    assert!(matches!(
        network.discard_draft(
            &network.token().unwrap(),
            &account,
            [31; 32],
            [32; 32],
            operation
        ),
        Err(WalletError::PersistenceUncertain)
    ));
    assert_eq!(fs::read(&selected).unwrap(), before);
    assert!(
        network
            .working_draft(&before_discard_token, &account)
            .is_err()
    );
    let candidate_path = fixture.directory.join("network-view-v1-candidate");
    let candidate = fs::read(&candidate_path).unwrap();
    wallet.lock().unwrap();
    drop(wallet);
    drop(network);
    drop(account);
    for original in [None, Some(random())] {
        assert!(
            NativeNetwork::open_saved(
                &fixture.directory,
                fixture.vault,
                current(),
                configuration(),
                original
            )
            .is_err()
        );
        assert_eq!(fs::read(&selected).unwrap(), before);
        assert_eq!(fs::read(&candidate_path).unwrap(), candidate);
    }
    let mut network = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        Some(operation),
    )
    .unwrap();
    let custody = ProtectedSetup::open(&fixture.directory, fixture.vault, current()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(!candidate_path.exists());
    assert!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .is_none()
    );
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            [41; 32],
            None,
            [42; 32],
            draft("newer draft"),
        )
        .unwrap();
    let later = fs::read(&selected).unwrap();
    network
        .discard_draft(
            &network.token().unwrap(),
            &account,
            [31; 32],
            [32; 32],
            operation,
        )
        .unwrap();
    assert_eq!(fs::read(&selected).unwrap(), later);
    assert_eq!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .unwrap()
            .revision,
        [42; 32]
    );
    // Reusing the operation with different intent or supplying a distinct stale
    // discard operation cannot remove the newer original.
    assert!(
        network
            .discard_draft(
                &network.token().unwrap(),
                &account,
                [41; 32],
                [42; 32],
                operation
            )
            .is_err()
    );
    // An intent mismatch conceals the uncertain selector; reopen the SAME source.
    wallet.lock().unwrap();
    drop(wallet);
    drop(network);
    let mut network = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(
        network
            .discard_draft(
                &network.token().unwrap(),
                &account,
                [31; 32],
                [32; 32],
                random()
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), later);
    let token = network.token().unwrap();
    wallet.lock().unwrap();
    assert!(
        network
            .discard_draft(&token, &account, [41; 32], [42; 32], random())
            .is_err()
    );
    assert!(
        network
            .edit_draft(
                &token,
                &account,
                [41; 32],
                Some([42; 32]),
                random(),
                draft("late private edit")
            )
            .is_err()
    );
    assert_eq!(fs::read(&selected).unwrap(), later);
    // Retain the owned original interrupted and reconciled encrypted source.
    std::mem::forget(fixture);
}

pub(crate) fn signed_receiving_proposal(
    c: AccountContext,
    issued_at: u64,
    valid_until: u64,
) -> (cec_crypto::pndr_contacts::ContactIssuer, Vec<u8>) {
    use cec_crypto::pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer};
    let issuer = ContactIssuer::generate().unwrap();
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(issuer.public_key().contact_exchange_bytes());
    for id in [c.network, c.configuration, c.profile, c.genesis] {
        body.extend(id);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend(issued_at.to_be_bytes());
    body.extend(valid_until.to_be_bytes());
    body.push(4);
    body.extend(crate::nam_owner_from_seed(&[7; 32]).unwrap());
    body.extend(1u64.to_be_bytes());
    // Genuine disposable contact signature over public codec DATA only; this
    // does not claim protected receiving keys or delivery service readiness.
    body.extend([5; 1216]);
    body.extend(1u64.to_be_bytes());
    body.extend([6; 1216]);
    body.push(0);
    for value in [0x647au16, 1, 3] {
        body.extend(value.to_be_bytes());
    }
    for id in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        body.extend(id);
    }
    body.push(1);
    assert_eq!(body.len(), BUNDLE_BODY_LEN);
    body.extend(issuer.sign_bundle(&body).unwrap());
    (issuer, body)
}

#[test]
fn s01_private_annotation_never_enters_checked_quote_projection() {
    use cec_crypto::pndr_nd1::{Context as DeliveryContext, Purpose};
    let (fixture, mut custody) = Fixture::new();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let c = binding(10).context;
    let delivery = DeliveryContext::new(
        c.network,
        c.configuration,
        c.profile,
        c.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let (issuer, body) = signed_receiving_proposal(c, 100, 200);
    let mut fields = draft("S01 recipient-visible payment-wide message");
    fields.rows.push(DraftRow {
        input: body.clone(),
        payment: PaymentLeg {
            root_hex: hex::encode(issuer.public_key().contact_exchange_bytes()),
            asset_hex: hex::encode(cec_nam::note::NATIVE),
            amount: 17,
        },
    });
    fields.private_note = "S01_INDEPENDENT_LOCAL_ANNOTATION_SENTINEL".into();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            [31; 32],
            None,
            [32; 32],
            fields.clone(),
        )
        .unwrap();
    let quote = network
        .checked_draft(
            &network.token().unwrap(),
            &account,
            [31; 32],
            [32; 32],
            &[SignedInput::Receiving {
                bytes: &body,
                intended_contact: issuer.public_key(),
                expected_delivery: &delivery,
            }],
            150,
        )
        .unwrap();
    assert!(quote.valid());
    match &quote {
        Command::Quote {
            legs,
            memo,
            request_id,
            fee,
        } => {
            assert!(
                legs == &fields
                    .rows
                    .iter()
                    .map(|row| row.payment.clone())
                    .collect::<Vec<_>>()
            );
            assert_eq!(memo, &fields.memo);
            assert_eq!(request_id, &fields.request_id);
            assert_eq!(*fee, fields.fee);
        }
        _ => panic!("checked draft returned a non-Quote projection"),
    }
    let encoded = String::from_utf8(encode(&quote).unwrap()).unwrap();
    assert!(!encoded.contains(&fields.private_note));
    assert!(!encoded.contains("private_note"));
    assert!(
        !format!(
            "{:?}",
            network
                .working_draft(&network.token().unwrap(), &account)
                .unwrap()
        )
        .contains(&fields.private_note)
    );
    wallet.lock().unwrap();
}

#[test]
fn s02_reopened_receiving_draft_authenticates_complete_successor_and_exact_policy() {
    use crate::{
        native_network_input::RowObservation,
        native_send_planning::checked_recipient_destination,
        native_share::{encode_complete_receiving, verify_complete_receiving},
        pndr_api::QuoteLeg,
        receiving_package::encode_history,
    };
    use cec_crypto::{
        pndr_contacts::{BUNDLE_BODY_LEN, BUNDLE_DELIVERY_GENERATION_OFFSET},
        pndr_nd1::{Context as DeliveryContext, Purpose},
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let (fixture, mut custody) = Fixture::new();
    let selected = binding(10);
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &selected).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();

    // Real signatures over the bounded receiving codec. The component owns
    // no live service, proving material or financial actor.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (issuer, original) = signed_receiving_proposal(selected.context, now - 2, now + 60);
    let root = issuer.public_key();
    let destination = crate::nam_owner_from_seed(&[7; 32]).unwrap();
    let c = selected.context;
    let delivery = |generation| {
        DeliveryContext::new(
            c.network,
            c.configuration,
            c.profile,
            c.genesis,
            Purpose::Delivery,
            1,
            generation,
        )
        .unwrap()
    };
    let first_envelope = encode_complete_receiving(&original).unwrap();
    let first =
        verify_complete_receiving(&first_envelope, root, &delivery(1), destination, now).unwrap();
    let generation_offset = 9 + 2 + 32 + 4 * 32;
    let parent_offset = generation_offset + 8;
    let successor = |parent: Id, policy_tag: u8| {
        let mut body = original[..BUNDLE_BODY_LEN].to_vec();
        body[generation_offset..parent_offset].copy_from_slice(&2u64.to_be_bytes());
        body[parent_offset..parent_offset + 32].copy_from_slice(&parent);
        let delivery_offset = BUNDLE_DELIVERY_GENERATION_OFFSET;
        body[delivery_offset..delivery_offset + 8].copy_from_slice(&2u64.to_be_bytes());
        // A separately signed commitment for the same root and delivery route.
        body[BUNDLE_BODY_LEN - 65] = policy_tag;
        body.extend(issuer.sign_bundle(&body).unwrap());
        body
    };
    let parent = first.receiving().bundle_id();
    let next = successor(parent, 11);
    let envelope_for = |record: &[u8]| {
        encode_complete_receiving(&encode_history(&[original.clone(), record.to_vec()]).unwrap())
            .unwrap()
    };
    let envelope = envelope_for(&next);
    let proposal =
        verify_complete_receiving(&envelope, root, &delivery(2), destination, now).unwrap();
    let (id, revision) = (random(), random());
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let prepared = network
        .prepare_receiving_draft_edit(
            &account,
            &proposal,
            ReceivingDraftEdit {
                id,
                parent: None,
                revision,
                asset: cec_nam::note::NATIVE,
                amount: 17,
                memo: String::new(),
                private_note: "private draft annotation".into(),
            },
        )
        .unwrap();
    network
        .edit_receiving_draft(
            &intake,
            &wallet,
            &session,
            &account,
            &proposal,
            prepared,
            || Ok(()),
        )
        .unwrap();
    drop((network, intake, account));
    wallet.close().unwrap();

    let custody = ProtectedSetup::open(&fixture.directory, fixture.vault, current()).unwrap();
    let account = AccountRoute::authenticate(&custody, &selected).unwrap();
    let foreign = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    drop(custody);
    let mut network = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let token = network.token().unwrap();
    let load = || network.working_draft(&token, &account).unwrap().unwrap();
    let draft = load();
    assert_eq!(
        (draft.id, draft.revision, draft.parent),
        (id, revision, None)
    );
    assert!(matches!(draft.format, DraftFormat::VerifiedReceiving(_)));
    let input = draft.signed_receiving_input(&account).unwrap();
    let checked = input.verify_receiving_envelope(now).unwrap();
    assert_eq!(input.raw_input_bytes(), envelope);
    assert_eq!(checked.receiving().records(), [original.clone(), next]);
    let inspect =
        |inputs: &[SignedInput<'_>], time| network.inspect_inputs(&token, inputs, time).unwrap();
    let quote = |inputs: &[SignedInput<'_>], time| {
        network.checked_draft(&token, &account, id, revision, inputs, time)
    };
    let inputs = [input];
    assert!(inspect(&inputs, now).all_valid_for_selected());
    let Command::Quote {
        legs,
        memo,
        request_id,
        fee,
    } = quote(&inputs, now).unwrap()
    else {
        panic!("expected exact protected draft quote");
    };
    assert!(legs == [draft.fields.rows[0].payment.clone()]);
    assert!(memo.is_empty() && request_id.is_none() && fee == 0);

    // The native plan's returned accepted policy must be this exact policy.
    let accepted = |proposal: &crate::native_share::VerifiedShareProposal| {
        let policy = proposal.receiving();
        QuoteLeg {
            payment: legs[0].clone(),
            bundle_id_hex: hex::encode(policy.bundle_id()),
            policy_commitment_hex: hex::encode(policy.policy_commitment()),
            bundle_generation: policy.generation(),
        }
    };
    let selected_policy = accepted(&checked);
    let expires = checked.receiving().valid_until();
    let check_policy = |leg: &QuoteLeg, until, input: &SignedInput<'_>| {
        checked_recipient_destination(leg, until, input, now)
    };
    assert_eq!(
        check_policy(&selected_policy, expires, &inputs[0]).unwrap(),
        destination
    );
    assert!(check_policy(&accepted(&first), expires, &inputs[0]).is_err());
    assert!(check_policy(&selected_policy, expires + 1, &inputs[0]).is_err());

    // The original bytes and independent expectations must all remain bound.
    assert_eq!(inspect(&inputs, expires).rows(), [RowObservation::Invalid]);
    assert!(quote(&inputs, expires).is_err());
    for forged in [
        ReceivingDraftInput {
            destination: [1; 32],
            delivery_generation: 2,
        },
        ReceivingDraftInput {
            destination,
            delivery_generation: 1,
        },
    ] {
        let mut copy = load();
        copy.format = DraftFormat::VerifiedReceiving(forged);
        let inputs = [copy.signed_receiving_input(&account).unwrap()];
        assert_eq!(inspect(&inputs, now).rows(), [RowObservation::Invalid]);
        assert!(quote(&inputs, now).is_err());
    }
    let foreign_inputs = [draft.signed_receiving_input(&foreign).unwrap()];
    assert_eq!(
        inspect(&foreign_inputs, now).rows(),
        [RowObservation::Invalid]
    );
    assert!(quote(&foreign_inputs, now).is_err());
    let mut copy = load();
    copy.fields.rows[0].payment.root_hex = hex::encode(
        cec_crypto::pndr_contacts::ContactIssuer::generate()
            .unwrap()
            .public_key()
            .contact_exchange_bytes(),
    );
    let root_inputs = [copy.signed_receiving_input(&account).unwrap()];
    assert_eq!(inspect(&root_inputs, now).rows(), [RowObservation::Invalid]);
    assert!(quote(&root_inputs, now).is_err());

    let mut damaged_outer = envelope.clone();
    damaged_outer[8] ^= 1;
    let mut damaged_inner = envelope.clone();
    *damaged_inner.last_mut().unwrap() ^= 1;
    for damaged in [
        damaged_outer,
        damaged_inner,
        envelope_for(&successor([77; 32], 11)),
    ] {
        let mut copy = load();
        copy.fields.rows[0].input = damaged;
        let inputs = [copy.signed_receiving_input(&account).unwrap()];
        assert_eq!(inspect(&inputs, now).rows(), [RowObservation::Invalid]);
        assert!(quote(&inputs, now).is_err());
    }
    let mut alternate = load();
    alternate.fields.rows[0].input = envelope_for(&successor(parent, 12));
    let other = [alternate.signed_receiving_input(&account).unwrap()];
    assert!(inspect(&other, now).all_valid_for_selected());
    assert!(quote(&other, now).is_err());
    assert!(check_policy(&selected_policy, expires, &other[0]).is_err());
    wallet.close().unwrap();
}

#[test]
fn s07_repeat_cold_candidate_binds_original_receiving_and_exact_revision() {
    use crate::{
        native_share::{encode_complete_receiving, verify_complete_receiving},
        pndr_api::QuoteLeg,
        protected_setup::network_store::fail_after_next_candidate,
    };
    use cec_crypto::pndr_nd1::{Context as DeliveryContext, Purpose};

    let (fixture, mut custody) = Fixture::new();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    let other = AccountRoute::authenticate(&custody, &binding(20)).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let now = 100;
    let context = account.context();
    let (issuer, signed) = signed_receiving_proposal(context, now - 2, now + 60);
    let destination = crate::nam_owner_from_seed(&[7; 32]).unwrap();
    let delivery = DeliveryContext::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let input = encode_complete_receiving(&signed).unwrap();
    let receiving =
        verify_complete_receiving(&input, issuer.public_key(), &delivery, destination, now)
            .unwrap();
    let payment = PaymentLeg {
        root_hex: hex::encode(receiving.receiving().root()),
        asset_hex: hex::encode(cec_nam::note::NATIVE),
        amount: 19,
    };
    let historical = QuoteLeg {
        payment: payment.clone(),
        bundle_id_hex: hex::encode(receiving.receiving().bundle_id()),
        policy_commitment_hex: hex::encode(receiving.receiving().policy_commitment()),
        bundle_generation: 1,
    };
    let (id, revision, source, selection) = (random(), random(), random(), random());
    let draft = Draft {
        id,
        revision,
        parent: None,
        account: account.identity.clone(),
        fields: DraftFields {
            rows: vec![DraftRow { input, payment }],
            fee: 0,
            ..draft("")
        },
        batch: None,
        repeat_payment: true,
        repeat_origin: Some(logical_activity::RepeatOrigin::new(
            source,
            selection,
            historical.clone(),
            now,
        )),
        receiving_input: Some(ReceivingDraftInput {
            destination,
            delivery_generation: 1,
        }),
        fixed_request_input: None,
        composition: None,
    };
    let receipt = NativeNetwork::repeat_draft_mutation(&account, &draft).unwrap();
    let selected = encode(&network.state).unwrap();
    let mut candidate = network.state.clone();
    candidate.drafts.push(draft.clone());
    let mut substituted = candidate.clone();
    let bad = &mut substituted.drafts[0];
    let unrelated = QuoteLeg {
        bundle_id_hex: hex::encode(random()),
        ..historical
    };
    bad.repeat_origin = Some(logical_activity::RepeatOrigin::new(
        source, selection, unrelated, now,
    ));
    let wrong_intent = NativeNetwork::repeat_draft_mutation(&account, bad).unwrap();
    assert!(
        NativeNetwork::recognize_verified_draft_candidate(
            &selected,
            &encode(&substituted).unwrap(),
            &account,
            [1; 32],
            revision,
            wrong_intent.intent,
            None,
        )
        .is_err()
    );

    let store = network.store.as_ref().unwrap().clone();
    fail_after_next_candidate();
    assert!(matches!(
        network.commit(revision, receipt.intent, candidate),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(
        store
            .reconcile_verified_draft(&other, [1; 32], None)
            .is_err()
    );
    assert!(
        store
            .reconcile_verified_draft(&account, [2; 32], None)
            .is_err()
    );
    drop(store);
    drop(network);
    wallet.close().unwrap();

    // This component uses a methods-only wallet, so reopen the protected
    // network store directly and exercise the exact candidate recognizer.
    let mut custody = ProtectedSetup::open(&fixture.directory, fixture.vault, current()).unwrap();
    let store = custody.open_network_view(current(), &selected).unwrap();
    let (_, recovered) = store
        .reconcile_verified_draft(&account, [1; 32], None)
        .unwrap();
    assert_eq!(recovered.unwrap().operation(), revision);
    drop(store);
    drop(custody);

    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    let mut reopened = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    reopened.attach_native(&wallet, &session).unwrap();
    let token = reopened.token().unwrap();
    let saved = reopened.working_draft(&token, &account).unwrap().unwrap();
    assert_eq!(
        (saved.id, saved.revision, saved.parent, saved.selected_fee),
        (id, revision, None, None)
    );
    assert_eq!(
        encode(&saved.repeat_source().unwrap()).unwrap(),
        encode(&hex::encode(source)).unwrap()
    );
    assert!(
        reopened
            .query_draft_mutation(&token, &account, receipt)
            .unwrap()
    );
    let input = saved.signed_receiving_input(&account).unwrap();
    assert!(matches!(
        reopened.checked_draft(&token, &account, id, revision, &[input], now),
        Ok(Command::Quote { .. })
    ));
    assert!(
        reopened
            .edit_draft(&token, &account, id, Some(revision), random(), saved.fields)
            .is_err()
    );
    let original = reopened
        .working_draft_payment_original_id(&token, &account)
        .unwrap()
        .unwrap();
    let owner_directory = fixture.directory.join("account");
    let runtime_state = owner_directory.join("runtime-client");
    mkdir(&owner_directory);
    mkdir(&runtime_state);
    let partial = runtime_state.join(format!("{original}.request.json"));
    fs::write(&partial, b"incomplete protected request").unwrap();
    assert!(matches!(
        reopened.discard_draft(&token, &account, id, revision, random()),
        Err(WalletError::RecoveryGuarded)
    ));
    let retained = reopened.working_draft(&token, &account).unwrap().unwrap();
    assert_eq!((retained.id, retained.revision), (id, revision));
    assert_eq!(fs::read(partial).unwrap(), b"incomplete protected request");
    wallet.close().unwrap();
}

#[test]
fn s02_receiving_discard_cas_preserves_partial_original() {
    use crate::native_share::{encode_complete_receiving, verify_complete_receiving};
    use cec_crypto::pndr_nd1::{Context as DeliveryContext, Purpose};
    use std::time::{SystemTime, UNIX_EPOCH};

    let (fixture, mut custody) = Fixture::new();
    let selected = binding(10);
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &selected).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (issuer, bundle) = signed_receiving_proposal(selected.context, now - 2, now + 60);
    let c = selected.context;
    let context = DeliveryContext::new(
        c.network,
        c.configuration,
        c.profile,
        c.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let bytes = encode_complete_receiving(&bundle).unwrap();
    let destination = crate::nam_owner_from_seed(&[7; 32]).unwrap();
    let proposal =
        verify_complete_receiving(&bytes, issuer.public_key(), &context, destination, now).unwrap();
    let (id, revision) = (random(), random());
    let intake = network
        .begin_share_intake(&wallet, &session, &account)
        .unwrap();
    let edit = network
        .prepare_receiving_draft_edit(
            &account,
            &proposal,
            ReceivingDraftEdit {
                id,
                parent: None,
                revision,
                asset: cec_nam::note::NATIVE,
                amount: 17,
                memo: String::new(),
                private_note: String::new(),
            },
        )
        .unwrap();
    network
        .edit_receiving_draft(
            &intake,
            &wallet,
            &session,
            &account,
            &proposal,
            edit,
            || Ok(()),
        )
        .unwrap();
    let token = network.token().unwrap();
    let original = network
        .working_draft_payment_original_id(&token, &account)
        .unwrap()
        .unwrap();
    let root = fixture.directory.join("account");
    let state = root.join("runtime-client");
    mkdir(&root);
    mkdir(&state);
    let partial = state.join(format!("{original}.request.json"));
    let operation = random();
    let receipt = network
        .draft_discard_receipt(&token, &account, id, revision, operation)
        .unwrap();
    assert!(matches!(
        network.discard_draft_guarded(&token, &account, id, revision, operation, || {
            // The first absence check has passed. Model a partial original
            // arriving before this draft CAS takes the protected store lock.
            fs::write(&partial, b"incomplete protected request").unwrap();
            Ok(())
        }),
        Err(WalletError::RecoveryGuarded)
    ));
    drop(network);
    let mut reopened = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    reopened.attach_native(&wallet, &session).unwrap();
    let token = reopened.token().unwrap();
    assert!(
        !reopened
            .query_draft_mutation(&token, &account, receipt)
            .unwrap()
    );
    let saved = reopened.working_draft(&token, &account).unwrap().unwrap();
    assert_eq!((saved.id, saved.revision), (id, revision));
    assert_eq!(fs::read(&partial).unwrap(), b"incomplete protected request");
    assert!(matches!(
        reopened.discard_draft(&token, &account, id, revision, random()),
        Err(WalletError::RecoveryGuarded)
    ));
    wallet.close().unwrap();
}

#[test]
fn s01_discard_preserves_real_protected_attempted_original_and_uncertainty() {
    use crate::pndr_api::{Quote, QuoteLeg, ServiceAllowance};
    use crate::runtime_client::{ClientError, RuntimeClient};
    use crate::runtime_ipc::{ResponseStatus, TypedRuntimeCommand};
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/w16-w20/s01");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)
        .unwrap();
    let (fixture, mut custody) = Fixture::at(
        base.canonicalize()
            .unwrap()
            .join(format!("attempted-original-{}", hex::encode(random()))),
    );
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    network
        .edit_draft(
            &network.token().unwrap(),
            &account,
            [31; 32],
            None,
            [32; 32],
            draft("unapproved local draft"),
        )
        .unwrap();
    let state = fixture.directory.join("original-A");
    mkdir(&state);
    let socket = fixture.directory.join("unserved-A.sock");
    assert!(!socket.exists());
    let client =
        Arc::new(RuntimeClient::open_protected(&socket, &state, account.key.clone()).unwrap());
    let context = binding(10).context;
    // Separate original-owner fixture: actual validated Confirm DATA and durable
    // attempted/Unknown receipt, with no financial daemon behind the socket.
    // No quote RPC, approval, financial signature, proof or money is created.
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
        memo: "S01 retained attempted original remains private".into(),
        request_id: None,
        valid_until: 100,
        service_allowance: ServiceAllowance::Covered,
    };
    assert!(quote.valid());
    let command = TypedRuntimeCommand::ContactPayment {
        operation: Command::Confirm {
            command_id: "55".repeat(16),
            quote,
        },
    };
    let route = client
        .retain_bound(&account.binding(), account.digest().unwrap(), command)
        .unwrap();
    let retained = route.load_original().unwrap();
    let original_id = retained.local_request_id().to_owned();
    let original_hash = retained.request_sha256_hex().to_owned();
    assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
    assert!(client.test_original_receipt_is_unknown(&retained).unwrap());
    assert!(state.join(format!("{original_id}.delivery.lock")).exists());
    let mut before: Vec<_> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect();
    before.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(before.iter().any(
        |(path, _)| path.file_name().unwrap() == format!("{original_id}.receipt.json").as_str()
    ));
    network
        .discard_draft(
            &network.token().unwrap(),
            &account,
            [31; 32],
            [32; 32],
            random(),
        )
        .unwrap();
    assert!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .is_none()
    );
    for (path, bytes) in &before {
        assert_eq!(fs::read(path).unwrap(), *bytes);
    }
    assert_eq!(fs::read_dir(&state).unwrap().count(), before.len());
    drop(retained);
    drop(route);
    drop(client);
    wallet.lock().unwrap();
    drop(wallet);
    drop(network);
    drop(account);
    // Reauthenticate the exact protected source and original client after all
    // original handles were dropped. This is an owning reopen, not the separate
    // independent-process normal-host cold acceptance.
    let mut network = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    let custody = ProtectedSetup::open(&fixture.directory, fixture.vault, current()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .is_none()
    );
    let client =
        Arc::new(RuntimeClient::open_protected(&socket, &state, account.key.clone()).unwrap());
    let route = client
        .load_original_route(&account.binding(), account.digest().unwrap(), &original_id)
        .unwrap();
    let original = route.load_original().unwrap();
    assert_eq!(original.request_sha256_hex(), original_hash);
    assert!(client.test_original_receipt_is_unknown(&original).unwrap());
    assert!(matches!(
        client.deliver_once(&original),
        Err(ClientError::AlreadyAttempted)
    ));
    for (path, bytes) in &before {
        assert_eq!(fs::read(path).unwrap(), *bytes);
    }
    assert!(!socket.exists());
    wallet.lock().unwrap();
    std::mem::forget(fixture);
}

#[test]
fn s14_durable_app_candidate_precedes_revoke_and_recovers_exactly() {
    use cec_crypto::pndr_nd1::{Context as DeliveryContext, Purpose};
    use crate::protected_setup::network_store::fail_after_next_candidate;
    use ed25519_dalek::{Signer, SigningKey};
    use local_apps::{
        AppPermissions, ClientHandshake, LocalAppDraftEdit, Reply, Request, request_digest,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let (fixture, mut custody) = Fixture::new();
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding(10)).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    assert!(!network.test_managed_batch_occupancy(&account).unwrap());
    let key = SigningKey::from_bytes(&random());
    let public_key = key.verifying_key().to_bytes();
    let enrollment = network
        .preview_local_app_enrollment(
            &wallet,
            &session,
            &account,
            public_key,
            "S14 test app",
            AppPermissions {
                create_draft: true,
                ready: false,
                read_own_draft: false,
            },
        )
        .unwrap();
    let approval = wallet
        .authorize_sensitive(&session, enrollment.authorization_preview(), current())
        .unwrap();
    let proof = key.sign(&enrollment.enrollment_challenge().unwrap());
    network
        .apply_local_app_grant(
            &wallet,
            &session,
            &account,
            enrollment,
            &approval,
            Some(proof.to_bytes()),
        )
        .unwrap();

    // A concurrent selector advances the durable view even though the account
    // and configuration are unchanged. The older Settings view cannot revoke.
    let stale_revoke = network
        .preview_local_app_revocation(&wallet, &session, &account, public_key)
        .unwrap();
    let stale_approval = wallet
        .authorize_sensitive(&session, stale_revoke.authorization_preview(), current())
        .unwrap();
    let mut fresh = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    fresh.attach_native(&wallet, &session).unwrap();
    fresh.set_hide_amounts(random(), false).unwrap();
    assert!(
        network
            .local_app_grants(&wallet, &session, &account)
            .is_err()
    );
    assert!(
        network
            .apply_local_app_grant(
                &wallet,
                &session,
                &account,
                stale_revoke,
                &stale_approval,
                None,
            )
            .is_err()
    );
    assert!(!fresh.local_app_grants(&wallet, &session, &account).unwrap()[0].revoked);
    let mut network = fresh;

    let path = fixture.root.join("app/socket");
    let endpoint = network
        .bind_local_apps(&wallet, &session, &account, &path)
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (recipient_key, receiver) =
        signed_receiving_proposal(account.context(), now - 1, now + 60);
    let request = Request::CreateDraft {
        request_id: random(),
        receiver,
        asset: [0xff; 32],
        atoms: u64::MAX,
    };
    let client = ClientHandshake::connect(&path, public_key).unwrap();
    let hello = endpoint.accept().unwrap().unwrap().hello().unwrap();
    let challenge = network
        .challenge_local_app(&endpoint, &wallet, &session, &account, hello)
        .unwrap();
    let reply = client.challenge().unwrap().send(&key, &request).unwrap();
    let authenticated = challenge.authenticate().unwrap();

    let revoke = network
        .preview_local_app_revocation(&wallet, &session, &account, public_key)
        .unwrap();
    let approval = wallet
        .authorize_sensitive(&session, revoke.authorization_preview(), current())
        .unwrap();
    fail_after_next_candidate();
    network
        .finish_local_app(&endpoint, &wallet, &session, &account, authenticated)
        .unwrap();
    assert_eq!(reply.reply().unwrap(), Reply::Unavailable);
    assert!(
        network
            .apply_local_app_grant(&wallet, &session, &account, revoke, &approval, None)
            .unwrap()
            .revoked
    );

    let custody = ProtectedSetup::open(&fixture.directory, fixture.vault, current()).unwrap();
    let revision = NativeNetwork::pending_local_app_draft(&custody)
        .unwrap()
        .unwrap();
    drop(endpoint);
    drop(custody);
    wallet.close().unwrap();
    drop(network);

    assert!(matches!(
        NativeNetwork::open_saved(
            &fixture.directory,
            fixture.vault,
            current(),
            configuration(),
            Some(random())
        ),
        Err(WalletError::PersistenceUncertain)
    ));
    let mut custody = ProtectedSetup::open(&fixture.directory, fixture.vault, current()).unwrap();
    let store = custody.open_network_view(current(), b"").unwrap();
    assert!(
        store
            .reconcile_verified_draft(&account, [2; 32], None)
            .is_err()
    );
    assert_eq!(
        NativeNetwork::pending_local_app_draft(&custody).unwrap(),
        Some(revision)
    );
    let (_, owner_mutation) = store
        .reconcile_verified_draft(&account, [1; 32], None)
        .unwrap();
    assert!(owner_mutation.is_none());
    assert_eq!(NativeNetwork::pending_local_app_draft(&custody).unwrap(), None);
    drop(store);
    drop(custody);

    let mut network = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let retained = network
        .working_draft(&network.token().unwrap(), &account)
        .unwrap()
        .unwrap();
    assert_eq!(retained.revision, revision);
    assert!(matches!(retained.format, DraftFormat::ExternalApp));
    let selected_file = fixture.directory.join("network-view-v1");
    let before = fs::read(&selected_file).unwrap();
    assert!(matches!(
        network.test_managed_batch_occupancy(&account),
        Err(WalletError::RecoveryGuarded)
    ));
    assert_eq!(fs::read(&selected_file).unwrap(), before);
    assert!(!fixture.directory.join("network-view-v1-candidate").exists());
    let source = retained.app_source.as_ref().unwrap();
    assert_eq!(source.request_digest, request_digest(&request).unwrap());
    assert!(source.permission_revoked);
    assert!(!source.permission_unavailable);
    assert_eq!(retained.fields.rows[0].payment.amount, u64::MAX);
    assert_eq!(
        retained.fields.rows[0].payment.asset_hex,
        hex::encode([0xff; 32])
    );
    let recipient = retained.local_app_receiving_input(&account).unwrap();
    assert!(retained.signed_receiving_input(&account).is_err());
    let app_receipts = network.state.app_drafts.clone();
    let successor = random();
    let edit = |parent| LocalAppDraftEdit {
        id: retained.id,
        parent,
        revision: successor,
        atoms: 17,
        memo: String::new(),
        private_note: "Owner draft annotation".to_owned(),
    };
    assert!(
        network.prepare_local_app_draft_edit(&wallet, &session, &account, edit(random())).is_err()
    );
    assert!(
        network.edit_draft(
            &network.token().unwrap(), &account, retained.id, Some(revision), random(),
            retained.fields.clone(),
        ).is_err()
    );
    let prepared = network
        .prepare_local_app_draft_edit(&wallet, &session, &account, edit(revision))
        .unwrap();
    let edited_receipt = prepared.receipt();
    fail_after_next_candidate();
    assert!(network.edit_local_app_draft(
        &wallet, &session, &account, prepared, || Ok(()),
    ).is_err());
    let store = network.store.as_ref().unwrap().clone();
    let (_, owner_edit) = store.reconcile_verified_draft(&account, [1; 32], None).unwrap();
    assert_eq!(owner_edit.unwrap().operation(), successor);
    drop(store);
    drop(network);

    let mut network = NativeNetwork::open_saved(
        &fixture.directory, fixture.vault, current(), configuration(), None,
    ).unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let token = network.token().unwrap();
    let edited = network.working_draft(&token, &account).unwrap().unwrap();
    assert_eq!((edited.id, edited.parent, edited.revision), (retained.id, Some(revision), successor));
    assert_eq!(edited.selected_fee, None);
    assert_eq!(edited.fields.rows[0].input, retained.fields.rows[0].input);
    assert_eq!(edited.fields.rows[0].payment.asset_hex, retained.fields.rows[0].payment.asset_hex);
    assert_eq!(edited.fields.rows[0].payment.amount, 17);
    assert_eq!(edited.fields.private_note, "Owner draft annotation");
    assert!(edited.local_app_receiving_input(&account).unwrap() == recipient);
    assert_eq!(edited.app_source.as_ref(), Some(source));
    assert!(network.state.app_drafts == app_receipts);
    assert!(network.query_draft_mutation(&token, &account, edited_receipt).unwrap());
    assert!(network.discard_draft(&token, &account, retained.id, revision, random()).is_err());
    let context = account.context();
    let delivery = DeliveryContext::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let input = SignedInput::Receiving {
        bytes: &edited.fields.rows[0].input,
        intended_contact: recipient_key.public_key(),
        expected_delivery: &delivery,
    };
    assert!(
        network.prepare_batch(
            &token, &account, edited.id, edited.revision, &[input], now, &wallet, &session,
        ).is_err()
    );

    let discard = random();
    fail_after_next_candidate();
    assert!(network.discard_draft(&token, &account, retained.id, successor, discard).is_err());
    let store = network.store.as_ref().unwrap().clone();
    let (discarded, owner_discard) = store.reconcile_verified_draft(&account, [1; 32], None).unwrap();
    assert_eq!(owner_discard.unwrap().operation(), discard);
    let selected: State = serde_json::from_slice(discarded.bytes()).unwrap();
    assert!(selected.drafts.is_empty());
    assert!(selected.app_drafts == app_receipts);
    wallet.close().unwrap();
}

#[test]
fn managed_batch_candidate_recovers_exact_expansion_and_collapse() {
    use crate::native_share::encode_complete_receiving;
    use std::time::{SystemTime, UNIX_EPOCH};

    let (fixture, mut custody) = Fixture::new();
    let selected = binding(10);
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &selected).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (issuer, signed) = signed_receiving_proposal(selected.context, now - 2, now + 60);
    let checked = ReceivingDraftInput {
        destination: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
        delivery_generation: 1,
    };
    let row = DraftRow {
        input: encode_complete_receiving(&signed).unwrap(),
        payment: PaymentLeg {
            root_hex: hex::encode(issuer.public_key().contact_exchange_bytes()),
            asset_hex: hex::encode(cec_nam::note::NATIVE),
            amount: 17,
        },
    };
    let mut simple = Draft {
        id: NativeNetwork::share_draft_id(&account).unwrap(),
        revision: random(),
        parent: None,
        account: account.identity.clone(),
        fields: DraftFields {
            rows: vec![row.clone()],
            memo: String::new(),
            private_note: "local annotation".into(),
            request_id: None,
            fee: 0,
        },
        batch: None,
        repeat_payment: false,
        repeat_origin: None,
        receiving_input: Some(checked),
        fixed_request_input: None,
        composition: None,
    };
    let mut batch = simple.clone();
    batch.parent = Some(simple.revision);
    batch.revision = random();
    batch.receiving_input = None;
    batch.batch = Some(BatchDraft {
        fee_selected: false,
        receiving_inputs: Some(vec![checked, checked]),
    });
    let mut token = row;
    token.payment.asset_hex = hex::encode([12; 32]);
    batch.fields.rows.push(token.clone());

    let mut before = network.state.clone();
    before.drafts.push(simple.clone());
    network.commit(random(), random(), before.clone()).unwrap();
    let mut after = before.clone();
    after.drafts[0] = batch.clone();
    let intent = NativeNetwork::managed_batch_draft_intent(&batch).unwrap();
    let recognize = |after: &State, intent| {
        NativeNetwork::recognize_verified_draft_candidate(
            &encode(&before).unwrap(),
            &encode(after).unwrap(),
            &account,
            [1; 32],
            batch.revision,
            intent,
            None,
        )
    };
    let mut changed_first = after.clone();
    changed_first.drafts[0].fields.rows[0].payment.amount += 1;
    assert!(recognize(&changed_first, intent).is_err());
    assert!(recognize(&after, random()).is_err());
    let mut changed_annotation = after.clone();
    changed_annotation.drafts[0].fields.private_note.clear();
    assert!(
        recognize(
            &changed_annotation,
            NativeNetwork::managed_batch_draft_intent(&changed_annotation.drafts[0]).unwrap()
        )
        .is_err()
    );
    let expected = recognize(&after, intent).unwrap();

    crate::protected_setup::network_store::fail_after_next_candidate();
    assert!(matches!(
        network.commit(batch.revision, intent, after.clone()),
        Err(WalletError::PersistenceUncertain)
    ));
    let (protected, receipt) = network
        .store
        .as_ref()
        .unwrap()
        .reconcile_verified_draft(&account, [1; 32], None)
        .unwrap();
    assert_eq!(receipt.unwrap().operation(), expected.operation());
    assert!(
        protected
            .has_intent(expected.operation, expected.intent)
            .unwrap()
    );
    drop(network);

    let mut reopened = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    reopened.attach_native(&wallet, &session).unwrap();
    let view_token = reopened.token().unwrap();
    let view = reopened
        .working_draft(&view_token, &account)
        .unwrap()
        .unwrap();
    assert!(matches!(view.format, DraftFormat::ManagedBatch));
    let inputs = reopened
        .managed_batch_inputs(&view_token, &account, &view)
        .unwrap();
    assert_eq!(inputs.len(), 2);
    assert_eq!(inputs[0].raw_input_bytes(), simple.fields.rows[0].input);
    assert!(inputs[1].verify_receiving_envelope(now).is_ok());

    simple.parent = Some(batch.revision);
    simple.revision = random();
    simple.fields.rows = vec![token];
    let mut collapsed = after.clone();
    collapsed.drafts[0] = simple.clone();
    let collapse_intent = NativeNetwork::managed_batch_draft_intent(&simple).unwrap();
    let receipt = NativeNetwork::recognize_verified_draft_candidate(
        &encode(&after).unwrap(),
        &encode(&collapsed).unwrap(),
        &account,
        [1; 32],
        simple.revision,
        collapse_intent,
        None,
    )
    .unwrap();
    assert_eq!(receipt.operation(), simple.revision);
    reopened
        .commit(simple.revision, collapse_intent, collapsed)
        .unwrap();
    let view_token = reopened.token().unwrap();
    assert!(
        reopened
            .query_draft_mutation(&view_token, &account, expected)
            .unwrap()
    );
    let latest = reopened
        .working_draft(&view_token, &account)
        .unwrap()
        .unwrap();
    assert_eq!(latest.revision, simple.revision);
    assert!(matches!(latest.format, DraftFormat::VerifiedReceiving(_)));
    assert_eq!(
        latest.fields.rows[0].payment.asset_hex,
        hex::encode([12; 32])
    );
}

#[test]
fn sourced_single_row_recovers_only_the_managed_import_original() {
    use crate::{
        native_batch_import::ImportDialect, native_share::encode_complete_receiving,
        protected_setup::network_store::fail_after_next_candidate,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let (fixture, mut custody) = Fixture::new();
    let selected = binding(10);
    let mut network = NativeNetwork::open(&mut custody, current(), configuration()).unwrap();
    let account = AccountRoute::authenticate(&custody, &selected).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    network.attach_native(&wallet, &session).unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (issuer, signed) = signed_receiving_proposal(selected.context, now - 1, now + 60);
    let root = hex::encode(issuer.public_key().contact_exchange_bytes());
    let asset = hex::encode(cec_nam::note::NATIVE);
    let file =
        |newline| format!("recipient_root,asset_id,amount{newline}{root},{asset},17{newline}");
    let proposal = random();
    let original =
        batch_editor::test_import_provenance(ImportDialect::Csv, file("\n").as_bytes(), proposal);
    let changed_file =
        batch_editor::test_import_provenance(ImportDialect::Csv, file("\r\n").as_bytes(), proposal);
    let changed_edit =
        batch_editor::test_import_provenance(ImportDialect::Csv, file("\n").as_bytes(), random());
    let expectation = ReceivingDraftInput {
        destination: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
        delivery_generation: 1,
    };
    let draft = Draft {
        id: NativeNetwork::share_draft_id(&account).unwrap(),
        revision: random(),
        parent: None,
        account: account.identity.clone(),
        fields: DraftFields {
            rows: vec![DraftRow {
                input: encode_complete_receiving(&signed).unwrap(),
                payment: PaymentLeg {
                    root_hex: root,
                    asset_hex: asset,
                    amount: 17,
                },
            }],
            memo: String::new(),
            private_note: String::new(),
            request_id: None,
            fee: 0,
        },
        batch: None,
        repeat_payment: false,
        repeat_origin: None,
        receiving_input: Some(expectation),
        fixed_request_input: None,
        composition: Some(original),
    };
    let mut after = network.state.clone();
    after.drafts.push(draft.clone());
    let intent = NativeNetwork::managed_batch_draft_intent(&draft).unwrap();
    let plain_intent = NativeNetwork::draft_edit_intent(
        &account,
        draft.id,
        None,
        draft.revision,
        &draft.fields,
        Some(VerifiedDraftInput::Receiving(expectation)),
    )
    .unwrap();
    let selected_bytes = encode(&network.state).unwrap();
    let recognize = |after: &State, intent| {
        NativeNetwork::recognize_verified_draft_candidate(
            &selected_bytes,
            &encode(after).unwrap(),
            &account,
            [1; 32],
            draft.revision,
            intent,
            None,
        )
    };
    assert!(recognize(&after, plain_intent).is_err());
    for changed in [changed_file, changed_edit] {
        let mut mismatch = after.clone();
        mismatch.drafts[0].composition = Some(changed);
        assert!(recognize(&mismatch, intent).is_err());
    }
    let expected = recognize(&after, intent).unwrap();

    fail_after_next_candidate();
    assert!(matches!(
        network.commit(draft.revision, intent, after),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(network);
    wallet.close().unwrap();
    let mut custody = ProtectedSetup::open(&fixture.directory, fixture.vault, current()).unwrap();
    let store = custody
        .open_network_view(current(), &selected_bytes)
        .unwrap();
    let (_, receipt) = store
        .reconcile_verified_draft(&account, [1; 32], None)
        .unwrap();
    assert_eq!(receipt.unwrap().operation(), expected.operation());
    drop(store);
    drop(custody);

    let (wallet, session) = NativeWallet::begin_open(&fixture.directory, fixture.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    let mut network = NativeNetwork::open_saved(
        &fixture.directory,
        fixture.vault,
        current(),
        configuration(),
        None,
    )
    .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let token = network.token().unwrap();
    assert!(
        network
            .query_draft_mutation(&token, &account, expected)
            .unwrap()
    );
    let view = network.working_draft(&token, &account).unwrap().unwrap();
    assert_eq!(view.revision, draft.revision);
    assert_eq!(view.fields.rows[0].payment.amount, 17);
    assert!(matches!(view.format, DraftFormat::VerifiedReceiving(_)));
}
