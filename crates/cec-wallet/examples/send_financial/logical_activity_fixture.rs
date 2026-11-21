//! Ordinary W21 Activity consumer for the stopped W16 atomic and split owners.
//! The launcher gives this process private copies at the original bound paths.
#[path = "logical_activity_fixture/history_export.rs"]
mod history_export;

use super::*;
use cec_wallet::{
    native_network::{
        ActivityAnnotation, ActivityAnnotationEdit, ActivityAnnotationText, NativeActivityBody,
        NativeActivityFilter, NativeActivityGap, NativeActivityKey, NativeActivityWindow,
        NativeLogicalActivityDetail, NativeLogicalActivityKind, NativeLogicalActivityStatus,
    },
    native_session::PersonalRecords,
    pndr_api::InitialProtection,
    runtime_client::RuntimeClient,
    runtime_ipc::ResponseStatus,
};

use std::{collections::BTreeMap, os::unix::fs::MetadataExt};

const PRIMARY: Id = [0x33; 32];
const FOREIGN: Id = [0x38; 32];
const LABEL: &str = "fixture private label";
const NOTE: &str = "fixture private note";
const UPDATE: &str = "fixture updated private note";

fn fixture_configuration(context: AccountContext) -> NetworkConfiguration {
    NetworkConfiguration::new(
        vec![
            InstalledNetwork {
                id: PRIMARY,
                label: "S05 signed archived fixture".into(),
                context,
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
            InstalledNetwork {
                id: FOREIGN,
                label: "S01 refusal context".into(),
                context: AccountContext {
                    configuration: FOREIGN,
                    ..context
                },
                kind: NetworkKind::Testnet,
                enabled: true,
                release_qualified: true,
            },
        ],
        ReleaseDefault::PublicTestnet { testnet: PRIMARY },
    )
    .unwrap()
}

fn open(env: &SetupEnvironment<'_>, role: Role) -> Owner {
    open_retained_role_with_configuration(env, role, fixture_configuration)
}

fn managed(owner: &Owner) -> Arc<RuntimeClient> {
    let account = &owner.request.directory;
    let state = account.join("runtime-client");
    if !state.exists() {
        mkdir(&state);
    }
    Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &account.join("client.sock"), &state)
            .unwrap(),
    )
}

fn acquire(
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    client: &Arc<RuntimeClient>,
    personal: Option<&PersonalRecords>,
) -> NativeActivityWindow {
    let retained = owner
        .wallet
        .open_retained_activity_owner(&owner.session, &env.genesis)
        .unwrap();
    owner
        .network
        .acquire_retained_activity(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            personal,
            &retained,
        )
        .unwrap()
}

fn page<T>(
    owner: &Owner,
    client: &RuntimeClient,
    personal: Option<&PersonalRecords>,
    window: &NativeActivityWindow,
    filter: &NativeActivityFilter,
    f: impl FnOnce(cec_wallet::native_network::NativeLogicalActivityPage<'_>) -> T,
) -> cec_wallet::Result<T> {
    owner.network.publish_logical_activity_page(
        &owner.wallet,
        &owner.session,
        &owner.account,
        client,
        personal,
        window,
        filter,
        32,
        None,
        f,
    )
}

fn detail<T>(
    owner: &Owner,
    client: &RuntimeClient,
    personal: Option<&PersonalRecords>,
    window: &NativeActivityWindow,
    key: &NativeActivityKey,
    f: impl FnOnce(&NativeLogicalActivityDetail) -> T,
) -> T {
    owner
        .network
        .publish_logical_activity_detail(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            personal,
            window,
            key,
            f,
        )
        .unwrap()
}

fn check_original(
    detail: &NativeLogicalActivityDetail,
    expected: &Value,
    legs: usize,
    principal: (u128, u128),
) {
    assert_eq!(detail.row.status, NativeLogicalActivityStatus::Confirmed);
    assert_eq!(
        detail.row.original_id.as_deref(),
        expected["original_id"].as_str()
    );
    assert_eq!(
        detail.row.transaction_id.as_deref(),
        expected["committed_transaction_id"].as_str()
    );
    assert_eq!(
        detail.row.dates.authenticated_height,
        expected["verified_height"].as_u64()
    );
    let NativeActivityBody::Outgoing(outgoing) = &detail.body else {
        panic!("native original has no outgoing evidence");
    };
    assert_eq!(
        hex::encode(outgoing.request_hash),
        expected["request_sha256"].as_str().unwrap()
    );
    assert_eq!(outgoing.recipients.len(), legs);
    let mut amounts = BTreeMap::new();
    for recipient in &outgoing.recipients {
        *amounts.entry(recipient.asset.as_str()).or_insert(0u128) +=
            recipient.amount.exact().unwrap().atomic().0;
    }
    assert_eq!(amounts.len(), 2);
    assert_eq!(amounts[hex::encode(NATIVE).as_str()], principal.0);
    assert_eq!(amounts[hex::encode([0x31u8; 32]).as_str()], principal.1);
    assert!(detail.row.dates.retained_at_local_unix.is_none());
    assert!(detail.row.dates.observed_at_local_unix.is_some());
    let encoded = serde_json::to_string(detail).unwrap();
    for nullifier in expected["actual_input_nullifiers"].as_array().unwrap() {
        assert!(!encoded.contains(nullifier.as_str().unwrap()));
    }
    assert!(outgoing.initial_protection == InitialProtection::Established);
    let fee = outgoing.fees.collected.as_ref().unwrap();
    assert_eq!(fee.fee_cec.exact().unwrap().atomic().0, 1);
    assert_eq!(
        Some(fee.checkpoint.height),
        expected["verified_height"].as_u64()
    );
    assert!(outgoing.proof_dispatched);
    assert!(matches!(
        outgoing.historical_transport,
        Some(ResponseStatus::Unknown)
    ));
}

fn verify_history(
    env: &SetupEnvironment<'_>,
    expected: &Value,
    through_successor: bool,
) -> (Value, VerifiedReplay) {
    let height = expected["verified_height"].as_u64().unwrap();
    let parts = expected["parts"].as_array().unwrap();
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        height + u64::from(through_successor),
    )
    .unwrap();
    let follow_on = if through_successor {
        replay.blocks().last().unwrap().clone()
    } else {
        replay
            .verify_follow_on_until(
                &env.genesis,
                env.history_helper,
                env.engine_genesis,
                env.history_blocks,
                Instant::now() + Duration::from_secs(60),
            )
            .unwrap()
    };
    assert_eq!(follow_on.height, height + 1);
    let cut = &replay.blocks()[usize::try_from(height - 1).unwrap()];
    assert_eq!(cut.height, height);
    let ledger = replay.ledger();
    assert_eq!(ledger.committed_payments().len(), parts.len());
    assert_eq!(ledger.collected_fees(), parts.len() as u128);
    for part in parts {
        let tx = cec_api::id(part["committed_transaction_id"].as_str().unwrap()).unwrap();
        let inclusion = part["verified_height"].as_u64().unwrap();
        assert_eq!(ledger.applied().get(&tx).unwrap().0, inclusion);
    }
    let signed = json!({
        "height": height,
        "native_tip": hex::encode(cut.block_hash),
        "state": hex::encode(cut.state_hash),
        "follow_on": follow_on.height,
        "follow_on_hash": hex::encode(follow_on.block_hash),
        "verified_payments": parts.len(),
        "collected_cec": ledger.collected_fees().to_string(),
    });
    (signed, replay)
}

fn financial_row(
    owner: &Owner,
    client: &RuntimeClient,
    personal: Option<&PersonalRecords>,
    window: &NativeActivityWindow,
    expected: &Value,
) -> (NativeActivityKey, Value) {
    let parts = expected["parts"].as_array().unwrap();
    let split = parts.len() > 1;
    let shape = if split {
        NativeLogicalActivityKind::SplitPayment
    } else {
        NativeLogicalActivityKind::Payment
    };
    let filter = NativeActivityFilter::default();
    let key = page(owner, client, personal, window, &filter, |page| {
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].kind, shape);
        assert!(page.next.is_none());
        assert!(!page.coverage.may_have_more_owner_history);
        assert!(page.coverage.incoming_partial);
        assert!(matches!(
            page.coverage.staking,
            NativeActivityGap::StakingOwnerUnavailable
        ));
        assert!(matches!(
            page.coverage.swaps,
            NativeActivityGap::SwapOwnerUnavailable
        ));
        assert!(matches!(
            page.coverage.supply,
            NativeActivityGap::SupplyOwnerUnavailable
        ));
        page.rows[0].key
    })
    .unwrap();
    assert!(
        owner
            .network
            .publish_logical_activity_page(
                &owner.wallet,
                &owner.session,
                &owner.account,
                client,
                personal,
                window,
                &filter,
                33,
                None,
                refuse,
            )
            .is_err()
    );
    let data = detail(owner, client, personal, window, &key, |detail| {
        if split {
            let NativeActivityBody::Split(batch) = &detail.body else {
                panic!("split original has no protected membership");
            };
            assert_eq!(batch.parts.len(), parts.len());
            assert_eq!(
                batch
                    .collected_fee_cec
                    .as_ref()
                    .unwrap()
                    .exact()
                    .unwrap()
                    .atomic()
                    .0,
                2
            );
            for (part, expected) in batch.parts.iter().zip(parts) {
                assert_eq!(part.original_id, expected["original_id"].as_str().unwrap());
                assert_eq!(
                    part.request_hash.map(hex::encode).as_deref(),
                    expected["request_sha256"].as_str()
                );
                let original = part.operation.as_ref().unwrap();
                check_original(original, expected, 2, (10, 30));
            }
        } else {
            check_original(detail, &parts[0], 4, (6, 22));
        }
        let mut data = serde_json::to_value(detail).unwrap();
        data.as_object_mut().unwrap().remove("annotation");
        data
    });
    let exact = NativeActivityFilter {
        search: parts.last().unwrap()["original_id"]
            .as_str()
            .unwrap()
            .into(),
        kind: Some(shape),
        ..Default::default()
    };
    assert_eq!(
        page(owner, client, personal, window, &exact, |page| page
            .rows
            .len())
        .unwrap(),
        1
    );
    let not_indexed = NativeActivityFilter {
        search: "S05 LOCAL ONLY".into(),
        ..Default::default()
    };
    assert_eq!(
        page(owner, client, personal, window, &not_indexed, |page| page
            .rows
            .len())
        .unwrap(),
        0
    );
    (key, data)
}

fn refuse(_: cec_wallet::native_network::NativeLogicalActivityPage<'_>) {
    panic!("invalid Activity publication");
}

fn edit(
    owner: &Owner,
    client: &RuntimeClient,
    personal: &PersonalRecords,
    window: &NativeActivityWindow,
    key: &NativeActivityKey,
    edit: &ActivityAnnotationEdit,
) -> cec_wallet::Result<Id> {
    owner
        .network
        .edit_activity_annotation(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            personal,
            window,
            key,
            edit,
        )
        .map(|changed| changed.exact().unwrap().revision)
}

fn serial_result(evidence: &Path, file: &str, data: &Value) {
    put(
        &evidence.join(file),
        &serde_json::to_vec_pretty(data).unwrap(),
    );
}

fn head_refusal(env: &SetupEnvironment<'_>, evidence: &Path) {
    let owner = open(env, Role::Payer);
    let client = managed(&owner);
    let window = acquire(&owner, env, &client, None);
    let filter = NativeActivityFilter::default();
    assert_eq!(
        page(&owner, &client, None, &window, &filter, |page| page
            .rows
            .len())
        .unwrap(),
        1
    );
    let keyring = owner.request.directory.join("keyring");
    let head = keyring.join("current-head");
    let original = keyring.join("s01-disposable-head-test-original");
    let mut damaged = fs::read(&head).unwrap();
    damaged[0] ^= 1;
    fs::rename(&head, &original).unwrap();
    put(&head, &damaged);
    let denied = page(&owner, &client, None, &window, &filter, |_| ()).is_err();
    fs::rename(&original, &head).unwrap();
    assert!(denied);
    let window = acquire(&owner, env, &client, None);
    assert_eq!(
        page(&owner, &client, None, &window, &filter, |page| page
            .rows
            .len())
        .unwrap(),
        1
    );
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert!(owner.wallet.close().unwrap().is_none());
    serial_result(
        evidence,
        "head-refusal.json",
        &json!({
            "disposable_copy_only": true,
            "stale_financial_head_publication_refused": true,
            "exact_head_restored_and_reopened": true,
            "financial_dispatch_attempts_and_writes": [0, 0],
            "no_runtime_actor": true,
        }),
    );
}

pub(super) fn run(selection: &Path, selected: &Value, workers: &Workers, phase: &str) {
    assert!(matches!(
        fixture(),
        Fixture::S05AtomicRepair | Fixture::S05SplitRepair
    ));
    let helper: cec_wallet::pndr_owner_runtime::PinnedFile =
        serde_json::from_value(selected["history_helper"].clone()).unwrap();
    checked_pin(&helper);
    checked_pin(&workers.archive);
    let evidence_variable = if phase == "w21-history-export" {
        "CEC_S02_EXPORT_EVIDENCE"
    } else {
        "CEC_S01_ACTIVITY_EVIDENCE"
    };
    let evidence = std::env::var_os(evidence_variable)
        .map(PathBuf::from)
        .unwrap();
    let copy = evidence.join("custody-copy");
    assert_eq!(evidence.canonicalize().unwrap(), evidence);
    assert_eq!(copy.canonicalize().unwrap(), copy);
    assert_ne!(root(), copy);
    let cloned = fs::metadata(copy).unwrap();
    let bound = fs::metadata(root()).unwrap();
    assert_eq!((cloned.dev(), cloned.ino()), (bound.dev(), bound.ino()));
    let (genesis, engine, blocks) = batch_fixture::retained_genesis(&helper.path);
    let env = SetupEnvironment {
        genesis,
        history_helper: &helper.path,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let finality: Value =
        serde_json::from_slice(&fs::read(root().join("s05-financial-final.json")).unwrap())
            .unwrap();
    let split = fixture() == Fixture::S05SplitRepair;
    if phase == "w21-history-export" {
        return history_export::run(&env, &evidence, &finality, split);
    }
    if phase == "w21-activity-head-refusal" {
        assert!(!split);
        return head_refusal(&env, &evidence);
    }
    if phase == "w21-activity-cold" {
        assert!(!split);
        let mut owner = open(&env, Role::Payer);
        let personal = owner
            .wallet
            .open_personal_records(&owner.session, credential())
            .unwrap();
        let client = managed(&owner);
        let window = acquire(&owner, &env, &client, Some(&personal));
        let (key, _) = financial_row(&owner, &client, Some(&personal), &window, &finality);
        let latest: Value =
            serde_json::from_slice(&fs::read(evidence.join("atomic-warm.json")).unwrap()).unwrap();
        assert_ne!(latest["pid"], json!(std::process::id()));
        detail(&owner, &client, Some(&personal), &window, &key, |detail| {
            let Some(ActivityAnnotation::Present { revision, text }) =
                detail.annotation.exact().and_then(Option::as_ref)
            else {
                panic!("cold process lost protected annotation");
            };
            assert_eq!(latest["annotation_revision"], json!(revision));
            assert_eq!(text.friendly_label.as_deref(), Some(LABEL));
            assert_eq!(text.note, UPDATE);
        });
        let revision: Id = serde_json::from_value(latest["annotation_revision"].clone()).unwrap();
        let remove = ActivityAnnotationEdit {
            request_id: random(),
            expected_revision: Some(revision),
            value: None,
        };
        let removed = edit(&owner, &client, &personal, &window, &key, &remove).unwrap();
        let new = acquire(&owner, &env, &client, Some(&personal));
        assert_eq!(
            edit(&owner, &client, &personal, &new, &key, &remove).unwrap(),
            removed
        );
        let new = acquire(&owner, &env, &client, Some(&personal));
        detail(&owner, &client, Some(&personal), &new, &key, |detail| {
            assert!(
                matches!(detail.annotation.exact(), Some(Some(ActivityAnnotation::Removed { revision })) if *revision == removed)
            );
        });
        assert_eq!(client.financial_dispatch_counts(), (0, 0));
        assert!(owner.wallet.close().unwrap().is_none());
        serial_result(
            &evidence,
            "atomic-cold.json",
            &json!({
                "pid": std::process::id(),
                "annotation_reopened": true,
                "exact_removal_replay": true,
                "removal_revision": removed,
                "financial_dispatch_attempts_and_writes": [0, 0],
                "no_runtime_actor": true,
            }),
        );
        return;
    }

    let (signed, _) = verify_history(&env, &finality, false);
    let owner = open(&env, Role::Payer);
    let client = managed(&owner);
    let window = acquire(&owner, &env, &client, None);
    let (_, data) = financial_row(&owner, &client, None, &window, &finality);
    if split {
        assert_eq!(client.financial_dispatch_counts(), (0, 0));
        assert!(owner.wallet.close().unwrap().is_none());
        serial_result(
            &evidence,
            "split-warm.json",
            &json!({
                "pid": std::process::id(), "signed": signed, "logical": data,
                "financial_dispatch_attempts_and_writes": [0, 0],
                "no_runtime_actor": true,
            }),
        );
        return;
    }

    // Independently authenticated methods open changes protected CURRENT by
    // initializing the original personal store. It never carries financial role.
    let directory = owner.request.directory.parent().unwrap();
    let (mut methods, method_session) = NativeWallet::begin_open(directory, owner.vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    assert!(
        methods
            .open_retained_activity_owner(&method_session, &env.genesis)
            .is_err()
    );
    let method_records = methods
        .open_personal_records(&method_session, credential())
        .unwrap();
    drop(method_records);
    assert!(
        page(
            &owner,
            &client,
            None,
            &window,
            &NativeActivityFilter::default(),
            |_| ()
        )
        .is_err()
    );
    methods.close().unwrap();
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    owner.wallet.close().unwrap();

    let mut owner = open(&env, Role::Payer);
    let personal = owner
        .wallet
        .open_personal_records(&owner.session, credential())
        .unwrap();
    let client = managed(&owner);
    let window = acquire(&owner, &env, &client, Some(&personal));
    let (key, _) = financial_row(&owner, &client, Some(&personal), &window, &finality);
    let foreign = open(&env, Role::Recipient);
    let other_client = managed(&foreign);
    let filter = NativeActivityFilter::default();

    assert!(
        owner
            .network
            .publish_logical_activity_page(
                &owner.wallet,
                &owner.session,
                &foreign.account,
                &client,
                Some(&personal),
                &window,
                &filter,
                32,
                None,
                refuse,
            )
            .is_err()
    );
    assert!(
        page(
            &owner,
            &other_client,
            Some(&personal),
            &window,
            &filter,
            refuse
        )
        .is_err()
    );
    foreign.wallet.close().unwrap();

    owner.network.select(random(), FOREIGN).unwrap();
    let retained = owner
        .wallet
        .open_retained_activity_owner(&owner.session, &env.genesis)
        .unwrap();
    assert!(
        owner
            .network
            .acquire_retained_activity(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                Some(&personal),
                &retained,
            )
            .is_err()
    );
    owner.network.select(random(), PRIMARY).unwrap();
    assert!(page(&owner, &client, Some(&personal), &window, &filter, refuse).is_err());

    let window = acquire(&owner, &env, &client, Some(&personal));
    let create = ActivityAnnotationEdit {
        request_id: random(),
        expected_revision: None,
        value: Some(ActivityAnnotationText {
            friendly_label: Some(LABEL.into()),
            note: NOTE.into(),
        }),
    };
    let first = edit(&owner, &client, &personal, &window, &key, &create).unwrap();
    let window = acquire(&owner, &env, &client, Some(&personal));
    let conflict = ActivityAnnotationEdit {
        request_id: random(),
        expected_revision: None,
        value: Some(ActivityAnnotationText {
            friendly_label: None,
            note: "stale overwrite".into(),
        }),
    };
    assert!(edit(&owner, &client, &personal, &window, &key, &conflict).is_err());
    let window = acquire(&owner, &env, &client, Some(&personal));
    let update = ActivityAnnotationEdit {
        request_id: random(),
        expected_revision: Some(first),
        value: Some(ActivityAnnotationText {
            friendly_label: Some(LABEL.into()),
            note: UPDATE.into(),
        }),
    };
    let revision = edit(&owner, &client, &personal, &window, &key, &update).unwrap();
    let window = acquire(&owner, &env, &client, Some(&personal));
    assert_eq!(
        edit(&owner, &client, &personal, &window, &key, &create).unwrap(),
        first
    );
    let window = acquire(&owner, &env, &client, Some(&personal));
    detail(&owner, &client, Some(&personal), &window, &key, |detail| {
        assert!(
            matches!(detail.annotation.exact(), Some(Some(ActivityAnnotation::Present { revision: current, text })) if *current == revision && text.note == UPDATE)
        );
    });
    owner.network.set_hide_amounts(random(), true).unwrap();
    let hidden = acquire(&owner, &env, &client, Some(&personal));
    detail(&owner, &client, Some(&personal), &hidden, &key, |detail| {
        let NativeActivityBody::Outgoing(outgoing) = &detail.body else {
            panic!("hidden original disappeared");
        };
        assert!(detail.annotation.exact().is_none());
        assert!(
            outgoing
                .recipients
                .iter()
                .all(|leg| leg.amount.exact().is_none())
        );
        assert!(outgoing.fees.approved_cec.exact().is_none());
        assert!(
            outgoing
                .fees
                .collected
                .as_ref()
                .unwrap()
                .fee_cec
                .exact()
                .is_none()
        );
        let raw = serde_json::to_string(detail).unwrap();
        assert!(!raw.contains(LABEL) && !raw.contains(UPDATE));
    });
    owner.network.set_hide_amounts(random(), false).unwrap();
    let window = acquire(&owner, &env, &client, Some(&personal));
    assert!(owner.wallet.lock().unwrap().is_none());
    assert!(page(&owner, &client, Some(&personal), &window, &filter, refuse).is_err());
    assert!(edit(&owner, &client, &personal, &window, &key, &update).is_err());
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    serial_result(
        &evidence,
        "atomic-warm.json",
        &json!({
            "pid": std::process::id(), "signed": signed, "logical": data,
            "refused": ["methods_only", "foreign_account", "foreign_managed_client", "full_context",
                "a_to_b_to_a", "external_current", "stale_revision", "after_lock"],
            "hidden_before_serialization": true,
            "annotation_revision": revision,
            "financial_dispatch_attempts_and_writes": [0, 0],
                "no_runtime_actor": true,
        }),
    );
    let cold = Command::new(std::env::current_exe().unwrap())
        .arg(selection)
        .args(["--phase", "w21-activity-cold"])
        .status()
        .unwrap();
    assert!(cold.success());
}
