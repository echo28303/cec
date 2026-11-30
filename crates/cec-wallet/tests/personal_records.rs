//! Normal-library local metadata and immutable intent. No service or payment is run.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_session::{LifecycleEvent, NativeWallet, PersonalValueView},
    personal_records::{
        Appearance, ContactDestination, ContactProvenance, PersonalMutation, PersonalValue,
    },
    pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance},
    protected_setup::{Credential, ProtectedSetup, Protection},
    runtime_client::RuntimeClient,
};
use cec_wallet_catalog::ImportedIdentity;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};

const MARKER: &str = "S02_PRIVATE_ORDINARY_LIBRARY_MARKER";
struct Scratch(PathBuf);
fn current() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: b"S02 local custody",
    }
}
fn create(path: &Path, id: [u8; 32]) {
    let mut custody = ProtectedSetup::create(
        path,
        id,
        Protection::Password {
            slot: [2; 16],
            password: b"S02 local custody",
        },
        [3; 32],
        [4; 32],
        "Catalog-owned account label",
    )
    .unwrap();
    custody.allocate_initial_catalog(current()).unwrap();
}
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, path: &Path, result: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                visit(root, &path, result);
            } else {
                assert!(kind.is_file());
                result.insert(
                    path.strip_prefix(root).unwrap().to_owned(),
                    fs::read(path).unwrap(),
                );
            }
        }
    }
    let mut result = BTreeMap::new();
    visit(root, root, &mut result);
    result
}
fn mutation(id: u8, value: PersonalValue) -> PersonalMutation {
    PersonalMutation {
        request_id: [id; 32],
        record_id: [id; 32],
        expected_parent: None,
        value: Some(value),
    }
}
fn destination(seed: u8) -> ContactDestination {
    let mut recipient = [0; 32];
    recipient[0] = seed;
    ContactDestination {
        recipient,
        identity: ImportedIdentity {
            owner: [seed; 32],
            network: [seed + 10; 32],
            configuration: [seed + 20; 32],
            profile: [seed + 30; 32],
            genesis: [seed + 40; 32],
        },
    }
}
fn quote() -> Quote {
    Quote {
        admission: None,
        quote_id: "01".repeat(32),
        legs: vec![QuoteLeg {
            payment: PaymentLeg {
                root_hex: {
                    let mut id = [0; 32];
                    id[0] = 7;
                    hex::encode(id)
                },
                asset_hex: "03".repeat(32),
                amount: 41,
            },
            bundle_id_hex: "04".repeat(32),
            policy_commitment_hex: "05".repeat(32),
            bundle_generation: 1,
        }],
        reviewed_changes: None,
        sender_bundle_id_hex: "06".repeat(32),
        sender_policy_commitment_hex: "07".repeat(32),
        sender_bundle_generation: 1,
        network_hex: hex::encode([22; 32]),
        config_hex: hex::encode([23; 32]),
        profile_hex: hex::encode([24; 32]),
        genesis_hex: hex::encode([25; 32]),
        fee: 1,
        memo: "original exact memo".into(),
        request_id: None,
        valid_until: 100,
        service_allowance: ServiceAllowance::Covered,
    }
}
#[test]
fn normal_library_personal_records_are_durable_private_and_non_authoritative() {
    // Retained S05 state stays inside the selected checkout, including failures.
    let base =
        PathBuf::from(std::env::var_os("CEC_S05_ROOT").expect("explicit private S05 scratch root"));
    assert!(base.is_absolute());
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)
        .unwrap();
    assert_eq!(fs::metadata(&base).unwrap().permissions().mode() & 0o077, 0);
    let root = Scratch(base.join(format!(
        "personal-{}-{}",
        std::process::id(),
        hex::encode(cec_wallet::personal_records::random_id().unwrap())
    )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let directory = root.0.join("a");
    let b_directory = root.0.join("b");
    create(&directory, [1; 32]);
    create(&b_directory, [9; 32]);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let (mut b, b_session) = NativeWallet::begin_open(&b_directory, [9; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    assert!(wallet.open_personal_records(&b_session, current()).is_err());
    let records = wallet.open_personal_records(&session, current()).unwrap();
    let b_records = b.open_personal_records(&b_session, current()).unwrap();
    assert!(wallet.personal_records(&b_session, &records).is_err());
    assert!(b.personal_records(&b_session, &records).is_err());
    assert_eq!(
        wallet
            .personal_records(&session, &records)
            .unwrap()
            .summary
            .live_records,
        0
    );
    let identity = ImportedIdentity {
        owner: [21; 32],
        network: [22; 32],
        configuration: [23; 32],
        profile: [24; 32],
        genesis: [25; 32],
    };
    let requests = [
        mutation(
            31,
            PersonalValue::WalletLabel {
                label: MARKER.into(),
            },
        ),
        mutation(
            32,
            PersonalValue::Contact {
                name: MARKER.into(),
                recipient: {
                    let mut id = [0; 32];
                    id[0] = 7;
                    id
                },
                identity: identity.clone(),
                provenance: ContactProvenance::ImportedAdvisory,
                additional_destinations: vec![destination(8)],
                favorite: true,
                private_note: "S05 private contact note".into(),
            },
        ),
        mutation(
            33,
            PersonalValue::Note {
                account: None,
                text: MARKER.into(),
                categories: vec![],
            },
        ),
        mutation(
            34,
            PersonalValue::Category {
                name: "private category".into(),
            },
        ),
        mutation(
            35,
            PersonalValue::Preference {
                appearance: Appearance::Dark,
            },
        ),
    ];
    for request in &requests {
        wallet
            .mutate_personal_records(&session, &records, request)
            .unwrap();
    }
    // Explicit native contact save is searchable by name or private note only
    // within this live authenticated capability. No recipient acceptance exists.
    let found = wallet
        .search_contacts(&session, &records, "PRIVATE CONTACT NOTE", true, 32)
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, [32; 32]);
    assert!(matches!(&found[0].value, Some(PersonalValueView::Contact {
        additional_destinations, favorite: true, private_note, ..
    }) if additional_destinations.len() == 1 && private_note == "S05 private contact note"));
    assert_eq!(
        wallet
            .search_contacts(&session, &records, "", false, 1)
            .unwrap(),
        found
    );
    assert!(
        wallet
            .search_contacts(&session, &records, "no matching private value", false, 32)
            .unwrap()
            .is_empty()
    );
    for (query, limit) in [("", 0), ("", 33), ("\n", 1), (&"x".repeat(257), 1)] {
        assert!(
            wallet
                .search_contacts(&session, &records, query, false, limit)
                .is_err()
        );
    }
    assert!(
        wallet
            .search_contacts(&b_session, &records, "", false, 1)
            .is_err()
    );
    assert!(
        b.search_contacts(&b_session, &records, "", false, 1)
            .is_err()
    );
    assert!(
        b.search_contacts(&b_session, &b_records, "", false, 1)
            .unwrap()
            .is_empty()
    );
    // Retain a real canonical typed quote before metadata changes. This is DATA
    // only: no runtime, recipient verification, financial approval or IPC runs.
    let intent_state = root.0.join("intent");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&intent_state)
        .unwrap();
    let client = RuntimeClient::open(&root.0.join("absent.sock"), &intent_state).unwrap();
    let original_quote = quote();
    assert!(original_quote.valid());
    let command_id = "11".repeat(16);
    let retained = client
        .retain_contact_confirmation(command_id.clone(), original_quote.clone())
        .unwrap();
    let request_file = client.request_file(&retained).unwrap();
    let original_request = fs::read(&request_file).unwrap();
    let initial = wallet.personal_records(&session, &records).unwrap();
    assert_eq!(initial.summary.live_records, 5);
    assert_eq!(initial.summary.version, 2);
    assert_eq!(initial.summary.conflicts, 0);
    assert_eq!(
        wallet
            .mutate_personal_records(&session, &records, &requests[2])
            .unwrap()
            .summary,
        initial.summary
    );
    let mut changed = requests[2].clone();
    changed.value = Some(PersonalValue::Note {
        account: None,
        text: "changed same request".into(),
        categories: vec![],
    });
    assert!(
        wallet
            .mutate_personal_records(&session, &records, &changed)
            .is_err()
    );
    // The referenced contact's destination/context is stable. Retargeting
    // refuses, while a private display edit cannot alter retained payment terms.
    let contact_head = initial
        .records
        .iter()
        .find(|r| r.id == [32; 32])
        .unwrap()
        .revision;
    let mut replacement_recipient = [0; 32];
    replacement_recipient[0] = 8;
    let mut replacement_context = identity;
    replacement_context.network = [26; 32];
    let retarget = PersonalMutation {
        request_id: [43; 32],
        record_id: [32; 32],
        expected_parent: Some(contact_head),
        value: Some(PersonalValue::Contact {
            name: "changed private contact".into(),
            recipient: replacement_recipient,
            identity: replacement_context,
            provenance: ContactProvenance::UserEntered,
            additional_destinations: vec![],
            favorite: false,
            private_note: String::new(),
        }),
    };
    let before_retarget = files(&directory);
    assert!(
        wallet
            .mutate_personal_records(&session, &records, &retarget)
            .is_err()
    );
    assert!(
        files(&directory) == before_retarget,
        "refused retarget changed selected bytes"
    );
    let mut original_recipient = [0; 32];
    original_recipient[0] = 7;
    wallet
        .mutate_personal_records(
            &session,
            &records,
            &PersonalMutation {
                request_id: [44; 32],
                record_id: [32; 32],
                expected_parent: Some(contact_head),
                value: Some(PersonalValue::Contact {
                    name: "changed private contact".into(),
                    recipient: original_recipient,
                    identity,
                    provenance: ContactProvenance::ImportedAdvisory,
                    additional_destinations: vec![destination(8), destination(9)],
                    favorite: false,
                    private_note: "S05 edited private contact note".into(),
                }),
            },
        )
        .unwrap();
    assert!(
        wallet
            .search_contacts(&session, &records, "", true, 32)
            .unwrap()
            .is_empty()
    );
    let edited = wallet
        .search_contacts(&session, &records, "EDITED PRIVATE", false, 32)
        .unwrap();
    assert_eq!(edited.len(), 1);
    assert!(matches!(&edited[0].value, Some(PersonalValueView::Contact {
        additional_destinations, favorite: false, private_note, ..
    }) if additional_destinations.len() == 2 && private_note == "S05 edited private contact note"));
    // Invalid metadata never changes the encrypted saved state or its head.
    let head = edited[0].revision;
    for invalid in [
        PersonalValue::Contact {
            name: "duplicate".into(),
            recipient: original_recipient,
            identity,
            provenance: ContactProvenance::UserEntered,
            additional_destinations: vec![destination(8), destination(8)],
            favorite: false,
            private_note: String::new(),
        },
        PersonalValue::Contact {
            name: "oversize".into(),
            recipient: original_recipient,
            identity,
            provenance: ContactProvenance::UserEntered,
            additional_destinations: (8..16).map(destination).collect(),
            favorite: false,
            private_note: String::new(),
        },
        PersonalValue::Contact {
            name: "control note".into(),
            recipient: original_recipient,
            identity,
            provenance: ContactProvenance::UserEntered,
            additional_destinations: vec![],
            favorite: false,
            private_note: "private\0note".into(),
        },
    ] {
        let before = files(&directory);
        assert!(
            wallet
                .mutate_personal_records(
                    &session,
                    &records,
                    &PersonalMutation {
                        request_id: [45; 32],
                        record_id: [32; 32],
                        expected_parent: Some(head),
                        value: Some(invalid),
                    }
                )
                .is_err()
        );
        assert!(
            files(&directory) == before,
            "invalid contact changed saved state"
        );
    }
    let prior = initial
        .records
        .iter()
        .find(|r| r.id == [33; 32])
        .unwrap()
        .revision;
    let update = PersonalMutation {
        request_id: [36; 32],
        record_id: [33; 32],
        expected_parent: Some(prior),
        value: Some(PersonalValue::Note {
            account: None,
            text: "later private value".into(),
            categories: vec![],
        }),
    };
    let updated = wallet
        .mutate_personal_records(&session, &records, &update)
        .unwrap();
    let mut stale = update.clone();
    stale.request_id = [37; 32];
    assert!(
        wallet
            .mutate_personal_records(&session, &records, &stale)
            .is_err()
    );
    let tombstone = PersonalMutation {
        request_id: [38; 32],
        record_id: [34; 32],
        expected_parent: Some(
            updated
                .records
                .iter()
                .find(|r| r.id == [34; 32])
                .unwrap()
                .revision,
        ),
        value: None,
    };
    let final_view = wallet
        .mutate_personal_records(&session, &records, &tombstone)
        .unwrap();
    assert_eq!(final_view.summary.live_records, 4);
    assert_eq!(final_view.summary.tombstones, 1);
    b.mutate_personal_records(
        &b_session,
        &b_records,
        &mutation(
            41,
            PersonalValue::Note {
                account: None,
                text: "independent B marker".into(),
                categories: vec![],
            },
        ),
    )
    .unwrap();
    assert_eq!(
        b.personal_records(&b_session, &b_records)
            .unwrap()
            .summary
            .live_records,
        1
    );
    assert!(!format!("{final_view:?} {records:?}").contains(MARKER));
    for bytes in files(&directory).values() {
        assert!(!bytes.windows(MARKER.len()).any(|v| v == MARKER.as_bytes()));
    }
    // Real retained-command identity validation rejects every substitution under
    // the old ID; the metadata edit cannot replace original approval bytes.
    for field in 0..4 {
        let mut changed = original_quote.clone();
        match field {
            0 => changed.legs[0].payment.root_hex = "12".repeat(32),
            1 => changed.legs[0].payment.asset_hex = "13".repeat(32),
            2 => changed.legs[0].payment.amount += 1,
            _ => changed.network_hex = "14".repeat(32),
        }
        assert!(changed.valid());
        assert!(
            client
                .retain_contact_confirmation(command_id.clone(), changed)
                .is_err()
        );
        assert!(fs::read(&request_file).unwrap() == original_request);
    }
    assert!(
        serde_json::to_vec(client.load(retained.local_request_id()).unwrap().command()).unwrap()
            == serde_json::to_vec(retained.command()).unwrap()
    );
    let before = files(&directory);
    for _ in 0..3 {
        assert_eq!(
            wallet.personal_records(&session, &records).unwrap().summary,
            final_view.summary
        );
    }
    assert!(
        files(&directory) == before,
        "read-only display changed durable files"
    );
    wallet.close().unwrap();
    let (mut reopened, reopened_session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let reopened_records = reopened
        .open_personal_records(&reopened_session, current())
        .unwrap();
    let actual = reopened
        .personal_records(&reopened_session, &reopened_records)
        .unwrap();
    assert_eq!(actual.summary, final_view.summary);
    assert!(
        actual
            .records
            .iter()
            .any(|r| r.id == [34; 32] && r.value.is_none())
    );
    assert!(actual.records.iter().any(|r|matches!(&r.value,Some(PersonalValueView::Note {text,..}) if text=="later private value")));
    assert_eq!(
        reopened
            .search_contacts(
                &reopened_session,
                &reopened_records,
                "edited private",
                false,
                32
            )
            .unwrap(),
        edited
    );
    assert!(
        reopened
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(
        reopened
            .personal_records(&reopened_session, &reopened_records)
            .is_err()
    );
    assert!(
        reopened
            .mutate_personal_records(
                &reopened_session,
                &reopened_records,
                &mutation(
                    42,
                    PersonalValue::Category {
                        name: "late".into()
                    }
                )
            )
            .is_err()
    );
    assert!(
        reopened
            .search_contacts(&reopened_session, &reopened_records, "", false, 32)
            .is_err()
    );
    reopened.close().unwrap();
    b.close().unwrap();
}
