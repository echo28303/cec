//! Fresh view-only cryptographic fixture. No chain, actor, financial proof,
//! provider registration, restoration or retained campaign input is exercised.
use super::*;
use crate::{
    native_session::{MaterialState, NativeWallet, RecoveryEvidence, RecoveryOrigin},
    pndr_recovery_kit::ArchiveWorkerPin,
    selected_spending,
    wallet_recovery_package::{
        OfflineChecker,
        portable::{self, MethodDescriptor, MethodMaterial, PortableCandidate, PortablePlan},
    },
};
use cec_disclosure::{
    account_view::{
        self as view, Content, Delivery, ImportExpectations, NativeContext, PinnedHelpers,
        ReadScope,
    },
    bounded_worker::{self, Limits, PinnedSealWorker},
};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
fn current() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: b"S01 disposable view custody",
    }
}
fn opening() -> MethodMaterial {
    MethodMaterial::Password {
        slot: [3; 16],
        password: Zeroizing::new(b"S01 disposable recovery".to_vec()),
    }
}
// Source paths are installation inputs. Hashes bind compatible existing helper
// builds; copying freezes executable bytes without changing mutable build files.
fn helper(root: &Path, variable: &str, name: &str, expected: &str) -> (PathBuf, Id) {
    let source =
        PathBuf::from(std::env::var_os(variable).expect("explicit S01 public helper required"));
    let bytes = fs::read(source).unwrap();
    let digest: Id = Sha256::digest(&bytes).into();
    assert_eq!(hex::encode(digest), expected);
    let path = root.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
    (path, digest)
}
fn delivery(worker: &PinnedSealWorker) -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    let response = bounded_worker::exchange(
        worker,
        b"PNDRNAMF\x01\x01",
        Instant::now() + Duration::from_secs(30),
        Limits {
            input: 10,
            output: 1248,
            diagnostic: 4096,
        },
        &[],
    )
    .unwrap_or_else(|error| panic!("S01 ND1 helper refused: {:?}", error.kind()))
    .into_stdout();
    assert_eq!(response.len(), 1248);
    (
        Zeroizing::new(response[..32].try_into().unwrap()),
        response[32..].to_vec(),
    )
}
fn signed(key: &SigningKey, domain: &[u8], mut body: Vec<u8>) -> Vec<u8> {
    let mut message = domain.to_vec();
    message.push(1);
    message.extend((body.len() as u32).to_be_bytes());
    message.extend(&body);
    body.extend(key.sign(&message).to_bytes());
    body
}
// These are untrusted fixture inputs, with real test-only native signatures.
// The unchanged owning scope and crypto helpers validate every encoded byte;
// constructing them here does not create a validated handle or enrolled scope.
fn scopes() -> Vec<ReadScope> {
    (0..4)
        .map(|i| {
            let domain = (i % 2) as u8;
            let key = SigningKey::from_bytes(&[51 + domain; 32]);
            let public_key = key.verifying_key().to_bytes();
            let service: Id =
                Sha256::digest([b"CEC-PNDR-S09-SERVICE\x01".as_slice(), &public_key].concat())
                    .into();
            let namespace = [21 + i as u8; 32];
            let mut read = b"PNDRS09C\x03".to_vec();
            for id in [[1; 32], service, namespace, [8; 32]] {
                read.extend(id);
            }
            read.push(2);
            read.extend(16u32.to_be_bytes());
            read.extend(1024u64.to_be_bytes());
            read.extend(64u32.to_be_bytes());
            read.extend(1u64.to_be_bytes());
            assert_eq!(read.len(), 162);
            let mut discover = b"PNDRS11C\x01".to_vec();
            for id in [[1; 32], service, namespace, [4; 32], [7; 32]] {
                discover.extend(id);
            }
            discover.extend(1u64.to_be_bytes());
            discover.extend([1, 8]);
            assert_eq!(discover.len(), 179);
            ReadScope {
                role: 1 + (i / 2) as u8,
                domain,
                network: [1; 32],
                service,
                public_key,
                failure_domain: [10 + domain; 32],
                namespace,
                account: [5; 32],
                policy: [6; 32],
                catalog: [4; 32],
                configuration: [9; 32],
                max_events: 64,
                generation: 1,
                read: signed(&key, b"CEC-PNDR-S09-AUTH\x01", read),
                discover: signed(&key, b"CEC-PNDR-S11-AUTH\x01", discover),
            }
        })
        .collect()
}
fn references(pair: &[ReadScope]) -> (Id, Id) {
    let mut directory = b"PNDRS17-CONTACT-DIRECTORY\x01".to_vec();
    let mut policy = b"PNDRS17-CONTACT-POLICY\x01".to_vec();
    for s in pair {
        for id in [
            s.network,
            s.service,
            s.public_key,
            s.failure_domain,
            s.namespace,
            s.account,
            s.policy,
            s.catalog,
            s.configuration,
        ] {
            directory.extend(id);
        }
        directory.extend(s.max_events.to_be_bytes());
        for id in [s.account, s.policy, s.configuration] {
            policy.extend(id);
        }
        policy.extend(s.max_events.to_be_bytes());
    }
    (
        Sha256::digest(directory).into(),
        Sha256::digest(policy).into(),
    )
}
fn content(worker: &PinnedSealWorker) -> Content {
    let context = NativeContext {
        network: [1; 32],
        configuration: [2; 32],
        profile: [3; 32],
        genesis: [4; 32],
    };
    let mut owner = [0; 32];
    owner[0] = 9;
    let scopes = scopes();
    let (_, recovery) = delivery(worker);
    let deliveries = (1..=2)
        .map(|role| {
            let (seed, public) = delivery(worker);
            let issuer = cec_crypto::pndr_contacts::ContactIssuer::generate().unwrap();
            let root = issuer.public_key().contact_exchange_bytes();
            let (directory, policy) =
                references(&scopes[(role as usize - 1) * 2..role as usize * 2]);
            let mut bundle = b"PNDRS08B\x02".to_vec();
            bundle.extend(1u16.to_be_bytes());
            bundle.extend(root);
            for id in [
                context.network,
                context.configuration,
                context.profile,
                context.genesis,
            ] {
                bundle.extend(id);
            }
            bundle.extend(1u64.to_be_bytes());
            bundle.extend([0; 32]);
            bundle.extend(10u64.to_be_bytes());
            bundle.extend(20u64.to_be_bytes());
            bundle.push(4);
            bundle.extend(owner);
            bundle.extend(1u64.to_be_bytes());
            bundle.extend(public);
            bundle.extend(1u64.to_be_bytes());
            bundle.extend(&recovery);
            bundle.push(0);
            for suite in [0x647au16, 1, 3] {
                bundle.extend(suite.to_be_bytes());
            }
            for id in [directory, [6; 32], policy, [8; 32]] {
                bundle.extend(id);
            }
            bundle.push(1);
            assert_eq!(bundle.len(), cec_crypto::pndr_contacts::BUNDLE_BODY_LEN);
            bundle.extend(issuer.sign_bundle(&bundle).unwrap());
            Delivery {
                role,
                generation: 1,
                seed,
                contact_root: root,
                bundle,
            }
        })
        .collect();
    Content {
        owner,
        context,
        deliveries,
        scopes,
    }
}

#[test]
#[ignore = "explicit compatible public S01 helper selection; finite view-only package validation"]
fn genuine_saved_viewing_package_projects_owning_validation() {
    let root = Scratch(PathBuf::from("/dev/shm").join(format!(
        "cec-s01-viewing-{}-{}",
        std::process::id(),
        hex::encode(portable::random_package_id().unwrap())
    )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let (crypto, crypto_hash) = helper(
        &root.0,
        "CEC_S01_VIEW_CRYPTO",
        "crypto",
        "f848116a02e26c2f2862e3a3e9b95d25f1e75b5d9d9c289724c385234d8698c9",
    );
    let (scope, scope_hash) = helper(
        &root.0,
        "CEC_S01_VIEW_SCOPES",
        "scopes",
        "35a7ad289a46d813b1ac43db55ec7486f9290166f42309f3eec48f25a119fc46",
    );
    let (fixture, fixture_hash) = helper(
        &root.0,
        "CEC_S01_ND1_FIXTURE",
        "nd1",
        &std::env::var("CEC_S01_ND1_FIXTURE_SHA256").expect("independent current fixture pin"),
    );
    let helpers = PinnedHelpers::pin(&crypto, crypto_hash, &scope, scope_hash).unwrap();
    let fixture = PinnedSealWorker::pin(&fixture, fixture_hash)
        .unwrap_or_else(|error| panic!("S01 ND1 pin refused: {:?}", error.kind()));
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: root.0.join("unused-archive-worker"),
            sha256: [0; 32],
        },
        workspace: root.0.clone(),
    };
    let directory = root.0.join("custody");
    let mut custody = ProtectedSetup::create(
        &directory,
        [11; 32],
        Protection::Password {
            slot: [2; 16],
            password: b"S01 disposable view custody",
        },
        [12; 32],
        [13; 32],
        "uncovered derived account",
    )
    .unwrap();
    custody.allocate_initial_catalog(current()).unwrap();
    let recipient = custody.import_recipient(current()).unwrap();
    let content = content(&fixture);
    let offered = view::preview(&content, &recipient).unwrap();
    let expected = ImportExpectations {
        owner: content.owner,
        context: content.context,
        content_digest: offered.content_digest,
    };
    let view_file = root.0.join("view.age");
    view::protect(&content, &recipient, &offered, &helpers)
        .unwrap()
        .save_new(&view_file)
        .unwrap();
    let c = content.context;
    let approval = ImportedAccountApproval {
        request_id: [14; 32],
        destination: custody.import_destination().unwrap(),
        recipient: selected_spending::recipient_digest(&recipient),
        identity: cec_wallet_catalog::ImportedIdentity {
            owner: content.owner,
            network: c.network,
            configuration: c.configuration,
            profile: c.profile,
            genesis: c.genesis,
        },
        origin: cec_wallet_catalog::ImportedOrigin::Viewing,
        authority_digest: expected.content_digest,
    };
    let mut wrong = expected;
    wrong.context.network[0] ^= 1;
    assert!(
        custody
            .import_viewing_saved(current(), &view_file, &wrong, &approval, &checker, &helpers)
            .is_err()
    );
    let imported = custody
        .import_viewing_saved(
            current(),
            &view_file,
            &expected,
            &approval,
            &checker,
            &helpers,
        )
        .unwrap();
    assert!(imported.receipt().command.metadata.identity == approval.identity);
    drop(imported);
    let plan = PortablePlan::new(
        portable::random_package_id().unwrap(),
        vec![MethodDescriptor::password([3; 16]).unwrap()],
    )
    .unwrap();
    let capture = custody
        .capture_composed_recovery(
            current(),
            None,
            plan.context_commitment(),
            &checker,
            &helpers,
        )
        .unwrap();
    assert!(capture.preview().accounts.is_empty());
    let intended = capture.intended().clone();
    let preview = capture.preview().clone();
    let saved = root.0.join("full.cecrp");
    PortableCandidate::seal_body(&plan, capture.body(), vec![opening()])
        .unwrap()
        .publish_saved(&saved)
        .unwrap();
    capture.recheck().unwrap();
    drop(capture);
    drop(custody);
    // An authenticated in-memory/exchange opening is genuine package evidence,
    // but cannot appoint itself verified saved-file evidence.
    let raw_opened = portable::import_bytes(
        &fs::read(&saved).unwrap(),
        &plan,
        opening(),
        &intended,
        &preview,
        &checker,
        Some(&helpers),
    )
    .unwrap();
    let package = portable::import_file_with_imports(
        &saved,
        &plan,
        opening(),
        &intended,
        &preview,
        &checker,
        &helpers,
    )
    .unwrap();
    assert!(package.summary().accounts.is_empty());
    let (wallet, session) = NativeWallet::begin_open(&directory, [11; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let raw_observation = wallet
        .observe_recovery(
            &session,
            current(),
            Some(RecoveryEvidence::Portable(&raw_opened)),
        )
        .unwrap();
    assert!(
        !wallet
            .recovery_inventory(&session, &raw_observation)
            .unwrap()
            .selected_capture
            .unwrap()
            .saved_copy_verified
    );
    let mut observation = wallet
        .observe_recovery(
            &session,
            current(),
            Some(RecoveryEvidence::Portable(&package)),
        )
        .unwrap();
    let inventory = wallet.recovery_inventory(&session, &observation).unwrap();
    let facts = inventory.selected_capture.as_ref().unwrap();
    assert!(facts.saved_copy_verified && facts.opened_on_this_platform && !facts.restored);
    assert_eq!(
        facts.opening_methods,
        vec![crate::native_session::OpeningMethod::Password]
    );
    assert!(facts.opening_methods_established);
    assert_eq!(
        inventory.capture_verified,
        Some(package.inventory_verified_at())
    );
    assert_eq!(inventory.rows.len(), 2);
    let viewing = inventory
        .rows
        .iter()
        .find(|r| r.origin == RecoveryOrigin::ImportedViewing)
        .unwrap();
    assert_eq!(viewing.financial_material, MaterialState::Included);
    let derived = inventory
        .rows
        .iter()
        .find(|r| r.origin == RecoveryOrigin::Derived)
        .unwrap();
    assert_eq!(derived.financial_material, MaterialState::Missing);
    assert!(!inventory.whole_wallet_complete && inventory.later_inventory_unknown);
    wallet
        .declare_recovery_exposure(&session, &mut observation)
        .unwrap();
    let before = wallet.recovery_inventory(&session, &observation).unwrap();
    let held_catalog = root.0.join("held-catalog");
    fs::rename(directory.join("catalog"), &held_catalog).unwrap();
    assert!(
        wallet
            .refresh_recovery(&session, current(), &mut observation)
            .is_err()
    );
    let unavailable = wallet.recovery_inventory(&session, &observation).unwrap();
    assert_eq!(unavailable.rows, before.rows);
    assert_eq!(unavailable.selected_capture, before.selected_capture);
    assert_eq!(unavailable.capture_verified, before.capture_verified);
    assert_eq!(unavailable.capture_observed, before.capture_observed);
    assert_eq!(unavailable.catalog_observed, before.catalog_observed);
    assert_eq!(unavailable.obligations, before.obligations);
    assert_eq!(unavailable.exposure, before.exposure);
    assert_eq!(unavailable.exposure_observed, before.exposure_observed);
    assert_ne!(
        unavailable.refresh,
        crate::native_session::ObservationState::RetainedLocal
    );
    fs::rename(&held_catalog, directory.join("catalog")).unwrap();
    wallet.close().unwrap();
}
