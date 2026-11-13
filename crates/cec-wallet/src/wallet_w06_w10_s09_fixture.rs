//! Fresh S09 bootstrap only. The normal-library child owns all recovered writer
//! use. No payment command, proof, or submission is part of this fixture.
use crate::{
    native_catalog::{CatalogProviders, NativeCatalog},
    native_session::NativeWallet,
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::TransportMode,
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::{
        OfflineChecker,
        portable::{MethodDescriptor, MethodMaterial, PortablePlan},
    },
    wallet_w04_w05_s01b_native::{self as base, NativeFixture},
};
use age::{secrecy::ExposeSecret, x25519};
use cec_core::{Id, pndr_catalog_authority as authority, pndr_wallet_w06_s09_binding as binding};
use cec_wallet_catalog::Action;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};
use zeroize::Zeroizing;

const SLOT: [u8; 16] = [0x91; 16];
fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}
fn root() -> PathBuf {
    PathBuf::from(std::env::var_os("CEC_S09_ROOT").unwrap())
}
fn password(name: &str) -> Zeroizing<Vec<u8>> {
    let bytes = Zeroizing::new(fs::read(Path::new("/inputs").join(name)).unwrap());
    assert_eq!(bytes.len(), 32);
    bytes
}
fn catalog_providers(root: &Path) -> CatalogProviders {
    let raw = fs::read(root.join("catalog-provider-enrollment")).unwrap();
    let mut cursor = raw.strip_prefix(b"PNDRW09CATS\x01").unwrap();
    let mut providers = Vec::new();
    let mut networks = Vec::new();
    let mut capabilities = Vec::new();
    for _ in 0..2 {
        assert!(cursor.len() >= 98);
        providers.push(authority::Provider {
            service: cursor[..32].try_into().unwrap(),
            key: cursor[32..64].try_into().unwrap(),
        });
        networks.push(<Id>::try_from(&cursor[64..96]).unwrap());
        let size = u16::from_be_bytes(cursor[96..98].try_into().unwrap()) as usize;
        cursor = &cursor[98..];
        assert!(size <= 492 && cursor.len() >= size);
        capabilities.push(cursor[..size].to_vec());
        cursor = &cursor[size..];
    }
    assert!(cursor.is_empty());
    assert_eq!(networks[0], networks[1]);
    CatalogProviders {
        endpoints: [root.join("p/sa/m.sock"), root.join("p/sb/m.sock")],
        identities: providers.try_into().unwrap(),
        network: networks[0],
        capabilities: capabilities.try_into().unwrap(),
    }
}
fn stage(name: &str, started: Instant) {
    eprintln!(
        "S09_STAGE {name} elapsed_ms={}",
        started.elapsed().as_millis()
    );
}

#[test]
#[ignore = "one frozen S09 launcher; ordinary-library recovered writer consumer"]
fn prepare_and_run_recovered_writer() {
    let consumer_started = std::sync::atomic::AtomicBool::new(false);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_fixture(&consumer_started)
    }));
    if let Err(error) = result {
        if !consumer_started.load(std::sync::atomic::Ordering::Acquire) {
            if binding::is_r2_root(&root()) {
                base::save(
                    &root().join("monetary-absence.json"),
                    &json!({
                        "schema":"cec-s09-r2-owning-no-monetary-v1", "source":"wallet_w06_w10_s09_fixture::run_fixture",
                        "consumer_started":false,"confirm":0,"intent":0,"reservation":0,"proof":0,
                        "submission":0,"possible_monetary_dispatch":false,
                        "reason":"owning setup callsite never entered the ordinary-library consumer; fixture has only original setup/protection/recovery-package exports"
                    }),
                );
            }
            base::save(
                &root().join("handoff-never-entered.json"),
                &json!({"schema":"cec-s09-owning-no-handoff-v1","consumer_started":false,"source":"wallet_w06_w10_s09_fixture::run_fixture","reason":"normal-library shared-writer consumer callsite was never entered"}),
            );
        }
        std::panic::resume_unwind(error);
    }
}
fn run_fixture(consumer_started: &std::sync::atomic::AtomicBool) {
    let started = Instant::now();
    assert_eq!(std::env::var("CEC_S09_PREPARE").as_deref(), Ok("1"));
    let root = root();
    let route = binding::for_root(&root).unwrap();
    assert!(unsafe { libc::getpid() } <= 2);
    crate::protected_worker::require_tmpfs(&root).unwrap();
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    assert!(!root.join("a/vault").exists());
    let secret = password("a");
    let id = base::random();
    let mut vault = ProtectedSetup::create(
        &root.join("a/vault"),
        id,
        Protection::Password {
            slot: SLOT,
            password: &secret,
        },
        base::random(),
        base::random(),
        "S09 original Derived account",
    )
    .unwrap();
    let fixture = NativeFixture::build_w06_s09(
        base::selected_roles(binding::artifact_schema(&root).unwrap()),
        vault.public_owner().unwrap(),
        route,
    );
    assert_eq!(
        fixture
            .genesis
            .ledger()
            .staking()
            .unwrap()
            .config()
            .epoch_blocks(),
        5
    );
    assert_eq!(
        cec_core::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS,
        12000
    );
    let environment = fixture.environment();
    let context = fixture.genesis.ledger().context();
    let account = AccountBinding {
        context: AccountContext::from_setup(&environment),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: base::random(),
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: context.config,
            profile: context.profile,
        },
    };
    let request = CreateWallet {
        command_id: [0x91; 16],
        directory: PathBuf::from(route.owner),
        transport: TransportMode::Off,
    };
    vault
        .initialize(credential(&secret), &account, &request, &environment)
        .unwrap();
    let selected = vault
        .enroll(credential(&secret), &account, &request, &environment)
        .unwrap();
    stage("finite-H1-H2-source", started);
    let services = fixture.services(&selected);
    let history = fixture.history_service(&selected);
    let protection = selected
        .protect(
            &request,
            &environment,
            fixture.settings(&selected),
            fixture.history_trust.clone(),
        )
        .unwrap();
    let saved = selected.directory().join("saved");
    base::directory(&saved);
    selected
        .save_recovery(
            &protection,
            &saved.join("original-kit.cec"),
            &saved.join("original-card.cec"),
        )
        .unwrap();
    let card = protection.recovery_card();
    drop(protection);
    for name in ["receive-bundle", "change-bundle"] {
        base::write(
            &root.join("recovery").join(name),
            &selected
                .read(
                    &selected.directory().join(name),
                    cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
                )
                .unwrap(),
        );
    }
    drop(vault);
    stage("protection", started);
    let endpoints = [root.join("p/sa/m.sock"), root.join("p/sb/m.sock")];
    let (mut catalog, session) = NativeCatalog::begin_opening()
        .open_source(
            &root.join("a/vault"),
            id,
            credential(&secret),
            endpoints.clone(),
        )
        .unwrap();
    let enrollment = catalog
        .preview_enrollment(
            &session,
            catalog_providers(&root),
            ed25519_dalek::SigningKey::from_bytes(&base::random())
                .verifying_key()
                .to_bytes(),
        )
        .unwrap();
    let (session, _) = catalog
        .enroll(&session, enrollment, credential(&secret), false)
        .unwrap();
    drop(catalog);
    let source = ProtectedSetup::open(&root.join("a/vault"), id, credential(&secret)).unwrap();
    let continuity = source.continuity_catalog().unwrap();
    let namespace = continuity.accounts().unwrap()[0].path.network_namespace;
    drop(continuity);
    drop(source);
    let (mut catalog, session) = NativeCatalog::begin_opening()
        .open_source(
            &root.join("a/vault"),
            id,
            credential(&secret),
            endpoints.clone(),
        )
        .unwrap();
    let sibling = catalog
        .apply(
            &session,
            [0x92; 32],
            Action::Allocate {
                version: cec_wallet_keys::DerivationVersion::DevV1,
                namespace,
                label: "S09 uncovered sibling".into(),
            },
        )
        .unwrap();
    drop(catalog);
    let checker = OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: root.join("check"),
    };
    base::directory(&checker.workspace);
    let crypto = &fixture.roles["view_crypto"];
    let scopes = &fixture.roles["view_scopes"];
    let helpers = cec_disclosure::account_view::PinnedHelpers::pin(
        &crypto.path,
        hex::decode(&crypto.sha256_hex).unwrap().try_into().unwrap(),
        &scopes.path,
        hex::decode(&scopes.sha256_hex).unwrap().try_into().unwrap(),
    )
    .unwrap();
    let (mut native, session) = NativeWallet::open(
        &root.join("a/vault"),
        id,
        credential(&secret),
        &account,
        &request,
        &environment,
    )
    .unwrap();
    let personal = native
        .open_personal_records(&session, credential(&secret))
        .unwrap();
    native
        .mutate_personal_records(
            &session,
            &personal,
            &crate::personal_records::PersonalMutation {
                request_id: [0x93; 32],
                record_id: [0x93; 32],
                expected_parent: None,
                value: Some(crate::personal_records::PersonalValue::Note {
                    account: None,
                    text: "S09 source private note".into(),
                    categories: vec![],
                }),
            },
        )
        .unwrap();
    let tombstone = native
        .mutate_personal_records(
            &session,
            &personal,
            &crate::personal_records::PersonalMutation {
                request_id: [0xa1; 32],
                record_id: [0xa1; 32],
                expected_parent: None,
                value: Some(crate::personal_records::PersonalValue::Note {
                    account: None,
                    text: "S09 deleted private note".into(),
                    categories: vec![],
                }),
            },
        )
        .unwrap();
    let revision = tombstone
        .records
        .iter()
        .find(|record| record.id == [0xa1; 32])
        .unwrap()
        .revision;
    let personal_expected = native
        .mutate_personal_records(
            &session,
            &personal,
            &crate::personal_records::PersonalMutation {
                request_id: [0xa2; 32],
                record_id: [0xa1; 32],
                expected_parent: Some(revision),
                value: None,
            },
        )
        .unwrap()
        .summary;
    assert_eq!(personal_expected.version, 2);
    assert_eq!(personal_expected.live_records, 1);
    assert_eq!(personal_expected.tombstones, 1);
    let plan =
        PortablePlan::new([0x94; 32], vec![MethodDescriptor::password(SLOT).unwrap()]).unwrap();
    let package = root.join("recovery/full-wallet.cec");
    let action = native
        .prepare_composed_recovery(
            &session,
            credential(&secret),
            Some(&request),
            plan.clone(),
            &package,
            &checker,
            &helpers,
        )
        .unwrap();
    let intended = action.intended_capture().clone();
    let approval = action.recovery_preview().clone();
    assert_eq!(intended.accounts.len(), 1);
    native
        .export_composed_recovery(
            &session,
            action,
            credential(&secret),
            Some(&request),
            &checker,
            &helpers,
            |_, _, _| {
                Ok(vec![MethodMaterial::Password {
                    slot: SLOT,
                    password: password("package"),
                }])
            },
        )
        .unwrap();
    let bytes = fs::read(&package).unwrap();
    let expectations = crate::native_restore_staging::RestoreExpectations::new(
        plan,
        intended.clone(),
        approval,
        Sha256::digest(&bytes).into(),
        bytes.len() as u64,
    )
    .unwrap();
    base::write(
        &root.join("recovery/expectations"),
        &expectations.encode().unwrap(),
    );
    native.close().unwrap();
    drop(personal);
    let identity = x25519::Identity::generate();
    base::write(
        Path::new("/inputs/companion"),
        identity.to_string().expose_secret().as_bytes(),
    );
    let (mut catalog, session) = NativeCatalog::begin_opening()
        .open_source(&root.join("a/vault"), id, credential(&secret), endpoints)
        .unwrap();
    let action = catalog
        .preview_companion(
            &session,
            &root.join("recovery/catalog-continuity.cec"),
            identity.to_public(),
        )
        .unwrap();
    catalog
        .save_companion(&session, action, &identity, credential(&secret), false)
        .unwrap();
    let current = catalog.current_snapshot(&session).unwrap();
    base::save(
        &root.join("recovery/catalog-before"),
        &json!({"generation":current.decision().state().generation, "digest":current.decision().state().digest}),
    );
    drop(catalog);
    drop(selected);
    let roles = fixture
        .roles
        .iter()
        .map(|(name, role)| {
            (
                name.clone(),
                json!({"path":role.path,"sha256_hex":role.sha256_hex}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    base::save(
        &root.join("fixture.json"),
        &json!({"schema":"cec-wallet-s09-fixture-v1", "root":root, "source_id":id, "slot":SLOT, "source_command":([0x91;16]), "required_until":card.required_until, "account_path":{"version":1,"network_namespace":intended.accounts[0].allocation.path.network_namespace,"account_index":intended.accounts[0].allocation.path.account_index,"purpose":1}, "original_trust":{"original":hex::encode(card.original),"receive_root":card.receive_root,"change_root":card.change_root,"required_until":card.required_until,"transport":card.transport}, "sibling_path":{"version":1,"network_namespace":sibling.path.network_namespace,"account_index":sibling.path.account_index,"purpose":1}, "roles":roles, "personal_expected":personal_expected, "bootstrap_blocks":2,"block_interval_ms":12000,"epoch_blocks":5}),
    );
    stage("current-v3-personal-v2-backup", started);
    let consumer = PathBuf::from(std::env::var_os("CEC_S09_CONSUMER").unwrap());
    consumer_started.store(true, std::sync::atomic::Ordering::Release);
    let output = Command::new(consumer)
        .args([
            "--exact",
            "genuine_recovered_writer_journey",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    base::write(&root.join("consumer.stdout"), &output.stdout);
    base::write(&root.join("consumer.stderr"), &output.stderr);
    assert!(
        output.status.success(),
        "S09 ordinary-library consumer failed; original private result retained"
    );
    assert!(
        output
            .stdout
            .windows(b"1 passed; 0 failed".len())
            .any(|line| line == b"1 passed; 0 failed")
    );
    drop(history);
    drop(services);
    stage("healthy-closed-services-stopped", started);
}
