//! Fresh unfunded setup only. The finite parent owns bootstrap/services; two
//! fresh children exercise an actual committed root before any service starts.
use crate::{
    native_session::{NativeSecretSink, NativeWallet},
    native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::TransportMode,
    protected_setup::{Credential, Protection},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::{
        OfflineChecker,
        portable::{MethodDescriptor, MethodMaterial, PortablePlan},
    },
    wallet_w04_w05_s01b_native::{self as base, NativeFixture},
};
use cec_core::{Id, pndr_wallet_w06_s10_binding as binding};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
    time::Instant,
};
use zeroize::Zeroizing;
const SLOT: [u8; 16] = [0xa0; 16];
#[derive(Serialize, Deserialize)]
struct CreateIds {
    setup: Id,
    vault: Id,
    allocation: Id,
    namespace: Id,
    backend: Id,
    command: [u8; 16],
}
fn ids() -> CreateIds {
    serde_json::from_slice(&fs::read(root().join("create-ids.json")).unwrap()).unwrap()
}

fn root() -> PathBuf {
    PathBuf::from(std::env::var_os("CEC_S10_FIXTURE").unwrap())
}
fn secret(name: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(fs::read(Path::new("/inputs").join(name)).unwrap())
}
fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}
fn stage(label: &str, start: Instant) {
    eprintln!(
        "S10_STAGE {label} elapsed_ms={}",
        start.elapsed().as_millis()
    );
}
fn child(selector: &str, success: bool) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            selector,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let label = selector.rsplit("::").next().unwrap();
    base::write(&root().join(format!("{label}.stdout")), &output.stdout);
    base::write(&root().join(format!("{label}.stderr")), &output.stderr);
    assert_eq!(
        output.status.success(),
        success,
        "same-original child failed"
    );
    if !success {
        assert_eq!(output.status.code(), Some(17), "expected lost-result exit");
    }
    if success {
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
    }
}
struct Sink(Mutex<Vec<u8>>);
impl NativeSecretSink for Sink {
    fn reveal(&self, _: [u8; 32], bytes: &[u8]) -> std::result::Result<(), ()> {
        *self.0.lock().unwrap() = bytes.to_vec();
        Ok(())
    }
    fn copy(&self, id: [u8; 32], bytes: &[u8]) -> std::result::Result<(), ()> {
        self.reveal(id, bytes)
    }
    fn close_reveal(&self, _: [u8; 32]) {
        self.0.lock().unwrap().clear();
    }
    fn clear_copy_if_current(&self, _: [u8; 32]) {
        self.0.lock().unwrap().clear();
    }
}
#[test]
#[ignore = "explicit S10 setup launcher only"]
fn create_commit_interruption_child() {
    let root = root();
    let ids = ids();
    let password = secret("source");
    let intent = SetupIntent::create(
        ids.setup,
        ids.vault,
        ids.allocation,
        ids.namespace,
        &root.join("source"),
        "S10 original private label",
        ProtectionChoice::Password { slot: SLOT },
    )
    .unwrap();
    let mut setup = NativeSetup::begin(&root.join("setup"), intent).unwrap();
    crate::native_setup::fail_after_next_create();
    assert!(
        setup
            .create_root(
                Protection::Password {
                    slot: SLOT,
                    password: &password
                },
                credential(&password)
            )
            .is_err()
    );
    let original = crate::protected_setup::ProtectedSetup::open(
        &root.join("source"),
        ids.vault,
        credential(&password),
    )
    .unwrap();
    base::save(
        &root.join("committed-original.json"),
        &json!({"owner":original.public_owner().unwrap(),"vault_id":ids.vault,"allocation_command_id":ids.allocation,"namespace":ids.namespace,"owning_root_committed":true,"coordinator_result_lost":true}),
    );
    drop(original);
    // A failed return after actual owning root persistence is retained. Exiting
    // this child drops all leases; it creates no signer/service or replacement.
    std::process::exit(17);
}
#[test]
#[ignore = "fresh original root reconciliation only"]
fn same_original_restart_child() {
    let root = root();
    let ids = ids();
    let password = secret("source");
    let mut setup = NativeSetup::open(&root.join("setup")).unwrap();
    let mut custody = setup
        .create_root(
            Protection::Password {
                slot: SLOT,
                password: &password,
            },
            credential(&password),
        )
        .unwrap();
    let owner = setup.public_owner(&custody).unwrap();
    let original: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("committed-original.json")).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(owner).unwrap(), original["owner"]);
    assert_eq!(
        serde_json::to_value(ids.vault).unwrap(),
        original["vault_id"]
    );
    assert_eq!(
        serde_json::to_value(ids.allocation).unwrap(),
        original["allocation_command_id"]
    );
    assert_eq!(
        serde_json::to_value(ids.namespace).unwrap(),
        original["namespace"]
    );

    let receipt = setup
        .allocate_initial(&mut custody, credential(&password))
        .unwrap();
    base::save(
        &root.join("restart.json"),
        &json!({"owner":owner,"allocation":receipt,"same_original":true,"new_roots":0}),
    );
}
#[test]
#[ignore = "one explicit fresh S10 unfunded setup/protection then inactive normal-library consumer"]
fn prepare_and_run_setup() {
    let started = Instant::now();
    let root = root();
    let route = binding::for_root(&root).unwrap();
    assert_eq!(std::env::var("CEC_S10_PREPARE").as_deref(), Ok("1"));
    crate::protected_worker::require_tmpfs(&root).unwrap();
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    let identities = CreateIds {
        setup: base::random(),
        vault: base::random(),
        allocation: base::random(),
        namespace: base::random(),
        backend: base::random(),
        command: base::random()[..16].try_into().unwrap(),
    };
    base::save(
        &root.join("create-ids.json"),
        &serde_json::to_value(&identities).unwrap(),
    );
    let ids = identities;

    // This harness has no financial actor or command dispatch callsite.
    base::save(
        &root.join("monetary-absence.json"),
        &json!({"schema":"cec-s10-owning-no-monetary-v1","financial_runtime":0,"confirm":0,"proof":0,"submission":0,"possible_monetary_dispatch":false}),
    );
    child(
        "wallet_w06_w10_s10_fixture::create_commit_interruption_child",
        false,
    );
    child(
        "wallet_w06_w10_s10_fixture::same_original_restart_child",
        true,
    );
    let password = secret("source");
    let mut setup = NativeSetup::open(&root.join("setup")).unwrap();
    let mut custody = setup
        .create_root(
            Protection::Password {
                slot: SLOT,
                password: &password,
            },
            credential(&password),
        )
        .unwrap();
    let owner = setup.public_owner(&custody).unwrap();
    let restart: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("restart.json")).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(owner).unwrap(), restart["owner"]);
    assert_eq!(
        serde_json::to_value(
            setup
                .allocate_initial(&mut custody, credential(&password))
                .unwrap()
        )
        .unwrap(),
        restart["allocation"]
    );
    stage("same-original-root", started);
    let fixture = NativeFixture::build_w06_s10(
        base::selected_roles("cec-wallet-w06-w10-s10-artifacts-v1"),
        owner,
        route,
    );
    let env = fixture.environment();
    let c = fixture.genesis.ledger().context();
    let account = AccountBinding {
        context: AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: ids.backend,
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: c.config,
            profile: c.profile,
        },
    };
    let request = CreateWallet {
        command_id: ids.command,
        directory: PathBuf::from(route.owner),
        transport: TransportMode::Off,
    };
    setup
        .advance_create(
            &mut custody,
            credential(&password),
            &account,
            &request,
            &env,
        )
        .unwrap();
    setup
        .advance_create(
            &mut custody,
            credential(&password),
            &account,
            &request,
            &env,
        )
        .unwrap();
    let selected = custody
        .selected_owner(credential(&password), &account, &request, &env)
        .unwrap();
    let expected = selected.expected_kit_account().unwrap();
    let services = fixture.services(&selected);
    let history = fixture.history_service(&selected);
    drop(selected);
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&root.join("source"), ids.vault)
        .unwrap()
        .open(credential(&password), &account, &request, &env)
        .unwrap();
    let mut copies = wallet
        .open_copy_records(&session, credential(&password))
        .unwrap();
    setup
        .postpone(&wallet, &session, &mut copies, [0xa7; 32])
        .unwrap();
    assert!(wallet.copy_list(&session, &copies).unwrap().postponed);
    assert!(
        wallet
            .copy_list(&session, &copies)
            .unwrap()
            .copies
            .is_empty()
    );
    // Missing original service protection must refuse before receiving material
    // exists. Postponed portable verification is already durable at this cut.
    let protection = setup
        .protect(
            &wallet,
            &session,
            &request,
            &env,
            fixture.settings(wallet.selected(&session).unwrap()),
            fixture.history_trust.clone(),
        )
        .unwrap();
    let sink = Sink(Mutex::new(Vec::new()));
    assert!(
        setup
            .receiving(&wallet, &session, &protection, &sink, [0xa8; 32])
            .is_err()
    );
    assert!(sink.0.lock().unwrap().is_empty());
    let saved = request.directory.join("saved");
    base::directory(&saved);
    let checked = setup
        .save_recovery(
            &wallet,
            &session,
            &protection,
            &saved.join("kit.cec"),
            &saved.join("card.cec"),
        )
        .unwrap();
    assert!(checked.report.read_back_authenticated);
    assert_eq!(checked.report.original_files, 8);
    assert!(!root.join("full-wallet.cec").exists());
    setup
        .receiving(&wallet, &session, &protection, &sink, [0xa9; 32])
        .unwrap();
    let received = sink.0.lock().unwrap();
    assert_eq!(
        *received,
        wallet
            .selected(&session)
            .unwrap()
            .read(
                &request.directory.join("receive-bundle"),
                cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64
            )
            .unwrap()
            .as_slice()
    );
    assert_eq!(
        received.len(),
        cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64
    );
    let body_len = cec_crypto::pndr_contacts::BUNDLE_BODY_LEN;
    let card = protection.recovery_card();
    let public = cec_crypto::pndr_contacts::ContactPublicKey::parse(card.receive_root).unwrap();
    public
        .verify_bundle(
            &received[..body_len],
            &received[body_len..].try_into().unwrap(),
        )
        .unwrap();
    assert_eq!(&received[..9], b"PNDRS08B\x02");
    assert_eq!(&received[11..43], card.receive_root);
    let exact = [
        expected.network,
        expected.config,
        expected.profile,
        expected.genesis,
    ]
    .concat();
    assert_eq!(&received[43..171], exact);
    let owner_offset = 9 + 2 + 32 + 4 * 32 + 8 + 32 + 8 + 8 + 1;
    assert_eq!(&received[owner_offset..owner_offset + 32], expected.owner);
    drop(received);
    assert!(
        wallet.copy_list(&session, &copies).unwrap().postponed
            && wallet
                .copy_list(&session, &copies)
                .unwrap()
                .copies
                .is_empty()
    );
    stage("protected-receiving-postponed-no-portable-copy", started);
    drop(copies);
    let personal = wallet
        .open_personal_records(&session, credential(&password))
        .unwrap();
    wallet
        .mutate_personal_records(
            &session,
            &personal,
            &crate::personal_records::PersonalMutation {
                request_id: [0xaa; 32],
                record_id: [0xaa; 32],
                expected_parent: None,
                value: Some(crate::personal_records::PersonalValue::Note {
                    account: None,
                    text: "S10 preserved private note".into(),
                    categories: vec![],
                }),
            },
        )
        .unwrap();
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
    let plan =
        PortablePlan::new([0xab; 32], vec![MethodDescriptor::password(SLOT).unwrap()]).unwrap();
    let package = root.join("full-wallet.cec");
    let action = wallet
        .prepare_composed_recovery(
            &session,
            credential(&password),
            Some(&request),
            plan.clone(),
            &package,
            &checker,
            &helpers,
        )
        .unwrap();
    let intended = action.intended_capture().clone();
    let approval = action.recovery_preview().clone();
    wallet
        .export_composed_recovery(
            &session,
            action,
            credential(&password),
            Some(&request),
            &checker,
            &helpers,
            |_, _, check| {
                check()?;
                Ok(vec![MethodMaterial::Password {
                    slot: SLOT,
                    password: secret("package"),
                }])
            },
        )
        .unwrap();
    let bytes = fs::read(&package).unwrap();
    let expectations = crate::native_restore_staging::RestoreExpectations::new(
        plan,
        intended,
        approval,
        Sha256::digest(&bytes).into(),
        bytes.len() as u64,
    )
    .unwrap();
    base::write(&root.join("expectations"), &expectations.encode().unwrap());
    let until = protection.recovery_card().required_until;
    base::save(
        &root.join("meta.json"),
        &json!({"source":root.join("source"),"id":ids.vault,"slot":SLOT,"command_id":ids.command,"minimum_required_until":until,"identity":{"owner":expected.owner,"network":expected.network,"configuration":expected.config,"profile":expected.profile,"genesis":expected.genesis},"root_owner":owner,"selected_wallet_funded":false,"new_payments":0,"bootstrap_blocks":2,"block_interval_ms":12000,"epoch_blocks":5}),
    );
    wallet.close().unwrap();
    drop(personal);
    drop(protection);
    drop(history);
    drop(services);
    drop(fixture);
    drop(setup);
    drop(password);
    stage("preparation-stopped", started);
    let consumer = PathBuf::from(std::env::var_os("CEC_S10_CONSUMER").unwrap());
    let output = Command::new(&consumer)
        .args([
            "--exact",
            "genuine_resumable_setup_restore_add",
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
        "ordinary-library inactive consumer failed; private output retained"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
    stage("inactive-restore-add-cold-complete", started);
}
