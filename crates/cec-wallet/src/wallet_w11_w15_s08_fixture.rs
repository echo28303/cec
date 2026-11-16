//! Fresh S08 owning enrollment only. A new namespace exposes a new private
//! backing at the generic S01B route. No retained campaign identity is opened.
use crate::{
    pndr_owner_setup::{CreateWallet, SetupState},
    pndr_recovery_kit::TransportMode,
    protected_setup::{Credential, ProtectedSetup, Protection, SelectedOwner},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_w04_w05_s01b_native::{self as base, NativeFixture},
};
use cec_core::{Id, pndr_wallet_s01b_binding as binding};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
const SLOT: [u8; 16] = [0x81; 16];
fn current(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}
fn pin(path: &Path) -> serde_json::Value {
    json!({"path":path,"sha256_hex":hex::encode(Sha256::digest(fs::read(path).unwrap()))})
}
#[test]
#[ignore = "fresh authorized S08 enrollment launcher only; no financial command"]
fn prepare_and_run_fixed_requests() {
    base::isolation();
    assert_eq!(std::env::var("CEC_S08_FRESH_PREPARE").as_deref(), Ok("1"));
    let root = base::root();
    assert!(!root.join("native").exists(), "NEW_S08_BACKING_REQUIRED");
    let password = Zeroizing::new(fs::read("/inputs/source").unwrap());
    let source = Path::new(binding::OWNER_ROOT).parent().unwrap();
    if !source.parent().unwrap().exists() {
        base::directory(source.parent().unwrap());
    }
    assert!(!source.exists(), "FRESH_PROTECTED_ROOT_MUST_BE_ABSENT");
    let custody_intent = root.join("custody-intent.json");
    assert!(
        !custody_intent.exists(),
        "EXISTING_S08_CUSTODY_INTENT_LOOKUP_FIRST_NO_REPLACEMENT"
    );
    let vault_id = base::random();
    let allocation = base::random();
    let namespace = base::random();
    base::save(
        &custody_intent,
        &json!({"source":source,"vault_id":vault_id,"slot":SLOT,
        "allocation_command":allocation,"namespace":namespace}),
    );
    let mut custody = ProtectedSetup::create(
        source,
        vault_id,
        Protection::Password {
            slot: SLOT,
            password: &password,
        },
        allocation,
        namespace,
        "S08 fresh unfunded request owner",
    )
    .unwrap();
    let owner = custody.public_owner().unwrap();
    let fixture = NativeFixture::build_s08(
        base::selected_roles("cec-wallet-w11-w15-s08-artifacts-v1"),
        owner,
    );
    let env = fixture.environment();
    let account = AccountBinding {
        context: AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: base::random(),
            version: 1,
            genesis: env.genesis.ledger().genesis_hash(),
            configuration: env.genesis.ledger().context().config,
            profile: env.genesis.ledger().context().profile,
        },
    };
    let request = CreateWallet {
        command_id: base::random()[..16].try_into().unwrap(),
        directory: source.join("account"),
        transport: TransportMode::Off,
    };
    // Retain exact native command/backend/context before either owning phase.
    // A failed result must be corrected against these originals, never replaced
    // by another random identity or command on a second preparation attempt.
    base::save(
        &root.join("enrollment-intent.json"),
        &json!({"source":source,"vault_id":vault_id,"slot":SLOT,
        "command":request.command_id,"account_directory":request.directory,"transport":"off",
        "backend":account.backend,"network":account.context.network,"configuration":account.context.configuration,
        "profile":account.context.profile,"genesis":account.context.genesis,
        "history_target":10,"original_height":1,"block_interval_ms":12000,"epoch_blocks":5}),
    );
    assert_eq!(
        custody
            .initialize(current(&password), &account, &request, &env)
            .unwrap()
            .verified_height,
        1
    );
    let selected = custody
        .enroll(current(&password), &account, &request, &env)
        .unwrap();
    protect_and_run(
        &fixture, custody, selected, account, request, vault_id, None,
    );
}
fn protect_and_run(
    fixture: &NativeFixture,
    custody: ProtectedSetup,
    selected: SelectedOwner,
    account: AccountBinding,
    request: CreateWallet,
    vault_id: Id,
    manifest: Option<&Path>,
) {
    let root = base::root();
    let source = Path::new(binding::OWNER_ROOT).parent().unwrap();
    let env = fixture.environment();
    // All1/5/10 native signature/epoch gates completed inside build_s08 before
    // either of these real service processes starts.
    let services = fixture.services(&selected);
    let history = match manifest {
        Some(path) => fixture.history_service_manifest(&selected, path),
        None => fixture.history_service(&selected),
    };
    let current_origin = u64::from_be_bytes(
        fs::read(root.join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let mut settings = fixture.settings(&selected);
    settings.required_until =
        current_origin + cec_core::pndr_publication::S28Local::FUNDED_SECONDS - 1;
    let protection = selected
        .protect(&request, &env, settings, fixture.history_trust.clone())
        .unwrap();
    let saved = source.join("account/saved");
    if !saved.exists() {
        base::directory(&saved);
    }
    assert!(
        selected
            .save_recovery(&protection, &saved.join("kit.cec"), &saved.join("card.cec"))
            .unwrap()
            .report
            .read_back_authenticated
    );
    assert_eq!(
        selected.protection_status(&protection).unwrap().state,
        SetupState::ReadyToReceive
    );
    let observation = selected.receiving_observation().unwrap();
    let bundle = observation.bundle.unwrap();
    base::write(&root.join("receiving-package"), &bundle);
    let worker = PathBuf::from(std::env::var_os("CEC_S08_REQUEST_WORKER").unwrap());
    let expected_sha = std::env::var("CEC_S08_REQUEST_WORKER_SHA256").unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(&worker).unwrap())),
        expected_sha
    );
    let authority = root.join("request-authority");
    // Temporary owner-only tmpfs scalar is selected from the actual protected
    // original, never imported from the request/renderer or emitted in logs.
    base::write(&authority, &selected.secrets()[96..128]);
    let mut runtime = fixture.config_value(&selected, &protection.trust);
    runtime["history_target"] = json!(10);
    runtime["services"]["required_until"] = json!(protection.trust.required_until);
    runtime["requests"] =
        json!({"signer_worker":pin(&worker),"authority_file":pin(&authority),"timeout_ms":30000});
    base::save(&root.join("runtime.json"), &runtime);
    let identity = selected.expected_kit_account().unwrap();
    base::save(
        &root.join("owner.json"),
        &json!({"source":source,"vault_id":vault_id,"slot":SLOT,"command":request.command_id,
        "backend":account.backend,"network":account.context.network,"configuration":account.context.configuration,"profile":account.context.profile,"genesis":account.context.genesis,"receive_root":protection.trust.receive_root,"destination":identity.owner,
        "issued_at":current_origin,"valid_until":protection.trust.required_until,"history_target":10,
        "block_interval_ms":12000,"epoch_blocks":5,"financial_dispatch":false,"financial_proofs":0}),
    );
    drop((observation.sources, protection, selected, custody));
    let consumer = PathBuf::from(std::env::var_os("CEC_S08_OWNER_CONSUMER").unwrap());
    let status = Command::new(consumer)
        .args([
            "--exact",
            "fresh_fixed_requests_and_cold",
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("CEC_S08_FRESH_ROOT", root)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "NORMAL_ACTOR_OWNING_CONSUMER");
    drop((history, services));
    fs::remove_file(authority).unwrap();
    eprintln!(
        "S08_FRESH_OWNING_FINISHED current={} headers=10 financial_proofs=0",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    );
}

#[derive(Deserialize)]
struct CustodyIntent {
    source: PathBuf,
    vault_id: Id,
    slot: [u8; 16],
}
#[derive(Deserialize)]
struct EnrollmentIntent {
    source: PathBuf,
    vault_id: Id,
    slot: [u8; 16],
    command: [u8; 16],
    account_directory: PathBuf,
    backend: cec_wallet_catalog::BackendReference,
    network: Id,
    configuration: Id,
    profile: Id,
    genesis: Id,
    history_target: u64,
    original_height: u64,
}
#[test]
#[ignore = "same S08 primary after retained ten-header manifest-only correction"]
fn resume_fixed_requests_after_history_manifest() {
    base::isolation();
    assert_eq!(
        std::env::var("CEC_S08_RESUME_PROTECTION").as_deref(),
        Ok("1")
    );
    let root = base::root();
    let intent: CustodyIntent =
        serde_json::from_slice(&fs::read(root.join("custody-intent.json")).unwrap()).unwrap();
    let enrollment: EnrollmentIntent =
        serde_json::from_slice(&fs::read(root.join("enrollment-intent.json")).unwrap()).unwrap();
    let expected_source = Path::new(binding::OWNER_ROOT).parent().unwrap();
    assert_eq!(intent.source, expected_source);
    assert_eq!(enrollment.source, intent.source);
    assert_eq!(enrollment.vault_id, intent.vault_id);
    assert_eq!(intent.slot, SLOT);
    assert_eq!(enrollment.slot, SLOT);
    assert_eq!(
        enrollment.account_directory,
        expected_source.join("account")
    );
    assert_eq!(enrollment.history_target, 10);
    assert_eq!(enrollment.original_height, 1);
    let password = Zeroizing::new(fs::read("/inputs/source").unwrap());
    let custody =
        ProtectedSetup::open(expected_source, intent.vault_id, current(&password)).unwrap();
    let mut fixture =
        NativeFixture::load_existing(base::selected_roles("cec-wallet-w11-w15-s08-artifacts-v1"));
    // Reuse the original checked signed bytes; never generate another header or
    // modify the failed manifest, permit, clock, profile or signing history.
    let original_manifest = fixture.history.join("manifest.json");
    let original_raw = fs::read(&original_manifest).unwrap();
    let mut corrected: serde_json::Value = serde_json::from_slice(&original_raw).unwrap();
    assert_eq!(corrected["archived_height"], 10);
    for row in corrected["checkpoints"].as_array().unwrap() {
        let height = row["height"].as_u64().unwrap();
        for kind in ["block", "commit"] {
            let raw = fs::read(fixture.history.join(format!("{kind}-{height}.json"))).unwrap();
            assert_eq!(
                hex::encode(Sha256::digest(&raw)),
                row[format!("{kind}_sha256")].as_str().unwrap()
            );
            assert_eq!(
                raw.len() as u64,
                row[format!("{kind}_bytes")].as_u64().unwrap()
            );
        }
    }
    corrected["native_validators"] = json!(base::s08_roster_pins(&fixture.history, 10));
    let manifest = fixture.history.join("manifest-s08-corrected.json");
    let corrected_raw = serde_json::to_vec(&corrected).unwrap();
    if manifest.exists() {
        assert_eq!(fs::read(&manifest).unwrap(), corrected_raw)
    } else {
        base::write(&manifest, &corrected_raw);
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o400)).unwrap();
    }
    let trust_raw = fs::read(&fixture.history_trust).unwrap();
    let corrected_trust = root.join("native/history-trust-s08-corrected");
    if corrected_trust.exists() {
        assert_eq!(fs::read(&corrected_trust).unwrap(), trust_raw)
    } else {
        base::write(&corrected_trust, &trust_raw);
    }
    fixture.history_trust = corrected_trust;
    let account = AccountBinding {
        context: AccountContext {
            network: enrollment.network,
            configuration: enrollment.configuration,
            profile: enrollment.profile,
            genesis: enrollment.genesis,
        },
        backend: enrollment.backend,
    };
    let request = CreateWallet {
        command_id: enrollment.command,
        directory: enrollment.account_directory,
        transport: TransportMode::Off,
    };
    let env = fixture.environment();
    let selected = custody
        .selected_owner(current(&password), &account, &request, &env)
        .expect("SAME_ENROLLED_ORIGINAL_NO_REINITIALIZATION");
    assert_eq!(fs::read(&original_manifest).unwrap(), original_raw);
    protect_and_run(
        &fixture,
        custody,
        selected,
        account,
        request,
        intent.vault_id,
        Some(&manifest),
    );
}

/// Resume the exact post-protection/pre-command checkpoint. Original failure
/// outputs remain untouched. This path issues no owner, policy, kit or header.
#[test]
#[ignore = "same protected S08 owner after pre-command native-client correction"]
fn resume_existing_protected_requests() {
    resume_protected_consumer(false, false);
}
#[test]
#[ignore = "same protected S08 pending request-intent originals; query before effects"]
fn resume_pending_fixed_requests() {
    resume_protected_consumer(true, false);
}
#[test]
#[ignore = "separate follow-up17/19 app request case on same protected S08 primary"]
fn run_followup_fixed_requests() {
    resume_protected_consumer(true, true);
}
fn resume_protected_consumer(post_request: bool, followup: bool) {
    base::isolation();
    assert_eq!(
        std::env::var("CEC_S08_RESUME_PROTECTED_OWNER").as_deref(),
        Ok("1")
    );
    assert_eq!(
        std::env::var("CEC_S08_RESUME_PROTECTION").as_deref(),
        Ok("1")
    );
    let root = base::root();
    if followup {
        assert_eq!(
            std::env::var("CEC_S08_FOLLOWUP_REQUEST_CASE").as_deref(),
            Ok("1")
        );
    }
    if post_request {
        assert_eq!(
            std::env::var("CEC_S08_RESUME_REQUEST_INTENT").as_deref(),
            Ok("1")
        );
        assert!(
            root.join("request-intent.json").is_file(),
            "EXACT_ORIGINAL_REQUEST_INTENT_REQUIRED"
        );
    } else {
        assert!(
            !root.join("request-intent.json").exists(),
            "RETAINED_REQUEST_INTENT_REQUIRES_ORIGINAL_LOOKUP"
        );
        assert!(
            !root.join("originals.json").exists(),
            "RETAINED_REQUEST_ORIGINALS_REQUIRE_LOOKUP"
        );
    }
    let intent: CustodyIntent =
        serde_json::from_slice(&fs::read(root.join("custody-intent.json")).unwrap()).unwrap();
    let enrollment: EnrollmentIntent =
        serde_json::from_slice(&fs::read(root.join("enrollment-intent.json")).unwrap()).unwrap();
    let source = Path::new(binding::OWNER_ROOT).parent().unwrap();
    assert_eq!(intent.source, source);
    assert_eq!(enrollment.source, source);
    assert_eq!(intent.vault_id, enrollment.vault_id);
    assert_eq!(intent.slot, SLOT);
    assert_eq!(enrollment.slot, SLOT);
    assert_eq!(enrollment.account_directory, source.join("account"));
    assert_eq!(enrollment.original_height, 1);
    assert_eq!(enrollment.history_target, 10);
    // The authenticated owning opener checks the full protected original. Keep
    // runtime configuration and request authority at their existing pin paths.
    let password = Zeroizing::new(fs::read("/inputs/source").unwrap());
    let custody = ProtectedSetup::open(source, intent.vault_id, current(&password)).unwrap();
    let mut fixture =
        NativeFixture::load_existing(base::selected_roles("cec-wallet-w11-w15-s08-artifacts-v1"));
    let manifest = fixture.history.join("manifest-s08-corrected.json");
    assert!(manifest.is_file());
    fixture.history_trust = root.join("native/history-trust-s08-corrected");
    assert!(fixture.history_trust.is_file());
    for name in [
        "owner.json",
        "runtime.json",
        "request-authority",
        "receiving-package",
    ] {
        assert!(
            root.join(name).is_file(),
            "EXACT_PROTECTED_CHECKPOINT_INPUT_REQUIRED"
        );
    }
    let account = AccountBinding {
        context: AccountContext {
            network: enrollment.network,
            configuration: enrollment.configuration,
            profile: enrollment.profile,
            genesis: enrollment.genesis,
        },
        backend: enrollment.backend,
    };
    let request = CreateWallet {
        command_id: enrollment.command,
        directory: enrollment.account_directory,
        transport: TransportMode::Off,
    };
    let env = fixture.environment();
    let selected = custody
        .selected_owner(current(&password), &account, &request, &env)
        .expect("EXISTING_PROTECTED_OWNER_LOOKUP_ONLY");
    let services = fixture.services(&selected);
    let history = fixture.history_service_manifest(&selected, &manifest);
    drop((selected, custody));
    let consumer = PathBuf::from(std::env::var_os("CEC_S08_OWNER_CONSUMER").unwrap());
    let selector = if followup {
        "followup_fixed_requests_and_cold"
    } else if post_request {
        "resume_fixed_requests_from_intent"
    } else {
        "fresh_fixed_requests_and_cold"
    };
    let mut invocation = Command::new(consumer);
    if followup {
        invocation.env("CEC_S08_REQUEST_CASE", "followup-01");
    }
    let status = invocation
        .args([
            "--exact",
            selector,
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("CEC_S08_FRESH_ROOT", root)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(
        status.success(),
        "SAME_PROTECTED_OWNER_NORMAL_ACTOR_CONSUMER"
    );
    drop((history, services));
}
