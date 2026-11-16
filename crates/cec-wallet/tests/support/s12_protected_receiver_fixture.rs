//! S12-only test adapter for the reviewed historical public NAM profile.
//! Copy into the exact matching old source and include under protected_owner's
//! cfg(test) module. This calls the genuine create/initialize/enroll owners;
//! it never fabricates enrollment, protection, a paid effect or provider status.
use super::*;
use crate::{
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    wallet_accounts::AccountContext,
};
use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis};
use cec_crypto::pndr_contacts::{ContactIssuer, ContactPublicKey, OwnerRecoveryMaterial};
use std::{
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
const SLOT: [u8; 16] = [0x12; 16];
const PASSWORD: &[u8] = b"S12 fresh protected receiving fixture";
fn current() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: PASSWORD,
    }
}
fn id(value: &serde_json::Value) -> Id {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn write(path: &Path, bytes: &[u8]) {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
    File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
#[test]
#[ignore = "explicit S12 fresh protected nonfinancial fixture in isolated namespace"]
fn genuine_fresh_receiver() {
    assert_eq!(
        std::env::var("CEC_S12_FIXTURE_GENERATE").as_deref(),
        Ok("1")
    );
    assert!(unsafe { libc::getpid() } <= 2);
    let root = PathBuf::from(std::env::var_os("CEC_S12_FIXTURE_ROOT").unwrap());
    assert_eq!(
        root,
        Path::new(cec_core::pndr_wallet_s01b_binding::RUN_ROOT)
    );
    crate::protected_worker::require_tmpfs(&root).unwrap();
    let public = PathBuf::from(std::env::var_os("CEC_S12_PUBLIC").unwrap());
    let roles: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("roles.json")).unwrap()).unwrap();
    let helper = PathBuf::from(roles["roles"]["helper"]["path"].as_str().unwrap());
    let archive = PathBuf::from(roles["roles"]["archive"]["path"].as_str().unwrap());
    for (name, path) in [("helper", &helper), ("archive", &archive)] {
        assert_eq!(
            <Id>::from(Sha256::digest(fs::read(path).unwrap())),
            id(&roles["roles"][name]["sha256_hex"])
        );
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o222, 0);
    }
    let engine = public.join("engine-genesis.json");
    let authorization = fs::read(public.join("pndr-local-authorization.json")).unwrap();
    let permit: serde_json::Value = serde_json::from_slice(&authorization).unwrap();
    let profile = NamProfileFiles::load(&public.join("profile")).unwrap();
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_s06_local(
            &helper,
            &engine,
            id(&permit["engine_genesis_sha256_hex"]),
            id(&permit["config_hash_hex"]),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap(),
    );
    let context = AccountContext::from_setup(&setup::SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &public.join("history"),
        original_height: 1,
        archive_worker: ArchiveWorkerPin {
            path: archive.clone(),
            sha256: id(&roles["roles"]["archive"]["sha256_hex"]),
        },
    });
    let directory = PathBuf::from(cec_core::pndr_wallet_s01b_binding::OWNER_ROOT)
        .parent()
        .unwrap()
        .to_owned();
    assert_eq!(directory, root.join("retained/v"));
    if !root.join("retained").exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("retained"))
            .unwrap();
    }
    setup::private_directory(&root.join("retained")).unwrap();
    let intent_path = root.join("fixture-intent.json");
    if !intent_path.exists() {
        assert!(
            !directory.exists(),
            "existing custody without an intent must refuse"
        );
        let backend = cec_wallet_catalog::BackendReference {
            opaque_id: random().unwrap(),
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        };
        write(&intent_path, &serde_json::to_vec(&serde_json::json!({"vault":random().unwrap(),"directory":directory,"slot":SLOT,"allocation":random().unwrap(),"namespace":random().unwrap(),"command":random().unwrap()[..16],"backend":backend,"context":{"network":context.network,"configuration":context.configuration,"profile":context.profile,"genesis":context.genesis}})).unwrap());
    }
    let intent: serde_json::Value =
        serde_json::from_slice(&fs::read(&intent_path).unwrap()).unwrap();
    assert_eq!(intent["directory"], serde_json::json!(directory));
    assert_eq!(intent["slot"], serde_json::json!(SLOT));
    assert_eq!(
        intent["context"],
        serde_json::json!({"network":context.network,"configuration":context.configuration,"profile":context.profile,"genesis":context.genesis})
    );
    let vault: Id = serde_json::from_value(intent["vault"].clone()).unwrap();
    let allocation: Id = serde_json::from_value(intent["allocation"].clone()).unwrap();
    let namespace: Id = serde_json::from_value(intent["namespace"].clone()).unwrap();
    let command: [u8; 16] = serde_json::from_value(intent["command"].clone()).unwrap();
    let binding = AccountBinding {
        context,
        backend: serde_json::from_value(intent["backend"].clone()).unwrap(),
    };
    let mut custody = if directory.exists() {
        ProtectedSetup::open(&directory, vault, current()).unwrap()
    } else {
        ProtectedSetup::create(
            &directory,
            vault,
            Protection::Password {
                slot: SLOT,
                password: PASSWORD,
            },
            allocation,
            namespace,
            "S12 fresh private label",
        )
        .unwrap()
    };
    let env = setup::SetupEnvironment {
        genesis,
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &public.join("history"),
        original_height: 1,
        archive_worker: ArchiveWorkerPin {
            path: archive,
            sha256: id(&roles["roles"]["archive"]["sha256_hex"]),
        },
    };
    let request = setup::CreateWallet {
        command_id: command,
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let command_path = root.join("fixture-command.json");
    let command_bytes=serde_json::to_vec(&serde_json::json!({"command":request.command_id,"allocation":"retained inside authenticated custody","original_height":1})).unwrap();
    if command_path.exists() {
        assert_eq!(fs::read(&command_path).unwrap(), command_bytes);
    } else {
        write(&command_path, &command_bytes);
    }
    let initialized = custody
        .load()
        .unwrap()
        .material
        .as_ref()
        .is_some_and(|m| m.phase == FinancialPhase::Initialized);
    if !initialized {
        let status = custody
            .initialize(current(), &binding, &request, &env)
            .unwrap();
        assert_eq!(status.verified_height, 1);
    }
    let selected = custody.enroll(current(), &binding, &request, &env).unwrap();
    let original = selected.original().unwrap();
    let root_public: Id = selected.secrets[128..160].try_into().unwrap();
    let candidate = root.join("signed-policy-candidate");
    if !candidate.exists()
        && selected
            .has_record(&selected.directory.join("receive-bundle"))
            .unwrap()
    {
        let retained = selected
            .read(
                &selected.directory.join("receive-bundle"),
                cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
            )
            .unwrap();
        write(&candidate, &retained);
    }
    if !candidate.exists() {
        let worker = selected.worker(&env.archive_worker).unwrap();
        let recovery = worker
            .recovery_public_key(
                &original,
                &selected.directory.join("recovery-backend"),
                &selected.directory,
            )
            .unwrap();
        let receive_cipher = selected
            .read(&selected.directory.join("receive-key.cipher"), 65536)
            .unwrap();
        let receive_key = worker
            .recover_delivery_key(
                &original,
                &selected.directory.join("recovery-backend"),
                &receive_cipher,
                &selected.directory,
            )
            .unwrap();
        let secret: Id = selected.secrets[96..128].try_into().unwrap();
        let issuer = ContactIssuer::import_owner_recovery(
            OwnerRecoveryMaterial::from_owner_recovery_bytes(secret),
            ContactPublicKey::parse(root_public).unwrap(),
        )
        .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let refs = crate::pndr_send_protection::EnrolledContactReferences {
            directory: random().unwrap(),
            arrangement: random().unwrap(),
            policy: random().unwrap(),
        };
        // Test policy commitments are unserved; real keys and signature do not
        // establish provider readiness. Persist these exact signed bytes before
        // retain so a failed/restarted producer never renews policy or key.
        let bytes = setup::receiving_bundle(
            &original,
            &selected.secrets[..32],
            &issuer,
            1,
            receive_key.delivery_public(),
            &recovery,
            Sha256::digest(receive_cipher.as_slice()).into(),
            refs,
            now - 1,
            now + 3600,
        )
        .unwrap();
        write(&candidate, &bytes);
    }
    let bytes = crate::secret_store::read_private(
        &candidate,
        cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
    )
    .unwrap();
    let body_len = cec_crypto::pndr_contacts::BUNDLE_BODY_LEN;
    assert_eq!(bytes.len(), body_len + 64);
    ContactPublicKey::parse(root_public)
        .unwrap()
        .verify_bundle(&bytes[..body_len], bytes[body_len..].try_into().unwrap())
        .unwrap();
    assert_eq!(&bytes[43..171], &original.0[..128]);
    let issued_at = u64::from_be_bytes(bytes[211..219].try_into().unwrap());
    let valid_until = u64::from_be_bytes(bytes[219..227].try_into().unwrap());
    if selected
        .has_record(&selected.directory.join("receive-bundle"))
        .unwrap()
    {
        assert_eq!(
            selected
                .read(&selected.directory.join("receive-bundle"), body_len + 64)
                .unwrap()
                .as_slice(),
            bytes
        );
    } else {
        selected
            .retain(
                &selected.directory.join("receive-bundle"),
                &bytes,
                body_len + 64,
            )
            .unwrap();
    }
    assert!(!selected.directory.join("protection-ready").exists());
    assert!(!selected.directory.join("saved-kit-exported").exists());
    // These exact ordinary reader inputs are reopened by the current normal S12
    // consumer; neither its producer nor its reporter may claim service readiness.
    let metadata = serde_json::to_vec(&serde_json::json!({"directory":directory,"vault":vault,"slot":SLOT,"backend":binding.backend,"context":{"network":context.network,"configuration":context.configuration,"profile":context.profile,"genesis":context.genesis},"contact_root":root_public,"destination":crate::nam_owner_from_seed(selected.secrets[..32].try_into().unwrap()).unwrap(),"receiving_sha256":<Id>::from(Sha256::digest(&bytes)),"issued_at":issued_at,"valid_until":valid_until,"original_height":1,"provider_calls":0,"financial_commands":0,"new_header_signatures":0,"monetary_proofs":0})).unwrap();
    let metadata_path = root.join("fixture.json");
    if metadata_path.exists() {
        assert_eq!(fs::read(&metadata_path).unwrap(), metadata);
    } else {
        write(&metadata_path, &metadata);
    }
    drop((selected, custody));
    println!("S12_FRESH_PROTECTED_RECEIVER PASS");
}
