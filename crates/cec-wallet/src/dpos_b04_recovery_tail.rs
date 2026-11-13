//! B04 retained FullWallet capture and normal linked destination orchestration.
//! This fixture creates no alternate restore, proof, admission or clock API.
use super::*;
use crate::{
    native_catalog::{CatalogProviders, NativeCatalog},
    native_restore_staging::RestoreExpectations,
    native_session::NativeWallet,
    wallet_recovery_package::{
        OfflineChecker,
        portable::{MethodDescriptor, MethodMaterial, PortablePlan},
    },
};
use age::secrecy::ExposeSecret;

fn retained() -> PathBuf {
    root().join("retained")
}
fn pin(path: &Path) -> Value {
    json!({"path":path,"sha256":sha(&fs::read(path).unwrap())})
}
fn role(fixture: &NativeFixture, name: &str) -> Value {
    json!({"path":fixture.roles[name].path,
        "sha256":hex::decode(&fixture.roles[name].sha256_hex).unwrap()})
}
fn helpers(fixture: &NativeFixture) -> cec_disclosure::account_view::PinnedHelpers {
    let crypto = fixture.roles["view_crypto"].archive();
    let scopes = fixture.roles["view_scopes"].archive();
    cec_disclosure::account_view::PinnedHelpers::pin(
        &crypto.path,
        crypto.sha256,
        &scopes.path,
        scopes.sha256,
    )
    .unwrap()
}
fn endpoints() -> [PathBuf; 2] {
    [root().join("p/sa/m.sock"), root().join("p/sb/m.sock")]
}
fn providers() -> CatalogProviders {
    let bytes = fs::read(root().join("catalog-provider-enrollment")).unwrap();
    let mut bytes = bytes.strip_prefix(b"PNDRW09CATS\x01").unwrap();
    let mut identities = Vec::new();
    let mut networks = Vec::new();
    let mut capabilities = Vec::new();
    for _ in 0..2 {
        assert!(bytes.len() >= 98);
        identities.push(cec_core::pndr_catalog_authority::Provider {
            service: bytes[..32].try_into().unwrap(),
            key: bytes[32..64].try_into().unwrap(),
        });
        networks.push(<Id>::try_from(&bytes[64..96]).unwrap());
        let count = u16::from_be_bytes(bytes[96..98].try_into().unwrap()) as usize;
        bytes = &bytes[98..];
        assert!(count <= 492 && bytes.len() >= count);
        capabilities.push(bytes[..count].to_vec());
        bytes = &bytes[count..];
    }
    assert!(bytes.is_empty());
    assert_eq!(networks[0], networks[1]);
    CatalogProviders {
        endpoints: endpoints(),
        identities: identities.try_into().unwrap(),
        network: networks[0],
        capabilities: capabilities.try_into().unwrap(),
    }
}
fn current(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}

/// Called once after the genuine original UNKNOWN is protected, while its
/// source custody still exists and before namespace loss. Partial capture never
/// selects a new root, new package or new Catalog enrollment on retry.
pub(super) fn capture(
    fixture: &NativeFixture,
    owner: &OriginalOwner,
    unknown: &Value,
    deadline: Instant,
) {
    assert!(Instant::now() < deadline);
    assert!(
        !retained().exists(),
        "reconcile exact retained capture; never replace it"
    );
    assert_eq!(owner.request.directory, Path::new(binding::OWNER_ROOT));
    let password = Zeroizing::new(fs::read("/inputs/b04-password").unwrap());
    assert_eq!(password.len(), 32);
    mkdir(&retained());
    save(&retained().join("uncertain-original.json"), unknown);
    let package_password = Zeroizing::new(fresh_seed(&retained(), "package-password"));
    let destination_password = Zeroizing::new(fresh_seed(&retained(), "destination-password"));
    assert_eq!(destination_password.len(), 32);
    let peer = SigningKey::from_bytes(&fresh_seed(&root().join("vault"), "b04-catalog-peer-key"));
    let identity = age::x25519::Identity::generate();
    put(
        &retained().join("companion-identity"),
        identity.to_string().expose_secret().as_bytes(),
    );
    // The existing two authenticated object-service domains also own Catalog
    // continuity. No replacement provider or recovery committee is created.
    let (mut catalog, session) = NativeCatalog::begin_opening()
        .open_source(
            &root().join("vault"),
            owner.vault_id,
            current(&password),
            endpoints(),
        )
        .unwrap();
    let action = catalog
        .preview_enrollment(&session, providers(), peer.verifying_key().to_bytes())
        .unwrap();
    let (session, enrollment) = catalog
        .enroll(&session, action, current(&password), false)
        .unwrap();
    put(&retained().join("catalog-enrollment"), &enrollment);
    let companion = retained().join("catalog-continuity.cec");
    let action = catalog
        .preview_companion(&session, &companion, identity.to_public())
        .unwrap();
    catalog
        .save_companion(&session, action, &identity, current(&password), false)
        .unwrap();
    drop(catalog);

    let (mut wallet, session) = NativeWallet::begin_open(&root().join("vault"), owner.vault_id)
        .unwrap()
        .open(
            current(&password),
            &owner.account,
            &owner.request,
            &fixture.environment(),
        )
        .unwrap();
    // FullWallet v3 explicitly captures even an empty initialized personal
    // snapshot. This is ordinary native enrollment, not a crafted payload.
    let records = wallet
        .open_personal_records(&session, current(&password))
        .unwrap();
    drop(records);
    let source_kit = owner
        .request
        .directory
        .join("saved/b04-export-original-kit.cec");
    let source_card = owner
        .request
        .directory
        .join("saved/b04-export-original-card.cec");
    let action = wallet
        .recovery_export_preview(&session, &source_kit, &source_card)
        .unwrap();
    let authorization = wallet
        .authorize_sensitive(&session, action.authorization_preview(), current(&password))
        .unwrap();
    wallet
        .export_recovery(&session, action, &authorization)
        .unwrap();
    // Copy only the outputs of the native export, never a store, root or raw
    // protected record. The software kit is spending-equivalent private data.
    put(
        &retained().join("original-kit.cec"),
        &fs::read(&source_kit).unwrap(),
    );
    put(
        &retained().join("original-card.cec"),
        &fs::read(&source_card).unwrap(),
    );
    let checker = OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: retained().join("check"),
    };
    mkdir(&checker.workspace);
    let package = retained().join("full-wallet.cec");
    let plan = PortablePlan::new(
        fresh_seed(&retained(), "package-id"),
        vec![MethodDescriptor::password(SLOT).unwrap()],
    )
    .unwrap();
    let action = wallet
        .prepare_composed_recovery(
            &session,
            current(&password),
            Some(&owner.request),
            plan.clone(),
            &package,
            &checker,
            &helpers(fixture),
        )
        .unwrap();
    let intended = action.intended_capture().clone();
    let approval = action.recovery_preview().clone();
    assert_eq!(intended.accounts.len(), 1);
    let selected = &intended.accounts[0];
    let setup: Value =
        serde_json::from_slice(&fs::read(root().join("setup-alice.json")).unwrap()).unwrap();
    assert_eq!(selected.expected.owner, id(&setup["owner"]));
    let expectation = json!({"owner":selected.expected.owner,"network":selected.expected.network,
        "config":selected.expected.config,"profile":selected.expected.profile,"genesis":selected.expected.genesis,
        "association":selected.expected.association});
    let account = json!({"namespace":selected.account.path.network_namespace,
        "index":selected.account.path.account_index});
    let trust = json!({"original":hex::encode(selected.trust.original),
        "receive_root":selected.trust.receive_root,"change_root":selected.trust.change_root,
        "required_until":selected.trust.required_until,"transport":selected.trust.transport});
    let mut runtime = normal_runtime_config(fixture, &owner.selected, &selected.trust);
    let recipient_cipher = root().join("q/receive-key.cipher");
    let recipient_route = hex::encode(sha(&fs::read(&recipient_cipher).unwrap()));
    let recipient_enrollment = root()
        .join("p/routes")
        .join(&recipient_route)
        .join("enrollment");
    runtime["services"]["recipients"][recipient_route] = json!({
        "enrollment":pin_file(&recipient_enrollment),
        "key_cipher":pin_file(&recipient_cipher)});
    save(&retained().join("runtime-template.json"), &runtime);
    wallet
        .export_composed_recovery(
            &session,
            action,
            current(&password),
            Some(&owner.request),
            &checker,
            &helpers(fixture),
            |_, until, check| {
                assert!(Instant::now() < until && Instant::now() < deadline);
                check()?;
                Ok(vec![MethodMaterial::Password {
                    slot: SLOT,
                    password: Zeroizing::new(package_password.to_vec()),
                }])
            },
        )
        .unwrap();
    wallet.close().unwrap();
    let bytes = fs::read(&package).unwrap();
    let expectations =
        RestoreExpectations::new(plan, intended, approval, sha(&bytes), bytes.len() as u64)
            .unwrap()
            .encode()
            .unwrap();
    put(&retained().join("expectations"), &expectations);
    let destination = root().join("recovered");
    mkdir(&destination);
    // Read the actual marker before loss; a fabricated absent probe is not
    // source-denial evidence. Keep the real path alongside its original digest.
    let marker = fs::read_dir(root().join("vault"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.file_name().unwrap() == cec_abci::local_custody::MARKER)
        .unwrap();
    assert!(!fs::read(&marker).unwrap().is_empty());
    let projection_path = root().join("native/surviving-prefix-selection.json");
    let projection: Value = serde_json::from_slice(&fs::read(&projection_path).unwrap()).unwrap();
    assert_eq!(projection["schema"], "cec-dpos-b04-surviving-prefix-v1");
    let original_keys = projection["original_public_keys_hex"].as_array().unwrap();
    assert_eq!(original_keys.len(), 4);
    let authorization: Value =
        serde_json::from_slice(&fs::read(selected_authorization_path()).unwrap()).unwrap();
    let source_validator_indices: Vec<usize> = (0..2)
        .map(|node| {
            let key = &authorization["nodes"][node]["comet_public_key_hex"];
            original_keys
                .iter()
                .position(|original| original == key)
                .expect("paused node's actual original native key")
        })
        .collect();
    assert_ne!(source_validator_indices[0], source_validator_indices[1]);
    let surviving_validator_indices: Vec<usize> = (0..4)
        .filter(|index| !source_validator_indices.contains(index))
        .collect();
    let selected_survivors: Vec<usize> =
        serde_json::from_value(projection["surviving_native_indices"].clone()).unwrap();
    assert_eq!(selected_survivors, surviving_validator_indices);
    let validator_probe = root().join(format!(
        "native/producer-custody/native-{}",
        source_validator_indices[0]
    ));
    assert_eq!(fs::read(&validator_probe).unwrap().len(), 32);
    let descriptor = json!({"schema":"cec-dpos-b04-retained-recovery-v1",
        "saved":{"package":package,"expectations":pin(&retained().join("expectations")),
            "card":pin(&retained().join("original-card.cec")),"companion":pin(&companion),
            "source_wallet_probe":marker,"original_validator_probe":validator_probe},
        "destination_vault":destination.join("vault"),"vault_id":fresh_seed(&retained(),"destination-vault-id"),
        "stage_operation":fresh_seed(&retained(),"stage-operation"),"owner_operation":fresh_seed(&retained(),"owner-operation"),
        "account":account,"expected_account":expectation,"trust":trust,
        "source_validator_indices":source_validator_indices,"surviving_validator_indices":surviving_validator_indices,
        "validator_projection":pin(&projection_path),
        "source_wallet_probe_sha256":sha(&fs::read(&marker).unwrap()),
        "original_validator_probe_sha256":sha(&fs::read(&validator_probe).unwrap())});
    save(&retained().join("selection.json"), &descriptor);
    let bob = original_owner(fixture, "bob", &password);
    let bob_trust = bob.selected.retained_recovery_trust().unwrap();
    for (name, selected) in [("alice", &owner.selected), ("bob", &bob.selected)] {
        for kind in ["receive", "change"] {
            let bundle = selected
                .read(&selected.directory().join(format!("{kind}-bundle")), 8192)
                .unwrap();
            put(&retained().join(format!("{name}-{kind}-bundle")), &bundle);
        }
    }
    save(
        &retained().join("payment-contacts.json"),
        &json!({"alice_receive":trust["receive_root"],"alice_change":trust["change_root"],
            "bob_receive":bob_trust.receive_root,"bob_change":bob_trust.change_root}),
    );
}

/// Normal linked destination operation. The controller supplies only immutable
/// public configuration and previously retained recovery expectations.
pub(super) fn phase(
    fixture: &NativeFixture,
    phase: &str,
    command: Option<crate::runtime_ipc::TypedRuntimeCommand>,
    completion: Value,
    label: &str,
    deadline: Instant,
) -> crate::runtime_ipc::RuntimeResponse {
    use std::os::unix::process::CommandExt;
    assert!(matches!(phase, "restore" | "execute" | "query"));
    assert!(
        label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    );
    let capture_label = if phase == "query" {
        format!("{label}-query-h{}", selected_cut())
    } else {
        label.to_owned()
    };
    let output = root().join(format!("native/recovery-output-{capture_label}.json"));
    if output.exists() {
        let original: Value = serde_json::from_slice(
            &fs::read(root().join(format!("native/recovery-input-{capture_label}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(original["phase"], phase);
        assert_eq!(original["command"], serde_json::to_value(&command).unwrap());
        assert_eq!(original["completion"], completion);
        return serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
    }
    let selected: Value =
        serde_json::from_slice(&fs::read(retained().join("selection.json")).unwrap()).unwrap();
    let pin_path = root().join(format!("native/independent-pin-{}.json", selected_cut()));
    let public = root().join("native");
    let mut config: Value =
        serde_json::from_slice(&fs::read(retained().join("runtime-template.json")).unwrap())
            .unwrap();
    config["history_target"] = json!(selected_cut() - 1);
    config["release"]["authorization"] = pin_file(&selected_authorization_path());
    let input = json!({"schema":"cec-dpos-b04-recovery-caller-v1","phase":phase,"selection":selected,
        "engine_sha256":fixture.genesis.engine_sha256(),"config_hash":fixture.genesis.ledger().context().config,
        "authorization":pin(&selected_authorization_path()),"helper":role(fixture,"helper"),"coordinator":role(fixture,"coordinator"),
        "archive":role(fixture,"archive"),"verifier":role(fixture,"verifier"),"envelope":role(fixture,"envelope"),
        "provider":role(fixture,"provider"),"view_crypto":role(fixture,"view_crypto"),"view_scopes":role(fixture,"view_scopes"),
        "recent_pin":pin(&pin_path),"runtime_config":config,"command":command,"completion":completion,"label":label,"capture_label":capture_label});
    let input_path = public.join(format!("recovery-input-{capture_label}.json"));
    save(&input_path, &input);
    let captures = root().join("runtime-captures");
    let log = |kind: &str| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(captures.join(format!("recovery-{capture_label}.{kind}")))
            .unwrap()
    };
    // This is the existing S09 source-denied child launch, within the finite
    // loopback-only outer service namespace. No second network sandbox is made.
    let mut command = std::process::Command::new("/usr/bin/bwrap");
    command.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--die-with-parent",
        "--new-session",
        "--bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]);
    for denied in [
        root().join("vault"),
        root().join("w"),
        root().join("native/producer-custody"),
        root().join("native/driver-decisions"),
        root().join("native/surviving-producer-custody"),
        root().join("native/surviving-driver-decisions"),
        root().join("native/cec-certificates"),
        root().join("native/validators"),
    ] {
        assert!(denied.is_dir());
        command.arg("--tmpfs").arg(denied);
    }
    command
        .arg("--")
        .arg(&fixture.roles["normal_caller"].path)
        .args([
            "--exact",
            "recovery::selected_saved_recovery_tail",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_B04_RECOVERY_INPUT", &input_path)
        .env(
            "CEC_B04_RECOVERY_SHA256",
            hex::encode(sha(&serde_json::to_vec(&input).unwrap())),
        )
        .stdin(std::process::Stdio::null())
        .stdout(log("stdout"))
        .stderr(log("stderr"));
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) != 0
                || libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = B04Service(command.spawn().unwrap());
    while child.0.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "normal recovered child exceeded original action deadline"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        child.0.wait().unwrap().success(),
        "normal source-denied recovered child failed; retain original state"
    );
    serde_json::from_slice(&fs::read(output).unwrap()).unwrap()
}

pub(super) fn recover(fixture: &NativeFixture, deadline: Instant) {
    let response = phase(
        fixture,
        "restore",
        None,
        json!({"kind":"observed"}),
        "restore",
        deadline,
    );
    assert!(matches!(
        response.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
}
