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

fn retain_exact(path: &Path, bytes: &[u8]) {
    if path.exists() {
        assert!(
            fs::read(path).unwrap() == bytes,
            "retained collector output changed"
        );
    } else {
        put(path, bytes);
    }
}

fn collect_contacts(fixture: &NativeFixture, password: &[u8], deadline: Instant) {
    let alice = original_owner(fixture, "alice", password, deadline);
    let bob = original_owner(fixture, "bob", password, deadline);
    let alice_trust = alice.selected.retained_recovery_trust().unwrap();
    let bob_trust = bob.selected.retained_recovery_trust().unwrap();
    for (name, selected) in [("alice", &alice.selected), ("bob", &bob.selected)] {
        for kind in ["receive", "change"] {
            // The selected-record AEAD binds this exact setup-owned bound.
            let bundle = selected
                .read(
                    &selected.directory().join(format!("{kind}-bundle")),
                    cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
                )
                .unwrap();
            retain_exact(&retained().join(format!("{name}-{kind}-bundle")), &bundle);
        }
    }
    retain_exact(
        &retained().join("payment-contacts.json"),
        &serde_json::to_vec(
            &json!({"alice_receive":alice_trust.receive_root,"alice_change":alice_trust.change_root,
            "bob_receive":bob_trust.receive_root,"bob_change":bob_trust.change_root}),
        )
        .unwrap(),
    );
}

/// Read back the already completed capture without enrolling, exporting,
/// resealing or selecting destination custody. The ordinary saved-package
/// reader authenticates through EOF against the independently retained pins.
fn completed_capture(fixture: &NativeFixture, unknown: &Value, password: &[u8], deadline: Instant) {
    let selected: Value =
        serde_json::from_slice(&fs::read(retained().join("selection.json")).unwrap()).unwrap();
    assert_eq!(selected["schema"], "cec-dpos-b04-retained-recovery-v1");
    let saved_unknown: Value =
        serde_json::from_slice(&fs::read(retained().join("uncertain-original.json")).unwrap())
            .unwrap();
    assert_eq!(
        &saved_unknown, unknown,
        "collector must retain the same uncertain original"
    );
    for (field, name) in [
        ("expectations", "expectations"),
        ("card", "original-card.cec"),
        ("companion", "catalog-continuity.cec"),
    ] {
        assert_eq!(selected["saved"][field], pin(&retained().join(name)));
    }
    let package = retained().join("full-wallet.cec");
    assert_eq!(selected["saved"]["package"], json!(package));
    assert_eq!(
        selected["destination_vault"],
        json!(root().join("recovered/vault"))
    );
    for (field, name) in [
        ("vault_id", "destination-vault-id"),
        ("stage_operation", "stage-operation"),
        ("owner_operation", "owner-operation"),
    ] {
        let bytes: Id = fs::read(retained().join(name)).unwrap().try_into().unwrap();
        assert_eq!(selected[field], json!(bytes));
    }
    let plan = crate::wallet_recovery_package::portable::saved_plan(&package).unwrap();
    assert!(plan.package_id().as_slice() == fs::read(retained().join("package-id")).unwrap());
    let expectations =
        RestoreExpectations::decode(&fs::read(retained().join("expectations")).unwrap()).unwrap();
    let package_password = Zeroizing::new(fs::read(retained().join("package-password")).unwrap());
    assert_eq!(package_password.len(), 32);
    let checker = OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: retained().join("check"),
    };
    let preview = crate::native_restore_staging::RestoreOpening::begin(
        &root().join("recovered/vault"),
        serde_json::from_value(selected["vault_id"].clone()).unwrap(),
        serde_json::from_value(selected["stage_operation"].clone()).unwrap(),
    )
    .unwrap()
    .prepare_saved(
        &package,
        expectations,
        MethodMaterial::Password {
            slot: SLOT,
            password: Zeroizing::new(package_password.to_vec()),
        },
        &checker,
        &helpers(fixture),
    )
    .unwrap();
    let consent = preview.native_consent(SLOT).unwrap();
    assert_eq!(consent.capture.accounts.len(), 1);
    let captured = &consent.capture.accounts[0];
    let alice = original_owner(fixture, "alice", password, deadline);
    let expected = alice.selected.expected_kit_account().unwrap();
    let trust = alice.selected.retained_recovery_trust().unwrap();
    assert_eq!(captured.owner, expected.owner);
    assert_eq!(
        captured.native_context,
        [
            expected.network,
            expected.config,
            expected.profile,
            expected.genesis
        ]
    );
    assert_eq!(captured.association, expected.association);
    assert!(captured.trust == trust);
    // These earlier native outputs are path-bound protected envelopes. They
    // remain evidence of that export, not portable kit/card dependencies. The
    // selected originals are authenticated inside the saved FullWallet above.
    for (name, source) in [
        ("original-kit.cec", "b04-export-original-kit.cec"),
        ("original-card.cec", "b04-export-original-card.cec"),
    ] {
        assert!(
            fs::read(retained().join(name)).unwrap()
                == fs::read(alice.request.directory.join("saved").join(source)).unwrap()
        );
    }
    retain_exact(
        &retained().join("copied-export-scope.json"),
        &serde_json::to_vec(&json!({"schema":"cec-dpos-b04-copied-export-scope-v1",
            "scope":"historical path-bound protected export; not portable recovery material",
            "kit":pin(&retained().join("original-kit.cec")),
            "card":pin(&retained().join("original-card.cec")),
            "selected_originals":"authenticated FullWallet embedded original kit and JSON card"}))
        .unwrap(),
    );
    assert_eq!(
        selected["expected_account"],
        json!({"owner":expected.owner,"network":expected.network,
        "config":expected.config,"profile":expected.profile,"genesis":expected.genesis,"association":expected.association})
    );
    assert_eq!(
        selected["trust"],
        json!({"original":hex::encode(trust.original),"receive_root":trust.receive_root,
        "change_root":trust.change_root,"required_until":trust.required_until,"transport":trust.transport})
    );
    assert_eq!(
        selected["account"],
        json!({"namespace":captured.path.network_namespace,"index":captured.path.account_index})
    );
    assert!(Instant::now() < deadline);
    drop(preview);
    collect_contacts(fixture, password, deadline);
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
    let resume_enrollment = retained().exists();
    assert_eq!(owner.request.directory, Path::new(binding::OWNER_ROOT));
    let password = Zeroizing::new(fs::read("/inputs/b04-password").unwrap());
    assert_eq!(password.len(), 32);
    if retained().join("selection.json").exists() {
        completed_capture(fixture, unknown, &password, deadline);
        return;
    }
    if resume_enrollment {
        // This continuation owns the observed enrollment-reply failure only.
        // A later partial/completed capture stays intact for its own exact
        // continuation; it must never fall through to a new package operation.
        let mut names: Vec<_> = fs::read_dir(retained())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "companion-identity",
                "destination-password",
                "package-password",
                "uncertain-original.json"
            ]
        );
        let saved: Value =
            serde_json::from_slice(&fs::read(retained().join("uncertain-original.json")).unwrap())
                .unwrap();
        assert_eq!(
            &saved, unknown,
            "capture must retain the same uncertain original"
        );
    } else {
        mkdir(&retained());
        save(&retained().join("uncertain-original.json"), unknown);
        fresh_seed(&retained(), "package-password");
        fresh_seed(&retained(), "destination-password");
        fresh_seed(&root().join("vault"), "b04-catalog-peer-key");
        let identity = age::x25519::Identity::generate();
        put(
            &retained().join("companion-identity"),
            identity.to_string().expose_secret().as_bytes(),
        );
    }
    let package_password = Zeroizing::new(fs::read(retained().join("package-password")).unwrap());
    let destination_password =
        Zeroizing::new(fs::read(retained().join("destination-password")).unwrap());
    assert_eq!(package_password.len(), 32);
    assert_eq!(destination_password.len(), 32);
    let peer_seed = Zeroizing::new(fs::read(root().join("vault/b04-catalog-peer-key")).unwrap());
    let peer = SigningKey::from_bytes(peer_seed.as_slice().try_into().unwrap());
    let identity_text =
        Zeroizing::new(fs::read_to_string(retained().join("companion-identity")).unwrap());
    let identity: age::x25519::Identity = identity_text.parse().ok().unwrap();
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
    let (session, enrollment) = if resume_enrollment {
        // NativeCatalog authenticates the retained original journal and owns
        // idempotent provider reconciliation. Never preview another enrollment.
        let observed = match catalog.current_snapshot(&session) {
            Ok(current) => current,
            Err(crate::WalletError::RecoveryGuarded) => {
                catalog
                    .resume_enrollment(&session, &providers().capabilities)
                    .unwrap();
                catalog.current_snapshot(&session).unwrap()
            }
            Err(error) => panic!("retained Catalog current refused: {error:?}"),
        };
        let decision = observed.decision();
        let enrollment = decision.enrollment();
        assert_eq!(enrollment.providers, providers().identities);
        assert_eq!(enrollment.network, providers().network);
        assert!(enrollment.peers.contains(&peer.verifying_key().to_bytes()));
        let initial = cec_core::pndr_catalog_authority::Record::parse(
            decision.records().first().unwrap(),
            enrollment,
        )
        .unwrap();
        assert_eq!(initial.index, 0);
        (session, initial.authorization)
    } else {
        let action = catalog
            .preview_enrollment(&session, providers(), peer.verifying_key().to_bytes())
            .unwrap();
        catalog
            .enroll(&session, action, current(&password), false)
            .unwrap()
    };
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
            &wallet_environment(fixture, deadline),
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
    // Retain the native path-bound export as local historical evidence only.
    // Portable original kit/card factors are owned by the FullWallet below.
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
    let origin_validator_slot = exit_origin_slot();
    let exit: economics::ExitStage =
        serde_json::from_slice(&fs::read(root().join("native/exit-stage.json")).unwrap()).unwrap();
    let origin_pool = exit.movement.entry.destination_pool;
    assert_eq!(
        id(&authorization["nodes"][origin_validator_slot]["pool_id_hex"]),
        origin_pool
    );
    let origin_key = &authorization["nodes"][origin_validator_slot]["comet_public_key_hex"];
    let source_validator_indices = vec![
        original_keys
            .iter()
            .position(|original| original == origin_key)
            .expect("exit-origin pool's actual original native key"),
    ];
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
        "origin_validator_slot":origin_validator_slot,"origin_pool_hex":hex::encode(origin_pool),
        "validator_projection":pin(&projection_path),
        "source_wallet_probe_sha256":sha(&fs::read(&marker).unwrap()),
        "original_validator_probe_sha256":sha(&fs::read(&validator_probe).unwrap())});
    save(&retained().join("selection.json"), &descriptor);
    collect_contacts(fixture, &password, deadline);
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
    serde_json::from_value(
        phase_output(fixture, phase, command, completion, label, deadline, None).0,
    )
    .unwrap()
}

pub(super) fn disclosure_preview(
    fixture: &NativeFixture,
    selector: crate::pndr_disclosure::DisclosureSelector,
    label: &str,
    deadline: Instant,
) -> Value {
    let value = phase_output(
        fixture,
        "execute",
        Some(crate::runtime_ipc::TypedRuntimeCommand::DisclosurePreview { selector }),
        json!({"kind":"observed"}),
        label,
        deadline,
        None,
    )
    .0;
    assert_eq!(value["schema"], "cec-dpos-b04-disclosure-observation-v1");
    value
}

#[allow(clippy::too_many_arguments)]
pub(super) fn quote_confirm(
    fixture: &NativeFixture,
    quote: crate::runtime_ipc::TypedRuntimeCommand,
    command_material: [u8; 32],
    quote_label: &str,
    confirm_label: &str,
    receipt_path: &Path,
    deadline: Instant,
) -> (
    crate::runtime_ipc::RuntimeResponse,
    crate::runtime_ipc::RuntimeResponse,
    crate::runtime_ipc::TypedRuntimeCommand,
) {
    use crate::{pndr_api as api, runtime_ipc::TypedRuntimeCommand as T};
    for label in [quote_label, confirm_label] {
        assert!(
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        );
    }
    assert_ne!(quote_label, confirm_label);
    assert_eq!(receipt_path.parent(), Some(root().join("native").as_path()));
    let T::ContactPayment {
        operation: quote_command @ api::Command::Quote { .. },
    } = &quote
    else {
        panic!("exact paired Quote")
    };
    let spec = json!({"command_material":command_material,"quote_label":quote_label,"confirm_label":confirm_label,"receipt_path":receipt_path});
    let binding = json!({"quote_command":quote,"quote_confirm":spec});
    let label = format!("{confirm_label}-pair");
    let stable = root().join(format!(
        "native/recovery-pair-complete-{confirm_label}.json"
    ));
    let (value, capture_label) = if stable.exists() {
        let completed: Value = serde_json::from_slice(&fs::read(&stable).unwrap()).unwrap();
        assert_eq!(
            completed["schema"],
            "cec-dpos-b04-quote-confirm-complete-v1"
        );
        assert_eq!(completed["binding"], binding);
        let capture = completed["capture_label"].as_str().unwrap().to_owned();
        assert!(
            capture == label
                || capture
                    .strip_prefix(&format!("{label}-continue-"))
                    .is_some_and(|v| v.len() == 4 && v.bytes().all(|b| b.is_ascii_digit()))
        );
        let output = root().join(format!("native/recovery-output-{capture}.json"));
        let child = root().join(format!("native/recovery-child-complete-{capture}.json"));
        assert_eq!(completed["child_receipt"], pin(&child));
        require_child_completion(&child, &output, &capture, "recovered", &binding);
        (
            serde_json::from_slice(&fs::read(output).unwrap()).unwrap(),
            capture,
        )
    } else {
        phase_output(
            fixture,
            "execute",
            Some(quote.clone()),
            json!({"kind":"contact_submitted","receipt_path":receipt_path}),
            &label,
            deadline,
            Some(spec),
        )
    };
    assert_eq!(value["schema"], "cec-dpos-b04-quote-confirm-output-v1");
    let quoted: crate::runtime_ipc::RuntimeResponse =
        serde_json::from_value(value["quote"].clone()).unwrap();
    let submitted: crate::runtime_ipc::RuntimeResponse =
        serde_json::from_value(value["submitted"].clone()).unwrap();
    assert!(
        quoted.status == crate::runtime_ipc::ResponseStatus::Observed
            && quoted.error_code.is_none()
    );
    assert!(
        submitted.status == crate::runtime_ipc::ResponseStatus::Observed
            && submitted.error_code.is_none()
    );
    let confirm: T =
        serde_json::from_slice(&serde_json::to_vec(&value["confirm_command"]).unwrap()).unwrap();
    assert!(
        quoted
            .contact_payment
            .as_ref()
            .unwrap()
            .valid_for(quote_command)
    );
    let Some(api::Response::Quote {
        quote: actual_quote,
    }) = &quoted.contact_payment
    else {
        panic!("actual Quote response")
    };
    let expected = T::ContactPayment {
        operation: api::Command::Confirm {
            command_id: hex::encode(&command_material[..16]),
            quote: actual_quote.clone(),
        },
    };
    assert_eq!(
        serde_json::to_value(&confirm).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
    let T::ContactPayment { operation } = &confirm else {
        unreachable!()
    };
    assert!(
        submitted
            .contact_payment
            .as_ref()
            .unwrap()
            .valid_for(operation)
    );
    assert_eq!(value["quote_label"], quote_label);
    assert_eq!(value["confirm_label"], confirm_label);
    if !stable.exists() {
        save(
            &stable,
            &json!({"schema":"cec-dpos-b04-quote-confirm-complete-v1","binding":binding,
            "capture_label":capture_label,"child_receipt":pin(&root().join(format!("native/recovery-child-complete-{capture_label}.json")))}),
        );
    }
    (quoted, submitted, confirm)
}

fn phase_output(
    fixture: &NativeFixture,
    phase: &str,
    command: Option<crate::runtime_ipc::TypedRuntimeCommand>,
    completion: Value,
    label: &str,
    deadline: Instant,
    pair: Option<Value>,
) -> (Value, String) {
    use std::os::unix::process::CommandExt;
    assert!(matches!(phase, "restore" | "execute" | "query"));
    let typed_command = serde_json::to_value(&command).unwrap();
    let command_value = pair.as_ref().map_or_else(
        || typed_command.clone(),
        |pair| json!({"quote_command":typed_command,"quote_confirm":pair}),
    );
    assert!(
        label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    );
    let mut capture_label = if phase == "query" {
        format!("{label}-query-h{}", selected_cut())
    } else {
        label.to_owned()
    };
    let mut output = root().join(format!("native/recovery-output-{capture_label}.json"));
    if output.exists()
        && (pair.is_none()
            || root()
                .join(format!(
                    "native/recovery-child-complete-{capture_label}.json"
                ))
                .exists())
    {
        require_child_completion(
            &root().join(format!(
                "native/recovery-child-complete-{capture_label}.json"
            )),
            &output,
            &capture_label,
            "recovered",
            &command_value,
        );
        let original: Value = serde_json::from_slice(
            &fs::read(root().join(format!("native/recovery-input-{capture_label}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(original["phase"], phase);
        assert_eq!(original["command"], serde_json::to_value(&command).unwrap());
        assert_eq!(original["completion"], completion);
        assert_eq!(
            original["quote_confirm"],
            serde_json::to_value(&pair).unwrap()
        );
        return (
            serde_json::from_slice(&fs::read(output).unwrap()).unwrap(),
            capture_label,
        );
    }
    let selected: Value =
        serde_json::from_slice(&fs::read(retained().join("selection.json")).unwrap()).unwrap();
    let base_capture_label = capture_label.clone();
    let base_output = output.clone();
    let original_input = root().join(format!("native/recovery-input-{capture_label}.json"));
    let restore_continuation = phase == "restore" && original_input.exists();
    let pair_continuation = pair.is_some() && original_input.exists();
    let command_continuation =
        pair.is_none() && matches!(phase, "execute" | "query") && original_input.exists();
    if pair_continuation || command_continuation {
        let previous: Value = serde_json::from_slice(&fs::read(&original_input).unwrap()).unwrap();
        assert_eq!(previous["phase"], phase);
        assert_eq!(previous["label"], label);
        assert_eq!(previous["selection"], selected);
        assert_eq!(previous["command"], typed_command);
        assert_eq!(
            previous["quote_confirm"],
            serde_json::to_value(&pair).unwrap()
        );
        assert_eq!(previous["completion"], completion);
        let invocation = std::env::var("CEC_B04_INVOCATION").unwrap();
        assert!(invocation.len() == 4 && invocation.bytes().all(|b| b.is_ascii_digit()));
        capture_label = format!("{label}-continue-{invocation}");
        output = root().join(format!("native/recovery-output-{capture_label}.json"));
        assert!(
            !output.exists(),
            "command continuation capture is append-only"
        );
    }
    let completed_owner_continuation =
        restore_continuation && root().join("recovered/account/restore-complete").is_file();
    let pending_engine_continuation = restore_continuation
        && !completed_owner_continuation
        && root()
            .join("recovered/account/recovered-owner-pending")
            .is_file();
    if restore_continuation {
        // Select only diagnosed boundaries. Owning APIs authenticate the
        // original stage and pending owner or completed selection themselves.
        assert!(root().join("recovered/vault").is_dir());
        if pending_engine_continuation || completed_owner_continuation {
            assert!(root().join("imports/p/originals").is_dir());
            assert!(root().join("native/imported-services-p.plan").is_file());
            let prior = if completed_owner_continuation {
                "0022"
            } else {
                "0021"
            };
            assert!(
                root()
                    .join(format!(
                        "native/recovery-stage-readback-restore-continue-{prior}.json"
                    ))
                    .is_file()
            );
        } else {
            assert!(!root().join("recovered/account").exists());
            assert!(!root().join("imports/p/originals").exists());
            assert!(!root().join("native/imported-services-p.plan").exists());
        }
        let previous: Value = serde_json::from_slice(&fs::read(&original_input).unwrap()).unwrap();
        assert_eq!(previous["phase"], phase);
        assert_eq!(previous["label"], label);
        assert_eq!(previous["selection"], selected);
        assert_eq!(previous["command"], serde_json::to_value(&command).unwrap());
        assert_eq!(previous["completion"], completion);
        let invocation = std::env::var("CEC_B04_INVOCATION").unwrap();
        assert!(invocation.len() == 4 && invocation.bytes().all(|b| b.is_ascii_digit()));
        capture_label = format!("{label}-continue-{invocation}");
        output = root().join(format!("native/recovery-output-{capture_label}.json"));
        assert!(!output.exists(), "continuation invocation is append-only");
    }
    let pin_path = root().join(format!("native/independent-pin-{}.json", selected_cut()));
    let public = root().join("native");
    let live_recent_pin = pin(&pin_path);
    let (recent_pin, config) = if restore_continuation || pair_continuation || command_continuation
    {
        // The original restore intent remains byte-exact. A later independent
        // signed pin authorizes live Start without rewriting that old intent.
        let previous: Value = serde_json::from_slice(&fs::read(&original_input).unwrap()).unwrap();
        (
            previous["recent_pin"].clone(),
            previous["runtime_config"].clone(),
        )
    } else {
        let mut config: Value =
            serde_json::from_slice(&fs::read(retained().join("runtime-template.json")).unwrap())
                .unwrap();
        config["history_target"] = json!(selected_cut() - 1);
        (live_recent_pin.clone(), config)
    };
    assert_eq!(
        config["release"]["authorization"],
        pin_file(&wallet_role_paths().0),
        "saved inner kit and checked wallet transport retain their exact original authorization"
    );
    let original_decision: Option<Value> = std::env::var("CEC_B04_RECIPIENT_ORIGINAL_CONTINUATION")
        .ok()
        .map(|raw| {
            assert!(raw.len() <= 16384 && label == "recipient-send-confirm-pair" && pair.is_some());
            serde_json::from_str(&raw).unwrap()
        });
    let input = json!({"schema":"cec-dpos-b04-recovery-caller-v1","phase":phase,"selection":selected,
    "engine_sha256":fixture.genesis.engine_sha256(),"config_hash":fixture.genesis.ledger().context().config,
    "authorization":pin(&wallet_role_paths().0),"helper":role(fixture,"helper"),"coordinator":role(fixture,"coordinator"),
    "archive":role(fixture,"archive"),"verifier":{"path":wallet_verifier(fixture).path,"sha256":hex::decode(wallet_verifier(fixture).sha256_hex).unwrap()},"envelope":role(fixture,"envelope"),
    "provider":role(fixture,"provider"),"view_crypto":role(fixture,"view_crypto"),"view_scopes":role(fixture,"view_scopes"),
    "recent_pin":recent_pin,"live_recent_pin":live_recent_pin,"runtime_config":config,"command":command,"completion":completion,"label":label,"capture_label":capture_label,
    "restore_continuation":restore_continuation,"pending_engine_continuation":pending_engine_continuation,
    "completed_owner_continuation":completed_owner_continuation,"quote_confirm":pair,"recipient_original_continuation":original_decision,
    "retained_pair_quote":pair.as_ref().and_then(|spec| {
        let path = root().join(format!("native/recovery-pair-quote-{}.json", spec["confirm_label"].as_str().unwrap()));
        path.exists().then(|| pin(&path))
    })});
    if restore_continuation || pair_continuation || command_continuation {
        let previous: Value = serde_json::from_slice(&fs::read(&original_input).unwrap()).unwrap();
        for field in [
            "engine_sha256",
            "config_hash",
            "authorization",
            "recent_pin",
            "runtime_config",
        ] {
            assert_eq!(
                previous[field], input[field],
                "retained recovery context changed"
            );
        }
        if pair_continuation || command_continuation {
            for field in [
                "helper",
                "coordinator",
                "archive",
                "verifier",
                "envelope",
                "provider",
                "view_crypto",
                "view_scopes",
            ] {
                assert_eq!(
                    previous[field], input[field],
                    "paired original worker context changed"
                );
            }
        }
    }
    if pending_engine_continuation || completed_owner_continuation {
        let prior = if completed_owner_continuation {
            "0022"
        } else {
            "0021"
        };
        let previous: Value = serde_json::from_slice(
            &fs::read(root().join(format!(
                "native/recovery-input-restore-continue-{prior}.json"
            )))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            previous["capture_label"],
            format!("restore-continue-{prior}")
        );
        assert_eq!(previous["restore_continuation"], true);
        if completed_owner_continuation {
            assert_eq!(previous["pending_engine_continuation"], true);
        }
        for field in [
            "phase",
            "selection",
            "engine_sha256",
            "config_hash",
            "authorization",
            "helper",
            "coordinator",
            "archive",
            "verifier",
            "envelope",
            "provider",
            "view_crypto",
            "view_scopes",
            "recent_pin",
            "runtime_config",
            "command",
            "completion",
            "label",
        ] {
            assert_eq!(
                previous[field], input[field],
                "pending owner continuation changed original context"
            );
        }
    }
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
    // This receipt follows the child's successful actor close/terminal check.
    // A failed child may leave raw output, which must never become a cache PASS.
    save(
        &root().join(format!(
            "native/recovery-child-complete-{capture_label}.json"
        )),
        &child_completion_value(
            &input_path,
            &output,
            &capture_label,
            "recovered",
            &command_value,
        ),
    );
    if command_continuation {
        assert!(
            !base_output.exists(),
            "failed raw canonical output requires explicit reconciliation"
        );
        put(&base_output, &fs::read(&output).unwrap());
        save(
            &root().join(format!(
                "native/recovery-child-complete-{base_capture_label}.json"
            )),
            &child_completion_value(
                &input_path,
                &base_output,
                &base_capture_label,
                "recovered",
                &command_value,
            ),
        );
    }
    (
        serde_json::from_slice(&fs::read(output).unwrap()).unwrap(),
        capture_label,
    )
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
