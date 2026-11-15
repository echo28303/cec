//! Exact S18 composition of the existing FullWallet-v3, Catalog and native
//! recovered-owner paths. Saved material grants neither Start nor spending consent.
use super::*;
use crate::{
    native_catalog::{CatalogProviders, NativeCatalog},
    native_restore_staging::{RestoreExpectations, RestoreOpening, StagedRestore},
    native_session::NativeWallet,
    native_session_recovered_master::NativeOwnerRestore,
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::ArchiveCodecSettings,
    pndr_recovery_kit::{ArchiveWorkerPin, KitCheckRequest, RecoveryFactor},
    protected_master_recovery::ProtectedMasterRecovery,
    protected_recovered_owner::RecoveredOwner,
    protected_setup::Credential,
    wallet_recovery_package::{
        OfflineChecker,
        portable::{MethodDescriptor, MethodMaterial, PortablePlan},
        records::{ApprovalRecord, IntendedRecord},
    },
};
use age::secrecy::ExposeSecret;
use zeroize::Zeroizing;

const SLOT: [u8; 16] = [0x18; 16];
fn inputs(run: &Run) -> PathBuf {
    run.root.join("recovery-inputs")
}
fn checkpoints(run: &Run) -> PathBuf {
    run.root.join("checkpoints")
}
fn destination(run: &Run) -> PathBuf {
    run.root.join("restored/master")
}
pub(super) fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}
fn original(password: &[u8]) -> Credential<'_> {
    super::swaps_s09_resident::credential(password)
}
fn random() -> Id {
    let mut value = [0; 32];
    OsRng.fill_bytes(&mut value);
    value
}
fn retain(path: &Path, value: &[u8]) -> Check {
    ck(
        setup::write_new(path, value),
        "S18_MASTER_NO_CLOBBER_PRIVATE_WRITE",
    )
}
fn factor(run: &Run, name: &str) -> Check<Zeroizing<Vec<u8>>> {
    let value = Zeroizing::new(read(&inputs(run).join(name), 32)?);
    need(value.len() == 32, "S18_MASTER_FACTOR_LENGTH")?;
    Ok(value)
}
fn saved_id(run: &Run, name: &str) -> Check<Id> {
    ck(
        read(&inputs(run).join(name), 32)?.try_into(),
        "S18_MASTER_ID_LENGTH",
    )
}
fn worker(run: &Run, role: &str) -> Check<ArchiveWorkerPin> {
    let selected = run.role(role)?;
    Ok(ArchiveWorkerPin {
        path: selected.path,
        sha256: hash(&selected.sha256_hex)?,
    })
}
fn checker(run: &Run) -> Check<OfflineChecker> {
    let workspace = inputs(run).join("native-check");
    new_dir(&workspace)?;
    Ok(OfflineChecker {
        worker: worker(run, "archive")?,
        workspace,
    })
}
fn helpers(run: &Run) -> Check<cec_disclosure::account_view::PinnedHelpers> {
    let crypto = run.role("view_crypto")?;
    let scopes = run.role("view_scopes")?;
    ck(
        cec_disclosure::account_view::PinnedHelpers::pin(
            &crypto.path,
            hash(&crypto.sha256_hex)?,
            &scopes.path,
            hash(&scopes.sha256_hex)?,
        ),
        "S18_MASTER_VIEW_PINS",
    )
}
fn endpoints(run: &Run) -> [PathBuf; 2] {
    [run.root.join("q/sa/m.sock"), run.root.join("q/sb/m.sock")]
}
/// Source-selected provider capabilities use the maintained enrollment grammar.
/// They are authenticated again by NativeCatalog against the original pair.
fn providers(run: &Run) -> Check<CatalogProviders> {
    let raw = Zeroizing::new(read(
        &inputs(run).join("catalog-provider-enrollment"),
        4096,
    )?);
    let mut bytes = raw
        .strip_prefix(b"PNDRW09CATS\x01")
        .ok_or("S18_CATALOG_ENROLLMENT_MAGIC")?;
    let mut identities = Vec::new();
    let mut networks = Vec::new();
    let mut capabilities = Vec::new();
    for _ in 0..2 {
        need(bytes.len() >= 98, "S18_CATALOG_ENROLLMENT_BOUNDS")?;
        identities.push(cec_core::pndr_catalog_authority::Provider {
            service: ck(bytes[..32].try_into(), "S18_CATALOG_SERVICE")?,
            key: ck(bytes[32..64].try_into(), "S18_CATALOG_KEY")?,
        });
        networks.push(<Id>::try_from(&bytes[64..96]).map_err(|_| "S18_CATALOG_NETWORK")?);
        let count =
            u16::from_be_bytes(bytes[96..98].try_into().map_err(|_| "S18_CATALOG_COUNT")?) as usize;
        bytes = &bytes[98..];
        need(
            count <= 492 && bytes.len() >= count,
            "S18_CATALOG_CAPABILITY_BOUND",
        )?;
        capabilities.push(bytes[..count].to_vec());
        bytes = &bytes[count..];
    }
    need(
        bytes.is_empty() && networks[0] == networks[1],
        "S18_CATALOG_EXACT_ENROLLMENT",
    )?;
    Ok(CatalogProviders {
        endpoints: endpoints(run),
        identities: ck(identities.try_into(), "S18_CATALOG_PAIR")?,
        network: networks[0],
        capabilities: ck(capabilities.try_into(), "S18_CATALOG_PAIR")?,
    })
}
fn intended(run: &Run) -> Check<crate::wallet_recovery_package::IntendedCapture> {
    let record: IntendedRecord = ck(
        serde_json::from_slice(&read(
            &checkpoints(run).join("native-intended.json"),
            4 * 1024 * 1024,
        )?),
        "S18_MASTER_EXPECTED_CAPTURE",
    )?;
    ck(record.intended(), "S18_MASTER_EXPECTED_CAPTURE")
}
fn scope(run: &Run) -> Check {
    need(
        run.swaps_s18_journey()
            && run.genesis.ledger().descriptor().swaps_s18_local()
            && cec_core::pndr_swaps_s18_binding::is_fixture_root(&run.root),
        "S18_MASTER_EXACT_SCOPE",
    )
}

/// Before source denial, capture real original-kit/current FullWallet-v3 and a
/// separately encrypted Catalog continuity companion. No runtime actor starts.
pub(super) fn capture(run: &Run, target: u64) -> Check {
    scope(run)?;
    need(
        !run.root.join("original-owner-offline.json").exists(),
        "S18_MASTER_SOURCE_ALREADY_DENIED",
    )?;
    new_dir(&inputs(run))?;
    new_dir(&checkpoints(run))?;
    need(
        !inputs(run).join("native-capture-started").exists(),
        "S18_MASTER_CAPTURE_ALREADY_SELECTED",
    )?;
    retain(
        &inputs(run).join("native-capture-started"),
        b"CEC-S18-FULLWALLET-CAPTURE-v1\n",
    )?;
    for name in [
        "package-password",
        "destination-password",
        "destination-id",
        "stage-operation",
        "owner-operation",
        "package-id",
    ] {
        retain(&inputs(run).join(name), &random())?;
    }
    let identity = age::x25519::Identity::generate();
    retain(
        &inputs(run).join("companion-identity"),
        identity.to_string().expose_secret().as_bytes(),
    )?;
    let pass = super::swaps_s09_resident::password(&run.root, 1)?;
    let meta = super::swaps_s09_resident::meta(&run.root, 1)?;
    let id: Id = ck(
        serde_json::from_value(meta["id"].clone()),
        "S18_MASTER_SOURCE_ID",
    )?;
    let vault = super::swaps_s09_resident::vault(&run.root, 1);
    let peer = ed25519_dalek::SigningKey::from_bytes(&random());
    let (mut catalog, session) = ck(
        NativeCatalog::begin_opening().open_source(&vault, id, original(&pass), endpoints(run)),
        "S18_SOURCE_CATALOG_OPEN",
    )?;
    let action = ck(
        catalog.preview_enrollment(&session, providers(run)?, peer.verifying_key().to_bytes()),
        "S18_SOURCE_CATALOG_PREVIEW",
    )?;
    let (session, _) = ck(
        catalog.enroll(&session, action, original(&pass), false),
        "S18_SOURCE_CATALOG_ENROLL",
    )?;
    let companion = inputs(run).join("catalog-continuity.cec");
    let action = ck(
        catalog.preview_companion(&session, &companion, identity.to_public()),
        "S18_SOURCE_COMPANION_PREVIEW",
    )?;
    ck(
        catalog.save_companion(&session, action, &identity, original(&pass), false),
        "S18_SOURCE_COMPANION_SAVE",
    )?;
    drop(catalog);
    let request = run.request(1);
    let (mut wallet, session) = run.s09_with_environment(|env| {
        ck(
            NativeWallet::open(
                &vault,
                id,
                original(&pass),
                &run.s09_binding(1, env)?,
                &request,
                env,
            ),
            "S18_MASTER_SOURCE_OPEN",
        )
    })?;
    drop(ck(
        wallet.open_personal_records(&session, original(&pass)),
        "S18_MASTER_PERSONAL_SNAPSHOT",
    )?);
    let kit = request.directory.join("saved/s18-original-kit.cec");
    let card = request.directory.join("saved/s18-original-card.cec");
    let action = ck(
        wallet.recovery_export_preview(&session, &kit, &card),
        "S18_MASTER_ORIGINAL_PREVIEW",
    )?;
    let approval = ck(
        wallet.authorize_sensitive(&session, action.authorization_preview(), original(&pass)),
        "S18_MASTER_ORIGINAL_APPROVAL",
    )?;
    ck(
        wallet.export_recovery(&session, action, &approval),
        "S18_MASTER_ORIGINAL_EXPORT",
    )?;
    let checker = checker(run)?;
    let helpers = helpers(run)?;
    let package = inputs(run).join("full-wallet.cec");
    let plan = ck(
        PortablePlan::new(
            saved_id(run, "package-id")?,
            vec![ck(
                MethodDescriptor::password(SLOT),
                "S18_PACKAGE_PASSWORD_SLOT",
            )?],
        ),
        "S18_PACKAGE_PLAN",
    )?;
    let action = ck(
        wallet.prepare_composed_recovery(
            &session,
            original(&pass),
            Some(&request),
            plan.clone(),
            &package,
            &checker,
            &helpers,
        ),
        "S18_FULLWALLET_V3_PREVIEW",
    )?;
    let intended = action.intended_capture().clone();
    let approval = action.recovery_preview().clone();
    need(
        intended.accounts.len() == 1,
        "S18_ONE_ORIGINAL_NATIVE_ACCOUNT",
    )?;
    save(
        &checkpoints(run).join("native-intended.json"),
        &IntendedRecord::new(&intended),
    )?;
    save(
        &checkpoints(run).join("native-approval.json"),
        &ApprovalRecord::new(&approval),
    )?;
    let mut config = run.config(1, target, false)?;
    config["swap_external"] = Value::Null;
    save(
        &checkpoints(run).join("native-runtime-template.json"),
        &config,
    )?;
    let password = factor(run, "package-password")?;
    ck(
        wallet.export_composed_recovery(
            &session,
            action,
            original(&pass),
            Some(&request),
            &checker,
            &helpers,
            |_, _, check| {
                check()?;
                Ok(vec![MethodMaterial::Password {
                    slot: SLOT,
                    password: Zeroizing::new(password.to_vec()),
                }])
            },
        ),
        "S18_FULLWALLET_V3_EXPORT",
    )?;
    ck(wallet.close(), "S18_MASTER_SOURCE_CLOSE")?;
    let bytes = ck(
        setup::read(&package, crate::wallet_recovery_package::MAX_CIPHERTEXT),
        "S18_PACKAGE_PRIVATE_READBACK",
    )?;
    let expectations = ck(
        RestoreExpectations::new(
            plan,
            intended,
            approval,
            Sha256::digest(&*bytes).into(),
            bytes.len() as u64,
        ),
        "S18_PACKAGE_EXPECTATIONS",
    )?;
    retain(
        &checkpoints(run).join("native-expectations"),
        &ck(expectations.encode(), "S18_EXPECTATIONS_ENCODING")?,
    )?;
    let checked = ck(
        opening(run)?.prepare_saved(
            &package,
            expectations,
            MethodMaterial::Password {
                slot: SLOT,
                password: Zeroizing::new(password.to_vec()),
            },
            &checker,
            &helpers,
        ),
        "S18_INDEPENDENT_SAVED_FULLWALLET_V3_VALIDATION",
    )?;
    need(
        ck(checked.native_consent(SLOT), "S18_SAVED_CAPTURE_PREVIEW")?
            .capture
            .accounts
            .len()
            == 1,
        "S18_SAVED_CAPTURE_EXACT_ACCOUNT",
    )?;
    drop(checked);
    save(
        &checkpoints(run).join("native-capture-complete.json"),
        &json!({"schema":"cec-swaps-s18-fullwallet-capture-v1","body_version":3,"source_actors_started":0}),
    )
}

fn opening(run: &Run) -> Check<RestoreOpening> {
    ck(
        RestoreOpening::begin(
            &destination(run),
            saved_id(run, "destination-id")?,
            saved_id(run, "stage-operation")?,
        ),
        "S18_RESTORE_OPENING",
    )
}
fn staged(run: &Run) -> Check<StagedRestore> {
    let password = factor(run, "destination-password")?;
    ck(
        opening(run)?.open_password(SLOT, &password, &checker(run)?, &helpers(run)?),
        "S18_INACTIVE_REOPEN",
    )
}
/// Authenticate the complete package and select local protected staging only.
/// No Catalog RECOVER, FENCE, wallet actor, proof or financial command is called.
pub(super) fn import(run: &Run) -> Check {
    scope(run)?;
    super::swaps_s18_recovery::source_denial(run)?;
    need(
        run.root.join("original-owner-offline.json").exists(),
        "S18_SOURCE_DENIAL_REQUIRED",
    )?;
    new_dir(&run.root.join("restored"))?;
    let expectations = ck(
        RestoreExpectations::decode(&read(
            &checkpoints(run).join("native-expectations"),
            4 * 1024 * 1024,
        )?),
        "S18_EXPECTATIONS_DECODE",
    )?;
    let package_password = factor(run, "package-password")?;
    let destination_password = factor(run, "destination-password")?;
    let preview = ck(
        opening(run)?.prepare_saved(
            &inputs(run).join("full-wallet.cec"),
            expectations,
            MethodMaterial::Password {
                slot: SLOT,
                password: Zeroizing::new(package_password.to_vec()),
            },
            &checker(run)?,
            &helpers(run)?,
        ),
        "S18_FULLWALLET_V3_INACTIVE_IMPORT",
    )?;
    need(
        ck(preview.native_consent(SLOT), "S18_INACTIVE_PREVIEW")?
            .capture
            .accounts
            .len()
            == 1,
        "S18_INACTIVE_ACCOUNT_COUNT",
    )?;
    let staged = ck(
        preview.confirm_password(SLOT, &destination_password),
        "S18_INACTIVE_LOCAL_PASSWORD_SELECTION",
    )?;
    let progress = ck(staged.progress(), "S18_INACTIVE_PROGRESS")?;
    need(
        !progress.current_catalog_established
            && !progress.pending_obligations_established
            && progress.rows.iter().all(|r| !r.financially_usable),
        "S18_INACTIVE_HAS_NO_FINANCIAL_AUTHORITY",
    )?;
    save(
        &run.root.join("inactive-native-import.json"),
        &json!({"schema":"cec-swaps-s18-inactive-native-import-v1","actors":0,"financial_operations":0,"fence":false,"progress":progress}),
    )
}

pub(super) struct Activated {
    pub(super) master: ProtectedMasterRecovery,
    pub(super) owner: RecoveredOwner,
    pub(super) config: OwnerRuntimeConfig,
}
/// Explicit activation is the only path here that obtains current Catalog
/// authority and performs the original-rooted native restore and successor FENCE.
/// Reopening reuses the same operation and destination through those owners.
pub(super) fn activate(run: &Run, _target: u64) -> Check<Activated> {
    scope(run)?;
    super::swaps_s18_recovery::source_denial(run)?;
    need(
        run.root.join("original-owner-offline.json").exists(),
        "S18_SOURCE_DENIAL_REQUIRED",
    )?;
    let password = factor(run, "destination-password")?;
    let id = saved_id(run, "destination-id")?;
    let opened = if run.root.join("native-activation-complete.json").exists() {
        ck(
            NativeCatalog::begin_opening().open_recovered(
                &destination(run),
                id,
                credential(&password),
                endpoints(run),
            ),
            "S18_CURRENT_DESTINATION_CATALOG",
        )?
    } else {
        let staged = staged(run)?;
        let text = Zeroizing::new(
            String::from_utf8(read(&inputs(run).join("companion-identity"), 256)?)
                .map_err(|_| "S18_COMPANION_IDENTITY")?,
        );
        let identity: age::x25519::Identity = text.parse().map_err(|_| "S18_COMPANION_IDENTITY")?;
        let (mut catalog, session) = ck(
            NativeCatalog::begin_opening().begin_staged_recovery(
                &staged,
                &inputs(run).join("catalog-continuity.cec"),
                &identity,
                endpoints(run),
                credential(&password),
            ),
            "S18_STAGED_CATALOG_PROMOTION",
        )?;
        let action = ck(
            catalog.preview_recovery(&session),
            "S18_EXPLICIT_CATALOG_RECOVER_PREVIEW",
        )?;
        ck(
            catalog.recover(&session, action, credential(&password), false),
            "S18_EXPLICIT_CATALOG_RECOVER",
        )?;
        (catalog, session)
    };
    let (catalog, session) = opened;
    let catalog_current = ck(
        catalog.current_snapshot(&session),
        "S18_FRESH_CATALOG_AUTHORITY",
    )?;
    drop(catalog);
    let mut master = ck(
        ProtectedMasterRecovery::open(&destination(run), id, credential(&password)),
        "S18_CURRENT_DESTINATION_MASTER",
    )?;
    let expected = intended(run)?;
    need(expected.accounts.len() == 1, "S18_EXPECTED_ONE_ACCOUNT")?;
    let selected = ck(
        master.select_covered_account(
            expected.accounts[0].allocation.path,
            &expected,
            &checker(run)?,
            None,
            &catalog_current,
        ),
        "S18_CHECKED_ORIGINAL_ACCOUNT_SELECTION",
    )?;
    let request = OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust: expected.accounts[0].trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: inputs(run).join("full-wallet.cec"),
            worker: worker(run, "archive")?,
            workspace: checker(run)?.workspace,
        },
        destination: PathBuf::from(cec_core::pndr_swaps_s18_binding::RESTORED_OWNER_ROOT),
        coordinator: run.root.join("q/c.sock"),
        archive_verifier: worker(run, "verifier")?,
        envelope_worker: worker(run, "envelope")?,
        provider_worker: worker(run, "provider")?,
        history_helper: worker(run, "helper")?,
        engine_genesis: run.engine.clone(),
        clock: run.root.join("clock"),
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        timeout_seconds: 1800,
    };
    let (admission, session, mut action) = ck(
        NativeOwnerRestore::preview(
            &master,
            credential(&password),
            selected,
            saved_id(run, "owner-operation")?,
            request,
            &catalog_current,
        ),
        "S18_NATIVE_RESTORE_PREVIEW",
    )?;
    let owner = ck(
        admission.restore(
            &mut master,
            credential(&password),
            &session,
            &mut action,
            &catalog_current,
        ),
        "S18_EXPLICIT_ORIGINAL_RESTORE_AND_FENCE",
    )?;
    need(
        owner.report().disk_reopened && owner.report().writer_generation > 0,
        "S18_REAL_RESTORED_REOPEN_AND_WRITER",
    )?;
    let mut saved_config: Value = ck(
        serde_json::from_slice(&read(
            &checkpoints(run).join("native-runtime-template.json"),
            262144,
        )?),
        "S18_NATIVE_CONFIG_TEMPLATE",
    )?;
    let template: OwnerRuntimeConfig = ck(
        serde_json::from_value(saved_config.clone()),
        "S18_NATIVE_CONFIG_TEMPLATE",
    )?;
    let mut config = ck(
        owner.configure_restored(template),
        "S18_RESTORED_RUNTIME_CONFIG",
    )?;
    config.swap_external = None;
    if !run.root.join("native-activation-complete.json").exists() {
        let package = super::swaps_s18_recovery::import_package(run)?;
        super::swaps_s18_recovery::attach_recovered(run, &owner, &config, &package)?;
    }
    config.swap_external = Some(ck(
        owner.pin(
            &PathBuf::from(cec_core::pndr_swaps_s18_binding::RESTORED_OWNER_ROOT)
                .join("swap-external-selection.json"),
            32768,
        ),
        "S18_AUTHENTICATED_RESTORED_EXTERNAL_SELECTION",
    )?);
    // Preserve the actual capture's launch DATA. Project only fields changed
    // by configure_restored from its checked return value; neither runtime
    // authority nor a general OwnerRuntimeConfig serializer is introduced.
    need(
        matches!(
            config.open_mode,
            crate::pndr_owner_runtime::OpenMode::Published
        ),
        "S18_CHECKED_RESTORED_OPEN_MODE",
    )?;
    for (field, value) in [
        ("owner_root", json!(config.owner_root)),
        ("wallet_directory", json!(config.wallet_directory)),
        (
            "restored_indexed_directory",
            json!(config.restored_indexed_directory),
        ),
        ("keyring_directory", json!(config.keyring_directory)),
        ("public_pages", json!(config.public_pages)),
        ("history_blocks", json!(config.history_blocks)),
        ("socket", json!(config.socket)),
        ("open_mode", json!("published")),
        ("own_contact_root_hex", json!(config.own_contact_root_hex)),
        ("own_change_root_hex", json!(config.own_change_root_hex)),
        ("history_target", json!(config.history_target)),
        ("swap_external", json!(config.swap_external)),
    ] {
        saved_config[field] = value;
    }
    for (field, value) in [
        ("original", json!(config.services.original)),
        (
            "receive_enrollment",
            json!(config.services.receive_enrollment),
        ),
        ("enrollment", json!(config.services.enrollment)),
        ("recovery_backend", json!(config.services.recovery_backend)),
        ("writer_context", json!(config.services.writer_context)),
        (
            "sender_key_cipher",
            json!(config.services.sender_key_cipher),
        ),
        (
            "discovery_original",
            json!(config.services.discovery_original),
        ),
        (
            "discovery_key_cipher",
            json!(config.services.discovery_key_cipher),
        ),
        (
            "current_local_plan",
            json!(config.services.current_local_plan),
        ),
        (
            "replacement_bootstrap",
            json!(config.services.replacement_bootstrap),
        ),
    ] {
        saved_config["services"][field] = value;
    }
    saved_config["services"]["recipients"] = Value::Object(
        config
            .services
            .recipients
            .iter()
            .map(|(route, recipient)| {
                (
                    route.clone(),
                    json!({
            "enrollment":recipient.enrollment,"key_cipher":recipient.key_cipher}),
                )
            })
            .collect(),
    );
    let _: OwnerRuntimeConfig = ck(
        serde_json::from_value(saved_config.clone()),
        "S18_DURABLE_CHECKED_CONFIG_GRAMMAR",
    )?;
    save(
        &checkpoints(run).join("native-recovered-config.json"),
        &saved_config,
    )?;
    save(
        &run.root.join("native-activation-complete.json"),
        &json!({"schema":"cec-swaps-s18-native-activation-v1","disk_reopened":true,"writer_generation":owner.report().writer_generation,"actors_started":0}),
    )?;
    Ok(Activated {
        master,
        owner,
        config,
    })
}

pub(super) fn dispatch(run: &Run, phase: &str, target: u64) -> Check {
    match phase {
        "capture-native-master" => capture(run, target),
        "import-native-master" => import(run),
        "activate-native-master" => activate(run, target).map(|_| ()),
        _ => Err("S18_UNKNOWN_MASTER_PHASE".into()),
    }
}

/// Destination factors are independent of all denied source custody.
pub(super) fn password(run: &Run) -> Check<Zeroizing<Vec<u8>>> {
    factor(run, "destination-password")
}
impl Run {
    pub(super) fn s18_restored_selected(&self) -> bool {
        self.swaps_s18_journey() && self.root.join("original-owner-offline.json").exists()
    }
    pub(super) fn s18_restored_owner(&self) -> PathBuf {
        PathBuf::from(cec_core::pndr_swaps_s18_binding::RESTORED_OWNER_ROOT)
    }
    pub(super) fn s18_restored_config(&self, target: u64, _change: bool) -> Check<Value> {
        scope(self)?;
        need(
            self.s18_restored_selected()
                && self.root.join("native-activation-complete.json").exists(),
            "S18_RESTORED_CONFIG_REQUIRES_REAL_ACTIVATION",
        )?;
        let mut value: Value = ck(
            serde_json::from_slice(&read(
                &checkpoints(self).join("native-recovered-config.json"),
                262144,
            )?),
            "S18_RESTORED_CONFIG",
        )?;
        value["history_target"] = json!(target);
        Ok(value)
    }
    pub(super) fn s18_restored_published(
        &self,
        config: &Value,
        parent: Option<Instant>,
    ) -> Check<Owner> {
        let selected = activate(self, 1)?;
        let config: OwnerRuntimeConfig = ck(
            serde_json::from_value(config.clone()),
            "S18_RESTORED_CONFIG",
        )?;
        let current = ck(
            selected.owner.open_current(
                &config,
                self.genesis.clone(),
                parent.unwrap_or(fees::phase_deadline()?),
            ),
            "S18_RESTORED_CURRENT_AUTHENTICATED_OPEN",
        )?;
        Ok(Owner {
            wallet: current.wallet,
            view: current.view,
            root: self.s18_restored_owner(),
        })
    }
}
