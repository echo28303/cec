//! Native session for destination-owned original-factor recovery. Every opening
//! requires current authentication and a fresh explicit recovered Start choice.
use crate::{
    Result, WalletError,
    interactive_authority::{
        ActionClass, ActionPreview, InteractiveAuthority, LocalAction, Session, WireAuthorization,
        classify,
    },
    native_catalog::{CatalogStartGuard, ReceiverRestoreTrust},
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::{OwnerRuntimeConfig, OwnerRuntimeHandle, OwnerRuntimeReport},
    pndr_recovery_kit::RecoveryFactor,
    protected_master_recovery::ProtectedMasterRecovery,
    protected_recovered_owner::RecoveredOwner,
    protected_setup::Credential,
    runtime_client::RuntimeClient,
    runtime_ipc::TypedRuntimeCommand,
    wallet_recovery_package::SelectedRecoveryAccount,
};
use cec_core::{Id, pndr_catalog_authority as catalog_authority};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc, time::Instant};

fn s18_restore_scope(destination: &Path, coordinator: &Path) -> bool {
    cec_core::pndr_swaps_s18_binding::for_restored(destination).is_some_and(|route| {
        coordinator.as_os_str() == Path::new(route.root).join("q/c.sock").as_os_str()
    })
}

#[test]
fn s18_restore_scope_keeps_exact_run_and_coordinator_pair() {
    use cec_core::pndr_swaps_s18_binding::ROUTES;
    for selected in ROUTES {
        let root = Path::new(selected.root);
        let destination = Path::new(selected.restored);
        assert!(s18_restore_scope(destination, &root.join("q/c.sock")));
        for other in ROUTES.into_iter().filter(|other| *other != selected) {
            assert!(!s18_restore_scope(
                destination,
                &Path::new(other.root).join("q/c.sock")
            ));
        }
        assert!(!s18_restore_scope(
            &root.join("restored/./bob"),
            &root.join("q/c.sock")
        ));
        assert!(!s18_restore_scope(destination, &root.join("q/./c.sock")));
        assert!(!s18_restore_scope(destination, &root.join("p/c.sock")));
    }
}

pub(crate) struct StartAdmission {
    checkpoint: Id,
    pub(crate) observation_only: bool,
    catalog: Option<(CatalogStartGuard, Instant)>,
}
impl StartAdmission {
    pub(crate) fn checkpoint(&self) -> Id {
        self.checkpoint
    }
    pub(crate) fn observation_only(&self) -> bool {
        self.observation_only
    }
    pub(crate) fn check_catalog(&self, directory: &Path) -> Result<()> {
        match (&self.catalog, catalog_bound_destination(directory)) {
            (Some((catalog, deadline)), true) => catalog.check(*deadline),
            (None, false) => Ok(()),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
}

fn catalog_bound_destination(directory: &Path) -> bool {
    directory.as_os_str()
        == Path::new(cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT).as_os_str()
        || cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(directory)
}

fn gui_s25_restore_scope(destination: &Path, coordinator: &Path) -> bool {
    use cec_core::pndr_wallet_gui_s25_binding as binding;
    binding::is_restored_owner_root(destination)
        && coordinator.as_os_str() == Path::new(binding::COORDINATOR).as_os_str()
}

#[test]
fn gui_s25_restore_requires_its_separate_exact_catalog_and_coordinator() {
    use cec_core::pndr_wallet_gui_s25_binding as binding;
    let destination = Path::new(binding::RESTORED_OWNER_ROOT);
    assert!(catalog_bound_destination(destination));
    assert!(gui_s25_restore_scope(
        destination,
        Path::new(binding::COORDINATOR)
    ));
    assert!(!gui_s25_restore_scope(
        destination,
        &Path::new(binding::RUN_ROOT).join("p/c.sock")
    ));
    assert!(!gui_s25_restore_scope(
        Path::new(binding::OWNER_ROOT),
        Path::new(binding::COORDINATOR)
    ));
    let unscoped = StartAdmission {
        checkpoint: [7; 32],
        observation_only: false,
        catalog: None,
    };
    assert!(unscoped.check_catalog(destination).is_err());
}

fn recovered_start_catalog_binding(base: Id, head: Option<Id>) -> Id {
    let Some(head) = head else {
        return base;
    };
    let mut hash = Sha256::new();
    hash.update(b"CEC-RECOVERED-CATALOG-START-v1\0");
    hash.update(base);
    hash.update(head);
    hash.finalize().into()
}

#[test]
fn recovered_catalog_start_grant_binds_the_exact_head_and_preserves_legacy_binding() {
    let base = [4; 32];
    let first = recovered_start_catalog_binding(base, Some([5; 32]));
    let successor = recovered_start_catalog_binding(base, Some([6; 32]));
    assert_eq!(recovered_start_catalog_binding(base, None), base);
    let gate = InteractiveAuthority::new([1; 32], true, [2; 32]).unwrap();
    let session = gate
        .open_session_if(&gate.authentication_stamp().unwrap())
        .unwrap();
    let approve = || {
        let action = gate
            .preview_local(&session, LocalAction::RecoveryStart, &first)
            .unwrap();
        gate.approve_sensitive_authenticated(&session, &action)
            .unwrap()
    };
    for crossed in [successor, base] {
        let grant = approve();
        assert!(
            gate.consume_local(&grant, LocalAction::RecoveryStart, &crossed)
                .is_err()
        );
    }
    gate.consume_local(&approve(), LocalAction::RecoveryStart, &first)
        .unwrap();
    let unscoped = StartAdmission {
        checkpoint: [7; 32],
        observation_only: false,
        catalog: None,
    };
    assert!(
        unscoped
            .check_catalog(Path::new(
                cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT
            ))
            .is_err()
    );
    unscoped
        .check_catalog(Path::new(
            cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT,
        ))
        .unwrap();
}
/// B04 keeps its already authenticated opening under the same sole writer.
/// Dropping the opaque action drops this reader and its read-only native guard.
struct PreparedB04Start {
    current: crate::CurrentWallet,
    scope: crate::protected_setup::owner::restore_owner::RestoredStartScope,
    preview_at: Instant,
    #[cfg(feature = "pndr-local-network-candidate")]
    audit: Option<crate::pndr_owner_backend::AuditedB04StartCheckpoint>,
}
/// The reviewed checkpoint authenticates the held wallet and its configuration.
/// Its sole writer remains held until fresh Start consumption.
#[cfg(feature = "pndr-local-network-candidate")]
struct PreparedExactStart {
    current: crate::CurrentWallet,
    selection: Id,
    profile: HeldStartProfile,
    preview_at: Instant,
    deadline: Instant,
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeldStartProfile {
    SwapsS18,
    GuiS25,
}

#[cfg(feature = "pndr-local-network-candidate")]
impl HeldStartProfile {
    fn selected(swaps_s18: bool, gui_s25: bool, observation_only: bool) -> Option<Self> {
        match (swaps_s18, gui_s25, observation_only) {
            (true, false, false) => Some(Self::SwapsS18),
            (false, true, false) => Some(Self::GuiS25),
            _ => None,
        }
    }
}

#[cfg(feature = "pndr-local-network-candidate")]
#[test]
fn held_start_profile_requires_one_exact_financial_route() {
    assert!(matches!(
        HeldStartProfile::selected(false, true, false),
        Some(HeldStartProfile::GuiS25)
    ));
    assert!(matches!(
        HeldStartProfile::selected(true, false, false),
        Some(HeldStartProfile::SwapsS18)
    ));
    assert!(HeldStartProfile::selected(true, true, false).is_none());
    assert!(HeldStartProfile::selected(false, false, false).is_none());
    assert!(HeldStartProfile::selected(false, true, true).is_none());
}

fn recovered_start_held_binding(base: Id, held_selection: Option<Id>) -> Id {
    match held_selection {
        None => base,
        Some(selection) => {
            let mut hash = Sha256::new();
            hash.update(b"CEC-S18-HELD-START-ACTION-v1\0");
            hash.update(base);
            hash.update(selection);
            hash.finalize().into()
        }
    }
}

#[test]
fn s18_held_start_grant_cannot_authorize_another_config_action() {
    // Identical owner/checkpoint/policy base; only the held config/selection
    // differs. Dropping the first action does not revoke its pending grant.
    let base = [4; 32];
    let binding_a = recovered_start_held_binding(base, Some([5; 32]));
    let binding_b = recovered_start_held_binding(base, Some([6; 32]));
    assert_eq!(recovered_start_held_binding(base, None), base);
    let gate = InteractiveAuthority::new([1; 32], true, [2; 32]).unwrap();
    let session = gate
        .open_session_if(&gate.authentication_stamp().unwrap())
        .unwrap();
    let action_a = gate
        .preview_local(&session, LocalAction::RecoveryStart, &binding_a)
        .unwrap();
    let grant_a = gate
        .approve_sensitive_authenticated(&session, &action_a)
        .unwrap();
    drop(action_a);
    let action_b = gate
        .preview_local(&session, LocalAction::RecoveryStart, &binding_b)
        .unwrap();
    assert!(
        gate.consume_local(&grant_a, LocalAction::RecoveryStart, &binding_b)
            .is_err()
    );
    let grant_b = gate
        .approve_sensitive_authenticated(&session, &action_b)
        .unwrap();
    gate.consume_local(&grant_b, LocalAction::RecoveryStart, &binding_b)
        .unwrap();
    assert!(
        gate.consume_local(&grant_b, LocalAction::RecoveryStart, &binding_b)
            .is_err()
    );
}

#[cfg(feature = "pndr-local-network-candidate")]
fn s18_held_start_deadline(original: Instant, requested: Instant, now: Instant) -> Result<Instant> {
    let effective = cec_abci::pndr_transport::current_request_deadline()
        .map_or(original.min(requested), |parent| {
            parent.min(original).min(requested)
        });
    if effective <= now {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(effective)
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn s18_held_start_keeps_original_or_shorter_deadline_and_refuses_expiry() {
    use std::time::Duration;
    let now = Instant::now();
    let original = now + Duration::from_secs(10);
    let requested = now + Duration::from_secs(20);
    assert_eq!(
        s18_held_start_deadline(original, requested, now).unwrap(),
        original
    );
    assert_eq!(
        s18_held_start_deadline(requested, original, now).unwrap(),
        original
    );
    assert!(s18_held_start_deadline(original, requested, original).is_err());
    let parent = now + Duration::from_secs(5);
    let _scope = cec_abci::pndr_transport::request_deadline_scope(parent);
    assert_eq!(
        s18_held_start_deadline(original, requested, now).unwrap(),
        parent
    );
}

#[cfg(feature = "pndr-local-network-candidate")]
fn s18_start_config_digest(config: &OwnerRuntimeConfig) -> Result<Id> {
    Ok(Sha256::digest(serde_json::to_vec(config).map_err(|_| WalletError::Artifact)?).into())
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn s18_held_start_binds_complete_launch_config_without_serialized_authority() {
    use serde_json::json;
    let pin = json!({"path":"/component/pin","sha256_hex":hex::encode([1;32])});
    let mut services = json!({"archive_codec":"dpos_i5_local_v1","endpoint_root":"/component/endpoint",
        "clock":"/component/clock","recipients":{},"required_until":10});
    for key in [
        "enrollment",
        "receive_enrollment",
        "writer_context",
        "original",
        "recovery_backend",
        "sender_key_cipher",
        "discovery_original",
        "discovery_key_cipher",
        "archive_worker",
        "archive_verifier",
        "envelope_worker",
        "provider_worker",
    ] {
        services[key] = pin.clone();
    }
    let data = json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":"/component/owner",
        "wallet_directory":"/component/wallet","keyring_directory":"/component/keyring",
        "socket":"/component/socket","open_mode":"published",
        "expected":{"network_hex":hex::encode([2;32]),"config_hex":hex::encode([3;32]),
            "profile_hex":hex::encode([4;32]),"genesis_hex":hex::encode([5;32])},
        "own_contact_root_hex":hex::encode([6;32]),"own_change_root_hex":hex::encode([7;32]),
        "engine_genesis":pin,"profile_directory":"/component/profile","history_helper":pin,
        "history_blocks":"/component/history","public_pages":"/component/pages",
        "contact_history_worker":pin,"seal_worker":pin,"escrow_worker":null,
        "services":services,"release":{"mode":"local","authorization":pin,
            "api_address":"127.0.0.1:12345","maximum_response_bytes":4096,"timeout_ms":10},
        "requests":null,"startup_timeout_seconds":10,"proof_timeout_seconds":120,
        "seal_timeout_ms":1000,"history_target":7});
    let config: OwnerRuntimeConfig = serde_json::from_value(data).unwrap();
    let encoded = serde_json::to_value(&config).unwrap();
    let roundtrip: OwnerRuntimeConfig = serde_json::from_value(encoded.clone()).unwrap();
    let expected = s18_start_config_digest(&config).unwrap();
    assert_eq!(s18_start_config_digest(&roundtrip).unwrap(), expected);
    for (pointer, value) in [
        ("/expected/genesis_hex", json!(hex::encode([9; 32]))),
        (
            "/services/provider_worker/sha256_hex",
            json!(hex::encode([9; 32])),
        ),
        ("/release/api_address", json!("127.0.0.1:23456")),
        ("/history_target", json!(8)),
        ("/receive_only", json!(true)),
        ("/swap_claim_continuation", pin),
    ] {
        let mut changed = encoded.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        let changed: OwnerRuntimeConfig = serde_json::from_value(changed).unwrap();
        assert_ne!(
            s18_start_config_digest(&changed).unwrap(),
            expected,
            "{pointer}"
        );
    }
    assert!(encoded.get("checked").is_none() && encoded.get("start_admitted").is_none());
}

#[cfg(feature = "pndr-local-network-candidate")]
fn exact_held_start_selection(
    owner: &RecoveredOwner,
    config: &OwnerRuntimeConfig,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    current: &mut crate::CurrentWallet,
    profile: HeldStartProfile,
) -> Result<Id> {
    use crate::pndr_owner_runtime::ProtectedRuntimeCustody;
    let descriptor = genesis.ledger().descriptor();
    let permit = descriptor.local_pndr_authorization().ok_or(WalletError::Network)?;
    let destination = owner.report().destination.as_path();
    let domain: &[u8] = match profile {
        HeldStartProfile::SwapsS18 => {
            let route = cec_core::pndr_swaps_s18_binding::for_restored(destination)
                .ok_or(WalletError::RecoveryGuarded)?;
            if !crate::pndr_owner_backend::s18_start_descriptor_admitted(descriptor)
                || cec_core::pndr_swaps_s18_binding::route_for_binding(&permit.manifest()["pndr_binding"])
                    .map_err(|_| WalletError::Network)? != route
            {
                return Err(WalletError::Network);
            }
            b"CEC-S18-HELD-RECOVERED-START-v1\0"
        }
        HeldStartProfile::GuiS25 => {
            use cec_core::pndr_wallet_gui_s25_binding as s25;
            if !s25::is_restored_owner_root(destination)
                || s25::verify_manifest(permit.manifest()).is_err()
            {
                return Err(WalletError::Network);
            }
            b"CEC-GUI-S25-HELD-RECOVERED-START-v1\0"
        }
    };
    if current.genesis.engine_sha256() != genesis.engine_sha256()
        || current.genesis.ledger().descriptor().bytes() != descriptor.bytes()
        || current.view.network_descriptor().bytes() != descriptor.bytes()
    {
        return Err(WalletError::Network);
    }
    owner.check_chain_context(genesis)?;
    owner.check_config(config)?;
    let _lease = owner.setup_lease()?;
    owner.check_store(&mut current.wallet.store)?;
    current.check_network(genesis.ledger())?;
    current.wallet.store.check_native_writable()?;
    let head = current.wallet.store.joint_head()?;
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(owner.binding());
    hash.update(current.view.selection_hash());
    hash.update(
        head.private_manifest_hash()
            .map_err(|_| WalletError::History)?,
    );
    hash.update(
        head.generation()
            .map_err(|_| WalletError::History)?
            .to_le_bytes(),
    );
    hash.update(current.view.height().to_le_bytes());
    hash.update(current.view.state_hash());
    hash.update(current.view.root());
    hash.update(genesis.engine_sha256());
    hash.update(s18_start_config_digest(config)?);
    // Same policy key used by the owning backend; the complete inactive census
    // freshly authenticates the separate runtime domain, not just policy flags.
    let mut policy = Sha256::new();
    policy.update(b"CEC-PNDR-S25-OWNER-POLICY\x01");
    policy.update(current.view.context().network);
    policy.update(current.view.genesis_hash());
    policy.update(owner.contact_root());
    hash.update(
        current
            .wallet
            .store
            .recovered_start_runtime_inventory(policy.finalize().into())?,
    );
    Ok(hash.finalize().into())
}
pub(crate) struct RecoveredStart {
    session: Session,
    approval: ActionPreview,
    binding: Id,
    paused: bool,
    generation: u64,
    pause_first: bool,
    checkpoint: Id,
    verified_height: u64,
    observation_only: bool,
    shared_binding: Option<Id>,
    catalog: Option<CatalogStartGuard>,
    prepared: Option<PreparedB04Start>,
    #[cfg(feature = "pndr-local-network-candidate")]
    prepared_exact: Option<PreparedExactStart>,
}
impl RecoveredStart {
    pub(crate) fn verified_height(&self) -> u64 {
        self.verified_height
    }
    pub(crate) fn paused(&self) -> bool {
        self.paused
    }
    pub(crate) fn pause_first(&self) -> bool {
        self.pause_first
    }
    pub(crate) fn local_pause_was_not_restored(&self) -> bool {
        true
    }
}
/// Exact native review. Private owning evidence and session/client handles never
/// cross the renderer boundary and have no serialization or caller constructor.
pub struct RecoveredOperationReview {
    evidence: crate::native_session_operation_review::RecoveredOperationEvidence,
    approval: Option<ActionPreview>,
    session: Session,
    client: Id,
}
pub(crate) struct NativeRecoveredWallet {
    owner: Option<RecoveredOwner>,
    authority: Arc<InteractiveAuthority>,
    runtime: Option<OwnerRuntimeHandle>,
    shared_writer: Option<crate::native_session::shared_writer::SelectedUse>,
    shared_ready: Option<crate::native_session::shared_writer::Ready>,
    protected: bool,
    shared_password_authenticated: bool,
    last_operation_acquisition: std::sync::Mutex<
        Option<crate::native_session_operation_review::RecoveredOperationAcquisition>,
    >,
}
fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
/// One native preview owns the checked covered account and exact execution
/// inputs. It cannot be serialized, cloned or replaced by a renderer digest.
pub(crate) struct OwnerRestoreAction {
    approval: ActionPreview,
    binding: Id,
    selected: Option<SelectedRecoveryAccount>,
    operation: Id,
    request: Option<OwnerRestoreRequest>,
    catalog_head: Id,
}
pub(crate) struct NativeOwnerRestore {
    authority: Arc<InteractiveAuthority>,
    master_scope: Id,
    generation: u64,
    protected: bool,
}
impl OwnerRestoreAction {
    pub(crate) fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
fn credential_again<'a>(current: &'a Credential<'a>) -> Credential<'a> {
    match current {
        Credential::Unprotected => Credential::Unprotected,
        Credential::Password { slot, password } => Credential::Password {
            slot: *slot,
            password,
        },
        Credential::Hardware {
            material,
            operation_id,
        } => Credential::Hardware {
            material,
            operation_id: *operation_id,
        },
        Credential::Passkey {
            material,
            operation_id,
        } => Credential::Passkey {
            material,
            operation_id: *operation_id,
        },
    }
}
impl NativeOwnerRestore {
    pub(crate) fn lifecycle_authority(&self) -> Arc<InteractiveAuthority> {
        self.authority.clone()
    }
    /// Session authentication and action preview have no provider/FENCE effects.
    pub(crate) fn preview(
        master: &ProtectedMasterRecovery,
        current: Credential<'_>,
        selected: SelectedRecoveryAccount,
        operation: Id,
        request: OwnerRestoreRequest,
        catalog_current: &catalog_authority::Current,
    ) -> Result<(Self, Session, OwnerRestoreAction)> {
        master.authenticate(current)?;
        master.check_recovery_selection(&selected, catalog_current)?;
        let summary = selected.summary();
        if operation == [0; 32]
            || request.kit.trust != summary.trust
            || !matches!(request.kit.factor, RecoveryFactor::SoftwareRecoveryKitV1)
            || !([
                (
                    cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_dpos_b04_binding::RUN_ROOT,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_wallet_w06_s06_binding::RUN_ROOT,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY.restored,
                    cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY.root,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT.restored,
                    cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT.root,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_r2_binding::R3.restored,
                    cec_core::pndr_wallet_w06_s06_r2_binding::R3.root,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY.restored,
                    cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY.root,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY.restored,
                    cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY.root,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT.restored,
                    cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT.root,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT.restored,
                    cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT.root,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL.restored,
                    cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL.root,
                ),
                (
                    cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL.restored,
                    cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL.root,
                ),
                (
                    cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_wallet_s05b_binding::RUN_ROOT,
                ),
                (
                    cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_wallet_gui_s11_binding::RUN_ROOT,
                ),
                (
                    cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_wallet_s09_binding::RUN_ROOT,
                ),
                (
                    cec_core::pndr_wallet_s10_binding::RESTORED_OWNER_ROOT,
                    cec_core::pndr_wallet_s10_binding::RUN_ROOT,
                ),
            ]
            .into_iter()
            .chain(
                cec_core::pndr_wallet_w06_s09_binding::ROUTES
                    .into_iter()
                    .map(|route| (route.restored, route.root)),
            )
            .any(|(destination, root)| {
                request.destination == Path::new(destination)
                    && request.coordinator == Path::new(root).join("p/c.sock")
            }) || s18_restore_scope(&request.destination, &request.coordinator)
                || gui_s25_restore_scope(&request.destination, &request.coordinator))
            || !matches!(
                request.archive_codec,
                crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1
            )
            || request.timeout_seconds == 0
            || request.timeout_seconds > 7200
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let master_scope = master.interaction_scope();
        let generation = master.configuration_generation();
        let protected = master.is_protected()?;
        let catalog_head = catalog_current.decision().head();
        let exact = serde_json::json!({
            "schema":"cec-s09-native-original-owner-restore-v1",
            "master":master_scope,"generation":generation,"protected":protected,
            "catalog_head":catalog_head,"operation":operation,"allocation":selected.allocation(),
            "owner":summary.owner,"association":summary.association,
            "native_context":summary.native_context,"original":hex::encode(summary.trust.original),
            "receive":summary.trust.receive_root,"change":summary.trust.change_root,
            "required_until":summary.trust.required_until,"transport":summary.trust.transport,
            "kit_digest":summary.kit_digest,"card_digest":summary.card_digest,
            "destination":request.destination,"coordinator":request.coordinator,
            "kit":request.kit.kit,"workspace":request.kit.workspace,
            "archive":[serde_json::json!(request.kit.worker.path),serde_json::json!(request.kit.worker.sha256)],
            "verifier":[serde_json::json!(request.archive_verifier.path),serde_json::json!(request.archive_verifier.sha256)],
            "envelope":[serde_json::json!(request.envelope_worker.path),serde_json::json!(request.envelope_worker.sha256)],
            "provider":[serde_json::json!(request.provider_worker.path),serde_json::json!(request.provider_worker.sha256)],
            "history":[serde_json::json!(request.history_helper.path),serde_json::json!(request.history_helper.sha256)],
            "genesis":request.engine_genesis,"clock":request.clock,"timeout_seconds":request.timeout_seconds,
        });
        let binding: Id = Sha256::digest(serde_json::to_vec(&exact).map_err(refused)?).into();
        let authority = InteractiveAuthority::new(
            master_scope,
            protected,
            Sha256::digest(generation.to_le_bytes()).into(),
        )
        .map_err(refused)?;
        authority
            .bind_configuration_check(master.configuration_check()?)
            .map_err(refused)?;
        let stamp = authority.authentication_stamp().map_err(refused)?;
        let session = authority.open_session_if(&stamp).map_err(refused)?;
        let approval = authority
            .preview_local(&session, LocalAction::Restore, &binding)
            .map_err(refused)?;
        Ok((
            Self {
                authority,
                master_scope,
                generation,
                protected,
            },
            session,
            OwnerRestoreAction {
                approval,
                binding,
                selected: Some(selected),
                operation,
                request: Some(request),
                catalog_head,
            },
        ))
    }
    fn check_action(
        &self,
        master: &ProtectedMasterRecovery,
        session: &Session,
        action: &OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
    ) -> Result<()> {
        self.authority.check_session(session).map_err(refused)?;
        self.authority
            .pending_sensitive_deadline(session, &action.approval)
            .map_err(refused)?;
        if master.interaction_scope() != self.master_scope
            || master.configuration_generation() != self.generation
            || master.is_protected()? != self.protected
            || catalog_current.decision().head() != action.catalog_head
            || action.request.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        master.check_recovery_selection(
            action
                .selected
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?,
            catalog_current,
        )
    }
    pub(crate) fn materialize_original_services(
        &self,
        master: &ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        action: &OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        expected: &crate::pndr_recovery_kit::ExpectedKitAccount,
    ) -> Result<crate::pndr_recovery_kit::OriginalServiceInputs> {
        if !self.protected || matches!(current, Credential::Unprotected) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_action(master, session, action, catalog_current)?;
        let request = action
            .request
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let selected = action
            .selected
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if request.destination.as_os_str()
            != Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT).as_os_str()
            || request.coordinator.as_os_str()
                != Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT)
                    .join("p/c.sock")
                    .as_os_str()
            || selected.summary().owner != expected.owner
            || selected.summary().association != expected.association
            || selected.summary().native_context
                != [
                    expected.network,
                    expected.config,
                    expected.profile,
                    expected.genesis,
                ]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::pndr_recovery_kit::check_b04_service_context(
            genesis,
            expected,
            "p",
            &request.kit.worker,
        )?;
        let mut digest = Sha256::new();
        digest.update(b"CEC-B04-SELECTED-ORIGINAL-SERVICES-v1\0");
        digest.update(action.binding);
        digest.update(expected.owner);
        digest.update(expected.association);
        let binding: Id = digest.finalize().into();
        let preview = self
            .authority
            .preview_local(session, LocalAction::RecoveryExport, &binding)
            .map_err(refused)?;
        master.authenticate(current)?;
        self.check_action(master, session, action, catalog_current)?;
        let approval = self
            .authority
            .approve_sensitive_authenticated(session, &preview)
            .map_err(refused)?;
        self.authority
            .consume_local(&approval, LocalAction::RecoveryExport, &binding)
            .map_err(refused)?;
        let inputs =
            selected.materialize_b04_original_services(genesis, expected, &request.kit.worker)?;
        self.check_action(master, session, action, catalog_current)?;
        Ok(inputs)
    }

    /// The explicit native completion authenticates the current factor and
    /// consumes this exact Restore action before destination custody or FENCE.
    pub(crate) fn restore_with_catalog(
        &self,
        master: &mut ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        action: &mut OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
        receiver: Option<ReceiverRestoreTrust<'_>>,
        fresh_catalog: impl Fn(&ProtectedMasterRecovery) -> Result<()>,
    ) -> Result<RecoveredOwner> {
        if !self.protected || matches!(current, Credential::Unprotected) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_action(master, session, action, catalog_current)
            .inspect_err(|error| {
                eprintln!("PNDR_RECOVERED_OWNER stage=NATIVE_ACTION class={error}")
            })?;
        let request = action.request.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let selected = catalog_bound_destination(&request.destination);
        if (receiver.is_some() && !selected)
            || (receiver.is_none()
                && selected
                && !crate::pndr_owner_restore::shared_restore_finished(&request.destination)?)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        master.authenticate(credential_again(&current))?;
        fresh_catalog(master)?;
        let approved = self
            .authority
            .approve_sensitive_authenticated(session, &action.approval)
            .map_err(refused)?;
        self.authority
            .consume_local(&approved, LocalAction::Restore, &action.binding)
            .map_err(refused)?;
        self.finish(
            master,
            current,
            session,
            action,
            catalog_current,
            receiver,
            Some(&fresh_catalog),
        )
    }
    #[cfg(test)]
    pub(crate) fn restore(
        &self,
        master: &mut ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        action: &mut OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
    ) -> Result<RecoveredOwner> {
        if action
            .request
            .as_ref()
            .is_some_and(|request| catalog_bound_destination(&request.destination))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.restore_with_catalog(
            master,
            current,
            session,
            action,
            catalog_current,
            None,
            |_| Ok(()),
        )
    }
    /// An intentionally unprotected master needs explicit confirmed consent;
    /// failed protected authentication cannot choose this route.
    pub(crate) fn confirm_unprotected_restore(
        &self,
        master: &mut ProtectedMasterRecovery,
        session: &Session,
        action: &mut OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
    ) -> Result<RecoveredOwner> {
        if self.protected {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_action(master, session, action, catalog_current)?;
        master.authenticate(Credential::Unprotected)?;
        let approved = self
            .authority
            .approve_sensitive_confirmed(session, &action.approval)
            .map_err(refused)?;
        self.authority
            .consume_local(&approved, LocalAction::Restore, &action.binding)
            .map_err(refused)?;
        self.finish(
            master,
            Credential::Unprotected,
            session,
            action,
            catalog_current,
            None,
            None,
        )
    }
    fn finish(
        &self,
        master: &mut ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        action: &mut OwnerRestoreAction,
        catalog_current: &catalog_authority::Current,
        receiver: Option<ReceiverRestoreTrust<'_>>,
        fresh_catalog: Option<&dyn Fn(&ProtectedMasterRecovery) -> Result<()>>,
    ) -> Result<RecoveredOwner> {
        let selected = action.selected.take().ok_or(WalletError::RecoveryGuarded)?;
        let request = action.request.take().ok_or(WalletError::RecoveryGuarded)?;
        let check_current_catalog = catalog_bound_destination(&request.destination);
        if check_current_catalog && fresh_catalog.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let transition = self
            .authority
            .begin_configuration_transition(session)
            .map_err(refused)?;
        let pending = master
            .prepare_owner(
                selected,
                &request.destination,
                action.operation,
                catalog_current,
                current,
            )
            .inspect_err(|error| {
                eprintln!("PNDR_RECOVERED_OWNER stage=PREPARE_CUSTODY class={error}")
            })?;
        // First-use preparation durably adds the exact original owner custody
        // to the master payload. Adopt its authenticated CURRENT only while the
        // original interactive generation is still live; OS revocation wins.
        self.authority
            .commit_configuration_transition(
                transition,
                Sha256::digest(master.configuration_generation().to_le_bytes()).into(),
                master.is_protected()?,
                master.configuration_check()?,
            )
            .map_err(refused)?;
        self.authority.check_session(session).map_err(refused)?;
        if let Some(check) = fresh_catalog {
            check(master)?;
        }
        let before_new_fence = || {
            self.authority.check_session(session).map_err(refused)?;
            fresh_catalog.ok_or(WalletError::RecoveryGuarded)?(master)?;
            self.authority.check_session(session).map_err(refused)
        };
        let owner = pending.restore(
            request,
            receiver,
            check_current_catalog.then_some(&before_new_fence as &dyn Fn() -> Result<()>),
        )?;
        // An admitted durable recovery can finish after an OS event, but its
        // late result cannot become interactive custody for a revoked session.
        // Dropping the returned owner preserves the original on-disk outcome.
        self.authority
            .publish_session(session, || owner)
            .map_err(refused)
    }
}
impl Drop for NativeOwnerRestore {
    fn drop(&mut self) {
        self.authority.revoke();
    }
}

fn recovered_checkpoint(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    contact: Id,
    observation_only: bool,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<Id> {
    if observation_only {
        crate::pndr_owner_backend::recovered_observation_checkpoint(store, view, contact)
    } else {
        crate::pndr_owner_backend::recovered_native_start_checkpoint(store, view, contact, genesis)
    }
}

// Keep acquisition outcome separate from the retained review facts. A failed
// current observation never substitutes empty or fresh facts for the old cut.
fn record_review_acquisition(
    latest: &std::sync::Mutex<
        Option<crate::native_session_operation_review::RecoveredOperationAcquisition>,
    >,
    result: Result<crate::native_session_operation_review::RecoveredOperationEvidence>,
) -> Result<crate::native_session_operation_review::RecoveredOperationEvidence> {
    use crate::native_session_operation_review::RecoveredOperationAcquisition as Acquisition;
    *latest.lock().map_err(refused)? = Some(if result.is_ok() {
        Acquisition::Authenticated
    } else {
        Acquisition::UnavailableOrGuarded
    });
    result
}
fn publish_operation_review(
    authority: &InteractiveAuthority,
    session: &Session,
    review: &RecoveredOperationReview,
    latest: Option<crate::native_session_operation_review::RecoveredOperationAcquisition>,
) -> Result<crate::native_session_operation_review::RecoveredOperationView> {
    authority.check_session(&review.session).map_err(refused)?;
    authority
        .publish_session(session, || {
            let mut view = review.evidence.view()?;
            view.latest_acquisition = latest;
            Ok(view)
        })
        .map_err(refused)?
}

impl NativeRecoveredWallet {
    fn require_shared_method(&self) -> Result<()> {
        if !self.protected || !self.shared_password_authenticated {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(crate) fn shared_endpoint_binding(
        &self,
        session: &Session,
        checker: &crate::wallet_recovery_package::OfflineChecker,
    ) -> Result<crate::protected_recovered_owner::SharedRecoveredBinding> {
        self.require_shared_method()?;
        let binding = self.selected(session)?.shared_binding(checker)?;
        self.authority
            .publish_session(session, || binding)
            .map_err(refused)
    }

    pub(crate) fn check_shared_endpoint(
        &self,
        session: &Session,
        endpoint: &crate::native_session::shared_writer::Endpoint,
    ) -> Result<()> {
        self.require_shared_method()?;
        self.selected(session)?.check_shared_endpoint(endpoint)
    }

    pub(crate) fn prepare_shared_return(
        &self,
        session: &Session,
        request: &OwnerRestoreRequest,
        operation: Id,
        generation: u64,
    ) -> Result<crate::protected_setup::PendingSharedOwner> {
        self.require_shared_method()?;
        self.selected(session)?
            .prepare_shared_return(request, operation, generation)
    }

    pub(crate) fn preview_shared_enrollment(
        &self,
        session: &Session,
        endpoint: &crate::native_session::shared_writer::Endpoint,
        relationship: &crate::native_session::shared_writer::Relationship,
    ) -> Result<ActionPreview> {
        self.check_shared_endpoint(session, endpoint)?;
        relationship.check_endpoint(endpoint)?;
        self.authority
            .preview_local(
                session,
                LocalAction::SharedWriterEnrollment,
                &relationship.id(),
            )
            .map_err(refused)
    }

    pub(crate) fn authorize_shared_enrollment(
        &self,
        master: &ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        preview: &ActionPreview,
    ) -> Result<WireAuthorization> {
        self.require_shared_method()?;
        if !matches!(&current, Credential::Password { .. }) {
            return Err(WalletError::RecoveryGuarded);
        }
        let owner = self.selected(session)?;
        master.check_owner_custody(owner.records(), owner.binding())?;
        self.authority
            .pending_sensitive_deadline(session, preview)
            .map_err(refused)?;
        master.authenticate(current)?;
        self.authority
            .approve_sensitive_authenticated(session, preview)
            .map_err(refused)
    }

    pub(crate) fn enroll_shared_relationship(
        &self,
        session: &Session,
        endpoint: &crate::native_session::shared_writer::Endpoint,
        relationship: &crate::native_session::shared_writer::Relationship,
        authorization: &WireAuthorization,
    ) -> Result<()> {
        self.check_shared_endpoint(session, endpoint)?;
        relationship.check_endpoint(endpoint)?;
        self.authority
            .consume_local(
                authorization,
                LocalAction::SharedWriterEnrollment,
                &relationship.id(),
            )
            .map_err(refused)?;
        relationship.retain_enrollment(endpoint)
    }

    pub(crate) fn select_shared_writer(
        &mut self,
        session: &Session,
        endpoint: crate::native_session::shared_writer::Endpoint,
        relationship: crate::native_session::shared_writer::Relationship,
        coordinator: crate::native_session::shared_writer::Coordinator,
    ) -> Result<()> {
        self.check_shared_endpoint(session, &endpoint)?;
        if self.runtime.is_some() || self.shared_writer.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.shared_writer = Some(crate::native_session::shared_writer::SelectedUse::new(
            endpoint,
            relationship,
            coordinator,
        )?);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconcile_shared_handoff(
        &mut self,
        session: &Session,
        source: &crate::native_session::shared_writer::Endpoint,
        destination: &crate::native_session::shared_writer::Endpoint,
        relationship: &crate::native_session::shared_writer::Relationship,
        pair: &cec_core::pndr_publication::Pair,
        socket: &Path,
        operation: Id,
        deadline: Instant,
    ) -> Result<()> {
        self.check_shared_endpoint(session, source)?;
        if self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let keyring = match self.shared_writer.as_ref() {
            Some(shared) => shared
                .current_owner_keyring()
                .ok_or(WalletError::RecoveryGuarded)?,
            None => &self.selected(session)?.report().keyring,
        };
        crate::native_session::shared_writer::Operation::reopen(
            destination,
            relationship,
            pair,
            operation,
        )?
        .reconcile_source(
            source,
            destination,
            relationship,
            pair,
            socket,
            keyring,
            deadline,
        )
    }

    pub(crate) fn take_shared_handoff(
        &mut self,
        session: &Session,
        endpoint: &crate::native_session::shared_writer::Endpoint,
        relationship: &crate::native_session::shared_writer::Relationship,
    ) -> Result<(OwnerRuntimeHandle, Arc<InteractiveAuthority>, Session)> {
        self.check_shared_endpoint(session, endpoint)?;
        relationship.enrolled(endpoint)?;
        if self
            .shared_writer
            .as_ref()
            .is_some_and(|shared| !shared.matches(endpoint))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let runtime = self.runtime.take().ok_or(WalletError::RecoveryGuarded)?;
        if let Some(shared) = self.shared_writer.as_mut() {
            shared.stopped();
        }
        Ok((runtime, self.authority.clone(), session.clone()))
    }

    /// Technical readiness may reconcile a retained FENCE, but explicit recovered
    /// Start policy is still required before constructing its financial actor.
    pub(crate) fn shared_start_preview(
        &mut self,
        session: &Session,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        deadline: Instant,
    ) -> Result<RecoveredStart> {
        self.selected(session)?;
        if self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let ready = self
            .shared_writer
            .as_mut()
            .ok_or(WalletError::RecoveryGuarded)?
            .prepare_recovered(
                deadline,
                &self.authority,
                session,
                self.owner.as_ref().ok_or(WalletError::RecoveryGuarded)?,
            )?;
        let mut current = ready
            .owner
            .open_current(&ready.config, genesis.clone(), deadline)?;
        let contact = ready.owner.contact_root();
        let checkpoint = recovered_checkpoint(
            &mut current.wallet.store,
            &mut current.view,
            contact,
            false,
            &genesis,
        )?;
        let (paused, generation) = crate::pndr_owner_backend::read_owner_policy(
            &mut current.wallet.store,
            genesis.ledger().context().network,
            genesis.ledger().genesis_hash(),
            contact,
        )?;
        let mut h = Sha256::new();
        h.update(b"CEC-W06-S09-RECOVERED-SHARED-START-v1\0");
        h.update(ready.binding);
        h.update(checkpoint);
        h.update(generation.to_le_bytes());
        h.update([u8::from(paused), u8::from(pause_first)]);
        let binding: Id = h.finalize().into();
        let approval = self
            .authority
            .preview_local(session, LocalAction::RecoveryStart, &binding)
            .map_err(refused)?;
        let action = self
            .authority
            .publish_session(session, || RecoveredStart {
                session: session.clone(),
                approval,
                binding,
                paused,
                generation,
                pause_first,
                checkpoint,
                verified_height: current.view.height(),
                observation_only: false,
                shared_binding: Some(ready.binding),
                catalog: None,
                prepared: None,
                #[cfg(feature = "pndr-local-network-candidate")]
                prepared_exact: None,
            })
            .map_err(refused)?;
        self.shared_ready = Some(ready);
        Ok(action)
    }

    pub(crate) fn start_shared_recovered(
        &mut self,
        session: &Session,
        action: RecoveredStart,
        authorization: &WireAuthorization,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<()> {
        self.selected(session)?;
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        if self.runtime.is_some() || action.observation_only {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut ready = self
            .shared_ready
            .take()
            .ok_or(WalletError::RecoveryGuarded)?;
        if action.shared_binding != Some(ready.binding) {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut current = ready
            .owner
            .open_current(&ready.config, genesis.clone(), deadline)?;
        let network = genesis.ledger().context().network;
        let hash = genesis.ledger().genesis_hash();
        let contact = ready.owner.contact_root();
        if crate::pndr_owner_backend::read_owner_policy(
            &mut current.wallet.store,
            network,
            hash,
            contact,
        )? != (action.paused, action.generation)
            || recovered_checkpoint(
                &mut current.wallet.store,
                &mut current.view,
                contact,
                false,
                &genesis,
            )? != action.checkpoint
        {
            return Err(WalletError::JournalRollback);
        }
        self.authority
            .consume_local(authorization, LocalAction::RecoveryStart, &action.binding)
            .map_err(refused)?;
        if action.pause_first {
            crate::pndr_owner_backend::set_owner_paused(
                &mut current.wallet.store,
                network,
                hash,
                contact,
                action.generation,
                true,
            )?;
        }
        let checkpoint = recovered_checkpoint(
            &mut current.wallet.store,
            &mut current.view,
            contact,
            false,
            &genesis,
        )?;
        drop(current);
        ready.owner.admit_recovered_start(StartAdmission {
            checkpoint,
            observation_only: false,
            catalog: None,
        })?;
        let handle = OwnerRuntimeHandle::start_protected(
            ready.config,
            &ready.owner,
            deadline,
            self.authority.clone(),
        );
        ready.owner.revoke_recovered_start();
        let handle = handle.map_err(refused)?;
        if self.authority.check_session(session).is_err() {
            let _ = handle.stop();
            return Err(WalletError::RecoveryGuarded);
        }
        self.shared_writer
            .as_mut()
            .ok_or(WalletError::RecoveryGuarded)?
            .retain_owner(ready.owner);
        self.runtime = Some(handle);
        Ok(())
    }

    pub(crate) fn stop_shared_writer(
        &mut self,
        session: &Session,
    ) -> Result<Option<OwnerRuntimeReport>> {
        self.selected(session)?;
        let result = self
            .runtime
            .take()
            .map(|runtime| runtime.stop().map_err(refused))
            .transpose();
        self.shared_ready = None;
        if let Some(shared) = self.shared_writer.as_mut() {
            shared.stopped();
        }
        result
    }

    pub(crate) fn shared_writer_status(
        &self,
        session: &Session,
    ) -> Result<crate::native_session::shared_writer::SharedWriterStatus> {
        self.authority
            .publish_session_cached(session, || {
                self.shared_writer.as_ref().map_or(
                    crate::native_session::shared_writer::SharedWriterStatus::Inactive,
                    |shared| shared.status(),
                )
            })
            .map_err(refused)
    }

    pub(crate) fn provision_chain_trust(
        &self,
        session: &Session,
        directory: &Path,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        input: &crate::native_chain_trust::NativeTrustInput,
        deadline: Instant,
    ) -> crate::native_chain_trust::Result<()> {
        self.selected(session)
            .and_then(|owner| owner.check_chain_context(&genesis))
            .map_err(|_| crate::native_chain_trust::NativeTrustError::Snapshot)?;
        crate::native_chain_trust::provision_native_chain(
            &self.authority,
            session,
            directory,
            true,
            genesis,
            input,
            deadline,
        )
    }
    pub(crate) fn current_chain_observation(
        &self,
        session: &Session,
    ) -> crate::native_chain_trust::Result<cec_abci::client_trust::CurrentObservation> {
        use crate::native_chain_trust::NativeTrustError as E;
        self.authority
            .check_session(session)
            .map_err(|_| E::Session)?;
        let report = self
            .authority
            .chain_trust()
            .map_err(|_| E::Session)?
            .ok_or(E::Required)?
            .observe();
        if report.is_err() {
            let _ = self.authority.retire_chain_grants();
        }
        let report = report?;
        self.authority
            .publish_session(session, || report)
            .map_err(|_| E::Session)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn renew_gui_s25_chain_trust(
        &self,
        session: &Session,
        engine: &Path,
        blocks: &Path,
        height: u64,
        deadline: Instant,
        still_current: impl Fn() -> bool,
        commit_current: impl FnOnce(
            &mut dyn FnMut() -> std::result::Result<(), cec_abci::client_trust::ClientTrustError>,
        ) -> std::result::Result<(), cec_abci::client_trust::ClientTrustError>,
    ) -> crate::native_chain_trust::Result<()> {
        use crate::native_chain_trust::NativeTrustError as E;
        let owner = self.selected(session).map_err(|_| E::Session)?;
        if !cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(&owner.report().destination) {
            return Err(E::Required);
        }
        let chain = self
            .authority
            .chain_trust()
            .map_err(|_| E::Session)?
            .ok_or(E::Required)?;
        self.authority.retire_chain_grants().map_err(|_| E::Session)?;
        let result = chain.renew_guarded(
            engine,
            blocks,
            height,
            deadline,
            || still_current() && self.authority.check_session(session).is_ok(),
            commit_current,
        );
        self.authority.retire_chain_grants().map_err(|_| E::Session)?;
        result
    }
    pub(crate) fn publish_start_policy(
        &self,
        session: &Session,
        action: &RecoveredStart,
    ) -> Result<crate::native_session::RecoveredPolicy> {
        self.selected(session)?;
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.authority
            .pending_sensitive_deadline(session, &action.approval)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || crate::native_session::RecoveredPolicy {
                paused: action.paused(),
                local_pause_was_not_restored: action.local_pause_was_not_restored(),
                pause_first: action.pause_first(),
            })
            .map_err(refused)
    }
    pub(crate) fn configure_runtime(
        &self,
        session: &Session,
        config: OwnerRuntimeConfig,
    ) -> Result<OwnerRuntimeConfig> {
        self.selected(session)?.configure_restored(config)
    }
    /// Trusted native host attaches its inherited lifecycle before any preview
    /// or dispatch; this handle never crosses the renderer boundary.
    pub(crate) fn lifecycle_authority(&self) -> Arc<InteractiveAuthority> {
        self.authority.clone()
    }
    /// The independent master was adopted from a checked current package. The
    /// caller must reauthenticate that destination's current Vault here.
    pub(crate) fn open(
        master: &ProtectedMasterRecovery,
        current: Credential<'_>,
        mut owner: RecoveredOwner,
    ) -> Result<(Self, Session)> {
        let shared_password_authenticated = matches!(&current, Credential::Password { .. });
        master.authenticate(current)?;
        master.check_owner_custody(owner.records(), owner.binding())?;
        owner.revoke_recovered_start();
        let protected = master.is_protected()?;
        let authority = InteractiveAuthority::new(
            master.interaction_scope(),
            protected,
            Sha256::digest(master.configuration_generation().to_le_bytes()).into(),
        )
        .map_err(refused)?;
        authority
            .bind_configuration_check(master.configuration_check()?)
            .map_err(refused)?;
        let stamp = authority.authentication_stamp().map_err(refused)?;
        let session = authority.open_session_if(&stamp).map_err(refused)?;
        Ok((
            Self {
                owner: Some(owner),
                authority,
                runtime: None,
                shared_writer: None,
                shared_ready: None,
                protected,
                shared_password_authenticated,
                last_operation_acquisition: std::sync::Mutex::new(None),
            },
            session,
        ))
    }
    fn selected(&self, session: &Session) -> Result<&RecoveredOwner> {
        self.authority.check_session(session).map_err(refused)?;
        self.owner.as_ref().ok_or(WalletError::RecoveryGuarded)
    }

    /// Authenticated recovery selects one bounded payment original. Its
    /// identity survives GTK reply loss, Lock and destination-only reopen.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn gui_s25_payment_original(
        &self,
        session: &Session,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<Option<String>> {
        use cec_core::pndr_wallet_gui_s25_binding as binding;

        let owner = self.selected(session)?;
        if !binding::is_restored_owner_root(&owner.report().destination) {
            return Ok(None);
        }
        let descriptor = genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::RecoveryGuarded)?;
        if !descriptor.network_admission_allowed()
            || binding::verify_manifest(permit.manifest()).is_err()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        owner.check_chain_context(genesis)?;
        Ok(Some(hex::encode(crate::pndr_owner_backend::gui_s25_local_original(owner.binding()))))
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn require_gui_s25_start_chain(
        &self,
        session: &Session,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        view: &cec_abci::incremental::VerifiedIncremental,
    ) -> Result<()> {
        if self.gui_s25_payment_original(session, genesis)?.is_some() {
            self.authority
                .chain_trust()
                .map_err(refused)?
                .ok_or(WalletError::RecoveryGuarded)?
                .check_snapshot(genesis, view.height(), view.state_hash(), view.root())
                .map_err(refused)?;
        }
        Ok(())
    }
    pub(crate) fn recovered_start_preview(
        &self,
        session: &Session,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        deadline: Instant,
    ) -> Result<RecoveredStart> {
        self.recovered_opening_preview(session, config, genesis, pause_first, false, deadline, None)
    }
    pub(crate) fn recovered_start_preview_at_catalog(
        &self,
        session: &Session,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        deadline: Instant,
        catalog: CatalogStartGuard,
    ) -> Result<RecoveredStart> {
        self.recovered_opening_preview(
            session,
            config,
            genesis,
            pause_first,
            false,
            deadline,
            Some(catalog),
        )
    }
    /// Explicit Start for a sole owner whose scheduler stays restricted before
    /// it can inspect pending originals. This grants no original continuation.
    pub(crate) fn recovered_observation_preview(
        &self,
        session: &Session,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        deadline: Instant,
    ) -> Result<RecoveredStart> {
        self.recovered_opening_preview(session, config, genesis, pause_first, true, deadline, None)
    }
    #[allow(clippy::too_many_arguments)]
    fn recovered_opening_preview(
        &self,
        session: &Session,
        config: &OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        pause_first: bool,
        observation_only: bool,
        deadline: Instant,
        catalog: Option<CatalogStartGuard>,
    ) -> Result<RecoveredStart> {
        if self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected(session)?;
        if catalog_bound_destination(&selected.report().destination) != catalog.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        use crate::native_session_operation_review::RecoveredOperationAcquisition as Acquisition;
        let b04 = genesis.ledger().descriptor().dpos_b04_local();
        let opened_at = Instant::now();
        #[cfg(feature = "pndr-local-network-candidate")]
        let s25 = self.gui_s25_payment_original(session, &genesis)?.is_some();
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let s25 = false;
        let native_authority = (b04 || s25).then(|| self.authority.clone());
        let opened = selected
            .open_current_guarded(config, genesis.clone(), deadline, native_authority)
            .inspect_err(|error| {
                if genesis.ledger().descriptor().swaps_s18_local() {
                    crate::indexed_store::history_failure("S18_START_PREVIEW_OPEN", error);
                }
            });
        if b04 {
            eprintln!(
                "PNDR_B04_START_TIMING stage=PREVIEW_OPEN elapsed_ms={} ok={}",
                opened_at.elapsed().as_millis(),
                opened.is_ok()
            );
        }
        let (mut current, native_use) = match opened {
            Ok(current) => current,
            Err(error) => {
                *self.last_operation_acquisition.lock().map_err(refused)? =
                    Some(Acquisition::UnavailableOrGuarded);
                return Err(error);
            }
        };
        let checkpoint_at = Instant::now();
        #[cfg(feature = "pndr-local-network-candidate")]
        let mut audit = None;
        let checked = if b04 && !observation_only {
            #[cfg(feature = "pndr-local-network-candidate")]
            {
                crate::pndr_owner_backend::audit_b04_start_checkpoint(
                    &mut current.wallet.store,
                    &mut current.view,
                    selected.contact_root(),
                    &genesis,
                )
                .map(|checked| {
                    let checkpoint = checked.checkpoint();
                    audit = Some(checked);
                    checkpoint
                })
            }
            #[cfg(not(feature = "pndr-local-network-candidate"))]
            {
                Err(WalletError::Network)
            }
        } else {
            recovered_checkpoint(
                &mut current.wallet.store,
                &mut current.view,
                selected.contact_root(),
                observation_only,
                &genesis,
            )
        };
        if b04 {
            eprintln!(
                "PNDR_B04_START_TIMING stage=PREVIEW_CHECKPOINT elapsed_ms={} ok={}",
                checkpoint_at.elapsed().as_millis(),
                checked.is_ok()
            );
        }
        let checked = checked.inspect_err(|error| {
            if genesis.ledger().descriptor().swaps_s18_local() {
                crate::indexed_store::history_failure("S18_START_PREVIEW_CHECKPOINT", error);
            }
        });
        let checkpoint = match checked {
            Ok(checkpoint) => checkpoint,
            Err(error) => {
                *self.last_operation_acquisition.lock().map_err(refused)? =
                    Some(if observation_only {
                        Acquisition::InventoryUnavailableOrIncomplete
                    } else {
                        Acquisition::UnavailableOrGuarded
                    });
                return Err(error);
            }
        };
        let verified_height = current.view.height();
        #[cfg(feature = "pndr-local-network-candidate")]
        self.require_gui_s25_start_chain(session, &genesis, &current.view)?;
        let (paused, generation) = crate::pndr_owner_backend::read_owner_policy(
            &mut current.wallet.store,
            genesis.ledger().context().network,
            genesis.ledger().genesis_hash(),
            selected.contact_root(),
        )
        .map_err(|error| {
            if let Ok(mut latest) = self.last_operation_acquisition.lock() {
                *latest = Some(Acquisition::UnavailableOrGuarded);
            }
            error
        })?;
        *self.last_operation_acquisition.lock().map_err(refused)? =
            Some(Acquisition::Authenticated);
        let mut h = Sha256::new();
        h.update(b"CEC-S09-RECOVERED-START-v1\0");
        h.update(selected.binding());
        h.update(checkpoint);
        h.update(generation.to_le_bytes());
        h.update([
            u8::from(paused),
            u8::from(pause_first),
            u8::from(observation_only),
        ]);
        let binding: Id = h.finalize().into();
        #[cfg(feature = "pndr-local-network-candidate")]
        let mut prepared_exact = None;
        let prepared = if b04 {
            Some(PreparedB04Start {
                current,
                scope: native_use.ok_or(WalletError::RecoveryGuarded)?,
                preview_at: Instant::now(),
                #[cfg(feature = "pndr-local-network-candidate")]
                audit,
            })
        } else {
            #[cfg(feature = "pndr-local-network-candidate")]
            if let Some(profile) = HeldStartProfile::selected(
                genesis.ledger().descriptor().swaps_s18_local(),
                s25 && !pause_first,
                observation_only,
            ) {
                if native_use.is_some() {
                    return Err(WalletError::RecoveryGuarded);
                }
                let selection =
                    exact_held_start_selection(selected, config, &genesis, &mut current, profile)?;
                prepared_exact = Some(PreparedExactStart {
                    current,
                    selection,
                    profile,
                    preview_at: Instant::now(),
                    deadline,
                });
            }
            None
        };
        #[cfg(feature = "pndr-local-network-candidate")]
        let held_selection = prepared_exact.as_ref().map(|prepared| prepared.selection);
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let held_selection = None;
        // Bind the opaque held selection, including its entire launch config,
        // before minting the grant. B04/legacy preserve their exact old bytes.
        let binding = recovered_start_held_binding(binding, held_selection);
        if let Some(catalog) = &catalog {
            catalog.check(deadline).inspect_err(|_| {
                if let Ok(mut latest) = self.last_operation_acquisition.lock() {
                    *latest = Some(Acquisition::UnavailableOrGuarded);
                }
            })?;
        }
        let binding =
            recovered_start_catalog_binding(binding, catalog.as_ref().map(|catalog| catalog.head));
        let approval = self
            .authority
            .preview_local(session, LocalAction::RecoveryStart, &binding)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || RecoveredStart {
                session: session.clone(),
                approval,
                binding,
                paused,
                generation,
                pause_first,
                checkpoint,
                verified_height,
                observation_only,
                shared_binding: None,
                catalog,
                prepared,
                #[cfg(feature = "pndr-local-network-candidate")]
                prepared_exact,
            })
            .map_err(refused)
    }
    pub(crate) fn approve_recovered_start(
        &self,
        master: &ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        action: &RecoveredStart,
    ) -> Result<WireAuthorization> {
        if !self.protected || matches!(current, Credential::Unprotected) {
            return Err(WalletError::RecoveryGuarded);
        }
        let owner = self.selected(session)?;
        master.check_owner_custody(owner.records(), owner.binding())?;
        if !master.is_protected()? {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .pending_sensitive_deadline(session, &action.approval)
            .map_err(refused)?;
        master.authenticate(current)?;
        self.authority
            .approve_sensitive_authenticated(session, &action.approval)
            .map_err(refused)
    }
    /// Exact explicit consent for an intentionally unprotected destination.
    /// Failed protected authentication never falls back to this route.
    pub(crate) fn confirm_unprotected_recovered_start(
        &self,
        master: &ProtectedMasterRecovery,
        session: &Session,
        action: &RecoveredStart,
    ) -> Result<WireAuthorization> {
        if self.protected || master.is_protected()? {
            return Err(WalletError::RecoveryGuarded);
        }
        let owner = self.selected(session)?;
        master.check_owner_custody(owner.records(), owner.binding())?;
        self.authority
            .approve_sensitive_confirmed(session, &action.approval)
            .map_err(refused)
    }

    pub(crate) fn start_recovered(
        &mut self,
        session: &Session,
        action: RecoveredStart,
        authorization: &WireAuthorization,
        config: OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<()> {
        self.start_recovered_selected(
            session,
            action,
            authorization,
            config,
            genesis,
            deadline,
            None,
        )
    }
    /// S18 keeps the authenticated controller's original scheduling channel
    /// through the same current-custody Start and guarded release constructor.
    /// Readiness does not replace Start consent or authorize a monetary action.
    pub(crate) fn start_recovered_with_native_ready(
        &mut self,
        session: &Session,
        action: RecoveredStart,
        authorization: &WireAuthorization,
        config: OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
        ready: crate::pndr_owner_runtime::NativeReadyHook,
    ) -> Result<()> {
        let route = cec_core::pndr_swaps_s18_binding::for_restored(&config.owner_root)
            .ok_or(WalletError::RecoveryGuarded)?;
        let expected = Path::new(route.restored);
        if !genesis.ledger().descriptor().swaps_s18_local()
            || config.owner_root.as_os_str() != expected.as_os_str()
            || self.selected(session)?.records().root().as_os_str() != expected.as_os_str()
            || action.observation_only
            || Instant::now() >= deadline
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.start_recovered_selected(
            session,
            action,
            authorization,
            config,
            genesis,
            deadline,
            Some(ready),
        )
    }
    fn start_recovered_selected(
        &mut self,
        session: &Session,
        mut action: RecoveredStart,
        authorization: &WireAuthorization,
        config: OwnerRuntimeConfig,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
        ready: Option<crate::pndr_owner_runtime::NativeReadyHook>,
    ) -> Result<()> {
        if self.runtime.is_some() || action.shared_binding.is_some() || self.shared_writer.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        let selected = self.selected(session)?;
        if catalog_bound_destination(&selected.report().destination) != action.catalog.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let b04 = genesis.ledger().descriptor().dpos_b04_local();
        let recheck_at = Instant::now();
        let mut preview_at = None;
        #[cfg(feature = "pndr-local-network-candidate")]
        let mut audit = None;
        let mut runtime_deadline = deadline;
        // Keep the retained original/shorter Start allowance active across ALL
        // config, custody, full checkpoint and provider revalidation calls.
        let mut _start_request_scope = None;
        #[cfg(feature = "pndr-local-network-candidate")]
        let mut held_exact = false;
        #[cfg(feature = "pndr-local-network-candidate")]
        let prepared_exact = action.prepared_exact.take();
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let prepared_exact: Option<()> = None;
        #[cfg(feature = "pndr-local-network-candidate")]
        let s25 = self.gui_s25_payment_original(session, &genesis)?.is_some();
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let s25 = false;
        let swaps_s18 = genesis.ledger().descriptor().swaps_s18_local();
        let held_s25 = s25 && !action.pause_first;
        let opened = if (swaps_s18 || held_s25) && !action.observation_only {
            #[cfg(feature = "pndr-local-network-candidate")]
            {
                (|| -> Result<_> {
                    if action.prepared.is_some() || Instant::now() >= deadline {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    let mut prepared = prepared_exact.ok_or(WalletError::RecoveryGuarded)?;
                    let profile = HeldStartProfile::selected(
                        swaps_s18, held_s25, action.observation_only,
                    )
                        .filter(|profile| *profile == prepared.profile)
                        .ok_or(WalletError::RecoveryGuarded)?;
                    preview_at = Some(prepared.preview_at);
                    runtime_deadline =
                        s18_held_start_deadline(prepared.deadline, deadline, Instant::now())?;
                    _start_request_scope = Some(cec_abci::pndr_transport::request_deadline_scope(
                        runtime_deadline,
                    ));
                    if exact_held_start_selection(
                        selected, &config, &genesis, &mut prepared.current, profile,
                    )? != prepared.selection
                    {
                        return Err(WalletError::JournalRollback);
                    }
                    prepared
                        .current
                        .wallet
                        .store
                        .audit_recovered_start_current_records()?;
                    if exact_held_start_selection(
                        selected, &config, &genesis, &mut prepared.current, profile,
                    )? != prepared.selection
                    {
                        return Err(WalletError::JournalRollback);
                    }
                    held_exact = true;
                    Ok((prepared.current, None))
                })()
            }
            #[cfg(not(feature = "pndr-local-network-candidate"))]
            {
                Err(WalletError::Network)
            }
        } else if prepared_exact.is_some() {
            Err(WalletError::RecoveryGuarded)
        } else {
            match (b04, action.prepared.take()) {
                (true, Some(mut prepared)) => {
                    preview_at = Some(prepared.preview_at);
                    #[cfg(feature = "pndr-local-network-candidate")]
                    {
                        audit = prepared.audit.take();
                    }
                    (|| -> Result<_> {
                        let (effective, request_scope) =
                            prepared.scope.restrict_start_deadline(deadline)?;
                        runtime_deadline = effective;
                        _start_request_scope = Some(request_scope);
                        selected.recheck_prepared_b04_start(
                            &config,
                            genesis.clone(),
                            &mut prepared.current,
                        )?;
                        Ok((prepared.current, Some(prepared.scope)))
                    })()
                }
                (false, None) => {
                    selected.open_current_guarded(&config, genesis.clone(), deadline, None)
                }
                _ => Err(WalletError::RecoveryGuarded),
            }
        };
        if b04 {
            eprintln!(
                "PNDR_B04_START_TIMING stage=START_RECHECK elapsed_ms={} ok={}",
                recheck_at.elapsed().as_millis(),
                opened.is_ok()
            );
        } else if genesis.ledger().descriptor().swaps_s18_local() {
            eprintln!(
                "PNDR_S18_START_TIMING stage=HELD_RECHECK elapsed_ms={} ok={}",
                recheck_at.elapsed().as_millis(),
                opened.is_ok()
            );
        } else if s25 {
            eprintln!(
                "PNDR_GUI_S25_START_TIMING stage=HELD_RECHECK elapsed_ms={} ok={}",
                recheck_at.elapsed().as_millis(),
                opened.is_ok()
            );
        }
        let (mut current, native_use) = opened.inspect_err(|error| {
            eprintln!("PNDR_RECOVERED_START stage=OPEN_CURRENT class={error}");
        })?;
        let network = genesis.ledger().context().network;
        let hash = genesis.ledger().genesis_hash();
        let contact = selected.contact_root();
        if crate::pndr_owner_backend::read_owner_policy(
            &mut current.wallet.store,
            network,
            hash,
            contact,
        )? != (action.paused, action.generation)
        {
            return Err(WalletError::JournalRollback);
        }
        let checkpoint_at = Instant::now();
        #[cfg(feature = "pndr-local-network-candidate")]
        let held_checkpoint = held_exact.then_some(action.checkpoint);
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let held_checkpoint: Option<Id> = None;
        let checked = if let Some(checkpoint) = held_checkpoint {
            // The same held writer and physically rechecked selection owns the
            // complete preview audit; do not replay it after fresh approval.
            Ok(checkpoint)
        } else if b04 && !action.observation_only {
            #[cfg(feature = "pndr-local-network-candidate")]
            {
                audit
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?
                    .revalidate_held_start(
                        &mut current.wallet.store,
                        &current.view,
                        contact,
                        &genesis,
                    )
            }
            #[cfg(not(feature = "pndr-local-network-candidate"))]
            {
                Err(WalletError::Network)
            }
        } else {
            recovered_checkpoint(
                &mut current.wallet.store,
                &mut current.view,
                contact,
                action.observation_only,
                &genesis,
            )
        };
        if b04 {
            eprintln!(
                "PNDR_B04_START_TIMING stage=START_REVALIDATE elapsed_ms={} ok={}",
                checkpoint_at.elapsed().as_millis(),
                checked.is_ok()
            );
        }
        if checked? != action.checkpoint {
            return Err(WalletError::JournalRollback);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        self.require_gui_s25_start_chain(session, &genesis, &current.view)?;
        if held_checkpoint.is_some() && Instant::now() >= runtime_deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        if b04 {
            native_use
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?
                .check_before_join(&current)?;
        }
        if let Some(catalog) = &action.catalog {
            catalog.check(runtime_deadline)?;
        }
        let consume_at = Instant::now();
        let consumed = self.authority.consume_local(
            authorization,
            LocalAction::RecoveryStart,
            &action.binding,
        );
        if b04 {
            eprintln!(
                "PNDR_B04_START_TIMING stage=CONSUME_START elapsed_ms={} since_preview_ms={} ok={}",
                consume_at.elapsed().as_millis(),
                preview_at.map_or(0, |at| at.elapsed().as_millis()),
                consumed.is_ok()
            );
        }
        consumed
            .inspect_err(|_| {
                eprintln!("PNDR_RECOVERED_START stage=CONSUME_START class=REFUSED");
            })
            .map_err(refused)?;
        // The semantic audit token belongs only to the unchanged held action;
        // retire it before any admitted history join can change that selection.
        #[cfg(feature = "pndr-local-network-candidate")]
        drop(audit);
        if let Some(scope) = native_use.as_ref() {
            scope.join(&mut current)?;
        }
        if action.pause_first {
            crate::pndr_owner_backend::set_owner_paused(
                &mut current.wallet.store,
                network,
                hash,
                contact,
                action.generation,
                true,
            )?;
        }
        let checkpoint = if action.pause_first || native_use.is_some() {
            if let Some(scope) = native_use.as_ref() {
                scope.check(&current)?;
            }
            recovered_checkpoint(
                &mut current.wallet.store,
                &mut current.view,
                contact,
                action.observation_only,
                &genesis,
            )?
        } else {
            action.checkpoint
        };
        drop(current);
        let selected = self.owner.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        selected.admit_recovered_start(StartAdmission {
            checkpoint,
            observation_only: action.observation_only,
            catalog: action.catalog.map(|catalog| (catalog, runtime_deadline)),
        });
        let handle = match ready {
            Some(ready) => OwnerRuntimeHandle::start_protected_with_native_ready(
                config,
                selected,
                runtime_deadline,
                self.authority.clone(),
                ready,
            ),
            None => OwnerRuntimeHandle::start_protected(
                config,
                selected,
                runtime_deadline,
                self.authority.clone(),
            ),
        };
        // Permission is consumed for this single opening, never retained on the
        // custody adapter or restored from its encrypted selection descriptor.
        selected.revoke_recovered_start();
        let handle = handle
            .inspect_err(|error| {
                eprintln!("PNDR_RECOVERED_START stage=START_PROTECTED class={error}");
            })
            .map_err(refused)?;
        if self.authority.check_session(session).is_err() {
            let _ = handle.stop();
            return Err(WalletError::RecoveryGuarded);
        }
        self.runtime = Some(handle);
        Ok(())
    }
    /// Exercise the actual owning entrypoint with a forged native-admission
    /// checkpoint. Test-only: this must still fail before any actor is constructed.
    #[cfg(test)]
    pub(crate) fn test_backend_start_refused(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
    ) -> Result<()> {
        self.selected(session)?;
        if self.runtime.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.owner.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        selected.admit_recovered_start(StartAdmission {
            checkpoint: [0; 32],
            observation_only: false,
            catalog: None,
        });
        let attempted =
            OwnerRuntimeHandle::start_protected(config, selected, deadline, self.authority.clone());
        selected.revoke_recovered_start();
        match attempted {
            Err(_) => Ok(()),
            Ok(handle) => {
                let _ = handle.stop();
                Err(WalletError::Artifact)
            }
        }
    }

    /// The selected S18 restored owner may disclose only one ordinary native
    /// payout receipt. This never enables account-wide or stronger viewing modes.
    fn s18_disclosure_owner(&self, session: &Session) -> Result<&RecoveredOwner> {
        let owner = self.selected(session)?;
        if self.runtime.is_none()
            || !self.protected
            || cec_core::pndr_swaps_s18_binding::for_restored(&owner.report().destination).is_none()
            || !owner.report().disk_reopened
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(owner)
    }
    pub(crate) fn s18_disclosure_preview(
        &self,
        session: &Session,
        client: &RuntimeClient,
        selector: crate::pndr_disclosure::DisclosureSelector,
        destination: &Path,
    ) -> Result<crate::native_session::DisclosureAction> {
        self.s18_disclosure_owner(session)?;
        if !matches!(
            selector,
            crate::pndr_disclosure::DisclosureSelector::Incoming {
                output_index: 0,
                include_change: false,
                ..
            }
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        let action = crate::native_session::DisclosureAction::preview_selected(
            &self.authority,
            session,
            client,
            selector,
            destination,
        )?;
        if !action.is_native_payout() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(action)
    }
    pub(crate) fn s18_disclosure_display(
        &self,
        session: &Session,
        action: &crate::native_session::DisclosureAction,
    ) -> Result<crate::pndr_disclosure::DisclosurePreview> {
        self.s18_disclosure_owner(session)?;
        if !action.is_native_payout() {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::native_session::DisclosureAction::display_selected(&self.authority, session, action)
    }
    pub(crate) fn s18_disclosure_destination(
        &self,
        session: &Session,
        action: &crate::native_session::DisclosureAction,
    ) -> Result<std::path::PathBuf> {
        self.s18_disclosure_owner(session)?;
        if !action.is_native_payout() {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::native_session::DisclosureAction::destination_selected(
            &self.authority,
            session,
            action,
        )
    }
    /// Fresh current master authentication approves this receipt action only.
    /// Recovered Start, ordinary command grants and prior unlocks cannot replace it.
    pub(crate) fn s18_disclosure_authorize(
        &self,
        master: &ProtectedMasterRecovery,
        current: Credential<'_>,
        session: &Session,
        action: &crate::native_session::DisclosureAction,
    ) -> Result<WireAuthorization> {
        let owner = self.s18_disclosure_owner(session)?;
        if matches!(&current, Credential::Unprotected)
            || !action.is_native_payout()
            || !master.is_protected()?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        master.check_owner_custody(owner.records(), owner.binding())?;
        self.authority
            .pending_sensitive_deadline(session, action.authorization_preview())
            .map_err(refused)?;
        master.authenticate(current)?;
        self.authority
            .approve_sensitive_authenticated(session, action.authorization_preview())
            .map_err(refused)
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn s18_disclosure_export_with_cli(
        &self,
        session: &Session,
        client: &RuntimeClient,
        action: crate::native_session::DisclosureAction,
        authorization: &WireAuthorization,
        cli: &crate::disclosure_cli::CompiledDisclosureCli,
        parent_deadline: Instant,
    ) -> Result<()> {
        self.s18_disclosure_owner(session)?;
        if !action.is_native_payout() {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::native_session::DisclosureAction::export_selected_with_cli(
            &self.authority,
            session,
            client,
            action,
            authorization,
            cli,
            parent_deadline,
        )
    }

    /// Ordinary exact commands use the same native classification and one-use
    /// grants as an original protected owner. Recovery Start stays separate.
    pub(crate) fn preview_command(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
    ) -> Result<ActionPreview> {
        self.selected(session)?;
        if self.runtime.is_none()
            || classify(command) != ActionClass::Ordinary
            || matches!(
                command,
                TypedRuntimeCommand::RecoveredOperationContinue { .. }
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if matches!(
            command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Contribute { .. }
            }
        ) {
            return self
                .runtime
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?
                .preview_contribution(&self.authority, session, command);
        }
        self.authority
            .preview_runtime(session, command)
            .map_err(refused)
    }
    pub(crate) fn approve(
        &self,
        session: &Session,
        preview: &ActionPreview,
    ) -> Result<WireAuthorization> {
        self.selected(session)?;
        if self.runtime.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .approve_ordinary(session, preview)
            .map_err(refused)
    }
    pub(crate) fn approve_contribution(
        &self,
        session: &Session,
        preview: &ActionPreview,
        displayed: &crate::pndr_api::ContributionTerms,
    ) -> Result<WireAuthorization> {
        self.selected(session)?;
        if self.runtime.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .approve_contribution(session, preview, displayed)
            .map_err(refused)
    }

    pub(crate) fn client(
        &self,
        session: &Session,
        socket: &Path,
        state: &Path,
    ) -> Result<RuntimeClient> {
        let selected = self.selected(session)?;
        if self.runtime.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        RuntimeClient::open_protected_managed(
            socket,
            state,
            match self.shared_writer.as_ref() {
                Some(shared) => shared.records()?.clone(),
                None => selected.records().clone(),
            },
            self.authority.clone(),
            session.clone(),
        )
        .map_err(refused)
    }
    pub(crate) fn review_original_contact_payment(
        &self,
        session: &Session,
        client: &RuntimeClient,
        retained: &crate::runtime_client::RetainedCommand,
    ) -> Result<RecoveredOperationReview> {
        let selected = self.selected(session)?;
        if self.runtime.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        client
            .check_managed_account(
                &self.authority,
                session,
                match self.shared_writer.as_ref() {
                    Some(shared) => shared.records()?,
                    None => selected.records(),
                },
            )
            .map_err(refused)?;
        use crate::native_session_operation_review::RecoveredOperationAcquisition as Acquisition;
        if client.validate_original_contact_attempt(retained).is_err() {
            *self.last_operation_acquisition.lock().map_err(refused)? =
                Some(Acquisition::OriginalDependencyUnavailable);
            return Err(WalletError::RecoveryGuarded);
        }
        let evidence = record_review_acquisition(
            &self.last_operation_acquisition,
            client
                .review_original_contact_payment(retained)
                .map_err(refused),
        )?;
        let command = TypedRuntimeCommand::RecoveredOperationContinue {
            selection: evidence.selection.clone(),
        };
        let approval = if evidence.next_effect.can_continue() {
            Some(
                self.authority
                    .preview_runtime(session, &command)
                    .map_err(refused)?,
            )
        } else {
            None
        };
        let identity = client.managed_identity().map_err(refused)?;
        self.authority
            .publish_session(session, || RecoveredOperationReview {
                evidence,
                approval,
                session: session.clone(),
                client: identity,
            })
            .map_err(refused)
    }
    pub(crate) fn recovered_operation_view(
        &self,
        session: &Session,
        review: &RecoveredOperationReview,
    ) -> Result<crate::native_session_operation_review::RecoveredOperationView> {
        self.selected(session)?;
        let latest = *self.last_operation_acquisition.lock().map_err(refused)?;
        publish_operation_review(&self.authority, session, review, latest)
    }
    pub(crate) fn recovered_operation_capabilities(
        &self,
        session: &Session,
    ) -> Result<crate::native_session_operation_review::RecoveredOperationCapabilities> {
        self.selected(session)?;
        self.authority
            .publish_session(
                session,
                crate::native_session_operation_review::RecoveredOperationCapabilities::current,
            )
            .map_err(refused)
    }
    pub(crate) fn recovered_operation_acquisition(
        &self,
        session: &Session,
    ) -> Result<Option<crate::native_session_operation_review::RecoveredOperationAcquisition>> {
        self.selected(session)?;
        let latest = *self.last_operation_acquisition.lock().map_err(refused)?;
        self.authority
            .publish_session(session, || latest)
            .map_err(refused)
    }
    pub(crate) fn approve_recovered_operation(
        &self,
        session: &Session,
        review: &RecoveredOperationReview,
    ) -> Result<WireAuthorization> {
        self.selected(session)?;
        self.authority
            .check_session(&review.session)
            .map_err(refused)?;
        if self.runtime.is_none()
            || review.evidence.paused
            || !review.evidence.next_effect.can_continue()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .approve_ordinary(
                session,
                review
                    .approval
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?,
            )
            .map_err(refused)
    }
    pub(crate) fn continue_recovered_operation(
        &self,
        session: &Session,
        client: &RuntimeClient,
        retained: &crate::runtime_client::RetainedCommand,
        review: RecoveredOperationReview,
        authorization: &WireAuthorization,
    ) -> Result<crate::runtime_ipc::RuntimeResponse> {
        let selected = self.selected(session)?;
        self.authority
            .check_session(&review.session)
            .map_err(refused)?;
        client
            .check_managed_account(
                &self.authority,
                session,
                match self.shared_writer.as_ref() {
                    Some(shared) => shared.records()?,
                    None => selected.records(),
                },
            )
            .map_err(refused)?;
        if self.runtime.is_none()
            || client.managed_identity().map_err(refused)? != review.client
            || retained.command_id() != Some(review.evidence.selection.command_id.as_str())
            || hex::encode(review.evidence.selection.request_sha256)
                != retained.request_sha256_hex()
            || client
                .validate_original_contact_attempt(retained)
                .map_err(refused)?
                != review.evidence.original
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if review.evidence.next_effect
            == crate::native_session_operation_review::RecoveredOperationEffect::Terminal
        {
            return client.query_original(retained).map_err(refused);
        }
        if !review.evidence.next_effect.can_continue() {
            return Err(WalletError::RecoveryGuarded);
        }
        client
            .continue_original_contact_payment_authorized(
                retained,
                &review.evidence.selection,
                authorization,
            )
            .map_err(refused)
    }

    pub(crate) fn lock(&mut self) -> Result<Option<OwnerRuntimeReport>> {
        self.authority.revoke();
        let result = self
            .runtime
            .take()
            .map(|r| r.stop().map_err(refused))
            .transpose();
        self.shared_ready = None;
        self.shared_writer = None;
        self.owner = None;
        result
    }
    pub(crate) fn close(mut self) -> Result<Option<OwnerRuntimeReport>> {
        self.lock()
    }
}
impl Drop for NativeRecoveredWallet {
    fn drop(&mut self) {
        let _ = self.lock();
    }
}

#[cfg(test)]
mod operation_review_tests {
    use super::*;
    use crate::native_session_operation_review::{
        RecoveredOperationAcquisition as Acquisition, RecoveredOperationEffect,
        RecoveredOperationEvidence, RecoveredOperationSelection, original_request_sha256,
    };
    use crate::pndr_api::*;

    // Synthetic DTOs exercise only native retained-view/session behavior. The
    // owning census and genuine monetary fixture establish authentication.
    fn evidence() -> RecoveredOperationEvidence {
        let command_id = "ab".repeat(16);
        let payment = PaymentLeg {
            root_hex: "22".repeat(32),
            asset_hex: "aa".repeat(32),
            amount: 200,
        };
        let original = Command::Confirm {
            command_id: command_id.clone(),
            quote: Quote {
                admission: None,
                quote_id: "11".repeat(32),
                legs: vec![QuoteLeg {
                    payment: payment.clone(),
                    bundle_id_hex: "33".repeat(32),
                    policy_commitment_hex: "44".repeat(32),
                    bundle_generation: 1,
                }],
                reviewed_changes: None,
                sender_bundle_id_hex: "33".repeat(32),
                sender_policy_commitment_hex: "44".repeat(32),
                sender_bundle_generation: 1,
                network_hex: "55".repeat(32),
                config_hex: "66".repeat(32),
                profile_hex: "77".repeat(32),
                genesis_hex: "88".repeat(32),
                fee: 7,
                memo: "synthetic native publication test".into(),
                request_id: None,
                valid_until: 1,
                service_allowance: ServiceAllowance::Covered,
            },
        };
        let evidence = RecoveredOperationEvidence {
            selection: RecoveredOperationSelection {
                command_id: command_id.clone(),
                evidence: [91; 32],
                request_sha256: original_request_sha256(&original).unwrap(),
            },
            original,
            fee_context: None,
            observation: ActivityItem {
                activity_id: format!("outgoing:{command_id}"),
                direction: ActivityDirection::Outgoing,
                command_id: Some(command_id),
                original_request_sha256_hex: None,
                sender_identity: SenderIdentity::Unverified,
                transaction_id_hex: None,
                legs: vec![payment],
                supply: None,
                contribution: None,
                reserve_only: false,
                fee: Some(7),
                request_id: None,
                financial: FinancialState::IntentRetained,
                delivery: DeliveryState::NotDispatched,
                protection: ProtectionState::NotEstablished,
                initial_protection: InitialProtection::NotEstablished,
                display: DisplayState::WaitingToConnect,
                freshness: Freshness::Current,
                verified_height: 7,
            },
            next_effect: RecoveredOperationEffect::FirstProof,
            pending_siblings: 1,
            paused: false,
        };
        assert!(evidence.valid());
        evidence
    }
    #[test]
    fn native_review_current_substitution_permanently_revokes_prior_publication() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let authority = InteractiveAuthority::new([31; 32], true, [32; 32]).unwrap();
        let current = Arc::new(AtomicBool::new(true));
        let checked = current.clone();
        authority
            .bind_configuration_check(Arc::new(move || checked.load(Ordering::Acquire)))
            .unwrap();
        let session = authority
            .open_session_if(&authority.authentication_stamp().unwrap())
            .unwrap();
        let evidence = evidence();
        let command = TypedRuntimeCommand::RecoveredOperationContinue {
            selection: evidence.selection.clone(),
        };
        let review = RecoveredOperationReview {
            evidence,
            approval: Some(authority.preview_runtime(&session, &command).unwrap()),
            session: session.clone(),
            client: [33; 32],
        };
        assert!(
            publish_operation_review(
                &authority,
                &session,
                &review,
                Some(Acquisition::Authenticated)
            )
            .is_ok()
        );
        current.store(false, Ordering::Release);
        assert!(publish_operation_review(&authority, &session, &review, None).is_err());
        assert!(
            authority
                .approve_ordinary(&session, review.approval.as_ref().unwrap())
                .is_err()
        );
        current.store(true, Ordering::Release);
        assert!(
            publish_operation_review(&authority, &session, &review, None).is_err(),
            "restoring a prior CURRENT does not resurrect its review"
        );
    }
    #[test]
    fn native_review_failed_acquisition_retains_cut_and_revocation_blocks_late_output() {
        let authority = InteractiveAuthority::new([11; 32], true, [12; 32]).unwrap();
        let session = authority
            .open_session_if(&authority.authentication_stamp().unwrap())
            .unwrap();
        let latest = std::sync::Mutex::new(None);
        let evidence = record_review_acquisition(&latest, Ok(evidence())).unwrap();
        let command = TypedRuntimeCommand::RecoveredOperationContinue {
            selection: evidence.selection.clone(),
        };
        let review = RecoveredOperationReview {
            evidence,
            approval: Some(authority.preview_runtime(&session, &command).unwrap()),
            session: session.clone(),
            client: [13; 32],
        };
        let before = serde_json::to_value(
            publish_operation_review(&authority, &session, &review, *latest.lock().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(record_review_acquisition(&latest, Err(WalletError::Io)).is_err());
        let after = serde_json::to_value(
            publish_operation_review(&authority, &session, &review, *latest.lock().unwrap())
                .unwrap(),
        )
        .unwrap();
        let mut expected = before;
        expected["latest_acquisition"] =
            serde_json::to_value(Acquisition::UnavailableOrGuarded).unwrap();
        assert_eq!(
            after, expected,
            "failed acquisition changes only the separate failure status"
        );
        let foreign = InteractiveAuthority::new([21; 32], true, [22; 32]).unwrap();
        let foreign_session = foreign
            .open_session_if(&foreign.authentication_stamp().unwrap())
            .unwrap();
        assert!(publish_operation_review(&authority, &foreign_session, &review, None).is_err());
        assert!(publish_operation_review(&foreign, &foreign_session, &review, None).is_err());
        assert!(
            foreign
                .approve_ordinary(&foreign_session, review.approval.as_ref().unwrap())
                .is_err()
        );
        authority.revoke();
        assert!(publish_operation_review(&authority, &session, &review, None).is_err());
        assert!(
            authority
                .approve_ordinary(&session, review.approval.as_ref().unwrap())
                .is_err()
        );
        let reopened = authority
            .open_session_if(&authority.authentication_stamp().unwrap())
            .unwrap();
        assert!(publish_operation_review(&authority, &reopened, &review, None).is_err());
        assert!(
            authority
                .approve_ordinary(&reopened, review.approval.as_ref().unwrap())
                .is_err()
        );
    }
}
