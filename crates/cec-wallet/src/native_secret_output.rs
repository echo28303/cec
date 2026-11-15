//! One supported secret output: the independent age key for a native collected
//! fixed snapshot. No arbitrary path/key input, key getter, secret DTO or Debug.
use super::*;
use crate::{
    pndr_snapshot::{SnapshotPreview, SnapshotRequest},
    runtime_client::RuntimeClient,
    runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
};
use std::{
    os::unix::ffi::OsStrExt,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

const MAX_KEYS: usize = 16;
const MAX_OUTPUTS: usize = 16;

/// Trusted host adapter. Calls must be finite, nonblocking and must not call the
/// authority recursively. Bytes belong only in native reveal/clipboard storage.
/// Implementations must not log them or forward them to ordinary UI messages.
/// Audit output supplies its canonical key; onboarding receiving output supplies
/// the authenticated signed receiving bundle. The trusted host must conceal
/// receiving reveals on Lock and close their operation when the screen ends;
/// they are not audit-key handles and are not enrolled in the audit-key map.
pub trait NativeSecretSink: Send + Sync {
    fn reveal(&self, operation: Id, native_private_bytes: &[u8]) -> std::result::Result<(), ()>;
    fn copy(&self, operation: Id, native_private_bytes: &[u8]) -> std::result::Result<(), ()>;
    fn close_reveal(&self, operation: Id);
    /// Compare current ownership/content first. Never clear newer unrelated data.
    fn clear_copy_if_current(&self, operation: Id);
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuditOutputMode {
    Reveal,
    Copy,
}
/// Opaque backend-held export/key association.
pub struct SnapshotKeyHandle(Id);
pub struct FixedSnapshotAction {
    session: Session,
    approval: ActionPreview,
    request: SnapshotRequest,
    preview: SnapshotPreview,
    token: Id,
    client: Id,
    destination: super::views::CapturedDestination,
}
impl FixedSnapshotAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
pub struct AuditOutputAction {
    session: Session,
    approval: ActionPreview,
    key: Id,
    operation: Id,
    mode: AuditOutputMode,
    sink: Arc<dyn NativeSecretSink>,
    binding: Id,
}
impl AuditOutputAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
/// Private native consent projection. This is metadata about one export, never
/// the independent audit key or any financial material.
pub struct AuditOutputDescription {
    pub mode: AuditOutputMode,
    pub snapshot_manifest: Id,
    pub export_ciphertext_digest: Id,
    pub destination: PathBuf,
}
pub(crate) struct SnapshotKey {
    session: Session,
    manifest: Id,
    ciphertext: Id,
    destination: PathBuf,
    key: Zeroizing<Vec<u8>>,
}
struct ActiveOutput {
    operation: Id,
    mode: AuditOutputMode,
    sink: Arc<dyn NativeSecretSink>,
}
#[derive(Default)]
pub(crate) struct OutputRegistry {
    active: Arc<Mutex<Vec<ActiveOutput>>>,
    registered: bool,
}
impl OutputRegistry {
    pub(crate) fn conceal(&self) {
        if let Ok(mut active) = self.active.lock() {
            for output in active.drain(..) {
                match output.mode {
                    AuditOutputMode::Reveal => output.sink.close_reveal(output.operation),
                    AuditOutputMode::Copy => output.sink.clear_copy_if_current(output.operation),
                }
            }
        }
    }
    fn register(&mut self, authority: &Arc<InteractiveAuthority>) -> Result<()> {
        if !self.registered {
            let active = Arc::clone(&self.active);
            authority
                .on_revoke(Arc::new(move || {
                    if let Ok(mut active) = active.lock() {
                        for output in active.drain(..) {
                            match output.mode {
                                AuditOutputMode::Reveal => {
                                    output.sink.close_reveal(output.operation)
                                }
                                AuditOutputMode::Copy => {
                                    output.sink.clear_copy_if_current(output.operation)
                                }
                            }
                        }
                    }
                }))
                .map_err(|_| WalletError::RecoveryGuarded)?;
            self.registered = true;
        }
        Ok(())
    }
}
fn output_binding(key: &SnapshotKey, key_id: Id, operation: Id, mode: AuditOutputMode) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-S02-FIXED-AUDIT-OUTPUT-v1");
    h.update(key_id);
    h.update(operation);
    h.update(key.manifest);
    h.update(key.ciphertext);
    h.update(key.destination.as_os_str().as_bytes());
    h.update([match mode {
        AuditOutputMode::Reveal => 0,
        AuditOutputMode::Copy => 1,
    }]);
    h.finalize().into()
}
impl NativeWallet {
    /// Native preview owns the random token and destination together. The exact
    /// runtime grant includes that unforgeable token, so it cannot be redirected
    /// to another opaque action or a different captured export destination.
    pub fn fixed_snapshot_preview(
        &self,
        session: &Session,
        client: &RuntimeClient,
        request: SnapshotRequest,
        destination: &Path,
    ) -> Result<FixedSnapshotAction> {
        self.selected(session)?;
        let destination = super::views::CapturedDestination::capture(destination)?;
        let client_id = client
            .managed_identity()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let mut response = client
            .managed_call(
                TypedRuntimeCommand::SnapshotPreview {
                    request: request.clone(),
                },
                None,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if response.status != ResponseStatus::Observed {
            return Err(WalletError::RecoveryGuarded);
        }
        let preview = response
            .snapshot_preview
            .take()
            .ok_or(WalletError::RecoveryGuarded)?;
        if !preview.valid_for(&request) {
            return Err(WalletError::Artifact);
        }
        let token = super::views::view_id()?;
        let command = TypedRuntimeCommand::SnapshotStart {
            request: request.clone(),
            preview_digest: preview.preview_digest,
            token,
        };
        let approval = self
            .authority
            .preview_runtime(session, &command)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || FixedSnapshotAction {
                session: session.clone(),
                approval,
                request,
                preview,
                token,
                client: client_id,
                destination,
            })
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub fn fixed_snapshot_display(
        &self,
        session: &Session,
        action: &FixedSnapshotAction,
    ) -> Result<SnapshotPreview> {
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || action.preview.clone())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub fn fixed_snapshot_destination(
        &self,
        session: &Session,
        action: &FixedSnapshotAction,
    ) -> Result<PathBuf> {
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || action.destination.path.clone())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    /// Runs actual managed SnapshotStart/Collect. Plaintext never enters a public
    /// argument or return value. The file contains only the encrypted grant.
    pub fn fixed_snapshot_export(
        &mut self,
        session: &Session,
        client: &RuntimeClient,
        action: FixedSnapshotAction,
        authorization: &WireAuthorization,
    ) -> Result<SnapshotKeyHandle> {
        self.selected(session)?;
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if self.views.snapshot_keys.len() >= MAX_KEYS
            || client
                .managed_identity()
                .map_err(|_| WalletError::RecoveryGuarded)?
                != action.client
        {
            return Err(WalletError::RecoveryGuarded);
        }
        action.destination.validate()?;
        self.authority
            .check_preview_authorization(session, &action.approval, authorization)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let bytes = client
            .collect_snapshot_authorized(
                action.request,
                action.preview.preview_digest,
                action.token,
                authorization,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let grant =
            cec_disclosure::grant::encrypt_snapshot(&bytes).map_err(|_| WalletError::Artifact)?;
        // Existing private writer checks canonical private parent, fresh leaf,
        // inode ownership and durability. No arbitrary key file is selected.
        action.destination.validate()?;
        crate::runtime_client::write_native_encrypted_snapshot(
            &action.destination.path,
            &grant.ciphertext,
        )
        .map_err(|_| WalletError::Permissions)?;
        let id = super::views::view_id()?;
        let key = SnapshotKey {
            session: session.clone(),
            manifest: action.preview.manifest_digest,
            ciphertext: Sha256::digest(&grant.ciphertext).into(),
            destination: action.destination.path,
            key: grant.audit_key,
        };
        self.authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.views.snapshot_keys.insert(id, key);
        self.authority
            .publish_session(session, || SnapshotKeyHandle(id))
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    /// Native host dismissal clears only this registry's still-owned outputs.
    /// Clipboard cleanup is conditional and best effort; interaction stays live.
    pub fn close_audit_outputs(&self, session: &Session) -> Result<()> {
        self.selected(session)?;
        self.authority
            .publish_session(session, || self.views.outputs.conceal())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    /// Forget only this session's independent key after the host has secured
    /// any intended copy. The approved encrypted export file is never deleted.
    pub fn forget_snapshot_key(
        &mut self,
        session: &Session,
        handle: SnapshotKeyHandle,
    ) -> Result<()> {
        self.selected(session)?;
        let key = self
            .views
            .snapshot_keys
            .get(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(&key.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.views.snapshot_keys.remove(&handle.0);
        Ok(())
    }
    pub fn audit_output_preview(
        &mut self,
        session: &Session,
        handle: &SnapshotKeyHandle,
        mode: AuditOutputMode,
        sink: Arc<dyn NativeSecretSink>,
    ) -> Result<AuditOutputAction> {
        self.selected(session)?;
        self.views.outputs.register(&self.authority)?;
        let key = self
            .views
            .snapshot_keys
            .get(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(&key.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let operation = super::views::view_id()?;
        let binding = output_binding(key, handle.0, operation, mode);
        let kind = match mode {
            AuditOutputMode::Reveal => LocalAction::AuditReveal,
            AuditOutputMode::Copy => LocalAction::AuditCopy,
        };
        let approval = self
            .authority
            .preview_local(session, kind, &binding)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(AuditOutputAction {
            session: session.clone(),
            approval,
            key: handle.0,
            operation,
            mode,
            sink,
            binding,
        })
    }
    pub fn audit_output_display(
        &self,
        session: &Session,
        action: &AuditOutputAction,
    ) -> Result<AuditOutputDescription> {
        self.selected(session)?;
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let key = self
            .views
            .snapshot_keys
            .get(&action.key)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(&key.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || AuditOutputDescription {
                mode: action.mode,
                snapshot_manifest: key.manifest,
                export_ciphertext_digest: key.ciphertext,
                destination: key.destination.clone(),
            })
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    /// Only a nonsensitive outcome leaves this call. A failed sink consumes its
    /// original grant and cannot be retried with a stale callback.
    pub fn audit_output(
        &mut self,
        session: &Session,
        action: AuditOutputAction,
        authorization: &WireAuthorization,
    ) -> Result<()> {
        self.selected(session)?;
        let key = self
            .views
            .snapshot_keys
            .get(&action.key)
            .ok_or(WalletError::RecoveryGuarded)?;
        deliver_audit_output(
            &self.authority,
            session,
            key,
            &self.views.outputs,
            action,
            authorization,
        )
    }
}

fn deliver_audit_output(
    authority: &InteractiveAuthority,
    session: &Session,
    key: &SnapshotKey,
    outputs: &OutputRegistry,
    action: AuditOutputAction,
    authorization: &WireAuthorization,
) -> Result<()> {
    authority
        .check_session(&action.session)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    authority
        .check_session(&key.session)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    authority
        .check_preview_authorization(session, &action.approval, authorization)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    if output_binding(key, action.key, action.operation, action.mode) != action.binding {
        return Err(WalletError::RecoveryGuarded);
    }
    let kind = match action.mode {
        AuditOutputMode::Reveal => LocalAction::AuditReveal,
        AuditOutputMode::Copy => LocalAction::AuditCopy,
    };
    authority
        .consume_local(authorization, kind, &action.binding)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    authority
        .publish_session(session, || {
            let mut active = outputs
                .active
                .lock()
                .map_err(|_| WalletError::RecoveryGuarded)?;
            if active.len() >= MAX_OUTPUTS {
                return Err(WalletError::Limit);
            }
            // Cleanup is registered before the sink call, including partial failures.
            active.push(ActiveOutput {
                operation: action.operation,
                mode: action.mode,
                sink: Arc::clone(&action.sink),
            });
            match action.mode {
                AuditOutputMode::Reveal => action.sink.reveal(action.operation, &key.key),
                AuditOutputMode::Copy => action.sink.copy(action.operation, &key.key),
            }
            .map_err(|_| WalletError::RecoveryGuarded)
        })
        .map_err(|_| WalletError::RecoveryGuarded)?
}

/// One fixed selected-output disclosure, tied to the real native preview and
/// exact private destination. Raw opening bytes are never an application result.
pub struct DisclosureAction {
    session: Session,
    approval: ActionPreview,
    preview: crate::pndr_disclosure::DisclosurePreview,
    client: Id,
    destination: super::views::CapturedDestination,
}
impl DisclosureAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
pub struct ControlAction {
    session: Session,
    approval: ActionPreview,
    preview: crate::pndr_control::ControlPreview,
    token: Id,
    client: Id,
    destination: super::views::CapturedDestination,
}
impl ControlAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
impl DisclosureAction {
    pub(crate) fn preview_selected(
        authority: &crate::interactive_authority::InteractiveAuthority,
        session: &Session,
        client: &RuntimeClient,
        selector: crate::pndr_disclosure::DisclosureSelector,
        destination: &Path,
    ) -> Result<DisclosureAction> {
        let destination = super::views::CapturedDestination::capture(destination)?;
        let client_id = client
            .managed_identity()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let mut response = client
            .managed_call(
                TypedRuntimeCommand::DisclosurePreview {
                    selector: selector.clone(),
                },
                None,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if response.status != ResponseStatus::Observed || response.error_code.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let preview = response
            .disclosure_preview
            .take()
            .ok_or(WalletError::RecoveryGuarded)?;
        if !preview.valid() || !preview.matches_selector(&selector) {
            return Err(WalletError::Artifact);
        }
        let approval = authority
            .preview_runtime(
                session,
                &TypedRuntimeCommand::DisclosureExport {
                    selector,
                    preview_digest: preview.preview_digest,
                },
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        authority
            .publish_session(session, || DisclosureAction {
                session: session.clone(),
                approval,
                preview,
                client: client_id,
                destination,
            })
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub(crate) fn display_selected(
        authority: &crate::interactive_authority::InteractiveAuthority,
        session: &Session,
        action: &DisclosureAction,
    ) -> Result<crate::pndr_disclosure::DisclosurePreview> {
        authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        authority
            .publish_session(session, || action.preview.clone())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub(crate) fn destination_selected(
        authority: &crate::interactive_authority::InteractiveAuthority,
        session: &Session,
        action: &DisclosureAction,
    ) -> Result<PathBuf> {
        authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        authority
            .publish_session(session, || action.destination.path.clone())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    fn resolve_selected(
        authority: &crate::interactive_authority::InteractiveAuthority,
        session: &Session,
        client: &RuntimeClient,
        action: DisclosureAction,
        authorization: &WireAuthorization,
    ) -> Result<(DisclosureAction, crate::pndr_disclosure::DisclosureExport)> {
        authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        authority
            .check_preview_authorization(session, &action.approval, authorization)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if client
            .managed_identity()
            .map_err(|_| WalletError::RecoveryGuarded)?
            != action.client
        {
            return Err(WalletError::RecoveryGuarded);
        }
        action.destination.validate()?;
        let mut response = client
            .managed_call(
                TypedRuntimeCommand::DisclosureExport {
                    selector: action.preview.selector.clone(),
                    preview_digest: action.preview.preview_digest,
                },
                Some(authorization),
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if response.status != ResponseStatus::Observed || response.error_code.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let export = response
            .disclosure_export
            .take()
            .ok_or(WalletError::RecoveryGuarded)?;
        if !export.valid_for(&action.preview.selector, &action.preview.preview_digest) {
            return Err(WalletError::Artifact);
        }
        Ok((action, export))
    }
    pub(crate) fn export_selected_with_cli(
        authority: &crate::interactive_authority::InteractiveAuthority,
        session: &Session,
        client: &RuntimeClient,
        action: DisclosureAction,
        authorization: &WireAuthorization,
        cli: &crate::disclosure_cli::CompiledDisclosureCli,
        parent_deadline: std::time::Instant,
    ) -> Result<()> {
        let original = authority
            .approved_preview_deadline(session, &action.approval, authorization)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let deadline = original
            .min(parent_deadline)
            .min(std::time::Instant::now() + std::time::Duration::from_secs(10));
        if deadline <= std::time::Instant::now() {
            return Err(WalletError::RecoveryGuarded);
        }
        let (action, export) =
            Self::resolve_selected(authority, session, client, action, authorization)?;
        // Native revoke is ordered against this single bounded private publication.
        // The closure never calls back into the authority or runtime client.
        authority
            .publish_session(session, || {
                action
                    .destination
                    .validate()
                    .map_err(|_| WalletError::PersistenceUncertain)?;
                cli.publish(
                    &action.destination.path,
                    action.destination.parent_identity(),
                    export,
                    deadline,
                )
                .map_err(|_| WalletError::PersistenceUncertain)
            })
            .map_err(|_| WalletError::PersistenceUncertain)?
    }
    pub(crate) fn is_native_payout(&self) -> bool {
        self.preview.valid()
            && matches!(
                self.preview.selector,
                crate::pndr_disclosure::DisclosureSelector::Incoming {
                    output_index: 0,
                    include_change: false,
                    ..
                }
            )
            && matches!(
                self.preview.origin,
                cec_disclosure::ReceiptOrigin::SwapClaim
                    | cec_disclosure::ReceiptOrigin::SwapRefund
            )
            && self.preview.asset_id == cec_nam::note::NATIVE
    }
}
impl NativeWallet {
    pub fn disclosure_preview(
        &self,
        session: &Session,
        client: &RuntimeClient,
        selector: crate::pndr_disclosure::DisclosureSelector,
        destination: &Path,
    ) -> Result<DisclosureAction> {
        self.selected(session)?;
        DisclosureAction::preview_selected(&self.authority, session, client, selector, destination)
    }
    pub fn disclosure_display(
        &self,
        session: &Session,
        action: &DisclosureAction,
    ) -> Result<crate::pndr_disclosure::DisclosurePreview> {
        DisclosureAction::display_selected(&self.authority, session, action)
    }
    pub fn disclosure_destination(
        &self,
        session: &Session,
        action: &DisclosureAction,
    ) -> Result<PathBuf> {
        DisclosureAction::destination_selected(&self.authority, session, action)
    }
    pub fn disclosure_export(
        &self,
        session: &Session,
        client: &RuntimeClient,
        action: DisclosureAction,
        authorization: &WireAuthorization,
    ) -> Result<()> {
        self.selected(session)?;
        let (action, export) = DisclosureAction::resolve_selected(
            &self.authority,
            session,
            client,
            action,
            authorization,
        )?;
        self.authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        action.destination.validate()?;
        client
            .write_native_disclosure(&action.destination.path, &export.record)
            .map_err(|_| WalletError::Permissions)
    }
    /// Publish through the pinned compiled CLI after the same exact native
    /// preview, fresh factor approval and one-use managed export as local custody.
    #[allow(clippy::too_many_arguments)]
    pub fn disclosure_export_with_cli(
        &self,
        session: &Session,
        client: &RuntimeClient,
        action: DisclosureAction,
        authorization: &WireAuthorization,
        cli: &crate::disclosure_cli::CompiledDisclosureCli,
        parent_deadline: std::time::Instant,
    ) -> Result<()> {
        self.selected(session)?;
        DisclosureAction::export_selected_with_cli(
            &self.authority,
            session,
            client,
            action,
            authorization,
            cli,
            parent_deadline,
        )
    }
    pub fn control_preview(
        &self,
        session: &Session,
        client: &RuntimeClient,
        request: crate::pndr_control::ControlRequest,
        destination: &Path,
    ) -> Result<ControlAction> {
        self.selected(session)?;
        let destination = super::views::CapturedDestination::capture(destination)?;
        let client_id = client
            .managed_identity()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let mut response = client
            .managed_call(
                TypedRuntimeCommand::ControlPreview {
                    request: request.clone(),
                },
                None,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if response.status != ResponseStatus::Observed || response.error_code.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let preview = response
            .control_preview
            .take()
            .ok_or(WalletError::RecoveryGuarded)?;
        if !preview.valid_for(&request) {
            return Err(WalletError::Artifact);
        }
        let token = super::views::view_id()?;
        let approval = self
            .authority
            .preview_runtime(
                session,
                &TypedRuntimeCommand::ControlStart {
                    request,
                    preview_digest: preview.preview_digest,
                    token,
                },
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || ControlAction {
                session: session.clone(),
                approval,
                preview,
                token,
                client: client_id,
                destination,
            })
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub fn control_display(
        &self,
        session: &Session,
        action: &ControlAction,
    ) -> Result<crate::pndr_control::ControlPreview> {
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || action.preview.clone())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub fn control_destination(
        &self,
        session: &Session,
        action: &ControlAction,
    ) -> Result<PathBuf> {
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || action.destination.path.clone())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub fn control_export(
        &self,
        session: &Session,
        client: &RuntimeClient,
        action: ControlAction,
        authorization: &WireAuthorization,
    ) -> Result<()> {
        self.selected(session)?;
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .check_preview_authorization(session, &action.approval, authorization)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if client
            .managed_identity()
            .map_err(|_| WalletError::RecoveryGuarded)?
            != action.client
        {
            return Err(WalletError::RecoveryGuarded);
        }
        action.destination.validate()?;
        let attachment = client
            .collect_control_authorized(
                action.preview.request,
                action.preview.preview_digest,
                action.token,
                authorization,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        action.destination.validate()?;
        client
            .write_native_control(&action.destination.path, &attachment)
            .map_err(|_| WalletError::Permissions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_disclosure::snapshot::{Bundle, Coverage, Manifest, Mode, Role, Row};
    #[derive(Default)]
    struct SinkState {
        reveal: Option<(Id, Zeroizing<Vec<u8>>)>,
        clipboard: Option<(Id, Zeroizing<Vec<u8>>)>,
        calls: usize,
    }
    #[derive(Default)]
    struct Sink(Mutex<SinkState>);
    impl NativeSecretSink for Sink {
        fn reveal(&self, operation: Id, key: &[u8]) -> std::result::Result<(), ()> {
            let mut s = self.0.lock().unwrap();
            s.calls += 1;
            s.reveal = Some((operation, Zeroizing::new(key.to_vec())));
            Ok(())
        }
        fn copy(&self, operation: Id, key: &[u8]) -> std::result::Result<(), ()> {
            let mut s = self.0.lock().unwrap();
            s.calls += 1;
            s.clipboard = Some((operation, Zeroizing::new(key.to_vec())));
            Ok(())
        }
        fn close_reveal(&self, operation: Id) {
            let mut s = self.0.lock().unwrap();
            if s.reveal.as_ref().is_some_and(|v| v.0 == operation) {
                s.reveal = None
            }
        }
        fn clear_copy_if_current(&self, operation: Id) {
            let mut s = self.0.lock().unwrap();
            if s.clipboard.as_ref().is_some_and(|v| v.0 == operation) {
                s.clipboard = None
            }
        }
    }
    // Canonical syntax fixture solely for independent-key output controls. It
    // makes no claim of verified receipt/history or a financial admission.
    fn bundle() -> Zeroizing<Vec<u8>> {
        let nam = cec_nam::operation::Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let field = |n: u8| {
            let mut b = [0; 32];
            b[0] = n;
            cec_nam::note::FieldBytes::new(b).unwrap()
        };
        Bundle::new(
            Manifest {
                mode: Mode::ReceiptOnly,
                coverage: Coverage::SelectedRecords,
                context: cec_core::wire::Context {
                    network: [5; 32],
                    config: [6; 32],
                    profile: [7; 32],
                },
                nam_context: nam.clone(),
                engine_genesis_sha256: [8; 32],
                cut_height: 1,
                cut_state_hash: [9; 32],
                anchor_height: 2,
                anchor_block_hash: [10; 32],
                creation_start: 1,
                creation_end: 1,
                assets: vec![[0; 32]],
                control_profile: None,
                rows: vec![Row {
                    disclosure: cec_disclosure::SelectedOutputDisclosureV1 {
                        context: nam,
                        transaction: [11; 32],
                        output_index: 0,
                        opening: cec_nam::note::Opening {
                            asset: [0; 32],
                            amount: 7,
                            owner: field(11),
                            rho: field(31),
                        },
                    },
                    role: Role::IncomingOutput,
                }],
            },
            vec![],
        )
        .unwrap()
        .encode()
        .unwrap()
    }
    fn action(
        authority: &InteractiveAuthority,
        session: &Session,
        key: &SnapshotKey,
        mode: AuditOutputMode,
        sink: Arc<dyn NativeSecretSink>,
    ) -> AuditOutputAction {
        let key_id = [12; 32];
        let operation = super::super::views::view_id().unwrap();
        let binding = output_binding(key, key_id, operation, mode);
        let kind = match mode {
            AuditOutputMode::Reveal => LocalAction::AuditReveal,
            AuditOutputMode::Copy => LocalAction::AuditCopy,
        };
        let approval = authority.preview_local(session, kind, &binding).unwrap();
        AuditOutputAction {
            session: session.clone(),
            approval,
            key: key_id,
            operation,
            mode,
            sink,
            binding,
        }
    }
    #[test]
    fn independent_audit_key_native_sink_revokes_without_clearing_new_clipboard() {
        let authority = InteractiveAuthority::new([1; 32], true, [2; 32]).unwrap();
        let stamp = authority.authentication_stamp().unwrap();
        let session = authority.open_session_if(&stamp).unwrap();
        let bytes = bundle();
        let encrypted = cec_disclosure::grant::encrypt_snapshot(&bytes).unwrap();
        let key = SnapshotKey {
            session: session.clone(),
            manifest: [3; 32],
            ciphertext: Sha256::digest(&encrypted.ciphertext).into(),
            destination: PathBuf::from("/native/exact.cec"),
            key: encrypted.audit_key,
        };
        let mut registry = OutputRegistry::default();
        registry.register(&authority).unwrap();
        let sink = Arc::new(Sink::default());
        let reveal = action(
            &authority,
            &session,
            &key,
            AuditOutputMode::Reveal,
            sink.clone(),
        );
        let reveal_grant = authority
            .approve_sensitive_authenticated(&session, &reveal.approval)
            .unwrap();
        deliver_audit_output(&authority, &session, &key, &registry, reveal, &reveal_grant).unwrap();
        {
            let s = sink.0.lock().unwrap();
            let raw = &s.reveal.as_ref().unwrap().1;
            assert_eq!(
                cec_disclosure::grant::decrypt_snapshot(&encrypted.ciphertext, raw)
                    .unwrap()
                    .as_slice(),
                bytes.as_slice()
            );
        }
        let copy = action(
            &authority,
            &session,
            &key,
            AuditOutputMode::Copy,
            sink.clone(),
        );
        let copy_grant = authority
            .approve_sensitive_authenticated(&session, &copy.approval)
            .unwrap();
        deliver_audit_output(&authority, &session, &key, &registry, copy, &copy_grant).unwrap();
        let late = action(
            &authority,
            &session,
            &key,
            AuditOutputMode::Copy,
            sink.clone(),
        );
        let late_grant = authority
            .approve_sensitive_authenticated(&session, &late.approval)
            .unwrap();
        // A different application becomes clipboard owner before wallet Lock.
        sink.0.lock().unwrap().clipboard = Some(([99; 32], Zeroizing::new(b"unrelated".to_vec())));
        authority.revoke();
        assert!(
            deliver_audit_output(&authority, &session, &key, &registry, late, &late_grant).is_err()
        );
        let state = sink.0.lock().unwrap();
        assert!(state.reveal.is_none());
        assert_eq!(state.clipboard.as_ref().unwrap().1.as_slice(), b"unrelated");
        assert_eq!(state.calls, 2);
    }
    #[test]
    fn audit_output_exact_mode_single_use_and_unprotected_consent() {
        let authority = InteractiveAuthority::new([1; 32], false, [2; 32]).unwrap();
        let stamp = authority.authentication_stamp().unwrap();
        let session = authority.open_session_if(&stamp).unwrap();
        let encrypted = cec_disclosure::grant::encrypt_snapshot(&bundle()).unwrap();
        let key = SnapshotKey {
            session: session.clone(),
            manifest: [3; 32],
            ciphertext: Sha256::digest(&encrypted.ciphertext).into(),
            destination: PathBuf::from("/native/exact.cec"),
            key: encrypted.audit_key,
        };
        let mut registry = OutputRegistry::default();
        registry.register(&authority).unwrap();
        let sink = Arc::new(Sink::default());
        let mut altered = action(
            &authority,
            &session,
            &key,
            AuditOutputMode::Reveal,
            sink.clone(),
        );
        let grant = authority
            .approve_sensitive_confirmed(&session, &altered.approval)
            .unwrap();
        altered.mode = AuditOutputMode::Copy;
        assert!(
            deliver_audit_output(&authority, &session, &key, &registry, altered, &grant).is_err()
        );
        assert_eq!(sink.0.lock().unwrap().calls, 0);
        let exact = action(
            &authority,
            &session,
            &key,
            AuditOutputMode::Copy,
            sink.clone(),
        );
        let grant = authority
            .approve_sensitive_confirmed(&session, &exact.approval)
            .unwrap();
        // Retain only test-side duplicated callback metadata to prove replay
        // refusal; production opaque actions have no Clone implementation.
        let replay = AuditOutputAction {
            session: exact.session.clone(),
            approval: exact.approval.clone(),
            key: exact.key,
            operation: exact.operation,
            mode: exact.mode,
            sink: exact.sink.clone(),
            binding: exact.binding,
        };
        deliver_audit_output(&authority, &session, &key, &registry, exact, &grant).unwrap();
        assert!(
            deliver_audit_output(&authority, &session, &key, &registry, replay, &grant).is_err()
        );
        // Native host dismissal frees the bounded output registry without
        // requiring a wallet Lock or imposing a lifetime limit on this session.
        registry.conceal();
        for _ in 0..MAX_OUTPUTS + 1 {
            let next = action(
                &authority,
                &session,
                &key,
                AuditOutputMode::Copy,
                sink.clone(),
            );
            let next_grant = authority
                .approve_sensitive_confirmed(&session, &next.approval)
                .unwrap();
            deliver_audit_output(&authority, &session, &key, &registry, next, &next_grant).unwrap();
            authority
                .publish_session(&session, || registry.conceal())
                .unwrap();
            assert!(registry.active.lock().unwrap().is_empty());
            assert!(authority.check_session(&session).is_ok());
        }
        authority.revoke();
        assert!(sink.0.lock().unwrap().clipboard.is_none());
    }
}
