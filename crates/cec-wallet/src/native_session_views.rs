//! Selected private consumers. Raw Observer and annotation custody never leave
//! the coordinator; every call and final projection checks native interaction.
use super::*;
use crate::{pndr_owner_runtime::ServiceSettings, protected_setup::SelectedAnnotations};
use cec_disclosure::{
    account_observer::{Histories, Observer},
    account_reader::PinnedReader,
    account_view::{self as portable, ImportExpectations, PinnedHelpers},
};
use std::{
    collections::BTreeMap,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    time::Instant,
};
use zeroize::Zeroizing;

const MAX_VIEWS: usize = 16;

#[derive(Default)]
pub(crate) struct NativeViews {
    observers: BTreeMap<Id, (Session, Observer)>,
    annotations: BTreeMap<Id, (Session, SelectedAnnotations)>,
    pub(super) snapshot_keys: BTreeMap<Id, super::secret_output::SnapshotKey>,
    pub(super) outputs: super::secret_output::OutputRegistry,
}
/// Opaque selected consumer reference, never a raw cache or key capability.
pub struct ObserverHandle(Id);
pub struct AnnotationHandle(Id);
/// Captures native-selected recipient, full content and exact owned destination.
/// No Debug/serde/Clone implementation and no caller-controlled setters.
pub struct AccountViewAction {
    session: Session,
    approval: ActionPreview,
    content: portable::Preview,
    recipient: portable::Recipient,
    destination: CapturedDestination,
    source: Id,
    binding: Id,
}
impl AccountViewAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
/// Bounded private projection, delivered only while the selected session lives.
pub struct ObserverSummary {
    pub package_digest: Id,
    pub latest_anchor: u64,
    pub verified_notes: usize,
    pub objects: usize,
    pub incomplete_scopes: usize,
}
pub(super) fn view_id() -> Result<Id> {
    use rand_core::RngCore;
    let mut id = [0; 32];
    rand_core::OsRng
        .try_fill_bytes(&mut id)
        .map_err(|_| WalletError::Crypto)?;
    Ok(id)
}
fn action_binding(
    content: &portable::Preview,
    destination: &CapturedDestination,
    source: Id,
) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-S02-SELECTED-VIEW-v1");
    h.update(source);
    h.update(content.owner);
    h.update(content.context.network);
    h.update(content.context.configuration);
    h.update(content.context.profile);
    h.update(content.context.genesis);
    h.update(content.content_digest);
    h.update(content.recipient_commitment);
    h.update((destination.path.as_os_str().as_bytes().len() as u64).to_le_bytes());
    h.update(destination.path.as_os_str().as_bytes());
    h.update(destination.device.to_le_bytes());
    h.update(destination.inode.to_le_bytes());
    h.finalize().into()
}
pub(super) fn source_binding(
    request: &setup::CreateWallet,
    env: &setup::SetupEnvironment<'_>,
    history: &Path,
    generation: u64,
    authenticated_owner: Id,
) -> Result<Id> {
    let mut h = Sha256::new();
    h.update(setup::protected_request_bytes_for_owner(
        request,
        env,
        authenticated_owner,
    )?);
    h.update(generation.to_le_bytes());
    h.update(history.as_os_str().as_bytes());
    Ok(h.finalize().into())
}
pub(super) struct CapturedDestination {
    pub(super) path: PathBuf,
    device: u64,
    inode: u64,
}
impl CapturedDestination {
    pub(super) fn parent_identity(&self) -> (u64, u64) {
        (self.device, self.inode)
    }
    pub(super) fn capture(path: &Path) -> Result<Self> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(WalletError::Permissions);
        }
        let parent = path.parent().ok_or(WalletError::Permissions)?;
        if std::fs::canonicalize(parent).map_err(|_| WalletError::Permissions)? != parent {
            return Err(WalletError::Permissions);
        }
        let metadata = std::fs::symlink_metadata(parent).map_err(|_| WalletError::Permissions)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
            || std::fs::symlink_metadata(path).is_ok()
        {
            return Err(WalletError::Permissions);
        }
        Ok(Self {
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
    pub(super) fn validate(&self) -> Result<()> {
        let current = Self::capture(&self.path)?;
        if current.device != self.device || current.inode != self.inode {
            return Err(WalletError::Permissions);
        }
        Ok(())
    }
}

impl NativeViews {
    pub(crate) fn clear(&mut self) {
        self.outputs.conceal();
        self.observers.clear();
        self.annotations.clear();
        self.snapshot_keys.clear();
    }
}
impl NativeWallet {
    #[allow(clippy::too_many_arguments)]
    pub fn account_view_preview(
        &self,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history_trust: &Path,
        recipient: &portable::Recipient,
        helpers: &PinnedHelpers,
        destination: &Path,
    ) -> Result<AccountViewAction> {
        let destination = CapturedDestination::capture(destination)?;
        let content = self.selected(session)?.account_view_preview(
            request,
            env,
            settings,
            history_trust,
            recipient,
            helpers,
        )?;
        let source = source_binding(
            request,
            env,
            history_trust,
            self.configuration_generation,
            self.selected(session)?.public_owner()?,
        )?;
        let binding = action_binding(&content, &destination, source);
        let approval = self
            .authority
            .preview_local(session, LocalAction::AccountViewExport, &binding)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || AccountViewAction {
                session: session.clone(),
                approval,
                content,
                recipient: recipient.clone(),
                destination,
                source,
                binding,
            })
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub fn account_view_display(
        &self,
        session: &Session,
        action: &AccountViewAction,
    ) -> Result<portable::Preview> {
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || action.content.clone())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    /// The host renders this captured native path with the content inventory
    /// before exact confirmation, rather than trusting its own stale selection.
    pub fn account_view_destination(
        &self,
        session: &Session,
        action: &AccountViewAction,
    ) -> Result<PathBuf> {
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .publish_session(session, || action.destination.path.clone())
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn account_view_export(
        &self,
        session: &Session,
        action: AccountViewAction,
        authorization: &WireAuthorization,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history_trust: &Path,
        helpers: &PinnedHelpers,
    ) -> Result<()> {
        self.authority
            .check_session(&action.session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let selected = self.selected(session)?;
        if source_binding(
            request,
            env,
            history_trust,
            self.configuration_generation,
            selected.public_owner()?,
        )? != action.source
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Reprojection authenticates all actual source bytes; a changed recipient,
        // source or inventory cannot reuse a previous sensitive approval.
        let current = selected.account_view_preview(
            request,
            env,
            settings,
            history_trust,
            &action.recipient,
            helpers,
        )?;
        if current != action.content
            || action_binding(&current, &action.destination, action.source) != action.binding
        {
            return Err(WalletError::RecoveryGuarded);
        }
        action.destination.validate()?;
        self.authority
            .consume_local(
                authorization,
                LocalAction::AccountViewExport,
                &action.binding,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        // Admission won the revoke race. Only this captured encrypted destination
        // may finish; it grants no new output or recipient after a subsequent lock.
        selected.account_view_export(
            request,
            env,
            settings,
            history_trust,
            &action.recipient,
            &action.content,
            helpers,
            &action.destination.path,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn observer_create(
        &mut self,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        path: &Path,
        ciphertext: &[u8],
        recipient: &portable::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
    ) -> Result<ObserverHandle> {
        if self.views.observers.len() >= MAX_VIEWS {
            return Err(WalletError::RecoveryGuarded);
        }
        let observer = self
            .selected(session)?
            .observer_create(request, env, path, ciphertext, recipient, expected, helpers)?;
        let id = view_id()?;
        self.authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.views.observers.insert(id, (session.clone(), observer));
        Ok(ObserverHandle(id))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn observer_reopen(
        &mut self,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        path: &Path,
        recipient: &portable::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
        reader: &PinnedReader,
        histories: &Histories,
        deadline: Instant,
    ) -> Result<ObserverHandle> {
        if self.views.observers.len() >= MAX_VIEWS {
            return Err(WalletError::RecoveryGuarded);
        }
        let observer = self.selected(session)?.observer_reopen(
            request, env, path, recipient, expected, helpers, reader, histories, deadline,
        )?;
        self.authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let id = view_id()?;
        self.views.observers.insert(id, (session.clone(), observer));
        Ok(ObserverHandle(id))
    }
    /// Release this selected cache capability; retain its encrypted evidence.
    pub fn observer_close(&mut self, session: &Session, handle: ObserverHandle) -> Result<()> {
        self.selected(session)?;
        let (original, _) = self
            .views
            .observers
            .get(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(original)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.views.observers.remove(&handle.0);
        Ok(())
    }
    /// Release this selected annotation capability without deleting its data.
    pub fn annotations_close(&mut self, session: &Session, handle: AnnotationHandle) -> Result<()> {
        self.selected(session)?;
        let (original, _) = self
            .views
            .annotations
            .get(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(original)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.views.annotations.remove(&handle.0);
        Ok(())
    }
    pub fn observer_summary(
        &self,
        session: &Session,
        handle: &ObserverHandle,
    ) -> Result<ObserverSummary> {
        self.selected(session)?;
        let (original, observer) = self
            .views
            .observers
            .get(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(original)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let summary = ObserverSummary {
            package_digest: observer
                .package_digest()
                .map_err(|_| WalletError::RecoveryGuarded)?,
            latest_anchor: observer
                .latest_anchor()
                .map_err(|_| WalletError::RecoveryGuarded)?,
            verified_notes: observer
                .notes()
                .map_err(|_| WalletError::RecoveryGuarded)?
                .count(),
            objects: observer
                .objects()
                .map_err(|_| WalletError::RecoveryGuarded)?
                .len(),
            incomplete_scopes: observer
                .incomplete_scopes()
                .map_err(|_| WalletError::RecoveryGuarded)?
                .len(),
        };
        self.authority
            .publish_session(session, || summary)
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    /// Performs one finite selected provider read; signed scope bytes and
    /// decryption capability remain inside this coordinator.
    #[allow(clippy::too_many_arguments)]
    pub fn observer_poll(
        &mut self,
        session: &Session,
        handle: &ObserverHandle,
        endpoints: Vec<cec_disclosure::account_reader::Endpoint>,
        limits: cec_disclosure::account_reader::Limits,
        anchor: u64,
        recipient: &portable::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
        reader: &PinnedReader,
        histories: &Histories,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        deadline: Instant,
    ) -> Result<ObserverSummary> {
        self.selected(session)?;
        let (original, observer) = self
            .views
            .observers
            .get_mut(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(original)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let request = observer
            .request(endpoints, limits)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let (evidence, _) = reader
            .poll(&request, deadline)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        observer
            .accept_poll(
                &request, &evidence, anchor, recipient, expected, helpers, reader, histories,
                genesis, deadline,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.observer_summary(session, handle)
    }
    pub fn annotations_open(
        &mut self,
        session: &Session,
        current: &mut crate::CurrentWallet,
        data: &Path,
        keys: &Path,
        create: bool,
    ) -> Result<AnnotationHandle> {
        if self.views.annotations.len() >= MAX_VIEWS {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = self.selected(session)?;
        let annotation = if create {
            selected.annotations_create(current, data, keys)?
        } else {
            selected.annotations_open(current, data, keys)?
        };
        self.authority
            .check_session(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let id = view_id()?;
        self.views
            .annotations
            .insert(id, (session.clone(), annotation));
        Ok(AnnotationHandle(id))
    }
    pub fn annotation_read(
        &mut self,
        session: &Session,
        handle: &AnnotationHandle,
        current: &mut crate::CurrentWallet,
        id: Id,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.selected(session)?;
        let (original, annotations) = self
            .views
            .annotations
            .get_mut(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(original)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let selected = self.selected.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let value = annotations.read(selected, current, id)?;
        self.authority
            .publish_session(session, || value)
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub fn annotation_write_preview(
        &self,
        session: &Session,
        handle: &AnnotationHandle,
        id: Id,
        command: Id,
        text: &[u8],
    ) -> Result<ActionPreview> {
        self.selected(session)?;
        let (original, _) = self
            .views
            .annotations
            .get(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(original)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if text.len() > 4096 {
            return Err(WalletError::Request);
        }
        let binding = annotation_binding(handle, id, command, text);
        self.authority
            .preview_local(session, LocalAction::AnnotationWrite, &binding)
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub fn annotation_write(
        &mut self,
        session: &Session,
        handle: &AnnotationHandle,
        current: &mut crate::CurrentWallet,
        id: Id,
        command: Id,
        text: &[u8],
        authorization: &WireAuthorization,
    ) -> Result<()> {
        self.selected(session)?;
        let (original, annotations) = self
            .views
            .annotations
            .get_mut(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(original)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.authority
            .consume_local(
                authorization,
                LocalAction::AnnotationWrite,
                &annotation_binding(handle, id, command, text),
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        annotations.annotate(
            self.selected.as_ref().ok_or(WalletError::RecoveryGuarded)?,
            current,
            id,
            command,
            text,
        )
    }
    pub fn annotation_remove_preview(
        &mut self,
        session: &Session,
        handle: &AnnotationHandle,
        current: &mut crate::CurrentWallet,
        id: Id,
    ) -> Result<ActionPreview> {
        self.selected(session)?;
        let (original, annotations) = self
            .views
            .annotations
            .get_mut(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(original)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let value = annotations.read(
            self.selected.as_ref().ok_or(WalletError::RecoveryGuarded)?,
            current,
            id,
        )?;
        self.authority
            .preview_local(
                session,
                LocalAction::AnnotationWrite,
                &annotation_removal_binding(handle, id, &value),
            )
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub fn annotation_remove(
        &mut self,
        session: &Session,
        handle: &AnnotationHandle,
        current: &mut crate::CurrentWallet,
        id: Id,
        authorization: &WireAuthorization,
    ) -> Result<bool> {
        self.selected(session)?;
        let (original, annotations) = self
            .views
            .annotations
            .get_mut(&handle.0)
            .ok_or(WalletError::RecoveryGuarded)?;
        self.authority
            .check_session(original)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let value = annotations.read(
            self.selected.as_ref().ok_or(WalletError::RecoveryGuarded)?,
            current,
            id,
        )?;
        self.authority
            .consume_local(
                authorization,
                LocalAction::AnnotationWrite,
                &annotation_removal_binding(handle, id, &value),
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let removed = annotations.remove(
            self.selected.as_ref().ok_or(WalletError::RecoveryGuarded)?,
            current,
            id,
        )?;
        self.authority
            .publish_session(session, || removed)
            .map_err(|_| WalletError::RecoveryGuarded)
    }
}
fn annotation_binding(handle: &AnnotationHandle, id: Id, command: Id, text: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-S02-ANNOTATION-v1");
    h.update(handle.0);
    h.update(id);
    h.update(command);
    h.update(text);
    h.finalize().into()
}

fn annotation_removal_binding(
    handle: &AnnotationHandle,
    id: Id,
    value: &Option<Zeroizing<Vec<u8>>>,
) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-S02-ANNOTATION-REMOVE-v1");
    h.update(handle.0);
    h.update(id);
    h.update([u8::from(value.is_some())]);
    if let Some(text) = value {
        h.update(text.as_slice())
    }
    h.finalize().into()
}

/// The fresh S02 integration shares its real selected account and services with
/// this focused view check; no second fixture or monetary run is created.
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
pub(crate) fn verify_native_selected_views(
    coordinator: &mut NativeWallet,
    session: &Session,
    credential: crate::protected_setup::Credential<'_>,
    request: &setup::CreateWallet,
    env: &setup::SetupEnvironment<'_>,
    fixture: &crate::wallet_w04_w05_s01b_native::NativeFixture,
    deadline: Instant,
) {
    use std::fs;
    let digest = |name: &str| {
        hex::decode(&fixture.roles[name].sha256_hex)
            .unwrap()
            .try_into()
            .unwrap()
    };
    let helpers = portable::PinnedHelpers::pin(
        &fixture.roles["view_crypto"].path,
        digest("view_crypto"),
        &fixture.roles["view_scopes"].path,
        digest("view_scopes"),
    )
    .unwrap()
    .with_deadline(deadline);
    let reader =
        PinnedReader::pin(&fixture.roles["view_reader"].path, digest("view_reader")).unwrap();
    let settings = fixture.settings(coordinator.selected(session).unwrap());
    let recipient = portable::Identity::generate();
    let destination = request.directory.join("saved/s02-account-view.cecav");
    let action = coordinator
        .account_view_preview(
            session,
            request,
            env,
            &settings,
            &fixture.history_trust,
            &recipient.to_public(),
            &helpers,
            &destination,
        )
        .unwrap();
    let display = coordinator.account_view_display(session, &action).unwrap();
    assert_eq!(display.deliveries.len(), 2);
    assert_eq!(display.scopes.len(), 4);
    let grant = coordinator
        .authorize_sensitive(
            session,
            action.authorization_preview(),
            borrow_credential(&credential),
        )
        .unwrap();
    coordinator
        .account_view_export(
            session,
            action,
            &grant,
            request,
            env,
            &settings,
            &fixture.history_trust,
            &helpers,
        )
        .unwrap();
    let ciphertext = fs::read(&destination).unwrap();
    let expected = ImportExpectations {
        owner: display.owner,
        context: display.context,
        content_digest: display.content_digest,
    };
    let imported = portable::import(&ciphertext, &recipient, &expected, &helpers).unwrap();
    assert_eq!(imported.owner(), expected.owner);
    assert_eq!(imported.content_digest(), expected.content_digest);
    // Exercise the supported native saved-recovery export on this same fresh
    // account. The selected implementation re-seals and semantically verifies
    // the new kit/card; it neither changes nor replaces the saved originals.
    let original_kit = request.directory.join("saved/original-kit.cec");
    let original_card = request.directory.join("saved/original-card.cec");
    let original_hashes = (
        Sha256::digest(fs::read(&original_kit).unwrap()),
        Sha256::digest(fs::read(&original_card).unwrap()),
    );
    let exported_kit = request.directory.join("saved/s02-exported-kit.cec");
    let exported_card = request.directory.join("saved/s02-exported-card.cec");
    let recovery_action = coordinator
        .recovery_export_preview(session, &exported_kit, &exported_card)
        .unwrap();
    assert_eq!(
        coordinator
            .recovery_export_destinations(session, &recovery_action)
            .unwrap(),
        (exported_kit.clone(), exported_card.clone())
    );
    let recovery_grant = coordinator
        .authorize_sensitive(session, recovery_action.authorization_preview(), credential)
        .unwrap();
    coordinator
        .export_recovery(session, recovery_action, &recovery_grant)
        .unwrap();
    assert!(fs::metadata(&exported_kit).unwrap().len() > 0);
    assert!(fs::metadata(&exported_card).unwrap().len() > 0);
    assert_eq!(
        original_hashes,
        (
            Sha256::digest(fs::read(&original_kit).unwrap()),
            Sha256::digest(fs::read(&original_card).unwrap())
        )
    );
    let replay_kit = request.directory.join("saved/s02-refused-replay-kit.cec");
    let replay_card = request.directory.join("saved/s02-refused-replay-card.cec");
    let replay_action = coordinator
        .recovery_export_preview(session, &replay_kit, &replay_card)
        .unwrap();
    assert!(
        coordinator
            .export_recovery(session, replay_action, &recovery_grant)
            .is_err()
    );
    assert!(!replay_kit.exists() && !replay_card.exists());
    assert!(coordinator.authority.check_session(session).is_ok());
    let cache = request.directory.join("s02-observation-cache");
    let handle = coordinator
        .observer_create(
            session,
            request,
            env,
            &cache,
            &ciphertext,
            &recipient,
            &expected,
            &helpers,
        )
        .unwrap();
    assert_eq!(
        coordinator
            .observer_summary(session, &handle)
            .unwrap()
            .package_digest,
        expected.content_digest
    );
    // Drop only the open cache capability, not its retained encrypted state.
    coordinator.observer_close(session, handle).unwrap();
    let reopened = coordinator
        .observer_reopen(
            session,
            request,
            env,
            &cache,
            &recipient,
            &expected,
            &helpers,
            &reader,
            &Histories::new(),
            deadline,
        )
        .unwrap();
    assert_eq!(
        coordinator
            .observer_summary(session, &reopened)
            .unwrap()
            .latest_anchor,
        0
    );
    coordinator.observer_close(session, reopened).unwrap();
    // Genuine encrypted private cache corruption is preserved, never passed to
    // the public history repair route or silently recreated with a fresh key.
    let target = cache.join("observation.enc");
    let mut damaged = fs::read(&target).unwrap();
    let last = damaged.len() - 1;
    damaged[last] ^= 0x40;
    fs::write(&target, &damaged).unwrap();
    assert!(
        coordinator
            .observer_reopen(
                session,
                request,
                env,
                &cache,
                &recipient,
                &expected,
                &helpers,
                &reader,
                &Histories::new(),
                deadline
            )
            .is_err()
    );
    assert_eq!(fs::read(&target).unwrap(), damaged);
}
