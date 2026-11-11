//! Opaque trusted Rust host composition for the existing development shared
//! writer coordinator. These capabilities and operational configuration stay
//! native-owned; enrollment does not itself admit a financial writer.
use super::{shared_writer, *};
use crate::{
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::ProtectedRuntimeCustody,
    protected_setup::{PendingSharedOwner, SharedOwner},
    selected_spending::SelectedSpendingExpected,
    wallet_recovery_package::OfflineChecker,
};
use cec_core::pndr_publication::Pair;
use ed25519_dalek::SigningKey;
use std::sync::Mutex;

/// Authenticated local custody for one selected spending identity. No private
/// record key or factor material is exposed by this handle.
#[derive(Clone)]
pub struct SharedWriterEndpoint(shared_writer::Endpoint);

/// Exact pairing of the original and imported custody plus independently chosen
/// coordinator verification key. Each side separately approves enrollment.
#[derive(Clone)]
pub struct SharedWriterRelationship(shared_writer::Relationship);

impl SharedWriterRelationship {
    pub fn pair(
        source: &SharedWriterEndpoint,
        imported: &SharedWriterEndpoint,
        coordinator: Id,
    ) -> Result<Self> {
        shared_writer::Relationship::pair(&source.0, &imported.0, coordinator).map(Self)
    }

    /// Reopen the exact retained enrollment, without creating a new relationship.
    pub fn reopen(endpoint: &SharedWriterEndpoint) -> Result<Self> {
        shared_writer::Relationship::reopen(&endpoint.0).map(Self)
    }
}

/// Optional currently held local peer. The dispatch signer stays native-owned.
pub struct SharedWriterHolder(shared_writer::LocalHolder);

impl SharedWriterHolder {
    pub fn new(
        wallet: Arc<Mutex<(NativeWallet, Session)>>,
        endpoint: SharedWriterEndpoint,
        dispatch: SigningKey,
    ) -> Result<Self> {
        {
            let held = wallet.lock().map_err(refused)?;
            held.0.check_shared_endpoint(&held.1, &endpoint.0)?;
        }
        Ok(Self(shared_writer::LocalHolder::new(
            wallet, endpoint.0, dispatch,
        )))
    }
}

/// Checked preparation for one coordinator-selected operation and predecessor
/// generation. Only the existing coordinator can consume its private custody.
pub struct SharedWriterRestore {
    pending: PendingSharedOwner,
    request: OwnerRestoreRequest,
}

impl SharedWriterRestore {
    /// Reopen the original inactive import under its actual local credential.
    /// The existing preparation chooses its admitted operation destination.
    #[allow(clippy::too_many_arguments)]
    pub fn imported(
        custody: &ProtectedSetup,
        current: Credential<'_>,
        expected: &SelectedSpendingExpected,
        checker: &OfflineChecker,
        operation: Id,
        predecessor_generation: u64,
        mut request: OwnerRestoreRequest,
    ) -> Result<Self> {
        let pending = custody.prepare_shared_import(
            current,
            expected,
            checker,
            operation,
            predecessor_generation,
        )?;
        request.destination = pending.directory().to_owned();
        Ok(Self { pending, request })
    }

    /// Prepare return to the authenticated original selected owner. This is not
    /// an unrestricted owner constructor or a replacement recovery identity.
    pub fn original(
        wallet: &NativeWallet,
        session: &Session,
        mut request: OwnerRestoreRequest,
        card: &Path,
        operation: Id,
        predecessor_generation: u64,
    ) -> Result<Self> {
        let pending = wallet.selected(session)?.prepare_shared_return(
            &request,
            card,
            operation,
            predecessor_generation,
        )?;
        request.destination = pending.directory().to_owned();
        Ok(Self { pending, request })
    }
}

/// Borrowed native configuration capability, valid only while the coordinator
/// owns this admitted restored owner. No restore report or record key escapes.
pub struct SharedWriterRuntime<'a>(&'a SharedOwner);

impl SharedWriterRuntime<'_> {
    /// Supply independent worker/profile/transport/runtime settings. Replace only
    /// the owner-owned restored layout and encrypted-input pins, then enforce the
    /// existing readiness, exact development profile and service checks.
    pub fn configure(&self, mut config: OwnerRuntimeConfig) -> Result<OwnerRuntimeConfig> {
        let owner = self.0;
        let report = owner.report();
        let inputs = &report.original_inputs;
        config.owner_root = report.destination.clone();
        config.wallet_directory = report
            .indexed_wallet
            .parent()
            .ok_or(WalletError::RecoveryGuarded)?
            .to_owned();
        config.restored_indexed_directory = Some(report.indexed_wallet.clone());
        config.keyring_directory = report.keyring.clone();
        config.history_blocks = report.history_cache.clone();
        config.public_pages = report.public_pages.clone();
        config.open_mode = crate::pndr_owner_runtime::OpenMode::Published;
        config.services.original = owner.pin(&inputs.join("original"), 160)?;
        config.services.receive_enrollment = owner.pin(&inputs.join("enrollment"), 16384)?;
        config.services.recovery_backend = owner.pin(&inputs.join("software-backend"), 234)?;
        config.services.writer_context = owner.pin(&report.writer_context, 40)?;
        config.services.sender_key_cipher = owner.pin(&inputs.join("change-key-cipher"), 65536)?;
        config.services.discovery_original = owner.pin(&inputs.join("receive-discovery"), 4096)?;
        config.services.discovery_key_cipher =
            owner.pin(&inputs.join("receive-key-cipher"), 65536)?;
        owner.check_config(&config)?;
        Ok(config)
    }
}

/// Existing coordinator with opaque preparation/configuration callbacks. It
/// retains original operations, refusal, FENCE and uncertain-reply behavior.
pub struct SharedWriterCoordinator(shared_writer::Coordinator);

impl SharedWriterCoordinator {
    pub fn new(
        pair: Pair,
        socket: PathBuf,
        holder: Option<SharedWriterHolder>,
        mut prepare: impl FnMut(Id, u64) -> Result<SharedWriterRestore> + Send + 'static,
        mut configure: impl FnMut(&SharedWriterRuntime<'_>) -> Result<OwnerRuntimeConfig>
        + Send
        + 'static,
    ) -> Self {
        Self(shared_writer::Coordinator::new(
            pair,
            socket,
            holder.map(|holder| holder.0),
            move |operation, generation| {
                let prepared = prepare(operation, generation)?;
                Ok((prepared.pending, prepared.request))
            },
            move |owner| configure(&SharedWriterRuntime(owner)),
        ))
    }
}

impl NativeWallet {
    /// Capture the authenticated original selection without revealing its leaf.
    pub fn shared_writer_source(
        &self,
        session: &Session,
        current: Credential<'_>,
        request: &setup::CreateWallet,
        checker: &OfflineChecker,
    ) -> Result<SharedWriterEndpoint> {
        let selected = self.selected(session)?;
        let custody = ProtectedSetup::open(&self.directory, self.vault_id, current)?;
        if custody.generation() != self.configuration_generation {
            return Err(WalletError::JournalRollback);
        }
        let capture = custody.capture_selected_spending(request, checker)?;
        let endpoint = shared_writer::Endpoint::derived(selected, capture.authority())?;
        capture.recheck()?;
        self.authority
            .publish_session(session, || SharedWriterEndpoint(endpoint))
            .map_err(refused)
    }

    /// Bind a separately authenticated inactive spending import to this wallet's
    /// method-only session; a derived owner cannot substitute for the import.
    pub fn shared_writer_import(
        &self,
        session: &Session,
        custody: &ProtectedSetup,
        current: Credential<'_>,
        expected: &SelectedSpendingExpected,
        checker: &OfflineChecker,
    ) -> Result<SharedWriterEndpoint> {
        self.authority.check_session(session).map_err(refused)?;
        let endpoint = shared_writer::Endpoint::imported(
            custody.shared_import_binding(current, expected, checker)?,
        );
        self.check_shared_endpoint(session, &endpoint)?;
        self.authority
            .publish_session(session, || SharedWriterEndpoint(endpoint))
            .map_err(refused)
    }

    pub fn preview_shared_enrollment(
        &self,
        session: &Session,
        endpoint: &SharedWriterEndpoint,
        relationship: &SharedWriterRelationship,
    ) -> Result<ActionPreview> {
        self.preview_shared_writer_enrollment(session, &endpoint.0, &relationship.0)
    }

    /// Consumes the exact fresh sensitive enrollment grant, obtained through
    /// authorize_sensitive or explicit unprotected sensitive confirmation.
    pub fn enroll_shared_relationship(
        &self,
        session: &Session,
        endpoint: &SharedWriterEndpoint,
        relationship: &SharedWriterRelationship,
        approval: &WireAuthorization,
    ) -> Result<()> {
        self.enroll_shared_writer(session, &endpoint.0, &relationship.0, approval)
    }

    pub fn select_shared_writer(
        &mut self,
        session: &Session,
        endpoint: SharedWriterEndpoint,
        relationship: SharedWriterRelationship,
        coordinator: SharedWriterCoordinator,
    ) -> Result<()> {
        self.use_shared_writer(session, endpoint.0, relationship.0, coordinator.0)
    }

    /// Actual readiness remains the existing selected coordinator/owner path.
    /// Continue ordinary commands/client/lifecycle/close through NativeWallet.
    pub fn start_shared_writer(&mut self, session: &Session, deadline: Instant) -> Result<()> {
        self.start_shared(session, deadline)
    }
}
