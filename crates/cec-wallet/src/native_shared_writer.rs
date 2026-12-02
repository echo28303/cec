//! Native account readiness for an enrolled shared spending account.
use super::*;
use crate::{
    pndr_owner_restore::{self, OwnerRestoreRequest},
    pndr_owner_runtime::ProtectedRuntimeCustody,
    pndr_owner_services::PndrOwnerServices,
    private_authority_store as records,
    protected_records::SelectedRecordKey,
    protected_setup::{DeviceRestoreDecision, PendingSharedOwner, SharedOwner},
};
use cec_abci::pndr_publication::{Authority, Transport};
use cec_core::pndr_publication::{
    self, Committed, NativeBinding, Pair,
    device_fence::{DeviceFenceRequest, OPERATION, RECONCILE_OPERATION},
};
use cec_wallet_catalog::ImportedIdentity;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    sync::Mutex,
};

pub(crate) const INCOMPLETE: &str = "shared-account-handoff-incomplete";

/// Safe observation of the most recent native coordination attempt. This is a
/// hint at its observed cut, never a writable-owner capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedWriterStatus {
    Inactive,
    Current,
    Busy,
    AuthorityUnavailable,
    OriginalPending,
    Locked,
    Refused,
}
const RELATION_BYTES: usize = 4096;
const INTENT_BYTES: usize = 8 * 1024 * 1024;

fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}

fn start_stage<T>(name: &'static str, outcome: Result<T>) -> Result<T> {
    // Closed stage/error labels contain no private request, record, or factor.
    // Keep refusal diagnostics available to an ordinary native caller too.
    outcome.inspect_err(|error| {
        eprintln!("PNDR_SHARED_WRITER_REFUSED stage={name} class={error}");
    })
}

fn digest(domain: &[u8], fields: &[&[u8]]) -> Id {
    let mut h = Sha256::new();
    h.update(domain);
    for field in fields {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field);
    }
    h.finalize().into()
}

fn enrolled_dispatch_key(manifest: &serde_json::Value, endpoint_root: &Path) -> Result<Id> {
    let schema = manifest["schema_version"]
        .as_str()
        .ok_or(WalletError::RecoveryGuarded)?;
    if schema == cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA {
        require(endpoint_root == Path::new(cec_core::pndr_wallet_s08_binding::RUN_ROOT).join("p"))?;
        return cec_core::pndr_wallet_s08_binding::dispatch_key(&manifest["pndr_binding"])
            .map_err(refused);
    }
    let route = cec_core::pndr_wallet_w06_s09_binding::for_authorization(schema)
        .ok_or(WalletError::RecoveryGuarded)?;
    require(endpoint_root == Path::new(route.root).join("p"))?;
    cec_core::pndr_wallet_w06_s09_binding::verify_manifest(manifest).map_err(refused)?;
    cec_core::pndr_wallet_w06_s09_binding::dispatch_key(&manifest["pndr_binding"]).map_err(refused)
}

#[derive(Clone)]
pub(crate) struct Endpoint {
    custody: Id,
    identity: ImportedIdentity,
    material: Id,
    original: Id,
    association: Id,
    derived: bool,
    recovered: bool,
    root: PathBuf,
    records: SelectedRecordKey,
}

impl Endpoint {
    pub(crate) fn derived(
        selected: &SelectedOwner,
        capture: &crate::selected_spending::SelectedSpending,
    ) -> Result<Self> {
        let original = selected.expected_kit_account()?;
        let identity = capture.identity();
        require(
            identity.owner == original.owner
                && identity.network == original.network
                && identity.configuration == original.config
                && identity.profile == original.profile
                && identity.genesis == original.genesis
                && capture.association() == original.association
                && capture.restore_trust().original == selected.original()?.0,
        )?;
        Ok(Self {
            custody: selected.interaction_scope(),
            identity,
            material: capture.authority_digest(),
            original: Sha256::digest(capture.restore_trust().original).into(),
            association: original.association,
            derived: true,
            recovered: false,
            root: selected.directory().to_owned(),
            records: selected.records().clone(),
        })
    }

    pub(crate) fn imported(binding: crate::protected_setup::SharedImportBinding) -> Self {
        Self {
            custody: binding.commitment,
            identity: binding.identity,
            material: binding.material,
            original: Sha256::digest(binding.original).into(),
            association: binding.association,
            derived: false,
            recovered: false,
            root: binding.directory,
            records: binding.records,
        }
    }

    /// Only a genuinely checked recovered owner can issue this original-side
    /// endpoint. Its logical ancestry is unchanged; its local custody is new.
    pub(crate) fn recovered(
        binding: crate::protected_recovered_owner::SharedRecoveredBinding,
    ) -> Self {
        Self {
            custody: binding.commitment,
            identity: binding.identity,
            material: binding.material,
            original: Sha256::digest(binding.original).into(),
            association: binding.association,
            derived: true,
            recovered: true,
            root: binding.directory,
            records: binding.records,
        }
    }

    /// Recover static pair coordinates only from this genuinely recovered
    /// installation's protected adjunct. This creates no current-writer grant.
    pub(crate) fn receiver_pair(&self) -> Result<Pair> {
        require(
            self.recovered
                && self.derived
                && self.root == self.records.root()
                && crate::receiver_endpoint::selected(&self.root),
        )?;
        let evidence = crate::receiver_endpoint::reopen_custody(&self.records, self.original)?;
        evidence.verify()?;
        let (pair, _, _) = crate::pndr_send_protection::enrollment_context(evidence.enrollment()?)
            .map_err(refused)?;
        require(
            pair.original == evidence.expected.original
                && pair.capacity == pndr_publication::Capacity::DposI5LocalV1,
        )?;
        Ok(pair)
    }

    pub(crate) fn matches(&self, custody: Id, records: &SelectedRecordKey, root: &Path) -> bool {
        self.recovered
            && self.derived
            && self.custody == custody
            && self.records.vault_id() == records.vault_id()
            && self.root == root
    }

    fn directory(&self) -> Result<PathBuf> {
        let directory = self.root.join(format!(
            "shared-writer-{}",
            hex::encode(self.identity.digest())
        ));
        match fs::symlink_metadata(&directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::secret_store::create_private_dir(&directory)?;
                File::open(&self.root)
                    .and_then(|dir| dir.sync_all())
                    .map_err(refused)?;
            }
            Err(_) => return Err(WalletError::RecoveryGuarded),
            Ok(_) => crate::secret_store::private_dir(&directory)?,
        }
        Ok(directory)
    }

    fn read(&self, path: &Path, limit: usize) -> Result<Vec<u8>> {
        records::read_selected_protected(path, limit, &self.records)
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)
    }

    fn retain(&self, path: &Path, bytes: &[u8], limit: usize) -> Result<()> {
        records::accept_protected(path, bytes, limit, &self.records, |old| {
            if old.is_some_and(|old| old != bytes) {
                return Err(std::io::Error::other("SHARED_WRITER_CONFLICT"));
            }
            Ok(())
        })
        .map_err(refused)
    }

    /// The first inbound intent for an effective predecessor is immutable.
    /// The native host reads this selection on ordinary reopen; the renderer
    /// cannot provide a replacement operation ID after an uncertain dispatch.
    pub(crate) fn retained_incoming(&self, generation: u64) -> Result<Option<Id>> {
        let path = self.directory()?.join(format!("incoming-{generation}"));
        records::read_selected_protected(&path, 32, &self.records)
            .map_err(refused)?
            .map(|raw| raw.try_into().map_err(refused))
            .transpose()
    }

    pub(crate) fn latest_incoming(&self) -> Result<Option<(u64, Id)>> {
        let path = self.directory()?.join("incoming-latest");
        records::read_selected_protected(&path, 40, &self.records)
            .map_err(refused)?
            .map(|raw| decode_incoming(&raw))
            .transpose()
    }

    fn select_incoming(&self, request: &DeviceFenceRequest) -> Result<()> {
        let directory = self.directory()?;
        self.retain(
            &directory.join(format!("incoming-{}", request.generation)),
            &request.operation,
            32,
        )?;
        let mut pointer = [0; 40];
        pointer[..8].copy_from_slice(&request.generation.to_be_bytes());
        pointer[8..].copy_from_slice(&request.operation);
        records::accept_protected(
            &directory.join("incoming-latest"),
            &pointer,
            40,
            &self.records,
            |old| {
                if let Some(old) = old {
                    let (generation, _) = decode_incoming(old)
                        .map_err(|_| std::io::Error::other("SHARED_WRITER_SELECTION"))?;
                    if generation >= request.generation && old != pointer {
                        return Err(std::io::Error::other("SHARED_WRITER_CONFLICT"));
                    }
                }
                Ok(())
            },
        )
        .map_err(refused)
    }

    fn operation(&self, id: Id) -> Result<PathBuf> {
        let directory = self.directory()?.join(hex::encode(id));
        match fs::symlink_metadata(&directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::secret_store::create_private_dir(&directory)?;
                File::open(directory.parent().ok_or(WalletError::Permissions)?)
                    .and_then(|dir| dir.sync_all())
                    .map_err(refused)?;
            }
            Err(_) => return Err(WalletError::RecoveryGuarded),
            Ok(_) => crate::secret_store::private_dir(&directory)?,
        }
        Ok(directory)
    }
}

fn decode_incoming(raw: &[u8]) -> Result<(u64, Id)> {
    let raw: [u8; 40] = raw.try_into().map_err(refused)?;
    let generation = u64::from_be_bytes(raw[..8].try_into().map_err(refused)?);
    let operation: Id = raw[8..].try_into().map_err(refused)?;
    require(generation > 0 && operation != [0; 32])?;
    Ok((generation, operation))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Relationship {
    identity: ImportedIdentity,
    material: Id,
    original: Id,
    association: Id,
    derived: Id,
    imported: Id,
    coordinator: Id,
}

impl Relationship {
    pub(crate) fn pair(derived: &Endpoint, imported: &Endpoint, coordinator: Id) -> Result<Self> {
        require(
            derived.derived
                && !imported.derived
                && derived.identity == imported.identity
                && derived.material == imported.material
                && derived.original == imported.original
                && derived.association == imported.association
                && derived.records.vault_id() != imported.records.vault_id()
                && derived.custody != imported.custody
                && ![
                    derived.custody,
                    imported.custody,
                    derived.material,
                    coordinator,
                ]
                .contains(&[0; 32]),
        )?;
        Ok(Self {
            identity: derived.identity,
            material: derived.material,
            original: derived.original,
            association: derived.association,
            derived: derived.custody,
            imported: imported.custody,
            coordinator,
        })
    }

    pub(crate) fn reopen(endpoint: &Endpoint) -> Result<Self> {
        let bytes = endpoint.read(&endpoint.directory()?.join("relationship"), RELATION_BYTES)?;
        let relationship: Self = serde_json::from_slice(&bytes).map_err(refused)?;
        relationship.enrolled(endpoint)?;
        Ok(relationship)
    }

    pub(crate) fn bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(refused)
    }

    pub(crate) fn id(&self) -> Id {
        digest(
            b"CEC-S08-SHARED-WRITER-RELATIONSHIP-v1",
            &[
                &self.identity.digest(),
                &self.material,
                &self.original,
                &self.association,
                &self.derived,
                &self.imported,
                &self.coordinator,
            ],
        )
    }

    pub(crate) fn check_endpoint(&self, endpoint: &Endpoint) -> Result<()> {
        require(
            self.identity == endpoint.identity
                && self.material == endpoint.material
                && self.original == endpoint.original
                && self.association == endpoint.association
                && endpoint.custody
                    == if endpoint.derived {
                        self.derived
                    } else {
                        self.imported
                    },
        )
    }

    pub(crate) fn enrolled(&self, endpoint: &Endpoint) -> Result<()> {
        self.check_endpoint(endpoint)?;
        require(
            endpoint.read(&endpoint.directory()?.join("relationship"), RELATION_BYTES)?
                == self.bytes()?,
        )
    }

    pub(crate) fn retain_enrollment(&self, endpoint: &Endpoint) -> Result<()> {
        self.check_endpoint(endpoint)?;
        endpoint.retain(
            &endpoint.directory()?.join("relationship"),
            &self.bytes()?,
            RELATION_BYTES,
        )
    }
}

impl NativeWallet {
    pub(super) fn check_shared_endpoint(
        &self,
        session: &Session,
        endpoint: &Endpoint,
    ) -> Result<()> {
        self.authority.check_session(session).map_err(refused)?;
        require(!endpoint.recovered)?;
        require(self.vault_id == endpoint.records.vault_id())?;
        if endpoint.derived {
            require(self.selected(session)?.interaction_scope() == endpoint.custody)?;
        } else {
            // A method-only vault session cannot use a derived owner in place of the import.
            require(self.selected.is_none() && self.directory == endpoint.root)?;
        }
        Ok(())
    }

    pub(crate) fn preview_shared_writer_enrollment(
        &self,
        session: &Session,
        endpoint: &Endpoint,
        relationship: &Relationship,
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

    pub(crate) fn enroll_shared_writer(
        &self,
        session: &Session,
        endpoint: &Endpoint,
        relationship: &Relationship,
        approval: &WireAuthorization,
    ) -> Result<()> {
        self.check_shared_endpoint(session, endpoint)?;
        relationship.check_endpoint(endpoint)?;
        self.authority
            .consume_local(
                approval,
                LocalAction::SharedWriterEnrollment,
                &relationship.id(),
            )
            .map_err(refused)?;
        relationship.retain_enrollment(endpoint)
    }

    pub(crate) fn use_shared_writer(
        &mut self,
        session: &Session,
        endpoint: Endpoint,
        relationship: Relationship,
        coordinator: Coordinator,
    ) -> Result<()> {
        self.check_shared_endpoint(session, &endpoint)?;
        relationship.enrolled(&endpoint)?;
        require(self.shared_writer.is_none() && self.runtime.is_none())?;
        self.shared_writer = Some(SelectedUse::new(endpoint, relationship, coordinator)?);
        Ok(())
    }

    pub(crate) fn start_shared(&mut self, session: &Session, deadline: Instant) -> Result<()> {
        start_stage(
            "SESSION_INITIAL",
            self.authority.check_session(session).map_err(refused),
        )?;
        start_stage(
            "START_CONDITIONS",
            require(!self.recovered && !self.recovery_only && self.runtime.is_none()),
        )?;
        // The original alternate writer cannot start through the unqualified
        // coordinator while this selected owner requires Tor.
        let _setup = if let Some(selected) = self.selected.as_ref() {
            let lease = selected.setup_lease()?;
            selected.direct_service_route_revision()?;
            Some(lease)
        } else {
            None
        };
        let shared = self
            .shared_writer
            .as_mut()
            .ok_or(WalletError::RecoveryGuarded)?;
        let handle = shared.start(deadline, &self.authority, session)?;
        if let Err(error) = self.authority.check_session(session) {
            #[cfg(test)]
            eprintln!("S08_SHARED_START stage=SESSION_AFTER_START class={error:?}");
            #[cfg(not(test))]
            let _ = error;
            let _ = handle.stop();
            return Err(WalletError::RecoveryGuarded);
        }
        self.runtime = Some(handle);
        Ok(())
    }

    pub(crate) fn shared_writer_status(&self, session: &Session) -> SharedWriterStatus {
        self.authority
            .publish_session_cached(session, || {
                self.shared_writer
                    .as_ref()
                    .map_or(SharedWriterStatus::Inactive, SelectedUse::status)
            })
            .unwrap_or(SharedWriterStatus::Locked)
    }

    fn take_shared_handoff(
        &mut self,
        session: &Session,
        endpoint: &Endpoint,
        relationship: &Relationship,
    ) -> Result<(OwnerRuntimeHandle, Arc<InteractiveAuthority>, Session)> {
        self.check_shared_endpoint(session, endpoint)?;
        relationship.enrolled(endpoint)?;
        if let Some(shared) = &self.shared_writer {
            require(shared.endpoint.custody == endpoint.custody && shared.owner.is_some())?;
        } else {
            require(endpoint.derived)?;
        }
        let runtime = self.runtime.take().ok_or(WalletError::RecoveryGuarded)?;
        if let Some(shared) = &mut self.shared_writer {
            shared.stopped();
        }
        Ok((runtime, self.authority.clone(), session.clone()))
    }
}

pub(crate) struct UseAdmission {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    destination: Id,
    source: Option<(Arc<InteractiveAuthority>, Session)>,
}

impl UseAdmission {
    fn check(&self, destination: &Endpoint) -> Result<()> {
        require(self.destination == destination.custody)?;
        if let Some((authority, session)) = &self.source {
            authority.check_session(session).map_err(refused)?;
        }
        self.authority.check_session(&self.session).map_err(refused)
    }
}

/// A bounded native host owns the authenticated local peer handles. The
/// endpoint and signing key are retained native capabilities. The host
/// supplies local custody opening and runtime pins only.
pub(crate) struct LocalHolder {
    wallet: HeldWallet,
    endpoint: Endpoint,
    dispatch: SigningKey,
}

enum HeldWallet {
    Ordinary(std::sync::Weak<Mutex<(NativeWallet, Session)>>),
    Recovered(std::sync::Weak<Mutex<crate::native_catalog::RecoveredMasterWallet>>),
}

impl LocalHolder {
    pub(crate) fn new(
        wallet: Arc<Mutex<(NativeWallet, Session)>>,
        endpoint: Endpoint,
        dispatch: SigningKey,
    ) -> Self {
        Self {
            wallet: HeldWallet::Ordinary(Arc::downgrade(&wallet)),
            endpoint,
            dispatch,
        }
    }

    pub(crate) fn recovered(
        wallet: Arc<Mutex<crate::native_catalog::RecoveredMasterWallet>>,
        endpoint: Endpoint,
        dispatch: SigningKey,
    ) -> Self {
        Self {
            wallet: HeldWallet::Recovered(Arc::downgrade(&wallet)),
            endpoint,
            dispatch,
        }
    }

    /// Extract only the existing actor. Neither host mutex is retained while
    /// its writer-locked census, shutdown or reciprocal callback runs.
    fn take_runtime(
        &self,
        relationship: &Relationship,
    ) -> Result<(OwnerRuntimeHandle, Arc<InteractiveAuthority>, Session)> {
        match &self.wallet {
            HeldWallet::Ordinary(wallet) => {
                let wallet = wallet.upgrade().ok_or(WalletError::RecoveryGuarded)?;
                let mut held = wallet.try_lock().map_err(|error| match error {
                    std::sync::TryLockError::WouldBlock => WalletError::Busy,
                    std::sync::TryLockError::Poisoned(_) => WalletError::RecoveryGuarded,
                })?;
                let (wallet, session) = &mut *held;
                wallet.take_shared_handoff(session, &self.endpoint, relationship)
            }
            HeldWallet::Recovered(wallet) => {
                let wallet = wallet.upgrade().ok_or(WalletError::RecoveryGuarded)?;
                let mut held = wallet.try_lock().map_err(|error| match error {
                    std::sync::TryLockError::WouldBlock => WalletError::Busy,
                    std::sync::TryLockError::Poisoned(_) => WalletError::RecoveryGuarded,
                })?;
                held.take_shared_handoff(&self.endpoint, relationship)
            }
        }
    }
}

type PrepareRestore =
    dyn FnMut(Id, u64) -> Result<(PendingSharedOwner, OwnerRestoreRequest)> + Send;
type PrepareRecovered = dyn FnMut(Id, u64) -> Result<OwnerRestoreRequest> + Send;
enum Preparation {
    Original(Box<PrepareRestore>),
    Recovered(Box<PrepareRecovered>),
}
type ConfigureRuntime = dyn FnMut(&SharedOwner) -> Result<OwnerRuntimeConfig> + Send;

pub(crate) struct Coordinator {
    pair: Pair,
    socket: PathBuf,
    holder: Option<LocalHolder>,
    prepare: Preparation,
    configure: Box<ConfigureRuntime>,
    status: SharedWriterStatus,
    #[cfg(test)]
    lose_reply: bool,
}

impl Coordinator {
    pub(crate) fn new(
        pair: Pair,
        socket: PathBuf,
        holder: Option<LocalHolder>,
        prepare: impl FnMut(Id, u64) -> Result<(PendingSharedOwner, OwnerRestoreRequest)>
        + Send
        + 'static,
        configure: impl FnMut(&SharedOwner) -> Result<OwnerRuntimeConfig> + Send + 'static,
    ) -> Self {
        Self {
            pair,
            socket,
            holder,
            prepare: Preparation::Original(Box::new(prepare)),
            configure: Box::new(configure),
            status: SharedWriterStatus::Inactive,
            #[cfg(test)]
            lose_reply: false,
        }
    }

    pub(crate) fn recovered(
        pair: Pair,
        socket: PathBuf,
        holder: Option<LocalHolder>,
        request: impl FnMut(Id, u64) -> Result<OwnerRestoreRequest> + Send + 'static,
        configure: impl FnMut(&SharedOwner) -> Result<OwnerRuntimeConfig> + Send + 'static,
    ) -> Self {
        Self {
            pair,
            socket,
            holder,
            prepare: Preparation::Recovered(Box::new(request)),
            configure: Box::new(configure),
            status: SharedWriterStatus::Inactive,
            #[cfg(test)]
            lose_reply: false,
        }
    }

    fn prepare_restore(
        &mut self,
        operation: Id,
        generation: u64,
        owner: Option<&crate::protected_recovered_owner::RecoveredOwner>,
    ) -> Result<(PendingSharedOwner, OwnerRestoreRequest)> {
        match (&mut self.prepare, owner) {
            (Preparation::Original(prepare), None) => prepare(operation, generation),
            (Preparation::Recovered(request), Some(owner)) => {
                let mut request = request(operation, generation)?;
                let pending = owner.prepare_shared_return(&request, operation, generation)?;
                request.destination = pending.directory().to_owned();
                Ok((pending, request))
            }
            _ => Err(WalletError::RecoveryGuarded),
        }
    }

    #[cfg(test)]
    pub(crate) fn lose_next_reply(&mut self) {
        self.lose_reply = true;
    }

    fn current_epoch(&self, destination: &Endpoint, deadline: Instant) -> Result<(u64, Id)> {
        let _budget = cec_abci::pndr_transport::request_deadline_scope(deadline);
        let transport = if destination.recovered
            && crate::receiver_endpoint::selected(destination.records.root())
        {
            let evidence = crate::receiver_endpoint::reopen_custody(
                &destination.records,
                destination.original,
            )?;
            cec_abci::pndr_transport::UnixTransport::new_for_capacity_with_receiver_evidence(
                &self.socket,
                self.pair.capacity,
                cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
                Arc::from(evidence.bytes.as_slice()),
                evidence.expected,
            )
        } else {
            cec_abci::pndr_transport::UnixTransport::new_for_capacity_with_archive_codec(
                &self.socket,
                self.pair.capacity,
                cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
            )
        }
        .map_err(refused)?;
        let raw = transport.current_publication().map_err(refused)?;
        let statement =
            pndr_publication::Statement::parse_for_capacity(&raw.statement, self.pair.capacity)
                .map_err(refused)?;
        let proof = Committed::verify(
            &self.pair,
            statement,
            raw.records.each_ref().map(Vec::as_slice),
        )
        .map_err(refused)?;
        pndr_owner_restore::epoch(&proof)
    }

    fn ready(
        &mut self,
        destination: &Endpoint,
        relationship: &Relationship,
        mut admission: UseAdmission,
        deadline: Instant,
        recovered: Option<&crate::protected_recovered_owner::RecoveredOwner>,
    ) -> Result<Ready> {
        // This signed observation selects a route. Only the held actor and the
        // restored runtime's fresh dual-provider checks confer writability.
        let current = start_stage("CURRENT_EPOCH", self.current_epoch(destination, deadline));
        if current.is_err() {
            self.status = SharedWriterStatus::AuthorityUnavailable;
        }
        let selected = match current {
            Ok((generation, _)) => generation
                .checked_sub(1)
                .map(|prior| destination.retained_incoming(prior))
                .transpose()?
                .flatten(),
            Err(_) => destination
                .latest_incoming()?
                .map(|(_, operation)| operation),
        };
        if let Some(original) = selected {
            self.status = SharedWriterStatus::OriginalPending;
            let operation = start_stage(
                "RETAINED_OPERATION",
                Operation::reopen(destination, relationship, &self.pair, original),
            )?;
            let request = start_stage(
                "RETAINED_REQUEST",
                operation.verify(relationship, destination, &self.pair),
            )?;
            if let Ok((generation, session)) = current {
                start_stage(
                    "CURRENT_MATCH",
                    require(
                        request.generation.checked_add(1) == Some(generation)
                            && request.next_session == session,
                    ),
                )?;
            }
            // When discovery is unavailable this branch may only reconcile the
            // retained original. It has no source dispatch path.
            let (pending, restore) = start_stage(
                "RETAINED_PREPARE",
                self.prepare_restore(original, request.generation, recovered),
            )?;
            return operation.restore(
                destination,
                relationship,
                &self.pair,
                &self.socket,
                pending,
                restore,
                |owner| (self.configure)(owner),
                deadline,
            );
        }
        let (generation, _) = current?;
        admission.check(destination)?;
        // Contention is resolved before selecting or wrapping any new local
        // operation. The peer mutex is released as soon as its actual actor is
        // extracted; no reciprocal callback runs under either host lock.
        let holder = self.holder.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let (runtime, authority, session) =
            holder.take_runtime(relationship).inspect_err(|error| {
                self.status = if matches!(error, WalletError::Busy) {
                    SharedWriterStatus::Busy
                } else {
                    SharedWriterStatus::Refused
                };
            })?;
        let source_for_actor = holder.endpoint.clone();
        let signer = holder.dispatch.clone();
        let original = destination
            .retained_incoming(generation)?
            .map_or_else(random, Ok)?;
        let (pending, restore) = start_stage(
            "NEW_PREPARE",
            self.prepare_restore(original, generation, recovered),
        )?;
        require(
            pending.binding() == destination.custody
                && pending.operation() == original
                && pending.predecessor_generation() == generation
                && pending.directory() == restore.destination.as_path(),
        )?;
        admission.check(destination)?;
        let target = destination.clone();
        let relation = relationship.clone();
        #[cfg(test)]
        let lose_reply = std::mem::take(&mut self.lose_reply);
        admission.source = Some((authority, session));
        self.status = SharedWriterStatus::OriginalPending;
        let operation = start_stage(
            "SOURCE_HANDOFF",
            runtime.stop_for_writer_handoff(move |quiesced| {
                #[cfg(test)]
                if lose_reply {
                    return quiesced.transfer_losing_reply(
                        &source_for_actor,
                        &target,
                        &relation,
                        original,
                        &signer,
                        &admission,
                        deadline,
                    );
                }
                quiesced.transfer(
                    &source_for_actor,
                    &target,
                    &relation,
                    original,
                    &signer,
                    &admission,
                    deadline,
                )
            }),
        )
        .inspect_err(|_| {
            // A refused quiescence/admission is not an original operation.
            // This private observation controls only the cached host hint.
            self.status = match destination.retained_incoming(generation) {
                Ok(Some(_)) => SharedWriterStatus::OriginalPending,
                _ => SharedWriterStatus::Refused,
            };
        })?;
        start_stage(
            "DESTINATION_RESTORE",
            operation.restore(
                destination,
                relationship,
                &self.pair,
                &self.socket,
                pending,
                restore,
                |owner| (self.configure)(owner),
                deadline,
            ),
        )
    }
}

pub(crate) struct SelectedUse {
    endpoint: Endpoint,
    relationship: Relationship,
    coordinator: Coordinator,
    owner: Option<SharedOwner>,
}

pub(crate) struct Ready {
    pub(crate) owner: SharedOwner,
    pub(crate) config: OwnerRuntimeConfig,
    pub(crate) binding: Id,
}

#[cfg(test)]
impl NativeWallet {
    pub(crate) fn start_retained_shared_for_test(
        &mut self,
        session: &Session,
        ready: Ready,
        deadline: Instant,
    ) -> Result<()> {
        self.authority.check_session(session).map_err(refused)?;
        require(self.runtime.is_none())?;
        self.runtime = Some(
            OwnerRuntimeHandle::start_protected(
                ready.config,
                &ready.owner,
                deadline,
                self.authority.clone(),
            )
            .map_err(refused)?,
        );
        Ok(())
    }
}

impl SelectedUse {
    pub(crate) fn new(
        endpoint: Endpoint,
        relationship: Relationship,
        coordinator: Coordinator,
    ) -> Result<Self> {
        relationship.enrolled(&endpoint)?;
        Ok(Self {
            endpoint,
            relationship,
            coordinator,
            owner: None,
        })
    }

    pub(crate) fn status(&self) -> SharedWriterStatus {
        self.coordinator.status
    }

    pub(crate) fn matches(&self, endpoint: &Endpoint) -> bool {
        self.endpoint.custody == endpoint.custody && self.owner.is_some()
    }

    pub(crate) fn retain_owner(&mut self, owner: SharedOwner) {
        self.owner = Some(owner);
        self.coordinator.status = SharedWriterStatus::Current;
    }

    pub(crate) fn stopped(&mut self) {
        self.coordinator.status = SharedWriterStatus::Inactive;
    }

    pub(crate) fn current_owner_keyring(&self) -> Option<&Path> {
        self.owner
            .as_ref()
            .map(|owner| owner.report().keyring.as_path())
    }

    /// Establish the exact coordinator-selected custody; the owning native
    /// wallet still performs its own runtime/start admission before publishing.
    pub(crate) fn prepare(
        &mut self,
        deadline: Instant,
        authority: &Arc<InteractiveAuthority>,
        session: &Session,
    ) -> Result<Ready> {
        self.prepare_inner(deadline, authority, session, None)
    }

    pub(crate) fn prepare_recovered(
        &mut self,
        deadline: Instant,
        authority: &Arc<InteractiveAuthority>,
        session: &Session,
        owner: &crate::protected_recovered_owner::RecoveredOwner,
    ) -> Result<Ready> {
        owner.check_shared_endpoint(&self.endpoint)?;
        self.prepare_inner(deadline, authority, session, Some(owner))
    }

    fn prepare_inner(
        &mut self,
        deadline: Instant,
        authority: &Arc<InteractiveAuthority>,
        session: &Session,
        recovered: Option<&crate::protected_recovered_owner::RecoveredOwner>,
    ) -> Result<Ready> {
        self.coordinator.status = SharedWriterStatus::Refused;
        start_stage("RELATIONSHIP", self.relationship.enrolled(&self.endpoint))?;
        start_stage("DEADLINE", require(Instant::now() < deadline))?;
        let admission = UseAdmission {
            authority: authority.clone(),
            session: session.clone(),
            destination: self.endpoint.custody,
            source: None,
        };
        let ready = start_stage(
            "COORDINATOR_READY",
            self.coordinator.ready(
                &self.endpoint,
                &self.relationship,
                admission,
                deadline,
                recovered,
            ),
        )?;
        start_stage(
            "READY_BINDING",
            require(ready.binding == self.endpoint.custody),
        )?;
        start_stage(
            "SESSION_AFTER_READY",
            authority.check_session(session).map_err(refused),
        )?;
        Ok(ready)
    }

    pub(super) fn start(
        &mut self,
        deadline: Instant,
        authority: &Arc<InteractiveAuthority>,
        session: &Session,
    ) -> Result<OwnerRuntimeHandle> {
        let ready = self.prepare(deadline, authority, session)?;
        let handle = OwnerRuntimeHandle::start_protected(
            ready.config,
            &ready.owner,
            deadline,
            authority.clone(),
        )
        .map_err(|error| {
            #[cfg(test)]
            eprintln!("S08_SHARED_START stage=RUNTIME_START class={error}");
            refused(error)
        })?;
        self.retain_owner(ready.owner);
        Ok(handle)
    }

    pub(crate) fn records(&self) -> Result<&SelectedRecordKey> {
        self.owner
            .as_ref()
            .map(SharedOwner::records)
            .ok_or(WalletError::RecoveryGuarded)
    }
}

/// Snapshot issued by the actual stopped actor while it still owns the
/// financial writer lease. Holds no destination material.
pub(crate) struct Source {
    services: Arc<PndrOwnerServices>,
    authority: Arc<Authority>,
    pair: Pair,
    predecessor: Committed,
    keyring: PathBuf,
    owner: Id,
}

impl Source {
    pub(crate) fn from_quiesced(
        services: Arc<PndrOwnerServices>,
        authority: Arc<Authority>,
        pair: Pair,
        predecessor: Committed,
        keyring: PathBuf,
        owner: Id,
    ) -> Self {
        Self {
            services,
            authority,
            pair,
            predecessor,
            keyring,
            owner,
        }
    }

    fn check_relationship(&self, relationship: &Relationship, endpoint: &Endpoint) -> Result<()> {
        let permit = self
            .services
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .ok_or(WalletError::RecoveryGuarded)?;
        let dispatch_key =
            enrolled_dispatch_key(permit.manifest(), &self.services.config.endpoint_root)?;
        let original: Id = Sha256::digest(self.pair.original).into();
        require(
            dispatch_key == relationship.coordinator
                && endpoint.records.vault_id()
                    == self
                        .services
                        .record_key()
                        .ok_or(WalletError::RecoveryGuarded)?
                        .vault_id()
                && self.owner == relationship.identity.owner
                && original == relationship.original,
        )
    }

    pub(crate) fn transfer(
        self,
        source: &Endpoint,
        destination: &Endpoint,
        relationship: &Relationship,
        operation: Id,
        dispatch: &SigningKey,
        admission: &UseAdmission,
        deadline: Instant,
    ) -> Result<Operation> {
        self.transfer_inner(
            source,
            destination,
            relationship,
            operation,
            dispatch,
            admission,
            deadline,
            false,
        )
    }

    #[cfg(test)]
    pub(crate) fn transfer_losing_reply(
        self,
        source: &Endpoint,
        destination: &Endpoint,
        relationship: &Relationship,
        operation: Id,
        dispatch: &SigningKey,
        admission: &UseAdmission,
        deadline: Instant,
    ) -> Result<Operation> {
        self.transfer_inner(
            source,
            destination,
            relationship,
            operation,
            dispatch,
            admission,
            deadline,
            true,
        )
    }

    fn transfer_inner(
        self,
        source: &Endpoint,
        destination: &Endpoint,
        relationship: &Relationship,
        operation: Id,
        dispatch: &SigningKey,
        admission: &UseAdmission,
        deadline: Instant,
        lose_reply: bool,
    ) -> Result<Operation> {
        start_stage("SOURCE_ADMISSION", admission.check(destination))?;
        start_stage(
            "SOURCE_RELATIONSHIP",
            self.check_relationship(relationship, source),
        )?;
        start_stage("SOURCE_ENROLLED", relationship.enrolled(source))?;
        start_stage("DESTINATION_ENROLLED", relationship.enrolled(destination))?;
        require(
            source.derived != destination.derived
                && dispatch.verifying_key().to_bytes() == relationship.coordinator,
        )?;
        require(Instant::now() < deadline)?;
        let _budget = crate::pndr_send_protection::coordinator_request_scope(deadline);
        let previous = self.predecessor.statement();
        let generation = self.authority.generation();
        let operation_record = match destination.retained_incoming(generation)? {
            Some(original) => {
                // An unguarded retained selection can only continue that same
                // staged operation under the freshly quiesced old writer.
                let guard = self.keyring.join(INCOMPLETE);
                require(
                    matches!(fs::symlink_metadata(guard), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
                )?;
                Operation::reopen(destination, relationship, &self.pair, original)?
            }
            None => {
                let native = previous.native.encode();
                let request = DeviceFenceRequest {
                    operation,
                    pair: self.pair.identity().map_err(refused)?,
                    destination: destination_commitment(
                        relationship,
                        source,
                        destination,
                        operation,
                        &native,
                    ),
                    predecessor: previous.identity().map_err(refused)?,
                    generation,
                    session: self.authority.session(),
                    head: previous.native.head,
                    next_session: random()?,
                    next_grants: [random()?, random()?],
                };
                let mut signed = request.encode().map_err(refused)?;
                let signature = dispatch.sign(&pndr_publication::signature_message(&signed));
                signed.extend(signature.to_bytes());
                Operation {
                    signed,
                    previous: certificate(&self.predecessor)?,
                    source_derived: source.derived,
                }
            }
        };
        let request = operation_record.verify(relationship, destination, &self.pair)?;
        request
            .check_predecessor(&self.predecessor)
            .map_err(refused)?;
        let source_directory = source.operation(request.operation)?;
        let target_directory = destination.operation(request.operation)?;

        // A selectable operation always has two complete private intent
        // records. A failed predispatch check can retry only those exact bytes.
        let exact = serde_json::to_vec(&operation_record).map_err(refused)?;
        destination.retain(&target_directory.join("intent"), &exact, INTENT_BYTES)?;
        source.retain(&source_directory.join("intent"), &exact, INTENT_BYTES)?;
        destination.select_incoming(&request)?;
        require(
            self.authority
                .escape_context(request.head)
                .map_err(refused)?
                .0
                == request.predecessor,
        )?;
        admission.check(destination)?;
        require(Instant::now() < deadline)?;

        // After the dispatch guard, an interrupted caller only reconciles the
        // original. Absence of a provider response confers no writer authority.
        let guard = self.keyring.join(INCOMPLETE);
        require(
            matches!(fs::symlink_metadata(guard), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
        )?;
        crate::secret_store::atomic_replace(&self.keyring, INCOMPLETE, &request.operation)?;
        let raw = operation_record.resolve(
            destination,
            relationship,
            &self.pair,
            &self.services.config.endpoint_root.join("c.sock"),
            OPERATION,
            deadline,
            lose_reply,
        )?;
        operation_record.finish_source(
            source,
            &self.keyring,
            &request,
            &raw,
            self.pair.capacity.max_body(),
        )?;
        Ok(operation_record)
    }
}

fn destination_commitment(
    relationship: &Relationship,
    source: &Endpoint,
    destination: &Endpoint,
    operation: Id,
    native: &[u8],
) -> Id {
    digest(
        b"CEC-S08-DEVICE-HANDOFF-DESTINATION-v1",
        &[
            &relationship.id(),
            &source.custody,
            &destination.custody,
            &operation,
            native,
        ],
    )
}

fn certificate(committed: &Committed) -> Result<Vec<u8>> {
    let statement = committed.statement().encode().map_err(refused)?;
    let mut raw = Vec::new();
    raw.extend((statement.len() as u32).to_be_bytes());
    raw.extend(statement);
    raw.push(5);
    for record in committed.records() {
        raw.extend((record.bytes().len() as u32).to_be_bytes());
        raw.extend(record.bytes());
    }
    Ok(raw)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Operation {
    signed: Vec<u8>,
    previous: Vec<u8>,
    source_derived: bool,
}

impl Operation {
    fn verify(
        &self,
        relationship: &Relationship,
        destination: &Endpoint,
        pair: &Pair,
    ) -> Result<DeviceFenceRequest> {
        relationship.enrolled(destination)?;
        require(destination.derived != self.source_derived)?;
        let source = if self.source_derived {
            relationship.derived
        } else {
            relationship.imported
        };
        let request = DeviceFenceRequest::authenticate(&self.signed, relationship.coordinator)
            .map_err(refused)?;
        let previous = pndr_owner_restore::committed(&self.previous, pair)?;
        request.check_predecessor(&previous).map_err(refused)?;
        let native: NativeBinding = previous.statement().native.clone();
        let expected = digest(
            b"CEC-S08-DEVICE-HANDOFF-DESTINATION-v1",
            &[
                &relationship.id(),
                &source,
                &destination.custody,
                &request.operation,
                &native.encode(),
            ],
        );
        require(request.destination == expected)?;
        Ok(request)
    }

    pub(crate) fn reopen(
        destination: &Endpoint,
        relationship: &Relationship,
        pair: &Pair,
        id: Id,
    ) -> Result<Self> {
        let raw = destination.read(&destination.operation(id)?.join("intent"), INTENT_BYTES)?;
        let operation: Self = serde_json::from_slice(&raw).map_err(refused)?;
        require(operation.verify(relationship, destination, pair)?.operation == id)?;
        Ok(operation)
    }

    fn resolve(
        &self,
        destination: &Endpoint,
        relationship: &Relationship,
        pair: &Pair,
        socket: &Path,
        mode: u8,
        deadline: Instant,
        lose_reply: bool,
    ) -> Result<Vec<u8>> {
        require(Instant::now() < deadline)?;
        let request = self.verify(relationship, destination, pair)?;
        let previous = pndr_owner_restore::committed(&self.previous, pair)?;
        let _budget = crate::pndr_send_protection::coordinator_request_scope(deadline);
        let evidence = if destination.recovered
            && crate::receiver_endpoint::selected(destination.records.root())
        {
            Some(crate::receiver_endpoint::reopen_custody(
                &destination.records,
                destination.original,
            )?)
        } else {
            None
        };
        let raw = crate::pndr_send_protection::coordinator_request_with_receiver_evidence(
            socket,
            mode,
            &self.signed,
            pair.capacity,
            evidence.as_ref(),
        )
        .map_err(|_| WalletError::PersistenceUncertain)?;
        let fence = pndr_owner_restore::committed(&raw, pair)?;
        request
            .check_transition(&previous, &fence)
            .map_err(refused)?;
        if lose_reply {
            return Err(WalletError::PersistenceUncertain);
        }
        destination.retain(
            &destination.operation(request.operation)?.join("decision"),
            &raw,
            pair.capacity.max_body(),
        )?;
        Ok(raw)
    }

    fn finish_source(
        &self,
        source: &Endpoint,
        keyring: &Path,
        request: &DeviceFenceRequest,
        certificate: &[u8],
        maximum: usize,
    ) -> Result<()> {
        let directory = source.operation(request.operation)?;
        let exact = serde_json::to_vec(self).map_err(refused)?;
        require(source.read(&directory.join("intent"), INTENT_BYTES)? == exact)?;
        source.retain(&directory.join("decision"), certificate, maximum)?;
        let guard = keyring.join(INCOMPLETE);
        match fs::symlink_metadata(&guard) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(WalletError::RecoveryGuarded),
            Ok(_) => {
                require(
                    crate::secret_store::read_private(&guard, 32)?.as_slice() == request.operation,
                )?;
                fs::remove_file(guard).map_err(refused)?;
                File::open(keyring)
                    .and_then(|dir| dir.sync_all())
                    .map_err(refused)
            }
        }
    }

    pub(crate) fn reconcile_source(
        &self,
        source: &Endpoint,
        destination: &Endpoint,
        relationship: &Relationship,
        pair: &Pair,
        socket: &Path,
        keyring: &Path,
        deadline: Instant,
    ) -> Result<()> {
        relationship.enrolled(source)?;
        require(source.derived == self.source_derived)?;
        let request = self.verify(relationship, destination, pair)?;
        let raw = self.decision(destination, relationship, pair, socket, deadline)?;
        self.finish_source(source, keyring, &request, &raw, pair.capacity.max_body())
    }

    fn decision(
        &self,
        destination: &Endpoint,
        relationship: &Relationship,
        pair: &Pair,
        socket: &Path,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        let request = self.verify(relationship, destination, pair)?;
        let path = destination.operation(request.operation)?.join("decision");
        if let Some(raw) =
            records::read_selected_protected(&path, pair.capacity.max_body(), &destination.records)
                .map_err(refused)?
        {
            let previous = pndr_owner_restore::committed(&self.previous, pair)?;
            let fence = pndr_owner_restore::committed(&raw, pair)?;
            request
                .check_transition(&previous, &fence)
                .map_err(refused)?;
            return Ok(raw);
        }
        self.resolve(
            destination,
            relationship,
            pair,
            socket,
            RECONCILE_OPERATION,
            deadline,
            false,
        )
    }

    pub(crate) fn restore(
        &self,
        destination: &Endpoint,
        relationship: &Relationship,
        pair: &Pair,
        socket: &Path,
        pending: PendingSharedOwner,
        mut restore: OwnerRestoreRequest,
        config: impl FnOnce(&SharedOwner) -> Result<OwnerRuntimeConfig>,
        deadline: Instant,
    ) -> Result<Ready> {
        let request = self.verify(relationship, destination, pair)?;
        require(
            pending.binding() == destination.custody && pending.operation() == request.operation,
        )?;
        let raw = self.decision(destination, relationship, pair, socket, deadline)?;
        restore.timeout_seconds = restore
            .timeout_seconds
            .min(deadline.saturating_duration_since(Instant::now()).as_secs());
        require(restore.timeout_seconds > 0)?;
        let owner = start_stage(
            "PENDING_RESTORE",
            pending.restore(
                restore,
                DeviceRestoreDecision {
                    request: &request,
                    certificate: &raw,
                },
                request.destination,
            ),
        )?;
        let config = config(&owner)?;
        require(owner.shared_writer_epoch().is_some())?;
        Ok(Ready {
            owner,
            config,
            binding: destination.custody,
        })
    }
}
