//! Local custody for a single shared account's exact admitted writer epoch.
use super::*;
pub(crate) use crate::pndr_owner_restore::DeviceRestoreDecision;
use crate::{
    pndr_owner_restore::{OwnerRestoreReport, OwnerRestoreRequest},
    pndr_owner_runtime::{
        ArchiveCodecSettings, OpenMode, OwnerRuntimeConfig, PinnedFile, ProtectedRuntimeCustody,
        ServiceSettings,
    },
    pndr_recovery_kit::{KitTrust, ProtectedKitInputs, SoftwareRecoveryKitV1},
    protected_records::SelectedRecordKey,
    selected_spending::SelectedSpendingExpected,
    wallet_recovery_package::OfflineChecker,
};
use cec_core::pndr_wallet_s08_binding as profile;
use cec_wallet_catalog::ImportedIdentity;
use std::os::unix::fs::DirBuilderExt;

const READY: &str = "shared-owner-selection";
const MAX_READY: usize = 4096;
const LOCK: &str = "shared-owner-runtime.lock";

pub(crate) struct SharedImportBinding {
    pub(crate) commitment: Id,
    pub(crate) records: SelectedRecordKey,
    pub(crate) directory: PathBuf,
    pub(crate) identity: ImportedIdentity,
    pub(crate) material: Id,
    pub(crate) original: [u8; 160],
    pub(crate) association: Id,
    epoch_key: Zeroizing<Id>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappingSelection {
    operation: Id,
    binding: Id,
    identity: String,
}
impl Drop for WrappingSelection {
    fn drop(&mut self) {
        self.identity.zeroize();
    }
}

fn read_record(
    records: &SelectedRecordKey,
    path: &Path,
    max: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    crate::private_authority_store::read_selected_protected(path, max, records)
        .map(|value| value.map(Zeroizing::new))
        .map_err(|_| WalletError::RecoveryGuarded)
}

fn retain_record(records: &SelectedRecordKey, path: &Path, bytes: &[u8], max: usize) -> Result<()> {
    crate::private_authority_store::accept_protected(path, bytes, max, records, |prior| {
        if prior.is_some_and(|prior| prior != bytes) {
            return Err(std::io::Error::other("SHARED_OWNER_SELECTION_CHANGED"));
        }
        Ok(())
    })
    .map_err(|_| WalletError::RecoveryGuarded)
}

impl ProtectedSetup {
    pub(crate) fn shared_import_binding(
        &self,
        current: Credential<'_>,
        expected: &SelectedSpendingExpected,
        checker: &OfflineChecker,
    ) -> Result<SharedImportBinding> {
        let imported = self.reopen_imported_spending(current, expected, checker)?;
        self.bind_shared_import(&imported)
    }

    fn bind_shared_import(&self, imported: &ImportedSpending) -> Result<SharedImportBinding> {
        let receipt = imported.receipt();
        let mut commitment = Sha256::new();
        commitment.update(b"CEC-WALLET-S08-IMPORTED-CUSTODY-v1\0");
        commitment.update(self.id);
        commitment.update(serde_json::to_vec(receipt).map_err(|_| WalletError::Artifact)?);
        let commitment = commitment.finalize().into();
        let association = imported.authority().association();
        let (records, epoch_key) = self.shared_writer_custody(commitment, association)?;
        Ok(SharedImportBinding {
            commitment,
            records,
            directory: self.directory.clone(),
            identity: receipt.command.metadata.identity,
            material: receipt.command.metadata.authority_digest,
            original: imported.authority().restore_trust().original,
            association,
            epoch_key,
        })
    }

    pub(crate) fn prepare_shared_import(
        &self,
        current: Credential<'_>,
        expected: &SelectedSpendingExpected,
        checker: &OfflineChecker,
        operation: Id,
        predecessor_generation: u64,
    ) -> Result<PendingSharedOwner> {
        if operation == [0; 32] || predecessor_generation == 0 {
            return Err(WalletError::RecoveryGuarded);
        }
        let imported = self.reopen_imported_spending(current, expected, checker)?;
        let binding = self.bind_shared_import(&imported)?;
        let authority = imported.authority();
        let inputs = authority.materialize(checker)?;
        let path = binding
            .directory
            .join(format!("shared-wrapping-{}", hex::encode(operation)));
        let wrapping = match read_record(&binding.records, &path, 512)? {
            Some(raw) => {
                let saved: WrappingSelection =
                    serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
                if saved.operation != operation || saved.binding != binding.commitment {
                    return Err(WalletError::RecoveryGuarded);
                }
                parsed_identity(saved.identity.as_bytes())?
            }
            None => {
                let identity = x25519::Identity::generate();
                let saved = WrappingSelection {
                    operation,
                    binding: binding.commitment,
                    identity: identity.to_string().expose_secret().to_owned(),
                };
                let bytes =
                    Zeroizing::new(serde_json::to_vec(&saved).map_err(|_| WalletError::Artifact)?);
                retain_record(&binding.records, &path, &bytes, 512)?;
                identity
            }
        };
        let destination = cec_core::pndr_wallet_w06_s09_binding::ROUTES
            .into_iter()
            .find(|route| self.directory == Path::new(route.root).join("b/vault"))
            .map_or(profile::IMPORT_ROOT, |route| route.import_root);
        PendingSharedOwner::new(
            operation,
            binding.commitment,
            self.id,
            authority.association(),
            authority.restore_trust(),
            authority.borrow_for_nam(),
            wrapping,
            &binding.epoch_key,
            inputs,
            destination,
            predecessor_generation,
        )
    }
}

impl SelectedOwner {
    pub(crate) fn prepare_shared_return(
        &self,
        request: &OwnerRestoreRequest,
        card: &Path,
        operation: Id,
        predecessor_generation: u64,
    ) -> Result<PendingSharedOwner> {
        let destination =
            profile::operation_destination(profile::RETURN_ROOT, operation, predecessor_generation)
                .map_err(|_| WalletError::RecoveryGuarded)?;
        if self.directory != Path::new(profile::OWNER_ROOT)
            || (request.destination != Path::new(profile::RETURN_ROOT)
                && request.destination != destination)
            || self.restored.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_native_recovery_request(request, card)?;
        let inputs = self.with_kit_custody(&request.kit.trust, |custody| {
            SoftwareRecoveryKitV1::materialize_protected(
                custody,
                &request.kit.worker,
                &request.kit.kit,
                card,
            )
        })?;
        PendingSharedOwner::new(
            operation,
            self.interaction_scope(),
            self.vault_id,
            self.association,
            &request.kit.trust,
            self.secrets[..32]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            self.wrapping.clone(),
            &self.cache_key,
            inputs,
            profile::RETURN_ROOT,
            predecessor_generation,
        )
    }
}

/// Checked original factors and local custody. This type has no actor starter.
pub(crate) struct PendingSharedOwner {
    operation: Id,
    binding: Id,
    vault: Id,
    association: Id,
    trust: KitTrust,
    leaf: Zeroizing<Id>,
    wrapping: x25519::Identity,
    record_key: Zeroizing<Id>,
    inputs: ProtectedKitInputs,
    directory: PathBuf,
    predecessor_generation: u64,
    recovered: bool,
}

impl PendingSharedOwner {
    fn new(
        operation: Id,
        binding: Id,
        vault: Id,
        association: Id,
        trust: &KitTrust,
        leaf: &Id,
        wrapping: x25519::Identity,
        local_key: &Id,
        inputs: ProtectedKitInputs,
        directory: &'static str,
        predecessor_generation: u64,
    ) -> Result<Self> {
        if [operation, binding, vault, association].contains(&[0; 32]) {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut record_key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&binding), local_key)
            .expand(
                &[b"CEC-S08-DESTINATION-RECORD-v1\0".as_slice(), &operation].concat(),
                record_key.as_mut(),
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(Self {
            operation,
            binding,
            vault,
            association,
            trust: trust.clone(),
            leaf: Zeroizing::new(*leaf),
            wrapping,
            record_key,
            inputs,
            directory: profile::operation_destination(directory, operation, predecessor_generation)
                .or_else(|_| {
                    cec_core::pndr_wallet_w06_s09_binding::operation_destination(
                        directory,
                        operation,
                        predecessor_generation,
                    )
                })
                .map_err(|_| WalletError::RecoveryGuarded)?,
            recovered: false,
            predecessor_generation,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_recovered(
        operation: Id,
        binding: Id,
        vault: Id,
        association: Id,
        trust: &KitTrust,
        leaf: &Id,
        wrapping: x25519::Identity,
        local_key: &Id,
        inputs: ProtectedKitInputs,
        directory: &'static str,
        predecessor_generation: u64,
    ) -> Result<Self> {
        let mut pending = Self::new(
            operation,
            binding,
            vault,
            association,
            trust,
            leaf,
            wrapping,
            local_key,
            inputs,
            directory,
            predecessor_generation,
        )?;
        pending.recovered = true;
        Ok(pending)
    }

    pub(crate) fn binding(&self) -> Id {
        self.binding
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn predecessor_generation(&self) -> u64 {
        self.predecessor_generation
    }

    pub(crate) fn operation(&self) -> Id {
        self.operation
    }

    pub(crate) fn restore(
        self,
        request: OwnerRestoreRequest,
        decision: DeviceRestoreDecision<'_>,
        exact_destination_commitment: Id,
    ) -> Result<SharedOwner> {
        if request.destination != self.directory
            || request.kit.trust != self.trust
            || decision.request.operation != self.operation
            || decision.request.generation != self.predecessor_generation
            || decision.request.destination != exact_destination_commitment
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let request_commitment = decision
            .request
            .commitment()
            .map_err(|_| WalletError::Artifact)?;
        let enrollment =
            crate::secret_store::read_private(&self.inputs.path().join("enrollment"), 16384)?;
        let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let signed = crate::pndr_owner_restore::committed(decision.certificate, &pair)?;
        decision
            .request
            .check_statement(signed.statement())
            .map_err(|_| WalletError::JournalRollback)?;
        let mut epoch = [0; 40];
        epoch[..8].copy_from_slice(&(decision.request.generation + 1).to_be_bytes());
        epoch[8..].copy_from_slice(&decision.request.next_session);
        match fs::symlink_metadata(&self.directory) {
            Ok(_) => require_marker(&self.directory, self.vault)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&self.directory)
                    .map_err(|_| WalletError::Io)?;
                write_metadata(
                    &self.directory.join(MARKER),
                    &local_custody::marker_bytes(self.vault),
                )?;
                File::open(self.directory.parent().ok_or(WalletError::Permissions)?)
                    .and_then(|parent| parent.sync_all())
                    .map_err(|_| WalletError::Io)?;
            }
            Err(_) => return Err(WalletError::Permissions),
        }
        let context: Id = Sha256::digest(&self.trust.original[..128]).into();
        let records = SelectedRecordKey::from_persisted(
            *self.record_key,
            self.vault,
            self.association,
            context,
            &self.directory,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        let backend_bytes = Zeroizing::new(crate::secret_store::read_private(
            &self.inputs.path().join("software-backend"),
            234,
        )?);
        let backend = OriginalBackendCredential::from_custody(&backend_bytes)?;
        drop(backend_bytes);
        let certificate: Id = Sha256::digest(decision.certificate).into();
        let clock = request.clock.clone();
        let service_kit = Zeroizing::new(crate::secret_store::read_private(
            &self.inputs.path().join("service-recovery"),
            16384,
        )?);
        let endpoint_evidence = crate::receiver_endpoint::acquire_or_reopen(
            &records,
            &self.trust.original,
            &service_kit,
            request
                .coordinator
                .parent()
                .ok_or(WalletError::Permissions)?,
            crate::pndr_owner_restore::shared_restore_finished(&self.directory)?,
        )?;
        if let Some(evidence) = &endpoint_evidence {
            evidence.retain(&records)?;
        }
        let path = self.directory.join(READY);
        let completed = if crate::pndr_owner_restore::shared_restore_finished(&self.directory)? {
            read_record(&records, &path, MAX_READY)?
        } else {
            None
        };
        let report = if let Some(bytes) = completed {
            let retained: SharedSelection =
                serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
            if retained.operation != self.operation
                || retained.binding != self.binding
                || retained.request != request_commitment
                || retained.certificate != certificate
                || retained.clock != clock
            {
                return Err(WalletError::RecoveryGuarded);
            }
            retained.report(&self.directory, &epoch)?
        } else {
            crate::pndr_owner_restore::restore_shared_destination(
                request,
                &self.inputs,
                &records,
                &self.wrapping,
                &backend,
                decision,
                &mut |store| check_store(store, &self.leaf, &self.trust),
                &mut |report| {
                    if let Some(evidence) = &endpoint_evidence {
                        evidence.retain(&records)?;
                    }
                    retain_runtime_lock(&self.directory, &records)?;
                    let bytes = serde_json::to_vec(&SharedSelection {
                        operation: self.operation,
                        binding: self.binding,
                        request: request_commitment,
                        certificate,
                        clock: clock.clone(),
                        public_pages: report.public_pages.clone(),
                        writer_generation: report.writer_generation,
                        verified_height: report.verified_height,
                        available_received: report.available_received,
                    })
                    .map_err(|_| WalletError::Artifact)?;
                    retain_record(&records, &path, &bytes, MAX_READY)
                },
            )?
        };
        let inner =
            crate::pndr_owner_restore::read_shared_archive_opening(&records, &self.wrapping)?;
        let owner = SharedOwner {
            report,
            records,
            request: request_commitment,
            certificate,
            clock,
            trust: self.trust,
            leaf: self.leaf,
            inner,
            backend,
            epoch,
            recovered: self.recovered,
            start_admitted: None,
        };
        owner.check_ready()?;
        Ok(owner)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedSelection {
    operation: Id,
    binding: Id,
    request: Id,
    certificate: Id,
    clock: PathBuf,
    public_pages: PathBuf,
    writer_generation: u64,
    verified_height: u64,
    available_received: usize,
}

impl SharedSelection {
    fn report(self, directory: &Path, epoch: &[u8; 40]) -> Result<OwnerRestoreReport> {
        if self.public_pages.parent() != Some(directory)
            || self.writer_generation.to_be_bytes() != epoch[..8]
            || self.verified_height == 0
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(OwnerRestoreReport {
            destination: directory.to_owned(),
            original_inputs: directory.join("owner"),
            indexed_wallet: directory.join("reconstruction/restored/data"),
            keyring: directory.join("reconstruction/restored/keyring"),
            writer_context: directory.join("writer-context"),
            public_pages: self.public_pages,
            history_cache: directory.join("history-cache"),
            verified_height: self.verified_height,
            writer_generation: self.writer_generation,
            available_received: self.available_received,
            disk_reopened: true,
            history_policy: "STRICT_EXACT_RETAINED_TRANSCRIPTS",
        })
    }
}

fn check_store(store: &mut WalletStore, leaf: &Id, trust: &KitTrust) -> Result<()> {
    if store.seed_copy()?.as_slice() != leaf
        || crate::wallet_store::pndr_recovery::joint_enrollment(store)?.0 != trust.original
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn runtime_lock(directory: &Path, create: bool) -> Result<(File, [u8; 16])> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let lock = OpenOptions::new()
        .create_new(create)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(directory.join(LOCK))
        .map_err(|_| WalletError::RecoveryGuarded)?;
    let stat = lock.metadata().map_err(|_| WalletError::Io)?;
    if !stat.is_file()
        || stat.uid() != unsafe { libc::geteuid() }
        || stat.mode() & 0o7777 != 0o600
        || stat.nlink() != 1
        || stat.len() != 0
        || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut identity = [0; 16];
    identity[..8].copy_from_slice(&stat.dev().to_be_bytes());
    identity[8..].copy_from_slice(&stat.ino().to_be_bytes());
    Ok((lock, identity))
}

fn retain_runtime_lock(directory: &Path, records: &SelectedRecordKey) -> Result<()> {
    let lock_path = directory.join(LOCK);
    let create = match fs::symlink_metadata(&lock_path) {
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => return Err(WalletError::Permissions),
    };
    let (lock, identity) = runtime_lock(directory, create)?;
    lock.sync_all().map_err(|_| WalletError::Io)?;
    File::open(directory)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| WalletError::Io)?;
    retain_record(
        records,
        &directory.join("shared-owner-lock-selection"),
        &identity,
        16,
    )
}

pub(crate) struct SharedOwner {
    report: OwnerRestoreReport,
    records: SelectedRecordKey,
    request: Id,
    certificate: Id,
    clock: PathBuf,
    trust: KitTrust,
    leaf: Zeroizing<Id>,
    inner: x25519::Identity,
    backend: OriginalBackendCredential,
    epoch: [u8; 40],
    recovered: bool,
    start_admitted: Option<crate::native_session_recovered_master::StartAdmission>,
}

impl SharedOwner {
    pub(crate) fn contact_root(&self) -> Id {
        self.trust.receive_root
    }
    pub(crate) fn admit_recovered_start(
        &mut self,
        admission: crate::native_session_recovered_master::StartAdmission,
    ) -> Result<()> {
        if !self.recovered {
            return Err(WalletError::RecoveryGuarded);
        }
        self.start_admitted = Some(admission);
        Ok(())
    }
    pub(crate) fn revoke_recovered_start(&mut self) {
        self.start_admitted = None;
    }

    pub(crate) fn open_current(
        &self,
        config: &OwnerRuntimeConfig,
        genesis: std::sync::Arc<cec_abci::genesis::ApplicationGenesis>,
        deadline: Instant,
    ) -> Result<crate::CurrentWallet> {
        let (services, lease) = crate::protected_recovered_owner::current_services(
            self,
            &self.report,
            &self.trust,
            config,
            genesis.clone(),
        )?;
        let report = &self.report;
        let (mut wallet, view) = services.reopen_published(
            &report.indexed_wallet,
            &report.keyring,
            self.trust.original[128..]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            Some(deadline),
        )?;
        self.check_ready()?;
        check_store(&mut wallet.store, &self.leaf, &self.trust)?;
        drop(lease);
        Ok(crate::CurrentWallet {
            wallet,
            view,
            genesis: genesis.clone(),
            config: crate::cli::Config {
                wallet_dir: report
                    .indexed_wallet
                    .parent()
                    .ok_or(WalletError::Artifact)?
                    .into(),
                api_address: "127.0.0.1:1".parse().map_err(|_| WalletError::Artifact)?,
                native_observer: config.history_helper.path.as_path().into(),
                engine_genesis_file: config.engine_genesis.path.as_path().into(),
                history_cache: report.history_cache.clone(),
                public_pages_v2: Some(report.public_pages.clone()),
            },
        })
    }

    pub(crate) fn records(&self) -> &SelectedRecordKey {
        &self.records
    }

    pub(crate) fn report(&self) -> &OwnerRestoreReport {
        &self.report
    }

    fn read(&self, path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = read_record(&self.records, path, canonical_record_max(path, max))?
            .ok_or(WalletError::RecoveryGuarded)?;
        if bytes.len() > max {
            return Err(WalletError::Limit);
        }
        Ok(bytes)
    }

    fn pin_bytes(&self, path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        if path.starts_with(self.directory()) {
            self.read(path, max)
        } else {
            crate::protected_worker::require_tmpfs(path.parent().ok_or(WalletError::Permissions)?)?;
            Ok(Zeroizing::new(setup::read(path, max)?.to_vec()))
        }
    }

    pub(crate) fn pin(&self, path: &Path, max: usize) -> Result<PinnedFile> {
        Ok(PinnedFile {
            path: path.to_owned(),
            sha256_hex: hex::encode(Sha256::digest(&*self.pin_bytes(path, max)?)),
        })
    }

    fn check_ready(&self) -> Result<()> {
        let report = &self.report;
        let directory = self.directory();
        require_marker(directory, self.records.vault_id())?;
        require_marker(&report.keyring, self.records.vault_id())?;
        for path in [
            &report.original_inputs,
            &report.indexed_wallet,
            &report.public_pages,
            &report.history_cache,
        ] {
            setup::private_directory(path)?;
        }
        if !report.disk_reopened
            || crate::secret_store::read_private(&directory.join("restore-complete"), 64)?
                != b"CEC-S26-RESTORED-REOPENED\n"
            || self.read(&report.writer_context, 40)?.as_slice() != self.epoch
            || self
                .read(&report.original_inputs.join("original"), 160)?
                .as_slice()
                != self.trust.original
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for marker in [
            crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER,
            crate::pndr_owner_handoff::INCOMPLETE_MARKER,
        ] {
            match fs::symlink_metadata(report.keyring.join(marker)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err(WalletError::RecoveryGuarded),
            }
        }
        let enrollment = self.read(&report.original_inputs.join("enrollment"), 16384)?;
        let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if pair.original != self.trust.original {
            return Err(WalletError::RecoveryGuarded);
        }
        let fence = crate::secret_store::read_private(
            &directory.join("same-pair-fence"),
            pair.capacity.max_body(),
        )?;
        let verified = crate::pndr_owner_restore::committed(&fence, &pair)?;
        let statement = verified.statement();
        if <Id>::from(Sha256::digest(&fence)) != self.certificate
            || statement.kind != cec_core::pndr_publication::FENCE
            || statement.request != self.request
            || statement.generation.checked_add(1) != Some(report.writer_generation)
            || statement.next_session != self.epoch[8..]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    fn check_services(&self, settings: &ServiceSettings) -> Result<()> {
        let report = &self.report;
        let run_root = if profile::is_destination(self.directory()) {
            PathBuf::from(profile::RUN_ROOT)
        } else {
            cec_core::pndr_wallet_w06_s09_binding::shared_run_root(self.directory())
                .ok_or(WalletError::RecoveryGuarded)?
        };
        if settings.endpoint_root != run_root.join("p")
            || settings.enrollment.path
                != if crate::receiver_endpoint::selected(self.records.root()) {
                    report.original_inputs.join("enrollment")
                } else {
                    settings.endpoint_root.join("enrollment")
                }
            || settings.original.path != report.original_inputs.join("original")
            || settings.receive_enrollment.path != report.original_inputs.join("enrollment")
            || settings.recovery_backend.path != report.original_inputs.join("software-backend")
            || settings.writer_context.path != report.writer_context
            || settings.sender_key_cipher.path != report.original_inputs.join("change-key-cipher")
            || settings.discovery_original.path != report.original_inputs.join("receive-discovery")
            || settings.discovery_key_cipher.path
                != report.original_inputs.join("receive-key-cipher")
            || settings.clock != self.clock
            || settings.required_until != self.trust.required_until
            || !matches!(settings.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
            || settings.replacement_bootstrap.is_some()
            || settings.current_local_plan.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}

impl ProtectedRuntimeCustody for SharedOwner {
    fn directory(&self) -> &Path {
        &self.report.destination
    }

    fn check_config(&self, config: &OwnerRuntimeConfig) -> Result<()> {
        self.check_ready()?;
        let report = &self.report;
        let original = self.trust.original;
        if config.owner_root != self.directory()
            || config.wallet_directory
                != report
                    .indexed_wallet
                    .parent()
                    .ok_or(WalletError::Artifact)?
            || config.restored_indexed_directory.as_ref() != Some(&report.indexed_wallet)
            || config.keyring_directory != report.keyring
            || config.history_blocks != report.history_cache
            || config.public_pages != report.public_pages
            || !matches!(config.open_mode, OpenMode::Published)
            || config.expected.network_hex != hex::encode(&original[..32])
            || config.expected.config_hex != hex::encode(&original[32..64])
            || config.expected.profile_hex != hex::encode(&original[64..96])
            || config.expected.genesis_hex != hex::encode(&original[96..128])
            || config.own_contact_root_hex != hex::encode(self.trust.receive_root)
            || config.own_change_root_hex != hex::encode(self.trust.change_root)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::protected_worker::require_tmpfs(
            config.socket.parent().ok_or(WalletError::Permissions)?,
        )?;
        self.check_services(&config.services)
    }

    fn setup_lease(&self) -> Result<File> {
        let (lock, identity) = runtime_lock(self.directory(), false)?;
        if self
            .read(&self.directory().join("shared-owner-lock-selection"), 16)?
            .as_slice()
            != identity
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_ready()?;
        Ok(lock)
    }

    fn check_store(&self, store: &mut WalletStore) -> Result<()> {
        check_store(store, &self.leaf, &self.trust)
    }

    fn read_pin(&self, pin: &PinnedFile, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = self.pin_bytes(&pin.path, max)?;
        if hex::encode(Sha256::digest(&*bytes)) != pin.sha256_hex {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(bytes)
    }

    fn identity(&self) -> &x25519::Identity {
        &self.inner
    }

    fn restored_inputs(&self) -> Option<&Path> {
        Some(&self.report.original_inputs)
    }

    fn restored_history_pin(&self) -> Result<Option<PinnedFile>> {
        let path = self.report.original_inputs.join("history-trust");
        let bytes = self.read(&path, crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES)?;
        Ok(Some(PinnedFile {
            path,
            sha256_hex: hex::encode(Sha256::digest(&*bytes)),
        }))
    }

    fn service_custody(
        &self,
        settings: &ServiceSettings,
    ) -> Result<crate::pndr_owner_services::SelectedServiceCustody> {
        self.check_services(settings)?;
        let mut encrypted_paths = BTreeSet::new();
        for name in [
            "original",
            "enrollment",
            "receive-discovery",
            "change-discovery",
            "receive-key-cipher",
            "change-key-cipher",
            "owner-bootstrap",
            "history-trust",
            "service-recovery",
            "software-backend",
        ] {
            encrypted_paths.insert(self.report.original_inputs.join(name));
        }
        encrypted_paths.insert(self.report.writer_context.clone());
        Ok(crate::pndr_owner_services::SelectedServiceCustody {
            financial_identity: self.inner.clone(),
            backend: self.backend.duplicate_for_worker(),
            records: self.records.clone(),
            encrypted_paths,
        })
    }

    fn recovered_start_admitted(&self) -> bool {
        !self.recovered || self.start_admitted.is_some()
    }
    fn recovered_observation_only(&self) -> bool {
        self.start_admitted
            .as_ref()
            .is_some_and(|a| a.observation_only())
    }
    fn check_effect_capable_start(
        &self,
        store: &mut WalletStore,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        contact: Id,
    ) -> Result<()> {
        if !self.recovered {
            return Ok(());
        }
        if contact != self.contact_root() {
            return Err(WalletError::RecoveryGuarded);
        }
        check_store(store, &self.leaf, &self.trust)?;
        let checkpoint = if self.recovered_observation_only() {
            crate::pndr_owner_backend::recovered_observation_checkpoint(store, view, contact)?
        } else {
            crate::pndr_owner_backend::recovered_start_checkpoint(store, view, contact)?
        };
        if self.start_admitted.as_ref().map(|a| a.checkpoint()) != Some(checkpoint) {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }

    fn shared_writer_epoch(&self) -> Option<[u8; 40]> {
        Some(self.epoch)
    }
}
