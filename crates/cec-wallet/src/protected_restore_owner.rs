//! Same-account restored owner issuance. Only the real original restore engine
//! creates the retained selection; ordinary opening still checks current signed
//! services and authenticates the financial ciphertext with selected custody.
use super::*;
use crate::{
    pndr_owner_restore::{OwnerRestoreReport, OwnerRestoreRequest},
    pndr_owner_runtime::{OwnerRuntimeConfig, PinnedFile, ServiceSettings},
    pndr_recovery_kit::KitTrust,
};
use std::os::{fd::AsRawFd, unix::fs::MetadataExt};

const SELECTION: &str = "restored-owner-selection";
const LOCK_RECORD: &str = "restored-runtime-lock";
const LOCK_FILE: &str = "owner-runtime.lock";
const SELECTION_MAX: usize = 4096;
const LOCK_MAX: usize = 128;
const CHANGE_BUNDLE_MAX: usize = cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64;

/// One native-owned opening. It cannot be serialized or reconstructed from a
/// report. Preview remains read-only; exact Start consent precedes join().
/// Abandoning a prepared B04 action drops its retained opening and guard.
pub(crate) struct RestoredStartScope {
    guard: cec_abci::pndr_publication::B06NativeUseGuard,
    services: std::sync::Arc<crate::pndr_owner_services::PndrOwnerServices>,
    chain: crate::pndr_owner_backend::ChainDispatch,
    deadline: Instant,
}
impl RestoredStartScope {
    pub(crate) fn new(
        guard: cec_abci::pndr_publication::B06NativeUseGuard,
        services: std::sync::Arc<crate::pndr_owner_services::PndrOwnerServices>,
        chain: crate::pndr_owner_backend::ChainDispatch,
        deadline: Instant,
    ) -> Self {
        Self {
            guard,
            services,
            chain,
            deadline,
        }
    }
    /// A later Start call can shorten the retained absolute allowance only.
    pub(crate) fn restrict_start_deadline(
        &mut self,
        deadline: Instant,
    ) -> Result<(Instant, cec_abci::pndr_transport::RequestDeadlineScope)> {
        self.deadline = self.deadline.min(deadline);
        if let Some(parent) = cec_abci::pndr_transport::current_request_deadline() {
            self.deadline = self.deadline.min(parent);
        }
        self.check_start_chain()?;
        let scope = cec_abci::pndr_transport::request_deadline_scope(self.deadline);
        // The actor outlives this thread-local scope, so its own parent
        // allowance must receive the same original-or-shorter deadline.
        Ok((self.deadline, scope))
    }
    /// Revalidate live native trust before repeating a retained Start audit.
    /// The held financial view may legitimately precede the sealed target F.
    pub(crate) fn check_start_chain(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        self.chain.check()
    }
    /// Fresh authority for the SAME held writer, without activating import or
    /// reopening custody. Pinned writer bytes alone establish no currentness.
    pub(crate) fn check_before_join(&self, current: &crate::CurrentWallet) -> Result<()> {
        self.check_start_chain()?;
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(self.deadline);
        self.services
            .read_record(&self.services.config.writer_context, 40)?;
        let head = current.wallet.store.joint_head()?;
        let selected = head.selection_hash().map_err(|_| WalletError::History)?;
        if selected != current.view.selection_hash() {
            return Err(WalletError::JournalRollback);
        }
        let authority = head
            .publication_authority()
            .ok_or(WalletError::RecoveryGuarded)?;
        authority
            .check_retained_epoch(head.keyring_directory())
            .map_err(|_| WalletError::RecoveryGuarded)?;
        // Full current publication certificate/epoch and both freshly
        // challenged provider snapshots remain separate from local epoch DATA.
        authority
            .verify_existing(selected)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.check_start_chain()
    }
    pub(crate) fn join(&self, current: &mut crate::CurrentWallet) -> Result<()> {
        #[cfg(feature = "pndr-local-network-candidate")]
        self.services.advance_b06_startup_history(
            &mut current.wallet,
            &mut current.view,
            self.chain.clone(),
            self.deadline,
            &self.guard,
        )?;
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        return Err(WalletError::RecoveryGuarded);
        #[cfg(feature = "pndr-local-network-candidate")]
        self.check(current)
    }
    pub(crate) fn check(&self, current: &crate::CurrentWallet) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        self.services
            .read_record(&self.services.config.writer_context, 40)?;
        self.chain.check_selected_view(&current.view)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoredSelection {
    schema: String,
    original: Id,
    association: Id,
    context: Id,
    request: Id,
    public_pages: PathBuf,
    verified_height: u64,
    writer_generation: u64,
    available_received: usize,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RuntimeLock {
    device: u64,
    inode: u64,
}
fn selected_restore_paths(owner: &Path) -> Result<(&Path, PathBuf)> {
    use cec_core::pndr_dpos_s02_binding as s02;
    use cec_core::{pndr_dpos_b06_binding as b06, pndr_wallet_s01b_binding as s01b};
    if let Some(run) = s02::run_for_restored(owner).or_else(|| s02::run_for_owner(owner)) {
        return Ok((run, s02::restored_root(run)));
    }
    if owner == Path::new(s01b::OWNER_ROOT) || owner == Path::new(s01b::RESTORED_OWNER_ROOT) {
        Ok((
            Path::new(s01b::RUN_ROOT),
            PathBuf::from(s01b::RESTORED_OWNER_ROOT),
        ))
    } else if owner == Path::new(b06::OWNER_ROOT) || owner == Path::new(b06::RESTORED_OWNER_ROOT) {
        // SelectedOwner's authenticated allocation/context owns this root.
        // The checked runtime/history permit separately binds its B06 context.
        Ok((
            Path::new(b06::RUN_ROOT),
            PathBuf::from(b06::RESTORED_OWNER_ROOT),
        ))
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn record_read(records: &SelectedRecordKey, path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    crate::private_authority_store::read_selected_protected(path, max, records)
        .map_err(|_| WalletError::RecoveryGuarded)?
        .map(Zeroizing::new)
        .ok_or(WalletError::RecoveryGuarded)
}
fn retain_record(records: &SelectedRecordKey, path: &Path, bytes: &[u8], max: usize) -> Result<()> {
    crate::private_authority_store::accept_protected(path, bytes, max, records, |old| {
        if old.is_some_and(|old| old != bytes) {
            return Err(std::io::Error::other("RESTORED_SELECTION_CHANGED"));
        }
        Ok(())
    })
    .map_err(|_| WalletError::RecoveryGuarded)
}
fn report_layout(report: &OwnerRestoreReport, dest: &Path) -> Result<()> {
    if report.destination != dest
        || report.original_inputs != dest.join("owner")
        || report.indexed_wallet != dest.join("reconstruction/restored/data")
        || report.keyring != dest.join("reconstruction/restored/keyring")
        || report.writer_context != dest.join("writer-context")
        || report.history_cache != dest.join("history-cache")
        || report.public_pages.parent() != Some(dest)
        || report
            .public_pages
            .file_name()
            .and_then(|n| n.to_str())
            .is_none_or(|name| name != "public-pages" && !name.starts_with("public-pages-resume-"))
        || report.verified_height == 0
        || report.writer_generation == 0
        || !report.disk_reopened
        || report.history_policy != "STRICT_EXACT_RETAINED_TRANSCRIPTS"
    {
        return Err(WalletError::RecoveryGuarded);
    }
    for path in [
        dest,
        &report.original_inputs,
        &report.indexed_wallet,
        &report.keyring,
        &report.public_pages,
        &report.history_cache,
    ] {
        setup::private_directory(path)?;
    }
    Ok(())
}
fn lock_file(create: bool, destination: &Path) -> Result<File> {
    let path = destination.join(LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(create)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(path)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    let m = file.metadata().map_err(|_| WalletError::Io)?;
    if !m.is_file()
        || m.nlink() != 1
        || m.len() != 0
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(file)
}
fn lock_identity(file: &File) -> Result<RuntimeLock> {
    let m = file.metadata().map_err(|_| WalletError::Io)?;
    Ok(RuntimeLock {
        device: m.dev(),
        inode: m.ino(),
    })
}

impl SelectedOwner {
    /// Restore this original account using its actual saved encrypted artifacts.
    /// This explicitly depends on the authenticated source vault custody.
    pub(crate) fn restore(
        mut self,
        request: OwnerRestoreRequest,
        trust: &KitTrust,
        card: &Path,
        destination_records: SelectedRecordKey,
        resume_existing: bool,
    ) -> Result<Self> {
        let (_, destination) = selected_restore_paths(&self.directory)?;
        if self.restored.is_some()
            || !self.enrolled
            || request.destination != destination
            || !self.records.same_account_scope(&destination_records)
            || destination_records.vault_id() != self.vault_id
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let change_bundle = cec_core::pndr_dpos_s02_binding::run_for_owner(&self.directory)
            .map(|_| {
                record_read(
                    &self.records,
                    &self.directory.join("change-bundle"),
                    CHANGE_BUNDLE_MAX,
                )
            })
            .transpose()?;
        let report = self.with_kit_custody(trust, |custody| {
            crate::pndr_owner_restore::restore_protected(
                request,
                custody,
                card,
                &destination_records,
                resume_existing,
            )
        })?;
        report_layout(&report, &destination)?;
        // No runtime lock or selection is created until the real engine has
        // fenced, audited, closed and normally reopened the original account.
        let lock_path = destination.join(LOCK_FILE);
        let retained_lock = match fs::symlink_metadata(&lock_path) {
            Ok(_) => lock_file(false, &destination)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                for suffix in [
                    LOCK_RECORD.to_owned(),
                    format!("{LOCK_RECORD}.authority-stage"),
                    format!("{LOCK_RECORD}.authority-lock"),
                ] {
                    if fs::symlink_metadata(destination.join(suffix)).is_ok() {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
                let file = lock_file(true, &destination)?;
                file.sync_all().map_err(|_| WalletError::Io)?;
                File::open(&destination)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| WalletError::Io)?;
                file
            }
            Err(_) => return Err(WalletError::Io),
        };
        let lock = serde_json::to_vec(&lock_identity(&retained_lock)?)
            .map_err(|_| WalletError::Artifact)?;
        retain_record(
            &destination_records,
            &destination.join(LOCK_RECORD),
            &lock,
            LOCK_MAX,
        )?;
        if let Some(bundle) = change_bundle {
            retain_record(
                &destination_records,
                &destination.join("change-bundle"),
                &bundle,
                CHANGE_BUNDLE_MAX,
            )?;
        }
        let selection = RestoredSelection {
            schema: "cec-selected-restored-owner-v1".into(),
            original: Sha256::digest(self.original.0).into(),
            association: self.association,
            context: self.context,
            request: self.request_digest,
            public_pages: report.public_pages.clone(),
            verified_height: report.verified_height,
            writer_generation: report.writer_generation,
            available_received: report.available_received,
        };
        retain_record(
            &destination_records,
            &destination.join("setup-secrets"),
            &self.secrets,
            224,
        )?;
        retain_record(
            &destination_records,
            &destination.join(SELECTION),
            &serde_json::to_vec(&selection).map_err(|_| WalletError::Artifact)?,
            SELECTION_MAX,
        )?;
        self.directory = destination;
        self.records = destination_records;
        self.restored = Some(report);
        self.restored_check_ready()?;
        drop(retained_lock);
        Ok(self)
    }

    /// Reissue only an already completed, durably selected same-account restore.
    /// The descriptor is DATA; current authority and financial opening are still
    /// required before the returned capability can start an owner actor.
    pub(crate) fn reopen_recovered(
        mut self,
        dest: &Path,
        records: SelectedRecordKey,
    ) -> Result<Self> {
        let (_, destination) = selected_restore_paths(&self.directory)?;
        if self.restored.is_some()
            || dest != destination
            || !self.enrolled
            || !self.records.same_account_scope(&records)
            || records.vault_id() != self.vault_id
        {
            return Err(WalletError::RecoveryGuarded);
        }
        require_marker(dest, self.vault_id)?;
        let selection: RestoredSelection = serde_json::from_slice(&record_read(
            &records,
            &dest.join(SELECTION),
            SELECTION_MAX,
        )?)
        .map_err(|_| WalletError::Artifact)?;
        if selection.schema != "cec-selected-restored-owner-v1"
            || selection.original != <Id>::from(Sha256::digest(self.original.0))
            || selection.association != self.association
            || selection.context != self.context
            || selection.request != self.request_digest
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let report = OwnerRestoreReport {
            destination: dest.into(),
            original_inputs: dest.join("owner"),
            indexed_wallet: dest.join("reconstruction/restored/data"),
            keyring: dest.join("reconstruction/restored/keyring"),
            writer_context: dest.join("writer-context"),
            public_pages: selection.public_pages,
            history_cache: dest.join("history-cache"),
            verified_height: selection.verified_height,
            writer_generation: selection.writer_generation,
            available_received: selection.available_received,
            disk_reopened: true,
            history_policy: "STRICT_EXACT_RETAINED_TRANSCRIPTS",
        };
        report_layout(&report, &destination)?;
        self.directory = dest.into();
        self.records = records;
        self.restored = Some(report);
        self.restored_check_ready()?;
        let lease = self.restored_setup_lease()?;
        drop(lease);
        Ok(self)
    }

    pub(crate) fn restored_check_ready(&self) -> Result<()> {
        let (_, destination) = selected_restore_paths(&self.directory)?;
        let report = self.restored.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        report_layout(report, &destination)?;
        if self.directory != report.destination || !self.enrolled {
            return Err(WalletError::RecoveryGuarded);
        }
        require_marker(&self.directory, self.vault_id)?;
        require_marker(&report.keyring, self.vault_id)?;
        if crate::secret_store::read_private(&self.directory.join("restore-complete"), 64)?
            != b"CEC-S26-RESTORED-REOPENED\n"
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for name in [
            crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER,
            crate::pndr_owner_handoff::INCOMPLETE_MARKER,
        ] {
            match fs::symlink_metadata(report.keyring.join(name)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err(WalletError::RecoveryGuarded),
            }
        }
        if self
            .read(&self.directory.join("setup-secrets"), 224)?
            .as_slice()
            != self.secrets.as_slice()
            || self
                .read(&report.original_inputs.join("original"), 160)?
                .as_slice()
                != self.original.0
            || crate::secret_store::read_private(&report.keyring.join("llwr-wallet-id"), 32)?
                .as_slice()
                != &self.original.0[128..]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let enrollment = self.read(&report.original_inputs.join("enrollment"), 16384)?;
        let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if pair.original != self.original.0 {
            return Err(WalletError::RecoveryGuarded);
        }
        let fence_bytes = crate::secret_store::read_private(
            &self.directory.join("same-pair-fence"),
            pair.capacity.max_body(),
        )?;
        let fence = crate::pndr_owner_restore::committed(&fence_bytes, &pair)?;
        let statement = fence.statement();
        let writer = self.read(&report.writer_context, 40)?;
        if statement.kind != cec_core::pndr_publication::FENCE
            || statement.native.parent != statement.native.head
            || statement.generation.checked_add(1) != Some(report.writer_generation)
            || writer.len() != 40
            || u64::from_be_bytes(writer[..8].try_into().map_err(|_| WalletError::Artifact)?)
                != report.writer_generation
            || writer[8..] != statement.next_session
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(crate) fn restored_setup_lease(&self) -> Result<File> {
        self.restored_check_ready()?;
        let (_, destination) = selected_restore_paths(&self.directory)?;
        let lease = lock_file(false, &destination)?;
        let retained: RuntimeLock =
            serde_json::from_slice(&self.read(&self.directory.join(LOCK_RECORD), LOCK_MAX)?)
                .map_err(|_| WalletError::Artifact)?;
        if retained != lock_identity(&lease)? {
            return Err(WalletError::RecoveryGuarded);
        }
        self.restored_check_ready()?;
        Ok(lease)
    }

    pub(crate) fn restored_service_custody(
        &self,
        settings: &ServiceSettings,
    ) -> Result<crate::pndr_owner_services::SelectedServiceCustody> {
        self.restored_check_ready()?;
        let report = self.restored.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        self.check_restored_services(settings)?;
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
            encrypted_paths.insert(report.original_inputs.join(name));
        }
        encrypted_paths.insert(report.writer_context.clone());
        encrypted_paths.insert(self.directory.join("setup-secrets"));
        if cec_core::pndr_dpos_s02_binding::run_for_restored(&self.directory).is_some() {
            encrypted_paths.insert(self.directory.join("change-bundle"));
        }
        Ok(crate::pndr_owner_services::SelectedServiceCustody {
            financial_identity: self.wrapping.clone(),
            backend: OriginalBackendCredential::from_custody(&self.backend)?,
            records: self.records.clone(),
            encrypted_paths,
        })
    }

    fn check_restored_services(&self, s: &ServiceSettings) -> Result<()> {
        let r = self.restored.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if s.endpoint_root != selected_restore_paths(&self.directory)?.0.join("p")
            || s.original.path != r.original_inputs.join("original")
            || s.receive_enrollment.path != r.original_inputs.join("enrollment")
            || s.recovery_backend.path != r.original_inputs.join("software-backend")
            || s.writer_context.path != r.writer_context
            || s.sender_key_cipher.path != r.original_inputs.join("change-key-cipher")
            || s.discovery_original.path != r.original_inputs.join("receive-discovery")
            || s.discovery_key_cipher.path != r.original_inputs.join("receive-key-cipher")
            || s.current_local_plan.is_some()
            || s.replacement_bootstrap.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(crate) fn restored_check_config(&self, c: &OwnerRuntimeConfig) -> Result<()> {
        self.restored_check_ready()?;
        let r = self.restored.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if c.schema != crate::pndr_owner_runtime::SCHEMA
            || c.owner_root != self.directory
            || c.wallet_directory != r.indexed_wallet.parent().ok_or(WalletError::Artifact)?
            || c.restored_indexed_directory.as_ref() != Some(&r.indexed_wallet)
            || c.keyring_directory != r.keyring
            || c.public_pages != r.public_pages
            || c.history_blocks != r.history_cache
            || !matches!(c.open_mode, crate::pndr_owner_runtime::OpenMode::Published)
            || c.expected.network_hex != hex::encode(&self.original.0[..32])
            || c.expected.config_hex != hex::encode(&self.original.0[32..64])
            || c.expected.profile_hex != hex::encode(&self.original.0[64..96])
            || c.expected.genesis_hex != hex::encode(&self.original.0[96..128])
            || c.own_contact_root_hex != hex::encode(&self.secrets[128..160])
            || c.own_change_root_hex != hex::encode(&self.secrets[192..224])
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_restored_services(&c.services)?;
        if c.socket != selected_restore_paths(&self.directory)?.0.join("r") {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::protected_worker::require_tmpfs(c.socket.parent().ok_or(WalletError::Permissions)?)?;
        Ok(())
    }

    pub(crate) fn restored_open_current(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        deadline: Instant,
    ) -> Result<crate::CurrentWallet> {
        self.restored_open_current_inner(request, env, settings, deadline, None)
            .map(|(current, _)| current)
    }

    /// The selected SavedKit route opens DATA under a native ReadOnlyOpen
    /// restriction. Its Start caller retains this token through policy checks;
    /// only the normal runtime later performs the exact sealed-F history join.
    pub(crate) fn restored_open_current_guarded(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        deadline: Instant,
        authority: std::sync::Arc<crate::interactive_authority::InteractiveAuthority>,
    ) -> Result<(crate::CurrentWallet, Option<RestoredStartScope>)> {
        if !(env.genesis.ledger().descriptor().dpos_b06_local()
            || env.genesis.ledger().descriptor().dpos_b04_local()
            || env.genesis.ledger().descriptor().dpos_s02_candidate())
        {
            return self
                .restored_open_current(request, env, settings, deadline)
                .map(|current| (current, None));
        }
        self.restored_open_current_inner(request, env, settings, deadline, Some(authority))
    }

    fn restored_open_current_inner(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        deadline: Instant,
        authority: Option<std::sync::Arc<crate::interactive_authority::InteractiveAuthority>>,
    ) -> Result<(crate::CurrentWallet, Option<RestoredStartScope>)> {
        // The original exact setup request still binds the selected leaf and
        // public helper/genesis pins. Restoring creates no new setup intent.
        if <Id>::from(Sha256::digest(setup::protected_request_bytes_for_owner(
            request,
            env,
            self.public_owner()?,
        )?)) != self.request_digest
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.restored_check_ready()?;
        self.check_restored_services(settings)?;
        for (pin, max) in [
            (&settings.original, 160),
            (&settings.enrollment, 16384),
            (&settings.receive_enrollment, 16384),
            (&settings.writer_context, 40),
            (&settings.recovery_backend, 234),
            (&settings.sender_key_cipher, 65536),
            (&settings.discovery_original, 4096),
            (&settings.discovery_key_cipher, 65536),
        ] {
            self.pinned(pin, max)?;
        }
        let lease = self.restored_setup_lease()?;
        let report = self.restored.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let worker = |pin: &PinnedFile| pin.worker().map_err(|_| WalletError::Artifact);
        let recipients = settings
            .recipients
            .iter()
            .map(|(route, recipient)| {
                let route: Id = hex::decode(route)
                    .map_err(|_| WalletError::Artifact)?
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?;
                self.pinned(&recipient.enrollment, 16384)?;
                self.pinned(&recipient.key_cipher, 65536)?;
                Ok((
                    route,
                    crate::pndr_owner_services::RecipientServiceConfig {
                        enrollment: recipient.enrollment.path.clone(),
                        key_cipher: recipient.key_cipher.path.clone(),
                    },
                ))
            })
            .collect::<Result<_>>()?;
        let services = crate::pndr_owner_services::PndrOwnerServices::new_protected(
            crate::pndr_owner_services::OwnerServiceConfig {
                current_local_plan: None,
                replacement_bootstrap: None,
                archive_codec: settings.archive_codec.into(),
                owner_root: self.directory.clone(),
                original: settings.original.path.clone(),
                receive_enrollment: settings.receive_enrollment.path.clone(),
                recovery_backend: settings.recovery_backend.path.clone(),
                endpoint_root: settings.endpoint_root.clone(),
                writer_context: settings.writer_context.path.clone(),
                clock: settings.clock.clone(),
                recipients,
                sender_key_cipher: settings.sender_key_cipher.path.clone(),
                discovery_original: settings.discovery_original.path.clone(),
                discovery_key_cipher: settings.discovery_key_cipher.path.clone(),
                archive_worker: worker(&settings.archive_worker)?,
                archive_verifier: worker(&settings.archive_verifier)?,
                envelope_worker: worker(&settings.envelope_worker)?,
                provider_worker: worker(&settings.provider_worker)?,
                current_discovery_worker: settings
                    .current_discovery_worker
                    .as_ref()
                    .map(worker)
                    .transpose()?,
                directory_floor: None,
                history_helper: crate::pndr_owner_services::WorkerPin {
                    path: env.history_helper.into(),
                    sha256: Sha256::digest(
                        fs::read(env.history_helper).map_err(|_| WalletError::Io)?,
                    )
                    .into(),
                },
                engine_genesis: env.engine_genesis.into(),
                history_blocks: report.history_cache.clone(),
                public_pages: report.public_pages.clone(),
                required_until: settings.required_until,
            },
            env.genesis.clone(),
            self.restored_service_custody(settings)?,
        )?;
        let services = if env.genesis.ledger().descriptor().dpos_b06_local()
            || env.genesis.ledger().descriptor().dpos_b04_local()
            || env.genesis.ledger().descriptor().dpos_s02_candidate()
        {
            // restored_check_ready authenticated these exact bytes against the
            // retained original FENCE, not a caller-selected epoch.
            let epoch: [u8; 40] = self
                .read(&report.writer_context, 40)?
                .as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            services.with_pinned_writer(epoch)?
        } else {
            services
        };
        let services = std::sync::Arc::new(services);
        let wallet_id = self.original.0[128..]
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        #[allow(unused_mut)]
        let mut native_use: Option<RestoredStartScope> = None;
        #[cfg(feature = "pndr-local-network-candidate")]
        let opened = if let Some(authority) = authority {
            let chain = crate::pndr_owner_backend::ChainDispatch::capture_startup(
                authority,
                env.genesis.clone(),
            )?;
            let (opened, guard) = services.reopen_b06_for_start(
                &report.indexed_wallet,
                &report.keyring,
                wallet_id,
                deadline,
                chain.clone(),
            )?;
            native_use = Some(RestoredStartScope {
                guard,
                services: services.clone(),
                chain,
                deadline,
            });
            Ok(opened)
        } else {
            services.reopen_published(
                &report.indexed_wallet,
                &report.keyring,
                wallet_id,
                Some(deadline),
            )
        };
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        if authority.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let opened = services.reopen_published(
            &report.indexed_wallet,
            &report.keyring,
            wallet_id,
            Some(deadline),
        );
        let (mut wallet, view) = opened?;
        self.restored_check_ready()?;
        self.check_store(&mut wallet.store)?;
        drop(lease);
        Ok((
            crate::CurrentWallet {
                wallet,
                view,
                genesis: env.genesis.clone(),
                config: crate::cli::Config {
                    wallet_dir: report
                        .indexed_wallet
                        .parent()
                        .ok_or(WalletError::Artifact)?
                        .into(),
                    api_address: "127.0.0.1:1".parse().map_err(|_| WalletError::Artifact)?,
                    native_observer: env.history_helper.into(),
                    engine_genesis_file: env.engine_genesis.into(),
                    history_cache: report.history_cache.clone(),
                    public_pages_v2: Some(report.public_pages.clone()),
                },
            },
            native_use,
        ))
    }

    /// Adapt an existing pinned launch configuration to the actual restored
    /// layout. Worker, release, genesis and profile pins remain the original ones.
    pub fn configure_restored(&self, mut c: OwnerRuntimeConfig) -> Result<OwnerRuntimeConfig> {
        self.restored_check_ready()?;
        let r = self.restored.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let pin = |path: PathBuf, max| -> Result<PinnedFile> {
            Ok(PinnedFile {
                sha256_hex: hex::encode(Sha256::digest(&*self.read(&path, max)?)),
                path,
            })
        };
        c.owner_root = self.directory.clone();
        c.wallet_directory = r
            .indexed_wallet
            .parent()
            .ok_or(WalletError::Artifact)?
            .into();
        c.restored_indexed_directory = Some(r.indexed_wallet.clone());
        c.keyring_directory = r.keyring.clone();
        c.public_pages = r.public_pages.clone();
        c.history_blocks = r.history_cache.clone();
        c.socket = selected_restore_paths(&self.directory)?.0.join("r");
        c.open_mode = crate::pndr_owner_runtime::OpenMode::Published;
        c.services.original = pin(r.original_inputs.join("original"), 160)?;
        c.services.receive_enrollment = pin(r.original_inputs.join("enrollment"), 16384)?;
        c.services.recovery_backend = pin(r.original_inputs.join("software-backend"), 234)?;
        c.services.writer_context = pin(r.writer_context.clone(), 40)?;
        c.services.sender_key_cipher = pin(r.original_inputs.join("change-key-cipher"), 65536)?;
        c.services.discovery_original = pin(r.original_inputs.join("receive-discovery"), 4096)?;
        c.services.discovery_key_cipher = pin(r.original_inputs.join("receive-key-cipher"), 65536)?;
        c.services.current_local_plan = None;
        c.services.replacement_bootstrap = None;
        c.services.recipients.clear();
        c.history_target = Some(r.verified_height);
        self.restored_check_config(&c)?;
        Ok(c)
    }
}
