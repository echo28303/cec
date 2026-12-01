//! Explicit local copy acquisition and mutation; display uses cached facts only.
use super::*;
use crate::native_restore_staging::RestoreExpectations;
pub use crate::protected_setup::copies::CopyFailure;
use crate::protected_setup::copies::{
    CopyCapture, CopyChange, CopyMutation, CopySnapshot, CopyStore,
};
use crate::wallet_recovery_package::{
    OfflineChecker,
    portable::{InactiveImport, MethodMaterial},
};
use portable::SavedCopyExpectation;

/// Session-owned protected bookkeeping, never a file-opening or spending grant.
pub struct CopyRecords {
    pub(super) store: CopyStore,
    pub(super) snapshot: CopySnapshot,
    authority: Arc<InteractiveAuthority>,
    session: Session,
    refresh: ObservationState,
    pending: Option<(Id, Option<Id>)>,
}
impl std::fmt::Debug for CopyRecords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CopyRecords([REDACTED])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CopyVerificationView {
    pub operation: Id,
    /// Local system-clock milliseconds since Unix epoch; historical DATA only.
    pub observed_unix_ms: u64,
    pub method: OpeningMethod,
    pub slot: [u8; 16],
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub enum CopyCheckState {
    Prepared,
    Saved,
    Verified,
    Failed,
}
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct SavedCopyView {
    pub original_operation: Id,
    pub latest_operation: Id,
    pub latest_observed_unix_ms: u64,
    pub latest_failure: Option<CopyFailure>,
    pub enrolled_methods: Vec<OpeningMethod>,
    pub reference: Id,
    pub label: String,
    pub package_id: Id,
    pub body_version: u8,
    pub content_digest: Id,
    pub ciphertext_digest: Option<Id>,
    pub ciphertext_len: Option<u64>,
    pub catalog_generation: u64,
    pub personal: Option<crate::personal_records::PersonalSummary>,
    pub latest: CopyCheckState,
    pub last_success: Option<CopyVerificationView>,
    pub financial_adoption: MaterialState,
    pub complete_set: MaterialState,
    pub service_availability: MaterialState,
    pub restored: bool,
    pub independent_survival_established: bool,
}
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct CopyRecordsView {
    pub pending_operation: Option<Id>,
    pub pending_copy: Option<Id>,
    pub copies: Vec<SavedCopyView>,
    pub postponed: bool,
    pub refresh: ObservationState,
    pub clock_basis: String,
}
impl std::fmt::Debug for SavedCopyView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SavedCopyView([REDACTED])")
    }
}
impl std::fmt::Debug for CopyRecordsView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CopyRecordsView([REDACTED])")
    }
}

impl NativeWallet {
    pub(super) fn resume_copy_initialization(
        directory: &Path,
        vault_id: Id,
        current: Credential<'_>,
    ) -> Result<(Self, Session)> {
        let mut custody = ProtectedSetup::open_copy_records_custody(
            directory,
            vault_id,
            borrow_credential(&current),
        )?;
        custody.resume_copy_records(current)?;
        let generation = custody.generation();
        let protected = custody.is_protected()?;
        let check = custody.configuration_check()?;
        drop(custody);
        Self::from_authenticated(
            directory, vault_id, generation, protected, None, false, check,
        )
    }
    pub(super) fn check_copies(&self, session: &Session, records: &CopyRecords) -> Result<()> {
        self.authority.check_session(session).map_err(refused)?;
        if !Arc::ptr_eq(&self.authority, &records.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .check_session(&records.session)
            .map_err(refused)
    }
    pub fn open_copy_records(
        &mut self,
        session: &Session,
        current: Credential<'_>,
    ) -> Result<CopyRecords> {
        self.authority.check_session(session).map_err(refused)?;
        let transition = self
            .authority
            .begin_configuration_transition(session)
            .map_err(refused)?;
        let mut custody = ProtectedSetup::open_copy_records_custody(
            &self.directory,
            self.vault_id,
            borrow_credential(&current),
        )?;
        if custody.generation() != self.configuration_generation
            || custody.is_protected()? != self.protected
        {
            return Err(WalletError::JournalRollback);
        }
        let store = custody.open_copy_records(current)?;
        let generation = custody.generation();
        if generation != self.configuration_generation {
            self.authority
                .commit_configuration_transition(
                    transition,
                    configuration(generation),
                    custody.is_protected()?,
                    custody.configuration_check()?,
                )
                .map_err(refused)?;
            self.configuration_generation = generation;
        }
        let (snapshot, pending) = store.snapshot_for_reconciliation(|| {
            self.authority.check_session(session).map_err(refused)
        })?;
        drop(custody);
        self.authority
            .publish_session(session, || CopyRecords {
                store,
                snapshot,
                authority: self.authority.clone(),
                session: session.clone(),
                pending,
                refresh: if pending.is_some() {
                    ObservationState::Guarded
                } else {
                    ObservationState::RetainedLocal
                },
            })
            .map_err(refused)
    }
    pub(super) fn mutate_copies(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        operation: Id,
        change: CopyChange,
    ) -> Result<()> {
        self.check_copies(session, records)?;
        let command = CopyMutation {
            operation,
            expected_parent: records
                .snapshot
                .operation_parent(operation)
                .unwrap_or_else(|| records.snapshot.digest()),
            change,
        };
        let snapshot = records
            .store
            .mutate(&command, || self.check_copies(session, records))?;
        self.authority
            .publish_session(session, || {
                records.snapshot = snapshot;
                records.refresh = ObservationState::RetainedLocal;
                records.pending = None;
            })
            .map_err(refused)
    }
    /// Register independently retained expectations from the original owning
    /// native preview. It records Prepared, without claiming any saved bytes.
    pub fn register_saved_copy(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        action: &PortableRecoveryAction,
        operation: Id,
        copy: Id,
        label: &str,
    ) -> Result<CopyRecordsView> {
        self.check_copies(session, records)?;
        action.check_copy_session(self)?;
        let expectation = action.copy_expectation()?;
        let capture = CopyCapture::new(action.package_id(), 3, expectation.encode()?.to_vec())?;
        action.retain_copy_plan(self, session)?;
        self.mutate_copies(
            session,
            records,
            operation,
            CopyChange::Prepare {
                capture,
                copy_id: copy,
                path: action.copy_destination().to_owned(),
                label: label.to_owned(),
            },
        )?;
        self.copy_list(session, records)
    }
    /// A second path starts without a receipt, even for identical ciphertext.
    pub fn register_copy_location(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        original_copy: Id,
        new_copy: Id,
        operation: Id,
        path: &Path,
        label: &str,
    ) -> Result<CopyRecordsView> {
        self.check_copies(session, records)?;
        let old = records.snapshot.copy(original_copy)?;
        let capture = records.snapshot.capture(old.capture)?.clone();
        self.mutate_copies(
            session,
            records,
            operation,
            CopyChange::Prepare {
                capture,
                copy_id: new_copy,
                path: path.to_owned(),
                label: label.to_owned(),
            },
        )?;
        self.copy_list(session, records)
    }
    /// Check that a trusted pick identifies the same exact registered path.
    /// This is selection confirmation only; verification opens the file itself.
    pub fn check_saved_copy_path(
        &self,
        session: &Session,
        records: &CopyRecords,
        copy: Id,
        path: &Path,
    ) -> Result<()> {
        self.check_copies(session, records)?;
        let row = records.snapshot.copy(copy)?;
        if row.path.as_os_str() != path.as_os_str() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_copies(session, records)
    }
    /// Obtain a new exact native review of the registered original. A present
    /// output requires readback. A consumed seal without a retained candidate
    /// is uncertain. Neither condition authorizes another original.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_registered_saved_copy(
        &self,
        session: &Session,
        records: &CopyRecords,
        copy: Id,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<PortableRecoveryAction> {
        self.check_copies(session, records)?;
        if records.pending.is_some() || records.refresh != ObservationState::RetainedLocal {
            return Err(WalletError::PersistenceUncertain);
        }
        let row = records.snapshot.copy(copy)?;
        if row.ciphertext.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let capture = records.snapshot.capture(row.capture)?;
        let parent = row.path.parent().ok_or(WalletError::Permissions)?;
        let action = self.resume_composed_recovery(
            session,
            current,
            own_original,
            capture.package_id,
            parent,
            checker,
            helpers,
        )?;
        if action.destination().as_os_str() != row.path.as_os_str()
            || action.copy_expectation()?.encode()?.as_slice() != capture.expectations.as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        action.check_copy_resume_output()?;
        self.authority
            .publish_session(session, || action)
            .map_err(refused)
    }
    /// Retain a private, independent restore input from the actual protected
    /// verification history. It still needs a separately trusted digest at
    /// restore time, and it grants no current availability or spendability.
    /// Exact retries preserve the same file and refuse an occupied mismatch.
    pub fn retain_saved_copy_expectations(
        &self,
        session: &Session,
        records: &CopyRecords,
        copy: Id,
        path: &Path,
    ) -> Result<Id> {
        self.check_copies(session, records)?;
        if path.starts_with(&self.directory)
            || records.pending.is_some()
            || records.refresh != ObservationState::RetainedLocal
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let row = records.snapshot.copy(copy)?;
        let receipt = row
            .last_success
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let capture = records.snapshot.capture(row.capture)?;
        let expected = SavedCopyExpectation::decode(&capture.expectations)?;
        let restore = RestoreExpectations::new(
            expected.plan,
            expected.intended,
            expected.preview,
            receipt.digest,
            receipt.len,
        )?;
        self.authority
            .publish_session(session, || restore.retain_selected(path))
            .map_err(refused)?
    }
    /// Save through the existing frozen candidate/seal-marker path. The result
    /// remains Saved until a separate owning file opening succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn export_saved_copy_composed(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        copy: Id,
        action: PortableRecoveryAction,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        acquire: impl FnOnce(
            &crate::wallet_recovery_package::portable::PortablePlan,
            Instant,
            &dyn Fn() -> Result<()>,
        ) -> Result<Vec<MethodMaterial>>,
    ) -> Result<Id> {
        self.check_copies(session, records)?;
        let row = records.snapshot.copy(copy)?;
        let expected = records.snapshot.capture(row.capture)?;
        if row.path != action.copy_destination()
            || expected.expectations.as_slice() != action.copy_expectation()?.encode()?.as_slice()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let path = row.path.clone();
        let digest = self.export_composed_recovery(
            session,
            action,
            current,
            own_original,
            checker,
            helpers,
            acquire,
        )?;
        let raw = crate::wallet_recovery_package::files::read(
            &path,
            crate::wallet_recovery_package::MAX_CIPHERTEXT,
        )?;
        if Id::from(Sha256::digest(&raw)) != digest {
            return Err(WalletError::RecoveryGuarded);
        }
        self.record_saved_copy(session, records, copy, digest, raw.len() as u64)?;
        self.authority
            .publish_session(session, || digest)
            .map_err(refused)
    }
    /// Reconcile landed bytes and the same Saved bookkeeping operation after
    /// an uncertain export. The current source factor unlocks the original
    /// frozen candidate only. Missing/mismatched output remains guarded.
    pub fn reconcile_exported_saved_copy(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        copy: Id,
        current: Credential<'_>,
        own_original: Option<&setup::CreateWallet>,
    ) -> Result<CopyRecordsView> {
        self.check_copies(session, records)?;
        let row = records.snapshot.copy(copy)?;
        let capture = records.snapshot.capture(row.capture)?;
        let expected = SavedCopyExpectation::decode(&capture.expectations)?;
        let (digest, len) =
            self.readback_composed_saved(session, current, own_original, &row.path, &expected)?;
        match row.ciphertext {
            None => self.record_saved_copy(session, records, copy, digest, len)?,
            Some(identity) if identity == (digest, len) => (),
            Some(_) => return Err(WalletError::RecoveryGuarded),
        }
        self.copy_list(session, records)
    }
    fn record_saved_copy(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        copy: Id,
        digest: Id,
        len: u64,
    ) -> Result<()> {
        let mut hash = Sha256::new();
        hash.update(b"CEC-W06-SAVED-OBSERVATION-v1");
        hash.update(copy);
        hash.update(digest);
        self.mutate_copies(
            session,
            records,
            hash.finalize().into(),
            CopyChange::Saved {
                copy_id: copy,
                digest,
                len,
            },
        )
    }
    /// Reverify original bytes using the original capture, without recapturing
    /// current source metadata or using local unlock enrollment as a credential.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_saved_copy(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        copy: Id,
        operation: Id,
        material: MethodMaterial,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<InactiveImport> {
        self.verify_saved_copy_with(
            session,
            records,
            copy,
            operation,
            checker,
            helpers,
            |_, check| {
                check()?;
                Ok(material)
            },
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn verify_saved_copy_with(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        copy: Id,
        operation: Id,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        acquire: impl FnOnce(
            &crate::wallet_recovery_package::portable::PortablePlan,
            &dyn Fn() -> Result<()>,
        ) -> Result<MethodMaterial>,
    ) -> Result<InactiveImport> {
        self.check_copies(session, records)?;
        let result = records
            .store
            .snapshot_for_reconciliation(|| self.check_copies(session, records));
        let (selected, pending) = match result {
            Ok(value) => value,
            Err(error) => {
                self.authority
                    .publish_session(session, || records.refresh = ObservationState::Guarded)
                    .map_err(refused)?;
                return Err(error);
            }
        };
        if pending.is_some() || selected.digest() != records.snapshot.digest() {
            self.authority
                .publish_session(session, || {
                    records.pending = pending;
                    records.refresh = ObservationState::Guarded;
                })
                .map_err(refused)?;
            return Err(WalletError::PersistenceUncertain);
        }
        // A repeated operation uses explicit reconciliation, which returns the
        // original observation without another credential/KDF or timestamp.
        if selected.operation_parent(operation).is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let row = records.snapshot.copy(copy)?;
        let path = row.path.clone();
        let expected =
            SavedCopyExpectation::decode(&records.snapshot.capture(row.capture)?.expectations)?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let check = || {
            self.check_copies(session, records)?;
            if Instant::now() >= deadline {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(())
        };
        let result = (|| {
            let material = acquire(&expected.plan, &check)?;
            check()?;
            let package = crate::wallet_recovery_package::portable::import_file_with_imports(
                &path,
                &expected.plan,
                material,
                &expected.intended,
                &expected.preview,
                checker,
                helpers,
            )?;
            check()?;
            Ok(package)
        })();
        match result {
            Ok(package) => {
                let result = records.store.verify(
                    operation,
                    records.snapshot.digest(),
                    copy,
                    package.saved_file_verification()?,
                    || self.check_copies(session, records),
                );
                let snapshot = match result {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        self.retain_copy_failure(session, records, operation, copy, &error)?;
                        return Err(error);
                    }
                };
                self.authority
                    .publish_session(session, || {
                        records.snapshot = snapshot;
                        records.refresh = ObservationState::RetainedLocal;
                        records.pending = None;
                        package
                    })
                    .map_err(refused)
            }
            Err(error) => {
                // A revoked operation cannot publish even a late error DTO. The
                // original durable history remains available after fresh open.
                self.check_copies(session, records)?;
                self.retain_copy_failure(session, records, operation, copy, &error)?;
                Err(error)
            }
        }
    }
    fn retain_copy_failure(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        operation: Id,
        copy: Id,
        error: &WalletError,
    ) -> Result<()> {
        self.check_copies(session, records)?;
        let result = records
            .store
            .snapshot_for_reconciliation(|| self.check_copies(session, records));
        let (selected, pending) = match result {
            Ok(value) => value,
            Err(error) => {
                self.authority
                    .publish_session(session, || records.refresh = ObservationState::Guarded)
                    .map_err(refused)?;
                return Err(error);
            }
        };
        if pending.is_some()
            || selected.operation_parent(operation).is_some()
            || matches!(error, WalletError::PersistenceUncertain)
        {
            // Preserve admitted bytes and original outcome under uncertainty.
            // Reopening exposes this exact pending original instead of a new
            // current-success claim or a replacement failure candidate.
            return self
                .authority
                .publish_session(session, || {
                    records.snapshot = selected;
                    records.pending = pending;
                    records.refresh = ObservationState::Guarded;
                })
                .map_err(refused);
        }
        self.authority
            .publish_session(session, || records.snapshot = selected)
            .map_err(refused)?;
        self.mutate_copies(
            session,
            records,
            operation,
            CopyChange::Failed {
                copy_id: copy,
                kind: match error {
                    WalletError::Io | WalletError::Permissions => CopyFailure::MissingOrUnavailable,
                    _ => CopyFailure::OpeningRefused,
                },
            },
        )
    }
    /// Finish only the retained original bookkeeping candidate. This does not
    /// re-encrypt, acquire a factor, reopen a package or mint a new observation.
    pub fn reconcile_copy_records(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        operation: Id,
    ) -> Result<CopyRecordsView> {
        self.check_copies(session, records)?;
        let result = records
            .store
            .reconcile(operation, || self.check_copies(session, records));
        let snapshot = match result {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return Err(WalletError::RecoveryGuarded),
            Err(error) => {
                let (snapshot, pending) = records
                    .store
                    .snapshot_for_reconciliation(|| self.check_copies(session, records))?;
                self.authority
                    .publish_session(session, || {
                        records.snapshot = snapshot;
                        records.pending = pending;
                        records.refresh = ObservationState::Guarded;
                    })
                    .map_err(refused)?;
                return Err(error);
            }
        };
        self.authority
            .publish_session(session, || {
                records.snapshot = snapshot;
                records.refresh = ObservationState::RetainedLocal;
                records.pending = None;
            })
            .map_err(refused)?;
        self.copy_list(session, records)
    }
    pub fn postpone_copy_verification(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        operation: Id,
    ) -> Result<CopyRecordsView> {
        self.set_copy_verification_postponed(session, records, operation, true)
    }
    pub fn set_copy_verification_postponed(
        &self,
        session: &Session,
        records: &mut CopyRecords,
        operation: Id,
        postponed: bool,
    ) -> Result<CopyRecordsView> {
        self.mutate_copies(
            session,
            records,
            operation,
            CopyChange::Postpone { postponed },
        )?;
        self.copy_list(session, records)
    }
    /// Explicit protected-record acquisition. A failure retains the prior facts.
    pub fn refresh_copy_records(&self, session: &Session, records: &mut CopyRecords) -> Result<()> {
        self.check_copies(session, records)?;
        let result = records
            .store
            .snapshot_for_reconciliation(|| self.check_copies(session, records));
        self.authority
            .publish_session(session, || match result {
                Ok((snapshot, pending)) => {
                    records.snapshot = snapshot;
                    records.pending = pending;
                    if pending.is_some() {
                        records.refresh = ObservationState::Guarded;
                        Err(WalletError::PersistenceUncertain)
                    } else {
                        records.refresh = ObservationState::RetainedLocal;
                        Ok(())
                    }
                }
                Err(error) => {
                    records.refresh = ObservationState::Guarded;
                    Err(error)
                }
            })
            .map_err(refused)?
    }
    pub(super) fn saved_copy_capture(
        &self,
        session: &Session,
        records: &CopyRecords,
    ) -> Result<Option<super::recovery_inventory::CapturedFacts>> {
        self.check_copies(session, records)?;
        let Some(id) = records.snapshot.last_successful else {
            return Ok(None);
        };
        let row = records.snapshot.copy(id)?;
        let capture = records.snapshot.capture(row.capture)?;
        let expected = SavedCopyExpectation::decode(&capture.expectations)?;
        let fact = row
            .last_success
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let method = match fact.method {
            crate::protected_setup::copies::CopyMethod::Password => OpeningMethod::Password,
            crate::protected_setup::copies::CopyMethod::Hardware => OpeningMethod::Hardware,
            crate::protected_setup::copies::CopyMethod::Passkey => OpeningMethod::Passkey,
        };
        let saved = records.refresh == ObservationState::RetainedLocal
            && matches!(
                row.latest,
                crate::protected_setup::copies::CopyObservation::Verified { .. }
            );
        Ok(Some(super::recovery_inventory::CapturedFacts {
            identity: expected.intended.catalog.clone(),
            accounts: expected
                .intended
                .accounts
                .iter()
                .map(|a| (a.account.clone(), a.allocation.clone()))
                .collect(),
            imports: expected
                .intended
                .current
                .as_ref()
                .map(|c| c.imports.iter().map(|i| i.receipt.clone()).collect())
                .unwrap_or_default(),
            display: CaptureFacts {
                content_digest: expected.preview.content_digest,
                package_id: Some(capture.package_id),
                ciphertext_digest: row.ciphertext.map(|(d, _)| d),
                catalog_generation: expected.intended.catalog.generation,
                metadata_matches: false,
                saved_copy_verified: saved,
                opening_methods: vec![method],
                opening_methods_established: true,
                opened_on_this_platform: true,
                restored: false,
            },
            preview: expected.preview,
            verified_at: None,
        }))
    }
    /// No file I/O, package opening, KDF, credential acquisition or mutation.
    pub fn copy_list(&self, session: &Session, records: &CopyRecords) -> Result<CopyRecordsView> {
        self.check_copies(session, records)?;
        let view = copy_view(records)?;
        self.authority
            .publish_session(session, || view)
            .map_err(refused)
    }
}

fn copy_view(records: &CopyRecords) -> Result<CopyRecordsView> {
    use crate::protected_setup::copies::{CopyMethod, CopyObservation};
    let mut copies = Vec::new();
    for row in records.snapshot.copies() {
        let capture = records.snapshot.capture(row.capture)?;
        let expectation = SavedCopyExpectation::decode(&capture.expectations)?;
        let latest = match row.latest {
            CopyObservation::Prepared { .. } => CopyCheckState::Prepared,
            CopyObservation::Saved { .. } => CopyCheckState::Saved,
            CopyObservation::Verified { .. } => CopyCheckState::Verified,
            CopyObservation::Failed { .. } => CopyCheckState::Failed,
        };
        let (latest_observed_unix_ms, latest_failure) = match row.latest {
            CopyObservation::Prepared {
                observed_at_unix_ms,
            }
            | CopyObservation::Saved {
                observed_at_unix_ms,
            }
            | CopyObservation::Verified {
                observed_at_unix_ms,
            } => (observed_at_unix_ms, None),
            CopyObservation::Failed {
                observed_at_unix_ms,
                kind,
            } => (observed_at_unix_ms, Some(kind)),
        };
        copies.push(SavedCopyView {
            original_operation: row.original_operation,
            latest_operation: row.revision,
            latest_observed_unix_ms,
            latest_failure,
            enrolled_methods: expectation
                .plan
                .methods()
                .map(|m| match m {
                    crate::wallet_recovery_package::portable::MethodDescriptor::Password {
                        ..
                    } => OpeningMethod::Password,
                    crate::wallet_recovery_package::portable::MethodDescriptor::Hardware(..) => {
                        OpeningMethod::Hardware
                    }
                    crate::wallet_recovery_package::portable::MethodDescriptor::Passkey(..) => {
                        OpeningMethod::Passkey
                    }
                })
                .collect(),
            reference: row.id,
            label: row.label.clone(),
            package_id: capture.package_id,
            body_version: capture.body_version,
            content_digest: expectation.preview.content_digest,
            ciphertext_digest: row.ciphertext.map(|(d, _)| d),
            ciphertext_len: row.ciphertext.map(|(_, n)| n),
            catalog_generation: expectation.intended.catalog.generation,
            personal: expectation
                .preview
                .personal
                .as_ref()
                .map(|p| p.snapshot.clone()),
            latest,
            last_success: row.last_success.as_ref().map(|f| CopyVerificationView {
                operation: f.operation,
                observed_unix_ms: f.verified_at_unix_ms,
                method: match f.method {
                    CopyMethod::Password => OpeningMethod::Password,
                    CopyMethod::Hardware => OpeningMethod::Hardware,
                    CopyMethod::Passkey => OpeningMethod::Passkey,
                },
                slot: f.slot,
            }),
            financial_adoption: MaterialState::Unsupported,
            complete_set: MaterialState::Unsupported,
            service_availability: MaterialState::Unknown,
            restored: false,
            independent_survival_established: false,
        });
    }
    Ok(CopyRecordsView { pending_operation: records.pending.map(|p|p.0), pending_copy: records.pending.and_then(|p|p.1), copies, postponed: records.snapshot.postponed, refresh: records.refresh, clock_basis: "Historical local SystemTime; Unix epoch milliseconds; not trusted time or current availability".into() })
}
