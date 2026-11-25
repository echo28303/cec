//! Protected v3 destination custody and explicit promotion admission. Register
//! the lifecycle endpoint before any prompt; Catalog recovery remains separate.
use crate::native_session::{LifecycleEvent, PersonalRecordsView};
use crate::protected_master_recovery::inactive::{InactiveMasterRecovery, SourceBinding};
pub use crate::protected_master_recovery::progress::{
    RecoveryProgressGap, RestoreAccountGap, RestoreAccountRecovery, RestoreObservedCut,
    RestoreRecoveryObservation, RestoreRecoveryStage,
};
use crate::protected_setup::{Credential, Protection};
use crate::wallet_recovery_package::portable::{
    self, MethodDescriptor, MethodMaterial, PortablePlan,
};
use crate::wallet_recovery_package::{
    self as package, IntendedCapture, OfflineChecker, RecoveryPreview,
};
use crate::{Result, WalletError};
use cec_core::Id;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_EXPECTATIONS_BYTES: usize = 8 * 1024 * 1024;

fn require(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn guarded<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}

/// Native trust input retained independently of the saved candidate. Decoding
/// authenticates no provenance: the host must select these from its trusted
/// retained capture, never an adjacent file or the candidate's preview.
#[derive(Clone)]
pub struct RestoreExpectations {
    plan: PortablePlan,
    intended: IntendedCapture,
    approval: RecoveryPreview,
    ciphertext_digest: Id,
    ciphertext_len: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectationsRecord {
    purpose: String,
    version: u16,
    plan: Vec<u8>,
    intended: package::records::IntendedRecord,
    approval: package::records::ApprovalRecord,
    ciphertext_digest: Id,
    ciphertext_len: u64,
}
impl RestoreExpectations {
    pub fn new(
        plan: PortablePlan,
        intended: IntendedCapture,
        approval: RecoveryPreview,
        ciphertext_digest: Id,
        ciphertext_len: u64,
    ) -> Result<Self> {
        require(
            ciphertext_digest != [0; 32]
                && ciphertext_len > 0
                && ciphertext_len <= package::MAX_CIPHERTEXT as u64
                && intended.personal.is_some()
                && approval.personal.is_some()
                && intended.current.is_some()
                && approval.current.is_some(),
        )?;
        Ok(Self {
            plan,
            intended,
            approval,
            ciphertext_digest,
            ciphertext_len,
        })
    }
    pub(crate) fn setup_intended(&self) -> &IntendedCapture {
        &self.intended
    }
    /// Resolve the one supported password method from independently selected
    /// expectations, without consulting the saved package's method metadata.
    pub fn password_slot(&self) -> Result<[u8; 16]> {
        let mut methods = self.plan.methods();
        match (methods.next(), methods.next()) {
            (Some(MethodDescriptor::Password { slot, .. }), None) => Ok(*slot),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
    pub(crate) fn verify_saved(
        &self,
        path: &Path,
        material: MethodMaterial,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<portable::InactiveImport> {
        let inactive = portable::import_file_with_imports(
            path,
            &self.plan,
            material,
            &self.intended,
            &self.approval,
            checker,
            helpers,
        )?;
        let saved = inactive.saved_file_verification()?;
        require(
            saved.body_version() == 3
                && saved.package_id() == self.plan.package_id()
                && saved.ciphertext_digest() == self.ciphertext_digest
                && saved.ciphertext_len() == self.ciphertext_len,
        )?;
        Ok(inactive)
    }
    /// Native private transport only; full trust records are never a UI DTO.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let raw = serde_json::to_vec(&ExpectationsRecord {
            purpose: "cec-inactive-v3-restore-expectations".into(),
            version: 1,
            plan: self.plan.encode(),
            intended: package::records::IntendedRecord::new(&self.intended),
            approval: package::records::ApprovalRecord::new(&self.approval),
            ciphertext_digest: self.ciphertext_digest,
            ciphertext_len: self.ciphertext_len,
        })
        .map_err(guarded)?;
        require(raw.len() <= MAX_EXPECTATIONS_BYTES)?;
        Ok(raw)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        require(raw.len() <= MAX_EXPECTATIONS_BYTES)?;
        let value: ExpectationsRecord = serde_json::from_slice(raw).map_err(guarded)?;
        require(value.purpose == "cec-inactive-v3-restore-expectations" && value.version == 1)?;
        Self::new(
            PortablePlan::decode(&value.plan)?,
            value.intended.intended()?,
            value.approval.approval()?,
            value.ciphertext_digest,
            value.ciphertext_len,
        )
    }
    /// Read the exact private record identified by a digest the caller has
    /// independently retained as trusted. Neither the record nor package
    /// supplies this pin. A matching filename grants no trust.
    pub fn read_selected(path: &Path, expected_digest: Id) -> Result<Self> {
        require(expected_digest != [0; 32])?;
        let raw = package::files::read(path, MAX_EXPECTATIONS_BYTES)?;
        require(Id::from(Sha256::digest(&raw)) == expected_digest)?;
        Self::decode(&raw)
    }
    pub(crate) fn retain_selected(&self, path: &Path) -> Result<Id> {
        use package::files;
        let raw = self.encode()?;
        if files::exists(path)? {
            files::resync(path, &raw)?;
        } else {
            files::publish_new(path, &raw)?;
        }
        Ok(Sha256::digest(&raw).into())
    }
}
struct Life {
    revoked: bool,
    windows: u16,
    catalogs: Vec<crate::native_catalog::CatalogLifecycle>,
}
#[derive(Clone)]
pub struct RestoreLifecycle {
    shared: Arc<Mutex<Life>>,
}
impl RestoreLifecycle {
    pub fn notify(&self, event: LifecycleEvent) -> Result<bool> {
        let mut life = self.shared.lock().map_err(guarded)?;
        match event {
            LifecycleEvent::WindowOpened => {
                life.windows = life
                    .windows
                    .checked_add(1)
                    .filter(|v| *v <= 64)
                    .ok_or(WalletError::Limit)?;
            }
            LifecycleEvent::WindowClosed => {
                life.windows = life.windows.saturating_sub(1);
                if life.windows == 0 {
                    life.revoked = true;
                }
            }
            LifecycleEvent::Minimize
            | LifecycleEvent::ApplicationSwitch
            | LifecycleEvent::ScreenUnlock => {}
            _ => life.revoked = true,
        }
        let revoked = life.revoked;
        let catalogs = life.catalogs.clone();
        drop(life);
        for catalog in catalogs {
            catalog.notify(event)?;
        }
        Ok(revoked)
    }
    pub(crate) fn check(&self) -> Result<()> {
        require(!self.shared.lock().map_err(guarded)?.revoked)
    }
    pub(crate) fn publish<T>(&self, work: impl FnOnce() -> T) -> Result<T> {
        let life = self.shared.lock().map_err(guarded)?;
        require(!life.revoked)?;
        Ok(work())
    }
}
/// A fresh interaction created before acquisition or credential prompts.
pub struct RestoreOpening {
    destination: RestoreDestination,
    context: Option<[Id; 4]>,
    id: Id,
    operation: Id,
    life: RestoreLifecycle,
    deadline: Instant,
    completed: bool,
}
enum RestoreDestination {
    Direct(PathBuf),
    Inspection(Option<(PathBuf, (u64, u64))>),
}
/// Exact native-only confirmation. It contains private scope and target data;
/// it must never be serialized into routine frontend progress.
pub struct RestoreConsent<'a> {
    pub destination: &'a Path,
    pub capture: &'a RecoveryPreview,
    pub password_slot: [u8; 16],
}
pub struct RestorePreview {
    opening: RestoreOpening,
    expectations: RestoreExpectations,
    source_path: PathBuf,
    inactive: portable::InactiveImport,
}
pub struct StagedRestore {
    custody: InactiveMasterRecovery,
    life: RestoreLifecycle,
    recovery: Option<RestoreRecoveryObservation>,
}
impl RestoreOpening {
    pub(crate) fn resume_parked_external_swap(
        &self,
        current: Credential<'_>,
        operation: Id,
        preview: &crate::native_session::ExternalSwapBackupPreview,
        raw: &[u8],
    ) -> Result<Id> {
        self.check()?;
        let source = StagedRestore::external_swap_source(preview);
        self.life.publish(|| {
            InactiveMasterRecovery::resume_external_swap(
                self.destination()?,
                self.id,
                self.operation,
                current,
                operation,
                &source,
                raw,
                &|| require(Instant::now() < self.deadline),
            )
        })?
    }

    pub fn begin(directory: &Path, id: Id, operation: Id) -> Result<Self> {
        require(
            directory.is_absolute()
                && !directory.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::CurDir | std::path::Component::ParentDir
                    )
                }),
        )?;
        Self::new(RestoreDestination::Direct(directory.into()), id, operation)
    }
    /// Create a lifecycle before an Inspect input or credential is obtained,
    /// with no destination selection or custody effect.
    pub fn begin_inspection(id: Id, operation: Id) -> Result<Self> {
        Self::new(RestoreDestination::Inspection(None), id, operation)
    }
    fn new(destination: RestoreDestination, id: Id, operation: Id) -> Result<Self> {
        require(id != [0; 32] && operation != [0; 32])?;
        Ok(Self {
            destination,
            context: None,
            id,
            operation,
            life: RestoreLifecycle {
                shared: Arc::new(Mutex::new(Life {
                    revoked: false,
                    windows: 1,
                    catalogs: Vec::new(),
                })),
            },
            deadline: Instant::now() + Duration::from_secs(120),
            completed: false,
        })
    }
    /// Select the original attempt in a privately chosen destination.
    /// Marker and intent are lookup claims only: open or resume must still
    /// authenticate the exact Vault candidate and its intent digest.
    pub fn begin_existing(directory: &Path) -> Result<(Self, [u8; 16])> {
        let (id, operation, slot) = InactiveMasterRecovery::select_original(directory)?;
        Ok((Self::begin(directory, id, operation)?, slot))
    }
    /// Bind a retry to an operation retained by the native host before the
    /// original staging call. Protected opening still authenticates the intent.
    pub fn require_original_operation(&self, original: Id) -> Result<()> {
        require(self.original_operation()? == original)
    }
    /// Lookup identity only until protected destination authentication passes.
    pub fn original_operation(&self) -> Result<Id> {
        self.check()?;
        require(matches!(self.destination, RestoreDestination::Direct(_)))?;
        Ok(self.operation)
    }
    pub fn lifecycle_handle(&self) -> RestoreLifecycle {
        self.life.clone()
    }
    /// Bind a desktop launch's independently selected network, configuration,
    /// profile and genesis. It must occur before any package or Vault opening.
    pub fn with_context(mut self, context: [Id; 4]) -> Result<Self> {
        self.check()?;
        require(self.context.is_none() && context.iter().all(|id| *id != [0; 32]))?;
        self.context = Some(context);
        Ok(self)
    }
    fn destination(&self) -> Result<&Path> {
        match &self.destination {
            RestoreDestination::Direct(path) | RestoreDestination::Inspection(Some((path, _))) => {
                Ok(path)
            }
            RestoreDestination::Inspection(None) => Err(WalletError::RecoveryGuarded),
        }
    }
    fn check(&self) -> Result<()> {
        self.life.check()?;
        require(Instant::now() < self.deadline)
    }
    pub fn prepare_saved(
        self,
        path: &Path,
        expectations: RestoreExpectations,
        material: MethodMaterial,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<RestorePreview> {
        self.check()?;
        let inactive = expectations.verify_saved(path, material, checker, helpers)?;
        self.prepare_verified(path, expectations, inactive)
    }

    pub(crate) fn prepare_verified(
        self,
        path: &Path,
        expectations: RestoreExpectations,
        inactive: portable::InactiveImport,
    ) -> Result<RestorePreview> {
        self.check()?;
        let saved = inactive.saved_file_verification()?;
        require(
            saved.body_version() == 3
                && saved.package_id() == expectations.plan.package_id()
                && saved.ciphertext_digest() == expectations.ciphertext_digest
                && saved.ciphertext_len() == expectations.ciphertext_len
                && inactive.summary() == &expectations.approval
                && self
                    .context
                    .is_none_or(|context| expectations.intended.includes_context(context))
                && inactive.matches_intended(&expectations.intended)?,
        )?;
        Ok(RestorePreview {
            opening: self,
            expectations,
            source_path: path.into(),
            inactive,
        })
    }
}
macro_rules! redacted { ($($ty:ty),*) => { $(impl std::fmt::Debug for $ty { fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result { f.write_str(concat!(stringify!($ty), "([REDACTED])")) } })* }; }
redacted!(
    RestoreExpectations,
    RestoreLifecycle,
    RestoreOpening,
    RestoreConsent<'_>,
    RestorePreview,
    StagedRestore
);
impl RestorePreview {
    /// Native-only inspected scope. It grants no destination effect.
    pub fn inspect_scope(&self) -> Result<&RecoveryPreview> {
        self.opening.check()?;
        self.opening.life.publish(|| self.inactive.summary())
    }
    pub fn captured_rows(&self) -> Result<Vec<RestoreRow>> {
        self.opening.check()?;
        let rows = captured_rows(
            self.inactive.inventory_package().catalog(),
            self.inactive.summary(),
        );
        self.opening.life.publish(|| rows)
    }
    /// Add a fresh destination to a destination-free inspection without
    /// repeating package acquisition. Existing original attempts cannot move.
    pub fn select_destination(&mut self, destination: &Path) -> Result<()> {
        self.opening.check()?;
        require(matches!(
            self.opening.destination,
            RestoreDestination::Inspection(_)
        ))?;
        let parent = InactiveMasterRecovery::check_new_destination(destination)?;
        self.opening.check()?;
        let life = self.opening.life.clone();
        life.publish(|| {
            self.opening.destination =
                RestoreDestination::Inspection(Some((destination.into(), parent)));
        })
    }
    pub fn native_consent(&self, password_slot: [u8; 16]) -> Result<RestoreConsent<'_>> {
        self.opening.check()?;
        let destination = self.opening.destination()?;
        self.opening.life.publish(|| RestoreConsent {
            destination,
            capture: self.inactive.summary(),
            password_slot,
        })
    }
    /// Calling this method confirms the exact native preview and separately
    /// selected local password. The package password is never retained.
    pub fn confirm_password(self, slot: [u8; 16], password: &[u8]) -> Result<StagedRestore> {
        self.select(slot, password, false)
    }
    /// Reconcile the original durable candidate only, with unchanged source
    /// expectations. This does not select a replacement job or regenerate keys.
    pub fn resume_password(self, slot: [u8; 16], password: &[u8]) -> Result<StagedRestore> {
        self.select(slot, password, true)
    }
    fn select(self, slot: [u8; 16], password: &[u8], resume: bool) -> Result<StagedRestore> {
        self.opening.check()?;
        require(!resume || matches!(self.opening.destination, RestoreDestination::Direct(_)))?;
        let material = package::inactive_v3::InactiveV3Material::from_saved(
            &self.inactive,
            &self.source_path,
            &self.expectations.intended,
        )?;
        let source = SourceBinding {
            package_id: self.expectations.plan.package_id(),
            ciphertext_digest: self.expectations.ciphertext_digest,
            ciphertext_len: self.expectations.ciphertext_len,
        };
        let mut opening = self.opening;
        let directory = opening.destination()?;
        let parent = match &opening.destination {
            RestoreDestination::Inspection(Some((_, parent))) => Some(*parent),
            _ => None,
        };
        let custody = if resume {
            InactiveMasterRecovery::resume(
                directory,
                opening.id,
                opening.operation,
                &source,
                material,
                &self.expectations.intended,
                Credential::Password { slot, password },
                &|| opening.check(),
            )?
        } else {
            InactiveMasterRecovery::stage(
                directory,
                parent,
                opening.id,
                opening.operation,
                source,
                material,
                &self.expectations.intended,
                Protection::Password { slot, password },
                &|| opening.check(),
            )?
        };
        opening.check()?;
        opening.completed = true;
        Ok(StagedRestore {
            custody,
            life: opening.life.clone(),
            recovery: None,
        })
    }
}
impl RestoreOpening {
    pub(crate) fn open_password_for_setup(
        self,
        slot: [u8; 16],
        password: &[u8],
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
        setup: Id,
    ) -> Result<StagedRestore> {
        self.check()?;
        require(self.context.is_none())?;
        InactiveMasterRecovery::resume_onboarding(
            self.destination()?,
            self.id,
            self.operation,
            Credential::Password { slot, password },
            setup,
            &|| self.check(),
        )?;
        self.open_password(slot, password, checker, helpers)
    }
    /// Fresh destination authentication; no saved package, package password or
    /// original installation is needed after successful custody selection.
    pub fn open_password(
        mut self,
        slot: [u8; 16],
        password: &[u8],
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<StagedRestore> {
        self.check()?;
        let custody = InactiveMasterRecovery::open(
            self.destination()?,
            self.id,
            self.operation,
            Credential::Password { slot, password },
            checker,
            helpers,
            self.context,
            &|| self.check(),
            &|work| {
                self.life.publish(|| {
                    require(Instant::now() < self.deadline)?;
                    work()
                })?
            },
        )?;
        self.check()?;
        self.completed = true;
        Ok(StagedRestore {
            custody,
            life: self.life.clone(),
            recovery: None,
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum RestoreOrigin {
    Derived,
    ImportedSpending,
    ImportedViewing,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum RestoreMaterial {
    Included,
    Missing,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ExposureState {
    Unassessed,
    UserDeclaredPossible,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RestoreRow {
    pub row: u32,
    pub origin: RestoreOrigin,
    pub material: RestoreMaterial,
    pub shared_current_dependencies_established: bool,
    pub financially_usable: bool,
    pub recovery: RestoreAccountRecovery,
}
impl RestoreRow {
    fn captured(row: usize, origin: RestoreOrigin, included: bool) -> Self {
        let row = row as u32;
        let material = if included {
            RestoreMaterial::Included
        } else {
            RestoreMaterial::Missing
        };
        let gap = match (origin, material) {
            (RestoreOrigin::Derived, RestoreMaterial::Included) => None,
            (RestoreOrigin::Derived, RestoreMaterial::Missing) => {
                Some(RestoreAccountGap::MissingFactor)
            }
            (RestoreOrigin::ImportedSpending | RestoreOrigin::ImportedViewing, _) => {
                Some(RestoreAccountGap::UnsupportedOrigin)
            }
        };
        Self {
            row,
            origin,
            material,
            shared_current_dependencies_established: false,
            financially_usable: false,
            recovery: RestoreAccountRecovery {
                row,
                stage: RestoreRecoveryStage::NotPrepared,
                gap,
                last_verified_height: None,
                retained_writer_generation: None,
            },
        }
    }
}
fn captured_rows(
    snapshot: &cec_wallet_catalog::ImportedSnapshot,
    summary: &RecoveryPreview,
) -> Vec<RestoreRow> {
    let mut rows = Vec::new();
    for account in snapshot.accounts() {
        rows.push(RestoreRow::captured(
            rows.len(),
            RestoreOrigin::Derived,
            summary.accounts.iter().any(|row| row.path == account.path),
        ));
    }
    for imported in snapshot.imports() {
        let origin = match imported.command.metadata.origin {
            cec_wallet_catalog::ImportedOrigin::Spending => RestoreOrigin::ImportedSpending,
            cec_wallet_catalog::ImportedOrigin::Viewing => RestoreOrigin::ImportedViewing,
        };
        let included = summary
            .current
            .as_ref()
            .is_some_and(|current| current.imports.iter().any(|row| row.receipt == *imported));
        rows.push(RestoreRow::captured(rows.len(), origin, included));
    }
    rows
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RestoreProgress {
    pub rows: Vec<RestoreRow>,
    pub captured_catalog_generation: u64,
    pub captured_metadata_readable: bool,
    pub personal_generation: u64,
    pub personal_live_records: u32,
    pub personal_tombstones: u32,
    pub personal_conflicts: u32,
    pub paused: bool,
    pub exposure: ExposureState,
    pub activation_pending: bool,
    pub current_catalog_established: bool,
    pub later_inventory_known: bool,
    pub pending_obligations_established: bool,
    pub local_acquisition: LocalAcquisitionState,
    pub retry_eligible: bool,
    pub recovery: Option<RestoreRecoveryObservation>,
}
/// Authenticated identity of the original staged job and its captured bytes.
/// It excludes the root, Catalog trust, private record data and native paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RestoredSourceIdentity {
    pub operation: Id,
    pub package_id: Id,
    pub content_digest: Id,
    pub ciphertext_digest: Id,
    pub ciphertext_len: u64,
}
/// Exact native-only metadata enrollment. A positive answer applies only to
/// this authenticated opening, not a backup-restored or unattended grant.
pub struct StagedPersonalSyncConsent {
    pub scope: cec_wallet_catalog::Scope,
    pub captured: crate::personal_records::PersonalSummary,
    pub categories: [&'static str; 6],
}
redacted!(StagedPersonalSyncConsent);
struct StagedSyncLifecycle {
    life: RestoreLifecycle,
    configuration: Arc<dyn Fn() -> bool + Send + Sync>,
}
impl crate::personal_sync::SyncLifecycle for StagedSyncLifecycle {
    fn check(&self) -> Result<()> {
        self.life.check()?;
        require((self.configuration)())
    }
    fn publish(&self, work: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        self.life.publish(|| {
            require((self.configuration)())?;
            work()
        })?
    }
    fn cached(&self, work: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        self.life.publish(work)?
    }
}
impl StagedRestore {
    pub(crate) fn park_external_swap(
        &mut self,
        current: Credential<'_>,
        operation: Id,
        preview: &crate::native_session::ExternalSwapBackupPreview,
        raw: &[u8],
    ) -> Result<Id> {
        let source = Self::external_swap_source(preview);
        self.life.publish(|| {
            self.custody
                .stage_external_swap(current, operation, &source, raw)
        })?
    }

    pub(crate) fn read_parked_external_swap(
        &self,
        revision: Id,
        preview: &crate::native_session::ExternalSwapBackupPreview,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let source = Self::external_swap_source(preview);
        self.life
            .publish(|| self.custody.open_external_swap(revision, &source))?
    }

    pub(crate) fn publish_external_swap_readback<T>(&self, value: impl FnOnce() -> T) -> Result<T> {
        self.life.publish(value)
    }

    fn external_swap_source(
        preview: &crate::native_session::ExternalSwapBackupPreview,
    ) -> SourceBinding {
        SourceBinding {
            package_id: preview.native_package,
            ciphertext_digest: preview.native_ciphertext,
            ciphertext_len: preview.native_bytes,
        }
    }
    /// Authenticate destination custody, confirm the closed metadata purpose,
    /// and issue the same PersonalStore engine used by a NativeWallet. The
    /// original capture and restore progress never become mutable sync state.
    pub fn open_personal_sync(
        &mut self,
        current: Credential<'_>,
        confirm: impl FnOnce(&StagedPersonalSyncConsent) -> bool,
    ) -> Result<crate::personal_sync::PersonalSync> {
        self.life.check()?;
        let consent = StagedPersonalSyncConsent {
            scope: self.custody.material().summary().catalog.scope,
            captured: self.custody.material().personal()?.summary(),
            categories: [
                "WalletLabel",
                "Contact",
                "Annotation",
                "Note",
                "Category",
                "Template",
            ],
        };
        let life = self.life.clone();
        let store = self.custody.personal_store(
            current,
            &|| life.check(),
            || confirm(&consent),
            &|work| life.publish(work)?,
        )?;
        let capability = Arc::new(StagedSyncLifecycle {
            life: self.life.clone(),
            configuration: store.configuration_check(),
        });
        let endpoint = crate::personal_sync::PersonalSync::new(store, capability)?;
        self.life.publish(|| endpoint)
    }
    pub fn lifecycle_handle(&self) -> RestoreLifecycle {
        self.life.clone()
    }
    pub(crate) fn onboarding_anchor(&self) -> Result<Option<Id>> {
        self.life.check()?;
        self.custody.onboarding_anchor()
    }
    pub(crate) fn anchor_onboarding(&mut self, current: Credential<'_>, setup: Id) -> Result<()> {
        let life = self.life.clone();
        life.publish(|| self.custody.anchor_onboarding(current, setup, &|| Ok(())))??;
        self.life.check()
    }
    pub(crate) fn onboarding_records(&self) -> Result<crate::protected_records::SelectedRecordKey> {
        self.life.check()?;
        self.custody.onboarding_records()
    }
    /// Native Catalog composition uses this only inside a separately registered
    /// opening. Exact destination authentication does not consent to RECOVER.
    pub(crate) fn promotion_material(
        &self,
        current: &Credential<'_>,
    ) -> Result<(
        PathBuf,
        Id,
        package::inactive_v3::PromotedV3Material,
        crate::protected_master_recovery::inactive::PromotionOrigin,
    )> {
        self.custody.promotion(current, &|| self.life.check())
    }
    /// Cache only opaque evidence issued by the existing protected master owner.
    /// Pure rendering never opens the child Vault or refreshes authority.
    pub(crate) fn record_recovery_progress(
        &mut self,
        evidence: crate::protected_master_recovery::progress::RecoveryProgressEvidence,
    ) -> Result<()> {
        use sha2::Digest;
        self.life.check()?;
        let material = self.custody.material();
        let view = evidence.into_view(
            material.lineage()?,
            sha2::Sha256::digest(material.raw()).into(),
        )?;
        self.life.publish(|| self.recovery = view)
    }
    pub(crate) fn captured_intended(&self) -> Result<&IntendedCapture> {
        self.life.check()?;
        Ok(self.custody.material().intended())
    }
    pub(crate) fn check_promotion_lifecycle(&self) -> Result<()> {
        self.life.check()
    }
    pub(crate) fn bind_catalog_lifecycle(
        &self,
        catalog: &crate::native_catalog::CatalogLifecycle,
    ) -> Result<()> {
        let mut life = self.life.shared.lock().map_err(guarded)?;
        require(!life.revoked)?;
        catalog.check_pending()?;
        if life.catalogs.iter().any(|route| route.same_route(catalog)) {
            return Ok(());
        }
        // Retain every route: a second opening cannot sever an earlier one's
        // lock route, including after an unavailable provider or lost response.
        require(life.catalogs.len() < 64)?;
        life.catalogs.push(catalog.clone());
        Ok(())
    }
    pub(crate) fn publish_promotion<T>(&self, work: impl FnOnce() -> T) -> Result<T> {
        self.life.publish(work)
    }
    /// Deliberate readback from the exact protected destination. The saved
    /// package, original installation and package credential are unnecessary.
    pub fn source_identity(&self) -> Result<RestoredSourceIdentity> {
        self.life.check()?;
        let (source, operation) = self.custody.captured_source()?;
        self.life.publish(|| RestoredSourceIdentity {
            operation,
            package_id: source.package_id,
            content_digest: self.custody.material().summary().content_digest,
            ciphertext_digest: source.ciphertext_digest,
            ciphertext_len: source.ciphertext_len,
        })
    }

    /// Probe original child presence for choosing Open or Resume. Presence
    /// alone does not authenticate promotion, current authority or an effect.
    pub fn catalog_promotion_present(&self) -> Result<bool> {
        self.life.check()?;
        let present = self.custody.catalog_promotion_present()?;
        self.life.publish(|| present)
    }

    /// Pure projection of already authenticated local results: no acquisition,
    /// KDF, provider calls, writes or new trust is performed here.
    pub fn progress(&self) -> Result<RestoreProgress> {
        self.life.check()?;
        let material = self.custody.material();
        let summary = material.summary();
        let mut rows = captured_rows(material.snapshot(), summary);
        let current_catalog = self
            .recovery
            .as_ref()
            .is_some_and(|r| r.current_catalog_established);
        for row in &mut rows {
            if let Some(observed) = self
                .recovery
                .as_ref()
                .and_then(|r| r.accounts.iter().find(|a| a.row == row.row))
            {
                row.recovery = observed.clone();
            }
            row.shared_current_dependencies_established = current_catalog
                && row.recovery.gap != Some(RestoreAccountGap::CurrentCatalogMismatch);
        }
        let personal = material.personal()?.summary();
        let facts = self.custody.facts()?;
        self.life.publish(|| RestoreProgress {
            rows,
            captured_catalog_generation: summary.catalog.generation,
            captured_metadata_readable: true,
            personal_generation: personal.generation,
            personal_live_records: personal.live_records,
            personal_tombstones: personal.tombstones,
            personal_conflicts: personal.conflicts,
            paused: facts.paused,
            exposure: if facts.exposure_declared {
                ExposureState::UserDeclaredPossible
            } else {
                ExposureState::Unassessed
            },
            activation_pending: true,
            current_catalog_established: current_catalog,
            later_inventory_known: current_catalog,
            pending_obligations_established: false,
            local_acquisition: match facts.acquisition {
                0 => LocalAcquisitionState::NotAttempted,
                1 => LocalAcquisitionState::Authenticated,
                2 => LocalAcquisitionState::Unavailable,
                _ => LocalAcquisitionState::Refused,
            },
            retry_eligible: facts.acquisition == 2 && !facts.paused,
            recovery: self.recovery.clone(),
        })
    }
    /// Deliberate native personal view through the shared S02 field allowlist.
    pub fn personal_records(&self) -> Result<PersonalRecordsView> {
        self.life.check()?;
        let snapshot = self.custody.material().personal()?;
        self.life
            .publish(|| crate::native_session::restored_personal_view(&snapshot))
    }
    pub fn set_paused(
        &mut self,
        operation: Id,
        current: Credential<'_>,
        paused: bool,
    ) -> Result<()> {
        self.life.check()?;
        if paused {
            // Stop new job effects before the local mutation can become
            // uncertain. Retained original decisions remain in owning records.
            let catalogs = self.life.shared.lock().map_err(guarded)?.catalogs.clone();
            for catalog in catalogs {
                catalog.notify(LifecycleEvent::ManualLock)?;
            }
        }
        let exposed = self.custody.facts()?.exposure_declared;
        self.custody
            .set_policy(operation, current, paused, exposed, &|| self.life.check())?;
        self.life.check()
    }
    /// Persistent user declaration, never an authenticated no-exposure claim.
    pub fn declare_possible_exposure(
        &mut self,
        operation: Id,
        current: Credential<'_>,
    ) -> Result<()> {
        self.life.check()?;
        let paused = self.custody.facts()?.paused;
        self.custody
            .set_policy(operation, current, paused, true, &|| self.life.check())?;
        self.life.check()
    }
}
impl Drop for StagedRestore {
    fn drop(&mut self) {
        let catalogs = self
            .life
            .shared
            .lock()
            .ok()
            .map(|mut life| {
                life.revoked = true;
                life.catalogs.clone()
            })
            .unwrap_or_default();
        for catalog in catalogs {
            let _ = catalog.notify(LifecycleEvent::ManualLock);
        }
    }
}

impl Drop for RestoreOpening {
    fn drop(&mut self) {
        if !self.completed {
            if let Ok(mut life) = self.life.shared.lock() {
                life.revoked = true;
            }
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalAcquisitionState {
    NotAttempted,
    Authenticated,
    Unavailable,
    Refused,
}
impl StagedRestore {
    /// One caller-driven read of the unchanged authorized original. The attempt
    /// result is separate from retained authenticated custody and coverage.
    pub fn recheck_saved(
        &mut self,
        operation: Id,
        current: Credential<'_>,
        path: &Path,
        expected: &RestoreExpectations,
        material: MethodMaterial,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<()> {
        self.life.check()?;
        require(!self.custody.facts()?.paused)?;
        let source = self.custody.source_binding()?;
        require(
            source.package_id == expected.plan.package_id()
                && source.ciphertext_digest == expected.ciphertext_digest
                && source.ciphertext_len == expected.ciphertext_len
                && self.custody.material().summary() == &expected.approval,
        )?;
        require(self.custody.matches_intended(&expected.intended)?)?;
        let missing = matches!(std::fs::symlink_metadata(path),Err(e) if e.kind()==std::io::ErrorKind::NotFound);
        let result = (|| {
            self.life.check()?;
            if missing {
                return Err(WalletError::Io);
            }
            let opened = portable::import_file_with_imports(
                path,
                &expected.plan,
                material,
                &expected.intended,
                &expected.approval,
                checker,
                helpers,
            )?;
            let saved = opened.saved_file_verification()?;
            require(
                saved.body_version() == 3
                    && saved.ciphertext_digest() == expected.ciphertext_digest
                    && saved.ciphertext_len() == expected.ciphertext_len,
            )?;
            self.life.check()
        })();
        let status = match &result {
            Ok(()) => 1,
            Err(_) if missing => 2,
            Err(_) => 3,
        };
        self.custody
            .set_acquisition(operation, current, status, &|| self.life.check())?;
        result
    }
}
impl RestoreOpening {
    /// Reconcile only an exact previously admitted local policy mutation.
    pub fn resume_policy_password(
        self,
        slot: [u8; 16],
        password: &[u8],
        mutation: Id,
        expected_generation: u64,
        paused: bool,
        exposure_declared: bool,
        acquisition: LocalAcquisitionState,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<StagedRestore> {
        self.check()?;
        require(self.context.is_none())?;
        InactiveMasterRecovery::resume_policy(
            self.destination()?,
            self.id,
            self.operation,
            mutation,
            expected_generation,
            Credential::Password { slot, password },
            paused,
            exposure_declared,
            match acquisition {
                LocalAcquisitionState::NotAttempted => 0,
                LocalAcquisitionState::Authenticated => 1,
                LocalAcquisitionState::Unavailable => 2,
                LocalAcquisitionState::Refused => 3,
            },
            &|| self.check(),
        )?;
        self.open_password(slot, password, checker, helpers)
    }
}
/// Deliberately requested private captured metadata. No key, native path, full
/// trust record, receipt or live allocator is included in this display type.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CapturedAccountView {
    pub row: u32,
    pub label: String,
    pub archived: bool,
    pub account_index: u32,
}
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CapturedCatalogView {
    pub generation: u64,
    pub accounts: Vec<CapturedAccountView>,
    pub imported_spending: u32,
    pub imported_viewing: u32,
}
redacted!(CapturedAccountView, CapturedCatalogView);
impl StagedRestore {
    pub fn captured_catalog(&self) -> Result<CapturedCatalogView> {
        self.life.check()?;
        let snapshot = self.custody.material().snapshot();
        let generation = snapshot.identity().map_err(guarded)?.generation;
        let accounts = snapshot
            .accounts()
            .iter()
            .enumerate()
            .map(|(i, a)| CapturedAccountView {
                row: i as u32,
                label: a.label.clone(),
                archived: a.archived,
                account_index: a.path.account_index,
            })
            .collect();
        let imported_spending = snapshot
            .imports()
            .iter()
            .filter(|i| i.command.metadata.origin == cec_wallet_catalog::ImportedOrigin::Spending)
            .count() as u32;
        let imported_viewing = snapshot.imports().len() as u32 - imported_spending;
        self.life.publish(|| CapturedCatalogView {
            generation,
            accounts,
            imported_spending,
            imported_viewing,
        })
    }
    /// Retain this native original mutation parent before a policy update; a
    /// lost reply can only reconcile the same mutation and desired flags.
    pub fn policy_generation(&self) -> Result<u64> {
        self.life.publish(|| self.custody.generation())
    }
}

/// Use the genuine owning fixture with the same lifecycle callback supplied by
/// production select. Lock after the admitted Vault selection, before output.
#[cfg(test)]
pub(crate) fn exercise_durable_lock(
    imported: &portable::InactiveImport,
    saved: &Path,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
    parent: &Path,
) {
    let target = parent.join("inactive-durable-lock");
    let opening = RestoreOpening::begin(&target, [91; 32], [92; 32]).unwrap();
    let life = opening.lifecycle_handle();
    let checks = std::cell::Cell::new(0);
    let material =
        package::inactive_v3::InactiveV3Material::from_saved(imported, saved, intended).unwrap();
    let source = SourceBinding {
        package_id: material.package_id().unwrap(),
        ciphertext_digest: material.ciphertext_digest().unwrap(),
        ciphertext_len: material.ciphertext_len().unwrap(),
    };
    let result = InactiveMasterRecovery::stage(
        &target,
        None,
        [91; 32],
        [92; 32],
        source,
        material,
        intended,
        Protection::Password {
            slot: [93; 16],
            password: b"durable lock destination",
        },
        &|| {
            checks.set(checks.get() + 1);
            if checks.get() == 4 {
                life.notify(LifecycleEvent::ManualLock)?;
            }
            opening.check()
        },
    );
    assert!(result.is_err());
    assert_eq!(checks.get(), 4);
    assert!(opening.check().is_err());
    let current = target.join("vault-v1/CURRENT");
    let original = std::fs::read(&current).unwrap();
    drop(opening);
    let recovered = RestoreOpening::begin(&target, [91; 32], [92; 32])
        .unwrap()
        .open_password([93; 16], b"durable lock destination", checker, helpers)
        .unwrap();
    assert!(recovered.progress().unwrap().activation_pending);
    assert!(recovered.progress().unwrap().captured_metadata_readable);
    assert!(std::fs::read(current).unwrap() == original);
    // Both an unavailable original opening and its bounded continuation remain
    // connected to the restore lifecycle. Lock denies late capability output.
    let first = crate::native_catalog::NativeCatalog::begin_opening();
    let second = crate::native_catalog::NativeCatalog::begin_opening();
    recovered
        .bind_catalog_lifecycle(&first.lifecycle_handle())
        .unwrap();
    recovered
        .bind_catalog_lifecycle(&second.lifecycle_handle())
        .unwrap();
    let life = recovered.lifecycle_handle();
    life.notify(LifecycleEvent::ManualLock).unwrap();
    assert!(first.check_pending().is_err());
    assert!(second.check_pending().is_err());
    assert!(recovered.publish_promotion(|| ()).is_err());
}
