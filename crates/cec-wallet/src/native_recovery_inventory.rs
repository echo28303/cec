//! S01: local authenticated acquisition, followed by a pure, live-gated view.
//! No provider discovery, financial opener, reconciliation or continuation.
use super::*;
use crate::wallet_recovery_package::{
    CheckedSavedRecovery, RecoveryCapture, RecoveryPreview, portable::InactiveImport,
};
use cec_wallet_catalog::{Account, Expectation, ImportReceipt, ImportedOrigin, Receipt};

/// Only owning opaque results can supply affirmative recovery evidence.
pub enum RecoveryEvidence<'a> {
    Capture(&'a RecoveryCapture),
    CheckedSaved(&'a CheckedSavedRecovery),
    Portable(&'a InactiveImport),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum MaterialState {
    Included,
    Missing,
    Unknown,
    Unsupported,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum ObservationState {
    RetainedLocal,
    Unavailable,
    Guarded,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum RecoveryOrigin {
    Derived,
    ImportedSpending,
    ImportedViewing,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum OpeningMethod {
    RecipientIdentity,
    Password,
    Hardware,
    Passkey,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum RecoveryNextAction {
    VerifySavedCopy,
    ObtainOriginalMaterial,
    CheckRecoveryServices,
    ReviewOriginalOperation,
    LaterFeature,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Usability {
    NotEstablished,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Exposure {
    Unassessed,
    UserDeclaredPossibleExposure,
}
/// Private, observation-local reference. Never join by this position or publish
/// it as a stable cross-network identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RecoveryAccountRef(u32);
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RecoveryRow {
    pub reference: RecoveryAccountRef,
    pub label: String,
    pub archived: bool,
    pub origin: RecoveryOrigin,
    pub context_established: bool,
    /// Exact recorded scope in the selected capture, never current spendability.
    pub financial_material: MaterialState,
    pub current_factors: MaterialState,
    pub audit_credentials: MaterialState,
    pub dependencies: MaterialState,
    pub usability: Usability,
    pub actions: Vec<RecoveryNextAction>,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CaptureFacts {
    pub content_digest: Id,
    pub package_id: Option<Id>,
    pub ciphertext_digest: Option<Id>,
    pub catalog_generation: u64,
    pub metadata_matches: bool,
    pub saved_copy_verified: bool,
    pub opening_methods: Vec<OpeningMethod>,
    pub opening_methods_established: bool,
    /// Actual importing process only; no other platform or restoration claim.
    pub opened_on_this_platform: bool,
    pub restored: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RecoveryObligations {
    /// Exact retained native request references, never replacement requests.
    pub original_requests: Vec<Id>,
    pub known_pending_count: usize,
    pub details_complete: bool,
    pub financial_inventory_complete: bool,
    pub catalog_operations_complete: bool,
    pub reservations: MaterialState,
}
/// Owning metadata facts at separate cuts. A saved historical cut does not
/// become current after an edit, and an inactive opening is not application.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PersonalRecoveryFacts {
    pub local: Option<crate::personal_records::PersonalSummary>,
    pub captured: Option<crate::personal_records::PersonalSummary>,
    pub current_matches_capture: bool,
    pub saved_copy_verified: bool,
    pub inactive_opened: bool,
    pub applied: Option<crate::personal_records::PersonalSummary>,
}
/// Explicit allowlist for trusted private display, including Simple mode. No
/// native context/receipt/trust/package structures, credential or path is exposed.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RecoveryInventory {
    pub rows: Vec<RecoveryRow>,
    pub catalog_generation: Option<u64>,
    pub saved_copies: Option<super::saved_copies::CopyRecordsView>,
    pub backup_policy: Option<super::BackupPolicyView>,
    #[serde(skip)]
    pub catalog_observed: Instant,
    #[serde(skip)]
    pub refresh_attempted: Instant,
    pub refresh: ObservationState,
    pub selected_capture: Option<CaptureFacts>,
    #[serde(skip)]
    pub capture_observed: Option<Instant>,
    #[serde(skip)]
    pub capture_verified: Option<Instant>,
    #[serde(skip)]
    pub exposure_observed: Option<Instant>,
    pub later_inventory_unknown: bool,
    pub whole_wallet_complete: bool,
    pub personal_records: MaterialState,
    pub personal: PersonalRecoveryFacts,
    pub external_swap_closure: MaterialState,
    pub validator_signing_history: MaterialState,
    pub validator_applicability: MaterialState,
    pub exposure: Exposure,
    pub obligations: RecoveryObligations,
    pub actions: Vec<RecoveryNextAction>,
}
#[derive(Clone)]
pub(crate) struct LocalRecoveryFacts {
    pub(crate) identity: Option<Expectation>,
    pub(crate) accounts: Vec<(Account, Receipt)>,
    pub(crate) derived_owners: Vec<(cec_wallet_keys::DerivationPath, Id)>,
    pub(crate) contexts: Vec<(cec_wallet_keys::DerivationPath, [[u8; 32]; 4], Id)>,
    pub(crate) imports: Vec<ImportReceipt>,
    pub(crate) obligations: RecoveryObligations,
    pub(crate) personal: Option<crate::personal_records::PersonalSummary>,
}
#[derive(Clone)]
pub(super) struct CapturedFacts {
    pub(super) identity: Expectation,
    pub(super) accounts: Vec<(Account, Receipt)>,
    pub(super) imports: Vec<ImportReceipt>,
    pub(super) preview: RecoveryPreview,
    pub(super) display: CaptureFacts,
    pub(super) verified_at: Option<Instant>,
}
/// In-memory facts under the original session. No serde/Debug, public fields,
/// ready flags, mutation constructors, authority or persistence of its own.
pub struct RecoveryObservation {
    session: Session,
    authority: Arc<InteractiveAuthority>,
    local: LocalRecoveryFacts,
    captured: Option<CapturedFacts>,
    catalog_observed: Instant,
    capture_observed: Option<Instant>,
    attempted: Instant,
    refresh: ObservationState,
    exposure: Exposure,
    exposure_observed: Option<Instant>,
    applied_personal: Option<crate::personal_records::PersonalSummary>,
    saved_copies: Option<super::saved_copies::CopyRecordsView>,
    backup_policy: Option<super::BackupPolicyView>,
}
impl RecoveryEvidence<'_> {
    fn acquire(self) -> Result<CapturedFacts> {
        let verified_at = match &self {
            Self::CheckedSaved(c) => Some(c.inventory_verified_at()),
            Self::Portable(c) => Some(c.inventory_verified_at()),
            Self::Capture(_) => None,
        };
        let capture_snapshot;
        let (snapshot, preview, package_id, ciphertext, methods, saved, opened) = match self {
            Self::CheckedSaved(c) => (
                c.package().catalog(),
                c.package().summary().clone(),
                None,
                Some(c.ciphertext_digest()),
                vec![OpeningMethod::RecipientIdentity],
                true,
                true,
            ),
            Self::Portable(c) => (
                c.inventory_package().catalog(),
                c.summary().clone(),
                Some(c.package_id()),
                Some(c.ciphertext_digest()),
                vec![c.inventory_exercised_method()],
                c.inventory_saved_file_verified(),
                true,
            ),
            Self::Capture(c) => {
                capture_snapshot = c.inventory_snapshot()?;
                (
                    &capture_snapshot,
                    c.preview().clone(),
                    None,
                    None,
                    vec![],
                    false,
                    false,
                )
            }
        };
        let identity = snapshot
            .identity()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let accounts = snapshot
            .accounts()
            .iter()
            .map(|row| {
                Ok((
                    row.clone(),
                    snapshot
                        .allocation_receipt(row.path)
                        .ok_or(WalletError::RecoveryGuarded)?
                        .clone(),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let display = CaptureFacts {
            content_digest: preview.content_digest,
            package_id,
            ciphertext_digest: ciphertext,
            catalog_generation: identity.generation,
            metadata_matches: false,
            saved_copy_verified: saved,
            opening_methods_established: !methods.is_empty(),
            opening_methods: methods,
            opened_on_this_platform: opened,
            restored: false,
        };
        Ok(CapturedFacts {
            identity,
            accounts,
            imports: snapshot.imports().to_vec(),
            preview,
            display,
            verified_at,
        })
    }
}
impl NativeWallet {
    /// Explicit acquisition reauthenticates custody and opens guarded local
    /// Catalog state. Catalog opening may resync existing durable bytes; it does
    /// not establish current provider authority or enumerate financial commands.
    pub fn observe_recovery(
        &self,
        session: &Session,
        current: Credential<'_>,
        evidence: Option<RecoveryEvidence<'_>>,
    ) -> Result<RecoveryObservation> {
        self.authority.check_session(session).map_err(refused)?;
        let custody = ProtectedSetup::open(&self.directory, self.vault_id, current)?;
        let local = custody.retained_recovery_facts()?;
        let captured = evidence.map(RecoveryEvidence::acquire).transpose()?;
        if let Some(c) = &captured {
            if custody.recovery_scope()? != c.identity.scope {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let now = Instant::now();
        let observation = RecoveryObservation {
            session: session.clone(),
            authority: self.authority.clone(),
            local,
            capture_observed: captured.as_ref().map(|_| now),
            captured,
            catalog_observed: now,
            attempted: now,
            refresh: ObservationState::RetainedLocal,
            exposure: Exposure::Unassessed,
            exposure_observed: None,
            applied_personal: None,
            saved_copies: None,
            backup_policy: None,
        };
        drop(custody);
        self.authority
            .publish_session(session, || observation)
            .map_err(refused)
    }
    fn check_recovery_observation(
        &self,
        session: &Session,
        observation: &RecoveryObservation,
    ) -> Result<()> {
        self.authority.check_session(session).map_err(refused)?;
        if !Arc::ptr_eq(&self.authority, &observation.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .check_session(&observation.session)
            .map_err(refused)
    }
    /// Explicit refresh. Authentication failure is refused. A failed Catalog
    /// observation retains all prior facts/cuts and marks them historical.
    /// The returned error must be surfaced; display remains available if live.
    pub fn refresh_recovery(
        &self,
        session: &Session,
        current: Credential<'_>,
        observation: &mut RecoveryObservation,
    ) -> Result<()> {
        self.check_recovery_observation(session, observation)?;
        let custody = ProtectedSetup::open(&self.directory, self.vault_id, current)?;
        let result = custody.retained_recovery_facts();
        drop(custody);
        let now = Instant::now();
        self.authority
            .publish_session(session, || {
                observation.attempted = now;
                match result {
                    Ok(local) => {
                        observation.local = local;
                        observation.catalog_observed = now;
                        observation.refresh = ObservationState::RetainedLocal;
                        Ok(())
                    }
                    Err(error) => {
                        observation.refresh = match error {
                            WalletError::Io | WalletError::Busy => ObservationState::Unavailable,
                            _ => ObservationState::Guarded,
                        };
                        Err(error)
                    }
                }
            })
            .map_err(refused)?
    }
    /// Explicitly attach this session's owning protected copy observations.
    /// The renderer cannot supply a display DTO as affirmative evidence.
    pub fn record_copy_observation(
        &self,
        session: &Session,
        observation: &mut RecoveryObservation,
        records: &super::saved_copies::CopyRecords,
    ) -> Result<()> {
        self.check_recovery_observation(session, observation)?;
        let view = self.copy_list(session, records)?;
        let captured = self.saved_copy_capture(session, records)?;
        if let Some(c) = &captured {
            if observation.local.identity.as_ref().map(|i| i.scope) != Some(c.identity.scope) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.authority
            .publish_session(session, || {
                observation.saved_copies = Some(view);
                if let Some(c) = captured {
                    observation.captured = Some(c);
                    observation.capture_observed = Some(Instant::now());
                }
            })
            .map_err(refused)
    }
    /// Attach only the session's owning native policy view; pure display does
    /// not acquire source or copy facts, and imports cannot enable consent.
    pub fn record_backup_policy_observation(
        &self,
        session: &Session,
        observation: &mut RecoveryObservation,
        policy: &super::BackupPolicy,
    ) -> Result<()> {
        self.check_recovery_observation(session, observation)?;
        let view = self.backup_policy_view(session, policy)?;
        self.authority
            .publish_session(session, || observation.backup_policy = Some(view))
            .map_err(refused)
    }
    /// Retain an explicitly labeled user declaration, never a safety assessment.
    /// It cannot clear exposure, grant authority or change captured material.
    pub fn declare_recovery_exposure(
        &self,
        session: &Session,
        observation: &mut RecoveryObservation,
    ) -> Result<()> {
        self.check_recovery_observation(session, observation)?;
        self.authority
            .publish_session(session, || {
                observation.exposure = Exposure::UserDeclaredPossibleExposure;
                observation.exposure_observed = Some(Instant::now());
            })
            .map_err(refused)
    }
    /// Pure projection of retained facts plus the existing final session check.
    /// Host must conceal/discard copies immediately on revocation.
    pub fn recovery_inventory(
        &self,
        session: &Session,
        observation: &RecoveryObservation,
    ) -> Result<RecoveryInventory> {
        self.check_recovery_observation(session, observation)?;
        let view = project(observation);
        self.authority
            .publish_session(session, || view)
            .map_err(refused)
    }
    /// Attach only an actual native application result from this same live
    /// wallet. This does not mark financial factors or the package restored.
    pub fn record_personal_application(
        &self,
        session: &Session,
        observation: &mut RecoveryObservation,
        applied: &super::personal_records::AppliedPersonalRecords,
    ) -> Result<()> {
        self.check_recovery_observation(session, observation)?;
        applied.check(self, session)?;
        if observation.local.identity.as_ref().map(|i| i.scope) != Some(applied.scope()) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .publish_session(session, || {
                observation.applied_personal = Some(applied.summary().clone());
            })
            .map_err(refused)
    }
}
fn derived_material(
    row: &Account,
    receipt: &Receipt,
    local: &LocalRecoveryFacts,
    captured: &CapturedFacts,
) -> (MaterialState, bool) {
    let original = captured
        .accounts
        .iter()
        .find(|(old, allocation)| old.path == row.path && allocation == receipt);
    let factor = captured
        .preview
        .accounts
        .iter()
        .find(|factor| factor.path == row.path);
    match (original, factor) {
        (Some((old, _)), Some(factor))
            if old.backend == row.backend && old.dependencies == row.dependencies =>
        {
            let context = row.backend.as_ref().is_some_and(|b| {
                b.configuration == factor.native_context[1]
                    && b.profile == factor.native_context[2]
                    && b.genesis == factor.native_context[3]
            });
            let owner = local
                .derived_owners
                .iter()
                .any(|(path, owner)| *path == row.path && *owner == factor.owner);
            let actual = local.contexts.iter().find(|(path, _, _)| *path == row.path);
            if !owner
                || !context
                || actual.is_some_and(|(_, context, association)| {
                    *context != factor.native_context || *association != factor.association
                })
            {
                (MaterialState::Missing, false)
            } else {
                (MaterialState::Included, actual.is_some())
            }
        }
        _ => (MaterialState::Missing, false),
    }
}
fn project(observation: &RecoveryObservation) -> RecoveryInventory {
    let local = &observation.local;
    let captured = observation.captured.as_ref();
    let mut rows = Vec::new();
    for (row, receipt) in &local.accounts {
        let (material, context) = captured.map_or((MaterialState::Missing, false), |c| {
            derived_material(row, receipt, local, c)
        });
        rows.push(RecoveryRow {
            reference: RecoveryAccountRef(rows.len() as u32),
            label: row.label.clone(),
            archived: row.archived,
            origin: RecoveryOrigin::Derived,
            context_established: context,
            financial_material: material,
            current_factors: MaterialState::Unknown,
            audit_credentials: if row
                .dependencies
                .iter()
                .any(|d| d.role == cec_wallet_catalog::DependencyRole::Audit)
            {
                MaterialState::Missing
            } else {
                MaterialState::Unknown
            },
            dependencies: MaterialState::Unknown,
            usability: Usability::NotEstablished,
            actions: vec![if material == MaterialState::Included {
                RecoveryNextAction::CheckRecoveryServices
            } else {
                RecoveryNextAction::ObtainOriginalMaterial
            }],
        });
    }
    for receipt in &local.imports {
        let included = captured.is_some_and(|c| {
            c.imports.contains(receipt)
                && c.preview
                    .current
                    .as_ref()
                    .is_some_and(|current| current.imports.iter().any(|i| &i.receipt == receipt))
        });
        rows.push(RecoveryRow {
            reference: RecoveryAccountRef(rows.len() as u32),
            label: String::new(),
            archived: false,
            origin: match receipt.command.metadata.origin {
                ImportedOrigin::Spending => RecoveryOrigin::ImportedSpending,
                ImportedOrigin::Viewing => RecoveryOrigin::ImportedViewing,
            },
            context_established: true,
            financial_material: if included {
                MaterialState::Included
            } else {
                MaterialState::Missing
            },
            current_factors: MaterialState::Unknown,
            audit_credentials: MaterialState::Unknown,
            dependencies: MaterialState::Unknown,
            usability: Usability::NotEstablished,
            actions: vec![if included {
                RecoveryNextAction::CheckRecoveryServices
            } else {
                RecoveryNextAction::ObtainOriginalMaterial
            }],
        });
    }
    let selected_capture = captured.map(|c| {
        let mut display = c.display.clone();
        display.metadata_matches = local.identity.as_ref() == Some(&c.identity);
        display
    });
    let mut actions = vec![
        RecoveryNextAction::CheckRecoveryServices,
        RecoveryNextAction::LaterFeature,
    ];
    if selected_capture
        .as_ref()
        .is_none_or(|c| !c.saved_copy_verified)
    {
        actions.push(RecoveryNextAction::VerifySavedCopy);
    }
    if !local.obligations.original_requests.is_empty() || local.obligations.known_pending_count > 0
    {
        actions.push(RecoveryNextAction::ReviewOriginalOperation);
    }
    let captured_personal = captured.and_then(|c| c.preview.personal.as_ref());
    let personal = PersonalRecoveryFacts {
        local: local.personal.clone(),
        captured: captured_personal.map(|p| p.snapshot.clone()),
        current_matches_capture: captured_personal
            .is_some_and(|p| local.personal.as_ref() == Some(&p.snapshot)),
        saved_copy_verified: captured_personal.is_some()
            && captured.is_some_and(|c| c.display.saved_copy_verified),
        inactive_opened: captured_personal.is_some()
            && captured.is_some_and(|c| c.display.opened_on_this_platform),
        applied: observation.applied_personal.clone(),
    };
    let personal_records = if personal.local.is_none() {
        MaterialState::Unknown
    } else if personal.current_matches_capture {
        MaterialState::Included
    } else {
        MaterialState::Missing
    };
    RecoveryInventory {
        rows,
        saved_copies: observation.saved_copies.clone(),
        backup_policy: observation.backup_policy.clone(),
        catalog_generation: local.identity.as_ref().map(|e| e.generation),
        catalog_observed: observation.catalog_observed,
        refresh_attempted: observation.attempted,
        refresh: observation.refresh,
        selected_capture,
        capture_observed: observation.capture_observed,
        capture_verified: captured.and_then(|c| c.verified_at),
        exposure_observed: observation.exposure_observed,
        later_inventory_unknown: true,
        whole_wallet_complete: false,
        personal_records,
        personal,
        external_swap_closure: MaterialState::Unsupported,
        validator_signing_history: MaterialState::Unsupported,
        validator_applicability: MaterialState::Unknown,
        exposure: observation.exposure,
        obligations: local.obligations.clone(),
        actions,
    }
}

#[cfg(test)]
#[path = "native_recovery_inventory_tests.rs"]
mod tests;
