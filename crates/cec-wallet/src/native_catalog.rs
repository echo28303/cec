//! Authenticated native master Catalog coordination. Opaque sessions authorize
//! ordinary use; standing enrollment requires a new exact sensitive ceremony.
//! The protected append journal retains the original operation before dispatch.
pub use crate::protected_master_recovery::progress::CurrentRestoreAccount;
use crate::{
    Result, WalletError,
    catalog_client::{CatalogClient, UnixTransport, random, refused, sign},
    interactive_authority::{ActionPreview, InteractiveAuthority, LocalAction, Session},
    protected_catalog::CatalogContinuity,
    protected_master_recovery::{AdoptionKind, ProtectedMasterRecovery, adoption_command},
    protected_records::{RecordPurpose, SelectedRecordKey},
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_recovery_package::files,
};
use cec_core::{
    Id,
    pndr_catalog_authority::{self as a, Current, Enrollment, VerifiedDecision},
};
use cec_wallet_catalog::{Catalog, Command, ImportCommand, ImportReceipt, Receipt};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use zeroize::Zeroizing;

#[cfg(test)]
thread_local! {static STOP_AFTER_CANDIDATE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};static FAIL_PENDING_PUBLICATION:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}
#[cfg(test)]
pub(crate) fn stop_after_candidate_for_test() {
    STOP_AFTER_CANDIDATE.with(|v| v.set(true));
}
#[cfg(test)]
pub(crate) fn fail_pending_publication_for_test() {
    FAIL_PENDING_PUBLICATION.with(|v| v.set(true));
}
fn candidate_boundary() -> Result<()> {
    #[cfg(test)]
    if STOP_AFTER_CANDIDATE.with(|v| v.replace(false)) {
        return Err(WalletError::Io);
    }
    Ok(())
}
#[path = "native_catalog_opening.rs"]
mod opening;
pub use opening::{CatalogLifecycle, CatalogOpening, StagedOwnerOriginal};
#[path = "native_catalog_recovery_set.rs"]
mod recovery_set;
pub use recovery_set::{HardwareRecoveryDestination, HardwareRecoverySetAction};
#[path = "native_catalog_owner.rs"]
mod owner;
pub(crate) use owner::CatalogStartGuard;
pub use owner::{
    MasterOwnerRestore, MasterOwnerSelection, MasterStart, ReceiverRestoreTrust,
    RecoveredMasterOwner, RecoveredMasterWallet, RecoveredOperationEffect,
    RecoveredOperationReview, RecoveredOperationView, RecoveredStartReadiness,
    RecoveryReadiness,
};
// JSON encodes a ciphertext byte in at most four bytes (three digits and a
// delimiter). Bound one original enrollment payload plus one pending payload.
const MAX_JOURNAL_BYTES: usize = 2 * a::MAX_PAYLOAD * 4 + 65_536;
/// Provider identities are authenticated by the protected enrollment. Socket
/// paths select transport only and cannot replace their signing identities.
pub struct CatalogProviders {
    pub endpoints: [PathBuf; 2],
    pub identities: [a::Provider; 2],
    pub network: Id,
    pub capabilities: [Vec<u8>; 2],
}

impl CatalogProviders {
    /// Decode the selected coordinator's original two-provider enrollment
    /// export. The stores separately enforce the grant's current authority.
    pub fn from_enrollment_export(
        endpoints: [PathBuf; 2],
        network: Id,
        raw: &[u8],
    ) -> Result<Self> {
        let mut raw = raw
            .strip_prefix(b"PNDRW09CATS\x01")
            .ok_or(WalletError::Artifact)?;
        let mut identities = Vec::with_capacity(2);
        let mut capabilities = Vec::with_capacity(2);
        for _ in 0..2 {
            let (row, remainder) = raw.split_at_checked(98).ok_or(WalletError::Artifact)?;
            let service = row[..32].try_into().map_err(refused)?;
            let key = row[32..64].try_into().map_err(refused)?;
            let size = u16::from_be_bytes(row[96..98].try_into().map_err(refused)?) as usize;
            let (grant, next) = remainder
                .split_at_checked(size)
                .ok_or(WalletError::Artifact)?;
            if row[64..96] != network
                || network == [0; 32]
                || service == [0; 32]
                || grant.len() != 226
                || !matches!(&grant[..9], b"PNDRS09C\x03" | b"PNDRS09C\x04")
                || grant[9..41] != network
                || grant[41..73] != service
                || grant[137] != 1
            {
                return Err(WalletError::Artifact);
            }
            cec_core::pndr_send_protection::verify_service_signature(
                key,
                b"CEC-PNDR-S09-AUTH\x01",
                1,
                &grant[..162],
                &grant[162..],
            )
            .map_err(refused)?;
            identities.push(a::Provider { service, key });
            capabilities.push(grant.to_vec());
            raw = next;
        }
        if !raw.is_empty()
            || endpoints[0] == endpoints[1]
            || endpoints.iter().any(|path| !path.is_absolute())
            || identities[0].service == identities[1].service
            || identities[0].key == identities[1].key
        {
            return Err(WalletError::Artifact);
        }
        Ok(Self {
            endpoints,
            identities: identities.try_into().map_err(refused)?,
            network,
            capabilities: capabilities.try_into().map_err(refused)?,
        })
    }
}

#[cfg(test)]
mod provider_export_tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn selected_provider_export_checks_both_original_grants() {
        let network = [42; 32];
        let mut export = b"PNDRW09CATS\x01".to_vec();
        for index in [1, 2] {
            let key = SigningKey::from_bytes(&[index; 32]);
            let service = [index + 10; 32];
            let mut grant = [0; 162];
            grant[..9].copy_from_slice(b"PNDRS09C\x04");
            grant[9..41].copy_from_slice(&network);
            grant[41..73].copy_from_slice(&service);
            grant[137] = 1;
            let mut msg = b"CEC-PNDR-S09-AUTH\x01\x01".to_vec();
            msg.extend((grant.len() as u32).to_be_bytes());
            msg.extend(grant);
            export.extend(service);
            export.extend(key.verifying_key().to_bytes());
            export.extend(network);
            export.extend(226u16.to_be_bytes());
            export.extend(grant);
            export.extend(key.sign(&msg).to_bytes());
        }
        let endpoints = [
            PathBuf::from("/private/sa/m.sock"),
            PathBuf::from("/private/sb/m.sock"),
        ];
        assert!(
            CatalogProviders::from_enrollment_export(endpoints.clone(), network, &export).is_ok()
        );
        assert!(
            CatalogProviders::from_enrollment_export(endpoints.clone(), [41; 32], &export).is_err()
        );
        assert!(
            CatalogProviders::from_enrollment_export(
                endpoints.clone(),
                network,
                &export[..export.len() - 1]
            )
            .is_err()
        );
        let last = export.last_mut().unwrap();
        *last ^= 1;
        assert!(CatalogProviders::from_enrollment_export(endpoints, network, &export).is_err());
    }
}
pub struct CatalogInventory {
    pub identity: cec_wallet_catalog::Expectation,
    pub accounts: Vec<cec_wallet_catalog::Account>,
    pub imports: Vec<ImportReceipt>,
    pub writer: Id,
    pub epoch: u64,
    pub locally_writable: bool,
    pub operation_pending: bool,
}
pub struct EnrollmentAction {
    approval: ActionPreview,
    binding: Id,
    signed: Vec<u8>,
    payload: Vec<u8>,
    recovery: Zeroizing<Id>,
    providers: CatalogProviders,
}
impl EnrollmentAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }

    /// Exact protected Catalog being enrolled, for the native review.
    pub fn initial_catalog(&self) -> Result<(u64, Id)> {
        let enrollment = Enrollment::authenticate(&self.signed).map_err(refused)?;
        Ok((enrollment.initial.generation, enrollment.initial.digest))
    }
}
pub struct PeerEnrollmentAction {
    approval: ActionPreview,
    binding: Id,
    signed: Vec<u8>,
}
impl PeerEnrollmentAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
pub struct CompanionAction {
    approval: ActionPreview,
    binding: Id,
    path: PathBuf,
    recipient: age::x25519::Recipient,
    current: Current,
}
impl CompanionAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}

pub struct SavedCompanionAction {
    action: CompanionAction,
    opening_path: PathBuf,
    identity: age::x25519::Identity,
}

impl SavedCompanionAction {
    pub fn catalog_cut(&self) -> (u64, Id) {
        let decision = self.action.current.decision();
        (decision.state().generation, decision.head())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SourceEnrollment {
    Unenrolled,
    CustodyPending,
    ProvidersPending,
    Enrolled,
}

/// Private native review of an already admitted local enrollment candidate.
/// Its provider enrollment is a separate retained original.
#[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
pub struct SourceEnrollmentCustodyReview {
    pub catalog_generation: u64,
    pub catalog_digest: Id,
    pub enrollment: Id,
}
pub struct CatalogRecoveryAction {
    approval: ActionPreview,
    binding: Id,
    terms: CatalogRecoveryTerms,
}
impl CatalogRecoveryAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
    pub fn terms(&self) -> &CatalogRecoveryTerms {
        &self.terms
    }
}
/// Selected predecessor and original request for the trusted native review.
pub struct CatalogRecoveryTerms {
    pub catalog_generation: u64,
    pub authority_epoch: u64,
    pub predecessor: Id,
    pub request: Id,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CatalogRecoveryStatus {
    AwaitingApproval,
    OriginalPending,
    CheckCurrent,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    authorization: Vec<u8>,
    payload: Vec<u8>,
    follow_on: Option<Command>,
    follow_on_import: Option<ImportCommand>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u16,
    secret: Id,
    enrollment: Vec<u8>,
    enrollment_payload: Option<Vec<u8>>,
    recovery: Option<Id>,
    floor: Option<(u64, Id)>,
    pending: Option<Pending>,
    follow_on: Option<Command>,
    follow_on_import: Option<ImportCommand>,
    recovery_draft: Option<Pending>,
    custody_save: Option<(Id, u64)>,
}
impl Journal {
    fn validate_bounds(&self) -> Result<()> {
        if self
            .enrollment_payload
            .as_ref()
            .is_some_and(|payload| payload.is_empty() || payload.len() > a::MAX_PAYLOAD)
            || self.pending.as_ref().is_some_and(|p| {
                p.payload.is_empty()
                    || p.payload.len() > a::MAX_PAYLOAD
                    || p.authorization.len() > 1024
            })
            || self.recovery_draft.as_ref().is_some_and(|p| {
                p.payload.is_empty()
                    || p.payload.len() > a::MAX_PAYLOAD
                    || p.authorization.len() > 1024
            })
            || (self.pending.is_some() && self.recovery_draft.is_some())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(payload) = &self.enrollment_payload {
            let e = Enrollment::authenticate(&self.enrollment).map_err(refused)?;
            if a::payload_identity(payload) != e.initial.payload {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
}
impl Drop for Journal {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
        self.recovery.zeroize();
    }
}
enum Custody {
    Source(ProtectedSetup),
    Recovered(ProtectedMasterRecovery),
}
impl Custody {
    fn catalog(&self) -> Result<Catalog> {
        match self {
            Self::Source(s) => s.continuity_catalog(),
            Self::Recovered(s) => s.continuity_catalog(),
        }
    }
    fn check(&self, e: &Enrollment) -> Result<()> {
        match self {
            Self::Source(s) => s.check_catalog_enrollment(e),
            Self::Recovered(s) => s.check_catalog_enrollment(e),
        }
    }
    fn generation(&self) -> u64 {
        match self {
            Self::Source(s) => s.generation(),
            Self::Recovered(s) => s.configuration_generation(),
        }
    }
    fn configuration(&self) -> Result<Arc<dyn Fn() -> bool + Send + Sync>> {
        match self {
            Self::Source(s) => s.configuration_check(),
            Self::Recovered(s) => s.configuration_check(),
        }
    }
    fn authenticate(&self, c: &Credential<'_>) -> Result<()> {
        match self {
            Self::Source(s) => s.catalog_authenticate(c),
            Self::Recovered(s) => s.authenticate(credential(c)),
        }
    }
    fn save(
        &mut self,
        c: &Credential<'_>,
        continuity: CatalogContinuity,
        mutation: Id,
        generation: u64,
    ) -> Result<()> {
        match self {
            Self::Source(s) => s.save_catalog_continuity(mutation, generation, c, continuity),
            Self::Recovered(s) => s.save_catalog_continuity(mutation, generation, c, continuity),
        }
    }
}
fn read_journal(
    directory: &Path,
    key: &SelectedRecordKey,
    continuity: Option<CatalogContinuity>,
) -> Result<(Journal, u64)> {
    let mut journal = if let Some(c) = continuity {
        Journal {
            version: 1,
            secret: c.device_secret,
            enrollment: c.enrollment.clone(),
            enrollment_payload: None,
            recovery: c.recovery_secret,
            floor: floor_decode(&c.selected)?,
            pending: None,
            follow_on: None,
            follow_on_import: None,
            recovery_draft: None,
            custody_save: None,
        }
    } else {
        Journal {
            version: 1,
            secret: random()?,
            enrollment: vec![],
            enrollment_payload: None,
            recovery: None,
            floor: None,
            pending: None,
            follow_on: None,
            follow_on_import: None,
            recovery_draft: None,
            custody_save: None,
        }
    };
    let anchored_enrollment = journal.enrollment.clone();
    let anchored_recovery = journal.recovery;
    let anchored_floor = journal.floor;
    let anchored_secret = if !anchored_enrollment.is_empty() {
        Some(journal.secret)
    } else {
        None
    };
    let mut sequence = 0u64;
    loop {
        let path = directory.join(format!("native-catalog-{sequence:016x}.enc"));
        if !files::exists(&path)? {
            break;
        }
        let raw = files::read(
            &path,
            MAX_JOURNAL_BYTES + crate::protected_records::OVERHEAD,
        )?;
        let plain = key
            .open(
                &path,
                RecordPurpose::CatalogContinuity,
                &raw,
                MAX_JOURNAL_BYTES,
            )
            .map_err(refused)?;
        let next: Journal = serde_json::from_slice(&plain).map_err(refused)?;
        next.validate_bounds()?;
        if next.version != 1 || (sequence > 0 && next.secret != journal.secret) {
            return Err(WalletError::RecoveryGuarded);
        }
        journal = next;
        sequence = sequence.checked_add(1).ok_or(WalletError::Limit)?;
    }
    if let Some((index, head)) = anchored_floor {
        if journal
            .floor
            .is_none_or(|(next, next_head)| next < index || (next == index && next_head != head))
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    if let Some(secret) = anchored_secret {
        if journal.secret != secret
            || (!journal.enrollment.is_empty() && journal.enrollment != anchored_enrollment)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if journal.enrollment.is_empty() {
            journal.enrollment = anchored_enrollment;
            journal.recovery = anchored_recovery;
        }
    }
    Ok((journal, sequence))
}

fn write_journal(
    directory: &Path,
    key: &SelectedRecordKey,
    sequence: u64,
    journal: &Journal,
) -> Result<()> {
    journal.validate_bounds()?;
    let path = directory.join(format!("native-catalog-{sequence:016x}.enc"));
    let raw = Zeroizing::new(serde_json::to_vec(journal).map_err(refused)?);
    let sealed = key
        .seal(
            &path,
            RecordPurpose::CatalogContinuity,
            &raw,
            MAX_JOURNAL_BYTES,
        )
        .map_err(refused)?;
    files::publish_new(&path, &sealed)
}

fn floor_decode(raw: &[u8]) -> Result<Option<(u64, Id)>> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() != 40 {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(Some((
        u64::from_be_bytes(raw[..8].try_into().map_err(refused)?),
        raw[8..].try_into().map_err(refused)?,
    )))
}
fn floor_encode(floor: Option<(u64, Id)>) -> Vec<u8> {
    match floor {
        Some((index, head)) => {
            let mut raw = index.to_be_bytes().to_vec();
            raw.extend(head);
            raw
        }
        None => vec![],
    }
}
fn credential<'a>(c: &'a Credential<'a>) -> Credential<'a> {
    match c {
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
/// Native custody never exposes device/recovery signing secrets or a serialized
/// writable flag. Lock revokes interaction; admitted pending records survive it.
pub struct NativeCatalog {
    custody: Custody,
    gate: Arc<InteractiveAuthority>,
    key: SelectedRecordKey,
    directory: PathBuf,
    journal: Journal,
    sequence: u64,
    client: CatalogClient<UnixTransport>,
    protected: bool,
    poisoned: bool,
    closed: Arc<AtomicBool>,
    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    installed_source: Option<opening::InstalledSource>,
}
impl NativeCatalog {
    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub(crate) fn resume_source_enrollment_candidate(
        source: &mut ProtectedSetup,
        directory: &Path,
        network: Id,
        current: &Credential<'_>,
        approve: impl FnOnce(SourceEnrollmentCustodyReview) -> Result<()>,
    ) -> Result<()> {
        let key = source.catalog_record_key()?;
        if source.catalog_continuity()?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let (mut journal, sequence) = read_journal(directory, &key, None)?;
        let (mutation, base) = journal.custody_save.ok_or(WalletError::RecoveryGuarded)?;
        let recovery = journal.recovery.ok_or(WalletError::RecoveryGuarded)?;
        if sequence == 0
            || journal.floor.is_some()
            || journal.pending.is_some()
            || journal.follow_on.is_some()
            || journal.follow_on_import.is_some()
            || journal.recovery_draft.is_some()
            || source.generation() != base
            || source.pending_catalog_mutation()? != Some(mutation)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let enrollment = Enrollment::authenticate(&journal.enrollment).map_err(refused)?;
        if enrollment.network != network
            || enrollment.writer
                != SigningKey::from_bytes(&journal.secret)
                    .verifying_key()
                    .to_bytes()
            || enrollment.recovery != SigningKey::from_bytes(&recovery).verifying_key().to_bytes()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        source.check_catalog_enrollment(&enrollment)?;
        let lineage = enrollment.identity().map_err(refused)?;
        let payload = journal
            .enrollment_payload
            .as_deref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let mut catalog = source.continuity_catalog()?;
        if catalog.lineage().map_err(refused)? != Some(lineage) {
            return Err(WalletError::RecoveryGuarded);
        }
        // The marker is already selected under this lease. The owning guard
        // verifies the retained ciphertext and semantic body without writing.
        catalog
            .guard_enrollment_payload(&enrollment, payload)
            .map_err(refused)?;
        source.resume_catalog_continuity_reviewed(
            mutation,
            base,
            current,
            CatalogContinuity {
                version: 1,
                enrollment: journal.enrollment.clone(),
                device_secret: journal.secret,
                recovery_secret: journal.recovery,
                selected: Vec::new(),
                pending: None,
            },
            || {
                approve(SourceEnrollmentCustodyReview {
                    catalog_generation: enrollment.initial.generation,
                    catalog_digest: enrollment.initial.digest,
                    enrollment: lineage,
                })
            },
        )?;
        journal.custody_save = None;
        write_journal(directory, &key, sequence, &journal)
    }

    pub(crate) fn open_source(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(Self, Session)> {
        let source = ProtectedSetup::open(directory, id, current)?;
        let key = source.catalog_record_key()?;
        let scope = source.catalog_interaction_scope();
        let protected = source.is_protected()?;
        let continuity = source.catalog_continuity()?;
        Self::open(
            Custody::Source(source),
            key,
            scope,
            protected,
            directory,
            endpoints,
            continuity,
        )
    }
    pub(crate) fn open_source_resume(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(Self, Session)> {
        let source = ProtectedSetup::open_catalog_resume(directory, id, current)?;
        let key = source.catalog_record_key()?;
        let scope = source.catalog_interaction_scope();
        let protected = source.is_protected()?;
        let continuity = source.catalog_continuity()?;
        let result = Self::open(
            Custody::Source(source),
            key,
            scope,
            protected,
            directory,
            endpoints,
            continuity,
        )?;
        if result.0.journal.custody_save.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(result)
    }
    pub(crate) fn open_recovered_custody(
        source: ProtectedMasterRecovery,
        directory: &Path,
        endpoints: [PathBuf; 2],
    ) -> Result<(Self, Session)> {
        let missing_catalog = match std::fs::symlink_metadata(directory.join("catalog")) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            _ => return Err(WalletError::RecoveryGuarded),
        };
        let saved_draft = if missing_catalog {
            Some(source.catalog_adoption_draft()?)
        } else {
            None
        };
        let key = source.catalog_record_key()?;
        let scope = source.interaction_scope();
        let continuity = source.catalog_continuity()?;
        let protected = source.is_protected()?;
        let (mut native, session) = Self::open(
            Custody::Recovered(source),
            key,
            scope,
            protected,
            directory,
            endpoints,
            continuity,
        )?;
        if native.journal.pending.is_none() && native.journal.recovery_draft.is_none() {
            if let Some(draft) = saved_draft {
                let change = a::Change::parse(&draft).map_err(refused)?;
                let signer = if change.kind == a::RECOVER {
                    SigningKey::from_bytes(
                        native
                            .journal
                            .recovery
                            .as_ref()
                            .ok_or(WalletError::RecoveryGuarded)?,
                    )
                } else {
                    native.signer()
                };
                let current = native.client.current(
                    &native.e()?,
                    &signer,
                    native
                        .journal
                        .floor
                        .map(|(index, head)| a::Floor { index, head }),
                )?;
                if current.decision().change().is_some_and(|accepted| {
                    accepted.encode().ok().as_deref() == Some(draft.as_slice())
                }) {
                    if let Custody::Recovered(source) = &native.custody {
                        source.finish_adoption(&current)?;
                    }
                    native.remember(current.decision())?;
                } else {
                    change.check(current.decision()).map_err(refused)?;
                    native.journal.recovery_draft = Some(Pending {
                        authorization: draft,
                        payload: current.decision().payload().to_vec(),
                        follow_on: None,
                        follow_on_import: None,
                    });
                    native.persist()?;
                }
            }
        }
        Ok((native, session))
    }
    pub(crate) fn open_recovered(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        endpoints: [PathBuf; 2],
    ) -> Result<(Self, Session)> {
        Self::open_recovered_custody(
            ProtectedMasterRecovery::open(directory, id, current)?,
            directory,
            endpoints,
        )
    }
    /// Start from an actual authenticated saved full-wallet package. The
    /// independent companion is decrypted again and checked against that exact
    /// original root before destination custody is created. Neither value alone
    /// grants writable authority; preview_recovery/recover remain required.
    pub(crate) fn begin_recovery(
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
        companion: &Path,
        identity: &age::x25519::Identity,
        directory: &Path,
        id: Id,
        endpoints: [PathBuf; 2],
        method: Protection<'_>,
    ) -> Result<(Self, Session)> {
        let material = inactive.into_validated_master()?;
        let continuity =
            crate::protected_master_recovery::open_companion(companion, identity, &material)?;
        Self::stage_recovery(directory, id, &material, continuity, endpoints, method)
    }
    /// Finish only the saved destination's original initial Vault candidate.
    /// New device keys, request IDs and wrapping state are never substituted.
    pub(crate) fn resume_recovery_staging(
        inactive: crate::wallet_recovery_package::portable::InactiveImport,
        companion: &Path,
        identity: &age::x25519::Identity,
        directory: &Path,
        id: Id,
        endpoints: [PathBuf; 2],
        current: Credential<'_>,
    ) -> Result<(Self, Session)> {
        let material = inactive.into_validated_master()?;
        let continuity =
            crate::protected_master_recovery::open_companion(companion, identity, &material)?;
        let e = Enrollment::authenticate(&continuity.enrollment).map_err(refused)?;
        let recovery = SigningKey::from_bytes(
            continuity
                .recovery_secret
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?,
        );
        let client = CatalogClient {
            transport: UnixTransport {
                endpoints: endpoints.clone(),
            },
        };
        let observed = client.current(
            &e,
            &recovery,
            floor_decode(&continuity.selected)?.map(|(index, head)| a::Floor { index, head }),
        )?;
        let source = ProtectedMasterRecovery::resume_stage_saved(
            directory,
            id,
            &material,
            &continuity,
            &observed,
            current,
        )?;
        Self::open_recovered_custody(source, directory, endpoints)
    }
    /// Called only by the checked native package/companion opening path. It
    /// stages destination-owned CURRENT and the original unsigned recovery intent
    /// before a remote effect. Fresh destination authentication is still required.
    pub(crate) fn stage_recovery(
        directory: &Path,
        id: Id,
        material: &crate::wallet_recovery_package::ValidatedMasterMaterial,
        mut continuity: CatalogContinuity,
        endpoints: [PathBuf; 2],
        method: Protection<'_>,
    ) -> Result<(Self, Session)> {
        let e = Enrollment::authenticate(&continuity.enrollment).map_err(refused)?;
        let recovery = SigningKey::from_bytes(
            continuity
                .recovery_secret
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?,
        );
        let client = CatalogClient {
            transport: UnixTransport {
                endpoints: endpoints.clone(),
            },
        };
        let current = client.current(
            &e,
            &recovery,
            floor_decode(&continuity.selected)?.map(|(index, head)| a::Floor { index, head }),
        )?;
        let request = random()?;
        let secret = random()?;
        let next_writer = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
        let selected = current.decision();
        let change = a::Change {
            kind: a::RECOVER,
            lineage: e.identity().map_err(refused)?,
            request,
            command: adoption_command(directory, id, material.lineage()?, request),
            predecessor: selected.head(),
            epoch: selected.epoch(),
            before: *selected.state(),
            after: *selected.state(),
            next_writer,
        };
        change.check(selected).map_err(refused)?;
        continuity.device_secret = secret;
        continuity.pending = None;
        let source = ProtectedMasterRecovery::stage_adoption(
            directory,
            id,
            material,
            continuity,
            &current,
            request,
            AdoptionKind::Recovery,
            method,
        )?;
        let (native, session) = Self::open_recovered_custody(source, directory, endpoints)?;
        let expected_draft = change.encode().map_err(refused)?;
        if native
            .journal
            .recovery_draft
            .as_ref()
            .is_none_or(|draft| draft.authorization != expected_draft)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok((native, session))
    }
    /// Explicit v3 continuation from independently authenticated S05A custody.
    /// The captured snapshot grants no allocator authority; challenged provider
    /// agreement and a separately admitted RECOVER remain mandatory.
    pub(crate) fn stage_v3_recovery(
        staged: &crate::native_restore_staging::StagedRestore,
        companion: &Path,
        identity: &age::x25519::Identity,
        endpoints: [PathBuf; 2],
        current: Credential<'_>,
        resume: bool,
    ) -> Result<(Self, Session)> {
        let (directory, id, material, origin) = staged.promotion_material(&current)?;
        let mut continuity = crate::protected_master_recovery::open_companion(
            companion,
            identity,
            material.master(),
        )?;
        let enrollment = Enrollment::authenticate(&continuity.enrollment).map_err(refused)?;
        let recovery = SigningKey::from_bytes(
            continuity
                .recovery_secret
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?,
        );
        let client = CatalogClient {
            transport: UnixTransport {
                endpoints: endpoints.clone(),
            },
        };
        let observed = client.current(
            &enrollment,
            &recovery,
            floor_decode(&continuity.selected)?.map(|(index, head)| a::Floor { index, head }),
        )?;
        staged.check_promotion_lifecycle()?;
        let source = if resume {
            ProtectedMasterRecovery::resume_v3_stage_saved(
                &directory,
                id,
                &material,
                &origin,
                &continuity,
                &observed,
                current,
            )?
        } else {
            // Destination wrapping authenticates the same selected local method.
            // Fresh writer/request are retained by the owning Vault before effects.
            let method = match &current {
                Credential::Password { slot, password } => Protection::Password {
                    slot: *slot,
                    password,
                },
                _ => return Err(WalletError::RecoveryGuarded),
            };
            continuity.device_secret = random()?;
            continuity.pending = None;
            ProtectedMasterRecovery::stage_v3_adoption(
                &directory,
                id,
                &material,
                origin,
                continuity,
                &observed,
                random()?,
                method,
            )?
        };
        let result = Self::open_recovered_custody(source, &directory, endpoints)?;
        staged.publish_promotion(|| result)
    }
    pub fn preview_recovery(&self, session: &Session) -> Result<CatalogRecoveryAction> {
        self.gate.check_session(session).map_err(refused)?;
        let draft = self
            .journal
            .recovery_draft
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let change = a::Change::parse(&draft.authorization).map_err(refused)?;
        let binding = a::identity(b"native-exact-recovery", &draft.authorization);
        let approval = self
            .gate
            .preview_local(session, LocalAction::CatalogRecovery, &binding)
            .map_err(refused)?;
        Ok(CatalogRecoveryAction {
            approval,
            binding,
            terms: CatalogRecoveryTerms {
                catalog_generation: change.before.generation,
                authority_epoch: change.epoch,
                predecessor: change.predecessor,
                request: change.request,
            },
        })
    }
    /// A retained local state, independent of current provider availability.
    pub fn recovery_status(&self, session: &Session) -> Result<CatalogRecoveryStatus> {
        self.gate.check_session(session).map_err(refused)?;
        if let Some(pending) = &self.journal.pending {
            let size = pending
                .authorization
                .len()
                .checked_sub(64)
                .ok_or(WalletError::RecoveryGuarded)?;
            let change = a::Change::parse(&pending.authorization[..size]).map_err(refused)?;
            if change.kind != a::RECOVER {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(CatalogRecoveryStatus::OriginalPending);
        }
        Ok(if self.journal.recovery_draft.is_some() {
            CatalogRecoveryStatus::AwaitingApproval
        } else {
            CatalogRecoveryStatus::CheckCurrent
        })
    }
    pub fn recover(
        &mut self,
        session: &Session,
        action: CatalogRecoveryAction,
        current: Credential<'_>,
        confirm_unprotected: bool,
    ) -> Result<()> {
        let draft = self
            .journal
            .recovery_draft
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if a::identity(b"native-exact-recovery", &draft.authorization) != action.binding {
            return Err(WalletError::RecoveryGuarded);
        }
        let change = a::Change::parse(&draft.authorization).map_err(refused)?;
        self.sensitive(
            session,
            &action.approval,
            LocalAction::CatalogRecovery,
            action.binding,
            &current,
            confirm_unprotected,
        )?;
        let recovery = SigningKey::from_bytes(
            self.journal
                .recovery
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?,
        );
        // The proposed writer is not authorized until RECOVER commits. The
        // retained recovery key challenges both enrolled providers before any
        // signature or local pending record can escape this worker.
        let enrollment = self.e()?;
        let observed = self.client.current(
            &enrollment,
            &recovery,
            self.journal
                .floor
                .map(|(index, head)| a::Floor { index, head }),
        )?;
        change.check(observed.decision()).map_err(refused)?;
        self.gate.check_session(session).map_err(refused)?;
        let draft = self
            .journal
            .recovery_draft
            .take()
            .ok_or(WalletError::RecoveryGuarded)?;
        self.retain(
            sign(&recovery, draft.authorization),
            draft.payload,
            None,
            None,
        )?;
        self.resume_recovery(session)
    }
    /// Reconcile the original signed RECOVER after a lost reply; destination
    /// custody and request remain the ones retained before dispatch.
    pub fn resume_recovery(&mut self, session: &Session) -> Result<()> {
        self.gate.check_session(session).map_err(refused)?;
        let e = self.e()?;
        let recovery = SigningKey::from_bytes(
            self.journal
                .recovery
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?,
        );
        let pending = self
            .journal
            .pending
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let n = pending
            .authorization
            .len()
            .checked_sub(64)
            .ok_or(WalletError::RecoveryGuarded)?;
        let change = a::Change::parse(&pending.authorization[..n]).map_err(refused)?;
        if change.kind != a::RECOVER {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = match self.client.lookup(&e, &recovery, change.request) {
            Ok(selected) => {
                if selected.change() != Some(&change) {
                    return Err(WalletError::RecoveryGuarded);
                }
                self.client
                    .replicate(&self.journal.enrollment, &e, &recovery, &selected, &[])?;
                selected
            }
            Err(_) => {
                let observed = self.client.current(
                    &e,
                    &recovery,
                    self.journal
                        .floor
                        .map(|(index, head)| a::Floor { index, head }),
                )?;
                change.check(observed.decision()).map_err(refused)?;
                self.client.decide(
                    &self.journal.enrollment,
                    &e,
                    &recovery,
                    &pending.authorization,
                    &pending.payload,
                )?
            }
        };
        if selected.payload() != pending.payload {
            return Err(WalletError::RecoveryGuarded);
        }
        let observed = self.current()?;
        if observed
            .decision()
            .records()
            .get(selected.floor().index as usize)
            != selected.records().last()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        match &self.custody {
            Custody::Recovered(source) => source.finish_adoption(&observed)?,
            _ => return Err(WalletError::RecoveryGuarded),
        };
        self.remember(observed.decision())?;
        self.publish(session, ())
    }
    /// Freshly authenticate the destination before resuming its selected RECOVER.
    pub fn resume_recovery_protected(
        &mut self,
        session: &Session,
        current: Credential<'_>,
    ) -> Result<()> {
        self.gate.check_session(session).map_err(refused)?;
        self.custody.authenticate(&current)?;
        self.resume_recovery(session)
    }
    fn open(
        custody: Custody,
        key: SelectedRecordKey,
        scope: Id,
        protected: bool,
        directory: &Path,
        endpoints: [PathBuf; 2],
        continuity: Option<CatalogContinuity>,
    ) -> Result<(Self, Session)> {
        let (journal, sequence) = read_journal(directory, &key, continuity)?;
        if !journal.enrollment.is_empty() {
            custody.check(&Enrollment::authenticate(&journal.enrollment).map_err(refused)?)?;
        }
        let gate = InteractiveAuthority::new(
            scope,
            protected,
            Sha256::digest(custody.generation().to_le_bytes()).into(),
        )
        .map_err(refused)?;
        gate.bind_configuration_check(custody.configuration()?)
            .map_err(refused)?;
        let session = gate
            .open_session_if(&gate.authentication_stamp().map_err(refused)?)
            .map_err(refused)?;
        let mut this = Self {
            custody,
            gate,
            key,
            directory: directory.into(),
            journal,
            sequence,
            client: CatalogClient {
                transport: UnixTransport { endpoints },
            },
            protected,
            poisoned: false,
            closed: Arc::new(AtomicBool::new(false)),
            #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
            installed_source: None,
        };
        if sequence == 0 {
            this.persist()?;
        }
        Ok((this, session))
    }
    fn persist(&mut self) -> Result<()> {
        if self.poisoned {
            return Err(WalletError::RecoveryGuarded);
        }
        self.poisoned = true;
        write_journal(&self.directory, &self.key, self.sequence, &self.journal)?;
        self.sequence = self.sequence.checked_add(1).ok_or(WalletError::Limit)?;
        self.poisoned = false;
        Ok(())
    }
    fn publish<T>(&self, session: &Session, value: T) -> Result<T> {
        if self.closed.load(Ordering::Acquire) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.gate
            .publish_session(session, || value)
            .map_err(refused)
    }
    fn e(&self) -> Result<Enrollment> {
        if self.poisoned || self.journal.custody_save.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let e = Enrollment::authenticate(&self.journal.enrollment).map_err(refused)?;
        self.custody.check(&e)?;
        Ok(e)
    }
    fn signer(&self) -> SigningKey {
        SigningKey::from_bytes(&self.journal.secret)
    }
    pub fn peer_key(&self, session: &Session) -> Result<Id> {
        self.gate.check_session(session).map_err(refused)?;
        self.publish(session, self.signer().verifying_key().to_bytes())
    }
    pub fn lock(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.gate.revoke();
    }
    pub fn source_enrollment(&self, session: &Session) -> Result<SourceEnrollment> {
        self.gate.check_session(session).map_err(refused)?;
        if !matches!(&self.custody, Custody::Source(_)) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(if self.journal.enrollment.is_empty() {
            SourceEnrollment::Unenrolled
        } else if self.journal.custody_save.is_some() {
            SourceEnrollment::CustodyPending
        } else if self.journal.enrollment_payload.is_some() {
            SourceEnrollment::ProvidersPending
        } else {
            SourceEnrollment::Enrolled
        })
    }

    /// Refuse a launcher selection that crosses a retained original, even if
    /// the same socket names would happen to resolve in that environment.
    pub fn check_source_enrollment(
        &self,
        session: &Session,
        providers: &CatalogProviders,
        peer: Id,
    ) -> Result<SourceEnrollment> {
        let state = self.source_enrollment(session)?;
        if state != SourceEnrollment::Unenrolled {
            let enrollment = self.e()?;
            if enrollment.network != providers.network
                || enrollment.providers != providers.identities
                || enrollment.peers != [self.signer().verifying_key().to_bytes(), peer]
                || self.client.transport.endpoints != providers.endpoints
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(state)
    }
    pub fn preview_enrollment(
        &self,
        session: &Session,
        providers: CatalogProviders,
        peer: Id,
    ) -> Result<EnrollmentAction> {
        self.gate.check_session(session).map_err(refused)?;
        if !self.journal.enrollment.is_empty() || self.journal.pending.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let recovery = Zeroizing::new(random()?);
        let writer = self.signer().verifying_key().to_bytes();
        let (e, payload) = match &self.custody {
            Custody::Source(s) => s.new_catalog_enrollment_payload(
                providers.network,
                providers.identities,
                [writer, peer],
                SigningKey::from_bytes(&recovery).verifying_key().to_bytes(),
                writer,
            )?,
            _ => return Err(WalletError::RecoveryGuarded),
        };
        let signed = sign(&self.signer(), e.encode().map_err(refused)?);
        let binding = a::identity(b"native-enrollment", &signed);
        let approval = self
            .gate
            .preview_local(session, LocalAction::CatalogEnrollment, &binding)
            .map_err(refused)?;
        Ok(EnrollmentAction {
            approval,
            binding,
            signed,
            payload,
            recovery,
            providers,
        })
    }
    /// A previously generated local peer identity gains standing entitlement
    /// only after this exact fresh ceremony. An account exchange is insufficient.
    pub fn preview_peer_enrollment(
        &self,
        session: &Session,
        signed: Vec<u8>,
    ) -> Result<PeerEnrollmentAction> {
        self.gate.check_session(session).map_err(refused)?;
        if !self.journal.enrollment.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        let e = Enrollment::authenticate(&signed).map_err(refused)?;
        self.custody.check(&e)?;
        if !e.peers.contains(&self.signer().verifying_key().to_bytes()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let binding = a::identity(b"native-peer-enrollment", &signed);
        let approval = self
            .gate
            .preview_local(session, LocalAction::CatalogEnrollment, &binding)
            .map_err(refused)?;
        Ok(PeerEnrollmentAction {
            approval,
            binding,
            signed,
        })
    }
    pub fn enroll_peer(
        &mut self,
        session: &Session,
        action: PeerEnrollmentAction,
        current: Credential<'_>,
        confirm_unprotected: bool,
    ) -> Result<Session> {
        self.sensitive(
            session,
            &action.approval,
            LocalAction::CatalogEnrollment,
            action.binding,
            &current,
            confirm_unprotected,
        )?;
        let e = Enrollment::authenticate(&action.signed).map_err(refused)?;
        let observed = self.client.current(&e, &self.signer(), None)?;
        let mut catalog = self.custody.catalog()?;
        // Initial sharing must bind the retained original Catalog. Later copies
        // use the protected full-master adoption boundary instead.
        catalog.enroll_current(&observed).map_err(refused)?;
        self.journal.enrollment = action.signed;
        self.prepare_custody_save()?;
        self.finish_custody_save(&current)?;
        self.remember(observed.decision())?;
        self.reopen_session()
    }
    fn sensitive(
        &self,
        session: &Session,
        preview: &ActionPreview,
        action: LocalAction,
        binding: Id,
        current: &Credential<'_>,
        confirm_unprotected: bool,
    ) -> Result<()> {
        self.custody.authenticate(current)?;
        let grant = if self.protected {
            self.gate.approve_sensitive_authenticated(session, preview)
        } else if confirm_unprotected {
            self.gate.approve_sensitive_confirmed(session, preview)
        } else {
            return Err(WalletError::RecoveryGuarded);
        }
        .map_err(refused)?;
        self.gate
            .consume_local(&grant, action, &binding)
            .map_err(refused)
    }
    pub fn preview_companion(
        &self,
        session: &Session,
        path: &Path,
        recipient: age::x25519::Recipient,
    ) -> Result<CompanionAction> {
        self.preview_companion_inner(session, path, recipient, None)
    }

    fn preview_companion_inner(
        &self,
        session: &Session,
        path: &Path,
        recipient: age::x25519::Recipient,
        opening_path: Option<&Path>,
    ) -> Result<CompanionAction> {
        self.gate.check_session(session).map_err(refused)?;
        if !path.is_absolute() || self.journal.pending.is_some() || self.journal.recovery.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let current = self.current()?;
        current
            .authorize_writer(self.signer().verifying_key().to_bytes())
            .map_err(refused)?;
        let mut bytes = b"native-catalog-companion".to_vec();
        bytes.extend(path.as_os_str().as_encoded_bytes());
        bytes.extend(recipient.to_string().as_bytes());
        bytes.extend(current.decision().head());
        if let Some(opening_path) = opening_path {
            bytes.extend(b"independent-opening-file");
            bytes.extend(opening_path.as_os_str().as_encoded_bytes());
        }
        let binding = a::identity(b"native-companion-export", &bytes);
        let approval = self
            .gate
            .preview_local(session, LocalAction::RecoveryExport, &binding)
            .map_err(refused)?;
        Ok(CompanionAction {
            approval,
            binding,
            path: path.into(),
            recipient,
            current,
        })
    }
    pub fn save_companion(
        &mut self,
        session: &Session,
        action: CompanionAction,
        identity: &age::x25519::Identity,
        current: Credential<'_>,
        confirm_unprotected: bool,
    ) -> Result<()> {
        self.save_companion_inner(
            session,
            action,
            identity,
            current,
            confirm_unprotected,
            None,
            || Ok(()),
        )
    }

    /// Freeze the exact companion and independent opener destinations before
    /// review. Reuse an existing private opener if an earlier save was
    /// interrupted. Opening text never leaves native custody.
    pub fn preview_saved_companion(
        &self,
        session: &Session,
        path: &Path,
        opening_path: &Path,
    ) -> Result<SavedCompanionAction> {
        self.gate.check_session(session).map_err(refused)?;
        if path.starts_with(&self.directory)
            || opening_path.starts_with(&self.directory)
            || path.parent() == opening_path.parent()
        {
            return Err(WalletError::Permissions);
        }
        let companion_exists = files::exists(path)?;
        let identity = if files::exists(opening_path)? {
            let bytes = files::read(opening_path, 1024)?;
            std::str::from_utf8(&bytes)
                .map_err(refused)?
                .parse::<age::x25519::Identity>()
                .map_err(refused)?
        } else if companion_exists {
            return Err(WalletError::RecoveryGuarded);
        } else {
            age::x25519::Identity::generate()
        };
        let action =
            self.preview_companion_inner(session, path, identity.to_public(), Some(opening_path))?;
        Ok(SavedCompanionAction {
            action,
            opening_path: opening_path.into(),
            identity,
        })
    }

    pub fn save_companion_with_independent_opening(
        &mut self,
        session: &Session,
        action: SavedCompanionAction,
        current: Credential<'_>,
        admit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.save_companion_inner(
            session,
            action.action,
            &action.identity,
            current,
            false,
            Some(&action.opening_path),
            admit,
        )
    }

    fn save_companion_inner(
        &mut self,
        session: &Session,
        action: CompanionAction,
        identity: &age::x25519::Identity,
        current: Credential<'_>,
        confirm_unprotected: bool,
        opening_path: Option<&Path>,
        admit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.sensitive(
            session,
            &action.approval,
            LocalAction::RecoveryExport,
            action.binding,
            &current,
            confirm_unprotected,
        )?;
        let observed = self.current()?;
        if observed.decision().head() != action.current.decision().head() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.gate.check_session(session).map_err(refused)?;
        admit()?;
        self.remember(observed.decision())?;
        let continuity = self.continuity();
        let e = self.e()?;
        let catalog = self.custody.catalog()?;
        let scope = catalog.identity().map_err(refused)?.scope;
        if let Some(opening_path) = opening_path {
            use age::secrecy::ExposeSecret;
            let secret = identity.to_string();
            let bytes = secret.expose_secret().as_bytes();
            if !files::exists(opening_path)? {
                files::publish_new(opening_path, bytes)?;
            }
            files::resync(opening_path, bytes)?;
        }
        crate::protected_master_recovery::save_companion(
            &action.path,
            &continuity,
            e.root,
            scope,
            &observed,
            &action.recipient,
            identity,
        )
    }
    fn continuity(&self) -> CatalogContinuity {
        CatalogContinuity {
            version: 1,
            enrollment: self.journal.enrollment.clone(),
            device_secret: self.journal.secret,
            recovery_secret: self.journal.recovery,
            selected: floor_encode(self.journal.floor),
            pending: None,
        }
    }
    /// Store independent recovery/standing authority before the first provider
    /// effect. A failed reply is reconciled by resume_enrollment with these bytes.
    pub fn enroll(
        &mut self,
        session: &Session,
        action: EnrollmentAction,
        current: Credential<'_>,
        confirm_unprotected: bool,
    ) -> Result<(Session, Vec<u8>)> {
        self.enroll_inner(session, action, current, confirm_unprotected, || Ok(()))
    }

    /// Existing exact enrollment with the installed host's CURRENT
    /// transition admitted at the first durable mutation.
    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub fn enroll_installed_source(
        &mut self,
        session: &Session,
        action: EnrollmentAction,
        current: Credential<'_>,
        admit: impl FnOnce() -> Result<()>,
    ) -> Result<Session> {
        if self.installed_source.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.enroll_inner(session, action, current, false, admit)
            .map(|(session, _)| session)
    }

    fn enroll_inner(
        &mut self,
        session: &Session,
        action: EnrollmentAction,
        current: Credential<'_>,
        confirm_unprotected: bool,
        admit: impl FnOnce() -> Result<()>,
    ) -> Result<(Session, Vec<u8>)> {
        self.sensitive(
            session,
            &action.approval,
            LocalAction::CatalogEnrollment,
            action.binding,
            &current,
            confirm_unprotected,
        )?;
        if self.client.transport.endpoints != action.providers.endpoints {
            return Err(WalletError::RecoveryGuarded);
        }
        let enrollment = Enrollment::authenticate(&action.signed).map_err(refused)?;
        if enrollment.initial.payload != a::payload_identity(&action.payload)
            || action.payload.is_empty()
            || action.payload.len() > a::MAX_PAYLOAD
        {
            return Err(WalletError::RecoveryGuarded);
        }
        admit()?;
        self.journal.enrollment_payload = Some(action.payload);
        self.journal.enrollment = action.signed;
        self.journal.recovery = Some(*action.recovery);
        self.prepare_custody_save()?;
        {
            let mut catalog = self.custody.catalog()?;
            catalog
                .guard_enrollment_payload(
                    &enrollment,
                    self.journal
                        .enrollment_payload
                        .as_ref()
                        .ok_or(WalletError::RecoveryGuarded)?,
                )
                .map_err(refused)?;
        }

        self.finish_custody_save(&current)?;
        let session = self.reopen_session()?;
        self.resume_enrollment(&session, &action.providers.capabilities)?;
        self.publish(&session, ())?;
        Ok((session, self.journal.enrollment.clone()))
    }
    fn prepare_custody_save(&mut self) -> Result<()> {
        if self.poisoned || self.journal.custody_save.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.journal.custody_save = Some((random()?, self.custody.generation()));
        self.persist()
    }
    fn finish_custody_save(&mut self, current: &Credential<'_>) -> Result<()> {
        let (mutation, base) = self
            .journal
            .custody_save
            .ok_or(WalletError::RecoveryGuarded)?;
        self.custody
            .save(current, self.continuity(), mutation, base)?;
        // The restricted continuation reauthenticates the selected/candidate
        // payload and proves the only semantic change is exact continuity.
        if let Custody::Source(source) = &mut self.custody {
            let continuity = CatalogContinuity {
                version: 1,
                enrollment: self.journal.enrollment.clone(),
                device_secret: self.journal.secret,
                recovery_secret: self.journal.recovery,
                selected: floor_encode(self.journal.floor),
                pending: None,
            };
            source.resume_catalog_continuity(mutation, base, current, continuity)?;
        }
        self.journal.custody_save = None;
        self.persist()
    }
    /// Continue the same locally retained Vault payload mutation before any
    /// provider enrollment. Vault::apply authenticates an existing CANDIDATE and
    /// installs its original bytes, or returns its exact selected receipt.
    pub fn resume_enrollment_custody(
        &mut self,
        session: &Session,
        current: Credential<'_>,
    ) -> Result<Session> {
        self.gate.check_session(session).map_err(refused)?;
        self.custody.authenticate(&current)?;
        self.finish_custody_save(&current)?;
        self.reopen_session()
    }

    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub fn resume_installed_enrollment_custody(
        &mut self,
        session: &Session,
        current: Credential<'_>,
        admit: impl FnOnce() -> Result<()>,
    ) -> Result<Session> {
        if self.installed_source.is_none()
            || self.source_enrollment(session)? != SourceEnrollment::CustodyPending
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.custody.authenticate(&current)?;
        admit()?;
        self.finish_custody_save(&current)?;
        self.reopen_session()
    }
    fn reopen_session(&self) -> Result<Session> {
        if self.closed.load(Ordering::Acquire) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.gate
            .revalidated_configuration(
                Sha256::digest(self.custody.generation().to_le_bytes()).into(),
                self.protected,
                self.custody.configuration()?,
            )
            .map_err(refused)?;
        let session = self
            .gate
            .open_session_if(&self.gate.authentication_stamp().map_err(refused)?)
            .map_err(refused)?;
        if self.closed.load(Ordering::Acquire) {
            self.gate.revoke();
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(session)
    }
    pub fn resume_enrollment(
        &mut self,
        session: &Session,
        capabilities: &[Vec<u8>; 2],
    ) -> Result<()> {
        self.gate.check_session(session).map_err(refused)?;
        let enrollment = self.e()?;
        let payload = self
            .journal
            .enrollment_payload
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if a::payload_identity(payload) != enrollment.initial.payload {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut catalog = self.custody.catalog()?;
        catalog
            .guard_enrollment_payload(&enrollment, payload)
            .map_err(refused)?;
        let decision = self.client.enroll(
            &self.journal.enrollment,
            payload,
            capabilities,
            &self.signer(),
        )?;
        let current = self.client.current(&self.e()?, &self.signer(), None)?;
        if decision.head() != current.decision().head() {
            return Err(WalletError::RecoveryGuarded);
        }
        catalog.enroll_current(&current).map_err(refused)?;
        self.journal.enrollment_payload = None;
        self.remember(&decision)?;
        self.publish(session, ())
    }
    fn remember(&mut self, decision: &VerifiedDecision) -> Result<()> {
        let f = decision.floor();
        self.journal.floor = Some((f.index, f.head));
        self.journal.pending = None;
        self.persist()
    }
    /// Explicit current acquisition and protected progress retention. Returns a
    /// new session because the same owning Vault generation has changed. A
    /// failed provider read preserves earlier authenticated rows with a gap.
    pub fn refresh_staged_progress(
        &mut self,
        staged: &mut crate::native_restore_staging::StagedRestore,
        session: &Session,
        mutation: Id,
        current: Credential<'_>,
    ) -> Result<Session> {
        self.refresh_staged_progress_inner(staged, session, mutation, current, false)
            .map(|(session, _)| session)
    }
    /// Authenticate a single exact writer cut for both the retained progress
    /// and the native host's current selection. A failure leaves historical
    /// progress available but provides no writer cut.
    pub fn refresh_staged_writer_progress(
        &mut self,
        staged: &mut crate::native_restore_staging::StagedRestore,
        session: &Session,
        mutation: Id,
        current: Credential<'_>,
    ) -> Result<(Session, Option<(Current, Vec<CurrentRestoreAccount>)>)> {
        self.refresh_staged_progress_inner(staged, session, mutation, current, true)
    }
    fn refresh_staged_progress_inner(
        &mut self,
        staged: &mut crate::native_restore_staging::StagedRestore,
        session: &Session,
        mutation: Id,
        current: Credential<'_>,
        require_writer: bool,
    ) -> Result<(Session, Option<(Current, Vec<CurrentRestoreAccount>)>)> {
        self.gate.check_session(session).map_err(refused)?;
        self.custody.authenticate(&current)?;
        staged.check_promotion_lifecycle()?;
        let intended = staged.captured_intended()?.clone();
        let observed = if require_writer {
            self.current_writer_snapshot(session)
        } else {
            self.current()
        };
        let Custody::Recovered(master) = &mut self.custody else {
            return Err(WalletError::RecoveryGuarded);
        };
        let (evidence, writer_current) = match observed {
            Ok(observed) => {
                let (evidence, accounts) =
                    master.refresh_recovery_progress(mutation, current, &observed, &intended)?;
                (evidence, Some((observed, accounts)))
            }
            Err(error) => (
                master.record_recovery_failure(
                    mutation,
                    current,
                    if matches!(error, WalletError::Io) {
                        crate::native_restore_staging::RecoveryProgressGap::Unavailable
                    } else {
                        crate::native_restore_staging::RecoveryProgressGap::Refused
                    },
                )?,
                None,
            ),
        };
        staged.record_recovery_progress(evidence)?;
        Ok((self.reopen_session()?, writer_current))
    }
    /// Load only previously authenticated progress from the existing protected
    /// child. Display stays pure; this explicit read grants no fresh authority.
    pub fn read_staged_progress(
        &self,
        staged: &mut crate::native_restore_staging::StagedRestore,
        session: &Session,
    ) -> Result<()> {
        self.gate.check_session(session).map_err(refused)?;
        let Custody::Recovered(master) = &self.custody else {
            return Err(WalletError::RecoveryGuarded);
        };
        staged.record_recovery_progress(master.retained_recovery_progress()?)?;
        self.gate.check_session(session).map_err(refused)
    }

    pub fn current_snapshot(&self, session: &Session) -> Result<Current> {
        self.gate.check_session(session).map_err(refused)?;
        self.publish(session, self.current()?)
    }
    /// A captured or merely promoted Catalog cannot establish current writer authority.
    pub fn current_writer_snapshot(&self, session: &Session) -> Result<Current> {
        if self.recovery_status(session)? != CatalogRecoveryStatus::CheckCurrent {
            return Err(WalletError::RecoveryGuarded);
        }
        let current = self.current_snapshot(session)?;
        current
            .authorize_writer(self.signer().verifying_key().to_bytes())
            .map_err(refused)?;
        self.publish(session, current)
    }
    fn current(&self) -> Result<Current> {
        if self.journal.enrollment_payload.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.client.current_with_recovery(
            &self.e()?,
            &self.signer(),
            self.journal
                .floor
                .map(|(index, head)| a::Floor { index, head }),
            self.journal
                .recovery
                .as_ref()
                .map(SigningKey::from_bytes)
                .as_ref(),
        )
    }
    fn retain(
        &mut self,
        authorization: Vec<u8>,
        payload: Vec<u8>,
        follow_on: Option<Command>,
        follow_on_import: Option<ImportCommand>,
    ) -> Result<()> {
        if self.journal.pending.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.journal.follow_on = None;
        self.journal.follow_on_import = None;
        self.journal.pending = Some(Pending {
            authorization,
            payload,
            follow_on,
            follow_on_import,
        });
        #[cfg(test)]
        if FAIL_PENDING_PUBLICATION.with(|v| v.replace(false)) {
            self.poisoned = true;
            return Err(WalletError::Io);
        }
        self.persist()
    }
    fn finish_pending(&mut self, catalog: &mut Catalog) -> Result<Option<Command>> {
        let e = self.e()?;
        let pending = self
            .journal
            .pending
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let n = pending
            .authorization
            .len()
            .checked_sub(64)
            .ok_or(WalletError::RecoveryGuarded)?;
        let change = a::Change::parse(&pending.authorization[..n]).map_err(refused)?;
        // Always look up the original before an exact reapplication. Failure is
        // not absence: only a fresh matching predecessor permits exact resend.
        let selected = match self.client.lookup(&e, &self.signer(), change.request) {
            Ok(d) => {
                let last = d.records().last().ok_or(WalletError::RecoveryGuarded)?;
                if a::Record::parse(last, &e).map_err(refused)?.authorization
                    != pending.authorization
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                self.client
                    .replicate(&self.journal.enrollment, &e, &self.signer(), &d, &[])?;
                d
            }
            Err(_) => {
                let current = self.current()?;
                change.check(current.decision()).map_err(refused)?;
                self.client.decide(
                    &self.journal.enrollment,
                    &e,
                    &self.signer(),
                    &pending.authorization,
                    &pending.payload,
                )?
            }
        };
        if selected.change() != Some(&change) || selected.payload() != pending.payload {
            return Err(WalletError::RecoveryGuarded);
        }
        let observed = self.current()?;
        if observed
            .decision()
            .records()
            .get(selected.floor().index as usize)
            != selected.records().last()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if change.kind == a::MUTATE {
            catalog.commit_selected(&selected).map_err(refused)?;
        }
        let follow_on = self
            .journal
            .pending
            .as_ref()
            .and_then(|p| p.follow_on.clone());
        self.journal.follow_on_import = self
            .journal
            .pending
            .as_ref()
            .and_then(|p| p.follow_on_import.clone());
        self.journal.follow_on = follow_on.clone();
        self.remember(observed.decision())?;
        Ok(follow_on)
    }
    /// Restart retains the exact transfer and its still-separate follow-on
    /// command. It never allocates from a historical successful receipt.
    pub fn reconcile(&mut self, session: &Session) -> Result<Option<Command>> {
        self.gate.check_session(session).map_err(refused)?;
        let mut catalog = self.custody.catalog()?;
        if self.journal.pending.is_none() {
            if let Some(candidate) = catalog.staged_candidate().map_err(refused)? {
                // Candidate publication is itself durable intent. A stop before
                // native signing retains this exact ciphertext/predecessor, and
                // cannot manufacture a replacement command or cursor.
                let change = a::Change {
                    kind: a::MUTATE,
                    lineage: candidate.lineage(),
                    request: candidate.request(),
                    command: candidate.command().map_err(refused)?,
                    predecessor: candidate.predecessor(),
                    epoch: candidate.epoch(),
                    before: candidate.before(),
                    after: *candidate.after(),
                    next_writer: self.signer().verifying_key().to_bytes(),
                };
                self.retain(
                    sign(&self.signer(), change.encode().map_err(refused)?),
                    candidate.payload().to_vec(),
                    None,
                    None,
                )?;
            } else {
                return self.publish(session, self.journal.follow_on.clone());
            }
        }
        let follow_on = self.finish_pending(&mut catalog)?;
        self.publish(session, follow_on)
    }
    fn writable(
        &mut self,
        session: &Session,
        follow_on: Option<Command>,
        follow_on_import: Option<ImportCommand>,
    ) -> Result<(Catalog, Current)> {
        self.gate.check_session(session).map_err(refused)?;
        if self.journal.pending.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut catalog = self.custody.catalog()?;
        if catalog.staged_candidate().map_err(refused)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let current = self.current()?;
        catalog.adopt_selected(&current).map_err(refused)?;
        let writer = self.signer().verifying_key().to_bytes();
        if current.decision().writer() == writer {
            return Ok((catalog, current));
        }
        if !self.e()?.peers.contains(&writer) {
            return Err(WalletError::RecoveryGuarded);
        }
        let request = random()?;
        let d = current.decision();
        let custody_binding = adoption_command(
            &self.directory,
            self.key.vault_id(),
            self.e()?.root,
            request,
        );
        let exact_follow_on =
            Zeroizing::new(serde_json::to_vec(&(&follow_on, &follow_on_import)).map_err(refused)?);
        let command =
            a::command_identity(&[custody_binding.as_slice(), exact_follow_on.as_slice()].concat());
        let change = a::Change {
            kind: a::HANDOFF,
            lineage: self.e()?.identity().map_err(refused)?,
            request,
            command,
            predecessor: d.head(),
            epoch: d.epoch(),
            before: *d.state(),
            after: *d.state(),
            next_writer: writer,
        };
        self.gate.check_session(session).map_err(refused)?;
        self.retain(
            sign(&self.signer(), change.encode().map_err(refused)?),
            d.payload().to_vec(),
            follow_on,
            follow_on_import,
        )?;
        self.finish_pending(&mut catalog)?;
        let current = self.current()?;
        current.authorize_writer(writer).map_err(refused)?;
        Ok((catalog, current))
    }
    /// Normal create/edit entry point. The authenticated current generation is
    /// selected internally, so a stale UI never supplies an allocation cursor.
    /// A repeated request resolves its original exact command before new work.
    pub fn apply(
        &mut self,
        session: &Session,
        request: Id,
        action: cec_wallet_catalog::Action,
    ) -> Result<Receipt> {
        self.gate.check_session(session).map_err(refused)?;
        if let Some(pending) = &self.journal.pending {
            let n = pending
                .authorization
                .len()
                .checked_sub(64)
                .ok_or(WalletError::RecoveryGuarded)?;
            let change = a::Change::parse(&pending.authorization[..n]).map_err(refused)?;
            if change.kind == a::MUTATE && change.request == request {
                self.reconcile(session)?;
            } else if pending
                .follow_on
                .as_ref()
                .is_some_and(|c| c.request_id == request && c.action == action)
            {
                self.reconcile(session)?;
            } else {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if let Some(command) = self.journal.follow_on.clone() {
            if command.request_id != request || command.action != action {
                return Err(WalletError::RecoveryGuarded);
            }
            return self.execute(session, &command);
        }
        let identity = self.refresh(session)?;
        let catalog = self.custody.catalog()?;
        if let Some(receipt) = catalog.lookup_request(request).map_err(refused)? {
            if receipt.command.action != action {
                return Err(WalletError::RecoveryGuarded);
            }
            return self.publish(session, receipt.clone());
        }
        drop(catalog);
        self.execute(
            session,
            &Command {
                scope: identity.scope,
                request_id: request,
                expected_generation: identity.generation,
                action,
            },
        )
    }
    /// Exact commands retain their original request/precondition. Callers first
    /// obtain current metadata using refresh; a stale supplied command refuses.
    pub fn execute(&mut self, session: &Session, command: &Command) -> Result<Receipt> {
        if self.journal.follow_on_import.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        if self
            .journal
            .follow_on
            .as_ref()
            .is_some_and(|old| old != command)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.gate.check_session(session).map_err(refused)?;
        let historical = {
            let catalog = self.custody.catalog()?;
            catalog
                .lookup_request(command.request_id)
                .map_err(refused)?
                .cloned()
        };
        if let Some(receipt) = historical {
            if receipt.command != *command {
                return Err(WalletError::RecoveryGuarded);
            }
            if self.journal.pending.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            if self.journal.follow_on.as_ref() == Some(command) {
                self.journal.follow_on = None;
                self.persist()?;
            }
            return self.publish(session, receipt);
        }
        let (mut catalog, current) = self.writable(session, Some(command.clone()), None)?;
        if let Some(receipt) = catalog
            .lookup_request(command.request_id)
            .map_err(refused)?
        {
            if receipt.command != *command {
                return Err(WalletError::RecoveryGuarded);
            }
            return self.publish(session, receipt.clone());
        }
        self.gate.check_session(session).map_err(refused)?;
        let candidate = catalog
            .prepare_candidate(command, &current)
            .map_err(refused)?;
        candidate_boundary()?;
        let change = a::Change {
            kind: a::MUTATE,
            lineage: candidate.lineage(),
            request: candidate.request(),
            command: candidate.command().map_err(refused)?,
            predecessor: candidate.predecessor(),
            epoch: candidate.epoch(),
            before: candidate.before(),
            after: *candidate.after(),
            next_writer: self.signer().verifying_key().to_bytes(),
        };
        self.retain(
            sign(&self.signer(), change.encode().map_err(refused)?),
            candidate.payload().to_vec(),
            None,
            None,
        )?;
        self.finish_pending(&mut catalog)?;
        let receipt = catalog
            .lookup_request(command.request_id)
            .map_err(refused)?
            .cloned()
            .ok_or(WalletError::RecoveryGuarded)?;
        self.publish(session, receipt)
    }
    pub fn execute_import(
        &mut self,
        session: &Session,
        command: &ImportCommand,
    ) -> Result<ImportReceipt> {
        if self.journal.follow_on.is_some()
            || self
                .journal
                .follow_on_import
                .as_ref()
                .is_some_and(|old| old != command)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.gate.check_session(session).map_err(refused)?;
        let historical = {
            let catalog = self.custody.catalog()?;
            catalog
                .lookup_import_request(command.request_id)
                .map_err(refused)?
                .cloned()
        };
        if let Some(receipt) = historical {
            if receipt.command != *command || self.journal.pending.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            if self.journal.follow_on_import.as_ref() == Some(command) {
                self.journal.follow_on_import = None;
                self.persist()?;
            }
            return self.publish(session, receipt);
        }
        let (mut catalog, current) = self.writable(session, None, Some(command.clone()))?;
        if let Some(receipt) = catalog
            .lookup_import_request(command.request_id)
            .map_err(refused)?
        {
            if receipt.command != *command {
                return Err(WalletError::RecoveryGuarded);
            }
            return self.publish(session, receipt.clone());
        }
        self.gate.check_session(session).map_err(refused)?;
        let candidate = catalog
            .prepare_import_candidate(command, &current)
            .map_err(refused)?;
        candidate_boundary()?;
        let change = a::Change {
            kind: a::MUTATE,
            lineage: candidate.lineage(),
            request: candidate.request(),
            command: candidate.command().map_err(refused)?,
            predecessor: candidate.predecessor(),
            epoch: candidate.epoch(),
            before: candidate.before(),
            after: *candidate.after(),
            next_writer: self.signer().verifying_key().to_bytes(),
        };
        self.retain(
            sign(&self.signer(), change.encode().map_err(refused)?),
            candidate.payload().to_vec(),
            None,
            None,
        )?;
        self.finish_pending(&mut catalog)?;
        let receipt = catalog
            .lookup_import_request(command.request_id)
            .map_err(refused)?
            .cloned()
            .ok_or(WalletError::RecoveryGuarded)?;
        self.publish(session, receipt)
    }
    pub fn inventory(&mut self, session: &Session) -> Result<CatalogInventory> {
        self.gate.check_session(session).map_err(refused)?;
        if self.journal.pending.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let current = self.current()?;
        let mut catalog = self.custody.catalog()?;
        catalog.adopt_selected(&current).map_err(refused)?;
        self.remember(current.decision())?;
        let inventory = CatalogInventory {
            identity: catalog.identity().map_err(refused)?,
            accounts: catalog.accounts().map_err(refused)?.to_vec(),
            imports: catalog.imports().map_err(refused)?.to_vec(),
            writer: current.decision().writer(),
            epoch: current.decision().epoch(),
            locally_writable: current.decision().writer()
                == self.signer().verifying_key().to_bytes()
                && self.journal.follow_on.is_none()
                && self.journal.follow_on_import.is_none(),
            operation_pending: self.journal.follow_on.is_some()
                || self.journal.follow_on_import.is_some(),
        };
        self.publish(session, inventory)
    }
    pub fn refresh(&mut self, session: &Session) -> Result<cec_wallet_catalog::Expectation> {
        self.gate.check_session(session).map_err(refused)?;
        if self.journal.pending.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let current = self.current()?;
        let mut catalog = self.custody.catalog()?;
        catalog.adopt_selected(&current).map_err(refused)?;
        self.remember(current.decision())?;
        self.publish(session, catalog.identity().map_err(refused)?)
    }
}
