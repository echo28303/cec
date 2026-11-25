//! Protected original recovery factors. Import is immutable and inactive: no
//! wallet writer, restore, provider access, FENCE or current spending authority.
//! Root authority is not attenuated by the selected account manifest.
use crate::{
    Result, WalletError, pndr_owner_setup as setup,
    pndr_recovery_kit::{
        ArchiveWorkerPin, ExpectedKitAccount, KitCheckRequest, KitTrust, RecoveryFactor,
        SoftwareRecoveryKitV1, TransportMode,
    },
};
pub use age::x25519::{Identity, Recipient};
use cec_wallet_catalog::{
    Account, Catalog, Dependency, DependencyRole, Expectation, ImportedSnapshot, Receipt,
    StorageKey,
};
use cec_wallet_keys::{DerivationPath, RootSecret};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) mod files;
pub mod portable;
pub(crate) mod records;
mod restore;
pub use restore::{
    OriginalMaterialization, RestoredAccount, SelectedRecoveryAccount, TrustedRestoreExecution,
};
pub(crate) mod inactive_v3;
#[cfg(test)]
mod tests;
pub(crate) mod wire;
#[cfg(test)]
mod witness;

pub const MAX_PLAINTEXT: usize = 63 * 1024 * 1024;
pub const MAX_CIPHERTEXT: usize = 64 * 1024 * 1024;
pub const MAX_ACCOUNTS: usize = 16;
pub const MAX_IMPORTED_FACTORS: usize = 16;
pub const MAX_IMPORTED_MATERIAL: usize = 4 * 1024 * 1024;
pub const MAX_KIT: usize = 3 * 1024 * 1024;
pub const MAX_CARD: usize = 4096;
const OUTER: &[u8; 8] = b"CECW03RE";

fn digest(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}
fn catalog_error(_: cec_wallet_catalog::Error) -> WalletError {
    WalletError::Artifact
}
#[track_caller]
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        #[cfg(test)]
        if std::env::var_os("CEC_W03_S06_DIAGNOSTIC").is_some() {
            eprintln!("S06_REFUSAL_AT {}", std::panic::Location::caller());
        }
        Err(WalletError::RecoveryGuarded)
    }
}

/// Independently supplied intended account, not data accepted from the package.
#[derive(Clone)]
pub struct AccountExpectation {
    pub allocation: Receipt,
    pub account: Account,
    pub expected: ExpectedKitAccount,
    pub trust: KitTrust,
    pub kit_digest: [u8; 32],
    pub card_digest: [u8; 32],
}
#[derive(Clone)]
pub struct IntendedCapture {
    pub catalog: Expectation,
    pub accounts: Vec<AccountExpectation>,
    /// Present only for the explicit origin-aware current FullWallet body.
    pub current: Option<CurrentInventoryExpectation>,
    /// Exact default-included personal snapshot; absent only for distinct historical purposes.
    pub personal: Option<PersonalCaptureSummary>,
}
impl IntendedCapture {
    pub(crate) fn includes_context(&self, context: [[u8; 32]; 4]) -> bool {
        self.accounts.iter().any(|row| {
            let selected = &row.expected;
            [selected.network, selected.config, selected.profile, selected.genesis] == context
        }) || self.current.as_ref().is_some_and(|current| {
            current.imports.iter().any(|row| {
                let selected = &row.receipt.command.metadata.identity;
                [
                    selected.network,
                    selected.configuration,
                    selected.profile,
                    selected.genesis,
                ] == context
            })
        })
    }
}
/// Nonsecret exact snapshot commitment. Inclusion is explicit even when the
/// authenticated snapshot contains no records; absent is never treated as empty.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalCaptureSummary {
    pub scope: cec_wallet_catalog::Scope,
    pub snapshot: crate::personal_records::PersonalSummary,
}
impl PersonalCaptureSummary {
    pub(crate) fn capture(
        scope: cec_wallet_catalog::Scope,
        snapshot: &crate::personal_records::PersonalSnapshot,
    ) -> Self {
        Self {
            scope,
            snapshot: snapshot.summary(),
        }
    }
}
/// Independently retained custody binding and accepted import receipts. Neither
/// a package-supplied RootRef nor an imported account can supply this binding.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentInventoryExpectation {
    pub root_binding: [u8; 32],
    pub imports: Vec<ImportedExpectation>,
}
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportedExpectation {
    pub receipt: cec_wallet_catalog::ImportReceipt,
    pub minimum_required_until: u64,
}
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentInventorySummary {
    pub root_binding: [u8; 32],
    pub imports: Vec<ImportedExpectation>,
    pub known_uncovered_imports: Vec<cec_wallet_catalog::ImportReceipt>,
}
/// Computed only from independently authenticated source custody before export.
/// Validation receives this commitment as trusted intended capture, never from
/// the body it is checking. The later approval also binds exact root-bearing bytes.
pub(crate) fn root_capture_binding(
    root: &[u8; 32],
    key: &[u8; 32],
    catalog: &Expectation,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-S06-FULLWALLET-ROOT-CUSTODY-v1\0");
    hash.update(root);
    hash.update(key);
    hash.update(catalog.scope.wallet_id);
    hash.update(catalog.scope.root_ref);
    hash.update(catalog.generation.to_be_bytes());
    hash.update(catalog.digest);
    hash.finalize().into()
}
/// Private stable lineage commitment. The independent Catalog key is the HKDF
/// input; no public root fingerprint or capture generation enters this binding.
pub(crate) fn master_lineage_binding(
    root: &[u8; 32],
    key: &[u8; 32],
    scope: cec_wallet_catalog::Scope,
) -> Result<[u8; 32]> {
    let mut info = b"CEC-S09-ORIGINAL-MASTER-LINEAGE-v1\0".to_vec();
    info.extend(master_scope_binding(scope));
    info.extend(master_derivation_binding());
    let mut binding = [0; 32];
    hkdf::Hkdf::<Sha256>::new(Some(root), key)
        .expand(&info, &mut binding)
        .map_err(|_| WalletError::Crypto)?;
    Ok(binding)
}
pub(crate) fn master_scope_binding(scope: cec_wallet_catalog::Scope) -> [u8; 32] {
    scope.authority_binding()
}
pub(crate) fn master_derivation_binding() -> [u8; 32] {
    digest(b"CEC-S09-DERIVATION-v1\0CEC wallet keys\0DevV1\0network/account-index/purpose")
}

/// Original secrets can leave validated package framing only inside the trusted
/// native module. Imported origins/factors remain attached to the same package;
/// they are never reinterpreted as root-derived descendants.
pub(crate) struct ValidatedMasterMaterial {
    root: Zeroizing<[u8; 32]>,
    key: Zeroizing<[u8; 32]>,
    package: ValidatedRecoveryPackage,
}
impl ValidatedMasterMaterial {
    fn from_package(package: ValidatedRecoveryPackage) -> Result<Self> {
        // Complete-set financial adoption does not yet install personal records.
        // Refuse rather than silently discard an approved metadata snapshot.
        require(package.preview.personal.is_none())?;
        let payload = wire::decode_portable(&package._raw)?;
        require(payload.catalog == package.preview.catalog)?;
        Ok(Self {
            root: payload.root,
            key: payload.key,
            package,
        })
    }
    pub(crate) fn package(&self) -> &ValidatedRecoveryPackage {
        &self.package
    }
    pub(crate) fn lineage(&self) -> Result<[u8; 32]> {
        master_lineage_binding(&self.root, &self.key, self.package.preview.catalog.scope)
    }
    pub(crate) fn with_original<T>(
        &self,
        use_material: impl FnOnce(&[u8; 32], &[u8; 32], &[u8]) -> Result<T>,
    ) -> Result<T> {
        use_material(&self.root, &self.key, &self.package._raw)
    }
}

/// The caller selects retained original setup directories; payload bytes never
/// select a filesystem path or checker executable.
pub struct FactorFiles {
    pub path: DerivationPath,
    pub directory: PathBuf,
}
struct Source {
    path: DerivationPath,
    directory: PathBuf,
    stamps: Vec<(&'static str, [u8; 32])>,
    _lease: File,
}
/// Catalog -> original setup lease order, held through saved-file validation.
pub struct CaptureGuard<'a> {
    catalog: &'a Catalog,
    identity: Expectation,
    sources: Vec<Source>,
}
const SOURCE_FILES: &[(&str, usize)] = &[
    ("original-kit", MAX_KIT),
    ("recovery-card.json", MAX_CARD),
    ("derived-account-binding", 110),
    ("setup-command", 65536),
    ("original", 160),
    ("identity-ready", 32),
];
impl<'a> CaptureGuard<'a> {
    pub fn acquire(catalog: &'a Catalog, factors: &[FactorFiles]) -> Result<Self> {
        require(!factors.is_empty() && factors.len() <= MAX_ACCOUNTS)?;
        let identity = catalog.identity().map_err(catalog_error)?;
        let mut sources = Vec::new();
        let mut previous = None;
        for factor in factors {
            let order = wire::path_bytes(factor.path);
            require(previous.as_ref().is_none_or(|p| p < &order))?;
            previous = Some(order);
            let lease = setup::recovery_capture_lease(&factor.directory)?;
            let stamps = SOURCE_FILES
                .iter()
                .map(|&(name, cap)| {
                    Ok((
                        name,
                        digest(&files::read(&factor.directory.join(name), cap)?),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            sources.push(Source {
                path: factor.path,
                directory: factor.directory.clone(),
                stamps,
                _lease: lease,
            });
        }
        let guard = Self {
            catalog,
            identity,
            sources,
        };
        guard.recheck()?;
        Ok(guard)
    }
    fn recheck(&self) -> Result<()> {
        require(self.catalog.identity().map_err(catalog_error)? == self.identity)?;
        for source in &self.sources {
            files::lease_current(&source.directory.join("setup.lock"), &source._lease)?;
            for ((name, expected), (_, cap)) in source.stamps.iter().zip(SOURCE_FILES) {
                require(digest(&files::read(&source.directory.join(name), *cap)?) == *expected)?;
            }
        }
        Ok(())
    }
    fn factors(&self, intended: &IntendedCapture) -> Result<Vec<wire::Factor>> {
        self.recheck()?;
        require(
            self.identity == intended.catalog && self.sources.len() == intended.accounts.len(),
        )?;
        self.sources
            .iter()
            .zip(&intended.accounts)
            .map(|(source, expected)| {
                require(source.path == expected.account.path)?;
                let binding = files::read(&source.directory.join("derived-account-binding"), 110)?;
                require(binding.len() == 110 && binding.starts_with(b"CEC-W03-SETUP\x01"))?;
                require(
                    binding[14..46] == expected.expected.association
                        && binding[46..78] == expected.expected.owner,
                )?;
                let original = files::read(&source.directory.join("original"), 160)?;
                require(original.as_slice() == expected.trust.original)?;
                require(
                    files::read(&source.directory.join("identity-ready"), 32)?.as_slice()
                        == digest(&original),
                )?;
                Ok(wire::Factor {
                    path: source.path,
                    association: expected.expected.association,
                    kit: files::read(&source.directory.join("original-kit"), MAX_KIT)?,
                    card: files::read(&source.directory.join("recovery-card.json"), MAX_CARD)?,
                })
            })
            .collect()
    }
}

/// Independently selected executable and private scratch. Each validation gets
/// a fresh bounded directory. It is removed after all worker children return.
pub struct OfflineChecker {
    pub worker: ArchiveWorkerPin,
    pub workspace: PathBuf,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryPreview {
    pub content_digest: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub catalog: Expectation,
    pub accounts: Vec<FactorSummary>,
    pub known_uncovered: Vec<DerivationPath>,
    pub current: Option<CurrentInventorySummary>,
    pub personal: Option<PersonalCaptureSummary>,
}
#[derive(Clone, PartialEq, Eq)]
pub struct FactorSummary {
    pub path: DerivationPath,
    pub owner: [u8; 32],
    pub native_context: [[u8; 32]; 4],
    pub trust: KitTrust,
    pub association: [u8; 32],
    pub kit_digest: [u8; 32],
    pub card_digest: [u8; 32],
    pub original_roles: Vec<u8>,
    /// Actual authenticated factors, including original kit provider references
    /// that were not declared by an earlier catalog setup stage.
    pub included_material: Vec<Dependency>,
    pub excluded_audit_dependencies: Vec<Dependency>,
}
impl RecoveryPreview {
    pub fn external_dependencies(&self) -> &'static [&'static str] {
        &[
            "protected archive/JointDescriptor and local wrapping/native state",
            "original providers, service scope and horizon",
            "public genesis and authenticated signed history",
            "compatible pinned recovery software/profile",
        ]
    }
    pub fn excluded_factors(&self) -> &'static [&'static str] {
        &[
            "independent audit/viewer keys",
            "S04 recipient identity",
            "S05 observation cache key",
            "validator/operator signing keys",
            "arbitrary wallet/keyring/provider trees",
        ]
    }
}

/// No secret getters, Debug, Clone, serde or mutable promotion.
pub struct RecoveryCapture {
    pub(crate) raw: Zeroizing<Vec<u8>>,
    pub(crate) preview: RecoveryPreview,
}
impl RecoveryCapture {
    pub(crate) fn inventory_snapshot(&self) -> Result<ImportedSnapshot> {
        let payload = if wire::is_current(&self.raw) {
            wire::decode_current(&self.raw)?.derived
        } else if self.raw.starts_with(b"CECW05RB") {
            wire::decode_portable(&self.raw)?
        } else {
            wire::decode(&self.raw)?
        };
        ImportedSnapshot::from_bytes(
            &payload.checkpoint,
            &StorageKey::from_bytes(*payload.key),
            self.preview.catalog.scope,
            Some(&self.preview.catalog),
        )
        .map_err(catalog_error)
    }
    pub fn preview(&self) -> &RecoveryPreview {
        &self.preview
    }
}

/// Immutable, inactive import retaining exact inputs privately. `select_account`
/// supplies the explicit S07 materialization/guarded-restore boundary; importing
/// alone acquires no writer, performs no FENCE and promotes no Catalog.
pub struct ValidatedRecoveryPackage {
    _raw: Zeroizing<Vec<u8>>,
    snapshot: ImportedSnapshot,
    preview: RecoveryPreview,
}
impl ValidatedRecoveryPackage {
    pub(crate) fn into_capture(self) -> RecoveryCapture {
        RecoveryCapture {
            raw: self._raw,
            preview: self.preview,
        }
    }
    pub fn summary(&self) -> &RecoveryPreview {
        &self.preview
    }
    pub(crate) fn verified_personal_snapshot(
        &self,
    ) -> Result<crate::personal_records::PersonalSnapshot> {
        let expected = self
            .preview
            .personal
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let payload = wire::decode_current(&self._raw)?;
        require(
            expected
                == &PersonalCaptureSummary::capture(self.preview.catalog.scope, &payload.personal),
        )?;
        Ok(payload.personal)
    }
    pub fn catalog(&self) -> &ImportedSnapshot {
        &self.snapshot
    }
    pub fn later_account_count(&self) -> Option<u64> {
        None
    }
    pub fn coverage_against(
        &self,
        current: &Catalog,
        factors: &[AccountExpectation],
    ) -> Result<CurrentCoverage> {
        let identity = current.identity().map_err(catalog_error)?;
        require(identity.scope == self.preview.catalog.scope)?;
        let mut uncovered = Vec::new();
        for row in current.accounts().map_err(catalog_error)? {
            let captured = self.snapshot.accounts().iter().find(|a| a.path == row.path);
            let saved = self.preview.accounts.iter().find(|a| a.path == row.path);
            let actual = factors.iter().find(|a| a.account.path == row.path);
            let covered = match (captured, saved, actual) {
                (Some(c), Some(s), Some(a)) => {
                    c.path == row.path
                        && c.backend == row.backend
                        && c.dependencies == row.dependencies
                        && a.account == *row
                        && a.expected.owner == s.owner
                        && a.expected.association == s.association
                        && [
                            a.expected.network,
                            a.expected.config,
                            a.expected.profile,
                            a.expected.genesis,
                        ] == s.native_context
                        && a.trust == s.trust
                        && a.kit_digest == s.kit_digest
                        && a.card_digest == s.card_digest
                }
                _ => false,
            };
            if !covered {
                uncovered.push(row.path);
            }
        }
        let uncovered_imports = current
            .imports()
            .map_err(catalog_error)?
            .iter()
            .filter(|receipt| {
                !self
                    .preview
                    .current
                    .as_ref()
                    .is_some_and(|saved| saved.imports.iter().any(|e| &e.receipt == *receipt))
            })
            .map(|receipt| receipt.command.metadata.identity)
            .collect();
        Ok(CurrentCoverage {
            metadata_matches: identity == self.preview.catalog,
            uncovered,
            uncovered_imports,
        })
    }
}
pub struct CurrentCoverage {
    pub metadata_matches: bool,
    pub uncovered: Vec<DerivationPath>,
    pub uncovered_imports: Vec<cec_wallet_catalog::ImportedIdentity>,
}
/// Constructed only after actual file authentication and current guarded recheck.
/// This describes the saved capture at validation time, never future freshness.
pub struct CheckedSavedRecovery {
    verified_at: std::time::Instant,
    package: ValidatedRecoveryPackage,
    ciphertext_digest: [u8; 32],
}
impl CheckedSavedRecovery {
    pub(crate) fn inventory_verified_at(&self) -> std::time::Instant {
        self.verified_at
    }
    pub fn package(&self) -> &ValidatedRecoveryPackage {
        &self.package
    }
    pub fn ciphertext_digest(&self) -> [u8; 32] {
        self.ciphertext_digest
    }
}

// Historical financial-factor fixture producer. Normal callers use the native
// protected FullWallet capture, which always includes its personal snapshot.
#[cfg(test)]
pub fn capture(
    root: Zeroizing<[u8; 32]>,
    key: Zeroizing<[u8; 32]>,
    checkpoint: Zeroizing<Vec<u8>>,
    intended: &IntendedCapture,
    recipient: &Recipient,
    guard: &CaptureGuard<'_>,
    checker: &OfflineChecker,
) -> Result<RecoveryCapture> {
    let payload = wire::Payload {
        root,
        key,
        checkpoint,
        catalog: intended.catalog.clone(),
        recipient: recipient_commitment(recipient),
        factors: guard.factors(intended)?,
    };
    let raw = wire::encode(&payload)?;
    let checked = validate(raw, intended, checker)?;
    guard.recheck()?;
    Ok(RecoveryCapture {
        raw: checked._raw,
        preview: checked.preview,
    })
}

#[cfg(test)]
pub fn export_saved(
    capture: &RecoveryCapture,
    approval: &RecoveryPreview,
    recipient: &Recipient,
    identity: &Identity,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
    destination: &Path,
    guard: &CaptureGuard<'_>,
) -> Result<CheckedSavedRecovery> {
    require(
        &capture.preview == approval
            && recipient_commitment(recipient) == approval.recipient_commitment
            && recipient_commitment(&identity.to_public()) == approval.recipient_commitment,
    )?;
    guard.recheck()?;
    require(guard.identity == approval.catalog)?;
    if !files::exists(destination)? {
        let encrypted = age::encrypt(recipient, &capture.raw).map_err(|_| WalletError::Crypto)?;
        require(
            encrypted
                .len()
                .checked_add(8)
                .is_some_and(|n| n <= MAX_CIPHERTEXT),
        )?;
        let mut outer = OUTER.to_vec();
        outer.extend(encrypted);
        files::publish_new(destination, &outer)?;
    }
    #[cfg(test)]
    tests::after_publication();
    check_saved(destination, identity, intended, approval, checker, guard)
}

pub fn check_saved(
    path: &Path,
    identity: &Identity,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
    checker: &OfflineChecker,
    guard: &CaptureGuard<'_>,
) -> Result<CheckedSavedRecovery> {
    let raw = files::read(path, MAX_CIPHERTEXT)?;
    let package = import_ciphertext(&raw, identity, intended, approval, checker)?;
    // Recheck all selected source bytes under original guards after real EOF and
    // every kit check, including catalog metadata and same-count substitutions.
    guard.recheck()?;
    require(guard.identity == approval.catalog)?;
    let actual = guard.factors(intended)?;
    require(
        actual.iter().zip(&approval.accounts).all(|(a, b)| {
            a.path == b.path
                && a.association == b.association
                && digest(&a.kit) == b.kit_digest
                && digest(&a.card) == b.card_digest
        }) && actual.len() == approval.accounts.len(),
    )?;
    files::resync(path, &raw)?;
    Ok(CheckedSavedRecovery {
        verified_at: std::time::Instant::now(),
        package,
        ciphertext_digest: digest(&raw),
    })
}

pub fn import_file(
    path: &Path,
    identity: &Identity,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
    checker: &OfflineChecker,
) -> Result<ValidatedRecoveryPackage> {
    import_ciphertext(
        &files::read(path, MAX_CIPHERTEXT)?,
        identity,
        intended,
        approval,
        checker,
    )
}
fn import_ciphertext(
    ciphertext: &[u8],
    identity: &Identity,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
    checker: &OfflineChecker,
) -> Result<ValidatedRecoveryPackage> {
    require(recipient_commitment(&identity.to_public()) == approval.recipient_commitment)?;
    let raw = decrypt(ciphertext, identity)?;
    require(digest(&raw) == approval.content_digest)?;
    let checked = validate(raw, intended, checker)?;
    require(&checked.preview == approval)?;
    Ok(checked)
}
fn recipient_commitment(recipient: &Recipient) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CEC-W03-RECOVERY-RECIPIENT-v1\0");
    h.update(recipient.to_string());
    h.finalize().into()
}
fn decrypt(ciphertext: &[u8], identity: &Identity) -> Result<Zeroizing<Vec<u8>>> {
    require(
        ciphertext.len() > 8 && ciphertext.len() <= MAX_CIPHERTEXT && ciphertext.starts_with(OUTER),
    )?;
    let decryptor =
        age::Decryptor::new_buffered(&ciphertext[8..]).map_err(|_| WalletError::Artifact)?;
    let reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|_| WalletError::Crypto)?;
    let mut raw = Zeroizing::new(Vec::new());
    reader
        .take(MAX_PLAINTEXT as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| WalletError::Artifact)?;
    require(raw.len() <= MAX_PLAINTEXT)?; // success below limit observes authenticated EOF
    Ok(raw)
}

fn validate(
    raw: Zeroizing<Vec<u8>>,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
) -> Result<ValidatedRecoveryPackage> {
    let payload = wire::decode(&raw)?;
    require(intended.current.is_none() && intended.personal.is_none())?;
    validate_body(raw, payload, intended, checker, false, None, None)
}
pub(crate) fn validate_portable(
    raw: Zeroizing<Vec<u8>>,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
) -> Result<ValidatedRecoveryPackage> {
    if wire::is_current(&raw) {
        return validate_current(raw, intended, checker, None);
    }
    let payload = wire::decode_portable(&raw)?;
    require(intended.current.is_none() && intended.personal.is_none())?;
    validate_body(raw, payload, intended, checker, true, None, None)
}
/// Current origin-aware validation is an explicit dispatch. Imported material is
/// revalidated through its original financial/viewing validators; it never enters
/// the destination root derivation path.
pub(crate) fn validate_portable_with_imports(
    raw: Zeroizing<Vec<u8>>,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
) -> Result<ValidatedRecoveryPackage> {
    if !wire::is_current(&raw) {
        return validate_portable(raw, intended, checker);
    }
    validate_current(raw, intended, checker, Some(helpers))
}
fn validate_current(
    raw: Zeroizing<Vec<u8>>,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
    helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
) -> Result<ValidatedRecoveryPackage> {
    let payload = wire::decode_current(&raw)?;
    let expected = intended
        .current
        .as_ref()
        .ok_or(WalletError::RecoveryGuarded)?;
    check_current_root(&payload, expected)?;
    let personal = PersonalCaptureSummary::capture(intended.catalog.scope, &payload.personal);
    require(intended.personal.as_ref() == Some(&personal))?;
    let snapshot = ImportedSnapshot::from_bytes(
        &payload.derived.checkpoint,
        &StorageKey::from_bytes(*payload.derived.key),
        intended.catalog.scope,
        Some(&intended.catalog),
    )
    .map_err(catalog_error)?;
    validate_personal_contexts(
        &payload.personal,
        &snapshot,
        &payload.derived.root,
        intended,
    )?;
    for (imported, expected) in payload.imports.iter().zip(&expected.imports) {
        require(
            imported.receipt == expected.receipt
                && imported.minimum_required_until == expected.minimum_required_until
                && snapshot
                    .import_receipt(&imported.receipt.command.metadata.identity)
                    .map_err(catalog_error)?
                    == Some(&imported.receipt),
        )?;
        crate::protected_setup::imports::validate_import_material(
            &imported.material,
            &imported.receipt,
            expected.minimum_required_until,
            checker,
            helpers.ok_or(WalletError::RecoveryGuarded)?,
        )?;
    }
    // A derived account remains genuine and uncovered without a checked kit.
    // This also refuses a root/import identity collision, rather than inventing
    // Allocate ancestry for an imported leaf.
    let root = RootSecret::from_bytes(*payload.derived.root);
    for row in snapshot.accounts() {
        require(snapshot.allocation_receipt(row.path).is_some())?;
        let owner =
            crate::nam_owner_from_seed(root.derive_nam_account_seed(row.path).borrow_for_nam())?;
        require(
            !snapshot
                .imports()
                .iter()
                .any(|i| i.command.metadata.identity.owner == owner),
        )?;
    }
    let summary = CurrentInventorySummary {
        root_binding: expected.root_binding,
        imports: expected.imports.clone(),
        known_uncovered_imports: snapshot
            .imports()
            .iter()
            .filter(|receipt| !expected.imports.iter().any(|e| &e.receipt == *receipt))
            .cloned()
            .collect(),
    };
    validate_body(
        raw,
        payload.derived,
        intended,
        checker,
        true,
        Some(summary),
        Some(snapshot),
    )
}
/// Metadata remains advisory, but its account references must be the original
/// authenticated account and context, including retained deleted revisions.
fn validate_personal_contexts(
    personal: &crate::personal_records::PersonalSnapshot,
    catalog: &ImportedSnapshot,
    root: &[u8; 32],
    intended: &IntendedCapture,
) -> Result<()> {
    use crate::personal_records::PersonalAccount;
    let root = RootSecret::from_bytes(*root);
    for value in personal.values() {
        let Some(account) = value.account() else {
            continue;
        };
        match account {
            PersonalAccount::Imported { receipt } => require(
                catalog
                    .import_receipt(&receipt.command.metadata.identity)
                    .map_err(catalog_error)?
                    == Some(receipt),
            )?,
            PersonalAccount::Derived {
                allocation,
                identity,
            } => {
                require(catalog.allocation_receipt(allocation.path) == Some(allocation))?;
                let row = catalog
                    .accounts()
                    .iter()
                    .find(|a| a.path == allocation.path)
                    .ok_or(WalletError::RecoveryGuarded)?;
                let backend = row.backend.as_ref().ok_or(WalletError::RecoveryGuarded)?;
                require(
                    identity.owner
                        == crate::nam_owner_from_seed(
                            root.derive_nam_account_seed(allocation.path)
                                .borrow_for_nam(),
                        )?
                        && backend.configuration == identity.configuration
                        && backend.profile == identity.profile
                        && backend.genesis == identity.genesis,
                )?;
                // Catalog backend rows do not independently authenticate the
                // network ID. A selected genuine factor owns that context.
                require(intended.accounts.iter().any(|factor| {
                    factor.allocation == *allocation
                        && factor.expected.owner == identity.owner
                        && factor.expected.network == identity.network
                        && factor.expected.config == identity.configuration
                        && factor.expected.profile == identity.profile
                        && factor.expected.genesis == identity.genesis
                }))?;
            }
        }
    }
    Ok(())
}

fn check_current_root(
    payload: &wire::CurrentPayload,
    expected: &CurrentInventoryExpectation,
) -> Result<()> {
    require(
        expected.root_binding != [0; 32]
            && expected.root_binding
                == root_capture_binding(
                    &payload.derived.root,
                    &payload.derived.key,
                    &payload.derived.catalog,
                )
            && (!expected.imports.is_empty() || !payload.derived.factors.is_empty())
            && expected.imports.len() <= MAX_IMPORTED_FACTORS
            && payload.imports.len() == expected.imports.len(),
    )
}
fn validate_body(
    raw: Zeroizing<Vec<u8>>,
    payload: wire::Payload,
    intended: &IntendedCapture,
    checker: &OfflineChecker,
    protected_original_check: bool,
    current: Option<CurrentInventorySummary>,
    authenticated_snapshot: Option<ImportedSnapshot>,
) -> Result<ValidatedRecoveryPackage> {
    require(
        payload.catalog == intended.catalog && payload.factors.len() == intended.accounts.len(),
    )?;
    let snapshot = if let Some(snapshot) = authenticated_snapshot {
        snapshot
    } else {
        let key = StorageKey::from_bytes(*payload.key);
        ImportedSnapshot::from_bytes(
            &payload.checkpoint,
            &key,
            intended.catalog.scope,
            Some(&intended.catalog),
        )
        .map_err(catalog_error)?
    };
    require(snapshot.identity().map_err(catalog_error)? == intended.catalog)?;
    require(current.is_some() || snapshot.imports().is_empty())?;
    let root = RootSecret::from_bytes(*payload.root);
    let scratch = files::Scratch::new(&checker.workspace)?;
    let mut accounts = Vec::new();
    for (index, (factor, expected)) in payload.factors.iter().zip(&intended.accounts).enumerate() {
        require(
            factor.path == expected.account.path
                && factor.association == expected.expected.association,
        )?;
        require(
            snapshot.accounts().iter().find(|a| a.path == factor.path) == Some(&expected.account)
                && snapshot.allocation_receipt(factor.path) == Some(&expected.allocation),
        )?;
        let trust = parse_card(&factor.card)?;
        // Current owner recovery supports the explicit local route only. An
        // offline wrapper must not silently qualify a different transport.
        require(trust.transport == TransportMode::Off)?;
        require(
            trust == expected.trust
                && digest(&factor.kit) == expected.kit_digest
                && digest(&factor.card) == expected.card_digest,
        )?;
        let leaf = root.derive_nam_account_seed(factor.path);
        require(crate::nam_owner_from_seed(leaf.borrow_for_nam())? == expected.expected.owner)?;
        let b = expected
            .account
            .backend
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            b.version > 0
                && b.configuration == expected.expected.config
                && b.profile == expected.expected.profile
                && b.genesis == expected.expected.genesis,
        )?;
        let kit = scratch.path.join(format!("kit-{index}"));
        if protected_original_check {
            files::publish_tmpfs_new(&kit, &factor.kit)?;
        } else {
            files::publish_new(&kit, &factor.kit)?;
        }
        let check = if protected_original_check {
            SoftwareRecoveryKitV1::self_check_expected_protected
        } else {
            SoftwareRecoveryKitV1::self_check_expected
        };
        let report = check(
            &KitCheckRequest {
                trust,
                factor: RecoveryFactor::SoftwareRecoveryKitV1,
                kit,
                worker: ArchiveWorkerPin {
                    path: checker.worker.path.clone(),
                    sha256: checker.worker.sha256,
                },
                workspace: scratch.path.join(format!("check-{index}")),
            },
            &expected.expected,
        )
        .inspect_err(|error| {
            #[cfg(test)]
            if std::env::var_os("CEC_W03_S06_DIAGNOSTIC").is_some() {
                eprintln!("S06_KIT_CHECK account={index} error={error:?}");
            }
            let _ = error;
        })?;
        let mut actual = Vec::new();
        for (role, ids) in [
            (DependencyRole::Delivery, report.material.delivery.to_vec()),
            (DependencyRole::Contact, report.material.contact.to_vec()),
            (DependencyRole::Recovery, vec![report.material.recovery]),
            (DependencyRole::Provider, report.material.provider),
        ] {
            for opaque_id in ids {
                actual.push(Dependency {
                    role,
                    opaque_id,
                    version: 1,
                });
            }
        }
        actual.sort_by_key(|d| (d.role, d.opaque_id, d.version));
        let mut declared = expected
            .account
            .dependencies
            .iter()
            .filter(|d| d.role != DependencyRole::Audit)
            .cloned()
            .collect::<Vec<_>>();
        declared.sort_by_key(|d| (d.role, d.opaque_id, d.version));
        #[cfg(test)]
        if actual != declared && std::env::var_os("CEC_W03_S06_DIAGNOSTIC").is_some() {
            eprintln!(
                "S06_MATERIAL account={index} actual={} declared={} matched={}",
                actual.len(),
                declared.len(),
                actual.iter().filter(|d| declared.contains(d)).count()
            );
        }
        // Catalog declarations are requirements, not a complete list of kit
        // roles. Preserve and expose authenticated original extra factors too.
        require(declared.iter().all(|d| actual.contains(d)))?;
        accounts.push(FactorSummary {
            path: factor.path,
            owner: expected.expected.owner,
            native_context: [
                expected.expected.network,
                expected.expected.config,
                expected.expected.profile,
                expected.expected.genesis,
            ],
            trust: expected.trust.clone(),
            association: factor.association,
            kit_digest: expected.kit_digest,
            card_digest: expected.card_digest,
            original_roles: report.roles.iter().map(|r| *r as u8).collect(),
            included_material: actual,
            excluded_audit_dependencies: expected
                .account
                .dependencies
                .iter()
                .filter(|d| d.role == DependencyRole::Audit)
                .cloned()
                .collect(),
        });
    }
    let known_uncovered = snapshot
        .accounts()
        .iter()
        .filter(|row| !accounts.iter().any(|s| s.path == row.path))
        .map(|a| a.path)
        .collect();
    let preview = RecoveryPreview {
        content_digest: digest(&raw),
        recipient_commitment: payload.recipient,
        catalog: intended.catalog.clone(),
        accounts,
        known_uncovered,
        current,
        personal: intended.personal.clone(),
    };
    scratch.finish()?;
    Ok(ValidatedRecoveryPackage {
        _raw: raw,
        snapshot,
        preview,
    })
}

/// Original card grammar; preserve exact supplied bytes inside outer encryption.
pub fn parse_card(raw: &[u8]) -> Result<KitTrust> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Card {
        original: String,
        receive_root: String,
        change_root: String,
        required_until: u64,
        transport: TransportMode,
    }
    require(raw.len() <= MAX_CARD)?;
    let card: Card = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    fn bytes<const N: usize>(s: &str) -> Result<[u8; N]> {
        require(
            s.len() == N * 2
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        )?;
        hex::decode(s)
            .map_err(|_| WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)
    }
    Ok(KitTrust {
        original: bytes(&card.original)?,
        receive_root: bytes(&card.receive_root)?,
        change_root: bytes(&card.change_root)?,
        required_until: card.required_until,
        transport: card.transport,
    })
}
