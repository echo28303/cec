//! Inactive original custody, deliberately distinct from financial adoption.
//! Only the owning saved-file validator or authenticated destination protection
//! can admit these bytes. No Current, allocator or financial conversion exists.
use super::*;

pub(crate) struct InactiveV3Material {
    root: Zeroizing<[u8; 32]>,
    key: Zeroizing<[u8; 32]>,
    package: ValidatedRecoveryPackage,
    intended: IntendedCapture,
    source: Option<([u8; 32], [u8; 32], u64)>,
}
impl InactiveV3Material {
    pub(crate) fn from_saved(
        imported: &portable::InactiveImport,
        path: &Path,
        intended: &IntendedCapture,
    ) -> Result<Self> {
        let saved = imported.saved_file_verification()?;
        saved.verify_location(path)?;
        require(saved.body_version() == 3 && saved.summary() == imported.summary())?;
        require(imported.matches_intended(intended)?)?;
        // The native caller passes the same independently selected expectations
        // used by the saved-file validator, never expectations from this body.
        require(
            intended.catalog == saved.summary().catalog
                && intended.personal == saved.summary().personal,
        )?;
        let decoded = wire::decode_current(&imported.inventory_package()._raw)?;
        let package = ValidatedRecoveryPackage {
            _raw: imported.inventory_package()._raw.clone(),
            snapshot: ImportedSnapshot::from_bytes(
                &decoded.derived.checkpoint,
                &StorageKey::from_bytes(*decoded.derived.key),
                intended.catalog.scope,
                Some(&intended.catalog),
            )
            .map_err(catalog_error)?,
            preview: imported.summary().clone(),
        };
        let mut material = Self::from_validated(package, intended)?;
        material.source = Some((
            saved.package_id(),
            saved.ciphertext_digest(),
            saved.ciphertext_len(),
        ));
        Ok(material)
    }
    pub(crate) fn revalidate(
        raw: Zeroizing<Vec<u8>>,
        intended: &IntendedCapture,
        checker: &OfflineChecker,
        helpers: &cec_disclosure::account_view::PinnedHelpers,
    ) -> Result<Self> {
        require(wire::is_current(&raw))?;
        Self::from_validated(
            validate_portable_with_imports(raw, intended, checker, helpers)?,
            intended,
        )
    }
    fn from_validated(
        package: ValidatedRecoveryPackage,
        intended: &IntendedCapture,
    ) -> Result<Self> {
        require(package.preview.personal.is_some() && package.preview.current.is_some())?;
        let payload = wire::decode_current(&package._raw)?;
        require(payload.derived.catalog == package.preview.catalog)?;
        Ok(Self {
            root: payload.derived.root,
            key: payload.derived.key,
            package,
            intended: intended.clone(),
            source: None,
        })
    }
    pub(crate) fn root(&self) -> &[u8; 32] {
        &self.root
    }
    pub(crate) fn key(&self) -> &[u8; 32] {
        &self.key
    }
    pub(crate) fn raw(&self) -> &[u8] {
        &self.package._raw
    }
    pub(crate) fn summary(&self) -> &RecoveryPreview {
        self.package.summary()
    }
    pub(crate) fn snapshot(&self) -> &ImportedSnapshot {
        self.package.catalog()
    }
    pub(crate) fn intended(&self) -> &IntendedCapture {
        &self.intended
    }
    pub(crate) fn personal(&self) -> Result<crate::personal_records::PersonalSnapshot> {
        self.package.verified_personal_snapshot()
    }
    pub(crate) fn lineage(&self) -> Result<[u8; 32]> {
        master_lineage_binding(&self.root, &self.key, self.package.preview.catalog.scope)
    }
    pub(crate) fn package_id(&self) -> Result<[u8; 32]> {
        Ok(self.source.ok_or(WalletError::RecoveryGuarded)?.0)
    }
    pub(crate) fn ciphertext_digest(&self) -> Result<[u8; 32]> {
        Ok(self.source.ok_or(WalletError::RecoveryGuarded)?.1)
    }
    pub(crate) fn ciphertext_len(&self) -> Result<u64> {
        Ok(self.source.ok_or(WalletError::RecoveryGuarded)?.2)
    }
}
