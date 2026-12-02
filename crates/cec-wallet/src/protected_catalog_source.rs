//! Original-master side of the private Catalog continuity boundary.
use super::*;
use crate::protected_catalog::CatalogContinuity;
use cec_core::pndr_catalog_authority::{self as authority, Enrollment};

impl ProtectedSetup {
    /// Restricted CURRENT opening for one authenticated retained Catalog-only
    /// payload mutation. Ordinary setup opening retains its pending refusal.
    pub(crate) fn open_catalog_resume(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        let vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            current.unlock(),
        )
        .map_err(vault_error)?;
        let this = Self {
            directory: directory.into(),
            id,
            vault,
        };
        this.load()?;
        Ok(this)
    }
    pub(crate) fn resume_catalog_continuity(
        &mut self,
        mutation: Id,
        base: u64,
        current: &Credential<'_>,
        continuity: CatalogContinuity,
    ) -> Result<()> {
        self.resume_catalog_continuity_reviewed(mutation, base, current, continuity, || Ok(()))
    }

    #[cfg(all(feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub(crate) fn pending_catalog_mutation(&self) -> Result<Option<Id>> {
        self.vault.pending_payload_mutation().map_err(vault_error)
    }

    pub(crate) fn resume_catalog_continuity_reviewed(
        &mut self,
        mutation: Id,
        base: u64,
        current: &Credential<'_>,
        continuity: CatalogContinuity,
        admit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        continuity.validate_bounds()?;
        let enrollment = Enrollment::authenticate(&continuity.enrollment)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.check_catalog_enrollment(&enrollment)?;
        self.vault
            .resume_payload(mutation, base, current.unlock(), |old, new| {
                let mut old: Payload =
                    serde_json::from_slice(old).map_err(|_| vault::Error::Invalid)?;
                let new: Payload =
                    serde_json::from_slice(new).map_err(|_| vault::Error::Invalid)?;
                if new.catalog_continuity.as_ref() != Some(&continuity) {
                    return Err(vault::Error::Invalid);
                }
                old.catalog_continuity = Some(continuity);
                let old_bytes = encode(&old).map_err(|_| vault::Error::Invalid)?;
                let new_bytes = encode(&new).map_err(|_| vault::Error::Invalid)?;
                if old_bytes.as_slice() != new_bytes.as_slice() {
                    return Err(vault::Error::Invalid);
                }
                admit().map_err(|_| vault::Error::Authentication)
            })
            .map_err(vault_error)
    }
    pub(crate) fn catalog_record_key(&self) -> Result<crate::protected_records::SelectedRecordKey> {
        let data = self.load()?;
        let mut key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.id), &data.catalog_key)
            .expand(b"CEC-S09-CATALOG-LOCAL-RECORD-v1", key.as_mut())
            .map_err(|_| WalletError::RecoveryGuarded)?;
        crate::protected_records::SelectedRecordKey::from_persisted(
            *key,
            self.id,
            data.allocation.scope.wallet_id,
            data.allocation.scope.root_ref,
            &self.directory,
        )
        .map_err(|_| WalletError::RecoveryGuarded)
    }

    pub(crate) fn catalog_authenticate(&self, current: &Credential<'_>) -> Result<()> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)
    }

    pub(crate) fn catalog_interaction_scope(&self) -> Id {
        let mut h = Sha256::new();
        h.update(b"CEC-S09-CATALOG-SESSION-v1\0");
        h.update(self.id);
        h.update(location(&self.directory));
        h.finalize().into()
    }

    pub(crate) fn catalog_continuity(&self) -> Result<Option<CatalogContinuity>> {
        Ok(self.load()?.catalog_continuity.take())
    }

    pub(crate) fn continuity_catalog(&self) -> Result<Catalog> {
        let data = self.load()?;
        if data.catalog_phase != CatalogPhase::Selected {
            return Err(WalletError::RecoveryGuarded);
        }
        Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.allocation.scope,
            data.catalog_expected.as_ref(),
        )
        .map_err(catalog_error)
    }

    pub(crate) fn check_catalog_enrollment(&self, enrollment: &Enrollment) -> Result<()> {
        let data = self.load()?;
        let scope = data.allocation.scope;
        if enrollment.root
            != crate::wallet_recovery_package::master_lineage_binding(
                &data.root,
                &data.catalog_key,
                scope,
            )?
            || enrollment.scope != crate::wallet_recovery_package::master_scope_binding(scope)
            || enrollment.derivation != crate::wallet_recovery_package::master_derivation_binding()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    /// The caller retains the exact mutation and base generation before
    /// dispatch. A remote result never generates a substitute local request.
    pub(crate) fn save_catalog_continuity(
        &mut self,
        mutation: Id,
        base_generation: u64,
        current: &Credential<'_>,
        continuity: CatalogContinuity,
    ) -> Result<()> {
        continuity.validate_bounds()?;
        let enrollment = Enrollment::authenticate(&continuity.enrollment)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.check_catalog_enrollment(&enrollment)?;
        let public = ed25519_dalek::SigningKey::from_bytes(&continuity.device_secret)
            .verifying_key()
            .to_bytes();
        // A newly recovered writer is checked against its current RECOVER
        // decision by the destination adapter. Source custody keeps its
        // originally approved peer identity.
        if !enrollment.peers.contains(&public)
            || continuity.recovery_secret.as_ref().is_some_and(|secret| {
                ed25519_dalek::SigningKey::from_bytes(secret)
                    .verifying_key()
                    .to_bytes()
                    != enrollment.recovery
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut data = self.load()?;
        if let Some(old) = &data.catalog_continuity {
            if old.enrollment != continuity.enrollment
                || old.device_secret != continuity.device_secret
                || old.recovery_secret != continuity.recovery_secret
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        data.catalog_continuity = Some(continuity);
        self.vault
            .apply(
                mutation,
                base_generation,
                current.unlock(),
                vault::Change::Payload(&encode(&data)?),
            )
            .map_err(vault_error)
    }

    pub(crate) fn new_catalog_enrollment(
        &self,
        network: Id,
        providers: [authority::Provider; 2],
        peers: [Id; 2],
        recovery: Id,
        writer: Id,
    ) -> Result<Enrollment> {
        self.new_catalog_enrollment_payload(network, providers, peers, recovery, writer)
            .map(|(enrollment, _)| enrollment)
    }
    pub(crate) fn new_catalog_enrollment_payload(
        &self,
        network: Id,
        providers: [authority::Provider; 2],
        peers: [Id; 2],
        recovery: Id,
        writer: Id,
    ) -> Result<(Enrollment, Vec<u8>)> {
        let data = self.load()?;
        if data.catalog_continuity.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let catalog = self.continuity_catalog()?;
        let selected = catalog.identity().map_err(catalog_error)?;
        let payload = catalog.selected_payload().map_err(catalog_error)?;
        Ok((
            Enrollment {
                network,
                root: crate::wallet_recovery_package::master_lineage_binding(
                    &data.root,
                    &data.catalog_key,
                    data.allocation.scope,
                )?,
                scope: crate::wallet_recovery_package::master_scope_binding(data.allocation.scope),
                derivation: crate::wallet_recovery_package::master_derivation_binding(),
                providers,
                peers,
                recovery,
                writer,
                initial: authority::State {
                    generation: selected.generation,
                    digest: selected.digest,
                    payload: authority::payload_identity(&payload),
                },
            },
            payload,
        ))
    }
}
