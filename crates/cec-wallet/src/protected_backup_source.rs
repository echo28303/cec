//! Cheap authenticated discovery for the bounded native backup policy. This
//! capability contains storage keys, never a financial root, CURRENT factor,
//! protected vault, capture body, worker or provider. No lease survives a turn.
use super::*;
use crate::personal_records::{PersonalSummary, PersonalValue};
use crate::protected_setup::personal::PersonalStore;
use crate::wallet_recovery_package::PersonalCaptureSummary;

/// Private native facts only; no source fingerprints belong in display DTOs.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct BackupSourceCut {
    pub(crate) change: Id,
    pub(crate) imports: Id,
    pub(crate) scope: Id,
    pub(crate) catalog: Expectation,
    pub(crate) accounts: Vec<cec_wallet_catalog::Account>,
    pub(crate) origins: Vec<cec_wallet_catalog::ImportReceipt>,
    pub(crate) personal: PersonalCaptureSummary,
    /// The initial policy admits wallet-wide notes, including retained history.
    /// Other personal classes and account contexts require a new exact preview.
    pub(crate) personal_allowed: bool,
}

pub(crate) struct BackupSourceWatch {
    directory: PathBuf,
    vault: Id,
    key: Zeroizing<Id>,
    lineage: Id,
    floor: Expectation,
    personal: PersonalStore,
    personal_floor: Option<PersonalSummary>,
    configuration: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
}
impl std::fmt::Debug for BackupSourceWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupSourceWatch([REDACTED])")
    }
}

impl ProtectedSetup {
    /// Issue only while the native caller owns CURRENT-authenticated custody.
    /// This does not authenticate a credential again or retain that custody.
    /// Original-account factor observation is deliberately unsupported for the
    /// first bounded policy; callers must report NeedsReview for that case.
    pub(crate) fn backup_source_watch(
        &self,
        own_original: Option<&setup::CreateWallet>,
    ) -> Result<BackupSourceWatch> {
        self.vault.is_protected().map_err(vault_error)?;
        let data = self.load()?;
        if own_original.is_some()
            || data.material.is_some()
            || data.catalog_phase != CatalogPhase::Selected
            || data.allocation_receipt.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let catalog = Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.allocation.scope,
            data.catalog_expected.as_ref(),
        )
        .map_err(catalog_error)?;
        let floor = catalog.identity().map_err(catalog_error)?;
        let mut watch = BackupSourceWatch {
            directory: self.directory.clone(),
            vault: self.id,
            key: Zeroizing::new(data.catalog_key),
            lineage: recovery::master_lineage_binding(
                &data.root,
                &data.catalog_key,
                data.allocation.scope,
            )?,
            floor,
            personal: self.personal_handle(&data)?,
            personal_floor: None,
            configuration: self.configuration_check()?,
        };
        // The observer reopens the Catalog only after this acquisition lease
        // ends. In particular it never recurses through the setup/Catalog lock.
        drop(catalog);
        watch.current()?;
        Ok(watch)
    }
}

/// Scope covers the entire root-bearing Catalog, including every uncovered
/// derived account and its backend/dependencies. No selected-account manifest
/// can attenuate the root. Labels and archive flags are revision contents.
fn scope_binding(catalog: &Catalog, lineage: Id, imports: Id) -> Result<Id> {
    let mut h = Sha256::new();
    h.update(b"CEC-W06-S04-FULL-ROOT-POLICY-SCOPE-v1\0");
    h.update(lineage);
    h.update(
        catalog
            .identity()
            .map_err(catalog_error)?
            .scope
            .authority_binding(),
    );
    h.update(b"all-derived-authority;uncovered-material-explicit;wallet-notes-v1\0");
    let mut accounts = catalog.accounts().map_err(catalog_error)?.to_vec();
    for row in &mut accounts {
        row.label.clear();
        row.archived = false;
    }
    let roster = serde_json::to_vec(&(accounts, catalog.imports().map_err(catalog_error)?))
        .map_err(|_| WalletError::RecoveryGuarded)?;
    h.update((roster.len() as u64).to_be_bytes());
    h.update(roster);
    // Changed, replaced, lost or added included factors require review even
    // when their Catalog metadata has not changed. Hashing is not validation.
    h.update(imports);
    Ok(h.finalize().into())
}

impl BackupSourceWatch {
    /// Authenticated durable reads only. Unchanged turns perform no root
    /// capture, credential KDF, cryptographic worker or package allocation.
    /// Uncertainty remains an error; it is never reported as unchanged.
    pub(crate) fn current(&mut self) -> Result<BackupSourceCut> {
        if !(self.configuration)() {
            return Err(WalletError::RecoveryGuarded);
        }
        require_marker(&self.directory, self.vault)?;
        let catalog = Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(*self.key),
            self.floor.scope,
            Some(&self.floor),
        )
        .map_err(catalog_error)?;
        if catalog.imports().map_err(catalog_error)?.len() > recovery::MAX_IMPORTED_FACTORS {
            return Err(WalletError::Limit);
        }
        let identity = catalog.identity().map_err(catalog_error)?;
        let imports = imports::portable_import_files_binding(&self.directory, &catalog)?;
        let personal = self.personal.snapshot(|| Ok(()))?;
        let summary = personal.summary();
        if self.personal_floor.as_ref().is_some_and(|floor| {
            summary.generation < floor.generation
                || (summary.generation == floor.generation && summary != *floor)
        }) {
            return Err(WalletError::RecoveryGuarded);
        }
        let scope = scope_binding(&catalog, self.lineage, imports)?;
        let mut h = Sha256::new();
        h.update(b"CEC-W06-S04-AUTHENTICATED-SOURCE-CHANGE-v1\0");
        h.update(scope);
        h.update(identity.generation.to_be_bytes());
        h.update(identity.digest);
        h.update(personal.commitment());
        // Catalog maintains its original selected-file pin for this turn;
        // the factor recheck detects changes during the personal-file read.
        if catalog.identity().map_err(catalog_error)? != identity
            || imports::portable_import_files_binding(&self.directory, &catalog)? != imports
            || self.personal.snapshot(|| Ok(()))?.commitment() != personal.commitment()
            || !(self.configuration)()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let cut = BackupSourceCut {
            change: h.finalize().into(),
            imports,
            scope,
            catalog: identity.clone(),
            accounts: catalog.accounts().map_err(catalog_error)?.to_vec(),
            origins: catalog.imports().map_err(catalog_error)?.to_vec(),
            personal: PersonalCaptureSummary::capture(identity.scope, &personal),
            personal_allowed: personal
                .values()
                .all(|value| matches!(value, PersonalValue::Note { account: None, .. })),
        };
        self.floor = identity;
        self.personal_floor = Some(summary);
        Ok(cut)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s04_scope_binds_whole_root_roster_context_and_factors_but_allows_labels() {
        let directory = std::env::temp_dir().join(format!(
            "cec-s04-source-scope-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        crate::secret_store::create_private_dir(&directory).unwrap();
        let scope = Scope {
            wallet_id: [1; 32],
            root_ref: [2; 32],
        };
        let mut catalog = Catalog::create_new(
            &directory.join("catalog"),
            StorageKey::from_bytes([3; 32]),
            scope,
        )
        .unwrap();
        let mut command_id = 0u8;
        let mut apply = |catalog: &mut Catalog, action| {
            command_id += 1;
            catalog
                .execute(&Command {
                    scope,
                    request_id: [command_id; 32],
                    expected_generation: catalog.identity().unwrap().generation,
                    action,
                })
                .unwrap()
        };
        let first = apply(
            &mut catalog,
            Action::Allocate {
                version: DerivationVersion::DevV1,
                namespace: [4; 32],
                label: "uncovered root account".into(),
            },
        );
        let initial = scope_binding(&catalog, [5; 32], [6; 32]).unwrap();
        let initial_identity = catalog.identity().unwrap();
        apply(
            &mut catalog,
            Action::Rename {
                path: first.path,
                label: "renamed".into(),
            },
        );
        assert!(catalog.identity().unwrap() != initial_identity);
        assert_eq!(scope_binding(&catalog, [5; 32], [6; 32]).unwrap(), initial);
        apply(
            &mut catalog,
            Action::DeclareBackend {
                path: first.path,
                backend: cec_wallet_catalog::BackendReference {
                    opaque_id: [7; 32],
                    version: 1,
                    genesis: [8; 32],
                    configuration: [9; 32],
                    profile: [10; 32],
                },
            },
        );
        let with_context = scope_binding(&catalog, [5; 32], [6; 32]).unwrap();
        assert_ne!(with_context, initial);
        apply(
            &mut catalog,
            Action::Allocate {
                version: DerivationVersion::DevV1,
                namespace: [4; 32],
                label: "another uncovered account".into(),
            },
        );
        let with_account = scope_binding(&catalog, [5; 32], [6; 32]).unwrap();
        assert_ne!(with_account, with_context);
        assert_ne!(
            scope_binding(&catalog, [5; 32], [11; 32]).unwrap(),
            with_account
        );
        drop(catalog);
        fs::remove_dir_all(directory).unwrap();
    }
}
