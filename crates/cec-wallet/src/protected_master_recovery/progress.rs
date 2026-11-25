//! Small retained observations in the existing promoted-master Vault. These
//! facts never issue Start authority, clear obligations or continue an original.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryProgressGap {
    Unavailable,
    Refused,
    Expired,
    Unsupported,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreObservedCut {
    pub catalog_generation: u64,
    pub authority_epoch: u64,
    pub authority_index: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreRecoveryStage {
    NotPrepared,
    OriginalPrepared,
    OriginalPending,
    SelectionRetained,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreAccountGap {
    MissingFactor,
    UnsupportedOrigin,
    CurrentCatalogMismatch,
    OwnerEvidenceGuarded,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreAccountRecovery {
    pub row: u32,
    pub stage: RestoreRecoveryStage,
    pub gap: Option<RestoreAccountGap>,
    pub last_verified_height: Option<u64>,
    pub retained_writer_generation: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RestoreRecoveryObservation {
    pub last_authenticated_catalog: Option<RestoreObservedCut>,
    pub last_attempted_catalog: Option<RestoreObservedCut>,
    pub shared_gap: Option<RecoveryProgressGap>,
    pub current_catalog_established: bool,
    #[serde(skip)]
    pub(crate) accounts: Vec<RestoreAccountRecovery>,
    pub later_derived_accounts: u32,
    pub later_imported_accounts: u32,
}
/// Current metadata joined by the original captured derivation path.
pub struct CurrentRestoreAccount {
    pub row: u32,
    pub label: String,
    pub archived: bool,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cut {
    view: RestoreObservedCut,
    digest: Id,
    head: Id,
}
impl Cut {
    fn current(current: &authority::Current) -> Self {
        let decision = current.decision();
        Self {
            view: RestoreObservedCut {
                catalog_generation: decision.state().generation,
                authority_epoch: decision.epoch(),
                authority_index: decision.floor().index,
            },
            digest: decision.state().digest,
            head: decision.head(),
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProgressRecord {
    schema: u16,
    mutation: Id,
    base_generation: u64,
    last_authenticated: Option<Cut>,
    last_attempted: Option<Cut>,
    gap: Option<RecoveryProgressGap>,
    accounts: Vec<RestoreAccountRecovery>,
    later_derived: u32,
    later_imported: u32,
}
impl ProgressRecord {
    pub(super) fn validate(&self) -> Result<()> {
        require(
            self.schema == 1
                && self.mutation != [0; 32]
                && self.accounts.len() <= recovery::MAX_ACCOUNTS,
        )?;
        let mut seen = std::collections::BTreeSet::new();
        for row in &self.accounts {
            require(
                seen.insert(row.row)
                    && (row.stage == RestoreRecoveryStage::SelectionRetained
                        || row.last_verified_height.is_none()
                            && row.retained_writer_generation.is_none()),
            )?;
        }
        Ok(())
    }
    fn view(&self) -> RestoreRecoveryObservation {
        RestoreRecoveryObservation {
            last_authenticated_catalog: self.last_authenticated.as_ref().map(|v| v.view),
            last_attempted_catalog: self.last_attempted.as_ref().map(|v| v.view),
            shared_gap: self.gap,
            current_catalog_established: false,
            accounts: self.accounts.clone(),
            later_derived_accounts: self.later_derived,
            later_imported_accounts: self.later_imported,
        }
    }
}
/// Owning code alone constructs this binding; public projection DTOs cannot be
/// supplied as authenticated progress or financial admission.
pub(crate) struct RecoveryProgressEvidence {
    lineage: Id,
    body: Id,
    view: Option<RestoreRecoveryObservation>,
}
impl RecoveryProgressEvidence {
    pub(crate) fn into_view(
        self,
        lineage: Id,
        body: Id,
    ) -> Result<Option<RestoreRecoveryObservation>> {
        require(self.lineage == lineage && self.body == body)?;
        Ok(self.view)
    }
}
impl ProtectedMasterRecovery {
    pub(crate) fn retained_recovery_progress(&self) -> Result<RecoveryProgressEvidence> {
        let data = self.load()?;
        require(data.promotion.is_some())?;
        Ok(RecoveryProgressEvidence {
            lineage: data.root_binding,
            body: data.body_digest,
            view: data.progress.as_ref().map(ProgressRecord::view),
        })
    }
    /// Select only the retained original diagnostic-progress payload. No
    /// financial owner, Catalog request, wrapping key or other payload field
    /// may change during this continuation.
    pub(crate) fn resume_recovery_progress(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        material: &recovery::inactive_v3::PromotedV3Material,
        origin: &inactive::PromotionOrigin,
        mutation: Option<Id>,
    ) -> Result<Self> {
        require(material.parent_configuration()())?;
        origin.validate(directory, id)?;
        let mut vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            unlock(&current),
        )
        .map_err(vault_error)?;
        let mutation = match mutation {
            Some(mutation) => mutation,
            None => vault
                .pending_payload_mutation()
                .map_err(vault_error)?
                .ok_or(WalletError::RecoveryGuarded)?,
        };
        require(mutation != [0; 32])?;
        let selected: Payload = serde_json::from_slice(vault.payload()).map_err(refused)?;
        require(selected.version == 2 && selected.promotion.as_ref() == Some(origin))?;
        let base = selected
            .progress
            .as_ref()
            .filter(|p| p.mutation == mutation)
            .map_or(vault.generation(), |p| p.base_generation);
        vault
            .resume_payload(mutation, base, unlock(&current), |old, new| {
                let validate = || -> Result<()> {
                    let mut before: Payload = serde_json::from_slice(old).map_err(refused)?;
                    let after: Payload = serde_json::from_slice(new).map_err(refused)?;
                    let progress = after
                        .progress
                        .as_ref()
                        .ok_or(WalletError::RecoveryGuarded)?;
                    progress.validate()?;
                    require(progress.mutation == mutation && progress.base_generation == base)?;
                    before.progress = after.progress.clone();
                    require(
                        serde_json::to_vec(&before).map_err(refused)?
                            == serde_json::to_vec(&after).map_err(refused)?,
                    )
                };
                validate().map_err(|_| vault::Error::Authentication)
            })
            .map_err(vault_error)?;
        let custody = Self {
            directory: directory.into(),
            id,
            vault,
            parent_configuration: Some(material.parent_configuration()),
        };
        let data = custody.load()?;
        require(data.promotion.as_ref() == Some(origin))?;
        material.master().with_original(|root, key, raw| {
            require(root == &data.root && key == &data.catalog_key && hash(raw) == data.body_digest)
        })?;
        custody.promoted_personal(&data)?;
        Ok(custody)
    }
    fn save_recovery_progress(
        &mut self,
        mutation: Id,
        current: Credential<'_>,
        mut data: Payload,
        mut progress: ProgressRecord,
    ) -> Result<RecoveryProgressEvidence> {
        require(data.promotion.is_some() && mutation != [0; 32])?;
        progress.mutation = mutation;
        progress.base_generation = self.vault.generation();
        if let Some(previous) = data.progress.as_ref().filter(|p| p.mutation == mutation) {
            progress.base_generation = previous.base_generation;
            require(&progress == previous)?;
            self.vault
                .authenticate_current(unlock(&current))
                .map_err(vault_error)?;
            return self.retained_recovery_progress();
        }
        progress.validate()?;
        data.progress = Some(progress);
        let encoded = Zeroizing::new(serde_json::to_vec(&data).map_err(refused)?);
        self.vault
            .apply(
                mutation,
                self.vault.generation(),
                unlock(&current),
                vault::Change::Payload(&encoded),
            )
            .map_err(vault_error)?;
        self.retained_recovery_progress()
    }
    pub(crate) fn record_recovery_failure(
        &mut self,
        mutation: Id,
        current: Credential<'_>,
        gap: RecoveryProgressGap,
    ) -> Result<RecoveryProgressEvidence> {
        let data = self.load()?;
        let mut progress = data.progress.clone().unwrap_or(ProgressRecord {
            schema: 1,
            mutation: [0; 32],
            base_generation: 0,
            last_authenticated: None,
            last_attempted: None,
            gap: None,
            accounts: Vec::new(),
            later_derived: 0,
            later_imported: 0,
        });
        progress.last_attempted = None;
        progress.gap = Some(gap);
        self.save_recovery_progress(mutation, current, data, progress)
    }
    pub(crate) fn refresh_recovery_progress(
        &mut self,
        mutation: Id,
        current: Credential<'_>,
        catalog_current: &authority::Current,
        intended: &IntendedCapture,
    ) -> Result<(RecoveryProgressEvidence, Vec<CurrentRestoreAccount>)> {
        let data = self.load()?;
        require(data.promotion.is_some() && intended.catalog == data.captured)?;
        let catalog = self.catalog(catalog_current)?;
        let mut accounts = Vec::new();
        // Only factor-bearing captured Derived rows need durable deltas. Missing
        // siblings and imported-origin guards are already in the protected body.
        let path = self.directory.join("captured-master");
        let encrypted = files::read(
            &path,
            recovery::MAX_PLAINTEXT + crate::protected_records::OVERHEAD,
        )?;
        let raw = self
            .records(&data)?
            .open(
                &path,
                RecordPurpose::RecoveryArtifact,
                &encrypted,
                recovery::MAX_PLAINTEXT,
            )
            .map_err(refused)?;
        require(hash(&raw) == data.body_digest)?;
        let body = recovery::wire::decode_current(&raw)?;
        let captured = cec_wallet_catalog::ImportedSnapshot::from_bytes(
            &body.derived.checkpoint,
            &StorageKey::from_bytes(data.catalog_key),
            data.captured.scope,
            Some(&data.captured),
        )
        .map_err(refused)?;
        let current_accounts = catalog.accounts().map_err(refused)?;
        let names = captured
            .accounts()
            .iter()
            .enumerate()
            .filter_map(|(row, original)| {
                current_accounts
                    .iter()
                    .find(|account| account.path == original.path)
                    .map(|account| CurrentRestoreAccount {
                        row: row as u32,
                        label: account.label.clone(),
                        archived: account.archived,
                    })
            })
            .collect();
        for expected in &intended.accounts {
            let row = captured
                .accounts()
                .iter()
                .position(|a| a.path == expected.account.path)
                .ok_or(WalletError::RecoveryGuarded)?;
            let mut observed = RestoreAccountRecovery {
                row: row as u32,
                stage: RestoreRecoveryStage::NotPrepared,
                gap: None,
                last_verified_height: None,
                retained_writer_generation: None,
            };
            let matches = catalog
                .accounts()
                .map_err(refused)?
                .iter()
                .find(|a| a.path == expected.account.path)
                .is_some_and(|a| {
                    !a.archived
                        && a.backend == expected.account.backend
                        && a.dependencies == expected.account.dependencies
                })
                && catalog
                    .lookup_request(expected.allocation.command.request_id)
                    .map_err(refused)?
                    == Some(&expected.allocation);
            if !matches {
                observed.gap = Some(RestoreAccountGap::CurrentCatalogMismatch);
            }
            if let Some(owner) = data
                .owners
                .iter()
                .find(|o| o.allocation == expected.allocation)
            {
                observed.stage = RestoreRecoveryStage::OriginalPrepared;
                use crate::protected_recovered_owner::{RecoveryProgressState, recovery_progress};
                let observed_owner = (|| {
                    if owner_preparation_has_no_records(&owner.directory)? {
                        return Ok(None);
                    }
                    let records = SelectedRecordKey::from_persisted(
                        owner.record_key,
                        self.id,
                        owner.association,
                        owner.context,
                        &owner.directory,
                    )
                    .map_err(refused)?;
                    self.check_owner_custody(&records, owner.binding)?;
                    recovery_progress(&records, owner.operation, owner.binding)
                })();
                match observed_owner {
                    Ok(Some(RecoveryProgressState::Pending)) => {
                        observed.stage = RestoreRecoveryStage::OriginalPending
                    }
                    Ok(Some(RecoveryProgressState::Selected {
                        verified_height,
                        writer_generation,
                    })) => {
                        observed.stage = RestoreRecoveryStage::SelectionRetained;
                        observed.last_verified_height = Some(verified_height);
                        observed.retained_writer_generation = Some(writer_generation);
                    }
                    Ok(None) => {}
                    Err(_) => observed.gap = Some(RestoreAccountGap::OwnerEvidenceGuarded),
                }
            }
            accounts.push(observed);
        }
        let later_derived = catalog
            .accounts()
            .map_err(refused)?
            .iter()
            .filter(|a| !captured.accounts().iter().any(|old| old.path == a.path))
            .count() as u32;
        let later_imported = catalog
            .imports()
            .map_err(refused)?
            .iter()
            .filter(|a| !captured.imports().contains(a))
            .count() as u32;
        let cut = Cut::current(catalog_current);
        if let Some(previous) = data
            .progress
            .as_ref()
            .and_then(|p| p.last_authenticated.as_ref())
        {
            require(cut.view.authority_index >= previous.view.authority_index)?;
            if cut.view.authority_index == previous.view.authority_index {
                require(cut.head == previous.head && cut.digest == previous.digest)?;
            }
        }
        let mut evidence = self.save_recovery_progress(
            mutation,
            current,
            data,
            ProgressRecord {
                schema: 1,
                mutation: [0; 32],
                base_generation: 0,
                last_authenticated: Some(cut.clone()),
                last_attempted: Some(cut),
                gap: None,
                accounts,
                later_derived,
                later_imported,
            },
        )?;
        if let Some(view) = &mut evidence.view {
            view.current_catalog_established = true;
        }
        Ok((evidence, names))
    }
}

/// The protected original can be retained before its directory or marker was
/// written. An empty private prefix does not authenticate a FENCE or writer.
fn owner_preparation_has_no_records(directory: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Ok(_) => {
            setup::private_directory(directory)?;
            Ok(!files::exists(&directory.join(MARKER))?
                && std::fs::read_dir(directory)
                    .map_err(refused)?
                    .next()
                    .is_none())
        }
        Err(_) => Err(WalletError::Io),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_attempt_retains_success_without_claiming_current_readiness() {
        let cut = Cut {
            view: RestoreObservedCut {
                catalog_generation: 4,
                authority_epoch: 2,
                authority_index: 7,
            },
            digest: [1; 32],
            head: [2; 32],
        };
        let mut retained = ProgressRecord {
            schema: 1,
            mutation: [3; 32],
            base_generation: 0,
            last_authenticated: Some(cut.clone()),
            last_attempted: Some(cut),
            gap: None,
            accounts: vec![RestoreAccountRecovery {
                row: 0,
                stage: RestoreRecoveryStage::SelectionRetained,
                gap: None,
                last_verified_height: Some(31),
                retained_writer_generation: Some(2),
            }],
            later_derived: 1,
            later_imported: 0,
        };
        retained.validate().unwrap();
        assert!(!retained.view().current_catalog_established);
        retained.last_attempted = None;
        retained.gap = Some(RecoveryProgressGap::Unavailable);
        let view = retained.view();
        assert!(!view.current_catalog_established);
        assert_eq!(view.last_authenticated_catalog.unwrap().authority_index, 7);
        assert!(view.last_attempted_catalog.is_none());
        assert_eq!(
            view.accounts[0].stage,
            RestoreRecoveryStage::SelectionRetained
        );
        let mut excess = retained.clone();
        excess.accounts.push(excess.accounts[0].clone());
        assert!(excess.validate().is_err());
    }
}
