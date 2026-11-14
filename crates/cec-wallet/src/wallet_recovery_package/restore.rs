//! One captured account at a time, through the existing original-kit engine.
//! Package framing and imported Catalog metadata remain immutable.
use super::*;
use crate::{pndr_owner_restore as engine, pndr_owner_runtime as runtime};
use cec_wallet_keys::NamAccountSeed;
use std::time::Instant;

/// Trusted application inputs. The package supplies none of these paths/pins.
pub struct TrustedRestoreExecution {
    pub destination: PathBuf,
    pub coordinator: PathBuf,
    /// Existing private directory containing only this selected kit staging.
    pub staging: PathBuf,
    /// Absent, independently selected checking workspace outside restored state.
    pub workspace: PathBuf,
    pub archive_worker: ArchiveWorkerPin,
    pub archive_verifier: ArchiveWorkerPin,
    pub envelope_worker: ArchiveWorkerPin,
    pub provider_worker: ArchiveWorkerPin,
    pub history_helper: ArchiveWorkerPin,
    pub engine_genesis: PathBuf,
    pub clock: PathBuf,
    pub archive_codec: runtime::ArchiveCodecSettings,
    pub deadline: Instant,
    pub timeout_seconds: u64,
}

/// Original-input import for a selected owner-side coordinator under loss denial.
/// It grants neither current writer authority nor account readiness.
pub struct OriginalMaterialization {
    pub staging: PathBuf,
    pub workspace: PathBuf,
    pub destination: PathBuf,
    pub worker: ArchiveWorkerPin,
}

/// Selected captured identity and one terminal leaf. No raw factors/root getter,
/// serialization, clone, Debug or Catalog promotion is available.
pub struct SelectedRecoveryAccount {
    scope: cec_wallet_catalog::Scope,
    allocation: Receipt,
    account: Account,
    summary: FactorSummary,
    leaf: NamAccountSeed,
    kit: Zeroizing<Vec<u8>>,
    card: Zeroizing<Vec<u8>>,
    destination: Option<PathBuf>,
}

/// Constructed only by actual restore + native/private audit + guarded disk
/// reopen. Reopening still performs fresh ordinary authority and identity checks.
pub struct RestoredAccount {
    selected: SelectedRecoveryAccount,
    report: Option<std::sync::Arc<engine::OwnerRestoreReport>>,
}

impl ValidatedRecoveryPackage {
    pub fn select_account(
        &self,
        path: DerivationPath,
        intended: &AccountExpectation,
    ) -> Result<SelectedRecoveryAccount> {
        self.select_decoded_account(path, intended, wire::decode(&self._raw)?)
    }

    /// Explicit portable/current-body selection for the trusted full-master
    /// recovery adapter. Ordinary InactiveImport has no selection escape.
    pub(crate) fn select_portable_account(
        &self,
        path: DerivationPath,
        intended: &AccountExpectation,
    ) -> Result<SelectedRecoveryAccount> {
        // This selected financial adapter has no metadata application contract.
        require(self.preview.personal.is_none())?;
        let payload = wire::decode_portable(&self._raw)?;
        self.select_decoded_account(path, intended, payload)
    }

    /// Only the promoted master calls this after authenticating and installing
    /// the complete v3 personal snapshot. The portable/legacy guard stays closed.
    pub(crate) fn select_promoted_v3_account(
        &self,
        path: DerivationPath,
        intended: &AccountExpectation,
        installed: &crate::personal_records::PersonalSnapshot,
    ) -> Result<SelectedRecoveryAccount> {
        require(self.preview.current.is_some() && self.preview.personal.is_some())?;
        require(&self.verified_personal_snapshot()? == installed)?;
        let payload = wire::decode_current(&self._raw)?;
        self.select_decoded_account(path, intended, payload.derived)
    }

    fn select_decoded_account(
        &self,
        path: DerivationPath,
        intended: &AccountExpectation,
        payload: wire::Payload,
    ) -> Result<SelectedRecoveryAccount> {
        require(path == intended.account.path)?;
        let summary = self
            .preview
            .accounts
            .iter()
            .find(|a| a.path == path)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            self.snapshot.accounts().iter().find(|a| a.path == path) == Some(&intended.account)
                && self.snapshot.allocation_receipt(path) == Some(&intended.allocation)
                && summary.owner == intended.expected.owner
                && summary.association == intended.expected.association
                && summary.native_context
                    == [
                        intended.expected.network,
                        intended.expected.config,
                        intended.expected.profile,
                        intended.expected.genesis,
                    ]
                && summary.trust == intended.trust
                && summary.kit_digest == intended.kit_digest
                && summary.card_digest == intended.card_digest,
        )?;
        let factor = payload
            .factors
            .into_iter()
            .find(|a| a.path == path)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            factor.association == summary.association
                && digest(&factor.kit) == summary.kit_digest
                && digest(&factor.card) == summary.card_digest,
        )?;
        let root = RootSecret::from_bytes(*payload.root);
        let leaf = root.derive_nam_account_seed(path);
        require(crate::nam_owner_from_seed(leaf.borrow_for_nam())? == summary.owner)?;
        Ok(SelectedRecoveryAccount {
            scope: self.preview.catalog.scope,
            allocation: intended.allocation.clone(),
            account: intended.account.clone(),
            summary: summary.clone(),
            leaf,
            kit: factor.kit,
            card: factor.card,
            destination: None,
        })
    }
}
impl SelectedRecoveryAccount {
    /// Scoped native-only access to an already authenticated original leaf and
    /// original factors. It creates no writer or current-history authority.
    pub(crate) fn with_original_material<T>(
        &self,
        use_material: impl FnOnce(&[u8; 32], &FactorSummary, &[u8], &[u8]) -> Result<T>,
    ) -> Result<T> {
        use_material(
            self.leaf.borrow_for_nam(),
            &self.summary,
            &self.kit,
            &self.card,
        )
    }

    /// Current Derived metadata may rename the captured row, but cannot change
    /// its original backend/dependency binding or reactivate an archived row.
    pub(crate) fn check_current_catalog_row(&self, row: &Account) -> Result<()> {
        require(
            row.path == self.account.path
                && row.backend == self.account.backend
                && row.dependencies == self.account.dependencies,
        )
    }

    pub fn summary(&self) -> &FactorSummary {
        &self.summary
    }
    pub fn allocation(&self) -> &Receipt {
        &self.allocation
    }

    fn kit_request(
        &self,
        staging: &Path,
        workspace: PathBuf,
        worker: ArchiveWorkerPin,
    ) -> Result<KitCheckRequest> {
        // Existing safe private I/O rejects aliases, substitutions and collisions.
        let kit = staging.join("selected-original-kit");
        if files::exists(&kit)? {
            files::resync(&kit, &self.kit)?;
        } else {
            files::publish_new(&kit, &self.kit)?;
        }
        Ok(KitCheckRequest {
            trust: self.summary.trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit,
            worker,
            workspace,
        })
    }
    fn checked_originals(
        &self,
        staging: &Path,
        worker: ArchiveWorkerPin,
    ) -> Result<files::Scratch> {
        let scratch = files::Scratch::new(staging)?;
        SoftwareRecoveryKitV1::materialize(&crate::pndr_recovery_kit::KitImportRequest {
            check: self.kit_request(&scratch.path, scratch.path.join("check"), worker)?,
            destination: scratch.path.join("originals"),
        })?;
        Ok(scratch)
    }
    fn match_originals(&self, originals: &Path, retained: &Path) -> Result<()> {
        let names = |p: &Path| -> Result<std::collections::BTreeSet<std::ffi::OsString>> {
            std::fs::read_dir(p)
                .map_err(|_| WalletError::Io)?
                .map(|e| e.map(|v| v.file_name()).map_err(|_| WalletError::Io))
                .collect()
        };
        let expected = names(originals)?;
        require(expected == names(retained)?)?;
        for name in expected {
            require(
                files::read(&originals.join(&name), 262144)?.as_slice()
                    == files::read(&retained.join(name), 262144)?.as_slice(),
            )?;
        }
        Ok(())
    }
    fn bind_config(
        &mut self,
        config: &runtime::OwnerRuntimeConfig,
        originals: &Path,
    ) -> Result<()> {
        self.destination = Some(config.owner_root.clone());
        self.check_runtime_config(config)?;
        let pin = &config.services.archive_worker;
        let worker = ArchiveWorkerPin {
            path: pin.path.clone(),
            sha256: hex::decode(&pin.sha256_hex)
                .map_err(|_| WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        };
        let staging = originals.parent().ok_or(WalletError::Permissions)?;
        let scratch = self.checked_originals(staging, worker)?;
        self.match_originals(&scratch.path.join("originals"), originals)?;
        self.match_originals(
            &scratch.path.join("originals"),
            &config.owner_root.join("original-inputs"),
        )?;
        scratch.finish()
    }
    pub(crate) fn start_existing(
        mut self,
        originals: &Path,
        config: runtime::OwnerRuntimeConfig,
        deadline: Instant,
        ready: Option<runtime::NativeReadyHook>,
        response: Option<runtime::NativeResponseHook>,
    ) -> Result<runtime::OwnerRuntimeHandle> {
        require(Instant::now() < deadline)?;
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
        self.bind_config(&config, originals)?;
        runtime::OwnerRuntimeHandle::start_restored_selected(
            config, &self, deadline, ready, response,
        )
        .map_err(|_| WalletError::RecoveryGuarded)
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn materialize_b04_original_services(
        &self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        expected: &ExpectedKitAccount,
        worker: &ArchiveWorkerPin,
    ) -> Result<crate::pndr_recovery_kit::OriginalServiceInputs> {
        if self.summary.owner != expected.owner
            || self.summary.association != expected.association
            || self.summary.native_context
                != [
                    expected.network,
                    expected.config,
                    expected.profile,
                    expected.genesis,
                ]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::pndr_recovery_kit::check_b04_service_context(genesis, expected, "p", worker)?;
        // Use the same isolated original-factor checker as native FullWallet
        // restoration. It authenticates the embedded card and semantic account
        // before translating tmpfs inputs into the worker's protected namespace.
        let inputs = SoftwareRecoveryKitV1::materialize_recovered_original(
            &self.summary.trust,
            expected,
            &self.kit,
            &self.card,
            worker,
        )?;
        crate::pndr_recovery_kit::retain_b04_service_inputs(
            inputs.path(),
            genesis,
            expected,
            "p",
            worker,
        )
    }

    pub fn materialize_originals(&self, execution: OriginalMaterialization) -> Result<PathBuf> {
        let check = self.kit_request(&execution.staging, execution.workspace, execution.worker)?;
        let artifact =
            SoftwareRecoveryKitV1::materialize(&crate::pndr_recovery_kit::KitImportRequest {
                check,
                destination: execution.destination,
            })?;
        Ok(artifact.path)
    }
    pub fn restore(self, execution: TrustedRestoreExecution) -> Result<RestoredAccount> {
        self.restore_inner(execution, false)
    }
    /// Exact original engine resume only; unrecognized partial state refuses.
    pub fn resume(self, execution: TrustedRestoreExecution) -> Result<RestoredAccount> {
        self.restore_inner(execution, true)
    }
    fn restore_inner(
        mut self,
        execution: TrustedRestoreExecution,
        resume: bool,
    ) -> Result<RestoredAccount> {
        require(Instant::now() < execution.deadline && execution.timeout_seconds > 0)?;
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(execution.deadline);
        // Fail missing selected dependencies before kit import, destination
        // creation, history traffic or takeover. The engine still owns the
        // exact executing pin checks; this preflight does no duplicate hashing.
        for worker in [
            &execution.provider_worker,
            &execution.history_helper,
            &execution.archive_worker,
            &execution.archive_verifier,
            &execution.envelope_worker,
        ] {
            let metadata =
                std::fs::symlink_metadata(&worker.path).map_err(|_| WalletError::Permissions)?;
            require(worker.path.is_absolute() && metadata.file_type().is_file())?;
        }
        let profile = engine::RecoveryProfile::from_destination(&execution.destination)?;
        require(
            profile.is_wallet_w03_s07()
                && execution.coordinator
                    == profile
                        .run_root()
                        .join(profile.coordinator_role())
                        .join("c.sock")
                && !execution.workspace.starts_with(&execution.destination)
                && !execution.staging.starts_with(&execution.destination),
        )?;
        // Resolve role from authenticated original history before any FENCE.
        let scratch = self.checked_originals(
            &execution.staging,
            ArchiveWorkerPin {
                path: execution.archive_worker.path.clone(),
                sha256: execution.archive_worker.sha256,
            },
        )?;
        let history = profile.history(
            &files::read(
                &scratch.path.join("originals/history-trust"),
                engine::MAX_HISTORY_SOURCE_BYTES,
            )?,
            &self.summary.trust.original,
        )?;
        let permit: serde_json::Value = serde_json::from_slice(
            &cec_api::decode(
                &history.history.local_authorization_b64,
                engine::MAX_HISTORY_SOURCE_BYTES,
            )
            .map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        let binding = profile.binding(&permit["pndr_binding"])?;
        require(
            binding
                .owners
                .iter()
                .find(|o| o.owner == profile.selected_owner())
                .is_some_and(|o| o.owner_key == self.summary.owner),
        )?;
        scratch.finish()?;
        let remaining = execution
            .deadline
            .saturating_duration_since(Instant::now())
            .as_secs();
        let timeout_seconds = remaining.min(execution.timeout_seconds).min(7200);
        require(timeout_seconds > 0)?;
        let kit = self.kit_request(
            &execution.staging,
            execution.workspace,
            execution.archive_worker,
        )?;
        self.destination = Some(execution.destination.clone());
        let report = engine::restore_w03_selected(
            engine::OwnerRestoreRequest {
                kit,
                destination: execution.destination,
                coordinator: execution.coordinator,
                archive_verifier: execution.archive_verifier,
                envelope_worker: execution.envelope_worker,
                provider_worker: execution.provider_worker,
                history_helper: execution.history_helper,
                engine_genesis: execution.engine_genesis,
                clock: execution.clock,
                archive_codec: execution.archive_codec,
                timeout_seconds,
            },
            resume,
            &mut |store| self.check_store(store),
        )?;
        require(report.disk_reopened)?;
        Ok(RestoredAccount {
            selected: self,
            report: Some(std::sync::Arc::new(report)),
        })
    }
    pub(crate) fn check_store(&self, store: &mut crate::wallet_store::WalletStore) -> Result<()> {
        let seed = store.seed_copy()?;
        require(
            seed.as_slice() == self.leaf.borrow_for_nam()
                && crate::nam_owner_from_seed(&seed)? == self.summary.owner,
        )?;
        let metadata = store.metadata()?;
        let [network, config, profile, genesis] = self.summary.native_context;
        require(
            !metadata.seed_only_guard
                && !metadata.contradiction_guard
                && metadata.network == network
                && metadata.profile == profile
                && metadata
                    .binding
                    .as_ref()
                    .is_some_and(|b| b.config == config && b.genesis == genesis),
        )
    }
    pub(crate) fn check_runtime_config(&self, config: &runtime::OwnerRuntimeConfig) -> Result<()> {
        let destination = self
            .destination
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let parse = |s: &str| -> Result<[u8; 32]> {
            hex::decode(s)
                .map_err(|_| WalletError::Network)?
                .try_into()
                .map_err(|_| WalletError::Network)
        };
        require(
            engine::RecoveryProfile::from_destination(destination)?.is_wallet_w03_s07()
                && config.owner_root == *destination
                && config.wallet_directory == destination.join("restored/data")
                && config.restored_indexed_directory == Some(destination.join("restored/data"))
                && config.keyring_directory == destination.join("restored/keyring")
                && config.services.original.path == destination.join("original-inputs/original")
                && config.services.writer_context.path == destination.join("writer-context")
                && config.history_blocks == destination.join("history-cache")
                && matches!(config.open_mode, runtime::OpenMode::Published)
                && [
                    parse(&config.expected.network_hex)?,
                    parse(&config.expected.config_hex)?,
                    parse(&config.expected.profile_hex)?,
                    parse(&config.expected.genesis_hex)?,
                ] == self.summary.native_context
                && parse(&config.own_contact_root_hex)? == self.summary.trust.receive_root
                && parse(&config.own_change_root_hex)? == self.summary.trust.change_root,
        )?;
        require(
            files::read(&config.services.original.path, 160)?.as_slice()
                == self.summary.trust.original,
        )
    }
    /// Rebind after process restart through exact imported original inputs and a
    /// completed ordinary current-authority opener. No restore engine or FENCE.
    pub fn bind_existing(
        mut self,
        originals: &Path,
        config: runtime::OwnerRuntimeConfig,
        deadline: Instant,
    ) -> Result<RestoredAccount> {
        require(Instant::now() < deadline)?;
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
        self.bind_config(&config, originals)?;
        let actor = runtime::OwnerRuntimeHandle::start_restored_selected(
            config, &self, deadline, None, None,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        actor.stop().map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(RestoredAccount {
            selected: self,
            report: None,
        })
    }

    fn same_account(&self, prior: &Self) -> bool {
        self.scope == prior.scope
            && self.allocation == prior.allocation
            && self.account == prior.account
            && self.summary == prior.summary
            && self.kit == prior.kit
            && self.card == prior.card
    }
    /// Latest capture adopts the existing exact P result. This operation never
    /// invokes restore/FENCE. Readiness requires a fresh normal start below.
    pub fn adopt(self, prior: &RestoredAccount) -> Result<RestoredAccount> {
        require(self.same_account(&prior.selected))?;
        let mut selected = self;
        selected.destination = prior.selected.destination.clone();
        Ok(RestoredAccount {
            selected,
            report: prior.report.clone(),
        })
    }
}
impl runtime::RestoredIdentity for SelectedRecoveryAccount {
    fn check_runtime_config(&self, config: &runtime::OwnerRuntimeConfig) -> Result<()> {
        SelectedRecoveryAccount::check_runtime_config(self, config)
    }
    fn check_store(&self, store: &mut crate::wallet_store::WalletStore) -> Result<()> {
        SelectedRecoveryAccount::check_store(self, store)
    }
}
impl RestoredAccount {
    pub fn summary(&self) -> &FactorSummary {
        self.selected.summary()
    }
    pub fn report(&self) -> Option<&engine::OwnerRestoreReport> {
        self.report.as_deref()
    }
    pub fn start(
        &self,
        config: runtime::OwnerRuntimeConfig,
        deadline: Instant,
    ) -> Result<runtime::OwnerRuntimeHandle> {
        self.start_with_native_hooks(config, deadline, None, None)
    }
    pub(crate) fn start_with_native_hooks(
        &self,
        config: runtime::OwnerRuntimeConfig,
        deadline: Instant,
        ready: Option<runtime::NativeReadyHook>,
        response: Option<runtime::NativeResponseHook>,
    ) -> Result<runtime::OwnerRuntimeHandle> {
        runtime::OwnerRuntimeHandle::start_restored_selected(
            config,
            &self.selected,
            deadline,
            ready,
            response,
        )
        .map_err(|_| WalletError::RecoveryGuarded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_wallet_catalog::{Action, Command, Scope};
    use cec_wallet_keys::{DerivationVersion, Purpose};
    use std::os::unix::fs::DirBuilderExt;

    // Synthetic selection unit fixture only; it never enters import/restore or
    // claims these placeholder kit bytes establish recovery authority.
    fn fixture() -> (PathBuf, ValidatedRecoveryPackage, AccountExpectation) {
        let dir = std::env::temp_dir().join(format!(
            "cec-s07-selection-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let scope = Scope {
            wallet_id: [1; 32],
            root_ref: [2; 32],
        };
        let key = StorageKey::from_bytes([3; 32]);
        let mut catalog = Catalog::create_new(&dir.join("catalog"), key, scope).unwrap();
        let allocation = catalog
            .execute(&Command {
                scope,
                request_id: [4; 32],
                expected_generation: 0,
                action: Action::Allocate {
                    version: DerivationVersion::DevV1,
                    namespace: [5; 32],
                    label: "selected".into(),
                },
            })
            .unwrap();
        assert_eq!(allocation.path.purpose, Purpose::FinancialSeed);
        catalog.checkpoint(&dir.join("checkpoint")).unwrap();
        let snapshot = ImportedSnapshot::read(
            &dir.join("checkpoint"),
            &StorageKey::from_bytes([3; 32]),
            scope,
            None,
        )
        .unwrap();
        let root = RootSecret::from_bytes([6; 32]);
        let owner = crate::nam_owner_from_seed(
            root.derive_nam_account_seed(allocation.path)
                .borrow_for_nam(),
        )
        .unwrap();
        let trust = KitTrust {
            original: [7; 160],
            receive_root: [8; 32],
            change_root: [9; 32],
            required_until: 100,
            transport: TransportMode::Off,
        };
        let kit = b"synthetic unit fixture kit".to_vec();
        let card = b"synthetic unit fixture card".to_vec();
        let expected = AccountExpectation {
            allocation: allocation.clone(),
            account: catalog.accounts().unwrap()[0].clone(),
            expected: ExpectedKitAccount {
                owner,
                network: [11; 32],
                config: [12; 32],
                profile: [13; 32],
                genesis: [14; 32],
                association: [15; 32],
            },
            trust: trust.clone(),
            kit_digest: digest(&kit),
            card_digest: digest(&card),
        };
        let summary = FactorSummary {
            path: allocation.path,
            owner,
            native_context: [[11; 32], [12; 32], [13; 32], [14; 32]],
            trust,
            association: [15; 32],
            kit_digest: digest(&kit),
            card_digest: digest(&card),
            original_roles: vec![],
            included_material: vec![],
            excluded_audit_dependencies: vec![],
        };
        let raw = wire::encode(&wire::Payload {
            root: Zeroizing::new([6; 32]),
            key: Zeroizing::new([3; 32]),
            catalog: catalog.identity().unwrap(),
            recipient: [16; 32],
            checkpoint: Zeroizing::new(std::fs::read(dir.join("checkpoint")).unwrap()),
            factors: vec![wire::Factor {
                path: allocation.path,
                association: [15; 32],
                kit: Zeroizing::new(kit),
                card: Zeroizing::new(card),
            }],
        })
        .unwrap();
        let package = ValidatedRecoveryPackage {
            _raw: raw,
            snapshot,
            preview: RecoveryPreview {
                personal: None,
                current: None,
                content_digest: [0; 32],
                recipient_commitment: [16; 32],
                catalog: catalog.identity().unwrap(),
                accounts: vec![summary],
                known_uncovered: vec![],
            },
        };
        (dir, package, expected)
    }
    #[test]
    fn s07_selection_refuses_absent_and_substituted_account_before_dispatch() {
        let (dir, mut p, e) = fixture();
        let path = e.account.path;
        assert!(p.select_account(path, &e).is_ok());
        let mut wrong = e.clone();
        wrong.expected.owner[0] ^= 1;
        assert!(p.select_account(path, &wrong).is_err());
        wrong = e.clone();
        wrong.expected.config[0] ^= 1;
        assert!(p.select_account(path, &wrong).is_err());
        wrong = e.clone();
        wrong.expected.association[0] ^= 1;
        assert!(p.select_account(path, &wrong).is_err());
        wrong = e.clone();
        wrong.kit_digest[0] ^= 1;
        assert!(p.select_account(path, &wrong).is_err());
        wrong = e.clone();
        wrong.allocation.command.request_id[0] ^= 1;
        assert!(p.select_account(path, &wrong).is_err());
        let mut absent = path;
        absent.account_index = 1;
        assert!(p.select_account(absent, &e).is_err());
        wrong = e.clone();
        wrong.account.path = absent;
        wrong.allocation.path = absent;
        assert!(p.select_account(absent, &wrong).is_err());
        let mut changed_root = wire::decode(&p._raw).unwrap();
        changed_root.root[0] ^= 1;
        p._raw = wire::encode(&changed_root).unwrap();
        assert!(p.select_account(path, &e).is_err());
        assert!(p.later_account_count().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn s07_adoption_uses_account_identity_not_aggregate_generation_and_preserves_prior_on_refusal()
    {
        let (dir, mut p, e) = fixture();
        let path = e.account.path;
        let original = p.select_account(path, &e).unwrap();
        let prior = RestoredAccount {
            selected: original,
            report: None,
        };
        p.preview.catalog.generation += 20;
        p.preview.content_digest[0] ^= 1;
        assert!(p.select_account(path, &e).unwrap().adopt(&prior).is_ok());
        let mut changed = p.select_account(path, &e).unwrap();
        changed.summary.included_material.push(Dependency {
            role: DependencyRole::Provider,
            opaque_id: [17; 32],
            version: 1,
        });
        assert!(changed.adopt(&prior).is_err());
        assert!(p.select_account(path, &e).unwrap().adopt(&prior).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Existing encrypted snapshot support; real WalletStore decoding/reads,
    /// no Joint writer, public replay, provider service or financial claim.
    fn encrypted_store(
        selected: &SelectedRecoveryAccount,
        change: impl FnOnce(&mut serde_json::Value),
    ) -> (PathBuf, crate::wallet_store::WalletStore) {
        let [network, config, profile, genesis] = selected.summary.native_context;
        let mut metadata = serde_json::json!({
            "schema":crate::wallet_store::DOMAIN,"seed":selected.leaf.borrow_for_nam(),
            "network":network,"profile":profile,"binding":{"config":config,"genesis":genesis},
            "seed_only_guard":false,"contradiction_guard":false,"contradiction":null,
            "observed_floor":null,"private_floor":null,"operation_count":0,"receipt_count":0,
            "event_count":0,"intent_count":0,"public_scan_count":0,"active_ordinary":0,
            "admission":{"ordinary_active":4},"completion":crate::wallet_store::CompletionBudget::default()
        });
        change(&mut metadata);
        let encoded = serde_json::to_vec(
            &serde_json::json!({"schema":crate::wallet_store::DOMAIN,"data":metadata}),
        )
        .unwrap();
        let (dir, engine) = crate::indexed_store::tests::workflow_audit_snapshot(
            encoded,
            [71; 32],
            [72; 32],
            // The encrypted private tree accepts only its p-prefixed namespace.
            vec![(b"p/unit-fixture-data".to_vec(), b"opaque".to_vec())],
        );
        let store = crate::wallet_store::pndr_recovery::retained_projection_store(engine).unwrap();
        (dir, store)
    }
    #[test]
    fn s07_actual_encrypted_store_refuses_wrong_seed_context_and_partial_guards() {
        let (dir, p, e) = fixture();
        let selected = p.select_account(e.account.path, &e).unwrap();
        let (store_dir, mut store) = encrypted_store(&selected, |_| {});
        selected.check_store(&mut store).unwrap();
        // A correct recovered identity does not mint current publication authority.
        assert!(matches!(
            store.check_native_writable(),
            Err(WalletError::Permissions)
        ));
        drop(store);
        std::fs::remove_dir_all(store_dir).unwrap();
        for field in 0..8 {
            let (store_dir, mut store) = encrypted_store(&selected, |m| match field {
                0 => {
                    let seed = m["seed"][0].as_u64().unwrap();
                    m["seed"][0] = serde_json::json!(seed ^ 1);
                }
                1 => m["network"][0] = serde_json::json!(99),
                2 => m["binding"]["config"][0] = serde_json::json!(99),
                3 => m["profile"][0] = serde_json::json!(99),
                4 => m["binding"]["genesis"][0] = serde_json::json!(99),
                5 => m["seed_only_guard"] = serde_json::json!(true),
                6 => {
                    m["contradiction_guard"] = serde_json::json!(true);
                    m["contradiction"] = serde_json::json!(vec![98u8; 32]);
                }
                _ => m["binding"] = serde_json::Value::Null,
            });
            assert!(
                matches!(
                    selected.check_store(&mut store),
                    Err(WalletError::RecoveryGuarded)
                ),
                "actual encrypted recovered-store refusal field={field}"
            );
            drop(store);
            std::fs::remove_dir_all(store_dir).unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn s07_missing_q_dependency_refuses_before_dispatch_and_preserves_verified_p() {
        let (dir, p, e) = fixture();
        let p_selected = p.select_account(e.account.path, &e).unwrap();
        let (store_dir, mut p_store) = encrypted_store(&p_selected, |_| {});
        p_selected.check_store(&mut p_store).unwrap();
        let before = *p_store.seed_copy().unwrap();
        let mut q = p.select_account(e.account.path, &e).unwrap();
        q.account.path.account_index = 1;
        q.allocation.path = q.account.path;
        q.summary.path = q.account.path;
        q.leaf = RootSecret::from_bytes([6; 32]).derive_nam_account_seed(q.account.path);
        q.summary.owner = crate::nam_owner_from_seed(q.leaf.borrow_for_nam()).unwrap();
        let missing = || ArchiveWorkerPin {
            path: dir.join("missing-q-provider"),
            sha256: [0; 32],
        };
        let q_path = q.summary.path;
        let destination = dir.join("unavailable-q");
        let result = q.restore(TrustedRestoreExecution {
            destination: destination.clone(),
            coordinator: dir.join("q/c.sock"),
            staging: dir.clone(),
            workspace: dir.join("check-q"),
            archive_worker: missing(),
            archive_verifier: missing(),
            envelope_worker: missing(),
            provider_worker: missing(),
            history_helper: missing(),
            engine_genesis: dir.join("public-genesis"),
            clock: dir.join("clock"),
            archive_codec: runtime::ArchiveCodecSettings::DposI5LocalV1,
            deadline: Instant::now() + std::time::Duration::from_secs(10),
            timeout_seconds: 10,
        });
        assert_eq!(q_path.account_index, 1);
        assert!(matches!(result, Err(WalletError::Permissions)));
        assert!(!destination.exists());
        assert!(!dir.join("selected-original-kit").exists());
        assert!(!dir.join("check-q").exists());
        assert_eq!(*p_store.seed_copy().unwrap(), before);
        p_selected.check_store(&mut p_store).unwrap();
        assert_eq!(p_selected.summary.path.account_index, 0);
        drop(p_store);
        std::fs::remove_dir_all(store_dir).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
