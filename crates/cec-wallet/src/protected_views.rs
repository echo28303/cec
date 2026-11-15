//! Selected original delivery views and observer caches. Export remains the
//! established recipient-scoped interoperable format; local keys stay scoped.
use super::*;
use crate::CurrentWallet;
use crate::{account_view, pndr_owner_runtime::ServiceSettings};
use cec_disclosure::{
    account_observer::{Histories, Observer},
    account_reader::PinnedReader,
    account_view::{self as portable, ImportExpectations, PinnedHelpers, Preview},
    account_view_wire::{Content, NativeContext},
    observation_cache::CacheKey,
};

impl SelectedOwner {
    fn view_binding(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<(Id, NativeContext)> {
        if !self.enrolled
            || request.directory != self.directory
            || <Id>::from(Sha256::digest(setup::protected_request_bytes_for_owner(
                request,
                env,
                self.public_owner()?,
            )?)) != self.request_digest
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let native = env.genesis.ledger().context();
        let context = NativeContext {
            network: native.network,
            configuration: native.config,
            profile: native.profile,
            genesis: env.genesis.ledger().genesis_hash(),
        };
        if self.original.0[..128]
            != [
                context.network,
                context.configuration,
                context.profile,
                context.genesis,
            ]
            .concat()
        {
            return Err(WalletError::Network);
        }
        let seed: &[u8; 32] = self
            .secrets
            .get(..32)
            .ok_or(WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        Ok((crate::nam_owner_from_seed(seed)?, context))
    }

    fn project_selected(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history_trust: &Path,
        helpers: &PinnedHelpers,
    ) -> Result<Content> {
        let (owner, _) = self.view_binding(request, env)?;
        // Only exact retained projection inputs outside the account are admitted.
        // Those service scopes live on authenticated tmpfs; no host-tree reader
        // or extraction path is exposed through the selected capability.
        let mut external = BTreeSet::new();
        for path in [
            &settings.enrollment.path,
            &settings.receive_enrollment.path,
            &settings.discovery_original.path,
        ] {
            if !path.starts_with(&self.directory) {
                external.insert(path.clone());
            }
        }
        external.insert(settings.endpoint_root.join("sender-original"));
        for recipient in settings.recipients.values() {
            for path in [&recipient.enrollment.path, &recipient.key_cipher.path] {
                if !path.starts_with(&self.directory) {
                    external.insert(path.clone());
                }
            }
        }
        let mut read = |path: &Path, maximum| {
            if path.starts_with(&self.directory) {
                self.read(path, maximum)
            } else if external.contains(path) {
                crate::protected_worker::require_tmpfs(
                    path.parent().ok_or(WalletError::Permissions)?,
                )?;
                setup::read(path, maximum)
            } else {
                Err(WalletError::Permissions)
            }
        };
        account_view::protected_project(
            owner,
            request,
            env,
            settings,
            history_trust,
            helpers,
            &mut read,
        )
    }

    /// Preview the exact original delivery projection after selected setup
    /// authentication. No financial seed or root is included in its content.
    pub(crate) fn account_view_preview(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history_trust: &Path,
        recipient: &portable::Recipient,
        helpers: &PinnedHelpers,
    ) -> Result<Preview> {
        let _lease = self.setup_lease()?;
        let content = self.project_selected(request, env, settings, history_trust, helpers)?;
        portable::preview(&content, recipient).map_err(|_| WalletError::Artifact)
    }

    /// Reproject under the original setup lease and publish only the exact
    /// approved recipient/content pair. Existing destinations always refuse.
    pub(crate) fn account_view_export(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history_trust: &Path,
        recipient: &portable::Recipient,
        approval: &Preview,
        helpers: &PinnedHelpers,
        destination: &Path,
    ) -> Result<()> {
        let _lease = self.setup_lease()?;
        let content = self.project_selected(request, env, settings, history_trust, helpers)?;
        account_view::protected_export(&content, recipient, approval, helpers, destination)
    }

    /// Reproject the exact approved view and hold its original setup lease
    /// until the native exchange operation finishes.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_exchange_view<T>(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        history_trust: &Path,
        recipient: &portable::Recipient,
        approval: &Preview,
        helpers: &PinnedHelpers,
        work: impl FnOnce(&Content) -> Result<T>,
    ) -> Result<T> {
        let _lease = self.setup_lease()?;
        let content = self.project_selected(request, env, settings, history_trust, helpers)?;
        if portable::preview(&content, recipient).map_err(|_| WalletError::Artifact)? != *approval {
            return Err(WalletError::RecoveryGuarded);
        }
        work(&content)
    }

    /// Create the real encrypted observer cache after validating the selected
    /// owner's interoperable package. The independent cache key is never saved
    /// beside the cache or derived from delivery/financial material.
    pub(crate) fn observer_create(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        path: &Path,
        ciphertext: &[u8],
        recipient: &portable::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
    ) -> Result<Observer> {
        let _lease = self.setup_lease()?;
        let (owner, context) = self.view_binding(request, env)?;
        account_view::observer_create(
            owner,
            context,
            path,
            CacheKey::new(Zeroizing::new(*self.cache_key)),
            ciphertext,
            recipient,
            expected,
            helpers,
            &env.genesis,
        )
    }

    /// Authenticate the selected encrypted cache and reconstruct its retained
    /// evidence through native/history verification before returning observations.
    pub(crate) fn observer_reopen(
        &self,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        path: &Path,
        recipient: &portable::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
        reader: &PinnedReader,
        histories: &Histories,
        deadline: Instant,
    ) -> Result<Observer> {
        let _lease = self.setup_lease()?;
        let (owner, context) = self.view_binding(request, env)?;
        account_view::observer_reopen(
            owner,
            context,
            path,
            CacheKey::new(Zeroizing::new(*self.cache_key)),
            recipient,
            expected,
            helpers,
            reader,
            histories,
            &env.genesis,
            deadline,
        )
    }
}

/// Explicitly opted-in display data. Financial history and deletion targets
/// remain inside the native wallet and cannot be selected through this handle.
pub struct SelectedAnnotations {
    history: crate::pndr_optional_history::OptionalHistory,
    association: Id,
    vault_id: Id,
    directory: PathBuf,
}
impl SelectedOwner {
    fn annotations_wallet(&self, current: &mut CurrentWallet) -> Result<()> {
        if !self.enrolled
            || current.wallet.store.joint_head()?.keyring_directory() != self.financial_keyring()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_store(&mut current.wallet.store)
    }
    fn annotations_paths(&self, data: &Path, keys: &Path) -> Result<()> {
        if !data.starts_with(&self.directory) || !keys.starts_with(&self.directory) {
            return Err(WalletError::Permissions);
        }
        Ok(())
    }
    /// Owner opt-in only. The allocation stays outside the financial wallet and
    /// keyring; the selected independent annotation identity is never persisted.
    pub(crate) fn annotations_create(
        &self,
        current: &mut CurrentWallet,
        data: &Path,
        keys: &Path,
    ) -> Result<SelectedAnnotations> {
        self.annotations_wallet(current)?;
        self.annotations_paths(data, keys)?;
        let history = crate::pndr_optional_history::OptionalHistory::create_with_identity(
            &mut current.wallet.store,
            data,
            keys,
            &self.annotation,
        )?;
        Ok(SelectedAnnotations {
            history,
            association: self.association,
            vault_id: self.vault_id,
            directory: self.directory.clone(),
        })
    }
    /// Reopen the selected optional allocation without regenerating missing keys
    /// or resetting a missing, stale, corrupt or uncertain current selection.
    pub(crate) fn annotations_open(
        &self,
        current: &mut CurrentWallet,
        data: &Path,
        keys: &Path,
    ) -> Result<SelectedAnnotations> {
        self.annotations_wallet(current)?;
        self.annotations_paths(data, keys)?;
        let history = crate::pndr_optional_history::OptionalHistory::open_with_identity(
            &mut current.wallet.store,
            data,
            keys,
            &self.annotation,
        )?;
        Ok(SelectedAnnotations {
            history,
            association: self.association,
            vault_id: self.vault_id,
            directory: self.directory.clone(),
        })
    }
}
impl SelectedAnnotations {
    fn check(&self, selected: &SelectedOwner, current: &mut CurrentWallet) -> Result<()> {
        if self.association != selected.association
            || self.vault_id != selected.vault_id
            || self.directory != selected.directory
        {
            return Err(WalletError::RecoveryGuarded);
        }
        selected.annotations_wallet(current)
    }
    pub(crate) fn annotate(
        &mut self,
        selected: &SelectedOwner,
        current: &mut CurrentWallet,
        id: Id,
        command: Id,
        text: &[u8],
    ) -> Result<()> {
        self.check(selected, current)?;
        self.history
            .annotate(&mut current.wallet.store, id, command, text)
    }
    pub(crate) fn read(
        &mut self,
        selected: &SelectedOwner,
        current: &mut CurrentWallet,
        id: Id,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.check(selected, current)?;
        self.history.annotation(&mut current.wallet.store, id)
    }
    /// Remove only an optional annotation identified by its annotation id. No
    /// financial object, pathname or caller-provided class can be deleted.
    pub(crate) fn remove(
        &mut self,
        selected: &SelectedOwner,
        current: &mut CurrentWallet,
        id: Id,
    ) -> Result<bool> {
        self.check(selected, current)?;
        self.history.remove(
            &mut current.wallet.store,
            crate::pndr_optional_history::HistoryTarget::Annotation(id),
        )
    }
}
