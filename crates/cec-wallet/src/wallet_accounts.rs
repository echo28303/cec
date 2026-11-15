//! Authenticated allocation to the existing owner setup and sole financial actor.
//!
//! This is a trusted in-process coordinator, not root custody or process isolation.
//! Catalog -> setup -> financial writer is the acquisition order. No setup or
//! actor callback reopens the catalog. Only the selected leaf leaves coordination.

use crate::{Result, WalletError, pndr_owner_runtime as runtime, pndr_owner_setup as setup};
use cec_core::Id;
use cec_wallet_catalog::{
    Account, Action, BackendReference, Catalog, Command, Dependency, DependencyRole, Receipt, Scope,
};
use cec_wallet_keys::{DerivationPath, NamAccountSeed, RootSecret};
use sha2::{Digest, Sha256};

/// Independently selected namespace-to-operating-context association. A key
/// namespace is not a native network ID. No permanent namespace is assigned here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccountContext {
    pub network: Id,
    pub configuration: Id,
    pub profile: Id,
    pub genesis: Id,
}

impl AccountContext {
    pub fn from_setup(env: &setup::SetupEnvironment<'_>) -> Self {
        let context = env.genesis.ledger().context();
        Self {
            network: context.network,
            configuration: context.config,
            profile: context.profile,
            genesis: env.genesis.ledger().genesis_hash(),
        }
    }
}

/// Trusted application selection. `opaque_id` never resolves a path or service;
/// the independently selected CreateWallet directory supplies the destination.
pub struct AccountBinding {
    pub backend: BackendReference,
    pub context: AccountContext,
}

/// One authenticated original allocation and only its terminal financial leaf.
/// No root, sibling, serialization, Debug, or raw-seed export is available.
pub struct AllocatedAccount {
    scope: Scope,
    allocation: Receipt,
    leaf: NamAccountSeed,
}

impl AllocatedAccount {
    pub fn authenticate(
        catalog: &Catalog,
        root: &RootSecret,
        scope: Scope,
        allocation: &Receipt,
        expected_path: DerivationPath,
    ) -> Result<Self> {
        authenticate(catalog, scope, allocation, expected_path)?;
        Ok(Self {
            scope,
            allocation: allocation.clone(),
            leaf: root.derive_nam_account_seed(expected_path),
        })
    }

    /// Public financial owner, suitable for authenticated fresh genesis before
    /// independent setup identity exists. This does not enroll a receiving route.
    pub fn owner(&self) -> Result<Id> {
        crate::nam_owner_from_seed(self.leaf.borrow_for_nam())
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn with_financial_leaf<T>(&self, f: impl FnOnce(&NamAccountSeed) -> T) -> T {
        f(&self.leaf)
    }

    fn account<'a>(&self, catalog: &'a Catalog) -> Result<&'a Account> {
        authenticate(catalog, self.scope, &self.allocation, self.allocation.path)
    }

    pub(crate) fn check_binding(
        &self,
        catalog: &Catalog,
        binding: &AccountBinding,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<()> {
        let row = self.account(catalog)?;
        if binding.backend.version == 0
            || binding.context != AccountContext::from_setup(env)
            || binding.backend.genesis != binding.context.genesis
            || binding.backend.configuration != binding.context.configuration
            || binding.backend.profile != binding.context.profile
            || row.backend.as_ref().is_some_and(|b| b != &binding.backend)
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }

    // Fixed field encoding, independent of mutable row labels/archive state or
    // current catalog generation. The full original command remains in Catalog.
    fn association(&self, binding: &AccountBinding, request: &setup::CreateWallet) -> Result<Id> {
        let destination = request.directory.as_os_str().as_encoded_bytes();
        if !request.directory.is_absolute()
            || destination.len() > 4096
            || request.command_id == [0; 16]
        {
            return Err(WalletError::Request);
        }
        let mut hash = Sha256::new();
        hash.update(b"CEC-W03-ACCOUNT-ASSOCIATION\0\x00\x01");
        hash.update(self.scope.wallet_id);
        hash.update(self.scope.root_ref);
        hash.update(self.allocation.command.request_id);
        let path = self.allocation.path;
        hash.update(path.version.as_u16().to_be_bytes());
        hash.update(path.network_namespace);
        hash.update(path.account_index.to_be_bytes());
        hash.update(path.purpose.as_u16().to_be_bytes());
        hash.update(binding.backend.opaque_id);
        hash.update(binding.backend.version.to_be_bytes());
        for id in [
            binding.context.network,
            binding.context.configuration,
            binding.context.profile,
            binding.context.genesis,
            self.owner()?,
        ] {
            hash.update(id);
        }
        hash.update(request.command_id);
        hash.update((destination.len() as u32).to_be_bytes());
        hash.update(destination);
        Ok(hash.finalize().into())
    }

    pub(crate) fn identity<'a>(
        &'a self,
        binding: &AccountBinding,
        request: &'a setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<setup::DerivedSetupIdentity<'a>> {
        let request_digest = setup::derived_request_digest(request, env)?;
        self.identity_with_digest(binding, request, request_digest)
    }

    pub(crate) fn initialization_identity<'a>(
        &'a self,
        binding: &AccountBinding,
        request: &'a setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
    ) -> Result<setup::DerivedSetupIdentity<'a>> {
        let request_digest = Sha256::digest(setup::protected_request_bytes_for_owner(
            request,
            env,
            self.owner()?,
        )?)
        .into();
        self.identity_with_digest(binding, request, request_digest)
    }

    pub(crate) fn identity_with_digest<'a>(
        &'a self,
        binding: &AccountBinding,
        request: &'a setup::CreateWallet,
        request_digest: Id,
    ) -> Result<setup::DerivedSetupIdentity<'a>> {
        let mut hash = Sha256::new();
        hash.update(b"CEC-W03-BOUND-SETUP\0\x00\x01");
        hash.update(self.association(binding, request)?);
        hash.update(request_digest);
        Ok(setup::DerivedSetupIdentity {
            leaf: &self.leaf,
            directory: &request.directory,
            association: hash.finalize().into(),
            request_digest,
        })
    }

    /// Declare the intended backend, bind the exact request, and enter existing
    /// setup. A partial failure preserves this association for exact reentry.
    pub fn create(
        &self,
        catalog: &mut Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        services: Option<&runtime::ServiceSettings>,
    ) -> Result<setup::SetupStatus> {
        self.check_binding(catalog, binding, env)?;
        let identity = self.identity(binding, request, env)?;
        setup::validate_derived_destination(request, env, &identity, services)?;
        self.declare_backend(catalog, binding, identity.association)?;
        let status = setup::create_derived_wallet(request, env, &identity, services)?;
        // Dependency publication is a separate recoverable step. It cannot
        // revoke or roll back completed setup if the catalog reply is uncertain.
        self.reconcile_dependencies(catalog, binding, request, env, services)?;
        Ok(status)
    }

    /// Durable stage only; no fresh provider protection challenge is implied.
    pub fn query(
        &self,
        catalog: &Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        services: Option<&runtime::ServiceSettings>,
    ) -> Result<setup::SetupStatus> {
        self.check_binding(catalog, binding, env)?;
        self.require_backend(catalog, binding)?;
        setup::query_derived_status(
            request,
            env,
            &self.identity(binding, request, env)?,
            services,
        )
    }

    pub fn protect(
        &self,
        catalog: &mut Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: runtime::ServiceSettings,
        history_trust: std::path::PathBuf,
    ) -> Result<setup::ProtectedEnrollment> {
        self.check_binding(catalog, binding, env)?;
        self.require_backend(catalog, binding)?;
        setup::protect_derived_wallet(
            request,
            env,
            &self.identity(binding, request, env)?,
            settings,
            history_trust,
        )
    }

    /// Recover the same declaration request after completed identity work. Only
    /// references returned by semantic setup checks enter this command.
    pub fn reconcile_dependencies(
        &self,
        catalog: &mut Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        services: Option<&runtime::ServiceSettings>,
    ) -> Result<()> {
        self.check_binding(catalog, binding, env)?;
        self.require_backend(catalog, binding)?;
        let identity = self.identity(binding, request, env)?;
        let actual = setup::checked_derived_material(request, env, &identity, services)?;
        let mut dependencies = Vec::new();
        for (role, ids) in [
            (DependencyRole::Delivery, actual.delivery.to_vec()),
            (DependencyRole::Contact, actual.contact.to_vec()),
            (DependencyRole::Recovery, vec![actual.recovery]),
            (DependencyRole::Provider, actual.provider),
        ] {
            for opaque_id in ids {
                dependencies.push(Dependency {
                    role,
                    opaque_id,
                    version: 1,
                });
            }
        }
        self.declare_dependencies(catalog, identity.association, dependencies)
    }

    pub(crate) fn require_backend(
        &self,
        catalog: &Catalog,
        binding: &AccountBinding,
    ) -> Result<()> {
        if self.account(catalog)?.backend.as_ref() != Some(&binding.backend) {
            return Err(WalletError::Request);
        }
        Ok(())
    }

    fn check_runtime(
        &self,
        catalog: &Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        config: &runtime::OwnerRuntimeConfig,
    ) -> Result<()> {
        self.check_binding(catalog, binding, env)?;
        self.require_backend(catalog, binding)?;
        let parse = |value: &str| -> Result<Id> {
            hex::decode(value)
                .map_err(|_| WalletError::Network)?
                .try_into()
                .map_err(|_| WalletError::Network)
        };
        let actual = AccountContext {
            network: parse(&config.expected.network_hex)?,
            configuration: parse(&config.expected.config_hex)?,
            profile: parse(&config.expected.profile_hex)?,
            genesis: parse(&config.expected.genesis_hex)?,
        };
        if actual != binding.context
            || !request.directory.starts_with(&config.owner_root)
            || config.wallet_directory != request.directory.join("wallet")
            || config.keyring_directory != request.directory.join("keyring")
            || config.restored_indexed_directory.is_some()
            || config.engine_genesis.path != env.engine_genesis
            || parse(&config.engine_genesis.sha256_hex)? != env.genesis.engine_sha256()
            || config.history_helper.path != env.history_helper
            || config.history_blocks != env.history_blocks
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }

    /// Start one immutable selected account under the existing real writer.
    /// The actor receives neither this coordinator, the catalog, nor the root.
    pub fn start(
        &self,
        catalog: &Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        config: runtime::OwnerRuntimeConfig,
    ) -> Result<runtime::OwnerRuntimeHandle> {
        self.check_runtime(catalog, binding, request, env, &config)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("W03_ALLOCATED_START stage=CHECK_RUNTIME class={_error}");
            })?;
        runtime::OwnerRuntimeHandle::start_derived(
            config,
            &self.identity(binding, request, env).inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("W03_ALLOCATED_START stage=DERIVED_IDENTITY class={_error}");
            })?,
        )
        .map_err(|_error| {
            #[cfg(test)]
            eprintln!("W03_ALLOCATED_START stage=START class={_error}");
            WalletError::RecoveryGuarded
        })
    }

    pub(crate) fn start_until(
        &self,
        catalog: &Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        config: runtime::OwnerRuntimeConfig,
        deadline: std::time::Instant,
    ) -> Result<runtime::OwnerRuntimeHandle> {
        self.check_runtime(catalog, binding, request, env, &config)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("W03_ALLOCATED_START stage=CHECK_RUNTIME class={_error}");
            })?;
        runtime::OwnerRuntimeHandle::start_derived_until(
            config,
            &self.identity(binding, request, env).inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("W03_ALLOCATED_START stage=DERIVED_IDENTITY class={_error}");
            })?,
            deadline,
        )
        .map_err(|_error| {
            #[cfg(test)]
            eprintln!("W03_ALLOCATED_START stage=START_UNTIL class={_error}");
            WalletError::RecoveryGuarded
        })
    }

    pub(crate) fn start_until_with_native_ready(
        &self,
        catalog: &Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        config: runtime::OwnerRuntimeConfig,
        deadline: std::time::Instant,
        ready: runtime::NativeReadyHook,
        response: Option<runtime::NativeResponseHook>,
    ) -> Result<runtime::OwnerRuntimeHandle> {
        self.check_runtime(catalog, binding, request, env, &config)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("W03_ALLOCATED_START stage=CHECK_RUNTIME class={_error}");
            })?;
        runtime::OwnerRuntimeHandle::start_derived_until_with_native_ready(
            config,
            &self.identity(binding, request, env).inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("W03_ALLOCATED_START stage=DERIVED_IDENTITY class={_error}");
            })?,
            deadline,
            ready,
            response,
        )
        .map_err(|_error| {
            #[cfg(test)]
            eprintln!("W03_ALLOCATED_START stage=START_NATIVE_READY class={_error}");
            WalletError::RecoveryGuarded
        })
    }

    pub(crate) fn declare_backend(
        &self,
        catalog: &mut Catalog,
        binding: &AccountBinding,
        association: Id,
    ) -> Result<()> {
        self.account(catalog)?;
        execute_followup(
            catalog,
            self.scope,
            followup_id(association, b"backend"),
            Action::DeclareBackend {
                path: self.allocation.path,
                backend: binding.backend.clone(),
            },
        )?;
        Ok(())
    }

    fn declare_dependencies(
        &self,
        catalog: &mut Catalog,
        association: Id,
        required: Vec<Dependency>,
    ) -> Result<()> {
        let row = self.account(catalog)?;
        let stage = if required.iter().any(|d| d.role == DependencyRole::Provider) {
            b"protected-dependencies".as_slice()
        } else {
            b"identity-dependencies".as_slice()
        };
        let request_id = followup_id(association, stage);
        if let Some(original) = catalog
            .lookup_request(request_id)
            .map_err(catalog_error)?
            .cloned()
        {
            let Action::DeclareDependencies { path, dependencies } = &original.command.action
            else {
                return Err(WalletError::Request);
            };
            if *path != self.allocation.path
                || required
                    .iter()
                    .any(|d| !dependencies.contains(d) || !row.dependencies.contains(d))
            {
                return Err(WalletError::Request);
            }
            // Exact original precondition, even after other metadata commands.
            catalog.execute(&original.command).map_err(catalog_error)?;
            return Ok(());
        }
        let mut dependencies = row.dependencies.clone();
        for dependency in required {
            if dependencies.iter().any(|d| {
                d.role == dependency.role
                    && d.opaque_id == dependency.opaque_id
                    && d.version != dependency.version
            }) {
                return Err(WalletError::Request);
            }
            if !dependencies.contains(&dependency) {
                dependencies.push(dependency);
            }
        }
        execute_followup(
            catalog,
            self.scope,
            request_id,
            Action::DeclareDependencies {
                path: self.allocation.path,
                dependencies,
            },
        )?;
        Ok(())
    }
}

fn authenticate<'a>(
    catalog: &'a Catalog,
    scope: Scope,
    receipt: &Receipt,
    expected: DerivationPath,
) -> Result<&'a Account> {
    if catalog.identity().map_err(catalog_error)?.scope != scope
        || receipt.command.scope != scope
        || receipt.path != expected
        || catalog
            .lookup_request(receipt.command.request_id)
            .map_err(catalog_error)?
            != Some(receipt)
    {
        return Err(WalletError::Request);
    }
    match &receipt.command.action {
        Action::Allocate {
            version, namespace, ..
        } if *version == expected.version && *namespace == expected.network_namespace => {}
        _ => return Err(WalletError::Request),
    }
    catalog
        .accounts()
        .map_err(catalog_error)?
        .iter()
        .find(|a| a.path == expected)
        .ok_or(WalletError::Request)
}

fn followup_id(association: Id, role: &[u8]) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-W03-ACCOUNT-COMMAND\0\x00\x01");
    hash.update(association);
    hash.update((role.len() as u16).to_be_bytes());
    hash.update(role);
    hash.finalize().into()
}

fn execute_followup(
    catalog: &mut Catalog,
    scope: Scope,
    request_id: Id,
    action: Action,
) -> Result<Receipt> {
    let command =
        if let Some(original) = catalog.lookup_request(request_id).map_err(catalog_error)? {
            if original.command.scope != scope || original.command.action != action {
                return Err(WalletError::Request);
            }
            original.command.clone()
        } else {
            Command {
                scope,
                request_id,
                expected_generation: catalog.identity().map_err(catalog_error)?.generation,
                action,
            }
        };
    catalog.execute(&command).map_err(catalog_error)
}

fn catalog_error(error: cec_wallet_catalog::Error) -> WalletError {
    use cec_wallet_catalog::Error;
    match error {
        Error::Uncertain | Error::Poisoned => WalletError::PersistenceUncertain,
        Error::Busy | Error::Lock => WalletError::Busy,
        Error::Permissions => WalletError::Permissions,
        Error::Io => WalletError::Io,
        Error::Limit | Error::Exhausted => WalletError::Limit,
        _ => WalletError::Request,
    }
}

#[cfg(test)]
mod tests;
