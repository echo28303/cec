//! Declared, scoped exposure response using the existing Catalog and sole actor.
//!
//! Preparation allocates/setup protects a receiving account; it cannot approve
//! money. Root custody remains the trusted development caller's responsibility.
//! No sweeping, authority revocation, imported-Catalog promotion or new journal.

use crate::{
    Result, WalletError, pndr_api as api, pndr_owner_runtime as runtime, pndr_owner_setup as setup,
    runtime_client::{self, RetainedCommand, RuntimeClient},
    wallet_accounts::{AccountBinding, AccountContext, AllocatedAccount},
    wallet_recovery_package::CheckedSavedRecovery,
};
use cec_core::Id;
use cec_wallet_catalog::{Action, Catalog, Command, Receipt, Scope, StorageKey};
use cec_wallet_keys::{DerivationPath, DerivationVersion, RootSecret};
use ed25519_dalek::{Signer, Verifier};
use rand_core::RngCore;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Exposure {
    ViewingMaterial,
    FinancialLeaf,
    FinancialRoot,
    UnknownWider,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
    DistinctReceivingAccount,
    NewProtectedRootAccount,
    IndependentRoot,
}
#[derive(Clone, PartialEq, Eq)]
pub struct NamespaceCoverage {
    pub namespace: Id,
    /// None explicitly means no authenticated operating context yet.
    pub context: Option<AccountContext>,
    pub assessed: bool,
}
#[derive(Clone, PartialEq, Eq)]
pub enum Obligation {
    UnselectedOrdinaryFunds,
    ReservedOrUncertainOperation,
    OldReceivingInformation,
    CopiedViewingMaterial,
    IndependentRecoveryOrServiceFactors,
    Staking,
    SwapsOrEscrows,
    ValidatorSigningHistory,
    UnknownLaterAccounts,
    UnassessedNamespace,
}
/// Original Catalog allocation joined to an independently expected owner.
pub struct SourceAccount {
    scope: Scope,
    allocation: Receipt,
    owner: Id,
}
impl SourceAccount {
    pub fn authenticate(
        catalog: &Catalog,
        root: &RootSecret,
        scope: Scope,
        allocation: &Receipt,
        expected_owner: Id,
    ) -> Result<Self> {
        let selected =
            AllocatedAccount::authenticate(catalog, root, scope, allocation, allocation.path)?;
        require(selected.owner()? == expected_owner)?;
        Ok(Self {
            scope,
            allocation: allocation.clone(),
            owner: expected_owner,
        })
    }
    pub fn scope(&self) -> Scope {
        self.scope
    }
    pub fn path(&self) -> DerivationPath {
        self.allocation.path
    }
    pub fn owner(&self) -> Id {
        self.owner
    }
    /// A package-only import authenticates captured identity, never a writable
    /// allocator or current financial authority. The restored actor retains its
    /// ordinary native/private readiness checks independently.
    pub fn from_selected_recovery(
        package: &crate::wallet_recovery_package::ValidatedRecoveryPackage,
        selected: &crate::wallet_recovery_package::SelectedRecoveryAccount,
        expected_owner: Id,
        context: AccountContext,
    ) -> Result<Self> {
        let source =
            Self::from_recovery_summary(package, selected.summary(), expected_owner, context)?;
        require(&source.allocation == selected.allocation())?;
        Ok(source)
    }
    pub fn from_restored(
        package: &crate::wallet_recovery_package::ValidatedRecoveryPackage,
        restored: &crate::wallet_recovery_package::RestoredAccount,
        expected_owner: Id,
        context: AccountContext,
    ) -> Result<Self> {
        Self::from_recovery_summary(package, restored.summary(), expected_owner, context)
    }
    pub fn from_imported_snapshot(
        snapshot: &cec_wallet_catalog::ImportedSnapshot,
        root: &RootSecret,
        allocation: &Receipt,
        expected_owner: Id,
    ) -> Result<Self> {
        let scope = snapshot.identity().map_err(catalog_error)?.scope;
        require(
            snapshot.allocation_receipt(allocation.path) == Some(allocation)
                && allocation.command.scope == scope
                && snapshot
                    .accounts()
                    .iter()
                    .any(|a| a.path == allocation.path)
                && crate::nam_owner_from_seed(
                    root.derive_nam_account_seed(allocation.path)
                        .borrow_for_nam(),
                )? == expected_owner,
        )?;
        Ok(Self {
            scope,
            allocation: allocation.clone(),
            owner: expected_owner,
        })
    }
    fn from_recovery_summary(
        package: &crate::wallet_recovery_package::ValidatedRecoveryPackage,
        summary: &crate::wallet_recovery_package::FactorSummary,
        expected_owner: Id,
        context: AccountContext,
    ) -> Result<Self> {
        require(
            summary.owner == expected_owner
                && summary.native_context == context_ids(context)
                && package.summary().accounts.contains(summary),
        )?;
        let snapshot = package.catalog();
        let allocation = snapshot
            .allocation_receipt(summary.path)
            .ok_or(WalletError::Request)?
            .clone();
        let scope = snapshot.identity().map_err(catalog_error)?.scope;
        require(
            allocation.command.scope == scope
                && snapshot.accounts().iter().any(|a| a.path == summary.path),
        )?;
        Ok(Self {
            scope,
            allocation,
            owner: expected_owner,
        })
    }
    pub fn verify_contact(
        &self,
        signed: &[u8],
        contact_root: Id,
        context: &cec_crypto::pndr_nd1::Context,
        now: u64,
    ) -> Result<VerifiedSource> {
        let policy = crate::pndr_send_contact::CheckedReceivingPolicy::verify(
            signed,
            contact_root,
            context,
            now,
        )?;
        require(policy.destination() == self.owner)?;
        Ok(VerifiedSource {
            owner: self.owner,
            context: [
                context.network(),
                context.config(),
                context.profile(),
                context.genesis(),
            ],
            bundle: policy.bundle_id(),
            policy: policy.policy_commitment(),
            generation: policy.generation(),
            until: policy.valid_until(),
        })
    }
}
pub struct VerifiedSource {
    owner: Id,
    context: [Id; 4],
    bundle: Id,
    policy: Id,
    generation: u64,
    until: u64,
}
/// A trusted caller's declaration, never a claim to discover stolen material.
pub struct Assessment {
    source: SourceAccount,
    exposure: Exposure,
    assessor: String,
    protected_parent: bool,
    namespaces: Vec<NamespaceCoverage>,
    obligations: Vec<Obligation>,
}
impl Assessment {
    pub fn declare(
        source: SourceAccount,
        exposure: Exposure,
        assessor: String,
        protected_parent: bool,
        namespaces: Vec<NamespaceCoverage>,
        mut obligations: Vec<Obligation>,
    ) -> Result<Self> {
        require(
            !assessor.is_empty()
                && assessor.len() <= 256
                && !assessor.chars().any(char::is_control)
                && !namespaces.is_empty()
                && namespaces.len() <= 256
                && namespaces
                    .iter()
                    .any(|n| n.namespace == source.path().network_namespace)
                && namespaces
                    .iter()
                    .map(|n| n.namespace)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == namespaces.len(),
        )?;
        // Missing discovery never becomes an empty-inventory claim.
        if namespaces
            .iter()
            .any(|n| !n.assessed || n.context.is_none())
            && !obligations.contains(&Obligation::UnassessedNamespace)
        {
            obligations.push(Obligation::UnassessedNamespace);
        }
        for item in [
            Obligation::OldReceivingInformation,
            Obligation::UnknownLaterAccounts,
            Obligation::IndependentRecoveryOrServiceFactors,
        ] {
            if !obligations.contains(&item) {
                obligations.push(item);
            }
        }
        if exposure == Exposure::ViewingMaterial
            && !obligations.contains(&Obligation::CopiedViewingMaterial)
        {
            obligations.push(Obligation::CopiedViewingMaterial);
        }
        Ok(Self {
            source,
            exposure,
            assessor,
            protected_parent,
            namespaces,
            obligations,
        })
    }
    pub fn requirement(&self) -> Requirement {
        match self.exposure {
            Exposure::ViewingMaterial => Requirement::DistinctReceivingAccount,
            Exposure::FinancialLeaf if self.protected_parent => {
                Requirement::NewProtectedRootAccount
            }
            _ => Requirement::IndependentRoot,
        }
    }
    pub fn source(&self) -> &SourceAccount {
        &self.source
    }
    pub fn namespaces(&self) -> &[NamespaceCoverage] {
        &self.namespaces
    }
    pub fn obligations(&self) -> &[Obligation] {
        &self.obligations
    }
    fn association(&self) -> Result<Id> {
        let mut h = Sha256::new();
        h.update(b"CEC-W03-S08-ASSESSMENT\0\x01");
        h.update(self.source.scope.wallet_id);
        h.update(self.source.scope.root_ref);
        h.update(serde_json::to_vec(&self.source.allocation).map_err(|_| WalletError::Request)?);
        h.update(self.source.owner);
        h.update([self.exposure as u8, self.protected_parent as u8]);
        h.update((self.assessor.len() as u64).to_be_bytes());
        h.update(self.assessor.as_bytes());
        for n in &self.namespaces {
            h.update(n.namespace);
            h.update([n.assessed as u8, n.context.is_some() as u8]);
            if let Some(c) = n.context {
                for id in context_ids(c) {
                    h.update(id);
                }
            }
        }
        for o in &self.obligations {
            h.update([o.clone() as u8]);
        }
        Ok(h.finalize().into())
    }
    // Stable initial declaration identity: native context is deliberately absent
    // until genesis exists. Full context/coverage is bound by payment approval.
    fn preparation_association(&self) -> Result<Id> {
        let mut h = Sha256::new();
        h.update(b"CEC-W03-S08-PREPARATION-SOURCE\0\x01");
        h.update(serde_json::to_vec(&self.source.allocation).map_err(|_| WalletError::Request)?);
        h.update(self.source.owner);
        h.update([self.exposure as u8, self.protected_parent as u8]);
        h.update((self.assessor.len() as u64).to_be_bytes());
        h.update(self.assessor.as_bytes());
        for n in &self.namespaces {
            h.update(n.namespace);
        }
        Ok(h.finalize().into())
    }
    fn require_context(&self, context: AccountContext) -> Result<()> {
        require(self.namespaces.iter().any(|n| {
            n.namespace == self.source.path().network_namespace
                && n.assessed
                && n.context == Some(context)
        }))
    }
}

pub struct IndependentRequest {
    pub catalog_directory: PathBuf,
    pub namespace: Id,
    pub request_id: Id,
    pub label: String,
}
/// Newly allocated identity, not yet a protected receiving destination.
pub struct IndependentPreparation {
    catalog: Catalog,
    prepared: PreparedReplacement,
}
impl IndependentPreparation {
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }
    pub fn catalog_mut(&mut self) -> &mut Catalog {
        &mut self.catalog
    }
    pub fn account(&self) -> &AllocatedAccount {
        &self.prepared.account
    }
    pub fn scope(&self) -> Scope {
        self.prepared.scope
    }
    pub fn allocation(&self) -> &Receipt {
        &self.prepared.allocation
    }
    pub fn into_parts(self) -> (Catalog, PreparedReplacement) {
        (self.catalog, self.prepared)
    }
}
/// Generate independence here, rather than accepting a renamed old root.
/// `persist` is the trusted owner-private custody adapter, not a raw-root UI.
/// Its bytes are root || independent storage key || wallet ID || root ref || namespace.
/// Save them durably with create-new semantics; a failed preparation is retained
/// for diagnosis, never silently regenerated/reset. No financial API is called.
pub fn prepare_independent(
    assessment: &Assessment,
    request: IndependentRequest,
    persist: impl FnOnce(&[u8; 160]) -> Result<()>,
) -> Result<IndependentPreparation> {
    require(
        request.catalog_directory.is_absolute()
            && !request.catalog_directory.exists()
            && request.request_id != [0; 32]
            && assessment
                .namespaces
                .iter()
                .any(|n| n.namespace == request.namespace),
    )?;
    let mut input = Zeroizing::new([0; 160]);
    rand_core::OsRng
        .try_fill_bytes(&mut input[..128])
        .map_err(|_| WalletError::Crypto)?;
    input[128..].copy_from_slice(&request.namespace);
    let scope = Scope {
        wallet_id: input[64..96].try_into().unwrap(),
        root_ref: input[96..128].try_into().unwrap(),
    };
    require(
        scope.wallet_id != assessment.source.scope.wallet_id
            && scope.root_ref != assessment.source.scope.root_ref,
    )?;
    let root = RootSecret::from_bytes(input[..32].try_into().unwrap());
    let key = StorageKey::from_bytes(input[32..64].try_into().unwrap());
    persist(&input)?;
    let mut catalog =
        Catalog::create_new(&request.catalog_directory, key, scope).map_err(catalog_error)?;
    let command = Command {
        scope,
        request_id: request.request_id,
        expected_generation: 0,
        action: Action::Allocate {
            version: DerivationVersion::DevV1,
            namespace: request.namespace,
            label: request.label,
        },
    };
    let allocation = catalog.execute(&command).map_err(catalog_error)?;
    let owner =
        AllocatedAccount::authenticate(&catalog, &root, scope, &allocation, allocation.path)?
            .owner()?;
    let record = PreparationRecord {
        schema: "cec-wallet-replacement-preparation-v1".into(),
        source: assessment.preparation_association()?,
        scope,
        allocation: allocation.clone(),
        owner,
    };
    let body = serde_json::to_vec(&record).map_err(|_| WalletError::Request)?;
    let signer = preparation_signer(&root);
    let sealed = SignedPreparation {
        record,
        signature: hex::encode(signer.sign(&body).to_bytes()),
    };
    let provenance = request
        .catalog_directory
        .join("replacement-preparation.json");
    setup::write_new(
        &provenance,
        &serde_json::to_vec(&sealed).map_err(|_| WalletError::Request)?,
    )?;
    let prepared = PreparedReplacement::authenticate_existing(
        assessment,
        &catalog,
        &root,
        scope,
        &allocation,
        owner,
        &provenance,
    )?;
    Ok(IndependentPreparation { catalog, prepared })
}

/// Immutable authenticated association; no root, mutable DTO, or secret getters.
pub struct PreparedReplacement {
    assessment: Id,
    source_owner: Id,
    scope: Scope,
    allocation: Receipt,
    account: AllocatedAccount,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparationRecord {
    schema: String,
    source: Id,
    scope: Scope,
    allocation: Receipt,
    owner: Id,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPreparation {
    record: PreparationRecord,
    signature: String,
}
fn preparation_signer(root: &RootSecret) -> ed25519_dalek::SigningKey {
    // Domain-separated private assertion key; never a financial/contact key.
    let mut h = Sha256::new();
    h.update(b"CEC-W03-S08-PREPARATION-SIGNER\0\x01");
    h.update(root_tag(root));
    let key = Zeroizing::new(<Id>::from(h.finalize()));
    ed25519_dalek::SigningKey::from_bytes(&key)
}
impl PreparedReplacement {
    /// Revalidate retained identity after reopening private custody. This is not
    /// fresh-entropy provenance: only `prepare_independent` creates that evidence.
    /// The expected scope/allocation/owner must be retained independently of input.
    pub fn authenticate_existing(
        assessment: &Assessment,
        catalog: &Catalog,
        root: &RootSecret,
        scope: Scope,
        allocation: &Receipt,
        expected_owner: Id,
        provenance_path: &Path,
    ) -> Result<Self> {
        let sealed: SignedPreparation =
            serde_json::from_slice(&setup::read(provenance_path, 65536)?)
                .map_err(|_| WalletError::Request)?;
        let body = serde_json::to_vec(&sealed.record).map_err(|_| WalletError::Request)?;
        let signature: [u8; 64] = hex::decode(&sealed.signature)
            .map_err(|_| WalletError::Request)?
            .try_into()
            .map_err(|_| WalletError::Request)?;
        preparation_signer(root)
            .verifying_key()
            .verify(&body, &ed25519_dalek::Signature::from_bytes(&signature))
            .map_err(|_| WalletError::Request)?;
        require(
            sealed.record.schema == "cec-wallet-replacement-preparation-v1"
                && sealed.record.source == assessment.preparation_association()?
                && sealed.record.scope == scope
                && sealed.record.allocation == *allocation
                && sealed.record.owner == expected_owner,
        )?;
        Self::authenticate_association(assessment, catalog, root, scope, allocation, expected_owner)
    }
    fn authenticate_association(
        assessment: &Assessment,
        catalog: &Catalog,
        root: &RootSecret,
        scope: Scope,
        allocation: &Receipt,
        expected_owner: Id,
    ) -> Result<Self> {
        let account =
            AllocatedAccount::authenticate(catalog, root, scope, allocation, allocation.path)?;
        require(account.owner()? == expected_owner && expected_owner != assessment.source.owner)?;
        let source_path_owner = crate::nam_owner_from_seed(
            root.derive_nam_account_seed(assessment.source.path())
                .borrow_for_nam(),
        )?;
        if source_path_owner == assessment.source.owner {
            require(
                assessment.requirement() != Requirement::IndependentRoot
                    && assessment.protected_parent
                    && scope == assessment.source.scope
                    && allocation.path != assessment.source.path(),
            )?;
        } else {
            require(
                scope.wallet_id != assessment.source.scope.wallet_id
                    && scope.root_ref != assessment.source.scope.root_ref,
            )?;
        }
        require(
            assessment
                .namespaces
                .iter()
                .any(|n| n.namespace == allocation.path.network_namespace),
        )?;
        Ok(Self {
            assessment: assessment.association()?,
            source_owner: assessment.source.owner,
            scope,
            allocation: allocation.clone(),
            account,
        })
    }
    pub fn account(&self) -> &AllocatedAccount {
        &self.account
    }
    pub fn scope(&self) -> Scope {
        self.scope
    }
    pub fn allocation(&self) -> &Receipt {
        &self.allocation
    }
    pub fn create(
        &self,
        catalog: &mut Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        services: Option<&runtime::ServiceSettings>,
    ) -> Result<setup::SetupStatus> {
        self.account
            .create(catalog, binding, request, env, services)
    }
    pub fn query(
        &self,
        catalog: &Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        services: Option<&runtime::ServiceSettings>,
    ) -> Result<setup::SetupStatus> {
        self.account.query(catalog, binding, request, env, services)
    }
    pub fn protect(
        &self,
        catalog: &mut Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: runtime::ServiceSettings,
        history: PathBuf,
    ) -> Result<setup::ProtectedEnrollment> {
        self.account
            .protect(catalog, binding, request, env, settings, history)
    }
    pub fn ready(
        &self,
        catalog: &Catalog,
        binding: &AccountBinding,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        services: Option<&runtime::ServiceSettings>,
        saved: &CheckedSavedRecovery,
    ) -> Result<ReadyReplacement> {
        let status = self.query(catalog, binding, request, env, services)?;
        require(status.state == setup::SetupState::ReadyToReceive)?;
        let identity = catalog.identity().map_err(catalog_error)?;
        let summary = saved.package().summary();
        require(summary.catalog == identity && summary.known_uncovered.is_empty())?;
        let expected = self.account.identity(binding, request, env)?;
        let factor = summary
            .accounts
            .iter()
            .find(|f| f.path == self.allocation.path)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            factor.owner == self.account.owner()?
                && factor.native_context == context_ids(binding.context)
                && factor.association == expected.association,
        )?;
        let row = catalog
            .accounts()
            .map_err(catalog_error)?
            .iter()
            .find(|r| r.path == self.allocation.path)
            .ok_or(WalletError::Request)?;
        require(row.dependencies.iter().all(|d| {
            factor.included_material.contains(d) || factor.excluded_audit_dependencies.contains(d)
        }))?;
        Ok(ReadyReplacement {
            assessment: self.assessment,
            source_owner: self.source_owner,
            scope: self.scope,
            path: self.allocation.path,
            allocation_request: self.allocation.command.request_id,
            owner: self.account.owner()?,
            context: binding.context,
        })
    }
}

/// A live Catalog is required by type: imported snapshots cannot enter here.
pub fn prepare_same_root(
    assessment: &Assessment,
    catalog: &mut Catalog,
    root: &RootSecret,
    command: &Command,
) -> Result<PreparedReplacement> {
    require(
        assessment.protected_parent
            && assessment.requirement() != Requirement::IndependentRoot
            && command.scope == assessment.source.scope
            && command.request_id != assessment.source.allocation.command.request_id,
    )?;
    let Action::Allocate { namespace, .. } = &command.action else {
        return Err(WalletError::Request);
    };
    require(*namespace == assessment.source.path().network_namespace)?;
    // Authenticate the actual retained parent before allocating anything.
    require(
        AllocatedAccount::authenticate(
            catalog,
            root,
            assessment.source.scope,
            &assessment.source.allocation,
            assessment.source.path(),
        )?
        .owner()?
            == assessment.source.owner,
    )?;
    let allocation = catalog.execute(command).map_err(catalog_error)?;
    let owner =
        AllocatedAccount::authenticate(catalog, root, command.scope, &allocation, allocation.path)?
            .owner()?;
    PreparedReplacement::authenticate_association(
        assessment,
        catalog,
        root,
        command.scope,
        &allocation,
        owner,
    )
}

pub struct ReadyReplacement {
    assessment: Id,
    source_owner: Id,
    scope: Scope,
    path: DerivationPath,
    allocation_request: Id,
    owner: Id,
    context: AccountContext,
}
impl ReadyReplacement {
    pub fn owner(&self) -> Id {
        self.owner
    }
    pub fn scope(&self) -> Scope {
        self.scope
    }
    pub fn path(&self) -> DerivationPath {
        self.path
    }
    pub fn verify_contact(
        &self,
        signed: &[u8],
        contact_root: Id,
        context: &cec_crypto::pndr_nd1::Context,
        now: u64,
    ) -> Result<VerifiedDestination> {
        require(
            [
                context.network(),
                context.config(),
                context.profile(),
                context.genesis(),
            ] == context_ids(self.context),
        )?;
        let policy = crate::pndr_send_contact::CheckedReceivingPolicy::verify(
            signed,
            contact_root,
            context,
            now,
        )?;
        require(policy.destination() == self.owner)?;
        Ok(VerifiedDestination {
            assessment: self.assessment,
            source_owner: self.source_owner,
            owner: self.owner,
            context: self.context,
            namespace: self.path.network_namespace,
            destination_binding: destination_binding(
                self.scope,
                self.path,
                self.allocation_request,
                self.owner,
            ),
            root: policy.root(),
            bundle: policy.bundle_id(),
            policy: policy.policy_commitment(),
            generation: policy.generation(),
            until: policy.valid_until(),
        })
    }
}
pub struct VerifiedDestination {
    assessment: Id,
    source_owner: Id,
    owner: Id,
    context: AccountContext,
    namespace: Id,
    destination_binding: Id,
    root: Id,
    bundle: Id,
    policy: Id,
    generation: u64,
    until: u64,
}
impl VerifiedDestination {
    /// Independent explicit approval is the whole quote, including memo,
    /// policies/generations, expiry, service allowance and ordered exact legs.
    pub fn approve(
        &self,
        assessment: &Assessment,
        source: &VerifiedSource,
        quote: api::Quote,
        explicitly_approved: &api::Quote,
    ) -> Result<ApprovedPayment> {
        require(
            self.assessment == assessment.association()?
                && self.source_owner == assessment.source.owner,
        )?;
        assessment.require_context(self.context)?;
        require(assessment.namespaces.iter().any(|n| {
            n.namespace == self.namespace && n.assessed && n.context == Some(self.context)
        }))?;
        require(
            source.owner == self.source_owner
                && source.context == context_ids(self.context)
                && quote.sender_bundle_id_hex == hex::encode(source.bundle)
                && quote.sender_policy_commitment_hex == hex::encode(source.policy)
                && quote.sender_bundle_generation == source.generation
                && quote.valid_until <= source.until
                && quote == *explicitly_approved
                && quote.valid()
                && [
                    quote.network_hex.clone(),
                    quote.config_hex.clone(),
                    quote.profile_hex.clone(),
                    quote.genesis_hex.clone(),
                ] == context_ids(self.context).map(hex::encode)
                && quote.valid_until <= self.until
                && quote.legs.iter().all(|l| {
                    l.payment.root_hex == hex::encode(self.root)
                        && l.bundle_id_hex == hex::encode(self.bundle)
                        && l.policy_commitment_hex == hex::encode(self.policy)
                        && l.bundle_generation == self.generation
                }),
        )?;
        let mut binding = Sha256::new();
        binding.update(b"CEC-W03-S08-APPROVED-ASSOCIATION\0\x01");
        binding.update(self.assessment);
        binding.update(self.source_owner);
        binding.update(self.destination_binding);
        binding.update(serde_json::to_vec(&quote).map_err(|_| WalletError::Request)?);
        Ok(ApprovedPayment {
            quote,
            assessment: self.assessment,
            owner: self.owner,
            source_owner: self.source_owner,
            binding: binding.finalize().into(),
        })
    }
}
pub struct ApprovedPayment {
    quote: api::Quote,
    assessment: Id,
    owner: Id,
    source_owner: Id,
    binding: Id,
}
impl ApprovedPayment {
    pub fn retain(
        &self,
        client: &RuntimeClient,
        command_id: String,
    ) -> runtime_client::Result<RetainedReplacementPayment> {
        let original = client.retain_contact_confirmation(command_id, self.quote.clone())?;
        self.retain_binding(client, &original, true)?;
        Ok(RetainedReplacementPayment {
            original,
            quote: self.quote.clone(),
            assessment: self.assessment,
            owner: self.owner,
            source_owner: self.source_owner,
        })
    }
    /// Loading retained DATA neither reapproves terms nor dispatches anything.
    pub fn load(
        &self,
        client: &RuntimeClient,
        local_request_id: &str,
    ) -> runtime_client::Result<RetainedReplacementPayment> {
        let original = client.load(local_request_id)?;
        // retain checks exact original bytes and binding; it cannot overwrite an
        // existing association. No delivery occurs here.
        let exact =
            client.retain_contact_confirmation(local_request_id.into(), self.quote.clone())?;
        if original.request_sha256_hex() != exact.request_sha256_hex() {
            return Err(runtime_client::ClientError::Context);
        }
        self.retain_binding(client, &original, false)?;
        Ok(RetainedReplacementPayment {
            original,
            quote: self.quote.clone(),
            assessment: self.assessment,
            owner: self.owner,
            source_owner: self.source_owner,
        })
    }
    fn retain_binding(
        &self,
        client: &RuntimeClient,
        original: &RetainedCommand,
        create: bool,
    ) -> runtime_client::Result<()> {
        let path = client
            .request_file(original)?
            .with_extension("replacement.json");
        let expected=serde_json::to_vec(&serde_json::json!({"schema":"cec-wallet-replacement-command-association-v1",
            "association":hex::encode(self.binding),"assessment":hex::encode(self.assessment),
            "destination_owner":hex::encode(self.owner),"local_request_id":original.local_request_id(),
            "request_sha256":original.request_sha256_hex()})).map_err(|_|runtime_client::ClientError::Invalid)?;
        if !path.exists() && create {
            if client.receipt_file(original)?.exists() {
                return Err(runtime_client::ClientError::Context);
            }
            setup::write_new(&path, &expected).map_err(|_| runtime_client::ClientError::Io)?;
        }
        let actual = runtime_client::read_private_file(&path, 4096)?;
        if actual != expected {
            return Err(runtime_client::ClientError::Context);
        }
        Ok(())
    }
}
/// Cannot be fabricated from a candidate ID or a public response DTO.
pub struct OriginalPaymentIdentity {
    assessment: Id,
    source_owner: Id,
    request_sha256: Id,
    transaction: Id,
    candidate_sha256: Id,
}
impl OriginalPaymentIdentity {
    pub fn transaction(&self) -> Id {
        self.transaction
    }
}
fn request_digest(retained: &RetainedCommand) -> Result<Id> {
    hex::decode(retained.request_sha256_hex())
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)
}
pub struct RetainedReplacementPayment {
    original: RetainedCommand,
    quote: api::Quote,
    assessment: Id,
    owner: Id,
    source_owner: Id,
}
impl RetainedReplacementPayment {
    pub fn original(&self) -> &RetainedCommand {
        &self.original
    }
    pub fn into_original(self) -> RetainedCommand {
        self.original
    }
    pub fn approved_quote(&self) -> &api::Quote {
        &self.quote
    }
    pub fn destination_owner(&self) -> Id {
        self.owner
    }
    pub fn assessment_id(&self) -> Id {
        self.assessment
    }
    /// Sealed original candidate identity from the real source's encrypted
    /// operation and outbox, not a transaction ID supplied by a caller.
    pub fn authenticate_original(
        &self,
        source: &mut crate::CurrentWallet,
    ) -> Result<OriginalPaymentIdentity> {
        self.authenticate_original_parts(&mut source.wallet)
    }
    pub(crate) fn authenticate_original_parts(
        &self,
        source: &mut crate::wallet_v2::WalletV2,
    ) -> Result<OriginalPaymentIdentity> {
        require(source.nam_owner()?.bytes() == self.source_owner)?;
        let command: [u8; 16] = hex::decode(self.original.local_request_id())
            .map_err(|_| WalletError::Request)?
            .try_into()
            .map_err(|_| WalletError::Request)?;
        let operation = source
            .store
            .pndr_workflow_operation(&command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        require(operation.payment_quote()? == &self.quote && !operation.reserve_only())?;
        let outbox = source
            .store
            .pndr_outbox(&operation.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        Ok(OriginalPaymentIdentity {
            assessment: self.assessment,
            source_owner: self.source_owner,
            request_sha256: request_digest(&self.original)?,
            transaction: outbox.tx,
            candidate_sha256: Sha256::digest(&outbox.bytes).into(),
        })
    }
    /// Exact chosen authenticated recipient receipt and eligibility, not a
    /// whole-wallet inventory or a claim all source responsibilities moved.
    pub fn verify_received_scope(
        &self,
        ready: &ReadyReplacement,
        current: &mut crate::CurrentWallet,
        original: &OriginalPaymentIdentity,
        crypto: &cec_crypto::NativeCrypto,
    ) -> Result<VerifiedReceiptScope> {
        self.verify_received_parts(
            ready,
            &mut current.wallet,
            &mut current.view,
            original,
            crypto,
        )
    }
    pub(crate) fn verify_received_parts(
        &self,
        ready: &ReadyReplacement,
        wallet: &mut crate::wallet_v2::WalletV2,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        original: &OriginalPaymentIdentity,
        crypto: &cec_crypto::NativeCrypto,
    ) -> Result<VerifiedReceiptScope> {
        require(
            ready.assessment == self.assessment
                && ready.owner == self.owner
                && wallet.nam_owner()?.bytes() == self.owner,
        )?;
        require(
            original.assessment == self.assessment
                && original.source_owner == self.source_owner
                && original.request_sha256 == request_digest(&self.original)?,
        )?;
        let tx = original.transaction;
        let c = view.context();
        require(
            [c.network, c.config, c.profile, view.genesis_hash()] == context_ids(ready.context),
        )?;
        let intake = wallet.received_spendability(view, crypto, tx)?;
        require(
            intake.included
                && intake.owned_output_count > 0
                && intake.owned_output_count == intake.witness_verified_output_count,
        )?;
        let (included_height, index) = view
            .applied(&tx)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::History)?;
        let position = wallet
            .store
            .payment_position(&tx)?
            .ok_or(WalletError::NotSynchronized)?;
        let row = view
            .payment(position.global_index)
            .map_err(|_| WalletError::History)?;
        require(
            row.tx == tx
                && row.height == included_height
                && row.index == index
                && <Id>::from(Sha256::digest(&row.payment)) == original.candidate_sha256,
        )?;
        let payment = crate::wallet_v2::native_verifier(view.network_descriptor())?
            .verify(&row.payment)
            .map_err(|_| WalletError::Crypto)?;
        require(
            payment.identity() == tx
                && payment.body().fee == self.quote.fee
                && matches!(payment.body().kind, cec_nam::operation::Kind::Transfer),
        )?;
        let mut amounts = std::collections::BTreeMap::<Id, u128>::new();
        for (i, commitment) in payment.body().outputs.iter().enumerate() {
            let p = row
                .first_position
                .checked_add(i as u64)
                .ok_or(WalletError::Arithmetic)?;
            let Some(nf) = wallet.store.pndr_imported_nullifier_at_position(p)? else {
                continue;
            };
            let (note, witness) = wallet.pndr_nam_eligible_data(view, nf)?;
            drop(witness);
            let opening = note.opening()?;
            require(
                note.origin == tx
                    && note.output_index == i as u16
                    && note.position == p
                    && note.commitment == commitment.bytes()
                    && opening.owner.bytes() == self.owner,
            )?;
            let amount = amounts.entry(opening.asset).or_default();
            *amount = amount
                .checked_add(u128::from(opening.amount))
                .ok_or(WalletError::Arithmetic)?;
        }
        let mut expected = std::collections::BTreeMap::<Id, u128>::new();
        for leg in &self.quote.legs {
            let asset: Id = hex::decode(&leg.payment.asset_hex)
                .map_err(|_| WalletError::Request)?
                .try_into()
                .map_err(|_| WalletError::Request)?;
            let amount = expected.entry(asset).or_default();
            *amount = amount
                .checked_add(u128::from(leg.payment.amount))
                .ok_or(WalletError::Arithmetic)?;
        }
        require(amounts == expected)?;
        wallet.store.check_joint_selection(view.selection_hash())?;
        Ok(VerifiedReceiptScope {
            assessment: self.assessment,
            original_request_sha256: original.request_sha256,
            scope: ready.scope,
            path: ready.path,
            owner: self.owner,
            context: ready.context,
            transaction: tx,
            inclusion_height: included_height,
            cut: AuthenticatedCut {
                height: view.height(),
                state_hash: view.state_hash(),
                native_block: view
                    .authenticated_native_cursor()
                    .map_err(|_| WalletError::History)?
                    .0,
            },
            amounts: amounts
                .into_iter()
                .map(|(asset, amount)| VerifiedAmount { asset, amount })
                .collect(),
            fee: self.quote.fee,
        })
    }
    pub fn deliver_or_query(
        &self,
        client: &RuntimeClient,
    ) -> runtime_client::Result<crate::runtime_ipc::RuntimeResponse> {
        client.deliver_or_query_contact_payment(&self.original)
    }
    pub fn query_original(
        &self,
        client: &RuntimeClient,
    ) -> runtime_client::Result<crate::runtime_ipc::RuntimeResponse> {
        client.query_original(&self.original)
    }
    pub fn continue_original(
        &self,
        client: &RuntimeClient,
    ) -> runtime_client::Result<crate::runtime_ipc::RuntimeResponse> {
        let observed = self.query_original(client)?;
        self.continue_original_after(client, &observed)
    }
    /// Cached exact original DATA can identify the accepted operation. Continue
    /// still independently reacquires live monetary authority in the actor.
    pub fn continue_original_after(
        &self,
        client: &RuntimeClient,
        observed: &crate::runtime_ipc::RuntimeResponse,
    ) -> runtime_client::Result<crate::runtime_ipc::RuntimeResponse> {
        let command = api::Command::Confirm {
            command_id: self.original.local_request_id().into(),
            quote: self.quote.clone(),
        };
        let valid = observed.status == crate::runtime_ipc::ResponseStatus::Observed
            && observed.error_code.is_none()
            && observed.contact_payment.as_ref().is_some_and(|response| {
                response.valid_for(&command)
                    && matches!(response,api::Response::Operation {operation}
                    if operation.initial_protection == api::InitialProtection::Established
                    && operation.financial == api::FinancialState::OutcomeUncertain
                    && matches!(operation.freshness,api::Freshness::Cached|api::Freshness::Current))
            });
        if !valid {
            return Err(runtime_client::ClientError::Context);
        }
        client.continue_original_contact_payment(&self.original)
    }
}

/// Display projection only. The existing dimensions remain distinct. A receipt
/// summary never closes unresolved root/wallet responsibilities.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    AssessmentRequired,
    PreparingReplacement,
    ReadyForExactApproval,
    OriginalPendingOrUncertain,
    ReceiptVerificationPending,
    SelectedOrdinaryScopeVerified,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InventoryArea {
    AccountsAndNamespaces,
    OrdinaryFunds,
    OriginalOperations,
    ReceivingInformation,
    ViewingAndGrants,
    ServicesAndRecovery,
    Staking,
    SwapsAndEscrows,
    ValidatorOperations,
}
#[derive(Clone, PartialEq, Eq)]
pub enum InventoryProvenance {
    Unavailable,
    CallerDeclaration { assessor: String },
}
#[derive(Clone, PartialEq, Eq)]
pub struct DeclaredAmount {
    pub asset: Id,
    pub amount: u128,
}
#[derive(Clone, PartialEq, Eq)]
pub struct InventoryEntry {
    pub area: InventoryArea,
    pub provenance: InventoryProvenance,
    pub known_amounts: Vec<DeclaredAmount>,
    pub description: String,
    /// Partial observer/catalog coverage never proves an empty category.
    pub coverage_complete: bool,
}
pub struct AuthenticatedCut {
    pub height: u64,
    pub state_hash: Id,
    pub native_block: Id,
}
pub struct VerifiedAmount {
    asset: Id,
    amount: u128,
}
impl VerifiedAmount {
    pub fn asset(&self) -> Id {
        self.asset
    }
    pub fn amount(&self) -> u128 {
        self.amount
    }
}
/// Only the actual chosen authenticated intake can construct this value.
pub struct VerifiedReceiptScope {
    assessment: Id,
    original_request_sha256: Id,
    scope: Scope,
    path: DerivationPath,
    owner: Id,
    context: AccountContext,
    transaction: Id,
    inclusion_height: u64,
    cut: AuthenticatedCut,
    amounts: Vec<VerifiedAmount>,
    fee: u64,
}
impl VerifiedReceiptScope {
    pub fn scope(&self) -> Scope {
        self.scope
    }
    pub fn path(&self) -> DerivationPath {
        self.path
    }
    pub fn owner(&self) -> Id {
        self.owner
    }
    pub fn context(&self) -> AccountContext {
        self.context
    }
    pub fn transaction(&self) -> Id {
        self.transaction
    }
    pub fn inclusion_height(&self) -> u64 {
        self.inclusion_height
    }
    pub fn cut(&self) -> &AuthenticatedCut {
        &self.cut
    }
    pub fn amounts(&self) -> &[VerifiedAmount] {
        &self.amounts
    }
    pub fn payment_fee(&self) -> u64 {
        self.fee
    }
    pub fn original_request_sha256(&self) -> Id {
        self.original_request_sha256
    }
    pub fn assessment_id(&self) -> Id {
        self.assessment
    }
}
pub struct Progress {
    pub financial: Option<api::FinancialState>,
    pub delivery: Option<api::DeliveryState>,
    pub protection: Option<api::ProtectionState>,
    pub freshness: Option<api::Freshness>,
    selected_receipt_verified: bool,
    pub unresolved: Vec<Obligation>,
    pub readiness: Readiness,
    pub source_scope: Scope,
    pub source_path: DerivationPath,
    pub source_owner: Id,
    pub namespaces: Vec<NamespaceCoverage>,
    pub inventory: Vec<InventoryEntry>,
    assessment: Id,
    original_request_sha256: Option<Id>,
    destination: Option<(Scope, DerivationPath, Id)>,
    receipt: Option<VerifiedReceiptScope>,
}
impl Progress {
    pub fn declared(assessment: &Assessment) -> Self {
        Self {
            financial: None,
            delivery: None,
            protection: None,
            freshness: None,
            selected_receipt_verified: false,
            unresolved: assessment.obligations.clone(),
            readiness: Readiness::PreparingReplacement,
            source_scope: assessment.source.scope,
            source_path: assessment.source.path(),
            source_owner: assessment.source.owner,
            namespaces: assessment.namespaces.clone(),
            inventory: [
                InventoryArea::AccountsAndNamespaces,
                InventoryArea::OrdinaryFunds,
                InventoryArea::OriginalOperations,
                InventoryArea::ReceivingInformation,
                InventoryArea::ViewingAndGrants,
                InventoryArea::ServicesAndRecovery,
                InventoryArea::Staking,
                InventoryArea::SwapsAndEscrows,
                InventoryArea::ValidatorOperations,
            ]
            .into_iter()
            .map(|area| InventoryEntry {
                area,
                provenance: InventoryProvenance::Unavailable,
                known_amounts: vec![],
                description: "No complete authenticated inventory accessor was used".into(),
                coverage_complete: false,
            })
            .collect(),
            assessment: assessment
                .association()
                .expect("validated bounded assessment"),
            original_request_sha256: None,
            destination: None,
            receipt: None,
        }
    }
    pub fn declare_inventory(&mut self, entry: InventoryEntry) -> Result<()> {
        require(
            entry.description.len() <= 1024
                && entry.known_amounts.len() <= 128
                && matches!(&entry.provenance,InventoryProvenance::CallerDeclaration{assessor}
                if !assessor.is_empty() && assessor.len()<=256),
        )?;
        let slot = self
            .inventory
            .iter_mut()
            .find(|e| e.area == entry.area)
            .ok_or(WalletError::Request)?;
        *slot = entry;
        Ok(())
    }
    pub fn mark_ready(&mut self, ready: &ReadyReplacement) -> Result<()> {
        require(ready.assessment == self.assessment && ready.source_owner == self.source_owner)?;
        self.destination = Some((ready.scope, ready.path, ready.owner));
        self.readiness = Readiness::ReadyForExactApproval;
        Ok(())
    }
    pub fn project_operation(
        &mut self,
        retained: &RetainedReplacementPayment,
        response: &api::Response,
    ) -> Result<()> {
        let command = api::Command::Confirm {
            command_id: retained.original.local_request_id().into(),
            quote: retained.quote.clone(),
        };
        require(retained.assessment == self.assessment && response.valid_for(&command))?;
        self.bind_original(retained)?;
        let api::Response::Operation { operation } = response else {
            return Err(WalletError::Request);
        };
        self.financial = Some(operation.financial);
        self.delivery = Some(operation.delivery);
        self.protection = Some(operation.protection);
        self.freshness = Some(operation.freshness);
        self.readiness = if operation.financial == api::FinancialState::VerifiedFinal {
            Readiness::ReceiptVerificationPending
        } else {
            Readiness::OriginalPendingOrUncertain
        };
        Ok(())
    }
    pub fn bind_original(&mut self, retained: &RetainedReplacementPayment) -> Result<()> {
        let digest = request_digest(&retained.original)?;
        require(
            retained.assessment == self.assessment
                && self.original_request_sha256.is_none_or(|old| old == digest),
        )?;
        self.original_request_sha256 = Some(digest);
        Ok(())
    }
    pub fn record_verified_receipt(&mut self, receipt: VerifiedReceiptScope) -> Result<()> {
        require(
            receipt.assessment == self.assessment
                && self.original_request_sha256 == Some(receipt.original_request_sha256)
                && self.destination == Some((receipt.scope, receipt.path, receipt.owner)),
        )?;
        self.receipt = Some(receipt);
        self.selected_receipt_verified = true;
        self.readiness = Readiness::SelectedOrdinaryScopeVerified;
        Ok(())
    }
    pub fn selected_receipt_verified(&self) -> bool {
        self.selected_receipt_verified
    }
    pub fn verified_receipt(&self) -> Option<&VerifiedReceiptScope> {
        self.receipt.as_ref()
    }
    pub fn destination(&self) -> Option<(Scope, DerivationPath, Id)> {
        self.destination
    }
    pub fn whole_wallet_complete(&self) -> bool {
        false
    }
    pub fn whole_root_complete(&self) -> bool {
        false
    }
}
pub const LIMITATIONS: &[&str] = &[
    "Copied viewing seeds and prior plaintext remain disclosed",
    "Old receiving destinations and spending authority remain usable",
    "Remote viewer revocation and same-owner view rotation are unavailable",
    "Saved recovery factors do not guarantee future provider availability",
    "Ordinary replacement does not replace validator signing authority",
];
fn context_ids(c: AccountContext) -> [Id; 4] {
    [c.network, c.configuration, c.profile, c.genesis]
}
fn destination_binding(scope: Scope, path: DerivationPath, request: Id, owner: Id) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-W03-S08-DESTINATION\0\x01");
    h.update(scope.wallet_id);
    h.update(scope.root_ref);
    h.update(path.version.as_u16().to_be_bytes());
    h.update(path.network_namespace);
    h.update(path.account_index.to_be_bytes());
    h.update(path.purpose.as_u16().to_be_bytes());
    h.update(request);
    h.update(owner);
    h.finalize().into()
}
// A private in-memory equality check across namespaces, never a public root ID.
fn root_tag(root: &RootSecret) -> Id {
    let leaf = root.derive_nam_account_seed(DerivationPath {
        version: DerivationVersion::DevV1,
        network_namespace: Sha256::digest(b"CEC-W03-S08-PRIVATE-ROOT-EQUALITY\0\x01").into(),
        account_index: 0,
        purpose: cec_wallet_keys::Purpose::FinancialSeed,
    });
    Sha256::digest(leaf.borrow_for_nam()).into()
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::Request)
    }
}
fn catalog_error(e: cec_wallet_catalog::Error) -> WalletError {
    match e {
        cec_wallet_catalog::Error::Uncertain | cec_wallet_catalog::Error::Poisoned => {
            WalletError::PersistenceUncertain
        }
        cec_wallet_catalog::Error::Busy | cec_wallet_catalog::Error::Lock => WalletError::Busy,
        cec_wallet_catalog::Error::Io => WalletError::Io,
        cec_wallet_catalog::Error::Permissions => WalletError::Permissions,
        _ => WalletError::Request,
    }
}
#[cfg(test)]
mod tests;
