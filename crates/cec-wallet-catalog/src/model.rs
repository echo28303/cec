//! Root-free metadata and the strict development-v1 codec.
//!
//! Stored state is derived from retained accepted commands. Checkpoint bookkeeping
//! lives outside that semantic body, so recording a capture cannot stale itself.

use std::collections::BTreeSet;

use cec_wallet_keys::{DerivationPath, DerivationVersion, Purpose};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result};

pub(crate) const MAX_PLAINTEXT: usize = 8 * 1024 * 1024;
pub(crate) const MAX_ACCOUNTS: usize = 4096;
pub(crate) const MAX_NAMESPACES: usize = 256;
pub(crate) const MAX_REQUESTS: usize = 16384;
pub(crate) const MAX_REFERENCES: usize = 64;
pub(crate) const MAX_LABEL_BYTES: usize = 256;
const INDEX_END: u64 = u32::MAX as u64 + 1;

/// Opaque trusted metadata association; neither field proves root custody.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub wallet_id: [u8; 32],
    pub root_ref: [u8; 32],
}

impl Scope {
    /// Domain-separated opaque Catalog association used by lineage enrollment.
    /// This authenticates the scope bytes, never possession of a financial root.
    pub fn authority_binding(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-S09-CATALOG-SCOPE-v1\0");
        hash.update(self.wallet_id);
        hash.update(self.root_ref);
        hash.finalize().into()
    }
}

/// Independently retained semantic freshness floor, never a ciphertext hash.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    pub scope: Scope,
    pub generation: u64,
    pub digest: [u8; 32],
}

impl Expectation {
    /// Accept a newer generation in this scope; equal generations must match.
    pub fn check(&self, actual: &Self) -> Result<()> {
        if self.scope != actual.scope {
            return Err(Error::Invalid);
        }
        if actual.generation < self.generation {
            return Err(Error::Stale);
        }
        if actual.generation == self.generation && actual.digest != self.digest {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

/// An exact wallet-scoped command, including its original precondition.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub scope: Scope,
    pub request_id: [u8; 32],
    pub expected_generation: u64,
    pub action: Action,
}

/// Metadata changes only: declarations do not enroll or verify custody.
/// Replacing declared dependencies changes known-current metadata; it grants no
/// authority to destroy or retire actual independent credentials or history.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Action {
    Allocate {
        #[serde(with = "version_codec")]
        version: DerivationVersion,
        namespace: [u8; 32],
        label: String,
    },
    Rename {
        #[serde(with = "path_codec")]
        path: DerivationPath,
        label: String,
    },
    SetArchived {
        #[serde(with = "path_codec")]
        path: DerivationPath,
        archived: bool,
    },
    DeclareDependencies {
        #[serde(with = "path_codec")]
        path: DerivationPath,
        dependencies: Vec<Dependency>,
    },
    DeclareBackend {
        #[serde(with = "path_codec")]
        path: DerivationPath,
        backend: BackendReference,
    },
}

/// Independent authority role; no credential bytes or filesystem paths.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DependencyRole {
    Delivery,
    Contact,
    Recovery,
    Provider,
    Audit,
}

/// A declaration of required independent material, not evidence it was saved.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub role: DependencyRole,
    pub opaque_id: [u8; 32],
    pub version: u64,
}

/// Operating bindings stay separate from the immutable derivation namespace.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendReference {
    pub opaque_id: [u8; 32],
    pub version: u64,
    pub genesis: [u8; 32],
    pub configuration: [u8; 32],
    pub profile: [u8; 32],
}

/// S02 never asserts successful owner enrollment.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Enrollment {
    Unenrolled,
}

/// Empty declarations never imply independent-material completeness.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MaterialStatus {
    Pending,
}

/// A private metadata row; returned only by a borrowed query.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    #[serde(with = "path_codec")]
    pub path: DerivationPath,
    pub label: String,
    pub archived: bool,
    pub enrollment: Enrollment,
    pub independent_material: MaterialStatus,
    pub dependencies: Vec<Dependency>,
    pub backend: Option<BackendReference>,
}

/// Immutable original result; retries return this without reapplying a command.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub command: Command,
    pub generation: u64,
    #[serde(with = "path_codec")]
    pub path: DerivationPath,
}

/// Original public financial identity. Origin and capability are deliberately
/// excluded: changing a view/spend tag cannot create a different account.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportedIdentity {
    pub owner: [u8; 32],
    pub network: [u8; 32],
    pub configuration: [u8; 32],
    pub profile: [u8; 32],
    pub genesis: [u8; 32],
}

impl ImportedIdentity {
    pub fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC-W04-W05-IMPORTED-IDENTITY-v1\0");
        for value in [
            self.owner,
            self.network,
            self.configuration,
            self.profile,
            self.genesis,
        ] {
            hash.update(value);
        }
        hash.finalize().into()
    }
}

/// These metadata tags never grant writer admission or change viewing rights.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImportedOrigin {
    Spending,
    Viewing,
}

/// Bounded public metadata only. All secret authority remains in independently
/// protected native records. Opaque references are never filesystem locators.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportMetadata {
    pub identity: ImportedIdentity,
    pub origin: ImportedOrigin,
    pub authority_digest: [u8; 32],
    pub scope_digest: [u8; 32],
    pub material_id: [u8; 32],
    pub coverage_digest: [u8; 32],
}

/// Exact accepted native import intent. The native caller verifies original
/// authority, fresh approval, protected material and collisions with derived
/// owners under root custody before this metadata-only operation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportCommand {
    pub scope: Scope,
    pub request_id: [u8; 32],
    pub expected_generation: u64,
    pub metadata: ImportMetadata,
    pub approval_digest: [u8; 32],
}

/// Immutable accepted origin; imports have no derivation path or allocation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportReceipt {
    pub command: ImportCommand,
    pub generation: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    #[serde(with = "version_codec")]
    version: DerivationVersion,
    namespace: [u8; 32],
    next_index: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Body {
    schema: u16,
    pub(crate) scope: Scope,
    pub(crate) generation: u64,
    accounts: Vec<Account>,
    cursors: Vec<Cursor>,
    requests: Vec<Receipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    imports: Vec<ImportReceipt>,
}

impl Body {
    pub(crate) fn new(scope: Scope) -> Self {
        Self {
            schema: 1,
            scope,
            generation: 0,
            accounts: vec![],
            cursors: vec![],
            requests: vec![],
            imports: vec![],
        }
    }

    pub(crate) fn accounts(&self) -> &[Account] {
        &self.accounts
    }

    pub(crate) fn lookup_request(&self, id: &[u8; 32]) -> Option<&Receipt> {
        self.requests.iter().find(|r| &r.command.request_id == id)
    }

    pub(crate) fn imports(&self) -> &[ImportReceipt] {
        &self.imports
    }

    pub(crate) fn lookup_import_request(&self, id: &[u8; 32]) -> Option<&ImportReceipt> {
        self.imports.iter().find(|r| &r.command.request_id == id)
    }

    pub(crate) fn import_receipt(
        &self,
        identity: &ImportedIdentity,
    ) -> Result<Option<&ImportReceipt>> {
        find_import(&self.imports, identity)
    }

    pub(crate) fn allocation_receipt(&self, path: DerivationPath) -> Option<&Receipt> {
        self.requests
            .iter()
            .find(|r| r.path == path && matches!(r.command.action, Action::Allocate { .. }))
    }

    /// Replay is validation, never a repair of the selected bytes.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.schema != 1 {
            return Err(Error::Unsupported);
        }
        if self.accounts.len() + self.imports.len() > MAX_ACCOUNTS
            || self.cursors.len() > MAX_NAMESPACES
            || self.requests.len() + self.imports.len() > MAX_REQUESTS
        {
            return Err(Error::Limit);
        }
        let replay = self.replay(self.requests.len() + self.imports.len())?;
        if replay != *self {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn replay(&self, count: usize) -> Result<Self> {
        let mut replay = Self::new(self.scope);
        let mut ids = BTreeSet::new();
        let mut derived = self.requests.iter().peekable();
        let mut imports = self.imports.iter().peekable();
        for _ in 0..count {
            let next = replay.generation.checked_add(1).ok_or(Error::Exhausted)?;
            let take_import = match (derived.peek(), imports.peek()) {
                (Some(d), Some(i)) => i.generation < d.generation,
                (None, Some(_)) => true,
                (Some(_), None) => false,
                (None, None) => return Err(Error::Invalid),
            };
            if take_import {
                let receipt = imports.next().ok_or(Error::Invalid)?;
                let command = &receipt.command;
                if command.scope != self.scope
                    || !ids.insert(command.request_id)
                    || command.expected_generation != replay.generation
                    || receipt.generation != next
                    || find_import(&replay.imports, &command.metadata.identity)?.is_some()
                    || replay.accounts.len() + replay.imports.len() == MAX_ACCOUNTS
                {
                    return Err(Error::Invalid);
                }
                replay.imports.push(receipt.clone());
            } else {
                let receipt = derived.next().ok_or(Error::Invalid)?;
                if receipt.command.scope != self.scope
                    || !ids.insert(receipt.command.request_id)
                    || receipt.command.expected_generation != replay.generation
                    || receipt.generation != next
                {
                    return Err(Error::Invalid);
                }
                if matches!(receipt.command.action, Action::Allocate { .. })
                    && replay.accounts.len() + replay.imports.len() == MAX_ACCOUNTS
                {
                    return Err(Error::Limit);
                }
                let path = apply_action(
                    &mut replay.accounts,
                    &mut replay.cursors,
                    &receipt.command.action,
                )?;
                if path != receipt.path {
                    return Err(Error::Invalid);
                }
                replay.requests.push(receipt.clone());
            }
            replay.generation = next;
        }
        Ok(replay)
    }

    /// Last accepted immutable request, used only to identify a retained
    /// encrypted staging artifact after interrupted reconciliation cleanup.
    pub(crate) fn last_request_id(&self) -> Option<[u8; 32]> {
        match (self.requests.last(), self.imports.last()) {
            (Some(derived), Some(imported)) if imported.generation > derived.generation => {
                Some(imported.command.request_id)
            }
            (Some(derived), _) => Some(derived.command.request_id),
            (None, Some(imported)) => Some(imported.command.request_id),
            (None, None) => None,
        }
    }

    pub(crate) fn identity(&self) -> Result<Expectation> {
        let bytes = encode(self)?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-W03-CATALOG-BODY-v1\0");
        hash.update(bytes.as_slice());
        Ok(Expectation {
            scope: self.scope,
            generation: self.generation,
            digest: hash.finalize().into(),
        })
    }

    pub(crate) fn apply(&self, command: &Command) -> Result<(Self, Receipt)> {
        self.validate()?;
        if command.scope != self.scope {
            return Err(Error::Invalid);
        }
        // This ordering is essential: a committed retry survives later changes.
        if let Some(receipt) = self.lookup_request(&command.request_id) {
            return if receipt.command == *command {
                Ok((self.clone(), receipt.clone()))
            } else {
                Err(Error::Conflict)
            };
        }
        if self.lookup_import_request(&command.request_id).is_some() {
            return Err(Error::Conflict);
        }
        if command.expected_generation != self.generation {
            return Err(Error::Stale);
        }
        if self.requests.len() + self.imports.len() == MAX_REQUESTS {
            return Err(Error::Limit);
        }
        if matches!(command.action, Action::Allocate { .. })
            && self.accounts.len() + self.imports.len() == MAX_ACCOUNTS
        {
            return Err(Error::Limit);
        }
        let generation = self.generation.checked_add(1).ok_or(Error::Exhausted)?;
        let mut candidate = self.clone();
        let path = apply_action(
            &mut candidate.accounts,
            &mut candidate.cursors,
            &command.action,
        )?;
        let receipt = Receipt {
            command: command.clone(),
            generation,
            path,
        };
        candidate.generation = generation;
        candidate.requests.push(receipt.clone());
        // Includes the bounded serialized command history before any publication.
        encode(&candidate)?;
        Ok((candidate, receipt))
    }

    pub(crate) fn apply_import(&self, command: &ImportCommand) -> Result<(Self, ImportReceipt)> {
        self.validate()?;
        if command.scope != self.scope {
            return Err(Error::Invalid);
        }
        if self.lookup_request(&command.request_id).is_some() {
            return Err(Error::Conflict);
        }
        if let Some(receipt) = self.lookup_import_request(&command.request_id) {
            return if receipt.command == *command {
                Ok((self.clone(), receipt.clone()))
            } else {
                Err(Error::Conflict)
            };
        }
        // The native caller must validate the newly supplied exact approval
        // before reconciliation. No alias request or material is published.
        if let Some(receipt) = find_import(&self.imports, &command.metadata.identity)? {
            let prior = &receipt.command.metadata;
            return if prior.origin == command.metadata.origin
                && prior.authority_digest == command.metadata.authority_digest
                && prior.scope_digest == command.metadata.scope_digest
            {
                Ok((self.clone(), receipt.clone()))
            } else {
                Err(Error::Conflict)
            };
        }
        if command.expected_generation != self.generation {
            return Err(Error::Stale);
        }
        if self.requests.len() + self.imports.len() == MAX_REQUESTS
            || self.accounts.len() + self.imports.len() == MAX_ACCOUNTS
        {
            return Err(Error::Limit);
        }
        let generation = self.generation.checked_add(1).ok_or(Error::Exhausted)?;
        let receipt = ImportReceipt {
            command: command.clone(),
            generation,
        };
        let mut candidate = self.clone();
        candidate.generation = generation;
        candidate.imports.push(receipt.clone());
        encode(&candidate)?;
        Ok((candidate, receipt))
    }
}

/// Compare the complete tuple even when an opaque identity digest matches.
fn find_import<'a>(
    imports: &'a [ImportReceipt],
    identity: &ImportedIdentity,
) -> Result<Option<&'a ImportReceipt>> {
    for receipt in imports {
        let prior = &receipt.command.metadata.identity;
        if prior == identity {
            return Ok(Some(receipt));
        }
        if prior.digest() == identity.digest() {
            return Err(Error::Conflict);
        }
    }
    Ok(None)
}

fn allocate_index(next: u64) -> Result<(u32, u64)> {
    if next > INDEX_END {
        return Err(Error::Invalid);
    }
    if next == INDEX_END {
        return Err(Error::Exhausted);
    }
    Ok((next as u32, next + 1))
}

fn label_valid(label: &str) -> Result<()> {
    if label.len() > MAX_LABEL_BYTES {
        Err(Error::Limit)
    } else {
        Ok(())
    }
}

fn dependencies_valid(dependencies: &[Dependency]) -> Result<()> {
    if dependencies.len() > MAX_REFERENCES {
        return Err(Error::Limit);
    }
    let mut keys = BTreeSet::new();
    for dependency in dependencies {
        if dependency.version == 0 || !keys.insert((dependency.role, dependency.opaque_id)) {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

fn apply_action(
    accounts: &mut Vec<Account>,
    cursors: &mut Vec<Cursor>,
    action: &Action,
) -> Result<DerivationPath> {
    if let Action::Allocate {
        version,
        namespace,
        label,
    } = action
    {
        label_valid(label)?;
        if accounts.len() == MAX_ACCOUNTS {
            return Err(Error::Limit);
        }
        let key = (version.as_u16(), *namespace);
        let cursor_index =
            match cursors.binary_search_by_key(&key, |c| (c.version.as_u16(), c.namespace)) {
                Ok(index) => index,
                Err(index) => {
                    if cursors.len() == MAX_NAMESPACES {
                        return Err(Error::Limit);
                    }
                    cursors.insert(
                        index,
                        Cursor {
                            version: *version,
                            namespace: *namespace,
                            next_index: 0,
                        },
                    );
                    index
                }
            };
        let (account_index, next) = allocate_index(cursors[cursor_index].next_index)?;
        let path = DerivationPath {
            version: *version,
            network_namespace: *namespace,
            account_index,
            purpose: Purpose::FinancialSeed,
        };
        cursors[cursor_index].next_index = next;
        accounts.push(Account {
            path,
            label: label.clone(),
            archived: false,
            enrollment: Enrollment::Unenrolled,
            independent_material: MaterialStatus::Pending,
            dependencies: vec![],
            backend: None,
        });
        return Ok(path);
    }
    let path = match action {
        Action::Rename { path, .. }
        | Action::SetArchived { path, .. }
        | Action::DeclareDependencies { path, .. }
        | Action::DeclareBackend { path, .. } => *path,
        Action::Allocate { .. } => unreachable!(),
    };
    let account = accounts
        .iter_mut()
        .find(|a| a.path == path)
        .ok_or(Error::Invalid)?;
    match action {
        Action::Rename { label, .. } => {
            label_valid(label)?;
            account.label = label.clone();
        }
        Action::SetArchived { archived, .. } => account.archived = *archived,
        Action::DeclareDependencies { dependencies, .. } => {
            dependencies_valid(dependencies)?;
            account.dependencies = dependencies.clone();
        }
        Action::DeclareBackend { backend, .. } => {
            if backend.version == 0 {
                return Err(Error::Invalid);
            }
            // S02 cannot authorize backend replacement or a new operating context.
            if let Some(prior) = &account.backend {
                if prior != backend {
                    return Err(Error::Conflict);
                }
            }
            account.backend = Some(backend.clone());
        }
        Action::Allocate { .. } => unreachable!(),
    }
    Ok(path)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapturedAccount {
    #[serde(with = "path_codec")]
    path: DerivationPath,
    dependencies: Vec<Dependency>,
    backend: Option<BackendReference>,
}

/// Constructed only after the store has verified the actual saved checkpoint.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckedCapture {
    identity: Expectation,
    accounts: Vec<CapturedAccount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    imports: Vec<ImportReceipt>,
}

impl CheckedCapture {
    pub(crate) fn from_verified_body(body: &Body) -> Result<Self> {
        body.validate()?;
        Ok(Self {
            identity: body.identity()?,
            accounts: body
                .accounts
                .iter()
                .map(|a| CapturedAccount {
                    path: a.path,
                    dependencies: a.dependencies.clone(),
                    backend: a.backend.clone(),
                })
                .collect(),
            imports: body.imports.clone(),
        })
    }
}

/// Metadata freshness and known coverage are deliberately separate facts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MetadataFreshness {
    NeverCaptured,
    CatalogMetadataChecked,
    MetadataOlder,
}

/// Completeness is limited to declarations already known to this catalog.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KnownCoverage {
    NeverCaptured,
    CompleteForKnownDeclarations,
    MissingKnownAccountsOrDependencies {
        accounts: usize,
        dependencies: usize,
    },
}

/// Independent secrets/history are neither included nor verified by S02.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IndependentMaterialStatus {
    Unknown,
}

/// Explicit boundary: a metadata checkpoint is not a wallet recovery package.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FullRecoveryStatus {
    FullRecoveryExportNotImplemented,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    pub metadata: MetadataFreshness,
    pub known: KnownCoverage,
    pub independent_material: IndependentMaterialStatus,
    pub full_recovery: FullRecoveryStatus,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stored {
    pub(crate) body: Body,
    pub(crate) checked: Option<CheckedCapture>,
}

impl Stored {
    pub(crate) fn validate(&self) -> Result<()> {
        self.body.validate()?;
        if let Some(capture) = &self.checked {
            if capture.identity.scope != self.body.scope
                || capture.identity.generation > self.body.generation
            {
                return Err(Error::Invalid);
            }
            // Retained receipts authenticate the exact historical body/projection;
            // a digest alone cannot establish which known dependencies it covered.
            let historical = self.body.replay(capture.identity.generation as usize)?;
            if CheckedCapture::from_verified_body(&historical)? != *capture {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    /// Preserve the newest authenticated local capture receipt across adoption.
    /// The selected semantic body remains unchanged; replay below validates any
    /// retained local receipt against that body's original accepted history.
    pub(crate) fn with_newest_checked(&self, local: &Self) -> Result<Self> {
        self.validate()?;
        local.validate()?;
        let checked = match (&self.checked, &local.checked) {
            (Some(selected), Some(retained)) => {
                if selected.identity.generation == retained.identity.generation
                    && selected != retained
                {
                    return Err(Error::Conflict);
                }
                if retained.identity.generation > selected.identity.generation {
                    Some(retained.clone())
                } else {
                    Some(selected.clone())
                }
            }
            (None, retained) => retained.clone(),
            (selected, None) => selected.clone(),
        };
        let merged = Self {
            body: self.body.clone(),
            checked,
        };
        merged.validate()?;
        encode(&merged)?;
        Ok(merged)
    }

    /// Never substitutes a captured body for the current locked body.
    pub(crate) fn complete_capture(
        &self,
        capture: CheckedCapture,
        expected_current: &Expectation,
    ) -> Result<Self> {
        self.validate()?;
        if self.body.identity()? != *expected_current {
            return Err(Error::Conflict);
        }
        if capture.identity != *expected_current {
            return Err(Error::Stale);
        }
        if let Some(prior) = &self.checked {
            if prior.identity.generation > capture.identity.generation {
                return Err(Error::Stale);
            }
            if prior.identity.generation == capture.identity.generation && prior != &capture {
                return Err(Error::Conflict);
            }
        }
        let next = Self {
            body: self.body.clone(),
            checked: Some(capture),
        };
        next.validate()?;
        encode(&next)?;
        Ok(next)
    }

    pub(crate) fn coverage(&self) -> Coverage {
        let (metadata, known) = match &self.checked {
            None => (
                MetadataFreshness::NeverCaptured,
                KnownCoverage::NeverCaptured,
            ),
            Some(capture) => {
                let metadata = if capture.identity.generation == self.body.generation {
                    MetadataFreshness::CatalogMetadataChecked
                } else {
                    MetadataFreshness::MetadataOlder
                };
                let mut missing_accounts = 0;
                let mut missing_dependencies = 0;
                for account in &self.body.accounts {
                    let captured = capture.accounts.iter().find(|a| a.path == account.path);
                    if captured.is_none() {
                        missing_accounts += 1;
                    }
                    for dependency in &account.dependencies {
                        if !captured.is_some_and(|a| a.dependencies.contains(dependency)) {
                            missing_dependencies += 1;
                        }
                    }
                    if let Some(backend) = &account.backend {
                        if !captured.is_some_and(|a| a.backend.as_ref() == Some(backend)) {
                            missing_dependencies += 1;
                        }
                    }
                }
                for imported in &self.body.imports {
                    if !capture.imports.contains(imported) {
                        missing_accounts += 1;
                    }
                }
                let known = if missing_accounts == 0 && missing_dependencies == 0 {
                    KnownCoverage::CompleteForKnownDeclarations
                } else {
                    KnownCoverage::MissingKnownAccountsOrDependencies {
                        accounts: missing_accounts,
                        dependencies: missing_dependencies,
                    }
                };
                (metadata, known)
            }
        };
        Coverage {
            metadata,
            known,
            independent_material: IndependentMaterialStatus::Unknown,
            full_recovery: FullRecoveryStatus::FullRecoveryExportNotImplemented,
        }
    }
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *bytes, value).map_err(|_| Error::Invalid)?;
    if bytes.len() > MAX_PLAINTEXT {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

/// Exactly the bytes emitted by this version: no duplicate/unknown fields,
/// reordered fields, alternate whitespace, numeric spellings or trailing data.
pub(crate) fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_PLAINTEXT {
        return Err(Error::Limit);
    }
    let value: T = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    if encode(&value)?.as_slice() != bytes {
        return Err(Error::Invalid);
    }
    Ok(value)
}

mod version_codec {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        version: &DerivationVersion,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_u16(version.as_u16())
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<DerivationVersion, D::Error> {
        DerivationVersion::try_from(u16::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}

mod path_codec {
    use super::*;
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Path {
        #[serde(with = "version_codec")]
        version: DerivationVersion,
        network_namespace: [u8; 32],
        account_index: u32,
        purpose: u16,
    }
    pub fn serialize<S: serde::Serializer>(
        path: &DerivationPath,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        Path {
            version: path.version,
            network_namespace: path.network_namespace,
            account_index: path.account_index,
            purpose: path.purpose.as_u16(),
        }
        .serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<DerivationPath, D::Error> {
        let path = Path::deserialize(deserializer)?;
        if path.purpose != Purpose::FinancialSeed.as_u16() {
            return Err(serde::de::Error::custom("unsupported derivation purpose"));
        }
        Ok(DerivationPath {
            version: path.version,
            network_namespace: path.network_namespace,
            account_index: path.account_index,
            purpose: Purpose::FinancialSeed,
        })
    }
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;
