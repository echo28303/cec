//! Destination-owned inactive imported authority. Catalog receipts are the only
//! inventory; sealed records are unusable without the exact authenticated join.
use super::*;
use crate::{
    native_session::exchange_selected::{SelectedExchangeExpectation, view_expectations},
    protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey},
    selected_spending::{
        self, SelectedSpending, SelectedSpendingExpected, SpendingTransferApproval,
    },
    wallet_recovery_package::{OfflineChecker, files},
};
use cec_disclosure::account_view::{
    self as view, ImportExpectations, PinnedHelpers, ValidatedAccountView,
};
use cec_wallet_catalog::{
    ImportCommand, ImportMetadata, ImportReceipt, ImportedIdentity, ImportedOrigin,
};
use std::io;

const MAX_RECORD: usize = selected_spending::MAX_AUTHORITY_BYTES + 16 * 1024;
const RECORD_TAG: &[u8; 8] = b"CECIMP01";
const VIEW_TAG: &[u8; 8] = b"CECIVW01";
const MAX_RECIPIENT: usize = 256;
const RECIPIENT_PHASE: &[u8] = b"import-recipient-v1";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportCustody {
    record_key: Id,
    recipient: Vec<u8>,
    pending: Option<PendingImport>,
}
impl Drop for ImportCustody {
    fn drop(&mut self) {
        self.record_key.zeroize();
        self.recipient.zeroize();
    }
}
impl ImportCustody {
    fn identity(&self) -> Result<x25519::Identity> {
        if self.recipient.is_empty() || self.recipient.len() > MAX_RECIPIENT {
            return Err(refused());
        }
        let text = std::str::from_utf8(&self.recipient).map_err(|_| refused())?;
        let identity: x25519::Identity = text.parse().map_err(|_| refused())?;
        if identity.to_string().expose_secret() != text {
            return Err(refused());
        }
        Ok(identity)
    }
    pub(super) fn valid(&self, scope: Scope) -> bool {
        self.record_key != [0; 32]
            && self.identity().is_ok()
            && self.pending.as_ref().is_none_or(|p| {
                p.command.scope == scope
                    && check_metadata(&p.command).is_ok()
                    && (p.command.metadata.origin != ImportedOrigin::Viewing
                        || p.minimum_required_until == 0)
            })
    }
    pub(super) fn has_pending(&self) -> bool {
        self.pending.is_some()
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PendingImport {
    command: ImportCommand,
    minimum_required_until: u64,
}
struct PendingImportBinding {
    metadata: ImportMetadata,
    approval_digest: Id,
    minimum_required_until: u64,
}
impl PendingImportBinding {
    fn matches(&self, command: &ImportCommand, minimum_required_until: u64) -> bool {
        self.metadata == command.metadata
            && self.approval_digest == command.approval_digest
            && self.minimum_required_until == minimum_required_until
    }
}
fn exchange_view_approval(expected: &SelectedExchangeExpectation) -> Result<Id> {
    Ok(hash(
        b"exchange-view-expected",
        &[Sha256::digest(expected.encode()?).into()],
    ))
}
fn pending_phase(request_id: Id) -> Id {
    hash(b"pending", &[request_id])
}

/// Trusted native approval, independently retained from the incoming carrier.
/// `destination` is obtained from the receiving ProtectedSetup, never a path in
/// the package. Origin is closed; viewing cannot be promoted by a flag.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportedAccountApproval {
    pub request_id: Id,
    pub destination: Id,
    pub recipient: Id,
    pub identity: ImportedIdentity,
    pub origin: ImportedOrigin,
    pub authority_digest: Id,
}
impl ImportedAccountApproval {
    fn digest(&self, source_approval: Id) -> Id {
        hash(
            b"approval",
            &[
                self.request_id,
                self.destination,
                self.recipient,
                self.identity.digest(),
                origin_id(self.origin),
                self.authority_digest,
                source_approval,
            ],
        )
    }
}

/// Deliberately inactive: no engine, writer, allocator, restore or start method.
pub struct ImportedSpending {
    receipt: ImportReceipt,
    _authority: SelectedSpending,
}
impl ImportedSpending {
    pub fn receipt(&self) -> &ImportReceipt {
        &self.receipt
    }
    pub(crate) fn authority(&self) -> &SelectedSpending {
        &self._authority
    }
    pub fn status(&self) -> &'static str {
        "INACTIVE_IMPORT"
    }
}
/// Delivery/READ/DISCOVER only, with no financial or contact signing authority.
pub struct ImportedViewing {
    receipt: ImportReceipt,
    view: ValidatedAccountView,
}
impl ImportedViewing {
    pub fn receipt(&self) -> &ImportReceipt {
        &self.receipt
    }
    pub fn scope_inventory(&self) -> Vec<view::ScopePreview> {
        self.view.scope_inventory()
    }
    pub fn delivery_inventory(&self) -> Vec<view::DeliveryPreview> {
        self.view.delivery_inventory()
    }
    pub fn status(&self) -> &'static str {
        "INACTIVE_IMPORT"
    }
}

/// Native request custody loaded from a protected exact exchange operation.
/// The token is the wire destination; the actual custody binding stays local.
pub(crate) struct ExchangeReceiver<'a> {
    pub(crate) request_id: Id,
    pub(crate) token: Id,
    pub(crate) destination: Id,
    pub(crate) scope: Scope,
    pub(crate) identity: &'a x25519::Identity,
}

pub(crate) enum SelectedExchangeImport {
    Spending(ImportedSpending),
    Viewing(ImportedViewing),
}

enum ImportCarrier<'a> {
    Saved(&'a Path),
    Checked(&'a [u8]),
}
impl ImportCarrier<'_> {
    fn read<T>(&self, maximum: usize, open: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
        match self {
            Self::Saved(path) => open(&files::read(path, maximum)?),
            Self::Checked(bytes) if bytes.len() <= maximum => open(bytes),
            Self::Checked(_) => Err(WalletError::Limit),
        }
    }
}

pub(crate) struct ImportedMaterialCapture {
    pub(crate) receipt: ImportReceipt,
    pub(crate) material: Zeroizing<Vec<u8>>,
    pub(crate) minimum_required_until: u64,
}
struct StoredImport {
    command: ImportCommand,
    minimum_required_until: u64,
    material: Zeroizing<Vec<u8>>,
}

fn refused() -> WalletError {
    WalletError::RecoveryGuarded
}
fn hash(label: &[u8], ids: &[Id]) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-W04-W05-PROTECTED-IMPORT-v1\0");
    h.update((label.len() as u32).to_be_bytes());
    h.update(label);
    for id in ids {
        h.update(id);
    }
    h.finalize().into()
}
fn origin_id(origin: ImportedOrigin) -> Id {
    let mut id = [0; 32];
    id[0] = match origin {
        ImportedOrigin::Spending => 1,
        ImportedOrigin::Viewing => 2,
    };
    id
}
fn context(identity: ImportedIdentity) -> view::NativeContext {
    view::NativeContext {
        network: identity.network,
        configuration: identity.configuration,
        profile: identity.profile,
        genesis: identity.genesis,
    }
}
fn view_expected(metadata: &ImportMetadata) -> ImportExpectations {
    ImportExpectations {
        owner: metadata.identity.owner,
        context: context(metadata.identity),
        content_digest: metadata.authority_digest,
    }
}
fn metadata(scope: Scope, approval: &ImportedAccountApproval) -> ImportMetadata {
    ImportMetadata {
        identity: approval.identity,
        origin: approval.origin,
        authority_digest: approval.authority_digest,
        scope_digest: hash(
            b"scope",
            &[origin_id(approval.origin), approval.authority_digest],
        ),
        material_id: hash(
            b"material",
            &[
                scope.wallet_id,
                scope.root_ref,
                approval.identity.digest(),
                origin_id(approval.origin),
                approval.authority_digest,
            ],
        ),
        coverage_digest: hash(
            b"coverage",
            &[
                approval.identity.digest(),
                origin_id(approval.origin),
                approval.authority_digest,
            ],
        ),
    }
}
fn check_metadata(command: &ImportCommand) -> Result<()> {
    let m = &command.metadata;
    let approval = ImportedAccountApproval {
        request_id: command.request_id,
        destination: [0; 32],
        recipient: [0; 32],
        identity: m.identity,
        origin: m.origin,
        authority_digest: m.authority_digest,
    };
    if metadata(command.scope, &approval) != *m
        || [
            command.scope.wallet_id,
            command.scope.root_ref,
            m.identity.owner,
            m.identity.network,
            m.identity.configuration,
            m.identity.profile,
            m.identity.genesis,
        ]
        .contains(&[0; 32])
        || command.request_id == [0; 32]
        || command.approval_digest == [0; 32]
    {
        return Err(refused());
    }
    Ok(())
}
fn encode_record(record: &StoredImport) -> Result<Zeroizing<Vec<u8>>> {
    let command = serde_json::to_vec(&record.command).map_err(|_| refused())?;
    if command.len() > 8192 || record.material.len() > selected_spending::MAX_AUTHORITY_BYTES {
        return Err(WalletError::Limit);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.extend(RECORD_TAG);
    out.extend(record.minimum_required_until.to_be_bytes());
    out.extend((command.len() as u32).to_be_bytes());
    out.extend(command);
    out.extend((record.material.len() as u32).to_be_bytes());
    out.extend(record.material.as_slice());
    Ok(out)
}
fn decode_record(raw: &[u8]) -> Result<StoredImport> {
    use crate::wallet_store::pndr_recovery::Decoder;
    let mut d = Decoder::new(raw);
    if d.take(8)? != RECORD_TAG {
        return Err(refused());
    }
    let floor = u64::from_be_bytes(d.take(8)?.try_into().map_err(|_| refused())?);
    let length = u32::from_be_bytes(d.take(4)?.try_into().map_err(|_| refused())?) as usize;
    if length > 8192 {
        return Err(WalletError::Limit);
    }
    let command_raw = d.take(length)?;
    let command: ImportCommand = serde_json::from_slice(command_raw).map_err(|_| refused())?;
    if serde_json::to_vec(&command).map_err(|_| refused())? != command_raw {
        return Err(refused());
    }
    let length = u32::from_be_bytes(d.take(4)?.try_into().map_err(|_| refused())?) as usize;
    if length > selected_spending::MAX_AUTHORITY_BYTES {
        return Err(WalletError::Limit);
    }
    let material = Zeroizing::new(d.take(length)?.to_vec());
    d.end()?;
    check_metadata(&command)?;
    Ok(StoredImport {
        command,
        minimum_required_until: floor,
        material,
    })
}
fn decode_view(
    material: &[u8],
    metadata: &ImportMetadata,
    helpers: &PinnedHelpers,
) -> Result<ValidatedAccountView> {
    use crate::wallet_store::pndr_recovery::Decoder;
    let mut d = Decoder::new(material);
    if d.take(8)? != VIEW_TAG {
        return Err(refused());
    }
    let length = u16::from_be_bytes(d.take(2)?.try_into().map_err(|_| refused())?) as usize;
    if length == 0 || length > MAX_RECIPIENT {
        return Err(refused());
    }
    let secret = std::str::from_utf8(d.take(length)?).map_err(|_| refused())?;
    let identity: x25519::Identity = secret.parse().map_err(|_| refused())?;
    if identity.to_string().expose_secret() != secret {
        return Err(refused());
    }
    let length = u32::from_be_bytes(d.take(4)?.try_into().map_err(|_| refused())?) as usize;
    if length > view::MAX_CIPHERTEXT_BYTES {
        return Err(WalletError::Limit);
    }
    let ciphertext = d.take(length)?;
    d.end()?;
    view::import(ciphertext, &identity, &view_expected(metadata), helpers).map_err(|_| refused())
}
fn encode_view(
    validated: &ValidatedAccountView,
    helpers: &PinnedHelpers,
) -> Result<Zeroizing<Vec<u8>>> {
    // This independent key grants only this view. It is not destination custody
    // or its receiving identity and can safely travel inside approved recovery.
    let identity = x25519::Identity::generate();
    let package = validated
        .protect_for_custody(&identity.to_public(), helpers)
        .map_err(|_| refused())?;
    let secret = identity.to_string();
    let bytes = secret.expose_secret().as_bytes();
    let mut out = Zeroizing::new(Vec::new());
    out.extend(VIEW_TAG);
    out.extend((bytes.len() as u16).to_be_bytes());
    out.extend(bytes);
    out.extend((package.ciphertext().len() as u32).to_be_bytes());
    out.extend(package.ciphertext());
    Ok(out)
}

/// Shared source-denied recovery validation. All locators/helpers originate in
/// trusted host inputs; no imported path is executed or resolved.
pub(crate) fn validate_import_material(
    material: &[u8],
    receipt: &ImportReceipt,
    minimum_required_until: u64,
    checker: &OfflineChecker,
    helpers: &PinnedHelpers,
) -> Result<()> {
    check_metadata(&receipt.command)?;
    if receipt.command.expected_generation.checked_add(1) != Some(receipt.generation) {
        return Err(refused());
    }
    let m = &receipt.command.metadata;
    match m.origin {
        ImportedOrigin::Spending => {
            SelectedSpending::decode_authority(
                material,
                &SelectedSpendingExpected {
                    identity: m.identity,
                    authority_digest: m.authority_digest,
                    minimum_required_until,
                },
                checker,
            )?;
        }
        ImportedOrigin::Viewing => {
            if minimum_required_until != 0 {
                return Err(refused());
            }
            decode_view(material, m, helpers)?;
        }
    }
    Ok(())
}

fn import_floor_phase(receipt: &ImportReceipt, floor: &Expectation) -> Id {
    hash(
        b"catalog-floor",
        &[
            receipt.command.request_id,
            receipt.command.approval_digest,
            floor.digest,
        ],
    )
}

impl ProtectedSetup {
    /// Opaque receiving wallet binding, independent of incoming package fields.
    pub fn import_destination(&self) -> Result<Id> {
        Ok(self.import_destination_for(&self.load()?))
    }
    fn import_destination_for(&self, data: &Payload) -> Id {
        hash(
            b"destination",
            &[
                self.id,
                data.location,
                data.allocation.scope.wallet_id,
                data.allocation.scope.root_ref,
            ],
        )
    }
    pub(crate) fn exchange_import_scope(&self) -> Result<Scope> {
        let data = self.load()?;
        let catalog = self.import_catalog(&data)?;
        Ok(catalog.identity().map_err(catalog_error)?.scope)
    }
    fn import_catalog(&self, data: &Payload) -> Result<Catalog> {
        if data.catalog_phase != CatalogPhase::Selected || data.allocation_receipt.is_none() {
            return Err(refused());
        }
        Catalog::open(
            &self.directory.join("catalog"),
            StorageKey::from_bytes(data.catalog_key),
            data.allocation.scope,
            data.catalog_expected.as_ref(),
        )
        .map_err(catalog_error)
    }
    fn import_root(&self) -> PathBuf {
        self.directory.join("imports")
    }
    fn import_key(&self, data: &Payload, identity: Id, binding: Id) -> Result<SelectedRecordKey> {
        let custody = data.imports.as_ref().ok_or_else(refused)?;
        SelectedRecordKey::from_persisted(
            custody.record_key,
            self.id,
            identity,
            binding,
            &self.import_root(),
        )
        .map_err(|_| refused())
    }
    fn recipient_key(&self, data: &Payload) -> Result<SelectedRecordKey> {
        self.import_key(
            data,
            data.allocation.scope.wallet_id,
            hash(
                b"recipient",
                &[data.location, data.allocation.scope.root_ref],
            ),
        )
    }
    /// Separate writer-admission custody derived from the nonportable import
    /// record secret. FullWallet Catalog material cannot derive either key.
    pub(super) fn shared_writer_custody(
        &self,
        receipt_binding: Id,
        association: Id,
    ) -> Result<(SelectedRecordKey, Zeroizing<Id>)> {
        let data = self.load()?;
        let custody = data.imports.as_ref().ok_or_else(refused)?;
        let hkdf = hkdf::Hkdf::<Sha256>::new(Some(&receipt_binding), &custody.record_key);
        let mut local = Zeroizing::new([0; 32]);
        hkdf.expand(b"CEC-S08-IMPORT-WRITER-RECORD-v1", local.as_mut())
            .map_err(|_| refused())?;
        let records = SelectedRecordKey::from_persisted(
            *local,
            self.id,
            association,
            receipt_binding,
            &self.directory,
        )
        .map_err(|_| refused())?;
        hkdf.expand(b"CEC-S08-IMPORT-WRITER-EPOCH-v1", local.as_mut())
            .map_err(|_| refused())?;
        Ok((records, local))
    }

    fn receiving_identity(&self, data: &Payload) -> Result<x25519::Identity> {
        setup::private_directory(&self.import_root())?;
        data.imports.as_ref().ok_or_else(refused)?.identity()
    }
    /// Generate a receiving identity and separate record key once in the
    /// receiving wallet's authenticated vault payload. Neither is portable.
    pub fn import_recipient(&mut self, current: Credential<'_>) -> Result<x25519::Recipient> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        let catalog = self.import_catalog(&data)?;
        self.ensure_import_custody(&mut data, &catalog, &current)?;
        Ok(self.receiving_identity(&self.load()?)?.to_public())
    }

    fn ensure_import_custody(
        &mut self,
        data: &mut Payload,
        catalog: &Catalog,
        current: &Credential<'_>,
    ) -> Result<()> {
        if data.imports.is_some() {
            setup::private_directory(&self.import_root())?;
            return Ok(());
        }
        if !catalog.imports().map_err(catalog_error)?.is_empty() {
            return Err(refused());
        }
        let path = self.import_root();
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                setup::private_directory(&path)?;
                if !entries(&path)?.is_empty() {
                    return Err(refused());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => setup::new_directory(&path)?,
            Err(_) => return Err(refused()),
        }
        let identity = x25519::Identity::generate();
        let secret = identity.to_string();
        let imports = ImportCustody {
            record_key: random()?,
            recipient: secret.expose_secret().as_bytes().to_vec(),
            pending: None,
        };
        if !imports.valid(data.allocation.scope) {
            return Err(WalletError::Entropy);
        }
        data.imports = Some(imports);
        self.save(data, current, RECIPIENT_PHASE)
    }
    /// Select only the exact existing recipient-init vault candidate. A
    /// missing candidate never creates or replaces a receiving identity.
    pub fn resume_import_recipient(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
    ) -> Result<Self> {
        let mut this = Self::open_import_payload_resume(directory, id, &current)?;
        this.resume_import_recipient_candidate(&current)?;
        Ok(this)
    }
    fn resume_import_recipient_candidate(&mut self, current: &Credential<'_>) -> Result<()> {
        let mut data = self.load()?;
        let catalog = self.import_catalog(&data)?;
        setup::private_directory(&self.import_root())?;
        if !catalog.imports().map_err(catalog_error)?.is_empty()
            || !entries(&self.import_root())?.is_empty()
        {
            return Err(refused());
        }
        let mutation = payload_mutation(self.id, data.allocation.request_id, RECIPIENT_PHASE);
        let mut generation = self.vault.generation();
        if data.imports.is_some() {
            generation = generation.checked_sub(1).ok_or_else(refused)?;
        }
        self.vault
            .resume_payload(mutation, generation, current.unlock(), |_, candidate| {
                let mut candidate_data: Payload =
                    serde_json::from_slice(candidate).map_err(|_| vault::Error::Invalid)?;
                let imports = candidate_data.imports.take().ok_or(vault::Error::Invalid)?;
                if !imports.valid(data.allocation.scope)
                    || imports.has_pending()
                    || data.imports.as_ref().is_some_and(|old| old != &imports)
                {
                    return Err(vault::Error::Invalid);
                }
                data.imports = Some(imports);
                if encode(&data).map_err(|_| vault::Error::Invalid)?.as_slice() != candidate {
                    return Err(vault::Error::Invalid);
                }
                Ok(())
            })
            .map_err(vault_error)?;
        self.load()?;
        Ok(())
    }
    pub(crate) fn open_import_payload_resume(
        directory: &Path,
        id: Id,
        current: &Credential<'_>,
    ) -> Result<Self> {
        setup::private_directory(directory)?;
        require_marker(directory, id)?;
        let vault = vault::Vault::open_for_initialization_resume(
            &directory.join(VAULT_DIRECTORY),
            id,
            current.unlock(),
        )
        .map_err(vault_error)?;
        Ok(Self {
            directory: directory.into(),
            id,
            vault,
        })
    }
    fn check_import_approval(
        approval: &ImportedAccountApproval,
        destination: Id,
        recipient: &x25519::Recipient,
    ) -> Result<()> {
        if approval.request_id == [0; 32]
            || destination == [0; 32]
            || approval.destination != destination
            || approval.recipient != selected_spending::recipient_digest(recipient)
            || approval.authority_digest == [0; 32]
        {
            return Err(refused());
        }
        Ok(())
    }
    fn refuse_derived_collision(
        &self,
        data: &Payload,
        catalog: &Catalog,
        identity: ImportedIdentity,
    ) -> Result<()> {
        let root = RootSecret::from_bytes(data.root);
        for row in catalog.accounts().map_err(catalog_error)? {
            // Compare actual root-derived owners, including rows that have not
            // initialized a backend/native context. No Catalog-supplied claim
            // can manufacture derivation of imported financial authority.
            let leaf = root.derive_nam_account_seed(row.path);
            if crate::nam_owner_from_seed(leaf.borrow_for_nam())? == identity.owner {
                return Err(refused());
            }
        }
        Ok(())
    }
    fn material_key(&self, data: &Payload, metadata: &ImportMetadata) -> Result<SelectedRecordKey> {
        self.import_key(
            data,
            metadata.identity.digest(),
            hash(
                b"record-binding",
                &[
                    origin_id(metadata.origin),
                    metadata.authority_digest,
                    metadata.scope_digest,
                ],
            ),
        )
    }
    fn material_path(&self, metadata: &ImportMetadata) -> PathBuf {
        self.import_root()
            .join(format!("material-{}", hex::encode(metadata.material_id)))
    }
    fn read_import_blob(
        &self,
        data: &Payload,
        metadata: &ImportMetadata,
    ) -> Result<Option<(Zeroizing<Vec<u8>>, StoredImport)>> {
        let key = self.material_key(data, metadata)?;
        let path = self.material_path(metadata);
        if !files::exists(&path)? {
            return Ok(None);
        }
        let ciphertext = files::read(&path, MAX_RECORD + OVERHEAD)?;
        let raw = key
            .open(&path, RecordPurpose::Authority, &ciphertext, MAX_RECORD)
            .map_err(|_| refused())?;
        Ok(Some((ciphertext, decode_record(&raw)?)))
    }
    fn read_import_record(
        &self,
        data: &Payload,
        metadata: &ImportMetadata,
    ) -> Result<Option<StoredImport>> {
        Ok(self
            .read_import_blob(data, metadata)?
            .map(|(_, record)| record))
    }
    fn persist_import(
        &mut self,
        data: &mut Payload,
        current: &Credential<'_>,
        catalog: &mut Catalog,
        approval: &ImportedAccountApproval,
        source_approval: Id,
        make_material: impl FnOnce() -> Result<Zeroizing<Vec<u8>>>,
        minimum_required_until: u64,
        checker: &OfflineChecker,
        helpers: &PinnedHelpers,
    ) -> Result<ImportReceipt> {
        self.refuse_derived_collision(data, catalog, approval.identity)?;
        let metadata = metadata(data.allocation.scope, approval);
        let approval_digest = approval.digest(source_approval);
        let mut command = ImportCommand {
            scope: data.allocation.scope,
            request_id: approval.request_id,
            expected_generation: catalog.identity().map_err(catalog_error)?.generation,
            metadata,
            approval_digest,
        };
        let pending = data.imports.as_ref().ok_or_else(refused)?.pending.clone();
        if let Some(prior) = &pending {
            if prior.command.scope != command.scope
                || prior.command.request_id != command.request_id
                || prior.command.metadata != command.metadata
                || prior.command.approval_digest != command.approval_digest
                || prior.minimum_required_until != minimum_required_until
            {
                return Err(refused());
            }
            command = prior.command.clone();
        }
        if catalog
            .lookup_request(approval.request_id)
            .map_err(catalog_error)?
            .is_some()
        {
            return Err(refused());
        }
        if let Some(old) = catalog
            .lookup_import_request(approval.request_id)
            .map_err(catalog_error)?
        {
            if old.command.metadata != command.metadata
                || old.command.approval_digest != command.approval_digest
            {
                return Err(refused());
            }
            if pending.as_ref().is_some_and(|p| p.command != old.command) {
                return Err(refused());
            }
            command = old.command.clone();
        }
        if let Some(receipt) = catalog
            .import_receipt(&approval.identity)
            .map_err(catalog_error)?
            .cloned()
        {
            if receipt.command.metadata != command.metadata
                || pending
                    .as_ref()
                    .is_some_and(|p| p.command != receipt.command)
            {
                return Err(refused());
            }
            let stored = self
                .read_import_record(data, &receipt.command.metadata)?
                .ok_or_else(refused)?;
            if stored.command != receipt.command {
                return Err(refused());
            }
            validate_import_material(
                &stored.material,
                &receipt,
                minimum_required_until,
                checker,
                helpers,
            )?;
            return Ok(receipt);
        }
        catalog.validate_import(&command).map_err(catalog_error)?;
        let (existing, stored) = match self.read_import_blob(data, &command.metadata)? {
            Some((ciphertext, stored)) => {
                if pending.is_none()
                    || stored.command != command
                    || stored.minimum_required_until != minimum_required_until
                {
                    return Err(refused());
                }
                (Some(ciphertext), stored)
            }
            None => (
                None,
                StoredImport {
                    command: command.clone(),
                    minimum_required_until,
                    material: make_material()?,
                },
            ),
        };
        let prospective = ImportReceipt {
            command: command.clone(),
            generation: command
                .expected_generation
                .checked_add(1)
                .ok_or(WalletError::Limit)?,
        };
        validate_import_material(
            &stored.material,
            &prospective,
            minimum_required_until,
            checker,
            helpers,
        )?;
        if pending.is_none() {
            data.imports.as_mut().ok_or_else(refused)?.pending = Some(PendingImport {
                command: command.clone(),
                minimum_required_until,
            });
            self.save(data, current, &pending_phase(command.request_id))?;
        }
        let path = self.material_path(&command.metadata);
        let raw = encode_record(&stored)?;
        // Catalog's exclusive lease serializes the transaction. Use the same
        // descriptor-bound no-clobber publication as the saved transfer; no
        // extra lock/index or usable partially written target is needed.
        let ciphertext = match existing {
            Some(ciphertext) => {
                files::resync(&path, &ciphertext)?;
                ciphertext
            }
            None => {
                let key = self.material_key(data, &command.metadata)?;
                let ciphertext = Zeroizing::new(
                    key.seal(&path, RecordPurpose::Authority, &raw, MAX_RECORD)
                        .map_err(|_| refused())?,
                );
                files::publish_new(&path, &ciphertext)?;
                ciphertext
            }
        };
        let (readback, saved) = self
            .read_import_blob(data, &command.metadata)?
            .ok_or_else(refused)?;
        if readback.as_slice() != ciphertext.as_slice()
            || saved.command != command
            || saved.minimum_required_until != stored.minimum_required_until
            || saved.material.as_slice() != stored.material.as_slice()
        {
            return Err(refused());
        }
        #[cfg(test)]
        if FAIL_AFTER_MATERIAL_PUBLISH.with(|flag| flag.replace(false)) {
            return Err(WalletError::PersistenceUncertain);
        }
        let receipt = catalog
            .execute_import(&command)
            .map_err(|error| match error {
                cec_wallet_catalog::Error::Uncertain | cec_wallet_catalog::Error::Poisoned => {
                    WalletError::PersistenceUncertain
                }
                other => catalog_error(other),
            })?;
        let readback = self
            .read_import_record(data, &receipt.command.metadata)?
            .ok_or_else(refused)?;
        if readback.command != receipt.command {
            return Err(refused());
        }
        Ok(receipt)
    }
    /// Recover a retained pending reservation candidate for the original
    /// request. The saved carrier and both approvals still must be validated
    /// before any material can be published or Catalog receipt accepted.
    pub fn resume_import_pending(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        request_id: Id,
    ) -> Result<Self> {
        let mut this = Self::open_import_payload_resume(directory, id, &current)?;
        this.resume_import_pending_candidate(&current, request_id, None)?;
        Ok(this)
    }
    fn resume_import_pending_candidate(
        &mut self,
        current: &Credential<'_>,
        request_id: Id,
        exchange: Option<&PendingImportBinding>,
    ) -> Result<()> {
        let mut data = self.load()?;
        let catalog = self.import_catalog(&data)?;
        self.receiving_identity(&data)?;
        if catalog
            .lookup_request(request_id)
            .map_err(catalog_error)?
            .is_some()
            || catalog
                .lookup_import_request(request_id)
                .map_err(catalog_error)?
                .is_some()
        {
            return Err(refused());
        }
        let floor = catalog.identity().map_err(catalog_error)?;
        let mutation = payload_mutation(
            self.id,
            data.allocation.request_id,
            &pending_phase(request_id),
        );
        let mut generation = self.vault.generation();
        if data
            .imports
            .as_ref()
            .is_some_and(ImportCustody::has_pending)
        {
            generation = generation.checked_sub(1).ok_or_else(refused)?;
        }
        self.vault
            .resume_payload(mutation, generation, current.unlock(), |_, candidate| {
                let mut candidate_data: Payload =
                    serde_json::from_slice(candidate).map_err(|_| vault::Error::Invalid)?;
                let pending = candidate_data
                    .imports
                    .as_mut()
                    .and_then(|imports| imports.pending.take())
                    .ok_or(vault::Error::Invalid)?;
                let custody = data.imports.as_mut().ok_or(vault::Error::Invalid)?;
                if pending.command.request_id != request_id
                    || pending.command.scope != floor.scope
                    || pending.command.expected_generation != floor.generation
                    || exchange.is_some_and(|exact| {
                        !exact.matches(&pending.command, pending.minimum_required_until)
                    })
                    || custody.pending.as_ref().is_some_and(|old| old != &pending)
                {
                    return Err(vault::Error::Invalid);
                }
                custody.pending = Some(pending);
                if !custody.valid(floor.scope)
                    || encode(&data).map_err(|_| vault::Error::Invalid)?.as_slice() != candidate
                {
                    return Err(vault::Error::Invalid);
                }
                Ok(())
            })
            .map_err(vault_error)?;
        self.load()?;
        Ok(())
    }

    fn retain_import_catalog_floor(
        &mut self,
        data: &mut Payload,
        current: &Credential<'_>,
        catalog: &Catalog,
        receipt: &ImportReceipt,
    ) -> Result<()> {
        let floor = catalog.identity().map_err(catalog_error)?;
        let custody = data.imports.as_mut().ok_or_else(refused)?;
        let Some(pending) = &custody.pending else {
            return Ok(());
        };
        if pending.command != receipt.command {
            return Err(refused());
        }
        custody.pending = None;
        data.catalog_expected
            .as_ref()
            .ok_or_else(refused)?
            .check(&floor)
            .map_err(catalog_error)?;
        let phase = import_floor_phase(receipt, &floor);
        data.catalog_expected = Some(floor);
        self.save(data, current, &phase)
    }

    /// Resume a retained vault candidate for the already published receipt.
    /// This can advance only its Catalog freshness floor; it creates no import,
    /// replaces no material and selects no pending protection-method change.
    pub fn resume_import_catalog_floor(
        directory: &Path,
        id: Id,
        current: Credential<'_>,
        request_id: Id,
    ) -> Result<Self> {
        let mut this = Self::open_import_payload_resume(directory, id, &current)?;
        this.resume_import_floor_candidate(&current, request_id, None)?;
        Ok(this)
    }
    fn resume_import_floor_candidate(
        &mut self,
        current: &Credential<'_>,
        request_id: Id,
        exchange: Option<&PendingImportBinding>,
    ) -> Result<()> {
        let mut data = self.load()?;
        let catalog = self.import_catalog(&data)?;
        let receipt = catalog
            .lookup_import_request(request_id)
            .map_err(catalog_error)?
            .ok_or_else(refused)?;
        let stored = self
            .read_import_record(&data, &receipt.command.metadata)?
            .ok_or_else(refused)?;
        if stored.command != receipt.command
            || exchange
                .is_some_and(|exact| !exact.matches(&stored.command, stored.minimum_required_until))
        {
            return Err(refused());
        }
        let floor = catalog.identity().map_err(catalog_error)?;
        let old_floor = data.catalog_expected.as_ref().ok_or_else(refused)?;
        old_floor.check(&floor).map_err(catalog_error)?;
        let mut generation = self.vault.generation();
        let custody = data.imports.as_mut().ok_or_else(refused)?;
        match &custody.pending {
            Some(pending)
                if pending.command == receipt.command
                    && pending.minimum_required_until == stored.minimum_required_until =>
            {
                custody.pending = None
            }
            Some(_) => return Err(refused()),
            None if *old_floor == floor => {
                generation = generation.checked_sub(1).ok_or_else(refused)?
            }
            None => return Err(refused()),
        }
        let mutation = payload_mutation(
            self.id,
            data.allocation.request_id,
            &import_floor_phase(receipt, &floor),
        );
        data.catalog_expected = Some(floor);
        let exact = encode(&data)?;
        self.vault
            .resume_payload(mutation, generation, current.unlock(), |_, candidate| {
                if candidate != exact.as_slice() {
                    return Err(vault::Error::Invalid);
                }
                Ok(())
            })
            .map_err(vault_error)?;
        self.load()?;
        Ok(())
    }

    /// Validates the actual no-follow saved spending carrier before any receipt
    /// or material publication. Both independent approvals must match exactly.
    pub fn import_spending_saved(
        &mut self,
        current: Credential<'_>,
        path: &Path,
        transfer: &SpendingTransferApproval,
        approval: &ImportedAccountApproval,
        checker: &OfflineChecker,
        helpers: &PinnedHelpers,
    ) -> Result<ImportedSpending> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        let receiver = self.receiving_identity(&data)?;
        Self::check_import_approval(
            approval,
            self.import_destination_for(&data),
            &receiver.to_public(),
        )?;
        self.import_spending(
            &current,
            data,
            ImportCarrier::Saved(path),
            &receiver,
            transfer,
            approval,
            checker,
            helpers,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn import_spending(
        &mut self,
        current: &Credential<'_>,
        mut data: Payload,
        carrier: ImportCarrier<'_>,
        receiver: &x25519::Identity,
        transfer: &SpendingTransferApproval,
        approval: &ImportedAccountApproval,
        checker: &OfflineChecker,
        helpers: &PinnedHelpers,
    ) -> Result<ImportedSpending> {
        let mut catalog = self.import_catalog(&data)?;
        if approval.origin != ImportedOrigin::Spending
            || transfer.expected.identity != approval.identity
            || transfer.expected.authority_digest != approval.authority_digest
            || transfer.binding.request_id != approval.request_id
            || transfer.binding.destination != approval.destination
            || transfer.binding.recipient != approval.recipient
        {
            return Err(refused());
        }
        let selected = match carrier {
            ImportCarrier::Saved(path) => {
                selected_spending::open_saved(path, receiver, transfer, checker)
            }
            ImportCarrier::Checked(bytes) => {
                selected_spending::open_envelope(bytes, receiver, transfer, checker)
            }
        }?;
        self.ensure_import_custody(&mut data, &catalog, current)?;
        let receipt = self.persist_import(
            &mut data,
            current,
            &mut catalog,
            approval,
            transfer.digest(),
            || selected.encode_authority(),
            transfer.expected.minimum_required_until,
            checker,
            helpers,
        )?;
        self.retain_import_catalog_floor(&mut data, current, &catalog, &receipt)?;
        Ok(ImportedSpending {
            receipt,
            _authority: selected,
        })
    }
    pub fn import_viewing_saved(
        &mut self,
        current: Credential<'_>,
        path: &Path,
        expected: &ImportExpectations,
        approval: &ImportedAccountApproval,
        checker: &OfflineChecker,
        helpers: &PinnedHelpers,
    ) -> Result<ImportedViewing> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        let receiver = self.receiving_identity(&data)?;
        Self::check_import_approval(
            approval,
            self.import_destination_for(&data),
            &receiver.to_public(),
        )?;
        self.import_viewing(
            &current,
            data,
            ImportCarrier::Saved(path),
            &receiver,
            expected,
            approval,
            hash(
                b"view-expected",
                &[approval.identity.digest(), expected.content_digest],
            ),
            None,
            checker,
            helpers,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn import_viewing(
        &mut self,
        current: &Credential<'_>,
        mut data: Payload,
        carrier: ImportCarrier<'_>,
        receiver: &x25519::Identity,
        expected: &ImportExpectations,
        approval: &ImportedAccountApproval,
        source_approval: Id,
        offered: Option<&view::Preview>,
        checker: &OfflineChecker,
        helpers: &PinnedHelpers,
    ) -> Result<ImportedViewing> {
        let mut catalog = self.import_catalog(&data)?;
        if approval.origin != ImportedOrigin::Viewing
            || expected.owner != approval.identity.owner
            || expected.context != context(approval.identity)
            || expected.content_digest != approval.authority_digest
        {
            return Err(refused());
        }
        let validated = carrier.read(view::MAX_CIPHERTEXT_BYTES, |bytes| {
            view::import(bytes, receiver, expected, helpers).map_err(|_| refused())
        })?;
        if offered.is_some_and(|preview| !validated.matches_preview(&receiver.to_public(), preview))
        {
            return Err(refused());
        }
        self.ensure_import_custody(&mut data, &catalog, current)?;
        let receipt = self.persist_import(
            &mut data,
            current,
            &mut catalog,
            approval,
            source_approval,
            || encode_view(&validated, helpers),
            0,
            checker,
            helpers,
        )?;
        self.retain_import_catalog_floor(&mut data, current, &catalog, &receipt)?;
        Ok(ImportedViewing {
            receipt,
            view: validated,
        })
    }

    /// The caller has authenticated CURRENT and checked the protected admitted
    /// exchange record and exact carrier. Select only an existing vault
    /// candidate for that local import, before reopening its native session.
    pub(crate) fn resume_exchange_import_vault(
        &mut self,
        current: &Credential<'_>,
        receiving: ExchangeReceiver<'_>,
        expected: &SelectedExchangeExpectation,
    ) -> Result<()> {
        let data = self.load()?;
        let approval = self.check_exchange_receiver(&data, &receiving, expected)?;
        if data.imports.is_none() {
            return self.resume_import_recipient_candidate(current);
        }
        let (source_approval, minimum_required_until) = match expected {
            SelectedExchangeExpectation::Spending(transfer) => {
                (transfer.digest(), transfer.expected.minimum_required_until)
            }
            SelectedExchangeExpectation::Viewing { .. } => (exchange_view_approval(expected)?, 0),
        };
        let exact = PendingImportBinding {
            metadata: metadata(data.allocation.scope, &approval),
            approval_digest: approval.digest(source_approval),
            minimum_required_until,
        };
        let catalog = self.import_catalog(&data)?;
        let request_id = receiving.request_id;
        let has_receipt = catalog
            .lookup_import_request(request_id)
            .map_err(catalog_error)?
            .is_some();
        drop(catalog);
        if has_receipt {
            self.resume_import_floor_candidate(current, request_id, Some(&exact))
        } else {
            self.resume_import_pending_candidate(current, request_id, Some(&exact))
        }
    }

    fn check_exchange_receiver(
        &self,
        data: &Payload,
        receiving: &ExchangeReceiver<'_>,
        expected: &SelectedExchangeExpectation,
    ) -> Result<ImportedAccountApproval> {
        let recipient = receiving.identity.to_public();
        if receiving.destination != self.import_destination_for(data)
            || receiving.scope != data.allocation.scope
        {
            return Err(refused());
        }
        expected.check_request(receiving.request_id, receiving.token, &recipient)?;
        let approval = expected.import_approval();
        Self::check_import_approval(&approval, receiving.token, &recipient)?;
        Ok(approval)
    }

    /// Narrow adapter used after native one-use exchange admission. The wire
    /// token stays in both approvals. Only the independently bound receiver
    /// selection changes, and the same Catalog transaction still owns import.
    pub(crate) fn import_exchange_selected(
        &mut self,
        current: Credential<'_>,
        receiving: ExchangeReceiver<'_>,
        expected: &SelectedExchangeExpectation,
        inner: &[u8],
        checker: &OfflineChecker,
        helpers: &PinnedHelpers,
    ) -> Result<SelectedExchangeImport> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        let approval = self.check_exchange_receiver(&data, &receiving, expected)?;
        let carrier = ImportCarrier::Checked(inner);
        match expected {
            SelectedExchangeExpectation::Spending(transfer) => self
                .import_spending(
                    &current,
                    data,
                    carrier,
                    receiving.identity,
                    transfer,
                    &approval,
                    checker,
                    helpers,
                )
                .map(SelectedExchangeImport::Spending),
            SelectedExchangeExpectation::Viewing { preview, .. } => self
                .import_viewing(
                    &current,
                    data,
                    carrier,
                    receiving.identity,
                    &view_expectations(preview),
                    &approval,
                    exchange_view_approval(expected)?,
                    Some(preview),
                    checker,
                    helpers,
                )
                .map(SelectedExchangeImport::Viewing),
        }
    }
    pub fn reopen_imported_spending(
        &self,
        current: Credential<'_>,
        expected: &SelectedSpendingExpected,
        checker: &OfflineChecker,
    ) -> Result<ImportedSpending> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        let catalog = self.import_catalog(&data)?;
        let receipt = catalog
            .import_receipt(&expected.identity)
            .map_err(catalog_error)?
            .ok_or_else(refused)?
            .clone();
        if receipt.command.metadata.origin != ImportedOrigin::Spending
            || receipt.command.metadata.authority_digest != expected.authority_digest
        {
            return Err(refused());
        }
        if data
            .imports
            .as_ref()
            .and_then(|i| i.pending.as_ref())
            .is_some_and(|p| p.command == receipt.command)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        let stored = self
            .read_import_record(&data, &receipt.command.metadata)?
            .ok_or_else(refused)?;
        if stored.command != receipt.command {
            return Err(refused());
        }
        let authority = SelectedSpending::decode_authority(&stored.material, expected, checker)?;
        Ok(ImportedSpending {
            receipt,
            _authority: authority,
        })
    }
    pub fn reopen_imported_viewing(
        &self,
        current: Credential<'_>,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
    ) -> Result<ImportedViewing> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        let catalog = self.import_catalog(&data)?;
        let identity = ImportedIdentity {
            owner: expected.owner,
            network: expected.context.network,
            configuration: expected.context.configuration,
            profile: expected.context.profile,
            genesis: expected.context.genesis,
        };
        let receipt = catalog
            .import_receipt(&identity)
            .map_err(catalog_error)?
            .ok_or_else(refused)?
            .clone();
        if receipt.command.metadata.origin != ImportedOrigin::Viewing
            || receipt.command.metadata.authority_digest != expected.content_digest
        {
            return Err(refused());
        }
        if data
            .imports
            .as_ref()
            .and_then(|i| i.pending.as_ref())
            .is_some_and(|p| p.command == receipt.command)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        let stored = self
            .read_import_record(&data, &receipt.command.metadata)?
            .ok_or_else(refused)?;
        if stored.command != receipt.command || stored.minimum_required_until != 0 {
            return Err(refused());
        }
        let view = decode_view(&stored.material, &receipt.command.metadata, helpers)?;
        Ok(ImportedViewing { receipt, view })
    }
    pub(crate) fn portable_import_materials(
        &self,
        catalog: &Catalog,
        checker: &OfflineChecker,
        helpers: &PinnedHelpers,
    ) -> Result<Vec<ImportedMaterialCapture>> {
        let data = self.load()?;
        if catalog.identity().map_err(catalog_error)?.scope != data.allocation.scope {
            return Err(refused());
        }
        if data
            .imports
            .as_ref()
            .is_some_and(ImportCustody::has_pending)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        let mut result = Vec::new();
        for receipt in catalog.imports().map_err(catalog_error)? {
            // The authenticated Catalog keeps this identity visible as known
            // uncovered; an absent or unusable secret never implies coverage.
            let Ok(Some(stored)) = self.read_import_record(&data, &receipt.command.metadata) else {
                continue;
            };
            if stored.command != receipt.command
                || validate_import_material(
                    &stored.material,
                    receipt,
                    stored.minimum_required_until,
                    checker,
                    helpers,
                )
                .is_err()
            {
                continue;
            }
            result.push(ImportedMaterialCapture {
                receipt: receipt.clone(),
                material: stored.material,
                minimum_required_until: stored.minimum_required_until,
            });
        }
        Ok(result)
    }
}
#[cfg(test)]
thread_local! {
    static FAIL_AFTER_MATERIAL_PUBLISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl ProtectedSetup {
    /// Separate continuation custody, never included in a portable body.
    pub(crate) fn portable_import_record_key(&self) -> Result<SelectedRecordKey> {
        let data = self.load()?;
        self.recipient_key(&data)
    }
    /// Pin each authenticated material's original file identity and content for
    /// before/after capture checks under the existing vault/Catalog leases.
    pub(crate) fn portable_import_source_binding(&self, catalog: &Catalog) -> Result<Id> {
        use std::os::unix::fs::MetadataExt;
        let data = self.load()?;
        if catalog.identity().map_err(catalog_error)?.scope != data.allocation.scope {
            return Err(refused());
        }
        let mut h = Sha256::new();
        h.update(b"CEC-W04-W05-IMPORT-SOURCE-v1\0");
        for receipt in catalog.imports().map_err(catalog_error)? {
            let path = self.material_path(&receipt.command.metadata);
            h.update(receipt.command.metadata.material_id);
            let before = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    h.update([0]);
                    continue;
                }
                Err(_) => return Err(refused()),
            };
            // Pin even corrupt ciphertext without accepting it. A symlink or
            // unbounded input never becomes an approved source locator.
            let bytes = files::read(&path, MAX_RECORD + OVERHEAD)?;
            let after = fs::symlink_metadata(&path).map_err(|_| refused())?;
            if (before.dev(), before.ino(), before.len()) != (after.dev(), after.ino(), after.len())
            {
                return Err(refused());
            }
            h.update([1]);
            h.update(after.dev().to_be_bytes());
            h.update(after.ino().to_be_bytes());
            h.update(after.len().to_be_bytes());
            h.update(Sha256::digest(bytes.as_slice()));
        }
        Ok(h.finalize().into())
    }

    #[cfg(test)]
    pub(crate) fn fail_next_import_after_material_publication() {
        FAIL_AFTER_MATERIAL_PUBLISH.with(|flag| flag.set(true));
    }

    /// Fresh local fixture creation only: genuine root/Catalog/Allocate, without
    /// pretending to enroll the resulting private financial identity.
    #[cfg(test)]
    pub(crate) fn allocate_private_initial(
        &mut self,
        current: Credential<'_>,
    ) -> Result<(Id, Receipt)> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let mut data = self.load()?;
        let path = self.directory.join("catalog");
        let mut catalog = match data.catalog_phase {
            CatalogPhase::NeverCreated => {
                match fs::symlink_metadata(&path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    _ => return Err(refused()),
                }
                data.catalog_phase = CatalogPhase::Creating;
                self.save(&data, &current, b"catalog-creating")?;
                Catalog::create_new(
                    &path,
                    StorageKey::from_bytes(data.catalog_key),
                    data.allocation.scope,
                )
                .map_err(catalog_error)?
            }
            CatalogPhase::Creating => match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Catalog::create_new(
                    &path,
                    StorageKey::from_bytes(data.catalog_key),
                    data.allocation.scope,
                )
                .map_err(catalog_error)?,
                _ => Catalog::open(
                    &path,
                    StorageKey::from_bytes(data.catalog_key),
                    data.allocation.scope,
                    data.catalog_expected.as_ref(),
                )
                .map_err(catalog_error)?,
            },
            CatalogPhase::Selected => Catalog::open(
                &path,
                StorageKey::from_bytes(data.catalog_key),
                data.allocation.scope,
                data.catalog_expected.as_ref(),
            )
            .map_err(catalog_error)?,
        };
        if data.catalog_phase == CatalogPhase::Creating {
            data.catalog_phase = CatalogPhase::Selected;
            data.catalog_expected = Some(catalog.identity().map_err(catalog_error)?);
            self.save(&data, &current, b"catalog-selected")?;
        }
        let receipt = catalog.execute(&data.allocation).map_err(catalog_error)?;
        if data
            .allocation_receipt
            .as_ref()
            .is_some_and(|old| old != &receipt)
        {
            return Err(refused());
        }
        let root = RootSecret::from_bytes(data.root);
        let account = AllocatedAccount::authenticate(
            &catalog,
            &root,
            data.allocation.scope,
            &receipt,
            receipt.path,
        )?;
        if data.allocation_receipt.is_none() {
            data.allocation_receipt = Some(receipt.clone());
            data.catalog_expected = Some(catalog.identity().map_err(catalog_error)?);
            self.save(&data, &current, b"allocated")?;
        }
        Ok((account.owner()?, receipt))
    }
    #[cfg(test)]
    pub(crate) fn allocate_private_sibling(
        &self,
        current: Credential<'_>,
        request_id: Id,
        namespace: Id,
        label: &str,
    ) -> Result<(Id, Receipt)> {
        self.vault
            .authenticate_current(current.unlock())
            .map_err(vault_error)?;
        let data = self.load()?;
        if data
            .imports
            .as_ref()
            .is_some_and(ImportCustody::has_pending)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        let mut catalog = self.import_catalog(&data)?;
        let action = Action::Allocate {
            version: DerivationVersion::DevV1,
            namespace,
            label: label.to_owned(),
        };
        let command =
            if let Some(old) = catalog.lookup_request(request_id).map_err(catalog_error)? {
                if old.command.action != action {
                    return Err(refused());
                }
                old.command.clone()
            } else {
                Command {
                    scope: data.allocation.scope,
                    request_id,
                    expected_generation: catalog.identity().map_err(catalog_error)?.generation,
                    action,
                }
            };
        let receipt = catalog.execute(&command).map_err(catalog_error)?;
        let root = RootSecret::from_bytes(data.root);
        let account = AllocatedAccount::authenticate(
            &catalog,
            &root,
            data.allocation.scope,
            &receipt,
            receipt.path,
        )?;
        Ok((account.owner()?, receipt))
    }
}

#[cfg(test)]
mod tests;
