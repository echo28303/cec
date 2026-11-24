//! Recipient-first private draft editing. The protected draft is the only
//! retained leg list. Acquired registry and receiving data grant no spending.
use super::*;
use crate::{
    native_amounts::{Amount, AmountProjection, Denomination, Precision},
    native_batch_import::{
        ImportDialect, ImportError, MAX_IMPORT_BYTES, MAX_IMPORT_FIELD_BYTES, MAX_IMPORT_ROWS,
        parse_import,
    },
    native_session::{PersonalRecordView, PersonalRecords, RecipientTrust, personal_record_view},
    native_share::VerifiedShareProposal,
    personal_records::{
        BatchTemplateLeg, MAX_BATCH_TEMPLATE_LEGS, PersonalAccount, PersonalMutation,
        PersonalMutationReceipt, PersonalValue,
    },
    pndr_api::{RepeatReceiving, memo_valid},
    pndr_send_contact::CheckedReceivingPolicy,
    protected_setup::{network_store::allocation_receipt_digest, personal::ActivityPersonalSource},
};
use cec_abci::genesis::ApplicationGenesis;
use cec_ledger::NetworkDescriptor;
use cec_nam::{amount::Atomic, note::NATIVE, registry::Registry};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    os::unix::fs::{FileExt, MetadataExt},
};
use zeroize::Zeroizing;

/// Local editor/preview row allowance. The separate 64 KiB encoded draft
/// budget still applies, including all original signed bytes and private text.
pub const MAX_BATCH_ROWS: usize = MAX_IMPORT_ROWS;

#[derive(Clone, PartialEq, Eq)]
pub struct BatchRowInput {
    pub recipient_root: String,
    pub asset_id: String,
    pub amount: String,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct BatchTerms {
    pub memo: String,
    pub private_note: String,
    pub selected_fee: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchRowError {
    InvalidRecipientId,
    RecipientUnaccepted,
    RecipientPolicyExpired,
    RecipientPolicyConflicted,
    RecipientPolicyUnavailable,
    ReceivingSelectionChanged,
    InvalidAssetId,
    AssetUnavailable,
    AmountRequired,
    InvalidAmount,
    DuplicateRecipientAsset,
}

pub struct BatchRowView {
    pub source_row: Option<usize>,
    pub input: BatchRowInput,
    pub errors: Vec<BatchRowError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchCapacity {
    RequiresInputPlanning,
    ExceedsOutputBound,
    ExceedsInputAssetBound,
    ResourceBoundUnestablished,
}

pub struct BatchLegView {
    pub asset: Id,
    pub amount: AmountProjection,
}

pub struct BatchRecipientView {
    pub root: Id,
    pub destination: Id,
    pub bundle: Id,
    pub policy: Id,
    pub legs: Vec<BatchLegView>,
}

pub struct BatchAssetTotal {
    pub asset: Id,
    pub amount: AmountProjection,
}

pub struct BatchSummary {
    pub recipient_count: usize,
    pub leg_count: usize,
    pub recipients: Vec<BatchRecipientView>,
    pub asset_totals: Vec<BatchAssetTotal>,
    pub cec_principal: Amount,
    pub selected_fee: Option<Amount>,
    /// Conditional arithmetic for one transaction at the selected fee.
    pub cec_funding: Option<Amount>,
    /// Requires a real plan. A storage or proof bound cannot supply this fact.
    pub transaction_count: Option<usize>,
    pub capacity: BatchCapacity,
    pub proof_input_bound: usize,
    pub proof_output_bound: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchDraftRevision {
    pub id: Id,
    pub revision: Id,
}

pub struct BatchPreviewData {
    pub rows: Vec<BatchRowView>,
    pub terms: BatchTerms,
    pub summary: Option<BatchSummary>,
    pub existing: Option<BatchDraftRevision>,
    /// Roots newly included if the proposed shared message is kept.
    pub added_audience: Vec<Id>,
    pub fits_draft_storage: bool,
    pub resolved_recipients: Vec<BatchResolvedRecipient>,
}

pub struct BatchResolvedRecipient {
    pub root: Id,
    pub destination: Id,
    pub bundle: Id,
    pub policy: Id,
    pub delivery_generation: u64,
    pub bundle_generation: u64,
    pub issued_at: u64,
    pub valid_until: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum BatchImportError {
    #[error(transparent)]
    Document(#[from] ImportError),
    #[error(transparent)]
    Wallet(#[from] WalletError),
}

#[derive(Clone, Copy)]
struct TemplateSource<'a> {
    records: &'a PersonalRecords,
    id: Id,
    revision: Id,
}

fn with_scoped_template<T>(
    wallet: &NativeWallet,
    session: &Session,
    account: &AccountRoute,
    source: &TemplateSource<'_>,
    action: impl FnOnce(&PersonalAccount, &[BatchTemplateLeg]) -> Result<T>,
) -> Result<T> {
    wallet.with_current_batch_template(
        session,
        source.records,
        source.id,
        source.revision,
        &account.identity.backend,
        |personal, legs| {
            check_template_account(account, personal)?;
            action(personal, legs)
        },
    )
}

fn check_template_account(account: &AccountRoute, personal: &PersonalAccount) -> Result<()> {
    let PersonalAccount::Derived {
        allocation,
        identity,
    } = personal
    else {
        return Err(WalletError::RecoveryGuarded);
    };
    let route = &account.identity;
    require(
        allocation_receipt_digest(allocation)? == route.allocation
            && allocation.command.scope.wallet_id == route.wallet
            && allocation.command.scope.root_ref == route.origin
            && identity.owner == route.owner
            && identity.network == route.context.network
            && identity.configuration == route.context.configuration
            && identity.profile == route.context.profile
            && identity.genesis == route.context.genesis,
    )
}

fn check_batch_template(account: &AccountRoute, value: &PersonalValue) -> Result<()> {
    let PersonalValue::BatchTemplate {
        account: source, ..
    } = value
    else {
        return Err(WalletError::UnknownOperation);
    };
    check_template_account(account, source)
}

#[derive(Clone, Copy)]
enum PreviewOrigin<'a> {
    Editor,
    Import(Id),
    Template(TemplateSource<'a>),
}

// Each opaque proposal binds private terms and origin inside the native owner.
// No serialization or Debug exposes the raw table, signed input or notes.
pub struct BatchPreview<'a> {
    editor: Id,
    account: Id,
    displayed: Cell<bool>,
    data: BatchPreviewData,
    fields: Option<DraftFields>,
    receiving_inputs: Option<Vec<ReceivingDraftInput>>,
    valid_until: Option<u64>,
    import: Option<Id>,
    proposal_digest: Id,
    template: Option<TemplateSource<'a>>,
    managed_composition: Option<ManagedBatchComposition>,
}

impl BatchPreview<'_> {
    pub fn managed_composition(&self) -> Option<ManagedBatchComposition> {
        if self.displayed.get() {
            self.managed_composition.clone()
        } else {
            None
        }
    }
}

pub struct BatchEditor<'a> {
    wallet: &'a NativeWallet,
    session: &'a Session,
    account: &'a AccountRoute,
    account_digest: Id,
    token: ViewToken,
    generation: u64,
    id: Id,
    reader: Id,
    cut: Id,
    registry: Registry,
    descriptor: NetworkDescriptor,
}

type Rows = Vec<(Option<usize>, BatchRowInput)>;
type EditorRecipientResult = std::result::Result<EditorRecipient, BatchRowError>;

struct EditorRecipient {
    policy: CheckedReceivingPolicy,
    original: Option<(Vec<u8>, ReceivingDraftInput)>,
}

impl EditorRecipient {
    fn exact_bytes(&self) -> &[u8] {
        self.original
            .as_ref()
            .map_or_else(|| self.policy.signed_bundle(), |(bytes, _)| bytes)
    }
}

struct ResolvedBatch {
    summary: BatchSummary,
    fields: DraftFields,
    receiving_inputs: Option<Vec<ReceivingDraftInput>>,
}

fn exact_id(text: &str) -> Option<Id> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    hex::decode(text).ok()?.try_into().ok()
}

fn exact_recipient(text: &str) -> Option<Id> {
    let root = exact_id(text)?;
    cec_crypto::pndr_contacts::ContactPublicKey::parse(root).ok()?;
    Some(root)
}

fn atoms(value: u128) -> Amount {
    Amount::from(Atomic(value))
}

fn import_rows(
    dialect: ImportDialect,
    bytes: &[u8],
) -> std::result::Result<(Rows, Id), ImportError> {
    let rows = parse_import(dialect, bytes)?
        .into_iter()
        .map(|row| {
            (
                Some(row.source_row),
                BatchRowInput {
                    recipient_root: row.recipient_root.into(),
                    asset_id: row.asset_id.into(),
                    amount: row.amount.into(),
                },
            )
        })
        .collect();
    let mut digest = Sha256::new();
    digest.update(b"CEC-S04-LOCAL-TABLE-v1\0");
    digest.update([match dialect {
        ImportDialect::Csv => 0,
        ImportDialect::Tsv => 1,
    }]);
    digest.update(bytes);
    Ok((rows, digest.finalize().into()))
}

fn read_import_file(file: File) -> std::result::Result<Zeroizing<Vec<u8>>, BatchImportError> {
    let metadata = file.metadata().map_err(|_| WalletError::Io)?;
    if !metadata.is_file() {
        return Err(WalletError::Permissions.into());
    }
    if metadata.len() > MAX_IMPORT_BYTES as u64 {
        return Err(ImportError::DocumentTooLarge.into());
    }
    let mut bytes = Zeroizing::new(vec![0; MAX_IMPORT_BYTES + 1]);
    let mut length = 0;
    while length < bytes.len() {
        match file.read_at(&mut bytes[length..], length as u64) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(WalletError::Io.into()),
        }
    }
    if length > MAX_IMPORT_BYTES {
        return Err(ImportError::DocumentTooLarge.into());
    }
    let after = file.metadata().map_err(|_| WalletError::Io)?;
    if metadata.len() != length as u64
        || after.len() != metadata.len()
        || (after.mtime(), after.mtime_nsec()) != (metadata.mtime(), metadata.mtime_nsec())
        || (after.ctime(), after.ctime_nsec()) != (metadata.ctime(), metadata.ctime_nsec())
    {
        return Err(WalletError::Io.into());
    }
    bytes.truncate(length);
    Ok(bytes)
}

impl NativeNetwork {
    fn batch_template_token(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<ViewToken> {
        wallet.check_account_capability_scope()?;
        self.selected_account_binding(wallet, session, account)?;
        let token = self.token()?;
        self.draft_scope(&token, account)?;
        require(!self.state.hide_amounts)?;
        Ok(token)
    }

    pub fn begin_batch_editor<'a>(
        &mut self,
        wallet: &'a NativeWallet,
        session: &'a Session,
        account: &'a AccountRoute,
        reader: &mut RecipientTrust,
        genesis: &ApplicationGenesis,
    ) -> Result<BatchEditor<'a>> {
        self.require_writable()?;
        let (token, account_digest, _, owner) = self.receiving_binding(wallet, session, account)?;
        wallet.check_recipient_trust(session, reader, self, &token)?;
        require(owner == reader.request_owner())?;
        let (registry, descriptor) = reader.batch_registry(genesis)?;
        let cut = reader.batch_selection()?;
        Denomination::select(&registry, descriptor.nam_context(), NATIVE).map_err(refused)?;
        self.batch_generation = self
            .batch_generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        let editor = BatchEditor {
            wallet,
            session,
            account,
            account_digest,
            token,
            generation: self.batch_generation,
            id: random()?,
            reader: reader.planning_identity(),
            cut,
            registry,
            descriptor,
        };
        editor.publish_current(self, || editor.id)?;
        Ok(editor)
    }
}

impl BatchEditor<'_> {
    fn check_scope(&self, network: &NativeNetwork) -> Result<()> {
        network.draft_scope(&self.token, self.account)?;
        self.account.check_wallet(self.wallet, self.session)?;
        require(self.generation == network.batch_generation)
    }

    fn check_reader(&self, network: &NativeNetwork, reader: &RecipientTrust) -> Result<()> {
        self.check_scope(network)?;
        require(reader.planning_identity() == self.reader && reader.batch_selection()? == self.cut)
    }

    // Hold the store lease and native lifecycle through render/copy only.
    fn publish_current<T>(&self, network: &NativeNetwork, f: impl FnOnce() -> T) -> Result<T> {
        self.check_scope(network)?;
        let (authority, session) = network.native()?;
        let store = network.store.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let expected = network
            .snapshot
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        authority
            .publish_session(session, || store.publish_snapshot(expected, f))
            .map_err(refused)?
    }

    fn existing<'n>(&self, network: &'n NativeNetwork) -> Result<Option<&'n Draft>> {
        let current = network
            .state
            .drafts
            .iter()
            .find(|d| d.account.same_source(&self.account.identity));
        if let Some(current) = current {
            require(current.account == self.account.identity)?;
        }
        Ok(current)
    }

    fn denomination(&self, asset: Id) -> Result<Denomination> {
        Denomination::select(&self.registry, self.descriptor.nam_context(), asset).map_err(refused)
    }

    pub fn preview(
        &self,
        network: &NativeNetwork,
        reader: &mut RecipientTrust,
        rows: &[BatchRowInput],
        terms: BatchTerms,
    ) -> Result<BatchPreview<'static>> {
        self.preview_rows(
            network,
            reader,
            editable_rows(rows)?,
            terms,
            PreviewOrigin::Editor,
        )
    }

    /// Revalidate a complete deliberate edit while preserving its original file
    /// digest or exact template revision. Edited rows have no file coordinates.
    pub fn revise<'a>(
        &self,
        network: &NativeNetwork,
        reader: &mut RecipientTrust,
        prior: &BatchPreview<'a>,
        rows: &[BatchRowInput],
        terms: BatchTerms,
    ) -> Result<BatchPreview<'a>> {
        require(prior.editor == self.id)?;
        let rows = editable_rows(rows)?;
        if let Some(template) = &prior.template {
            self.with_template(template, |_, _| {
                self.preview_rows(
                    network,
                    reader,
                    rows,
                    terms,
                    PreviewOrigin::Template(*template),
                )
            })
        } else {
            self.preview_rows(
                network,
                reader,
                rows,
                terms,
                prior
                    .import
                    .map_or(PreviewOrigin::Editor, PreviewOrigin::Import),
            )
        }
    }

    pub fn preview_import(
        &self,
        network: &NativeNetwork,
        reader: &mut RecipientTrust,
        dialect: ImportDialect,
        bytes: &[u8],
    ) -> std::result::Result<BatchPreview<'static>, BatchImportError> {
        self.check_reader(network, reader)?;
        let (rows, digest) = import_rows(dialect, bytes)?;
        Ok(self.preview_rows(
            network,
            reader,
            rows,
            BatchTerms::default(),
            PreviewOrigin::Import(digest),
        )?)
    }

    /// Read the trusted picker's regular file from the beginning. Positioned
    /// reads are independent of the shared cursor and never reopen a path.
    pub fn preview_file(
        &self,
        network: &NativeNetwork,
        reader: &mut RecipientTrust,
        dialect: ImportDialect,
        file: File,
    ) -> std::result::Result<BatchPreview<'static>, BatchImportError> {
        self.check_reader(network, reader)?;
        self.preview_import(network, reader, dialect, &read_import_file(file)?)
    }

    pub fn preview_template<'a>(
        &self,
        network: &NativeNetwork,
        reader: &mut RecipientTrust,
        records: &'a PersonalRecords,
        id: Id,
        revision: Id,
    ) -> Result<BatchPreview<'a>> {
        let source = TemplateSource {
            records,
            id,
            revision,
        };
        self.with_template(&source, |_, legs| {
            let rows = legs
                .iter()
                .map(|leg| {
                    let amount = match leg.amount {
                        None => String::new(),
                        Some(value) => self.denomination(leg.asset).map_or_else(
                            |_| value.to_string(),
                            |d| d.project(atoms(u128::from(value))).presentation.copy,
                        ),
                    };
                    (
                        None,
                        BatchRowInput {
                            recipient_root: hex::encode(leg.recipient),
                            asset_id: hex::encode(leg.asset),
                            amount,
                        },
                    )
                })
                .collect();
            self.preview_rows(
                network,
                reader,
                rows,
                BatchTerms::default(),
                PreviewOrigin::Template(source),
            )
        })
    }

    fn with_template<T>(
        &self,
        source: &TemplateSource<'_>,
        action: impl FnOnce(&PersonalAccount, &[crate::personal_records::BatchTemplateLeg]) -> Result<T>,
    ) -> Result<T> {
        with_scoped_template(self.wallet, self.session, self.account, source, action)
    }

    /// Reopen the protected draft through an independently authenticated owner.
    /// Old receiving bytes remain available via the protected draft view even
    /// when the current policy has changed. No fixed request is converted.
    pub fn reopen(
        &self,
        network: &NativeNetwork,
        reader: &mut RecipientTrust,
    ) -> Result<Option<BatchPreview<'static>>> {
        self.check_reader(network, reader)?;
        let Some(draft) = self.existing(network)? else {
            return self.publish_current(network, || None);
        };
        require(draft.fields.request_id.is_none())?;
        let rows = draft
            .fields
            .rows
            .iter()
            .map(|row| {
                let value = atoms(u128::from(row.payment.amount));
                let amount = exact_id(&row.payment.asset_hex)
                    .and_then(|asset| self.denomination(asset).ok())
                    .map_or_else(|| value.to_string(), |d| d.project(value).presentation.copy);
                (
                    None,
                    BatchRowInput {
                        recipient_root: row.payment.root_hex.clone(),
                        asset_id: row.payment.asset_hex.clone(),
                        amount,
                    },
                )
            })
            .collect();
        let terms = BatchTerms {
            memo: draft.fields.memo.clone(),
            private_note: draft.fields.private_note.clone(),
            selected_fee: draft.selected_fee(),
        };
        self.preview_rows(network, reader, rows, terms, PreviewOrigin::Editor)
            .map(Some)
    }

    fn preview_rows<'a>(
        &self,
        network: &NativeNetwork,
        reader: &mut RecipientTrust,
        rows: Rows,
        terms: BatchTerms,
        origin: PreviewOrigin<'a>,
    ) -> Result<BatchPreview<'a>> {
        self.check_reader(network, reader)?;
        let existing = self.existing(network)?;
        // A fixed, possibly payer-restricted request stays on its S01 route.
        if existing.is_some_and(|draft| draft.fields.request_id.is_some()) {
            return Err(WalletError::Request);
        }
        let time = reader.request_now()?;
        let mut preview = preview_rows(
            existing,
            rows,
            terms,
            |asset| self.denomination(asset).map(|value| value.precision()),
            |root| {
                let policy = match reader.batch_receiving(root, time) {
                    Ok(policy) => policy,
                    Err(WalletError::ContactExpired) => {
                        return Ok(Err(BatchRowError::RecipientPolicyExpired));
                    }
                    Err(WalletError::ContactConflicted) => {
                        return Ok(Err(BatchRowError::RecipientPolicyConflicted));
                    }
                    Err(WalletError::ContactUnavailable) => {
                        return Ok(Err(BatchRowError::RecipientPolicyUnavailable));
                    }
                    Err(WalletError::RecoveryGuarded | WalletError::Request) => {
                        return Ok(Err(BatchRowError::RecipientUnaccepted));
                    }
                    Err(error) => return Err(error),
                };
                if existing.is_some_and(|prior| {
                    prior.fields.rows.iter().any(|row| {
                        row.payment.root_hex == hex::encode(root)
                            && row.input != policy.signed_bundle()
                    })
                }) {
                    return Ok(Err(BatchRowError::ReceivingSelectionChanged));
                }
                Ok(Ok(EditorRecipient {
                    policy,
                    original: None,
                }))
            },
            Some(&self.descriptor),
            self.id,
            self.account_digest,
        )?;
        match origin {
            PreviewOrigin::Editor => (),
            PreviewOrigin::Import(digest) => preview.import = Some(digest),
            PreviewOrigin::Template(source) => preview.template = Some(source),
        }
        self.check_reader(network, reader)?;
        self.publish_current(network, || {
            check_expiry(reader, preview.valid_until)?;
            Ok(preview)
        })?
    }
}

#[allow(clippy::too_many_arguments)]
fn preview_rows<'a>(
    existing: Option<&Draft>,
    rows: Rows,
    terms: BatchTerms,
    denomination: impl Fn(Id) -> Result<Precision>,
    mut recipient: impl FnMut(Id) -> Result<EditorRecipientResult>,
    descriptor: Option<&NetworkDescriptor>,
    editor: Id,
    account: Id,
) -> Result<BatchPreview<'a>> {
    if rows.len() > MAX_BATCH_ROWS || terms.private_note.len() > 4096 {
        return Err(WalletError::Limit);
    }
    require(memo_valid(&terms.memo))?;
    let mut policies = BTreeMap::new();
    let mut counts = BTreeMap::new();
    for (_, row) in &rows {
        if let (Some(root), Some(asset)) = (exact_id(&row.recipient_root), exact_id(&row.asset_id))
        {
            *counts.entry((root, asset)).or_insert(0) += 1;
        }
    }
    let mut resolved = Vec::with_capacity(rows.len());
    let mut views = Vec::with_capacity(rows.len());
    for (source_row, input) in rows {
        let mut errors = Vec::new();
        let root = exact_recipient(&input.recipient_root);
        let asset = exact_id(&input.asset_id);
        let policy = if let Some(root) = root {
            if let std::collections::btree_map::Entry::Vacant(entry) = policies.entry(root) {
                let outcome = recipient(root)?;
                entry.insert(outcome);
            }
            match &policies[&root] {
                Ok(policy) => Some(policy),
                Err(error) => {
                    errors.push(*error);
                    None
                }
            }
        } else {
            errors.push(BatchRowError::InvalidRecipientId);
            None
        };
        let denomination = match asset {
            Some(asset) => match denomination(asset) {
                Ok(value) => Some(value),
                Err(_) => {
                    errors.push(BatchRowError::AssetUnavailable);
                    None
                }
            },
            None => {
                errors.push(BatchRowError::InvalidAssetId);
                None
            }
        };
        let amount = if input.amount.is_empty() {
            errors.push(BatchRowError::AmountRequired);
            None
        } else if denomination.is_none() {
            // Without authenticated precision validate only what can be
            // decided independently. No atoms from this probe are kept.
            if Precision::new(cec_nam::supply::MAX_PRECISION)
                .and_then(|precision| precision.parse_note(&input.amount))
                .is_err_and(|error| !matches!(error, crate::native_amounts::AmountError::Range))
                || input.amount.bytes().all(|b| matches!(b, b'0' | b'.'))
            {
                errors.push(BatchRowError::InvalidAmount);
            }
            None
        } else {
            denomination.as_ref().and_then(|denomination| {
                denomination
                    .parse_note(&input.amount)
                    .map_err(|_| {
                        errors.push(BatchRowError::InvalidAmount);
                    })
                    .ok()
            })
        };
        if root.zip(asset).is_some_and(|key| counts[&key] > 1) {
            errors.push(BatchRowError::DuplicateRecipientAsset);
        }
        if let (Some(policy), Some(asset), Some(precision), Some(amount)) =
            (policy, asset, denomination, amount)
        {
            resolved.push((policy.policy.root(), asset, precision, amount));
        }
        views.push(BatchRowView {
            source_row,
            input,
            errors,
        });
    }
    let (summary, fields, receiving_inputs) =
        if !resolved.is_empty() && views.iter().all(|row| row.errors.is_empty()) {
            let valid = summarize(&resolved, &policies, &terms, descriptor)?;
            (
                Some(valid.summary),
                Some(valid.fields),
                valid.receiving_inputs,
            )
        } else {
            (None, None, None)
        };
    let added_audience = match (existing, &summary) {
        (Some(draft), Some(summary)) if !draft.fields.memo.is_empty() && !terms.memo.is_empty() => {
            summary
                .recipients
                .iter()
                .filter_map(|r| {
                    (!draft
                        .fields
                        .rows
                        .iter()
                        .any(|row| exact_id(&row.payment.root_hex) == Some(r.root)))
                    .then_some(r.root)
                })
                .collect()
        }
        _ => Vec::new(),
    };
    let fits_draft_storage = match &fields {
        Some(fields) => batch_draft_storage_fits(fields, receiving_inputs.as_deref())?,
        None => false,
    };
    let valid_until = policies
        .values()
        .filter_map(|p| p.as_ref().ok())
        .map(|p| p.policy.valid_until())
        .min();
    let resolved_recipients = policies
        .values()
        .filter_map(|p| p.as_ref().ok())
        .map(|p| BatchResolvedRecipient {
            root: p.policy.root(),
            destination: p.policy.destination(),
            bundle: p.policy.bundle_id(),
            policy: p.policy.policy_commitment(),
            delivery_generation: p.policy.context().generation(),
            bundle_generation: p.policy.generation(),
            issued_at: p.policy.issued_at(),
            valid_until: p.policy.valid_until(),
        })
        .collect();
    let exact_input: Vec<_> = views
        .iter()
        .map(|row| {
            (
                row.source_row,
                &row.input.recipient_root,
                &row.input.asset_id,
                &row.input.amount,
            )
        })
        .collect();
    let proposal_digest = hash(&encode(&exact_input)?);
    let data = BatchPreviewData {
        rows: views,
        terms,
        summary,
        added_audience,
        fits_draft_storage,
        resolved_recipients,
        existing: existing.map(|d| BatchDraftRevision {
            id: d.id,
            revision: d.revision,
        }),
    };
    Ok(BatchPreview {
        editor,
        account,
        displayed: Cell::new(false),
        data,
        fields,
        receiving_inputs,
        valid_until,
        import: None,
        proposal_digest,
        template: None,
        managed_composition: None,
    })
}

pub(super) fn batch_draft_storage_fits(
    fields: &DraftFields,
    receiving_inputs: Option<&[ReceivingDraftInput]>,
) -> Result<bool> {
    let length = if let Some(inputs) = receiving_inputs.filter(|inputs| inputs.len() > 1) {
        encode(&(fields, inputs))?.len()
    } else {
        encode(fields)?.len()
    };
    Ok(length <= MAX_DRAFT_BYTES)
}

fn summarize(
    resolved: &[(Id, Id, Precision, u64)],
    policies: &BTreeMap<Id, EditorRecipientResult>,
    terms: &BatchTerms,
    descriptor: Option<&NetworkDescriptor>,
) -> Result<ResolvedBatch> {
    let fee = terms.selected_fee;
    let mut groups = BTreeMap::new();
    let mut totals = BTreeMap::new();
    let mut ordered_rows = Vec::new();
    let mut receiving_inputs = Vec::new();
    for (root, asset, precision, amount) in resolved {
        let recipient = policies[root].as_ref().map_err(refused)?;
        let policy = &recipient.policy;
        let (group, rows) = groups.entry(*root).or_insert_with(|| {
            (
                BatchRecipientView {
                    root: *root,
                    destination: policy.destination(),
                    bundle: policy.bundle_id(),
                    policy: policy.policy_commitment(),
                    legs: Vec::new(),
                },
                Vec::new(),
            )
        });
        group.legs.push(BatchLegView {
            asset: *asset,
            amount: precision.project(*asset, atoms(u128::from(*amount))),
        });
        let row = DraftRow {
            input: recipient.exact_bytes().to_vec(),
            payment: PaymentLeg {
                root_hex: hex::encode(root),
                asset_hex: hex::encode(asset),
                amount: *amount,
            },
        };
        if let Some((_, expected)) = recipient.original.as_ref() {
            ordered_rows.push(row);
            receiving_inputs.push(*expected);
        } else {
            rows.push(row);
        }
        let (_, total) = totals.entry(*asset).or_insert((*precision, 0u128));
        *total = total
            .checked_add(u128::from(*amount))
            .ok_or(WalletError::Arithmetic)?;
    }
    let principal = totals.get(&NATIVE).map_or(0, |(_, amount)| *amount);
    let cec_funding = fee
        .map(|fee| {
            principal
                .checked_add(u128::from(fee))
                .map(atoms)
                .ok_or(WalletError::Arithmetic)
        })
        .transpose()?;
    let input_bound = cec_nam::note::INPUTS;
    let output_bound = cec_nam::note::OUTPUTS;
    let minimum_assets =
        totals.len() + usize::from(fee.is_some_and(|fee| fee > 0) && principal == 0);
    let capacity = if resolved.len() > output_bound {
        BatchCapacity::ExceedsOutputBound
    } else if minimum_assets > input_bound {
        BatchCapacity::ExceedsInputAssetBound
    } else if !descriptor.is_some_and(|descriptor| {
        cec_ledger::fee_market::conservative_transfer_resources(descriptor)
            .is_ok_and(|bound| descriptor.resource_policy().check_capacity(bound).is_ok())
    }) {
        BatchCapacity::ResourceBoundUnestablished
    } else {
        BatchCapacity::RequiresInputPlanning
    };
    let (recipients, grouped_rows): (Vec<_>, Vec<_>) = groups.into_values().unzip();
    let receiving_inputs = (!receiving_inputs.is_empty()).then_some(receiving_inputs);
    let rows = if receiving_inputs.is_some() {
        require(ordered_rows.len() == resolved.len())?;
        ordered_rows
    } else {
        grouped_rows.into_iter().flatten().collect()
    };
    Ok(ResolvedBatch {
        summary: BatchSummary {
            recipient_count: recipients.len(),
            leg_count: resolved.len(),
            recipients,
            asset_totals: totals
                .into_iter()
                .map(|(asset, (d, amount))| BatchAssetTotal {
                    asset,
                    amount: d.project(asset, atoms(amount)),
                })
                .collect(),
            cec_principal: atoms(principal),
            selected_fee: fee.map(|fee| atoms(u128::from(fee))),
            cec_funding,
            transaction_count: None,
            capacity,
            proof_input_bound: input_bound,
            proof_output_bound: output_bound,
        },
        fields: DraftFields {
            rows,
            memo: terms.memo.clone(),
            private_note: terms.private_note.clone(),
            request_id: None,
            fee: terms.selected_fee.unwrap_or_default(),
        },
        receiving_inputs,
    })
}

impl BatchEditor<'_> {
    /// The callback renders/copies DATA only; it cannot call any native owner.
    pub fn publish<T>(
        &self,
        network: &NativeNetwork,
        reader: &mut RecipientTrust,
        preview: &BatchPreview<'_>,
        publish: impl FnOnce(&BatchPreviewData) -> T,
    ) -> Result<T> {
        let show = || {
            require(preview.editor == self.id)?;
            self.check_reader(network, reader)?;
            self.publish_current(network, || {
                check_expiry(reader, preview.valid_until)?;
                Ok(publish(&preview.data))
            })?
        };
        match &preview.template {
            Some(source) => self.with_template(source, |_, _| show()),
            None => show(),
        }
    }

    pub fn save(
        &self,
        network: &mut NativeNetwork,
        reader: &mut RecipientTrust,
        preview: &BatchPreview<'_>,
        choice: ShareDraftChoice,
        accept_added_audience: bool,
    ) -> Result<ShareDraftOutcome> {
        let mut apply = || {
            require(preview.editor == self.id)?;
            self.check_reader(network, reader)?;
            if preview.fields.is_none() {
                return Err(WalletError::Request);
            }
            if !preview.data.fits_draft_storage {
                return Err(WalletError::Limit);
            }
            if let (ShareDraftChoice::Create { .. }, Some(existing)) =
                (choice, preview.data.existing)
            {
                return self.publish_current(network, || ShareDraftOutcome::Existing {
                    id: existing.id,
                    revision: existing.revision,
                });
            }
            let (next, intent) = self.mutation(preview, choice, accept_added_audience)?;
            let (id, revision) = (next.id, next.revision);
            check_expiry(reader, preview.valid_until)?;
            network.install_draft(revision, intent, next)?;
            Ok(ShareDraftOutcome::Saved { id, revision })
        };
        match &preview.template {
            Some(source) => self.with_template(source, |_, _| apply()),
            None => apply(),
        }
    }

    /// Read back only the exact already selected mutation. A fresh editor can
    /// acknowledge a lost reply after a successor while keeping it selected.
    /// This never applies a stale preview or returns its private fields.
    pub fn retry(
        &self,
        network: &mut NativeNetwork,
        preview: &BatchPreview<'_>,
        choice: ShareDraftChoice,
        accept_added_audience: bool,
    ) -> Result<Option<ShareDraftOutcome>> {
        self.check_scope(network)?;
        let (next, intent) = self.mutation(preview, choice, accept_added_audience)?;
        let store = network.store.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let expected = network
            .snapshot
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let (authority, session) = network.native()?;
        authority
            .publish_session(session, || {
                let known = store.retry_intent(next.revision, intent)?;
                if let Some(known) = known {
                    require(known == *expected)?;
                    Ok(Some(ShareDraftOutcome::Duplicate {
                        id: next.id,
                        revision: next.revision,
                    }))
                } else {
                    Ok(None)
                }
            })
            .map_err(refused)?
    }

    fn mutation(
        &self,
        preview: &BatchPreview<'_>,
        choice: ShareDraftChoice,
        accepted: bool,
    ) -> Result<(Draft, Id)> {
        require(preview.account == self.account_digest)?;
        if !preview.data.added_audience.is_empty() && !accepted {
            return Err(WalletError::Request);
        }
        let (id, parent, revision) = draft_revision(preview, choice, self.account_digest)?;
        let fields = preview.fields.clone().ok_or(WalletError::Request)?;
        if !preview.data.fits_draft_storage {
            return Err(WalletError::Limit);
        }
        let next = Draft {
            id,
            parent,
            revision,
            fields,
            account: self.account.identity.clone(),
            repeat_payment: false,
            repeat_origin: None,
            composition: None,
            receiving_input: None,
            fixed_request_input: None,
            batch: Some(BatchDraft {
                fee_selected: preview.data.terms.selected_fee.is_some(),
                receiving_inputs: None,
            }),
        };
        let template = preview.template.as_ref().map(|t| (t.id, t.revision));
        let intent = hash(&encode(&(
            "batch-edit-v1",
            &next,
            preview.import,
            preview.proposal_digest,
            template,
            &preview.data.added_audience,
        ))?);
        Ok((next, intent))
    }
}

/// An asset denomination read from the current managed wallet's registry cut.
#[derive(Clone, Copy)]
pub struct BatchEditorAsset {
    pub asset: Id,
    pub precision: u8,
    pub held: bool,
}

#[derive(Clone)]
struct ManagedBatchSource {
    runtime: Id,
    wallet_id: Id,
    keyring: PathBuf,
    head: Id,
    chain_epoch: u64,
    asset_cut: crate::ordinary_balances::OrdinaryBalanceCut,
    nam_context: Id,
    checkpoint: crate::pndr_api::FeeCut,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ManagedCompositionOrigin {
    Import { digest: Id },
    Template { id: Id, revision: Id },
}

/// A displayed source is reusable for edited rows in the same native view and
/// exact draft parent. The host also retires it with its Send workspace.
#[derive(Clone)]
pub struct ManagedBatchComposition {
    token: ViewToken,
    account: Id,
    parent: Option<BatchDraftRevision>,
    origin: ManagedCompositionOrigin,
}

impl ManagedBatchComposition {
    pub fn import_digest(&self) -> Option<Id> {
        match self.origin {
            ManagedCompositionOrigin::Import { digest } => Some(digest),
            ManagedCompositionOrigin::Template { .. } => None,
        }
    }
}

/// Retained only inside the encrypted draft. Its exact source and reviewed
/// rows participate in the existing recoverable managed edit intent.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ManagedBatchProvenance {
    origin: ManagedCompositionOrigin,
    proposal: Id,
}

#[cfg(test)]
pub(super) fn test_import_provenance(
    dialect: ImportDialect,
    bytes: &[u8],
    proposal: Id,
) -> ManagedBatchProvenance {
    let (_, digest) = import_rows(dialect, bytes).unwrap();
    ManagedBatchProvenance {
        origin: ManagedCompositionOrigin::Import { digest },
        proposal,
    }
}

fn composition_storage_fits(
    fields: &DraftFields,
    inputs: &[ReceivingDraftInput],
    provenance: ManagedBatchProvenance,
) -> Result<bool> {
    Ok(encode(&(fields, inputs, provenance))?.len() <= MAX_DRAFT_BYTES)
}

pub(super) fn managed_composition_draft_valid(draft: &Draft) -> Result<bool> {
    let Some(provenance) = draft.composition else {
        return Ok(true);
    };
    let origin_valid = match provenance.origin {
        ManagedCompositionOrigin::Import { digest } => digest != [0; 32],
        ManagedCompositionOrigin::Template { id, revision } => id != [0; 32] && revision != [0; 32],
    };
    let inputs = draft
        .receiving_input
        .as_ref()
        .map(std::slice::from_ref)
        .or_else(|| draft.batch_receiving_inputs())
        .unwrap_or_default();
    Ok(is_managed_editor_draft(draft)
        && origin_valid
        && provenance.proposal != [0; 32]
        && draft.fields.request_id.is_none()
        && draft.selected_fee().is_none()
        && composition_storage_fits(&draft.fields, inputs, provenance)?)
}

/// The ordinary managed owner supplies the accepted policies and registry.
/// This editor does not acquire a second wallet writer or request a quote.
pub struct ManagedBatchEditor<'a> {
    wallet: &'a NativeWallet,
    session: Session,
    account: &'a AccountRoute,
    client: &'a RuntimeClient,
    token: ViewToken,
    account_digest: Id,
    id: Id,
    generation: u64,
    source: ManagedBatchSource,
    assets: Vec<BatchEditorAsset>,
    followed: BTreeSet<Id>,
}

/// An opaque local draft CAS. No consumer can forge the saved package or
/// transfer this prepared mutation to a different selection or editor.
pub struct PreparedBatchDraftEdit {
    token: ViewToken,
    generation: u64,
    source: ManagedBatchSource,
    receipt: DraftMutation,
    next: Draft,
    valid_until: u64,
    added_audience: bool,
}

impl PreparedBatchDraftEdit {
    pub fn receipt(&self) -> DraftMutation {
        self.receipt
    }
}

impl ManagedBatchSource {
    fn check_cut(&self, wallet: &NativeWallet) -> Result<()> {
        require(wallet.authority.chain_epoch().map_err(refused)? == self.chain_epoch)?;
        let current = wallet
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?
            .presentation_balance_cut_is_current(
                &self.asset_cut,
                self.nam_context,
                &self.checkpoint,
            )
            .map_err(refused)?;
        if !current {
            return Err(WalletError::NotSynchronized);
        }
        Ok(())
    }

    fn lease(&self) -> Result<File> {
        cec_abci::joint_head::lease_retained_publication(&self.keyring, self.head).map_err(refused)
    }
}

impl NativeNetwork {
    /// Present only current templates and relevant conflicts for this exact
    /// selected derived account, using the authenticated allocation receipt.
    pub fn managed_batch_templates<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        records: &PersonalRecords,
        publish: impl FnOnce(&PersonalAccount, &[PersonalRecordView]) -> T,
    ) -> Result<T> {
        let token = self.batch_template_token(wallet, session, account)?;
        let store = wallet.checked_activity_personal_store(session, records)?;
        let route = &account.identity;
        let source = ActivityPersonalSource {
            scope: cec_wallet_catalog::Scope {
                wallet_id: route.wallet,
                root_ref: route.origin,
            },
            allocation: route.allocation,
            identity: cec_wallet_catalog::ImportedIdentity {
                owner: route.owner,
                network: route.context.network,
                configuration: route.context.configuration,
                profile: route.context.profile,
                genesis: route.context.genesis,
            },
            backend: &route.backend,
        };
        let (source, snapshot, selection) = store.activity_snapshot(&source, || {
            wallet
                .checked_activity_personal_store(session, records)
                .map(|_| ())
        })?;
        let scoped = |value: &PersonalValue| matches!(value, PersonalValue::BatchTemplate { account, .. } if account == &source);
        let templates = snapshot
            .selected_records()
            .filter(|record| {
                if record.conflicted {
                    snapshot.record_origin(record.id).is_some_and(scoped)
                } else {
                    record.value.is_some_and(scoped)
                }
            })
            .map(|record| {
                personal_record_view(crate::personal_records::PersonalRecord {
                    id: record.id,
                    revision: record.revision,
                    value: record.value.cloned(),
                    conflicted: record.conflicted,
                })
            })
            .collect::<Vec<_>>();
        store.publish_activity_snapshot(&selection, || {
            self.publish_selected(&token, || publish(&source, &templates))
        })?
    }

    /// Only the exact selected account's BatchTemplate lineage may be
    /// changed by this guarded local metadata operation.
    #[allow(clippy::too_many_arguments)]
    pub fn mutate_managed_batch_template(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        records: &PersonalRecords,
        mutation: &PersonalMutation,
        mut admit: impl FnMut(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<PersonalMutationReceipt> {
        let token = self.batch_template_token(wallet, session, account)?;
        if let Some(value) = &mutation.value {
            check_batch_template(account, value)?;
        }
        let pin = self.original_protection_lease(&token)?;
        wallet.mutate_personal_records_matching_guarded(
            session,
            records,
            mutation,
            |value| check_batch_template(account, value.ok_or(WalletError::UnknownOperation)?),
            |select| {
                let _lease = pin()?;
                admit(select)
            },
        )
    }

    /// Reconcile the exact known template edit or recover the one authenticated
    /// pending template edit, including a tombstone, on a cold open.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_managed_batch_template(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        records: &PersonalRecords,
        expected: Option<&PersonalMutation>,
        mut admit: impl FnMut(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<Option<PersonalMutationReceipt>> {
        let token = self.batch_template_token(wallet, session, account)?;
        let pin = self.original_protection_lease(&token)?;
        wallet.recover_personal_mutation_matching_guarded(
            session,
            records,
            expected,
            |value| check_batch_template(account, value),
            |select| {
                let _lease = pin()?;
                admit(select)
            },
        )
    }

    pub fn begin_managed_batch_editor<'a>(
        &mut self,
        wallet: &'a NativeWallet,
        session: &Session,
        account: &'a AccountRoute,
        client: &'a RuntimeClient,
    ) -> Result<ManagedBatchEditor<'a>> {
        let (token, account_digest, wallet_id, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        self.draft_scope(&token, account)?;
        require(!self.state.hide_amounts)?;
        let existing = self.managed_batch_existing(account)?;
        let mut followed: Vec<_> = existing
            .into_iter()
            .flat_map(|draft| &draft.fields.rows)
            .filter_map(|row| exact_id(&row.payment.asset_hex))
            .filter(|asset| *asset != NATIVE)
            .collect();
        followed.sort_unstable();
        followed.dedup();
        let selection = crate::assets::AssetReadSelection {
            followed,
            detail: None,
            issuer_request: None,
        };
        wallet.check_managed_client(session, client)?;
        wallet.current_chain_observation(session).map_err(refused)?;
        let keyring = wallet.selected(session)?.financial_keyring();
        let head = cec_abci::joint_head::retained_selection_identity(&keyring).map_err(refused)?;
        let chain_epoch = wallet.authority.chain_epoch().map_err(refused)?;
        let assets = client.assets(selection.clone()).map_err(refused)?;
        let cut = &assets.balances.cut;
        require(
            assets.valid_for(&selection)
                && assets.balances.wallet_id == wallet_id
                && cut.network == context.network
                && cut.config == context.configuration
                && cut.profile == context.profile
                && cut.genesis == context.genesis,
        )?;
        wallet.check_managed_client(session, client)?;
        let source = ManagedBatchSource {
            runtime: client.managed_identity().map_err(refused)?,
            wallet_id,
            keyring,
            head,
            chain_epoch,
            asset_cut: assets.balances.cut,
            nam_context: assets.nam_context,
            checkpoint: assets
                .owner_checkpoint
                .ok_or(WalletError::RecoveryGuarded)?,
        };
        source.check_cut(wallet)?;
        let assets = assets
            .rows
            .into_iter()
            .filter_map(|row| {
                Some(BatchEditorAsset {
                    asset: row.asset,
                    precision: row.facts.precision()?,
                    held: row.held,
                })
            })
            .collect();
        self.publish_selected(&token, || source.lease().map(drop))??;
        self.batch_generation = self
            .batch_generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        Ok(ManagedBatchEditor {
            wallet,
            session: session.clone(),
            account,
            client,
            token,
            account_digest,
            id: random()?,
            generation: self.batch_generation,
            source,
            assets,
            followed: selection.followed.into_iter().collect(),
        })
    }

    fn managed_batch_existing(&self, account: &AccountRoute) -> Result<Option<&Draft>> {
        let draft = self
            .state
            .drafts
            .iter()
            .find(|draft| draft.account.same_source(&account.identity));
        if let Some(draft) = draft {
            require(
                draft.account == account.identity
                    && is_managed_editor_draft(draft)
                    && !self
                        .state
                        .app_drafts
                        .iter()
                        .any(|receipt| receipt.id == draft.id),
            )?;
        }
        Ok(draft)
    }

    #[cfg(test)]
    pub(crate) fn test_managed_batch_occupancy(&self, account: &AccountRoute) -> Result<bool> {
        self.managed_batch_existing(account)
            .map(|draft| draft.is_some())
    }

    /// Recover protected expectations even when a saved policy expired.
    /// The host must keep the returned DATA inside the native workspace guard.
    pub fn managed_batch_recipient_inputs(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        draft: &DraftView,
    ) -> Result<Vec<ReceivingDraftInput>> {
        self.draft_scope(token, account)?;
        self.publish_selected(token, || {
            let current = self
                .managed_batch_existing(account)?
                .ok_or(WalletError::RecoveryGuarded)?;
            require(
                matches!(draft.format, DraftFormat::ManagedBatch)
                    && current.id == draft.id
                    && current.revision == draft.revision
                    && current.fields == draft.fields,
            )?;
            Ok(current
                .batch_receiving_inputs()
                .ok_or(WalletError::RecoveryGuarded)?
                .to_vec())
        })?
    }

    /// Build exact borrowed inputs for the financial route, including
    /// independently captured destination and delivery generation per leg.
    pub fn managed_batch_inputs<'d>(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        draft: &'d DraftView,
    ) -> Result<Vec<SignedInput<'d>>> {
        self.managed_batch_recipient_inputs(token, account, draft)?
            .iter()
            .zip(&draft.fields.rows)
            .map(|(expected, row)| {
                input::ReceivingEnvelopeInput::new(
                    &row.input,
                    &row.payment.root_hex,
                    account.context(),
                    expected.destination,
                    expected.delivery_generation,
                )
                .map(SignedInput::ReceivingEnvelope)
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_managed_batch_draft(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        prepared: PreparedBatchDraftEdit,
        records: Option<&PersonalRecords>,
        accept_added_audience: bool,
        permit_write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let PreparedBatchDraftEdit {
            token,
            generation,
            source,
            receipt,
            next,
            valid_until,
            added_audience,
        } = prepared;
        self.draft_scope(&token, account)?;
        require(
            account.digest()? == receipt.source
                && next.account == account.identity
                && !self.state.hide_amounts
                && generation == self.batch_generation
                && (!added_audience || accept_added_audience),
        )?;
        wallet.check_managed_client(session, client)?;
        require(client.managed_identity().map_err(refused)? == source.runtime)?;
        source.check_cut(wallet)?;
        let existing = self.managed_batch_existing(account)?;
        require(managed_draft_successor(existing, &next))?;
        let composition = next.composition;
        let handoff = existing
            .map(|old| send_handoff::ReceivingSendRoute::for_draft(account, old))
            .transpose()?
            .flatten();
        if let Some(route) = &handoff {
            route.require_absent()?;
        }
        let mut state = self.state.clone();
        if let Some(old) = existing {
            if old.batch.is_some() {
                self.require_batch_unhanded(account, old.id, old.revision)?;
            }
            let index = state
                .drafts
                .iter()
                .position(|entry| entry.id == old.id)
                .ok_or(WalletError::RecoveryGuarded)?;
            state.drafts[index] = next;
        } else {
            require(!state.app_drafts.iter().any(|receipt| receipt.id == next.id))?;
            state.drafts.push(next);
        }
        let commit = || {
            self.commit_checked_draft(
                receipt.operation,
                receipt.intent,
                state,
                || {
                    permit_write()?;
                    require(
                        wallet.authority.chain_epoch().map_err(refused)? == source.chain_epoch,
                    )?;
                    let lease = source.lease()?;
                    check_managed_batch_expiry(valid_until)?;
                    Ok(lease)
                },
                handoff,
                None,
            )
        };
        match composition.map(|data| data.origin) {
            Some(ManagedCompositionOrigin::Template { id, revision }) => with_scoped_template(
                wallet,
                session,
                account,
                &TemplateSource {
                    records: records.ok_or(WalletError::RecoveryGuarded)?,
                    id,
                    revision,
                },
                |_, _| commit(),
            ),
            _ => commit(),
        }
    }

    pub(super) fn managed_batch_draft_intent(next: &Draft) -> Result<Id> {
        Ok(hash(&encode(&("managed-batch-draft-edit-v1", next))?))
    }
}

impl ManagedBatchEditor<'_> {
    pub fn assets(&self) -> &[BatchEditorAsset] {
        &self.assets
    }

    pub fn precision(&self, asset: Id) -> Result<u8> {
        self.assets
            .iter()
            .find(|row| row.asset == asset)
            .map(|row| row.precision)
            .ok_or(WalletError::Request)
    }

    fn follow_rows(&mut self, rows: impl Iterator<Item = Id>) -> Result<()> {
        let mut followed = self.followed.clone();
        followed.extend(rows.filter(|asset| self.precision(*asset).is_err()));
        if followed == self.followed {
            return Ok(());
        }
        let selection = crate::assets::AssetReadSelection {
            followed: followed.iter().copied().collect(),
            detail: None,
            issuer_request: None,
        };
        let snapshot = self.client.assets(selection.clone()).map_err(refused)?;
        if snapshot.balances.cut != self.source.asset_cut
            || snapshot.owner_checkpoint.as_ref() != Some(&self.source.checkpoint)
        {
            return Err(WalletError::NotSynchronized);
        }
        require(
            snapshot.valid_for(&selection)
                && snapshot.balances.wallet_id == self.source.wallet_id
                && snapshot.nam_context == self.source.nam_context,
        )?;
        self.assets = snapshot
            .rows
            .into_iter()
            .filter_map(|row| {
                Some(BatchEditorAsset {
                    asset: row.asset,
                    precision: row.facts.precision()?,
                    held: row.held,
                })
            })
            .collect();
        self.followed = followed;
        Ok(())
    }

    fn check(&self, network: &NativeNetwork) -> Result<()> {
        network.draft_scope(&self.token, self.account)?;
        self.client.check_live().map_err(refused)?;
        require(
            !network.state.hide_amounts
                && network.batch_generation == self.generation
                && self.wallet.authority.chain_epoch().map_err(refused)? == self.source.chain_epoch,
        )
    }

    pub fn template_legs(&mut self, rows: &[BatchRowInput]) -> Result<Vec<BatchTemplateLeg>> {
        require(!rows.is_empty() && rows.len() <= MAX_BATCH_TEMPLATE_LEGS)?;
        editable_rows(rows)?;
        self.follow_rows(rows.iter().filter_map(|row| exact_id(&row.asset_id)))?;
        let mut identities = BTreeSet::new();
        rows.iter()
            .map(|row| {
                let recipient = exact_recipient(&row.recipient_root).ok_or(WalletError::Request)?;
                let asset = exact_id(&row.asset_id).ok_or(WalletError::Request)?;
                let precision = Precision::new(self.precision(asset)?).map_err(refused)?;
                require(identities.insert((recipient, asset)))?;
                let amount = if row.amount.is_empty() {
                    None
                } else {
                    Some(precision.parse_note(&row.amount).map_err(refused)?)
                };
                Ok(BatchTemplateLeg {
                    recipient,
                    asset,
                    amount,
                })
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn preview_template<'p>(
        &mut self,
        network: &NativeNetwork,
        session: &Session,
        records: &'p PersonalRecords,
        id: Id,
        revision: Id,
        recipients: &[&VerifiedShareProposal],
    ) -> Result<BatchPreview<'p>> {
        self.check(network)?;
        let source = TemplateSource {
            records,
            id,
            revision,
        };
        let legs = with_scoped_template(self.wallet, session, self.account, &source, |_, legs| {
            Ok(legs.to_vec())
        })?;
        self.follow_rows(legs.iter().map(|leg| leg.asset))?;
        let rows = legs
            .iter()
            .map(|leg| {
                let amount = match leg.amount {
                    Some(amount) => self
                        .precision(leg.asset)
                        .and_then(|p| Precision::new(p).map_err(refused))
                        .map_or_else(
                            |_| String::new(),
                            |p| p.format(atoms(u128::from(amount))).copy,
                        ),
                    None => String::new(),
                };
                (
                    None,
                    BatchRowInput {
                        recipient_root: hex::encode(leg.recipient),
                        asset_id: hex::encode(leg.asset),
                        amount,
                    },
                )
            })
            .collect();
        self.preview_managed_rows(
            network,
            rows,
            BatchTerms::default(),
            recipients,
            Some(ManagedCompositionOrigin::Template { id, revision }),
            Some(source),
        )
    }

    pub fn preview_file(
        &mut self,
        network: &NativeNetwork,
        dialect: ImportDialect,
        file: File,
        recipients: &[&VerifiedShareProposal],
    ) -> std::result::Result<BatchPreview<'static>, BatchImportError> {
        self.check(network)?;
        let (rows, digest) = import_rows(dialect, &read_import_file(file)?)?;
        Ok(self.preview_managed_rows(
            network,
            rows,
            BatchTerms::default(),
            recipients,
            Some(ManagedCompositionOrigin::Import { digest }),
            None,
        )?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revise_composition<'p>(
        &mut self,
        network: &NativeNetwork,
        session: &Session,
        records: Option<&'p PersonalRecords>,
        origin: &ManagedBatchComposition,
        rows: &[BatchRowInput],
        terms: BatchTerms,
        recipients: &[&VerifiedShareProposal],
    ) -> Result<BatchPreview<'p>> {
        self.check(network)?;
        network.draft_scope(&origin.token, self.account)?;
        let existing = network.managed_batch_existing(self.account)?;
        require(
            origin.account == self.account_digest
                && origin.parent
                    == existing.map(|draft| BatchDraftRevision {
                        id: draft.id,
                        revision: draft.revision,
                    }),
        )?;
        let template = match origin.origin {
            ManagedCompositionOrigin::Template { id, revision } => {
                let source = TemplateSource {
                    records: records.ok_or(WalletError::RecoveryGuarded)?,
                    id,
                    revision,
                };
                with_scoped_template(self.wallet, session, self.account, &source, |_, _| Ok(()))?;
                Some(source)
            }
            ManagedCompositionOrigin::Import { .. } => None,
        };
        self.preview_managed_rows(
            network,
            editable_rows(rows)?,
            terms,
            recipients,
            Some(origin.origin),
            template,
        )
    }

    pub fn reopen(&mut self, network: &NativeNetwork) -> Result<Option<BatchPreview<'static>>> {
        self.check(network)?;
        let Some(draft) = network.managed_batch_existing(self.account)? else {
            return Ok(None);
        };
        let rows: Vec<_> = draft
            .fields
            .rows
            .iter()
            .map(|row| {
                let atoms = atoms(u128::from(row.payment.amount));
                let amount = exact_id(&row.payment.asset_hex)
                    .and_then(|asset| self.precision(asset).ok())
                    .and_then(|precision| Precision::new(precision).ok())
                    .map_or_else(
                        || atoms.to_string(),
                        |precision| precision.format(atoms).copy,
                    );
                BatchRowInput {
                    recipient_root: row.payment.root_hex.clone(),
                    asset_id: row.payment.asset_hex.clone(),
                    amount,
                }
            })
            .collect();
        self.preview(
            network,
            &rows,
            BatchTerms {
                memo: draft.fields.memo.clone(),
                private_note: draft.fields.private_note.clone(),
                selected_fee: draft.selected_fee(),
            },
            &[],
        )
        .map(Some)
    }

    pub fn preview(
        &mut self,
        network: &NativeNetwork,
        rows: &[BatchRowInput],
        terms: BatchTerms,
        recipients: &[&VerifiedShareProposal],
    ) -> Result<BatchPreview<'static>> {
        self.preview_managed_rows(network, editable_rows(rows)?, terms, recipients, None, None)
    }

    fn preview_managed_rows<'p>(
        &mut self,
        network: &NativeNetwork,
        rows: Rows,
        terms: BatchTerms,
        recipients: &[&VerifiedShareProposal],
        origin: Option<ManagedCompositionOrigin>,
        template: Option<TemplateSource<'p>>,
    ) -> Result<BatchPreview<'p>> {
        self.check(network)?;
        let existing = network.managed_batch_existing(self.account)?;
        if origin.is_some() {
            require(terms.selected_fee.is_none())?;
        }
        self.follow_rows(rows.iter().filter_map(|(_, row)| exact_id(&row.asset_id)))?;
        require(recipients.len() <= MAX_BATCH_ROWS)?;
        let now = managed_batch_now()?;
        let mut offered = BTreeMap::new();
        for proposal in recipients {
            let root = proposal.receiving().root();
            if rows
                .iter()
                .any(|(_, row)| exact_id(&row.recipient_root) == Some(root))
            {
                require(offered.insert(root, *proposal).is_none())?;
            }
        }
        let suggested_legs = self.composition_legs(&rows, origin);
        let mut preview = preview_rows(
            existing,
            rows,
            terms,
            |asset| Precision::new(self.precision(asset)?).map_err(refused),
            |root| {
                let retained;
                let proposal = if let Some(proposal) = offered.get(&root) {
                    *proposal
                } else if let Some((row, expected)) = saved_recipient(existing, root) {
                    let signed =
                        SignedInput::ReceivingEnvelope(input::ReceivingEnvelopeInput::new(
                            &row.input,
                            &row.payment.root_hex,
                            self.account.context(),
                            expected.destination,
                            expected.delivery_generation,
                        )?);
                    retained = match signed.verify_receiving_envelope(now) {
                        Ok(proposal) => proposal,
                        Err(_) => return Ok(Err(BatchRowError::RecipientPolicyUnavailable)),
                    };
                    &retained
                } else if let Some(leg) = suggested_legs.get(&root) {
                    return self.resolve_managed_composition(leg, root, now);
                } else {
                    return Ok(Err(BatchRowError::RecipientUnaccepted));
                };
                self.resolve_recipient(proposal, now)
            },
            None,
            self.id,
            self.account_digest,
        )?;
        if let (Some(origin), Some(fields), Some(inputs)) = (
            origin,
            preview.fields.as_ref(),
            preview.receiving_inputs.as_deref(),
        ) {
            preview.data.fits_draft_storage &= composition_storage_fits(
                fields,
                inputs,
                ManagedBatchProvenance {
                    origin,
                    proposal: preview.proposal_digest,
                },
            )?;
        }
        preview.template = template;
        preview.managed_composition = origin.map(|origin| ManagedBatchComposition {
            token: self.token.clone(),
            account: self.account_digest,
            parent: preview.data.existing,
            origin,
        });
        self.check(network)?;
        network.publish_selected(&self.token, || {
            let _lease = self.source.lease()?;
            Ok(preview)
        })?
    }

    fn composition_legs(
        &self,
        rows: &Rows,
        origin: Option<ManagedCompositionOrigin>,
    ) -> BTreeMap<Id, PaymentLeg> {
        let mut legs = BTreeMap::new();
        if origin.is_some() {
            for (_, row) in rows {
                let valid = || {
                    let root = exact_recipient(&row.recipient_root)?;
                    let asset = exact_id(&row.asset_id)?;
                    let precision = Precision::new(self.precision(asset).ok()?).ok()?;
                    let amount = precision.parse_note(&row.amount).ok()?;
                    Some((
                        root,
                        PaymentLeg {
                            root_hex: row.recipient_root.clone(),
                            asset_hex: row.asset_id.clone(),
                            amount,
                        },
                    ))
                };
                if let Some((root, leg)) = valid() {
                    legs.entry(root).or_insert(leg);
                }
            }
        }
        legs
    }

    fn resolve_managed_composition(
        &self,
        leg: &PaymentLeg,
        root: Id,
        now: u64,
    ) -> Result<EditorRecipientResult> {
        use cec_crypto::{
            pndr_contacts::ContactPublicKey,
            pndr_nd1::{Context as DeliveryContext, Purpose},
        };
        let Ok(observation) = self.client.repeat_recipient(leg) else {
            return Ok(Err(BatchRowError::RecipientPolicyUnavailable));
        };
        if observation.private_selection != self.source.head || observation.leg != *leg {
            return Err(WalletError::NotSynchronized);
        }
        let (encoded, destination, generation, checked_at, valid_until) =
            match observation.receiving {
                RepeatReceiving::Current {
                    receiving_package_b64,
                    destination,
                    delivery_generation,
                    checked_at,
                    valid_until,
                } => (
                    receiving_package_b64,
                    destination,
                    delivery_generation,
                    checked_at,
                    valid_until,
                ),
                RepeatReceiving::NeedsCurrentRecipient => {
                    return Ok(Err(BatchRowError::RecipientUnaccepted));
                }
                RepeatReceiving::AssetUnavailable => {
                    return Err(WalletError::NotSynchronized);
                }
            };
        let checked_now = now.max(managed_batch_now()?);
        if checked_now < checked_at || checked_now >= valid_until {
            return Ok(Err(BatchRowError::RecipientPolicyExpired));
        }
        let bytes = cec_api::decode(&encoded, crate::receiving_package::MAX_PACKAGE_BYTES)
            .map_err(refused)?;
        let account = self.account.context();
        let context = DeliveryContext::new(
            account.network,
            account.configuration,
            account.profile,
            account.genesis,
            Purpose::Delivery,
            1,
            generation,
        )
        .map_err(refused)?;
        let envelope = crate::native_share::encode_complete_receiving(&bytes).map_err(refused)?;
        let verified = crate::native_share::verify_complete_receiving(
            &envelope,
            ContactPublicKey::parse(root).map_err(refused)?,
            &context,
            destination,
            checked_now,
        )
        .map_err(refused)?;
        require(verified.receiving().valid_until() == valid_until)?;
        self.resolve_recipient(&verified, checked_now)
    }

    fn resolve_recipient(
        &self,
        proposal: &VerifiedShareProposal,
        now: u64,
    ) -> Result<EditorRecipientResult> {
        use crate::pndr_api::{ContactAcceptanceState, Response};
        let receiving = proposal.receiving();
        let context = receiving.context();
        let account = self.account.context();
        if proposal.fixed_request().is_some()
            || receiving.generation() != 1
            || context.network() != account.network
            || context.config() != account.configuration
            || context.profile() != account.profile
            || context.genesis() != account.genesis
        {
            return Ok(Err(BatchRowError::RecipientPolicyUnavailable));
        }
        if proposal.ensure_current(now).is_err() {
            return Ok(Err(BatchRowError::RecipientPolicyExpired));
        }
        let root_hex = hex::encode(receiving.root());
        let response = self.client.contact_payment(Command::PreviewContact {
            label: format!("Recipient {root_hex}"),
            root_hex: root_hex.clone(),
            history_b64: receiving
                .records()
                .iter()
                .map(|record| cec_api::encode(record))
                .collect(),
        });
        let Ok(Response::ContactPreview { review, acceptance }) = response else {
            return Ok(Err(BatchRowError::RecipientPolicyUnavailable));
        };
        if review.root_hex != root_hex
            || review.network_hex != hex::encode(account.network)
            || review.config_hex != hex::encode(account.configuration)
            || review.profile_hex != hex::encode(account.profile)
            || review.genesis_hex != hex::encode(account.genesis)
            || review.destination_hex != hex::encode(receiving.destination())
            || review.bundle_id_hex != hex::encode(receiving.bundle_id())
            || review.bundle_generation != receiving.generation()
            || review.policy_commitment_hex != hex::encode(receiving.policy_commitment())
            || review.delivery_generation != receiving.delivery_generation()
            || review.issued_at != receiving.issued_at()
            || review.valid_until != receiving.valid_until()
            || review.history_id_hex
                != hex::encode(crate::pndr_send_contact::contact_history_id(
                    receiving.records(),
                )?)
        {
            return Ok(Err(BatchRowError::ReceivingSelectionChanged));
        }
        if acceptance != ContactAcceptanceState::CurrentAccepted {
            return Ok(Err(BatchRowError::RecipientUnaccepted));
        }
        Ok(Ok(EditorRecipient {
            policy: receiving.checked_policy().clone(),
            original: Some((
                proposal.bytes().to_vec(),
                ReceivingDraftInput {
                    destination: receiving.destination(),
                    delivery_generation: receiving.delivery_generation(),
                },
            )),
        }))
    }

    pub fn publish<T>(
        &self,
        network: &NativeNetwork,
        preview: &BatchPreview<'_>,
        publish: impl FnOnce(&BatchPreviewData) -> T,
    ) -> Result<T> {
        self.check(network)?;
        require(preview.editor == self.id)?;
        self.source.check_cut(self.wallet)?;
        let show = || {
            network.publish_selected(&self.token, || {
                let _lease = self.source.lease()?;
                if let Some(until) = preview.valid_until {
                    check_managed_batch_expiry(until)?;
                }
                let result = publish(&preview.data);
                preview.displayed.set(true);
                Ok(result)
            })?
        };
        match &preview.template {
            Some(template) => with_scoped_template(
                self.wallet,
                &self.session,
                self.account,
                template,
                |_, _| show(),
            ),
            None => show(),
        }
    }

    pub fn prepare_save(
        &self,
        network: &NativeNetwork,
        preview: &BatchPreview<'_>,
        choice: ShareDraftChoice,
    ) -> Result<PreparedBatchDraftEdit> {
        self.check(network)?;
        require(
            preview.editor == self.id
                && preview.account == self.account_digest
                && preview.displayed.get(),
        )?;
        require(preview.data.fits_draft_storage)?;
        let (id, parent, revision) = draft_revision(preview, choice, self.account_digest)?;
        let fields = preview.fields.clone().ok_or(WalletError::Request)?;
        let mut inputs = preview
            .receiving_inputs
            .clone()
            .ok_or(WalletError::Request)?;
        let (receiving_input, batch) = if inputs.len() == 1 {
            require(preview.data.terms.selected_fee.is_none())?;
            (inputs.pop(), None)
        } else {
            require(inputs.len() == fields.rows.len() && inputs.len() > 1)?;
            (
                None,
                Some(BatchDraft {
                    fee_selected: preview.data.terms.selected_fee.is_some(),
                    receiving_inputs: Some(inputs),
                }),
            )
        };
        let next = Draft {
            id,
            revision,
            parent,
            account: self.account.identity.clone(),
            fields,
            batch,
            repeat_payment: false,
            repeat_origin: None,
            receiving_input,
            fixed_request_input: None,
            composition: preview.managed_composition.as_ref().map(|origin| {
                ManagedBatchProvenance {
                    origin: origin.origin,
                    proposal: preview.proposal_digest,
                }
            }),
        };
        let existing = network.managed_batch_existing(self.account)?;
        require(managed_draft_successor(existing, &next))?;
        let valid_until = preview.valid_until.ok_or(WalletError::Request)?;
        check_managed_batch_expiry(valid_until)?;
        let intent = NativeNetwork::managed_batch_draft_intent(&next)?;
        Ok(PreparedBatchDraftEdit {
            token: self.token.clone(),
            generation: self.generation,
            source: self.source.clone(),
            receipt: DraftMutation {
                operation: revision,
                source: self.account_digest,
                intent,
            },
            next,
            valid_until,
            added_audience: !preview.data.added_audience.is_empty(),
        })
    }
}

fn saved_recipient(existing: Option<&Draft>, root: Id) -> Option<(&DraftRow, ReceivingDraftInput)> {
    let draft = existing?;
    let root = hex::encode(root);
    let index = draft
        .fields
        .rows
        .iter()
        .position(|row| row.payment.root_hex == root)?;
    let input = draft
        .receiving_input
        .or_else(|| draft.batch_receiving_inputs()?.get(index).copied())?;
    Some((&draft.fields.rows[index], input))
}

fn is_managed_editor_draft(draft: &Draft) -> bool {
    !draft.repeat_payment
        && draft.fixed_request_input.is_none()
        && (draft.receiving_input.is_some() || draft.batch_receiving_inputs().is_some())
}

pub(super) fn managed_draft_successor(old: Option<&Draft>, next: &Draft) -> bool {
    if !is_managed_editor_draft(next) {
        return false;
    }
    match old {
        None => {
            next.parent.is_none()
                && (next.batch_receiving_inputs().is_some() || next.composition.is_some())
        }
        Some(old) => {
            if !is_managed_editor_draft(old)
                || old.id != next.id
                || next.parent != Some(old.revision)
                || old.account != next.account
            {
                return false;
            }
            if next.composition.is_some() {
                // The sourced proposal is a deliberately displayed replacement
                // submitted against the exact parent. Ordinary expansion below
                // still retains its original first leg and private note.
                return true;
            }
            match (old.receiving_input, next.batch_receiving_inputs()) {
                (Some(first), Some(inputs)) => {
                    inputs.first() == Some(&first)
                        && old.fields.rows.first() == next.fields.rows.first()
                        && old.fields.private_note == next.fields.private_note
                        && (old.fields.memo == next.fields.memo || next.fields.memo.is_empty())
                }
                (Some(_), None) => false,
                _ => true,
            }
        }
    }
}

fn managed_batch_now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(refused)
}

fn check_managed_batch_expiry(until: u64) -> Result<()> {
    if managed_batch_now()? >= until {
        return Err(WalletError::ContactExpired);
    }
    Ok(())
}

fn draft_revision(
    preview: &BatchPreview<'_>,
    choice: ShareDraftChoice,
    account: Id,
) -> Result<(Id, Option<Id>, Id)> {
    let (id, parent, revision) = match (choice, preview.data.existing) {
        (ShareDraftChoice::Create { revision }, None) => (
            hash(&[b"CEC-S10-DRAFT-v1\0".as_slice(), &account].concat()),
            None,
            revision,
        ),
        (
            ShareDraftChoice::Replace {
                id,
                parent,
                revision,
            },
            Some(existing),
        ) if id == existing.id && parent == existing.revision => (id, Some(parent), revision),
        _ => return Err(WalletError::RecoveryGuarded),
    };
    require(id != [0; 32] && revision != [0; 32] && parent != Some(revision))?;
    Ok((id, parent, revision))
}

fn editable_rows(rows: &[BatchRowInput]) -> Result<Rows> {
    if rows.len() > MAX_BATCH_ROWS
        || rows.iter().any(|row| {
            [&row.recipient_root, &row.asset_id, &row.amount]
                .iter()
                .any(|value| value.len() > MAX_IMPORT_FIELD_BYTES)
        })
    {
        return Err(WalletError::Limit);
    }
    Ok(rows.iter().cloned().map(|row| (None, row)).collect())
}

fn check_expiry(reader: &mut RecipientTrust, until: Option<u64>) -> Result<()> {
    let now = reader.request_now()?;
    if until.is_some_and(|limit| now >= limit) {
        return Err(WalletError::ContactExpired);
    }
    Ok(())
}
