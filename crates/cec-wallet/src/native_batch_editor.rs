//! Recipient-first private draft editing. The protected draft is the only
//! retained leg list. Acquired registry and receiving data grant no spending.
use super::*;
use crate::{
    native_amounts::{Amount, AmountProjection, Denomination, Precision},
    native_batch_import::{
        ImportDialect, ImportError, MAX_IMPORT_BYTES, MAX_IMPORT_FIELD_BYTES, MAX_IMPORT_ROWS,
        parse_import,
    },
    native_session::{PersonalRecords, RecipientTrust},
    personal_records::PersonalAccount,
    pndr_api::memo_valid,
    pndr_send_contact::CheckedReceivingPolicy,
    protected_setup::network_store::allocation_receipt_digest,
};
use cec_abci::genesis::ApplicationGenesis;
use cec_ledger::NetworkDescriptor;
use cec_nam::{amount::Atomic, note::NATIVE, registry::Registry};
use std::{collections::BTreeMap, fs::File, io, os::unix::fs::FileExt};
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
    data: BatchPreviewData,
    fields: Option<DraftFields>,
    valid_until: Option<u64>,
    import: Option<Id>,
    proposal_digest: Id,
    template: Option<TemplateSource<'a>>,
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

impl NativeNetwork {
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
        Ok(self.preview_rows(
            network,
            reader,
            rows,
            BatchTerms::default(),
            PreviewOrigin::Import(digest.finalize().into()),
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
        self.preview_import(network, reader, dialect, &bytes[..length])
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
        let route = &self.account.identity;
        self.wallet.with_current_batch_template(
            self.session,
            source.records,
            source.id,
            source.revision,
            &route.backend,
            |account, legs| {
                let PersonalAccount::Derived {
                    allocation,
                    identity,
                } = account
                else {
                    return Err(WalletError::RecoveryGuarded);
                };
                require(
                    allocation_receipt_digest(allocation)? == route.allocation
                        && allocation.command.scope.wallet_id == route.wallet
                        && allocation.command.scope.root_ref == route.origin
                        && identity.owner == route.owner
                        && identity.network == route.context.network
                        && identity.configuration == route.context.configuration
                        && identity.profile == route.context.profile
                        && identity.genesis == route.context.genesis,
                )?;
                action(account, legs)
            },
        )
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
        if rows.len() > MAX_BATCH_ROWS || terms.private_note.len() > 4096 {
            return Err(WalletError::Limit);
        }
        require(memo_valid(&terms.memo))?;
        let existing = self.existing(network)?;
        // A fixed, possibly payer-restricted request stays on its S01 route.
        if existing.is_some_and(|draft| draft.fields.request_id.is_some()) {
            return Err(WalletError::Request);
        }
        let time = reader.request_now()?;
        let mut policies: BTreeMap<Id, std::result::Result<CheckedReceivingPolicy, BatchRowError>> =
            BTreeMap::new();
        let mut counts = BTreeMap::new();
        for (_, row) in &rows {
            if let (Some(root), Some(asset)) =
                (exact_id(&row.recipient_root), exact_id(&row.asset_id))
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
                    let outcome = match reader.batch_receiving(root, time) {
                        Ok(policy) => {
                            let changed = existing.is_some_and(|prior| {
                                prior.fields.rows.iter().any(|row| {
                                    row.payment.root_hex == input.recipient_root
                                        && row.input != policy.signed_bundle()
                                })
                            });
                            if changed {
                                Err(BatchRowError::ReceivingSelectionChanged)
                            } else {
                                Ok(policy)
                            }
                        }
                        Err(WalletError::ContactExpired) => {
                            Err(BatchRowError::RecipientPolicyExpired)
                        }
                        Err(WalletError::ContactConflicted) => {
                            Err(BatchRowError::RecipientPolicyConflicted)
                        }
                        Err(WalletError::ContactUnavailable) => {
                            Err(BatchRowError::RecipientPolicyUnavailable)
                        }
                        Err(WalletError::RecoveryGuarded | WalletError::Request) => {
                            Err(BatchRowError::RecipientUnaccepted)
                        }
                        Err(error) => return Err(error),
                    };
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
                Some(asset) => match self.denomination(asset) {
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
            if let (Some(policy), Some(denomination), Some(amount)) = (policy, denomination, amount)
            {
                resolved.push((policy.root(), denomination, amount));
            }
            views.push(BatchRowView {
                source_row,
                input,
                errors,
            });
        }
        let (summary, fields) =
            if !resolved.is_empty() && views.iter().all(|row| row.errors.is_empty()) {
                let (summary, rows) = self.summarize(&resolved, &policies, terms.selected_fee)?;
                let fields = DraftFields {
                    rows,
                    memo: terms.memo.clone(),
                    private_note: terms.private_note.clone(),
                    request_id: None,
                    fee: terms.selected_fee.unwrap_or_default(),
                };
                (Some(summary), Some(fields))
            } else {
                (None, None)
            };
        let added_audience = match (existing, &summary) {
            (Some(draft), Some(summary))
                if !draft.fields.memo.is_empty() && !terms.memo.is_empty() =>
            {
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
            Some(fields) => encode(fields)?.len() <= MAX_DRAFT_BYTES,
            None => false,
        };
        let valid_until = policies
            .values()
            .filter_map(|p| p.as_ref().ok())
            .map(|p| p.valid_until())
            .min();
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
            existing: existing.map(|d| BatchDraftRevision {
                id: d.id,
                revision: d.revision,
            }),
        };
        let (import, template) = match origin {
            PreviewOrigin::Editor => (None, None),
            PreviewOrigin::Import(digest) => (Some(digest), None),
            PreviewOrigin::Template(source) => (
                None,
                Some(TemplateSource {
                    records: source.records,
                    id: source.id,
                    revision: source.revision,
                }),
            ),
        };
        self.check_reader(network, reader)?;
        self.publish_current(network, || {
            check_expiry(reader, valid_until)?;
            Ok(BatchPreview {
                editor: self.id,
                account: self.account_digest,
                data,
                fields,
                valid_until,
                import,
                proposal_digest,
                template,
            })
        })?
    }

    fn summarize(
        &self,
        resolved: &[(Id, Denomination, u64)],
        policies: &BTreeMap<Id, std::result::Result<CheckedReceivingPolicy, BatchRowError>>,
        fee: Option<u64>,
    ) -> Result<(BatchSummary, Vec<DraftRow>)> {
        let mut groups = BTreeMap::new();
        let mut totals = BTreeMap::new();
        for (root, denomination, amount) in resolved {
            let policy = policies[root].as_ref().map_err(refused)?;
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
            let asset = denomination.asset();
            group.legs.push(BatchLegView {
                asset,
                amount: denomination.project(atoms(u128::from(*amount))),
            });
            rows.push(DraftRow {
                input: policy.signed_bundle().to_vec(),
                payment: PaymentLeg {
                    root_hex: hex::encode(root),
                    asset_hex: hex::encode(asset),
                    amount: *amount,
                },
            });
            let (_, total) = totals.entry(asset).or_insert((denomination, 0u128));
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
        } else if !cec_ledger::fee_market::conservative_transfer_resources(&self.descriptor)
            .is_ok_and(|bound| {
                self.descriptor
                    .resource_policy()
                    .check_capacity(bound)
                    .is_ok()
            })
        {
            BatchCapacity::ResourceBoundUnestablished
        } else {
            BatchCapacity::RequiresInputPlanning
        };
        let (recipients, grouped_rows): (Vec<_>, Vec<_>) = groups.into_values().unzip();
        Ok((
            BatchSummary {
                recipient_count: recipients.len(),
                leg_count: resolved.len(),
                recipients,
                asset_totals: totals
                    .into_iter()
                    .map(|(asset, (d, amount))| BatchAssetTotal {
                        asset,
                        amount: d.project(atoms(amount)),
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
            grouped_rows.into_iter().flatten().collect(),
        ))
    }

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
        let (id, parent, revision) = match (choice, preview.data.existing) {
            (ShareDraftChoice::Create { revision }, None) => (
                hash(&[b"CEC-S10-DRAFT-v1\0".as_slice(), &self.account_digest].concat()),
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
            receiving_input: None,
            fixed_request_input: None,
            batch: Some(BatchDraft {
                fee_selected: preview.data.terms.selected_fee.is_some(),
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
