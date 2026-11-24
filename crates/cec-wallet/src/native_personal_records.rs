//! Session-bound private display data. No financial command, writer or Catalog
//! capability is constructed by reading, editing or applying these records.
use super::*;
use crate::personal_records::{
    Appearance, BatchTemplateLeg, ContactProvenance, PersonalAccount, PersonalMutation,
    PersonalMutationReceipt, PersonalSnapshot, PersonalStore, PersonalSummary, PersonalValue,
};
use crate::wallet_recovery_package::portable::InactiveImport;
use cec_wallet_catalog::{BackendReference, ImportedIdentity, ImportedOrigin, Scope};

/// Dedicated native metadata capability issued once after master authentication.
/// Its key and scope stay private. Every operation rechecks the original session
/// and current custody, including publication after a durable mutation.
pub struct PersonalRecords {
    store: PersonalStore,
    authority: Arc<InteractiveAuthority>,
    session: Session,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum PersonalOrigin {
    Derived,
    ImportedSpending,
    ImportedViewing,
}

/// Explicit display fields; no original receipt, custody or Catalog object.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct PersonalAccountView {
    pub origin: PersonalOrigin,
    pub owner: Id,
    pub network: Id,
    pub configuration: Id,
    pub profile: Id,
    pub genesis: Id,
    pub account_index: Option<u32>,
}
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct PersonalContextView {
    pub owner: Id,
    pub network: Id,
    pub configuration: Id,
    pub profile: Id,
    pub genesis: Id,
}

impl From<PersonalContextView> for ImportedIdentity {
    fn from(view: PersonalContextView) -> Self {
        Self {
            owner: view.owner,
            network: view.network,
            configuration: view.configuration,
            profile: view.profile,
            genesis: view.genesis,
        }
    }
}

/// Advisory destination metadata; this view carries no recipient acceptance.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct ContactDestinationView {
    pub recipient: Id,
    pub context: PersonalContextView,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct BatchTemplateLegView {
    pub recipient: String,
    pub asset: String,
    pub amount: Option<String>,
}

pub const MAX_CONTACT_SEARCH_QUERY_BYTES: usize = 256;
pub const MAX_CONTACT_SEARCH_RESULTS: usize = 32;

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind")]
pub enum PersonalValueView {
    WalletLabel {
        label: String,
    },
    Contact {
        name: String,
        recipient: Id,
        context: PersonalContextView,
        provenance: ContactProvenance,
        additional_destinations: Vec<ContactDestinationView>,
        favorite: bool,
        private_note: String,
    },
    Annotation {
        account: PersonalAccountView,
        operation: Id,
        text: String,
        categories: Vec<Id>,
        #[serde(skip_serializing_if = "Option::is_none")]
        friendly_label: Option<String>,
    },
    Note {
        account: Option<PersonalAccountView>,
        text: String,
        categories: Vec<Id>,
    },
    Category {
        name: String,
    },
    Template {
        account: PersonalAccountView,
        recipient: String,
        asset: String,
        amount: String,
        contact: Option<Id>,
        memo: String,
    },
    Preference {
        appearance: Appearance,
    },
    BatchTemplate {
        account: PersonalAccountView,
        name: String,
        legs: Vec<BatchTemplateLegView>,
    },
}

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct PersonalRecordView {
    pub id: Id,
    pub revision: Id,
    pub value: Option<PersonalValueView>,
    pub conflicted: bool,
}
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct PersonalRecordsView {
    pub summary: PersonalSummary,
    pub records: Vec<PersonalRecordView>,
}
macro_rules! conceal_debug {
    ($($ty:ty),* $(,)?) => {$ (
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([REDACTED])"))
            }
        }
    )*};
}
conceal_debug!(
    PersonalRecords,
    PersonalAccountView,
    PersonalContextView,
    ContactDestinationView,
    BatchTemplateLegView,
    PersonalValueView,
    PersonalRecordView,
    PersonalRecordsView,
    PersonalApplication,
    AppliedPersonalRecords
);

fn account_view(
    identity: &ImportedIdentity,
    origin: PersonalOrigin,
    index: Option<u32>,
) -> PersonalAccountView {
    PersonalAccountView {
        origin,
        owner: identity.owner,
        network: identity.network,
        configuration: identity.configuration,
        profile: identity.profile,
        genesis: identity.genesis,
        account_index: index,
    }
}
fn context_view(identity: ImportedIdentity) -> PersonalContextView {
    PersonalContextView {
        owner: identity.owner,
        network: identity.network,
        configuration: identity.configuration,
        profile: identity.profile,
        genesis: identity.genesis,
    }
}
fn account(account: &PersonalAccount) -> PersonalAccountView {
    match account {
        PersonalAccount::Derived {
            allocation,
            identity,
        } => account_view(
            identity,
            PersonalOrigin::Derived,
            Some(allocation.path.account_index),
        ),
        PersonalAccount::Imported { receipt } => account_view(
            &receipt.command.metadata.identity,
            match receipt.command.metadata.origin {
                ImportedOrigin::Spending => PersonalOrigin::ImportedSpending,
                ImportedOrigin::Viewing => PersonalOrigin::ImportedViewing,
            },
            None,
        ),
    }
}
pub(crate) fn record_view(r: crate::personal_records::PersonalRecord) -> PersonalRecordView {
    let value = r.value.map(|v| match v {
        PersonalValue::WalletLabel { label } => PersonalValueView::WalletLabel { label },
        PersonalValue::Contact {
            name,
            recipient,
            identity,
            provenance,
            additional_destinations,
            favorite,
            private_note,
        } => PersonalValueView::Contact {
            name,
            recipient,
            context: context_view(identity),
            provenance,
            additional_destinations: additional_destinations
                .into_iter()
                .map(|destination| ContactDestinationView {
                    recipient: destination.recipient,
                    context: context_view(destination.identity),
                })
                .collect(),
            favorite,
            private_note,
        },
        PersonalValue::Annotation {
            account: a,
            operation,
            text,
            categories,
            friendly_label,
        } => PersonalValueView::Annotation {
            account: account(&a),
            operation,
            text,
            categories,
            friendly_label,
        },
        PersonalValue::Note {
            account: a,
            text,
            categories,
        } => PersonalValueView::Note {
            account: a.as_ref().map(account),
            text,
            categories,
        },
        PersonalValue::Category { name } => PersonalValueView::Category { name },
        PersonalValue::Template {
            account: a,
            payment,
            contact,
            memo,
        } => PersonalValueView::Template {
            account: account(&a),
            recipient: payment.root_hex,
            asset: payment.asset_hex,
            amount: payment.amount.to_string(),
            contact,
            memo,
        },
        PersonalValue::Preference { appearance } => PersonalValueView::Preference { appearance },
        PersonalValue::BatchTemplate {
            account: a,
            name,
            legs,
        } => PersonalValueView::BatchTemplate {
            account: account(&a),
            name,
            legs: legs
                .into_iter()
                .map(|leg| BatchTemplateLegView {
                    recipient: hex::encode(leg.recipient),
                    asset: hex::encode(leg.asset),
                    amount: leg.amount.map(|atoms| atoms.to_string()),
                })
                .collect(),
        },
    });
    PersonalRecordView {
        id: r.id,
        revision: r.revision,
        value,
        conflicted: r.conflicted,
    }
}
pub(crate) fn view(snapshot: &PersonalSnapshot) -> PersonalRecordsView {
    PersonalRecordsView {
        summary: snapshot.summary(),
        records: snapshot.records().into_iter().map(record_view).collect(),
    }
}

fn contact_matches(value: &PersonalValue, query: &str, favorites_only: bool) -> bool {
    matches!(value, PersonalValue::Contact { name, private_note, favorite, .. }
        if (!favorites_only || *favorite)
            && (name.to_lowercase().contains(query) || private_note.to_lowercase().contains(query)))
}

fn search_contacts(
    snapshot: &PersonalSnapshot,
    query: &str,
    favorites_only: bool,
    limit: usize,
) -> Vec<PersonalRecordView> {
    let query = query.to_lowercase();
    let conflicts = snapshot.conflicts();
    snapshot
        .records()
        .into_iter()
        .filter(|record| {
            if record.conflicted {
                conflicts.iter().any(|conflict| {
                    conflict.record_id == record.id
                        // A terminal deletion excludes every retained alternative.
                        && conflict.heads.iter().all(|head| head.value.is_some())
                        && conflict.heads.iter().any(|head| {
                            head.value.as_ref().is_some_and(|value| {
                                contact_matches(value, &query, favorites_only)
                            })
                        })
                })
            } else {
                record
                    .value
                    .as_ref()
                    .is_some_and(|value| contact_matches(value, &query, favorites_only))
            }
        })
        .take(limit)
        .map(record_view)
        .collect()
}

/// Exact opt-in to the six-family same-original metadata group for this session.
/// Neither backup opening nor a Known Access row constructs this action.
pub struct PersonalSyncEnrollment {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    approval: ActionPreview,
    binding: Id,
    destination: PersonalSummary,
}
impl PersonalSyncEnrollment {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
impl std::fmt::Debug for PersonalSyncEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonalSyncEnrollment([REDACTED])")
    }
}
struct PersonalSyncLife {
    authority: Arc<InteractiveAuthority>,
    session: Session,
}
impl crate::personal_sync::SyncLifecycle for PersonalSyncLife {
    fn check(&self) -> Result<()> {
        self.authority.check_session(&self.session).map_err(refused)
    }
    fn publish(&self, work: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        self.authority
            .publish_session(&self.session, work)
            .map_err(refused)?
    }
    fn cached(&self, work: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        self.authority
            .publish_session_cached(&self.session, work)
            .map_err(refused)?
    }
}
impl NativeWallet {
    pub fn preview_personal_sync(
        &self,
        session: &Session,
        records: &PersonalRecords,
    ) -> Result<PersonalSyncEnrollment> {
        self.check_personal(session, records)?;
        let destination = records
            .store
            .snapshot(|| self.check_personal(session, records))?
            .summary();
        let mut h = Sha256::new();
        h.update(b"CEC-W06-PERSONAL-SYNC-ENROLL-v1\0WalletLabel,Contact,Annotation,Note,Category,Template\0");
        h.update(self.vault_id);
        h.update(destination.digest);
        let binding = h.finalize().into();
        let approval = self
            .authority
            .preview_personal_import(session, &binding)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || PersonalSyncEnrollment {
                authority: self.authority.clone(),
                session: session.clone(),
                approval,
                binding,
                destination,
            })
            .map_err(refused)
    }
    pub fn enable_personal_sync(
        &self,
        session: &Session,
        records: &PersonalRecords,
        enrollment: &PersonalSyncEnrollment,
        authorization: &WireAuthorization,
    ) -> Result<crate::personal_sync::PersonalSync> {
        self.check_personal(session, records)?;
        if !Arc::ptr_eq(&self.authority, &enrollment.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .check_session(&enrollment.session)
            .map_err(refused)?;
        self.authority
            .check_preview_authorization(session, &enrollment.approval, authorization)
            .map_err(refused)?;
        if records
            .store
            .snapshot(|| self.check_personal(session, records))?
            .summary()
            != enrollment.destination
        {
            return Err(WalletError::PersonalConflict);
        }
        self.authority
            .consume_personal_import(authorization, &enrollment.binding)
            .map_err(refused)?;
        let sync = crate::personal_sync::PersonalSync::new(
            records.store.clone(),
            Arc::new(PersonalSyncLife {
                authority: self.authority.clone(),
                session: session.clone(),
            }),
        )?;
        self.authority
            .publish_session(session, || sync)
            .map_err(refused)
    }
}

/// Exact snapshot and destination cut. Opening the package alone cannot create
/// this action; the destination has independently authenticated original custody.
pub struct PersonalApplication {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    approval: ActionPreview,
    destination: PersonalSummary,
    snapshot: PersonalSnapshot,
    binding: Id,
}
impl PersonalApplication {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
    pub fn summary(&self) -> PersonalSummary {
        self.snapshot.summary()
    }
}
/// Actual completed metadata application, separate from inactive opening and
/// financial restore. This evidence is session-local, never a serialized flag.
pub struct AppliedPersonalRecords {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    scope: Scope,
    view: PersonalRecordsView,
}
impl AppliedPersonalRecords {
    pub fn view(&self) -> &PersonalRecordsView {
        &self.view
    }
    pub fn summary(&self) -> &PersonalSummary {
        &self.view.summary
    }
    pub(super) fn scope(&self) -> Scope {
        self.scope
    }
    pub(super) fn check(&self, wallet: &NativeWallet, session: &Session) -> Result<()> {
        wallet.authority.check_session(session).map_err(refused)?;
        if !Arc::ptr_eq(&self.authority, &wallet.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet
            .authority
            .check_session(&self.session)
            .map_err(refused)
    }
}

impl NativeWallet {
    pub(super) fn resume_personal_initialization(
        directory: &Path,
        vault_id: Id,
        current: Credential<'_>,
    ) -> Result<(Self, Session)> {
        let mut custody = ProtectedSetup::open_personal_records_custody(
            directory,
            vault_id,
            borrow_credential(&current),
        )?;
        custody.resume_personal_records(current)?;
        let generation = custody.generation();
        let protected = custody.is_protected()?;
        let check = custody.configuration_check()?;
        drop(custody);
        Self::from_authenticated(
            directory, vault_id, generation, protected, None, false, check,
        )
    }
    fn check_personal(&self, session: &Session, records: &PersonalRecords) -> Result<()> {
        self.authority.check_session(session).map_err(refused)?;
        if !Arc::ptr_eq(&self.authority, &records.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .check_session(&records.session)
            .map_err(refused)
    }
    pub(crate) fn checked_activity_personal_store<'a>(
        &self,
        session: &Session,
        records: &'a PersonalRecords,
    ) -> Result<&'a PersonalStore> {
        self.check_personal(session, records)?;
        Ok(&records.store)
    }
    /// Authenticate once for this native capability. First use anchors an empty
    /// initialized store; ordinary reads and edits need only the live session.
    pub fn open_personal_records(
        &mut self,
        session: &Session,
        current: Credential<'_>,
    ) -> Result<PersonalRecords> {
        self.authority.check_session(session).map_err(refused)?;
        let transition = self
            .authority
            .begin_configuration_transition(session)
            .map_err(refused)?;
        let mut custody = ProtectedSetup::open_personal_records_custody(
            &self.directory,
            self.vault_id,
            borrow_credential(&current),
        )?;
        if custody.generation() != self.configuration_generation
            || custody.is_protected()? != self.protected
        {
            return Err(WalletError::JournalRollback);
        }
        let store = custody.open_personal_records(current)?;
        let generation = custody.generation();
        if generation != self.configuration_generation {
            if let Some(selected) = self.selected.as_mut() {
                custody.refresh_selected_service_policy(selected)?;
            }
            self.authority
                .commit_configuration_transition(
                    transition,
                    configuration(generation),
                    custody.is_protected()?,
                    custody.configuration_check()?,
                )
                .map_err(refused)?;
            self.configuration_generation = generation;
        }
        drop(custody);
        self.authority
            .publish_session(session, || PersonalRecords {
                store,
                authority: self.authority.clone(),
                session: session.clone(),
            })
            .map_err(refused)
    }
    pub fn personal_records(
        &self,
        session: &Session,
        records: &PersonalRecords,
    ) -> Result<PersonalRecordsView> {
        self.check_personal(session, records)?;
        let snapshot = records
            .store
            .snapshot(|| self.check_personal(session, records))?;
        let result = view(&snapshot);
        self.authority
            .publish_session(session, || result)
            .map_err(refused)
    }
    pub fn mutate_personal_records(
        &self,
        session: &Session,
        records: &PersonalRecords,
        mutation: &PersonalMutation,
    ) -> Result<PersonalRecordsView> {
        self.check_personal(session, records)?;
        let snapshot = records
            .store
            .mutate(mutation, || self.check_personal(session, records))?;
        let result = view(&snapshot);
        self.authority
            .publish_session(session, || result)
            .map_err(refused)
    }

    /// The native desktop host can order final selection against its current
    /// workspace. The guard runs once around the short atomic rename, under
    /// the selected CURRENT lease, and must not reenter native wallet code.
    /// A guard refusal leaves only the original authenticated candidate.
    pub fn mutate_personal_records_guarded(
        &self,
        session: &Session,
        records: &PersonalRecords,
        mutation: &PersonalMutation,
        admit: impl FnMut(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<PersonalMutationReceipt> {
        self.mutate_personal_records_matching_guarded(session, records, mutation, |_| Ok(()), admit)
    }

    pub(crate) fn mutate_personal_records_matching_guarded(
        &self,
        session: &Session,
        records: &PersonalRecords,
        mutation: &PersonalMutation,
        check_origin: impl FnOnce(Option<&PersonalValue>) -> Result<()>,
        mut admit: impl FnMut(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<PersonalMutationReceipt> {
        let _current = crate::protected_setup::current_read_lease(&self.directory)?;
        self.check_personal(session, records)?;
        let snapshot = records.store.mutate_guarded(
            mutation,
            check_origin,
            || self.check_personal(session, records),
            |select| {
                admit(&mut || {
                    self.authority
                        .publish_session_cached(session, &mut *select)
                        .map_err(refused)?
                })
            },
        )?;
        let revision = snapshot.mutation_revision(mutation.request_id)?;
        self.authority
            .publish_session(session, || PersonalMutationReceipt {
                record_id: mutation.record_id,
                revision,
            })
            .map_err(refused)
    }

    /// Reconcile a Contact edit by exact selected receipt or authenticated
    /// pending candidate. With no expected request, only cold pending recovery
    /// is available. An absent or unrelated original never stages an edit.
    pub fn recover_contact_mutation_guarded(
        &self,
        session: &Session,
        records: &PersonalRecords,
        expected: Option<&PersonalMutation>,
        admit: impl FnMut(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<Option<PersonalMutationReceipt>> {
        self.recover_personal_mutation_matching_guarded(
            session,
            records,
            expected,
            |origin| {
                if matches!(origin, PersonalValue::Contact { .. }) {
                    Ok(())
                } else {
                    Err(WalletError::UnknownOperation)
                }
            },
            admit,
        )
    }

    /// Discover a recoverable sealed Contact action without selecting it.
    pub fn pending_contact_mutation(
        &self,
        session: &Session,
        records: &PersonalRecords,
    ) -> Result<bool> {
        self.check_personal(session, records)?;
        let pending = records
            .store
            .pending_contact_mutation(|| self.check_personal(session, records))?;
        self.authority
            .publish_session(session, || pending)
            .map_err(refused)
    }

    pub(crate) fn recover_personal_mutation_matching_guarded(
        &self,
        session: &Session,
        records: &PersonalRecords,
        expected: Option<&PersonalMutation>,
        check_origin: impl FnOnce(&PersonalValue) -> Result<()>,
        mut admit: impl FnMut(&mut dyn FnMut() -> Result<()>) -> Result<()>,
    ) -> Result<Option<PersonalMutationReceipt>> {
        let _current = crate::protected_setup::current_read_lease(&self.directory)?;
        self.check_personal(session, records)?;
        let original = records.store.recover_guarded_mutation(
            expected,
            check_origin,
            || self.check_personal(session, records),
            |select| {
                admit(&mut || {
                    self.authority
                        .publish_session_cached(session, &mut *select)
                        .map_err(refused)?
                })
            },
        )?;
        self.authority
            .publish_session(session, || {
                original.map(|(record_id, revision)| PersonalMutationReceipt {
                    record_id,
                    revision,
                })
            })
            .map_err(refused)
    }
    pub(crate) fn with_current_batch_template<T>(
        &self,
        session: &Session,
        records: &PersonalRecords,
        id: Id,
        revision: Id,
        backend: &BackendReference,
        use_template: impl FnOnce(&PersonalAccount, &[BatchTemplateLeg]) -> Result<T>,
    ) -> Result<T> {
        records.store.with_current_batch_template(
            id,
            revision,
            backend,
            || self.check_personal(session, records),
            use_template,
        )
    }
    /// Private, bounded search of a freshly authenticated selected snapshot.
    /// Results are ordered by record ID. Case-folded substring matching reads
    /// names and notes only; a matching conflict exposes no selected value.
    pub fn search_contacts(
        &self,
        session: &Session,
        records: &PersonalRecords,
        query: &str,
        favorites_only: bool,
        limit: usize,
    ) -> Result<Vec<PersonalRecordView>> {
        self.check_personal(session, records)?;
        if query.len() > MAX_CONTACT_SEARCH_QUERY_BYTES
            || query.chars().any(char::is_control)
            || limit == 0
            || limit > MAX_CONTACT_SEARCH_RESULTS
        {
            return Err(WalletError::Limit);
        }
        let snapshot = records
            .store
            .snapshot(|| self.check_personal(session, records))?;
        let result = search_contacts(&snapshot, query, favorites_only, limit);
        self.authority
            .publish_session(session, || result)
            .map_err(refused)
    }

    /// Read one exact selected Contact destination at its protected revision.
    /// Returned fields are advisory. This does not acquire recipient trust.
    pub fn selected_contact_destination(
        &self,
        session: &Session,
        records: &PersonalRecords,
        record_id: Id,
        revision: Id,
        offset: usize,
    ) -> Result<ContactDestinationView> {
        let _current = crate::protected_setup::current_read_lease(&self.directory)?;
        self.check_personal(session, records)?;
        records.store.with_current_contact(
            record_id,
            revision,
            || self.check_personal(session, records),
            |value| {
                let PersonalValue::Contact {
                    recipient,
                    identity,
                    additional_destinations,
                    ..
                } = value
                else {
                    return Err(WalletError::UnknownOperation);
                };
                let (recipient, identity) = if offset == 0 {
                    (*recipient, *identity)
                } else {
                    let destination = additional_destinations
                        .get(offset - 1)
                        .ok_or(WalletError::UnknownOperation)?;
                    (destination.recipient, destination.identity)
                };
                self.authority
                    .publish_session_cached(session, || ContactDestinationView {
                        recipient,
                        context: context_view(identity),
                    })
                    .map_err(refused)
            },
        )
    }
    pub fn preview_personal_application(
        &self,
        session: &Session,
        records: &PersonalRecords,
        package: &InactiveImport,
    ) -> Result<PersonalApplication> {
        self.check_personal(session, records)?;
        let snapshot = package.verified_personal_snapshot()?;
        let local = records
            .store
            .prepare_apply(&snapshot, || self.check_personal(session, records))?;
        // Whole-import refusal precedes approval and all destructive changes.
        local.accepts(&snapshot)?;
        let destination = local.summary();
        let mut hash = Sha256::new();
        hash.update(b"CEC-W06-SAME-WALLET-PERSONAL-APPLY-v1\0");
        hash.update(self.vault_id);
        hash.update(destination.digest);
        hash.update(snapshot.commitment());
        hash.update(package.package_id());
        hash.update(package.ciphertext_digest());
        let binding = hash.finalize().into();
        let approval = self
            .authority
            .preview_personal_import(session, &binding)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || PersonalApplication {
                authority: self.authority.clone(),
                session: session.clone(),
                approval,
                destination,
                snapshot,
                binding,
            })
            .map_err(refused)
    }
    pub fn apply_personal_records(
        &self,
        session: &Session,
        records: &PersonalRecords,
        action: &PersonalApplication,
        authorization: &WireAuthorization,
    ) -> Result<AppliedPersonalRecords> {
        self.check_personal(session, records)?;
        if !Arc::ptr_eq(&self.authority, &action.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.authority
            .check_preview_authorization(session, &action.approval, authorization)
            .map_err(refused)?;
        let current = records
            .store
            .prepare_apply(&action.snapshot, || self.check_personal(session, records))?;
        // Repeating the exact original after an uncertain commit may reconcile
        // its already-selected snapshot, but cannot overwrite a later local edit.
        if current.summary() != action.destination && current != action.snapshot {
            return Err(WalletError::PersonalConflict);
        }
        self.authority
            .consume_personal_import(authorization, &action.binding)
            .map_err(refused)?;
        let installed = records
            .store
            .apply(&action.snapshot, || self.check_personal(session, records))?;
        let result = AppliedPersonalRecords {
            authority: self.authority.clone(),
            session: session.clone(),
            scope: installed.scope(),
            view: view(&installed),
        };
        self.authority
            .publish_session(session, || result)
            .map_err(refused)
    }
}
