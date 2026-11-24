//! Bounded private metadata. Values are display data, never financial authority.
//! Bounded causal history retains alternatives, resolutions and terminal deletions.
use crate::{Result, WalletError};
use cec_core::Id;
use cec_crypto::pndr_contacts::ContactPublicKey;
use cec_wallet_catalog::{ImportReceipt, ImportedIdentity, Receipt, Scope};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::protected_setup::personal::PersonalStore;
pub const MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;
pub const MAX_RECORDS: usize = 128;
pub const MAX_REVISIONS: usize = 512;
pub const MAX_TEXT_BYTES: usize = 4096;
/// Includes the immutable original destination.
pub const MAX_CONTACT_DESTINATIONS: usize = 8;
pub const MAX_CONTACT_NOTE_BYTES: usize = MAX_TEXT_BYTES;
pub const MAX_ANNOTATION_LABEL_BYTES: usize = 256;
/// Bounded advisory patterns fit the existing per-record and snapshot budgets.
pub const MAX_BATCH_TEMPLATE_LEGS: usize = 32;
const MAX_RECORD_BYTES: usize = 16 * 1024;
pub const MAX_APPLIED_BUNDLES: usize = 128;
pub const PERSONAL_SNAPSHOT_VERSION: u16 = 2;
const PURPOSE: &str = "CEC-W06-PERSONAL-SNAPSHOT-v2";

fn refused<T>() -> Result<T> {
    Err(WalletError::RecoveryGuarded)
}

/// Fresh unpredictable identity, unrelated to any public wallet fingerprint.
pub fn random_id() -> Result<Id> {
    let mut id = [0; 32];
    OsRng
        .try_fill_bytes(&mut id)
        .map_err(|_| WalletError::Entropy)?;
    if id == [0; 32] {
        return Err(WalletError::Entropy);
    }
    Ok(id)
}

/// The immutable original receipt and operating identity, never a derived
/// reinterpretation of an imported account or a selected-account capability.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origin", deny_unknown_fields)]
pub enum PersonalAccount {
    Derived {
        allocation: Receipt,
        identity: ImportedIdentity,
    },
    Imported {
        receipt: ImportReceipt,
    },
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContactProvenance {
    UserEntered,
    ImportedAdvisory,
}
/// Advisory display grouping only. Each destination retains its own complete
/// operating identity; grouping never establishes acceptance or spend authority.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactDestination {
    pub recipient: Id,
    pub identity: ImportedIdentity,
}

impl ContactDestination {
    pub fn validate(&self) -> Result<()> {
        if destination(self.recipient, &self.identity) {
            Ok(())
        } else {
            Err(WalletError::Address)
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Appearance {
    System,
    Light,
    Dark,
}

/// Full recipient root and asset ID in the template account's operating context.
/// An absent amount requires user input when the pattern is used.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchTemplateLeg {
    pub recipient: Id,
    pub asset: Id,
    #[serde(
        default,
        with = "optional_note",
        skip_serializing_if = "Option::is_none"
    )]
    pub amount: Option<u64>,
}

mod optional_note {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(
        value: &Option<u64>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.map(|atoms| atoms.to_string()).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|amount| {
                cec_nam::amount::Atomic::parse(&amount)
                    .and_then(cec_nam::amount::Atomic::note)
                    .map_err(|_| serde::de::Error::custom("invalid template amount"))
            })
            .transpose()
    }
}

/// Closed display-only schema. Account labels remain owned by Catalog;
/// WalletLabel is an optional wallet-wide display override only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum PersonalValue {
    WalletLabel {
        label: String,
    },
    Contact {
        name: String,
        recipient: Id,
        identity: ImportedIdentity,
        provenance: ContactProvenance,
        // Omit defaults so existing v2 bytes and revision identities stay exact.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        additional_destinations: Vec<ContactDestination>,
        #[serde(default, skip_serializing_if = "is_false")]
        favorite: bool,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        private_note: String,
    },
    Annotation {
        account: PersonalAccount,
        operation: Id,
        text: String,
        categories: Vec<Id>,
        // Omission preserves existing v2 annotation bytes and revision IDs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        friendly_label: Option<String>,
    },
    Note {
        account: Option<PersonalAccount>,
        text: String,
        categories: Vec<Id>,
    },
    Category {
        name: String,
    },
    Template {
        account: PersonalAccount,
        payment: crate::pndr_api::PaymentLeg,
        contact: Option<Id>,
        memo: String,
    },
    Preference {
        appearance: Appearance,
    },
    /// A reusable private pattern within the existing Template sync scope.
    BatchTemplate {
        account: PersonalAccount,
        name: String,
        legs: Vec<BatchTemplateLeg>,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalMutation {
    pub request_id: Id,
    pub record_id: Id,
    pub expected_parent: Option<Id>,
    /// None selects a durable deletion tombstone.
    pub value: Option<PersonalValue>,
}

/// Exact identity of one ordinary protected PersonalRecords revision.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PersonalMutationReceipt {
    pub record_id: Id,
    pub revision: Id,
}
/// Explicit resolution of precisely the currently observed competing heads.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalResolution {
    pub request_id: Id,
    pub record_id: Id,
    pub expected_heads: Vec<Id>,
    pub value: Option<PersonalValue>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: Id,
    mutation: PersonalMutation,
    /// Empty for an ordinary single-parent event; complete consumed heads for
    /// a resolution. Original request/parent bytes are never rewritten.
    resolved_heads: Vec<Id>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppliedBundle {
    bundle_id: Id,
    digest: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct PersonalSnapshot {
    purpose: String,
    version: u16,
    scope: Scope,
    generation: u64,
    revisions: Vec<Revision>,
    applied_bundles: Vec<AppliedBundle>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotInput {
    purpose: String,
    version: u16,
    scope: Scope,
    generation: u64,
    revisions: Vec<Revision>,
    applied_bundles: Vec<AppliedBundle>,
}
// Nested FullWallet and sync bodies deserialize through this same v2 owner.
// Historical v1 bytes are refused rather than silently converted.
impl<'de> Deserialize<'de> for PersonalSnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let input = SnapshotInput::deserialize(deserializer)?;
        let this = Self {
            purpose: input.purpose,
            version: input.version,
            scope: input.scope,
            generation: input.generation,
            revisions: input.revisions,
            applied_bundles: input.applied_bundles,
        };
        this.validate(this.scope)
            .map_err(|_| serde::de::Error::custom("invalid personal snapshot"))?;
        Ok(this)
    }
}
/// A conflicted record deliberately has no selected value or selected revision.
/// Call `conflicts` to acquire its alternatives through the detail boundary.
#[derive(Clone, PartialEq, Eq)]
pub struct PersonalRecord {
    pub id: Id,
    pub revision: Id,
    pub value: Option<PersonalValue>,
    pub conflicted: bool,
}
pub(crate) struct PersonalRecordRef<'a> {
    pub(crate) id: Id,
    pub(crate) revision: Id,
    pub(crate) value: Option<&'a PersonalValue>,
    pub(crate) conflicted: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PersonalConflict {
    pub record_id: Id,
    pub heads: Vec<PersonalRecord>,
}
/// Content-free summary safe for approval and recovery inventory projections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalSummary {
    pub version: u16,
    pub generation: u64,
    pub live_records: u32,
    pub tombstones: u32,
    pub conflicts: u32,
    pub digest: Id,
}
macro_rules! redacted {
    ($($ty:ty),* $(,)?) => {$ (
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([REDACTED])"))
            }
        }
    )*};
}
redacted!(
    PersonalValue,
    PersonalAccount,
    PersonalMutation,
    PersonalSnapshot,
    PersonalRecord,
    PersonalResolution,
    PersonalConflict,
    ContactProvenance,
    ContactDestination,
    BatchTemplateLeg,
    Appearance
);

fn text(value: &str, max: usize) -> bool {
    value.len() <= max && !value.chars().any(|c| c == '\0')
}
fn contact_text(value: &str, max: usize) -> bool {
    value.len() <= max && !value.chars().any(char::is_control)
}
fn destination(recipient: Id, context: &ImportedIdentity) -> bool {
    recipient != [0; 32] && identity(context) && cec_nam::note::FieldBytes::new(recipient).is_ok()
}
fn identity(identity: &ImportedIdentity) -> bool {
    [
        identity.owner,
        identity.network,
        identity.configuration,
        identity.profile,
        identity.genesis,
    ]
    .iter()
    .all(|v| *v != [0; 32])
}
impl PersonalAccount {
    pub(crate) fn validate(&self, scope: Scope) -> Result<()> {
        match self {
            Self::Derived {
                allocation,
                identity: operating,
            } => {
                if allocation.command.scope != scope
                    || allocation.generation == 0
                    || allocation.command.request_id == [0; 32]
                    || !identity(operating)
                    || !matches!(
                        allocation.command.action,
                        cec_wallet_catalog::Action::Allocate { .. }
                    )
                {
                    return refused();
                }
                if let cec_wallet_catalog::Action::Allocate {
                    version,
                    namespace,
                    label,
                } = &allocation.command.action
                {
                    if *version != allocation.path.version
                        || *namespace != allocation.path.network_namespace
                        || !text(label, 256)
                    {
                        return refused();
                    }
                }
            }
            Self::Imported { receipt } => {
                if receipt.command.scope != scope
                    || receipt.generation == 0
                    || receipt.command.request_id == [0; 32]
                    || !identity(&receipt.command.metadata.identity)
                    || receipt.command.approval_digest == [0; 32]
                    || [
                        receipt.command.metadata.authority_digest,
                        receipt.command.metadata.scope_digest,
                        receipt.command.metadata.material_id,
                        receipt.command.metadata.coverage_digest,
                    ]
                    .contains(&[0; 32])
                {
                    return refused();
                }
            }
        }
        Ok(())
    }
}
impl PersonalValue {
    pub(crate) fn account(&self) -> Option<&PersonalAccount> {
        match self {
            Self::Annotation { account, .. }
            | Self::Template { account, .. }
            | Self::BatchTemplate { account, .. } => Some(account),
            Self::Note { account, .. } => account.as_ref(),
            Self::WalletLabel { .. }
            | Self::Contact { .. }
            | Self::Category { .. }
            | Self::Preference { .. } => None,
        }
    }

    fn sync_supported(&self) -> bool {
        match self {
            Self::WalletLabel { .. }
            | Self::Contact { .. }
            | Self::Annotation { .. }
            | Self::Note { .. }
            | Self::Category { .. }
            | Self::Template { .. }
            | Self::BatchTemplate { .. } => true,
            Self::Preference { .. } => false,
        }
    }

    /// New local edits are control-safe. Historical decoding and exact-original
    /// retry retain the byte semantics of already authenticated old contacts.
    fn validate_edit(&self) -> Result<()> {
        if matches!(self, Self::Contact { name, .. } if !contact_text(name, 256)) {
            return Err(WalletError::Limit);
        }
        Ok(())
    }
    pub(crate) fn validate(&self, scope: Scope) -> Result<()> {
        let valid = match self {
            Self::WalletLabel { label } => text(label, 256),
            Self::Category { name } => !name.is_empty() && text(name, 256),
            Self::Contact {
                name,
                recipient,
                identity: context,
                additional_destinations,
                favorite,
                private_note,
                ..
            } => {
                // Old v2 contacts allowed controls other than NUL in names.
                // Preserve authentication of every such retained old row;
                // enriched contacts use the stricter current text boundary.
                let enriched =
                    !additional_destinations.is_empty() || *favorite || !private_note.is_empty();
                text(name, 256)
                    && (!enriched || contact_text(name, 256))
                    && contact_text(private_note, MAX_CONTACT_NOTE_BYTES)
                    && destination(*recipient, context)
                    && additional_destinations.len() < MAX_CONTACT_DESTINATIONS
                    && additional_destinations
                        .iter()
                        .enumerate()
                        .all(|(index, item)| {
                            destination(item.recipient, &item.identity)
                                && !(item.recipient == *recipient && item.identity == *context)
                                && !additional_destinations[..index].contains(item)
                        })
            }
            Self::Annotation {
                account,
                operation,
                text: value,
                categories,
                friendly_label,
            } => {
                account.validate(scope)?;
                *operation != [0; 32]
                    && text(value, MAX_TEXT_BYTES)
                    && valid_categories(categories)
                    && friendly_label.as_ref().is_none_or(|label| {
                        !label.trim().is_empty() && contact_text(label, MAX_ANNOTATION_LABEL_BYTES)
                    })
            }
            Self::Note {
                account,
                text: value,
                categories,
            } => {
                if let Some(account) = account {
                    account.validate(scope)?;
                }
                text(value, MAX_TEXT_BYTES) && valid_categories(categories)
            }
            Self::Template {
                account,
                payment,
                contact,
                memo,
            } => {
                account.validate(scope)?;
                payment.valid() && contact != &Some([0; 32]) && text(memo, 1024)
            }
            Self::Preference { .. } => true,
            Self::BatchTemplate {
                account,
                name,
                legs,
            } => {
                account.validate(scope)?;
                let mut destinations = BTreeSet::new();
                !name.trim().is_empty()
                    && contact_text(name, 256)
                    && !legs.is_empty()
                    && legs.len() <= MAX_BATCH_TEMPLATE_LEGS
                    && legs.iter().all(|leg| {
                        ContactPublicKey::parse(leg.recipient).is_ok()
                            && leg.amount != Some(0)
                            && destinations.insert((leg.recipient, leg.asset))
                    })
            }
        };
        if !valid
            || serde_json::to_vec(self)
                .map_err(|_| WalletError::Artifact)?
                .len()
                > MAX_RECORD_BYTES
        {
            return Err(WalletError::Limit);
        }
        Ok(())
    }
}
fn same_target(old: &PersonalValue, new: &PersonalValue) -> bool {
    match (old, new) {
        (PersonalValue::WalletLabel { .. }, PersonalValue::WalletLabel { .. })
        | (PersonalValue::Category { .. }, PersonalValue::Category { .. })
        | (PersonalValue::Preference { .. }, PersonalValue::Preference { .. }) => true,
        (
            PersonalValue::Contact {
                recipient: a,
                identity: ac,
                ..
            },
            PersonalValue::Contact {
                recipient: b,
                identity: bc,
                ..
            },
        ) => a == b && ac == bc,
        (
            PersonalValue::Annotation {
                account: a,
                operation: ao,
                ..
            },
            PersonalValue::Annotation {
                account: b,
                operation: bo,
                ..
            },
        ) => a == b && ao == bo,
        (PersonalValue::Note { account: a, .. }, PersonalValue::Note { account: b, .. }) => a == b,
        (
            PersonalValue::Template { account: a, .. }
            | PersonalValue::BatchTemplate { account: a, .. },
            PersonalValue::Template { account: b, .. }
            | PersonalValue::BatchTemplate { account: b, .. },
        ) => a == b,
        _ => false,
    }
}
fn valid_categories(ids: &[Id]) -> bool {
    ids.len() <= 16
        && !ids.contains(&[0; 32])
        && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
}
impl Revision {
    fn parents(&self) -> Vec<Id> {
        if self.resolved_heads.is_empty() {
            self.mutation.expected_parent.into_iter().collect()
        } else {
            self.resolved_heads.clone()
        }
    }
    fn identity(scope: Scope, mutation: &PersonalMutation, heads: &[Id]) -> Result<Id> {
        let mut hash = Sha256::new();
        hash.update(b"CEC-W06-PERSONAL-REVISION-v2\0");
        hash.update(scope.wallet_id);
        hash.update(scope.root_ref);
        hash.update(serde_json::to_vec(&(mutation, heads)).map_err(|_| WalletError::Artifact)?);
        Ok(hash.finalize().into())
    }
}
impl PersonalSnapshot {
    pub(crate) fn empty(scope: Scope) -> Result<Self> {
        if scope.wallet_id == [0; 32] || scope.root_ref == [0; 32] {
            return refused();
        }
        Ok(Self {
            purpose: PURPOSE.into(),
            version: PERSONAL_SNAPSHOT_VERSION,
            scope,
            generation: 0,
            revisions: Vec::new(),
            applied_bundles: Vec::new(),
        })
    }
    pub(crate) fn decode(bytes: &[u8], expected: Scope) -> Result<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(WalletError::Limit);
        }
        let input: SnapshotInput =
            serde_json::from_slice(bytes).map_err(|_| WalletError::Artifact)?;
        let this = Self {
            purpose: input.purpose,
            version: input.version,
            scope: input.scope,
            generation: input.generation,
            revisions: input.revisions,
            applied_bundles: input.applied_bundles,
        };
        this.validate(expected)?;
        if this.canonical_bytes()?.as_slice() != bytes {
            return refused();
        }
        Ok(this)
    }
    pub(crate) fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(WalletError::Limit);
        }
        Ok(bytes)
    }
    pub fn commitment(&self) -> Id {
        let bytes = serde_json::to_vec(self).expect("personal snapshot serialization");
        let mut hash = Sha256::new();
        hash.update(b"CEC-W06-PERSONAL-COMMITMENT-v2\0");
        hash.update(bytes);
        hash.finalize().into()
    }
    fn heads(&self) -> BTreeMap<Id, Vec<&Revision>> {
        let consumed: BTreeSet<Id> = self.revisions.iter().flat_map(Revision::parents).collect();
        let mut heads: BTreeMap<Id, Vec<&Revision>> = BTreeMap::new();
        for event in &self.revisions {
            if !consumed.contains(&event.revision) {
                heads
                    .entry(event.mutation.record_id)
                    .or_default()
                    .push(event);
            }
        }
        for values in heads.values_mut() {
            values.sort_by_key(|e| e.revision);
        }
        heads
    }
    fn record(event: &Revision) -> PersonalRecord {
        PersonalRecord {
            id: event.mutation.record_id,
            revision: event.revision,
            value: event.mutation.value.clone(),
            conflicted: false,
        }
    }
    pub fn summary(&self) -> PersonalSummary {
        let records = self.records();
        let tombstones: BTreeSet<Id> = self
            .revisions
            .iter()
            .filter(|r| r.mutation.value.is_none())
            .map(|r| r.mutation.record_id)
            .collect();
        PersonalSummary {
            version: self.version,
            generation: self.generation,
            live_records: records.iter().filter(|r| r.value.is_some()).count() as u32,
            tombstones: tombstones.len() as u32,
            conflicts: records.iter().filter(|r| r.conflicted).count() as u32,
            digest: self.commitment(),
        }
    }
    pub fn records(&self) -> Vec<PersonalRecord> {
        self.selected_records()
            .map(|record| PersonalRecord {
                id: record.id,
                revision: record.revision,
                value: record.value.cloned(),
                conflicted: record.conflicted,
            })
            .collect()
    }
    pub(crate) fn selected_records(&self) -> impl Iterator<Item = PersonalRecordRef<'_>> {
        self.heads().into_iter().map(|(id, heads)| {
            let current = (heads.len() == 1).then(|| heads[0]);
            PersonalRecordRef {
                id,
                revision: current.map_or([0; 32], |event| event.revision),
                value: current.and_then(|event| event.mutation.value.as_ref()),
                conflicted: current.is_none(),
            }
        })
    }
    pub(crate) fn record_origin(&self, id: Id) -> Option<&PersonalValue> {
        // The authenticated canonical order puts this record's original first.
        self.revisions
            .iter()
            .find(|event| event.mutation.record_id == id)
            .and_then(|event| event.mutation.value.as_ref())
    }
    pub(crate) fn mutation_revision(&self, request_id: Id) -> Result<Id> {
        self.revisions
            .iter()
            .find(|event| event.mutation.request_id == request_id)
            .map(|event| event.revision)
            .ok_or(WalletError::Artifact)
    }
    pub(crate) fn matching_mutation_revision(
        &self,
        expected: &PersonalMutation,
    ) -> Result<Option<Id>> {
        match self
            .revisions
            .iter()
            .find(|event| event.mutation.request_id == expected.request_id)
        {
            Some(event) if event.mutation == *expected && event.resolved_heads.is_empty() => {
                Ok(Some(event.revision))
            }
            Some(_) => Err(WalletError::PersonalConflict),
            None => Ok(None),
        }
    }
    pub(crate) fn current_value(&self, record_id: Id, revision: Id) -> Result<&PersonalValue> {
        let heads = self.heads();
        let current = heads
            .get(&record_id)
            .filter(|heads| heads.len() == 1 && heads[0].revision == revision)
            .ok_or(WalletError::PersonalConflict)?[0];
        current
            .mutation
            .value
            .as_ref()
            .ok_or(WalletError::PersonalConflict)
    }
    pub fn conflicts(&self) -> Vec<PersonalConflict> {
        self.heads()
            .into_iter()
            .filter(|(_, heads)| heads.len() > 1)
            .map(|(record_id, heads)| PersonalConflict {
                record_id,
                heads: heads.into_iter().map(Self::record).collect(),
            })
            .collect()
    }
    pub(crate) fn values(&self) -> impl Iterator<Item = &PersonalValue> {
        self.revisions
            .iter()
            .filter_map(|r| r.mutation.value.as_ref())
    }
    pub(crate) fn scope(&self) -> Scope {
        self.scope
    }
    // Deterministic topological order means receiving the same valid event set
    // in either order produces the same semantics and canonical snapshot.
    fn ordered(events: Vec<Revision>) -> Result<Vec<Revision>> {
        if events.len() > MAX_REVISIONS
            || events
                .iter()
                .any(|event| event.resolved_heads.len() > MAX_REVISIONS)
        {
            return Err(WalletError::Limit);
        }
        let mut pending = BTreeMap::new();
        for event in events {
            if pending.insert(event.revision, event).is_some() {
                return refused();
            }
        }
        let mut seen = BTreeSet::new();
        let mut ordered = Vec::new();
        while !pending.is_empty() {
            let ready = pending
                .iter()
                .find(|(_, e)| e.parents().iter().all(|p| seen.contains(p)))
                .map(|(id, _)| *id)
                .ok_or(WalletError::PersonalDependency)?;
            let event = pending.remove(&ready).ok_or(WalletError::Artifact)?;
            seen.insert(ready);
            ordered.push(event);
        }
        Ok(ordered)
    }
    fn normalized(mut self) -> Result<Self> {
        self.revisions = Self::ordered(self.revisions)?;
        self.applied_bundles.sort_by_key(|b| b.bundle_id);
        self.generation = (self.revisions.len() + self.applied_bundles.len()) as u64;
        self.validate(self.scope)?;
        self.canonical_bytes()?;
        Ok(self)
    }
    pub(crate) fn validate(&self, expected: Scope) -> Result<()> {
        if self.purpose != PURPOSE
            || self.version != PERSONAL_SNAPSHOT_VERSION
            || self.scope != expected
            || self.scope.wallet_id == [0; 32]
            || self.scope.root_ref == [0; 32]
            || self.generation != (self.revisions.len() + self.applied_bundles.len()) as u64
        {
            return refused();
        }
        if self.revisions.len() > MAX_REVISIONS || self.applied_bundles.len() > MAX_APPLIED_BUNDLES
        {
            return Err(WalletError::Limit);
        }
        if Self::ordered(self.revisions.clone())? != self.revisions {
            return refused();
        }
        let mut seen: BTreeMap<Id, &Revision> = BTreeMap::new();
        let mut requests = BTreeSet::new();
        let mut originals: BTreeMap<Id, &PersonalValue> = BTreeMap::new();
        let mut ancestors: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for event in &self.revisions {
            let m = &event.mutation;
            if m.record_id == [0; 32]
                || m.request_id == [0; 32]
                || m.expected_parent == Some([0; 32])
                || !requests.insert(m.request_id)
                || event.revision != Revision::identity(self.scope, m, &event.resolved_heads)?
            {
                return refused();
            }
            if let Some(value) = &m.value {
                value.validate(self.scope)?;
            }
            let parents = event.parents();
            if !event.resolved_heads.is_empty()
                && (m.expected_parent.is_some()
                    || parents.len() < 2
                    || parents.windows(2).any(|w| w[0] >= w[1]))
            {
                return refused();
            }
            let mut ancestry = BTreeSet::new();
            for parent in &parents {
                let prior = seen.get(parent).ok_or(WalletError::PersonalDependency)?;
                if prior.mutation.record_id != m.record_id {
                    return refused();
                }
                let prior_ancestors = ancestors.get(parent).ok_or(WalletError::Artifact)?;
                if parents.iter().any(|other| prior_ancestors.contains(other)) {
                    return refused();
                }
                if m.value.is_some()
                    && (prior.mutation.value.is_none()
                        || prior_ancestors
                            .iter()
                            .any(|id| seen[id].mutation.value.is_none()))
                {
                    return Err(WalletError::PersonalConflict);
                }
                ancestry.extend(prior_ancestors);
                ancestry.insert(*parent);
            }
            if parents.is_empty() {
                let value = m.value.as_ref().ok_or(WalletError::PersonalConflict)?;
                if originals.insert(m.record_id, value).is_some() {
                    return Err(WalletError::PersonalConflict);
                }
            } else {
                let original = originals
                    .get(&m.record_id)
                    .ok_or(WalletError::PersonalDependency)?;
                if m.value
                    .as_ref()
                    .is_some_and(|new| !same_target(original, new))
                {
                    return Err(WalletError::PersonalConflict);
                }
            }
            ancestors.insert(event.revision, ancestry);
            seen.insert(event.revision, event);
        }
        if originals.len() > MAX_RECORDS {
            return Err(WalletError::Limit);
        }
        let mut last = None;
        for bundle in &self.applied_bundles {
            if bundle.bundle_id == [0; 32]
                || bundle.digest == [0; 32]
                || last.is_some_and(|prior| prior >= bundle.bundle_id)
            {
                return refused();
            }
            last = Some(bundle.bundle_id);
        }
        self.canonical_bytes()?;
        Ok(())
    }
    pub(crate) fn successor(&self, mutation: &PersonalMutation) -> Result<Self> {
        if self.matching_mutation_revision(mutation)?.is_some() {
            return Ok(self.clone());
        }
        if let Some(value) = &mutation.value {
            value.validate_edit()?;
        }
        let heads = self.heads();
        let current = heads.get(&mutation.record_id);
        if current.is_some_and(|h| h.len() != 1)
            || current.map(|h| h[0].revision) != mutation.expected_parent
            || self
                .revisions
                .iter()
                .any(|r| r.mutation.record_id == mutation.record_id && r.mutation.value.is_none())
        {
            return Err(WalletError::PersonalConflict);
        }
        let mut next = self.clone();
        next.revisions.push(Revision {
            revision: Revision::identity(self.scope, mutation, &[])?,
            mutation: mutation.clone(),
            resolved_heads: vec![],
        });
        next.normalized()
    }

    /// Recover the one ordinary mutation already authenticated in a pending
    /// candidate. A sync, resolution, unrelated edit or altered history cannot
    /// be selected through this path.
    pub(crate) fn retained_successor(
        &self,
        candidate: &Self,
        record: Id,
    ) -> Result<PersonalMutation> {
        self.retained_mutation(candidate, Some(record))
    }

    pub(crate) fn retained_mutation(
        &self,
        candidate: &Self,
        record: Option<Id>,
    ) -> Result<PersonalMutation> {
        if candidate.revisions.len() != self.revisions.len() + 1 {
            return refused();
        }
        let selected_requests = self
            .revisions
            .iter()
            .map(|event| event.mutation.request_id)
            .collect::<BTreeSet<_>>();
        let event = candidate
            .revisions
            .iter()
            .find(|event| !selected_requests.contains(&event.mutation.request_id))
            .ok_or(WalletError::RecoveryGuarded)?;
        if record.is_some_and(|record| event.mutation.record_id != record) {
            return Err(WalletError::UnknownOperation);
        }
        if !event.resolved_heads.is_empty() || self.successor(&event.mutation)? != *candidate {
            return refused();
        }
        Ok(event.mutation.clone())
    }
    pub fn resolve(&self, resolution: &PersonalResolution) -> Result<Self> {
        let mutation = PersonalMutation {
            request_id: resolution.request_id,
            record_id: resolution.record_id,
            expected_parent: None,
            value: resolution.value.clone(),
        };
        if let Some(old) = self
            .revisions
            .iter()
            .find(|r| r.mutation.request_id == resolution.request_id)
        {
            return if old.mutation == mutation && old.resolved_heads == resolution.expected_heads {
                Ok(self.clone())
            } else {
                Err(WalletError::PersonalConflict)
            };
        }
        if let Some(value) = &resolution.value {
            value.validate_edit()?;
        }
        let heads = self.heads();
        let expected: Vec<Id> = heads
            .get(&resolution.record_id)
            .into_iter()
            .flatten()
            .map(|e| e.revision)
            .collect();
        if expected.len() < 2
            || expected != resolution.expected_heads
            || (resolution.value.is_some()
                && self.revisions.iter().any(|r| {
                    r.mutation.record_id == resolution.record_id && r.mutation.value.is_none()
                }))
        {
            return Err(WalletError::PersonalConflict);
        }
        let mut next = self.clone();
        next.revisions.push(Revision {
            revision: Revision::identity(self.scope, &mutation, &expected)?,
            mutation,
            resolved_heads: expected,
        });
        next.normalized()
    }
    /// Strict recovery admission preserves every selected event and receipt.
    /// This never unions competing histories or admits an older backup.
    pub(crate) fn accepts(&self, incoming: &Self) -> Result<()> {
        incoming.validate(self.scope)?;
        if self
            .revisions
            .iter()
            .any(|e| !incoming.revisions.contains(e))
            || self
                .applied_bundles
                .iter()
                .any(|b| !incoming.applied_bundles.contains(b))
        {
            return Err(WalletError::PersonalConflict);
        }
        Ok(())
    }
    /// A transport projection removes the ENTIRE local-only record lineage,
    /// including its deletions/resolutions. Bundle receipts stay local.
    pub fn sync_projection(&self) -> Result<Self> {
        self.validate(self.scope)?;
        let excluded: BTreeSet<Id> = self
            .revisions
            .iter()
            .filter(|e| {
                e.mutation
                    .value
                    .as_ref()
                    .is_some_and(|v| !v.sync_supported())
            })
            .map(|e| e.mutation.record_id)
            .collect();
        let mut next = self.clone();
        next.revisions
            .retain(|e| !excluded.contains(&e.mutation.record_id));
        next.applied_bundles.clear();
        next.normalized()
    }
    pub(crate) fn validate_sync(&self) -> Result<()> {
        self.validate(self.scope)?;
        if !self.applied_bundles.is_empty() || self.values().any(|v| !v.sync_supported()) {
            return refused();
        }
        Ok(())
    }
    /// A retained import or export fact, used only with its exact protected
    /// original bytes. A fact never reconstructs a missing original carrier.
    pub(crate) fn bundle_digest(&self, bundle_id: Id) -> Option<Id> {
        self.applied_bundles
            .iter()
            .find(|fact| fact.bundle_id == bundle_id)
            .map(|fact| fact.digest)
    }
    /// Network merge is deliberately separate from strict backup admission.
    /// Dependency/capacity errors leave the caller's complete state unchanged.
    pub fn merge_sync(&self, incoming: &Self, bundle_id: Id, digest: Id) -> Result<Self> {
        self.validate(self.scope)?;
        incoming.validate_sync()?;
        if incoming.scope != self.scope || bundle_id == [0; 32] || digest == [0; 32] {
            return refused();
        }
        if let Some(old) = self
            .applied_bundles
            .iter()
            .find(|b| b.bundle_id == bundle_id)
        {
            return if old.digest == digest {
                Ok(self.clone())
            } else {
                Err(WalletError::PersonalConflict)
            };
        }
        if self.applied_bundles.len() >= MAX_APPLIED_BUNDLES {
            return Err(WalletError::Limit);
        }
        let mut next = self.clone();
        for event in &incoming.revisions {
            if let Some(old) = next.revisions.iter().find(|e| {
                e.revision == event.revision || e.mutation.request_id == event.mutation.request_id
            }) {
                if old != event {
                    return Err(WalletError::PersonalConflict);
                }
            } else {
                next.revisions.push(event.clone());
            }
        }
        next.applied_bundles
            .push(AppliedBundle { bundle_id, digest });
        next.normalized()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Frozen pre-S05 v2 JSON and hash, calculated from the original four-field
    // Contact codec. Do not regenerate these from the current Contact struct.
    const OLD_CONTACT_SNAPSHOT: &[u8] = br#"{"purpose":"CEC-W06-PERSONAL-SNAPSHOT-v2","version":2,"scope":{"wallet_id":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"root_ref":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2]},"generation":1,"revisions":[{"revision":[119,204,237,48,204,213,213,35,128,91,220,152,163,222,141,193,77,0,47,234,33,132,23,160,162,5,70,145,135,175,253,228],"mutation":{"request_id":[120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120,120],"record_id":[121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121,121],"expected_parent":null,"value":{"kind":"Contact","name":"old contact","recipient":[7,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"identity":{"owner":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"network":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"configuration":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"profile":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4],"genesis":[5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5]},"provenance":"UserEntered"}},"resolved_heads":[]}],"applied_bundles":[]}"#;
    const OLD_CONTACT_REVISION: Id = [
        119, 204, 237, 48, 204, 213, 213, 35, 128, 91, 220, 152, 163, 222, 141, 193, 77, 0, 47,
        234, 33, 132, 23, 160, 162, 5, 70, 145, 135, 175, 253, 228,
    ];
    const OLD_CONTACT_COMMITMENT: Id = [
        248, 126, 151, 209, 200, 151, 175, 207, 144, 83, 158, 127, 133, 214, 186, 58, 13, 135, 122,
        23, 118, 113, 5, 54, 76, 218, 11, 241, 87, 223, 63, 229,
    ];
    fn scope() -> Scope {
        Scope {
            wallet_id: [1; 32],
            root_ref: [2; 32],
        }
    }
    fn contact_destination(root: u8, owner: u8) -> ContactDestination {
        let mut recipient = [0; 32];
        recipient[0] = root;
        ContactDestination {
            recipient,
            identity: ImportedIdentity {
                owner: [owner; 32],
                network: [2; 32],
                configuration: [3; 32],
                profile: [4; 32],
                genesis: [5; 32],
            },
        }
    }
    fn enriched_contact() -> PersonalValue {
        let primary = contact_destination(7, 1);
        PersonalValue::Contact {
            name: "saved contact".into(),
            recipient: primary.recipient,
            identity: primary.identity,
            provenance: ContactProvenance::UserEntered,
            additional_destinations: vec![contact_destination(8, 6)],
            favorite: true,
            private_note: "private note marker".into(),
        }
    }
    fn derived_personal_account() -> PersonalAccount {
        use cec_wallet_keys::{DerivationPath, DerivationVersion, Purpose};

        PersonalAccount::Derived {
            allocation: Receipt {
                command: cec_wallet_catalog::Command {
                    scope: scope(),
                    request_id: [3; 32],
                    expected_generation: 0,
                    action: cec_wallet_catalog::Action::Allocate {
                        version: DerivationVersion::DevV1,
                        namespace: [4; 32],
                        label: "account".into(),
                    },
                },
                generation: 1,
                path: DerivationPath {
                    version: DerivationVersion::DevV1,
                    network_namespace: [4; 32],
                    account_index: 0,
                    purpose: Purpose::FinancialSeed,
                },
            },
            identity: contact_destination(7, 1).identity,
        }
    }

    #[test]
    fn s01_annotation_default_preserves_original_bytes_and_revision() {
        let account = serde_json::to_string(&derived_personal_account()).unwrap();
        let operation = serde_json::to_string(&[37u8; 32]).unwrap();
        // This is the v2 wire layout before the optional label existed.
        let old_value = format!(
            r#"{{"kind":"Annotation","account":{account},"operation":{operation},"text":"old note","categories":[]}}"#,
        );
        let value: PersonalValue = serde_json::from_str(&old_value).unwrap();
        assert_eq!(serde_json::to_string(&value).unwrap(), old_value);
        let request = PersonalMutation {
            request_id: [38; 32],
            record_id: [39; 32],
            expected_parent: None,
            value: Some(value),
        };
        let old = PersonalSnapshot::empty(scope())
            .unwrap()
            .successor(&request)
            .unwrap();
        let bytes = old.canonical_bytes().unwrap();
        let reopened = PersonalSnapshot::decode(&bytes, scope()).unwrap();
        let revision = old.mutation_revision(request.request_id).unwrap();
        let mut value = request.value.clone().unwrap();
        if let PersonalValue::Annotation { friendly_label, .. } = &mut value {
            *friendly_label = Some("New label".into());
        }
        let updated = reopened
            .successor(&PersonalMutation {
                request_id: [40; 32],
                record_id: request.record_id,
                expected_parent: Some(revision),
                value: Some(value),
            })
            .unwrap();
        assert_eq!(
            updated.mutation_revision(request.request_id).unwrap(),
            revision
        );
        assert_eq!(updated.successor(&request).unwrap(), updated);
        assert_eq!(updated.sync_projection().unwrap(), updated);
    }

    #[test]
    fn s04_batch_template_exact_amounts_and_retained_template_lineage() {
        use cec_crypto::pndr_contacts::ContactIssuer;

        let mut first = ContactIssuer::generate()
            .unwrap()
            .public_key()
            .contact_exchange_bytes();
        // Both compressed encodings are valid receiving keys. In particular,
        // the high bit is the sign of the point, not part of a field element.
        first[31] &= 0x7f;
        let mut second = first;
        second[31] |= 0x80;
        assert!(ContactPublicKey::parse(first).is_ok());
        assert!(ContactPublicKey::parse(second).is_ok());
        let account = derived_personal_account();
        let legacy = PersonalMutation {
            request_id: [5; 32],
            record_id: [6; 32],
            expected_parent: None,
            value: Some(PersonalValue::Template {
                account: account.clone(),
                payment: crate::pndr_api::PaymentLeg {
                    root_hex: hex::encode(first),
                    asset_hex: hex::encode(cec_nam::note::NATIVE),
                    amount: 7,
                },
                contact: None,
                memo: "legacy message".into(),
            }),
        };
        let old = PersonalSnapshot::empty(scope())
            .unwrap()
            .successor(&legacy)
            .unwrap();
        let old_revision = old.records()[0].revision;
        let legs = vec![
            BatchTemplateLeg {
                recipient: first,
                asset: cec_nam::note::NATIVE,
                amount: Some(u64::MAX),
            },
            BatchTemplateLeg {
                recipient: second,
                asset: [9; 32],
                amount: None,
            },
        ];
        let batch = PersonalValue::BatchTemplate {
            account,
            name: "recurring patterns".into(),
            legs,
        };
        let wire = serde_json::to_value(&batch).unwrap();
        assert_eq!(
            wire["legs"][0]["amount"].as_str(),
            Some("18446744073709551615")
        );
        assert!(wire["legs"][1].get("amount").is_none());
        for invalid in [
            serde_json::json!(1),
            serde_json::json!("01"),
            serde_json::json!("0"),
            serde_json::json!("18446744073709551616"),
        ] {
            let mut candidate = wire.clone();
            candidate["legs"][0]["amount"] = invalid;
            assert!(serde_json::from_value::<PersonalValue>(candidate).is_err());
        }
        let mut candidate = wire;
        candidate["private_note"] = serde_json::json!("installation-local");
        assert!(serde_json::from_value::<PersonalValue>(candidate).is_err());

        let mut duplicate = batch.clone();
        if let PersonalValue::BatchTemplate { legs, .. } = &mut duplicate {
            legs.push(legs[0].clone());
        }
        assert!(duplicate.validate(scope()).is_err());
        let update = PersonalMutation {
            request_id: [8; 32],
            record_id: legacy.record_id,
            expected_parent: Some(old_revision),
            value: Some(batch.clone()),
        };
        let updated = old.successor(&update).unwrap();
        let revision = updated.records()[0].revision;
        assert!(updated.revisions[0] == old.revisions[0]);
        let synced = updated.sync_projection().unwrap();
        let reopened =
            PersonalSnapshot::decode(&synced.canonical_bytes().unwrap(), scope()).unwrap();
        assert_eq!(
            reopened.current_value(legacy.record_id, revision).unwrap(),
            &batch
        );
        assert!(
            reopened
                .current_value(legacy.record_id, old_revision)
                .is_err()
        );
        let deleted = reopened
            .successor(&PersonalMutation {
                request_id: [9; 32],
                record_id: legacy.record_id,
                expected_parent: Some(revision),
                value: None,
            })
            .unwrap();
        assert!(deleted.current_value(legacy.record_id, revision).is_err());
        assert!(
            deleted
                .current_value(legacy.record_id, deleted.records()[0].revision)
                .is_err()
        );
    }
    #[test]
    fn s05_frozen_old_contact_bytes_and_revision_remain_exact() {
        let old = PersonalSnapshot::decode(OLD_CONTACT_SNAPSHOT, scope()).unwrap();
        assert_eq!(old.canonical_bytes().unwrap(), OLD_CONTACT_SNAPSHOT);
        assert_eq!(old.records()[0].revision, OLD_CONTACT_REVISION);
        assert_eq!(old.commitment(), OLD_CONTACT_COMMITMENT);
        assert!(matches!(
            old.records()[0].value.as_ref(),
            Some(PersonalValue::Contact {
                additional_destinations,
                favorite: false,
                private_note,
                ..
            }) if additional_destinations.is_empty() && private_note.is_empty()
        ));
        // Explicit defaults have the same semantic hash, but are not canonical
        // persisted v2 bytes and must not create a second carrier encoding.
        for (field, value) in [
            ("additional_destinations", serde_json::json!([])),
            ("favorite", serde_json::json!(false)),
            ("private_note", serde_json::json!("")),
        ] {
            let mut noncanonical: serde_json::Value =
                serde_json::from_slice(OLD_CONTACT_SNAPSHOT).unwrap();
            noncanonical["revisions"][0]["mutation"]["value"][field] = value;
            assert!(
                PersonalSnapshot::decode(&serde_json::to_vec(&noncanonical).unwrap(), scope())
                    .is_err()
            );
        }
        // Existing old names were NUL-safe, not control-safe. Their revision
        // histories must still authenticate rather than requiring a rewrite.
        let mut historical = old.revisions[0].mutation.clone();
        if let Some(PersonalValue::Contact { name, .. }) = &mut historical.value {
            *name = "old\tcontact".into();
        }
        assert!(
            PersonalSnapshot::empty(scope())
                .unwrap()
                .successor(&historical)
                .is_err()
        );
        let request = historical;
        let mut historical = old.clone();
        historical.revisions[0].mutation = request.clone();
        historical.revisions[0].revision = Revision::identity(scope(), &request, &[]).unwrap();
        assert_eq!(
            PersonalSnapshot::decode(&historical.canonical_bytes().unwrap(), scope()).unwrap(),
            historical
        );
        assert_eq!(historical.successor(&request).unwrap(), historical);
    }
    #[test]
    fn s05_contact_destinations_text_bounds_and_closed_codec() {
        let valid = enriched_contact();
        valid.validate(scope()).unwrap();
        let bytes = serde_json::to_vec(&valid).unwrap();
        assert_eq!(
            serde_json::from_slice::<PersonalValue>(&bytes).unwrap(),
            valid
        );
        assert!(!format!("{valid:?}").contains("private note marker"));
        assert!(!format!("{:?}", contact_destination(8, 6)).contains("recipient"));
        let mut cases = Vec::new();
        for field in ["owner", "network", "configuration", "profile", "genesis"] {
            let mut invalid = serde_json::to_value(&valid).unwrap();
            invalid["additional_destinations"][0]["identity"][field] =
                serde_json::json!(vec![0; 32]);
            cases.push(serde_json::from_value::<PersonalValue>(invalid).unwrap());
        }
        for malformed in [[0; 32], [255; 32]] {
            let mut invalid = valid.clone();
            if let PersonalValue::Contact {
                additional_destinations,
                ..
            } = &mut invalid
            {
                additional_destinations[0].recipient = malformed;
            }
            cases.push(invalid);
        }
        for duplicate in [contact_destination(7, 1), contact_destination(8, 6)] {
            let mut invalid = valid.clone();
            if let PersonalValue::Contact {
                additional_destinations,
                ..
            } = &mut invalid
            {
                additional_destinations.push(duplicate);
            }
            cases.push(invalid);
        }
        for note in [
            "x".repeat(MAX_CONTACT_NOTE_BYTES + 1),
            "a\nb".into(),
            "a\0b".into(),
            "a\u{7f}b".into(),
        ] {
            let mut invalid = valid.clone();
            if let PersonalValue::Contact { private_note, .. } = &mut invalid {
                *private_note = note;
            }
            cases.push(invalid);
        }
        for name in ["x".repeat(257), "a\tb".into()] {
            let mut invalid = valid.clone();
            if let PersonalValue::Contact { name: selected, .. } = &mut invalid {
                *selected = name;
            }
            cases.push(invalid);
        }
        for invalid in cases {
            assert!(invalid.validate(scope()).is_err());
        }
        let mut bounded = valid.clone();
        if let PersonalValue::Contact {
            additional_destinations,
            private_note,
            name,
            ..
        } = &mut bounded
        {
            *additional_destinations = (8..15)
                .map(|root| contact_destination(root, root))
                .collect();
            *private_note = "x".repeat(MAX_CONTACT_NOTE_BYTES);
            *name = "x".repeat(256);
        }
        bounded.validate(scope()).unwrap();
        if let PersonalValue::Contact {
            additional_destinations,
            ..
        } = &mut bounded
        {
            additional_destinations.push(contact_destination(15, 15));
        }
        assert!(bounded.validate(scope()).is_err());
        // A matching root under a distinct complete context is independently
        // identified, and grouping may cross networks without merging identity.
        let mut distinct = valid.clone();
        if let PersonalValue::Contact {
            additional_destinations,
            ..
        } = &mut distinct
        {
            let mut foreign = contact_destination(7, 1);
            foreign.identity.network = [99; 32];
            additional_destinations.push(foreign);
        }
        distinct.validate(scope()).unwrap();
        for field in ["accepted", "trusted", "tags"] {
            let mut invalid = serde_json::to_value(&valid).unwrap();
            invalid[field] = serde_json::json!(true);
            assert!(serde_json::from_value::<PersonalValue>(invalid).is_err());
        }
        let mut missing = serde_json::to_value(&valid).unwrap();
        missing["additional_destinations"][0]["identity"]
            .as_object_mut()
            .unwrap()
            .remove("owner");
        assert!(serde_json::from_value::<PersonalValue>(missing).is_err());
    }
    #[test]
    fn s05_contact_metadata_preserves_anchor_conflicts_and_terminal_delete() {
        let old = PersonalSnapshot::decode(OLD_CONTACT_SNAPSHOT, scope()).unwrap();
        let edit = PersonalMutation {
            request_id: [130; 32],
            record_id: [121; 32],
            expected_parent: Some(OLD_CONTACT_REVISION),
            value: Some(enriched_contact()),
        };
        let enriched = old.successor(&edit).unwrap();
        assert!(enriched.revisions[0] == old.revisions[0]);
        assert_eq!(enriched.revisions.len(), 2);
        assert_eq!(enriched.successor(&edit).unwrap(), enriched);
        let mut changed_retry = edit.clone();
        if let Some(PersonalValue::Contact { favorite, .. }) = &mut changed_retry.value {
            *favorite = false;
        }
        assert!(enriched.successor(&changed_retry).is_err());
        for target in 0..3 {
            let mut mutation = edit.clone();
            mutation.request_id = [131 + target; 32];
            match mutation.value.as_mut().unwrap() {
                PersonalValue::Contact {
                    recipient,
                    identity,
                    ..
                } if target < 2 => {
                    if target == 0 {
                        recipient[0] = 9;
                    } else {
                        identity.owner = [9; 32];
                    }
                }
                value => {
                    *value = PersonalValue::Category {
                        name: "variant bypass".into(),
                    }
                }
            }
            assert!(old.successor(&mutation).is_err());
        }
        let mut branch = edit.clone();
        branch.request_id = [134; 32];
        if let Some(PersonalValue::Contact {
            additional_destinations,
            private_note,
            ..
        }) = &mut branch.value
        {
            additional_destinations.clear();
            *private_note = "concurrent alternative".into();
        }
        let branch = old.successor(&branch).unwrap();
        let conflict = deliver(&enriched, &branch, 135);
        assert_eq!(conflict.revisions.len(), 3);
        assert_eq!(conflict.records()[0].value, None);
        assert!(conflict.records()[0].conflicted);
        assert_eq!(conflict.conflicts()[0].heads.len(), 2);
        let mut unsafe_name = enriched_contact();
        if let PersonalValue::Contact {
            name,
            additional_destinations,
            favorite,
            private_note,
            ..
        } = &mut unsafe_name
        {
            *name = "unsafe\tname".into();
            additional_destinations.clear();
            *favorite = false;
            private_note.clear();
        }
        assert!(
            conflict
                .resolve(&PersonalResolution {
                    request_id: [145; 32],
                    record_id: [121; 32],
                    expected_heads: conflict.conflicts()[0]
                        .heads
                        .iter()
                        .map(|head| head.revision)
                        .collect(),
                    value: Some(unsafe_name),
                })
                .is_err()
        );
        let deleted = enriched
            .successor(&PersonalMutation {
                request_id: [136; 32],
                record_id: [121; 32],
                expected_parent: Some(enriched.records()[0].revision),
                value: None,
            })
            .unwrap();
        assert_eq!(deliver(&deleted, &old, 137).records(), deleted.records());
        assert!(deleted.accepts(&enriched).is_err());
        let deletion_conflict = deliver(&deleted, &branch, 138);
        assert_eq!(deletion_conflict.summary().tombstones, 1);
        assert_eq!(deletion_conflict.revisions.len(), 4);
        let mut resolution = PersonalResolution {
            request_id: [139; 32],
            record_id: [121; 32],
            expected_heads: deletion_conflict.conflicts()[0]
                .heads
                .iter()
                .map(|head| head.revision)
                .collect(),
            value: Some(enriched_contact()),
        };
        assert!(deletion_conflict.resolve(&resolution).is_err());
        resolution.value = None;
        let terminal = deletion_conflict.resolve(&resolution).unwrap();
        assert_eq!(terminal.summary().conflicts, 0);
        assert_eq!(terminal.revisions.len(), 5);
        assert_eq!(terminal.records()[0].value, None);
        assert_eq!(
            PersonalSnapshot::decode(&terminal.canonical_bytes().unwrap(), scope()).unwrap(),
            terminal
        );
        assert_eq!(
            deliver(&terminal, &branch, 140).records(),
            terminal.records()
        );
        assert!(
            PersonalSnapshot::decode(
                &enriched.canonical_bytes().unwrap(),
                Scope {
                    wallet_id: [9; 32],
                    ..scope()
                }
            )
            .is_err()
        );
    }
    #[test]
    fn exact_revisions_tombstones_and_atomic_snapshot_conflicts() {
        let empty = PersonalSnapshot::empty(scope()).unwrap();
        let mut request = PersonalMutation {
            request_id: [3; 32],
            record_id: [4; 32],
            expected_parent: None,
            value: Some(PersonalValue::Note {
                account: None,
                text: "private-distinct-marker".into(),
                categories: vec![],
            }),
        };
        let first = empty.successor(&request).unwrap();
        assert_eq!(first, first.successor(&request).unwrap());
        request.value = Some(PersonalValue::Note {
            account: None,
            text: "substitute".into(),
            categories: vec![],
        });
        assert!(first.successor(&request).is_err());
        request.request_id = [5; 32];
        request.expected_parent = Some(first.records()[0].revision);
        request.value = None;
        let deleted = first.successor(&request).unwrap();
        assert_eq!(deleted.summary().tombstones, 1);
        assert!(deleted.accepts(&first).is_err());
        assert!(
            first
                .successor(&PersonalMutation {
                    expected_parent: None,
                    ..request.clone()
                })
                .is_err()
        );
        let bytes = deleted.canonical_bytes().unwrap();
        assert_eq!(PersonalSnapshot::decode(&bytes, scope()).unwrap(), deleted);
        assert!(
            PersonalSnapshot::decode(
                &bytes,
                Scope {
                    wallet_id: [9; 32],
                    ..scope()
                }
            )
            .is_err()
        );
        assert!(!format!("{:?}", deleted).contains("private-distinct-marker"));
        let mut trailing = bytes;
        trailing.extend(b" ");
        assert!(PersonalSnapshot::decode(&trailing, scope()).is_err());
    }
    #[test]
    fn bounded_text_and_count_refuse_without_eviction() {
        let mut selected = PersonalSnapshot::empty(scope()).unwrap();
        let too_large = PersonalMutation {
            request_id: [1; 32],
            record_id: [2; 32],
            expected_parent: None,
            value: Some(PersonalValue::Note {
                account: None,
                text: "x".repeat(MAX_TEXT_BYTES + 1),
                categories: vec![],
            }),
        };
        assert!(selected.successor(&too_large).is_err());
        for index in 0..MAX_RECORDS {
            let mut id = [1; 32];
            id[..8].copy_from_slice(&(index as u64).to_le_bytes());
            selected = selected
                .successor(&PersonalMutation {
                    request_id: id,
                    record_id: id,
                    expected_parent: None,
                    value: Some(PersonalValue::Category {
                        name: "bounded".into(),
                    }),
                })
                .unwrap();
        }
        assert!(
            selected
                .successor(&PersonalMutation {
                    request_id: [9; 32],
                    record_id: [9; 32],
                    expected_parent: None,
                    value: Some(PersonalValue::Category {
                        name: "overflow".into()
                    })
                })
                .is_err()
        );
        assert_eq!(selected.records().len(), MAX_RECORDS);
    }
    fn note(request: u8, record: u8, parent: Option<Id>, value: &str) -> PersonalMutation {
        PersonalMutation {
            request_id: [request; 32],
            record_id: [record; 32],
            expected_parent: parent,
            value: Some(PersonalValue::Note {
                account: None,
                text: value.into(),
                categories: vec![],
            }),
        }
    }
    fn deliver(local: &PersonalSnapshot, remote: &PersonalSnapshot, id: u8) -> PersonalSnapshot {
        let projection = remote.sync_projection().unwrap();
        local
            .merge_sync(&projection, [id; 32], projection.commitment())
            .unwrap()
    }
    #[test]
    fn causal_merge_conflicts_resolution_and_unseen_branches() {
        let empty = PersonalSnapshot::empty(scope()).unwrap();
        let initial = empty.successor(&note(10, 11, None, "original")).unwrap();
        let parent = Some(initial.records()[0].revision);
        let a = initial.successor(&note(12, 11, parent, "A")).unwrap();
        let b = initial
            .successor(&note(13, 11, parent, "B"))
            .unwrap()
            .successor(&note(14, 15, None, "independent"))
            .unwrap();
        let ab = deliver(&a, &b, 80);
        let ba = deliver(&b, &a, 81);
        assert_eq!(ab.records(), ba.records());
        assert_eq!(ab.conflicts(), ba.conflicts());
        assert_eq!(ab.summary().conflicts, 1);
        assert_eq!(ab.summary().live_records, 1);
        assert!(
            ab.records()
                .iter()
                .find(|r| r.id == [11; 32])
                .unwrap()
                .conflicted
        );
        let roundtrip = PersonalSnapshot::decode(&ab.canonical_bytes().unwrap(), scope()).unwrap();
        assert_eq!(roundtrip, ab);
        let resolution = PersonalResolution {
            request_id: [16; 32],
            record_id: [11; 32],
            expected_heads: ab.conflicts()[0].heads.iter().map(|r| r.revision).collect(),
            value: note(1, 1, None, "chosen").value,
        };
        let resolved = ab.resolve(&resolution).unwrap();
        assert_eq!(resolved.summary().conflicts, 0);
        assert_eq!(resolved, resolved.resolve(&resolution).unwrap());
        let mut stale = resolution.clone();
        stale.request_id = [17; 32];
        assert!(resolved.resolve(&stale).is_err());
        assert_eq!(deliver(&resolved, &a, 82).records(), resolved.records());
        // An unseen genuine branch remains visible after consuming A and B.
        let unseen = initial.successor(&note(18, 11, parent, "C")).unwrap();
        let later = deliver(&resolved, &unseen, 83);
        assert_eq!(later.conflicts().len(), 1);
        assert_eq!(later.conflicts()[0].heads.len(), 2);
        let reversed = deliver(&unseen, &resolved, 84);
        assert_eq!(later.records(), reversed.records());
        assert_eq!(later.conflicts(), reversed.conflicts());
        assert!(a.accepts(&b).is_err());
        assert!(ab.accepts(&initial).is_err());
        assert!(initial.accepts(&ab).is_ok());
    }
    #[test]
    fn terminal_delete_conflict_history_and_local_only_projection() {
        let initial = PersonalSnapshot::empty(scope())
            .unwrap()
            .successor(&note(20, 21, None, "initial"))
            .unwrap();
        let parent = Some(initial.records()[0].revision);
        let deletion = PersonalMutation {
            request_id: [22; 32],
            record_id: [21; 32],
            expected_parent: parent,
            value: None,
        };
        let deleted = initial.successor(&deletion).unwrap();
        assert_eq!(deliver(&deleted, &initial, 85).records(), deleted.records());
        assert!(
            deleted
                .successor(&note(
                    23,
                    21,
                    Some(deleted.records()[0].revision),
                    "resurrect"
                ))
                .is_err()
        );
        let edited = initial
            .successor(&note(24, 21, parent, "concurrent"))
            .unwrap();
        let conflict = deliver(&deleted, &edited, 86);
        assert_eq!(conflict.summary().tombstones, 1);
        assert_eq!(conflict.summary().conflicts, 1);
        assert!(conflict.records()[0].value.is_none());
        let mut resolution = PersonalResolution {
            request_id: [25; 32],
            record_id: [21; 32],
            expected_heads: conflict.conflicts()[0]
                .heads
                .iter()
                .map(|r| r.revision)
                .collect(),
            value: note(1, 1, None, "resurrect").value,
        };
        assert!(conflict.resolve(&resolution).is_err());
        resolution.value = None;
        let resolved = conflict.resolve(&resolution).unwrap();
        assert_eq!(deliver(&resolved, &edited, 87).summary().conflicts, 0);
        let preference = PersonalMutation {
            request_id: [26; 32],
            record_id: [27; 32],
            expected_parent: None,
            value: Some(PersonalValue::Preference {
                appearance: Appearance::Dark,
            }),
        };
        let local = resolved.successor(&preference).unwrap();
        let mut preference_delete = preference.clone();
        preference_delete.request_id = [28; 32];
        preference_delete.expected_parent = Some(
            local
                .records()
                .iter()
                .find(|r| r.id == [27; 32])
                .unwrap()
                .revision,
        );
        preference_delete.value = None;
        let local = local.successor(&preference_delete).unwrap();
        let projection = local.sync_projection().unwrap();
        assert!(
            projection
                .revisions
                .iter()
                .all(|e| e.mutation.record_id != [27; 32])
        );
        assert!(projection.applied_bundles.is_empty());
        assert!(
            projection
                .values()
                .all(|v| !matches!(v, PersonalValue::Preference { .. }))
        );
        assert!(local.validate_sync().is_err());
        assert_eq!(local.summary().tombstones, 2);
        assert_eq!(projection.summary().tombstones, 1);
    }
    #[test]
    fn identities_missing_ancestry_and_aggregate_capacity_are_atomic() {
        let empty = PersonalSnapshot::empty(scope()).unwrap();
        let original = empty.successor(&note(30, 31, None, "original")).unwrap();
        let projection = original.sync_projection().unwrap();
        let admitted = empty.merge_sync(&projection, [90; 32], [91; 32]).unwrap();
        assert_eq!(
            admitted,
            admitted
                .merge_sync(&projection, [90; 32], [91; 32])
                .unwrap()
        );
        assert!(
            admitted
                .merge_sync(&projection, [90; 32], [92; 32])
                .is_err()
        );
        let substitution = empty
            .successor(&note(30, 31, None, "substitution"))
            .unwrap();
        assert!(
            admitted
                .merge_sync(&substitution, [93; 32], [94; 32])
                .is_err()
        );
        let parent = Some(original.records()[0].revision);
        let mut missing = original.successor(&note(32, 31, parent, "next")).unwrap();
        missing.revisions.remove(0);
        missing.generation = 1;
        assert!(matches!(
            missing.validate(scope()),
            Err(WalletError::PersonalDependency)
        ));
        // Branches count against the SAME 512-event ceiling; no eviction.
        let mut full = original.clone();
        for index in 0..MAX_REVISIONS - 1 {
            let mut id = [100; 32];
            id[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let m = PersonalMutation {
                request_id: id,
                record_id: [31; 32],
                expected_parent: parent,
                value: note(1, 1, None, "branch").value,
            };
            full.revisions.push(Revision {
                revision: Revision::identity(scope(), &m, &[]).unwrap(),
                mutation: m,
                resolved_heads: vec![],
            });
        }
        let full = full.normalized().unwrap();
        assert_eq!(full.conflicts()[0].heads.len(), MAX_REVISIONS - 1);
        let additional = original
            .successor(&note(33, 31, parent, "too many"))
            .unwrap();
        assert!(matches!(
            full.merge_sync(&additional, [95; 32], [96; 32]),
            Err(WalletError::Limit)
        ));
        assert_eq!(full.revisions.len(), MAX_REVISIONS);
        let resolution = PersonalResolution {
            request_id: [34; 32],
            record_id: [31; 32],
            expected_heads: full.conflicts()[0]
                .heads
                .iter()
                .map(|r| r.revision)
                .collect(),
            value: None,
        };
        assert!(matches!(full.resolve(&resolution), Err(WalletError::Limit)));
        let mut receipts = empty.clone();
        for index in 0..MAX_APPLIED_BUNDLES {
            let mut id = [110; 32];
            id[..8].copy_from_slice(&(index as u64).to_le_bytes());
            receipts = receipts.merge_sync(&empty, id, [111; 32]).unwrap();
        }
        assert!(matches!(
            receipts.merge_sync(&empty, [112; 32], [113; 32]),
            Err(WalletError::Limit)
        ));
    }
    #[test]
    fn immutable_targets_and_closed_v2_nested_decoder() {
        let empty = PersonalSnapshot::empty(scope()).unwrap();
        let mut recipient = [0; 32];
        recipient[0] = 7;
        let contact = PersonalMutation {
            request_id: [120; 32],
            record_id: [121; 32],
            expected_parent: None,
            value: Some(PersonalValue::Contact {
                name: "private contact".into(),
                recipient,
                identity: ImportedIdentity {
                    owner: [1; 32],
                    network: [2; 32],
                    configuration: [3; 32],
                    profile: [4; 32],
                    genesis: [5; 32],
                },
                provenance: ContactProvenance::UserEntered,
                additional_destinations: vec![],
                favorite: false,
                private_note: String::new(),
            }),
        };
        let initial = empty.successor(&contact).unwrap();
        let mut retarget = contact.clone();
        retarget.request_id = [122; 32];
        retarget.expected_parent = Some(initial.records()[0].revision);
        if let Some(PersonalValue::Contact { recipient, .. }) = &mut retarget.value {
            recipient[0] = 8;
        }
        assert!(initial.successor(&retarget).is_err());
        let mut hostile = initial.clone();
        hostile.revisions.push(Revision {
            revision: Revision::identity(scope(), &retarget, &[]).unwrap(),
            mutation: retarget,
            resolved_heads: vec![],
        });
        hostile.revisions = PersonalSnapshot::ordered(hostile.revisions).unwrap();
        hostile.generation = 2;
        assert!(empty.merge_sync(&hostile, [123; 32], [124; 32]).is_err());
        // Concurrent creations under one already selected stable ID are an
        // identity collision, never a license to change the original target.
        let mut duplicate = initial.clone();
        let mut changed = contact.clone();
        changed.request_id = [125; 32];
        if let Some(PersonalValue::Contact { recipient, .. }) = &mut changed.value {
            recipient[0] = 8;
        }
        duplicate.revisions.push(Revision {
            revision: Revision::identity(scope(), &changed, &[]).unwrap(),
            mutation: changed,
            resolved_heads: vec![],
        });
        duplicate.revisions = PersonalSnapshot::ordered(duplicate.revisions).unwrap();
        duplicate.generation = 2;
        assert!(duplicate.validate(scope()).is_err());
        let bytes = initial.canonical_bytes().unwrap();
        assert_eq!(
            serde_json::from_slice::<PersonalSnapshot>(&bytes).unwrap(),
            initial
        );
        let original = serde_json::to_value(&initial).unwrap();
        let mut old = original.clone();
        old["version"] = serde_json::json!(1);
        assert!(serde_json::from_value::<PersonalSnapshot>(old).is_err());
        let mut unknown = original.clone();
        unknown["revisions"][0]["mutation"]["value"]["kind"] =
            serde_json::json!("SecuritySettings");
        assert!(serde_json::from_value::<PersonalSnapshot>(unknown).is_err());
        let mut wrong = original;
        wrong["purpose"] = serde_json::json!("CEC-W06-PERSONAL-SNAPSHOT-v1");
        assert!(serde_json::from_value::<PersonalSnapshot>(wrong).is_err());
    }
}
