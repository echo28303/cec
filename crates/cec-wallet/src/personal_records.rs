//! Bounded private metadata. Values are display data, never financial authority.
//! The complete local revision prefix is retained; conflicts refuse atomically.
use crate::{Result, WalletError};
use cec_core::Id;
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
const MAX_RECORD_BYTES: usize = 16 * 1024;
const PURPOSE: &str = "CEC-W06-PERSONAL-SNAPSHOT-v1";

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
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Appearance {
    System,
    Light,
    Dark,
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
    },
    Annotation {
        account: PersonalAccount,
        operation: Id,
        text: String,
        categories: Vec<Id>,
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: Id,
    mutation: PersonalMutation,
}
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct PersonalSnapshot {
    purpose: String,
    version: u16,
    scope: Scope,
    generation: u64,
    revisions: Vec<Revision>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotInput {
    purpose: String,
    version: u16,
    scope: Scope,
    generation: u64,
    revisions: Vec<Revision>,
}
/// Explicit caller-visible selected values. Debug always conceals user content.
#[derive(Clone, PartialEq, Eq)]
pub struct PersonalRecord {
    pub id: Id,
    pub revision: Id,
    pub value: Option<PersonalValue>,
}
/// Content-free summary safe for approval and recovery inventory projections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalSummary {
    pub version: u16,
    pub generation: u64,
    pub live_records: u32,
    pub tombstones: u32,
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
    ContactProvenance,
    Appearance
);

fn text(value: &str, max: usize) -> bool {
    value.len() <= max && !value.chars().any(|c| c == '\0')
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
    pub(crate) fn validate(&self, scope: Scope) -> Result<()> {
        let valid = match self {
            Self::WalletLabel { label } => text(label, 256),
            Self::Category { name } => !name.is_empty() && text(name, 256),
            Self::Contact {
                name,
                recipient,
                identity: context,
                ..
            } => {
                text(name, 256)
                    && *recipient != [0; 32]
                    && identity(context)
                    && cec_nam::note::FieldBytes::new(*recipient).is_ok()
            }
            Self::Annotation {
                account,
                operation,
                text: value,
                categories,
            } => {
                account.validate(scope)?;
                *operation != [0; 32] && text(value, MAX_TEXT_BYTES) && valid_categories(categories)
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
            PersonalValue::Template { account: a, .. },
            PersonalValue::Template { account: b, .. },
        ) => a == b,
        _ => false,
    }
}
fn valid_categories(ids: &[Id]) -> bool {
    ids.len() <= 16
        && !ids.contains(&[0; 32])
        && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
}
impl PersonalSnapshot {
    pub(crate) fn empty(scope: Scope) -> Result<Self> {
        if scope.wallet_id == [0; 32] || scope.root_ref == [0; 32] {
            return refused();
        }
        Ok(Self {
            purpose: PURPOSE.into(),
            version: 1,
            scope,
            generation: 0,
            revisions: Vec::new(),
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
        // This type is constructible only through bounded checked paths.
        let bytes = serde_json::to_vec(self).expect("personal snapshot serialization");
        let mut hash = Sha256::new();
        hash.update(b"CEC-W06-PERSONAL-COMMITMENT-v1\0");
        hash.update(bytes);
        hash.finalize().into()
    }
    pub fn summary(&self) -> PersonalSummary {
        let records = self.records();
        PersonalSummary {
            version: self.version,
            generation: self.generation,
            live_records: records.iter().filter(|r| r.value.is_some()).count() as u32,
            tombstones: records.iter().filter(|r| r.value.is_none()).count() as u32,
            digest: self.commitment(),
        }
    }
    pub fn records(&self) -> Vec<PersonalRecord> {
        let mut records = BTreeMap::new();
        for r in &self.revisions {
            records.insert(
                r.mutation.record_id,
                PersonalRecord {
                    id: r.mutation.record_id,
                    revision: r.revision,
                    value: r.mutation.value.clone(),
                },
            );
        }
        records.into_values().collect()
    }
    pub(crate) fn values(&self) -> impl Iterator<Item = &PersonalValue> {
        self.revisions
            .iter()
            .filter_map(|r| r.mutation.value.as_ref())
    }
    pub(crate) fn scope(&self) -> Scope {
        self.scope
    }
    pub(crate) fn validate(&self, expected: Scope) -> Result<()> {
        if self.purpose != PURPOSE
            || self.version != 1
            || self.scope != expected
            || self.generation != self.revisions.len() as u64
            || self.revisions.len() > MAX_REVISIONS
        {
            return refused();
        }
        let mut built = Self::empty(expected)?;
        for r in &self.revisions {
            let next = built.successor(&r.mutation)?;
            if next.revisions.len() != built.revisions.len() + 1 || next.revisions.last() != Some(r)
            {
                return refused();
            }
            built = next;
        }
        Ok(())
    }
    pub(crate) fn successor(&self, mutation: &PersonalMutation) -> Result<Self> {
        if mutation.record_id == [0; 32]
            || mutation.request_id == [0; 32]
            || mutation.expected_parent == Some([0; 32])
        {
            return refused();
        }
        if let Some(value) = &mutation.value {
            value.validate(self.scope)?;
        }
        if let Some(old) = self
            .revisions
            .iter()
            .find(|r| r.mutation.request_id == mutation.request_id)
        {
            return if old.mutation == *mutation {
                Ok(self.clone())
            } else {
                Err(WalletError::PersonalConflict)
            };
        }
        let old = self
            .revisions
            .iter()
            .rev()
            .find(|r| r.mutation.record_id == mutation.record_id);
        if old.map(|r| r.revision) != mutation.expected_parent
            || (old.is_none() && mutation.value.is_none())
        {
            return Err(WalletError::PersonalConflict);
        }
        // Record kind is stable across revisions, including deletion history.
        let original_value = self
            .revisions
            .iter()
            .find(|r| r.mutation.record_id == mutation.record_id)
            .and_then(|r| r.mutation.value.as_ref());
        // A deleted stable identity is terminal; recreation uses a fresh ID.
        if old.is_some_and(|r| r.mutation.value.is_none()) {
            return Err(WalletError::PersonalConflict);
        }
        if let (Some(old), Some(new)) = (original_value, mutation.value.as_ref()) {
            if !same_target(old, new) {
                return Err(WalletError::PersonalConflict);
            }
        }
        if self.revisions.len() >= MAX_REVISIONS
            || (old.is_none() && self.records().len() >= MAX_RECORDS)
        {
            return Err(WalletError::Limit);
        }
        let mut hash = Sha256::new();
        hash.update(b"CEC-W06-PERSONAL-REVISION-v1\0");
        hash.update(self.scope.wallet_id);
        hash.update(self.scope.root_ref);
        hash.update(serde_json::to_vec(mutation).map_err(|_| WalletError::Artifact)?);
        let mut next = self.clone();
        next.generation += 1;
        next.revisions.push(Revision {
            revision: hash.finalize().into(),
            mutation: mutation.clone(),
        });
        next.canonical_bytes()?;
        Ok(next)
    }
    /// Conservative atomic import: exact prefix only. No competing branch,
    /// older cut, tombstone resurrection or wall-clock merge is accepted.
    pub(crate) fn accepts(&self, incoming: &Self) -> Result<()> {
        incoming.validate(self.scope)?;
        if incoming.revisions.len() < self.revisions.len()
            || incoming.revisions[..self.revisions.len()] != self.revisions
        {
            return Err(WalletError::PersonalConflict);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> Scope {
        Scope {
            wallet_id: [1; 32],
            root_ref: [2; 32],
        }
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
}
