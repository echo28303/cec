//! Protected personal metadata joined to native-verified Activity originals.
use super::*;
use crate::{
    personal_records::{PersonalMutation, PersonalRecordRef, PersonalSnapshot, PersonalValue},
    protected_setup::personal::{
        ActivityPersonalSource, ActivityPersonalWrite, PersonalSelection, PersonalStore,
        activity_record_id,
    },
};
use cec_wallet_catalog::{ImportedIdentity, Scope};
use std::collections::BTreeMap;

/// Advisory private display text. Neither field authorizes a payment action.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct ActivityAnnotationText {
    pub friendly_label: Option<String>,
    pub note: String,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ActivityAnnotation {
    Absent,
    Present {
        revision: Id,
        text: ActivityAnnotationText,
    },
    Removed {
        revision: Id,
    },
    Conflicted,
}

/// The exact request ID, expected revision and text are reused after a lost
/// reply. An absent value writes a terminal personal metadata tombstone.
pub struct ActivityAnnotationEdit {
    pub request_id: Id,
    pub expected_revision: Option<Id>,
    pub value: Option<ActivityAnnotationText>,
}

#[derive(Serialize)]
pub struct ActivityAnnotationMutation {
    /// Revision selected by this request, including exact retry after later edits.
    pub revision: Id,
    pub current: ActivityAnnotation,
}

impl std::fmt::Debug for ActivityAnnotation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ActivityAnnotation([REDACTED])")
    }
}

#[derive(Clone, Copy)]
pub(super) enum ActivityAnnotationKind {
    Outgoing,
    Split,
    FeeContribution,
    Incoming,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ActivityAnnotationKey {
    operation: Id,
    record: Id,
}

impl ActivityAnnotationKey {
    /// The original bytes come only from a native-verified logical row. They
    /// include the exact immutable native original identity for this family.
    pub(super) fn new(
        account: &AccountRoute,
        kind: ActivityAnnotationKind,
        original: &[u8],
    ) -> Result<Self> {
        if original.is_empty() || original.len() > 1024 {
            return Err(WalletError::Artifact);
        }
        let mut hash = Sha256::new();
        hash.update(b"CEC-W21-ACTIVITY-ANNOTATION-ORIGINAL-v1\0");
        hash.update(match kind {
            ActivityAnnotationKind::Outgoing => [1],
            ActivityAnnotationKind::Split => [2],
            ActivityAnnotationKind::FeeContribution => [3],
            ActivityAnnotationKind::Incoming => [4],
        });
        hash.update(original);
        let operation = hash.finalize().into();
        let source = personal_source(account);
        Ok(Self {
            operation,
            record: activity_record_id(
                source.scope,
                source.allocation,
                &source.identity,
                operation,
            ),
        })
    }

    fn check(&self, source: &ActivityPersonalSource<'_>) -> Result<()> {
        require(
            self.record
                == activity_record_id(
                    source.scope,
                    source.allocation,
                    &source.identity,
                    self.operation,
                ),
        )
    }
}

fn personal_source(account: &AccountRoute) -> ActivityPersonalSource<'_> {
    let route = &account.identity;
    ActivityPersonalSource {
        scope: Scope {
            wallet_id: route.wallet,
            root_ref: route.origin,
        },
        allocation: route.allocation,
        identity: ImportedIdentity {
            owner: route.owner,
            network: route.context.network,
            configuration: route.context.configuration,
            profile: route.context.profile,
            genesis: route.context.genesis,
        },
        backend: &route.backend,
    }
}

fn matches_original(
    snapshot: &PersonalSnapshot,
    account: &crate::personal_records::PersonalAccount,
    key: ActivityAnnotationKey,
) -> bool {
    matches!(
        snapshot.record_origin(key.record),
        Some(PersonalValue::Annotation { account: candidate, operation, .. })
            if candidate == account && *operation == key.operation
    )
}

fn annotation(record: PersonalRecordRef<'_>) -> Result<ActivityAnnotation> {
    if record.conflicted {
        return Ok(ActivityAnnotation::Conflicted);
    }
    match record.value {
        Some(PersonalValue::Annotation {
            text,
            friendly_label,
            ..
        }) => Ok(ActivityAnnotation::Present {
            revision: record.revision,
            text: ActivityAnnotationText {
                friendly_label: friendly_label.clone(),
                note: text.clone(),
            },
        }),
        None => Ok(ActivityAnnotation::Removed {
            revision: record.revision,
        }),
        Some(_) => Err(WalletError::RecoveryGuarded),
    }
}

pub(super) struct ActivityPersonalRead {
    pub(super) selection: PersonalSelection,
    pub(super) annotations: BTreeMap<ActivityAnnotationKey, ActivityAnnotation>,
    pub(super) contact_names: BTreeMap<Id, String>,
}

/// A single bounded acquisition supplies both optional metadata sources.
/// Ambiguous destinations have no selected friendly name.
pub(super) fn activity_annotations(
    store: &PersonalStore,
    account: &AccountRoute,
    keys: &[ActivityAnnotationKey],
) -> Result<ActivityPersonalRead> {
    let source = personal_source(account);
    let records: BTreeMap<_, _> = keys.iter().map(|key| (key.record, *key)).collect();
    for key in keys {
        key.check(&source)?;
    }
    let (personal_account, snapshot, selection) =
        store.activity_snapshot(&source, || account.check())?;
    let mut annotations = keys
        .iter()
        .map(|key| (*key, ActivityAnnotation::Absent))
        .collect::<BTreeMap<_, _>>();
    let mut contact_names = BTreeMap::new();
    for record in snapshot.selected_records() {
        if let Some(key) = records.get(&record.id) {
            require(matches_original(&snapshot, &personal_account, *key))?;
            annotations.insert(*key, annotation(record)?);
        } else if let Some(PersonalValue::Contact {
            name,
            recipient,
            identity,
            additional_destinations,
            ..
        }) = record.value
        {
            if name.trim().is_empty() || name.chars().any(char::is_control) {
                continue;
            }
            let destinations = std::iter::once((*recipient, identity)).chain(
                additional_destinations
                    .iter()
                    .map(|item| (item.recipient, &item.identity)),
            );
            for (recipient, identity) in destinations {
                if identity.network == source.identity.network
                    && identity.configuration == source.identity.configuration
                    && identity.profile == source.identity.profile
                    && identity.genesis == source.identity.genesis
                {
                    contact_names
                        .entry(recipient)
                        .and_modify(|label| *label = None)
                        .or_insert_with(|| Some(name.clone()));
                }
            }
        }
    }
    Ok(ActivityPersonalRead {
        selection,
        annotations,
        contact_names: contact_names
            .into_iter()
            .filter_map(|(recipient, name)| name.map(|name| (recipient, name)))
            .collect(),
    })
}

pub(super) struct PreparedActivityAnnotation<'a> {
    protected: ActivityPersonalWrite<'a>,
    account: &'a AccountRoute,
    key: ActivityAnnotationKey,
}

impl PreparedActivityAnnotation<'_> {
    /// The caller holds session and network selection here. The retained setup
    /// lease was acquired first and no check reenters the lifecycle lock.
    pub(super) fn commit(self) -> Result<ActivityAnnotationMutation> {
        let (account, snapshot, revision) = self.protected.commit(|| self.account.check())?;
        require(matches_original(&snapshot, &account, self.key))?;
        let record = snapshot
            .selected_records()
            .find(|record| record.id == self.key.record)
            .ok_or(WalletError::Artifact)?;
        Ok(ActivityAnnotationMutation {
            revision,
            current: annotation(record)?,
        })
    }
}

pub(super) fn prepare_activity_annotation<'a>(
    store: &'a PersonalStore,
    account: &'a AccountRoute,
    key: ActivityAnnotationKey,
    edit: &ActivityAnnotationEdit,
) -> Result<PreparedActivityAnnotation<'a>> {
    let source = personal_source(account);
    key.check(&source)?;
    let protected = store.prepare_activity_write(
        &source,
        key.operation,
        key.record,
        |personal_account| PersonalMutation {
            request_id: edit.request_id,
            record_id: key.record,
            expected_parent: edit.expected_revision,
            value: edit.value.as_ref().map(|text| PersonalValue::Annotation {
                account: personal_account.clone(),
                operation: key.operation,
                text: text.note.clone(),
                categories: Vec::new(),
                friendly_label: text.friendly_label.clone(),
            }),
        },
        || account.check(),
    )?;
    Ok(PreparedActivityAnnotation {
        protected,
        account,
        key,
    })
}

pub(super) fn prepare_activity_annotation_recovery<'a>(
    store: &'a PersonalStore,
    account: &'a AccountRoute,
    key: ActivityAnnotationKey,
) -> Result<Option<PreparedActivityAnnotation<'a>>> {
    let source = personal_source(account);
    key.check(&source)?;
    Ok(store
        .prepare_activity_recovery(&source, key.operation, key.record, || account.check())?
        .map(|protected| PreparedActivityAnnotation {
            protected,
            account,
            key,
        }))
}
