//! Account-encrypted history for a single retained protection obligation.
//! This metadata never advances the wallet's financial joint head.

use crate::{
    Id, Result, WalletError,
    native_protection::{ProtectionRepairOutcome, ProtectionRepairRecord},
    private_authority_store,
    protected_records::SelectedRecordKey,
};
use serde::{Deserialize, Serialize};
use std::{io, path::PathBuf};

const MAX_RECORD: usize = 4096;

/// The stable identity excludes the request nonce and the live writer cut.
/// A later observation has to prove current eligibility anew.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RepairIdentity {
    pub obligation: Id,
    pub allocation: Id,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) enum RecordedHealth {
    Protected,
    Degraded,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    original: Id,
    verified_at: Option<u64>,
    last_health: Option<RecordedHealth>,
    repairs: Vec<Attempt>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    identity: RepairIdentity,
    request_id: Id,
    started_at: u64,
    at_unix: u64,
    outcome: ProtectionRepairOutcome,
}

pub(super) struct ProtectionHistory {
    path: PathBuf,
    selected: SelectedRecordKey,
    previous: Option<Vec<u8>>,
    record: Record,
}

impl ProtectionHistory {
    pub(super) fn open(selected: &SelectedRecordKey, command: Id, original: Id) -> Result<Self> {
        let path = selected
            .root()
            .join(format!("pndr-protection-v1-{}", hex::encode(command)));
        let previous =
            private_authority_store::read_selected_protected(&path, MAX_RECORD, selected)
                .map_err(|_| WalletError::RecoveryGuarded)?;
        let record = match &previous {
            Some(bytes) => {
                serde_json::from_slice::<Record>(bytes).map_err(|_| WalletError::RecoveryGuarded)?
            }
            None => Record {
                original,
                verified_at: None,
                last_health: None,
                repairs: Vec::new(),
            },
        };
        if record.original != original
            || record.repairs.len() > 4
            || record.repairs.iter().any(|attempt| {
                attempt.request_id == [0; 32] || attempt.started_at > attempt.at_unix
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(Self {
            path,
            selected: selected.clone(),
            previous,
            record,
        })
    }

    pub(super) fn last_verified(&self) -> Option<u64> {
        self.record.verified_at
    }

    pub(super) fn last_health(&self) -> Option<RecordedHealth> {
        self.record.last_health
    }

    pub(super) fn attempt(&self, back: usize) -> Option<ProtectionRepairRecord> {
        self.record
            .repairs
            .iter()
            .rev()
            .nth(back)
            .map(|attempt| ProtectionRepairRecord {
                at_unix: attempt.at_unix,
                outcome: attempt.outcome,
            })
    }

    /// Transport uncertainty must not erase the previous verified cut or
    /// generate a new degradation notice.
    pub(super) fn note_health(&mut self, health: RecordedHealth, checked_at: u64) -> Result<()> {
        if self
            .record
            .verified_at
            .is_some_and(|previous| checked_at < previous)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.record.last_health == Some(health)
            && (health != RecordedHealth::Protected || self.record.verified_at == Some(checked_at))
        {
            return Ok(());
        }
        if matches!(health, RecordedHealth::Protected) {
            self.record.verified_at = Some(checked_at);
        }
        self.record.last_health = Some(health);
        self.commit()
    }

    pub(super) fn retain_intent(
        &mut self,
        identity: RepairIdentity,
        request_id: Id,
        at_unix: u64,
    ) -> Result<Id> {
        // The actor independently probes the original first. An uncertain
        // operation may reconcile only against the same exact allocation.
        if let Some(original) = self.unresolved() {
            return if original == identity {
                Ok(self
                    .record
                    .repairs
                    .last()
                    .ok_or(WalletError::Artifact)?
                    .request_id)
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        if self.record.repairs.len() == 4 {
            self.record.repairs.remove(0);
        }
        self.record.repairs.push(Attempt {
            identity,
            request_id,
            started_at: at_unix,
            at_unix,
            outcome: ProtectionRepairOutcome::IntentRetained,
        });
        self.commit()?;
        Ok(request_id)
    }

    pub(super) fn unresolved(&self) -> Option<RepairIdentity> {
        self.record.repairs.last().and_then(|attempt| {
            matches!(
                attempt.outcome,
                ProtectionRepairOutcome::IntentRetained | ProtectionRepairOutcome::Uncertain
            )
            .then_some(attempt.identity)
        })
    }

    pub(super) fn finish_attempt(
        &mut self,
        identity: RepairIdentity,
        checked_at: u64,
        outcome: ProtectionRepairOutcome,
    ) -> Result<()> {
        if self.unresolved() != Some(identity) {
            return Err(WalletError::RecoveryGuarded);
        }
        let attempt = self
            .record
            .repairs
            .last_mut()
            .ok_or(WalletError::Artifact)?;
        if checked_at < attempt.at_unix {
            return Err(WalletError::RecoveryGuarded);
        }
        attempt.at_unix = checked_at;
        attempt.outcome = outcome;
        self.commit()
    }

    fn commit(&mut self) -> Result<()> {
        let bytes = serde_json::to_vec(&self.record).map_err(|_| WalletError::Artifact)?;
        private_authority_store::accept_protected(
            &self.path,
            &bytes,
            MAX_RECORD,
            &self.selected,
            |current| {
                if current != self.previous.as_deref() {
                    return Err(io::Error::other("protection history changed"));
                }
                Ok(())
            },
        )
        .map_err(|_| WalletError::PersistenceUncertain)?;
        self.previous = Some(bytes);
        Ok(())
    }
}
