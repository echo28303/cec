//! One permanent original-key retirement, with separate accepted, emitted and
//! observed-effective facts. No owner economics or private signer state changes.
use super::*;
use cec_nam::dpos::admin::{CheckedRetire, Context, Retire};

pub fn s08_profile() -> Id {
    digest(b"CEC/DPoS/S08-retirement/development/v1", &[
        &s07_profile(),
        b"one-original-admin-retire;sequence1;canonical-operation-position;routine-H+2;all-old-all-target-finance;permanent-history;five-block-epochs;scripted-offline-S07-one-second-fixture",
    ])
}
/// The complete M01/PR01-H/funded-entry/evidence semantic bundle, explicitly
/// selected by a finite set of closed identities. This does not grant network admission.
pub fn pr01_h_profile(profile: Id) -> bool {
    profile == s07_profile()
        || profile == s08_profile()
        || profile == rotation_profile()
        || profile == emergency_removal_profile()
        || profile == rotation_removal_profile()
        || profile == operational_entry_profile()
        || profile == native_lifecycle_profile()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetirementReceipt {
    pub request: Retire,
    pub accepted_height: u64,
    pub accepted_operation: u32,
    pub emitted_height: Option<u64>,
    pub effective_height: Option<u64>,
}
impl State {
    pub fn retirement_receipt(&self) -> Option<&RetirementReceipt> {
        self.retirement.as_ref()
    }
    pub fn is_retired(&self, pool: Id) -> bool {
        self.live.get(&pool).is_some_and(|r| r.retired)
            || self
                .retirement
                .as_ref()
                .is_some_and(|r| r.request.pool == pool)
    }
    pub(super) fn routine_snapshot_including(&self, accepted: u64) -> Result<u64> {
        let offset = accepted
            .checked_sub(self.config.initial_height)
            .ok_or(Reject::Context)?;
        let epoch = self.config.epoch_blocks();
        self.config
            .initial_height
            .checked_add(offset / epoch * epoch)
            .and_then(|h| h.checked_add(epoch - 1))
            .ok_or(Reject::Bounds)
    }
    pub(super) fn retired_for_selection(&self, pool: Id, height: u64) -> bool {
        self.retirement.as_ref().is_some_and(|r| {
            r.request.pool == pool
                && self
                    .routine_snapshot_including(r.accepted_height)
                    .is_ok_and(|h| height >= h)
        })
    }
    pub(super) fn entry_precedes_retirement(&self, record: &EntryRecord) -> bool {
        self.retirement.as_ref().is_none_or(|r| {
            r.request.pool != record.pending.pool
                || (record.accepted_height, record.accepted_operation)
                    < (r.accepted_height, r.accepted_operation)
        })
    }
    pub(crate) fn check_retirement(
        &self,
        request: &Retire,
        expected: Context,
    ) -> Result<CheckedRetire> {
        if !self.config.retirement() || expected.state_binding != self.binding {
            return Err(Reject::Authorization);
        }
        let registration = &self
            .genesis
            .partition()
            .pools()
            .iter()
            .find(|p| p.registration.pool == request.pool)
            .ok_or(Reject::Context)?
            .registration;
        request
            .verify(expected, registration)
            .map_err(|_| Reject::Authorization)
    }
    pub(crate) fn accept_retirement(
        &mut self,
        checked: &CheckedRetire,
        operation: u32,
    ) -> Result<()> {
        let request = checked.request();
        if !self.config.retirement()
            || self.in_progress.is_none()
            || request.context.state_binding != self.binding
        {
            return Err(Reject::Authorization);
        }
        // Exact immutable retry comes before any fresh-admission gate, including
        // a later tombstone or a changed committee. It never restamps R/H/E.
        if let Some(receipt) = &self.retirement {
            return if receipt.request == *request {
                Ok(())
            } else {
                Err(Reject::Conflict)
            };
        }
        if self.rotation.is_some()
            || self.emergency_removal.is_some()
            || self.removal_after_rotation.is_some()
            || self.current.len() != 4
            || !self.current.iter().any(|p| p.pool == request.pool)
            || self.is_tombstoned(request.pool)
            || self.checked_consensus_key_tombstoned(request.consensus)?
            || self
                .schedules
                .values()
                .any(|s| s.powers.len() != 4 || !s.powers.iter().any(|p| p.pool == request.pool))
            || !self.serious_events.is_empty()
        {
            return Err(Reject::Authorization);
        }
        let entries = self
            .entries
            .iter()
            .filter(|(_, r)| r.effective_height.is_none())
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let requests = self
            .requests
            .iter()
            .filter(|(_, r)| {
                r.pending.units != Units::ZERO && !r.finished() && r.effective_height.is_none()
            })
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let projected = pr01::candidate(
            self,
            &self.pools,
            &self.current,
            &entries,
            &requests,
            self.height,
        )?;
        if projected.powers.len() != 4 || !projected.powers.iter().any(|p| p.pool == request.pool) {
            return Err(Reject::Authorization);
        }
        // Reserve the complete lifetime receipt and four additional entry-order
        // bytes per existing bounded entry within the unchanged state ceiling.
        self.maximum_encoded_bytes()?;
        let mut next = self.clone();
        next.retirement = Some(RetirementReceipt {
            request: request.clone(),
            accepted_height: self.height,
            accepted_operation: operation,
            emitted_height: None,
            effective_height: None,
        });
        *self = next;
        Ok(())
    }
    pub(super) fn validate_retirement(&self) -> Result<()> {
        let Some(r) = &self.retirement else {
            return Ok(());
        };
        let context = r.request.context;
        self.check_retirement(&r.request, context)?;
        if context.network != self.genesis.allocations().bootstrap().network
            || context.genesis != self.genesis.artifact_identity()
            || context.profile != self.genesis.context().proof
            || !self.history_record(r.accepted_height)?.is_some()
        {
            return Err(Reject::Context);
        }
        let h = self.routine_snapshot_including(r.accepted_height)?;
        let emitted = self.history.get(&(h + 2)).is_some()
            || self
                .schedules
                .get(&(h + 2))
                .is_some_and(|s| s.emitted_height == h);
        if r.emitted_height != emitted.then_some(h)
            || r.effective_height != (emitted && self.height >= h + 2).then_some(h + 2)
            || self
                .history
                .get(&(h + 2))
                .is_some_and(|p| p.iter().any(|p| p.pool == r.request.pool))
        {
            return Err(Reject::State);
        }
        Ok(())
    }
}
