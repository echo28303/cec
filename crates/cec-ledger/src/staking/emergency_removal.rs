//! One original-operator eligibility removal. Stable assets, immutable bootstrap
//! registration and serious-event liability are independent of this receipt.
use super::*;
use cec_nam::dpos::admin::{CheckedEmergencyRemove, Context, EmergencyRemove};

pub fn emergency_removal_profile() -> Id {
    digest(b"CEC/DPoS/S08-emergency-removal/development/v1", &[&s07_profile(),
        b"one-original-admin-emergency-remove;sequence1;canonical-operation-position;accepted-R+2;preserve-R+1-promise;disabled-not-retired-or-tombstoned;all-old-all-target-finance;stable-original-four-slots;actual-authenticated-E;M01-PR01-H;five-block-epochs;scripted-offline-S07-one-second-fixture"])
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyRemovalReceipt {
    pub request: EmergencyRemove,
    pub accepted_height: u64,
    pub accepted_operation: u32,
    pub emitted_height: Option<u64>,
    pub effective_height: Option<u64>,
}
impl State {
    pub fn emergency_removal_receipt(&self) -> Option<&EmergencyRemovalReceipt> {
        self.emergency_removal.as_ref()
    }
    fn removal_position(&self) -> Option<(Id, u64, u32)> {
        self.emergency_removal
            .as_ref()
            .map(|r| (r.request.pool, r.accepted_height, r.accepted_operation))
            .or_else(|| {
                self.removal_after_rotation
                    .as_ref()
                    .map(|r| (r.request.pool, r.accepted_height, r.accepted_operation))
            })
    }
    pub fn is_disabled(&self, pool: Id) -> bool {
        self.removal_position().is_some_and(|(p, _, _)| p == pool)
    }
    pub(super) fn disabled_for_selection(&self, pool: Id, height: u64) -> bool {
        self.removal_position()
            .is_some_and(|(p, h, _)| p == pool && height >= h)
    }
    pub(super) fn entry_precedes_emergency_removal(&self, record: &EntryRecord) -> bool {
        self.removal_position().is_none_or(|(pool, h, op)| {
            pool != record.pending.pool
                || (record.accepted_height, record.accepted_operation) < (h, op)
        })
    }
    pub(super) fn move_precedes_emergency_removal(&self, request: &scheduler::Request) -> bool {
        let scheduler::RequestMode::Move(movement) = &request.mode else {
            return true;
        };
        self.removal_position().is_none_or(|(pool, h, op)| {
            pool != movement.destination
                || (request.requested_height, movement.accepted_operation) < (h, op)
        })
    }
    pub(super) fn emergency_removal_accepted_at(&self, height: u64) -> bool {
        self.removal_position().is_some_and(|(_, h, _)| h == height)
    }
    pub(crate) fn check_emergency_removal(
        &self,
        request: &EmergencyRemove,
        expected: Context,
    ) -> Result<CheckedEmergencyRemove> {
        if !self.config.emergency_removal() || expected.state_binding != self.binding {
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
    pub(crate) fn accept_emergency_removal(
        &mut self,
        checked: &CheckedEmergencyRemove,
        operation: u32,
    ) -> Result<()> {
        let request = checked.request();
        if !self.config.emergency_removal()
            || self.in_progress.is_none()
            || request.context.state_binding != self.binding
        {
            return Err(Reject::Authorization);
        }
        // Reconcile the original operation before any changed eligibility or
        // security gate. Its R/order/emission/effectiveness never restamp.
        if let Some(receipt) = &self.emergency_removal {
            return if receipt.request == *request {
                Ok(())
            } else {
                Err(Reject::Conflict)
            };
        }
        let original_four = |powers: &[Power]| {
            powers.len() == 4
                && powers.iter().all(|power| {
                    self.genesis.partition().pools().iter().any(|p| {
                        p.registration.pool == power.pool
                            && p.registration.consensus == power.consensus
                    })
                })
        };
        if self.retirement.is_some()
            || self.rotation.is_some()
            || self.pools.len() != 4
            || !original_four(&self.current)
            || !self
                .current
                .iter()
                .any(|p| p.pool == request.pool && p.consensus == request.consensus)
            || !self.serious_events.is_empty()
            || self.schedules.values().any(|s| !original_four(&s.powers))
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
        if !original_four(&projected.powers)
            || !projected.powers.iter().any(|p| p.pool == request.pool)
        {
            return Err(Reject::Authorization);
        }
        self.maximum_encoded_bytes()?;
        self.emergency_removal = Some(EmergencyRemovalReceipt {
            request: request.clone(),
            accepted_height: self.height,
            accepted_operation: operation,
            emitted_height: None,
            effective_height: None,
        });
        Ok(())
    }
    fn emergency_removal_observation(&self, r: &EmergencyRemovalReceipt) -> Result<(bool, bool)> {
        let e = r.accepted_height.checked_add(2).ok_or(Reject::Bounds)?;
        let excludes = |powers: &[Power]| {
            !powers
                .iter()
                .any(|p| p.pool == r.request.pool || p.consensus == r.request.consensus)
        };
        // Exact E history is independently reconstructed from R below. An
        // arbitrary later absence or elapsed height cannot establish this fact.
        let history = self.history.get(&e).is_some_and(|powers| excludes(powers));
        let emitted = history
            || self
                .schedules
                .get(&e)
                .is_some_and(|s| s.emitted_height == r.accepted_height && excludes(&s.powers));
        let effective = emitted && self.history_record(e)?.is_some() && history;
        Ok((emitted, effective))
    }
    pub(super) fn observe_emergency_removal(&mut self) -> Result<()> {
        let Some(receipt) = &self.emergency_removal else {
            return Ok(());
        };
        let (emitted, effective) = self.emergency_removal_observation(receipt)?;
        let r = self.emergency_removal.as_mut().ok_or(Reject::State)?;
        if emitted && r.emitted_height.is_none() {
            r.emitted_height = Some(r.accepted_height);
        }
        if effective && r.effective_height.is_none() {
            r.effective_height = Some(r.accepted_height.checked_add(2).ok_or(Reject::Bounds)?);
        }
        Ok(())
    }
    pub(super) fn validate_emergency_removal(&self) -> Result<()> {
        let Some(r) = &self.emergency_removal else {
            return Ok(());
        };
        if !self.config.emergency_removal() || self.retirement.is_some() || self.rotation.is_some()
        {
            return Err(Reject::State);
        }
        self.check_emergency_removal(&r.request, r.request.context)?;
        let c = r.request.context;
        if c.network != self.genesis.allocations().bootstrap().network
            || c.genesis != self.genesis.artifact_identity()
            || c.profile != self.genesis.context().proof
            || !self.history_record(r.accepted_height)?.is_some()
        {
            return Err(Reject::Context);
        }
        let (emitted, effective) = self.emergency_removal_observation(r)?;
        if r.emitted_height != emitted.then_some(r.accepted_height)
            || r.effective_height
                != effective.then_some(r.accepted_height.checked_add(2).ok_or(Reject::Bounds)?)
        {
            return Err(Reject::State);
        }
        Ok(())
    }
}
