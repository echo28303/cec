//! One original-operator eligibility removal. Stable assets, immutable bootstrap
//! registration and serious-event liability are independent of this receipt.
use super::*;
use cec_nam::dpos::admin::{CheckedRemoveAfterRotation, Context, RemoveAfterRotation};

pub fn rotation_removal_profile() -> Id {
    digest(b"CEC/DPoS/S08-rotation-removal/development/v1", &[&s07_profile(),
        b"one-original-admin-rotation-sequence1-then-same-pool-removal-sequence2;genuine-new-key-pop;current-key-at-canonical-acceptance;both-authenticated-retries;bounded-five-native-keys;preserve-promises-and-actual-E;two-financial-handovers-one-candidate;stable-original-four-financial-slots;M01-PR01-H;five-block-epochs;scripted-offline-S07-one-second-fixture"])
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalAfterRotationReceipt {
    pub request: RemoveAfterRotation,
    pub accepted_height: u64,
    pub accepted_operation: u32,
    pub emitted_height: Option<u64>,
    pub effective_height: Option<u64>,
}
impl State {
    pub fn removal_after_rotation_receipt(&self) -> Option<&RemovalAfterRotationReceipt> {
        self.removal_after_rotation.as_ref()
    }
    pub(crate) fn check_remove_after_rotation(
        &self,
        request: &RemoveAfterRotation,
        expected: Context,
    ) -> Result<CheckedRemoveAfterRotation> {
        if !self.config.rotation_removal() || expected.state_binding != self.binding {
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
    pub(crate) fn accept_remove_after_rotation(
        &mut self,
        checked: &CheckedRemoveAfterRotation,
        operation: u32,
    ) -> Result<()> {
        let request = checked.request();
        if !self.config.rotation_removal()
            || self.in_progress.is_none()
            || request.context.state_binding != self.binding
        {
            return Err(Reject::Authorization);
        }
        // Reconcile the original operation before any changed eligibility or
        // security gate. Its R/order/emission/effectiveness never restamp.
        if let Some(receipt) = &self.removal_after_rotation {
            return if receipt.request == *request {
                Ok(())
            } else {
                Err(Reject::Conflict)
            };
        }
        let predecessor = self.rotation.as_ref().ok_or(Reject::Authorization)?;
        if predecessor.request.pool != request.pool
            || predecessor.request.context != request.context
            || (predecessor.accepted_height, predecessor.accepted_operation)
                >= (self.height, operation)
        {
            return Err(Reject::Authorization);
        }
        let original_four = |powers: &[Power]| {
            powers.len() == 4
                && powers.iter().all(|power| {
                    self.genesis.partition().pools().iter().any(|p| {
                        p.registration.pool == power.pool
                            && (p.registration.consensus == power.consensus
                                || (power.pool == predecessor.request.pool
                                    && power.consensus == predecessor.request.new_key))
                    })
                })
        };
        if self.retirement.is_some()
            || self.emergency_removal.is_some()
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
        self.removal_after_rotation = Some(RemovalAfterRotationReceipt {
            request: request.clone(),
            accepted_height: self.height,
            accepted_operation: operation,
            emitted_height: None,
            effective_height: None,
        });
        Ok(())
    }
    fn removal_after_rotation_observation(
        &self,
        r: &RemovalAfterRotationReceipt,
    ) -> Result<(bool, bool)> {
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
    pub(super) fn observe_remove_after_rotation(&mut self) -> Result<()> {
        let Some(receipt) = &self.removal_after_rotation else {
            return Ok(());
        };
        let (emitted, effective) = self.removal_after_rotation_observation(receipt)?;
        let r = self.removal_after_rotation.as_mut().ok_or(Reject::State)?;
        if emitted && r.emitted_height.is_none() {
            r.emitted_height = Some(r.accepted_height);
        }
        if effective && r.effective_height.is_none() {
            r.effective_height = Some(r.accepted_height.checked_add(2).ok_or(Reject::Bounds)?);
        }
        Ok(())
    }
    pub(super) fn validate_remove_after_rotation(&self) -> Result<()> {
        let Some(r) = &self.removal_after_rotation else {
            return Ok(());
        };
        if !self.config.rotation_removal()
            || self.retirement.is_some()
            || self.emergency_removal.is_some()
        {
            return Err(Reject::State);
        }
        self.check_remove_after_rotation(&r.request, r.request.context)?;
        let predecessor = self.rotation.as_ref().ok_or(Reject::State)?;
        if predecessor.request.pool != r.request.pool
            || predecessor.request.context != r.request.context
            || (predecessor.accepted_height, predecessor.accepted_operation)
                >= (r.accepted_height, r.accepted_operation)
            || self.consensus_at(r.request.pool, r.accepted_height)? != Some(r.request.consensus)
        {
            return Err(Reject::State);
        }

        let c = r.request.context;
        if c.network != self.genesis.allocations().bootstrap().network
            || c.genesis != self.genesis.artifact_identity()
            || c.profile != self.genesis.context().proof
            || !self.history_record(r.accepted_height)?.is_some()
        {
            return Err(Reject::Context);
        }
        let (emitted, effective) = self.removal_after_rotation_observation(r)?;
        if r.emitted_height != emitted.then_some(r.accepted_height)
            || r.effective_height
                != effective.then_some(r.accepted_height.checked_add(2).ok_or(Reject::Bounds)?)
        {
            return Err(Reject::State);
        }
        Ok(())
    }
}
