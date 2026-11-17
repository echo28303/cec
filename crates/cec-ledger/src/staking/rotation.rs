//! Bounded authenticated key history. Accounts/bootstrap keys stay immutable;
//! actual native authority is held in emitted and observed keyed snapshots.
use super::*;
use cec_nam::dpos::admin::{CheckedRotate, Context, Rotate};

pub fn rotation_profile() -> Id {
    digest(b"CEC/DPoS/S08-rotation/development/v1", &[&s07_profile(),
        b"one-original-admin-and-new-key-pop;sequence1;bounded-five-used-native-keys;stable-original-four-financial-slots;routine-H+2;actual-successor-E;historical-offense-key;LastCommit-height-lag;M01-PR01-H;five-block-epochs;scripted-offline-S07-one-second-fixture"])
}
/// Cadence authenticated by the isolated operational-entry semantic profile.
pub const OPERATIONAL_ENTRY_BLOCK_INTERVAL_MS: u64 = 12_000;

pub fn operational_entry_profile() -> Id {
    digest(b"CEC/DPoS/S08-operational-entry/local/v1", &[&s07_profile(),
        b"one-original-operator-routine-rotation;sequence1;five-native-keys;original-four-financial-slots;M01-PR01-H;guarded-same-slot-entry;12000ms;five-block-epochs;skip-timeout-commit-false"])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationReceipt {
    pub request: Rotate,
    pub accepted_height: u64,
    pub accepted_operation: u32,
    pub emitted_height: Option<u64>,
    pub effective_height: Option<u64>,
}
impl State {
    pub fn rotation_receipt(&self) -> Option<&RotationReceipt> {
        self.rotation.as_ref()
    }
    /// All used keys, including the accepted (not necessarily effective) reserved
    /// successor. No key's removal erases its stable identity or permits reuse.
    pub fn used_consensus_keys(&self) -> BTreeMap<Id, Id> {
        assert!(
            self.retained_controls.is_none(),
            "use checked_consensus_key_owner for retained controls"
        );
        let mut keys = self
            .genesis
            .partition()
            .pools()
            .iter()
            .map(|p| (p.registration.consensus, p.registration.pool))
            .collect::<BTreeMap<_, _>>();
        if self.config.authority_continuity() {
            for receipt in self.controls.values() {
                if let Ok(c) = receipt.request() {
                    match c.action {
                        cec_nam::dpos::admin::ControlAction::Register { registration, .. } => {
                            keys.insert(registration.consensus, c.pool);
                        }
                        cec_nam::dpos::admin::ControlAction::RotateConsensus {
                            new_key, ..
                        } => {
                            keys.insert(new_key, c.pool);
                        }
                        _ => (),
                    }
                }
            }
        }
        if let Some(r) = &self.rotation {
            keys.insert(r.request.new_key, r.request.pool);
        }
        keys
    }
    pub fn checked_consensus_key_owner(&self, key: Id) -> Result<Option<Id>> {
        if let Some(pool) = self
            .genesis
            .partition()
            .pools()
            .iter()
            .find(|p| p.registration.consensus == key)
        {
            return Ok(Some(pool.registration.pool));
        }
        if let Some(rows) = &self.retained_controls {
            return rows.used_key(key, None);
        }
        Ok(self.used_consensus_keys().get(&key).copied())
    }
    pub fn consensus_at(&self, pool: Id, height: u64) -> Result<Option<Id>> {
        Ok(self
            .authority_at(height)?
            .into_iter()
            .find(|p| p.pool == pool)
            .map(|p| p.consensus))
    }
    pub(crate) fn check_rotation(
        &self,
        request: &Rotate,
        expected: Context,
        financial_keys: &[Id],
    ) -> Result<CheckedRotate> {
        if !self.config.rotation_history() || expected.state_binding != self.binding {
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
        if self.genesis.partition().pools().iter().any(|p| {
            p.registration.operator == request.new_key
                || p.registration.consensus == request.new_key
        }) || financial_keys.contains(&request.new_key)
        {
            return Err(Reject::Authorization);
        }
        request
            .verify(expected, registration)
            .map_err(|_| Reject::Authorization)
    }
    pub(crate) fn accept_rotation(
        &mut self,
        checked: &CheckedRotate,
        operation: u32,
    ) -> Result<()> {
        let request = checked.request();
        if !self.config.rotation_history()
            || self.in_progress.is_none()
            || request.context.state_binding != self.binding
        {
            return Err(Reject::Authorization);
        }
        // Exact original bytes remain retryable under later authority/tombstones.
        if let Some(r) = &self.rotation {
            return if r.request == *request {
                Ok(())
            } else {
                Err(Reject::Conflict)
            };
        }
        if self.retirement.is_some()
            || self.emergency_removal.is_some()
            || self.removal_after_rotation.is_some()
            || self.current.len() != 4
            || self.pools.len() != 4
            || !self
                .current
                .iter()
                .any(|p| p.pool == request.pool && p.consensus == request.old_key)
            || self.used_consensus_keys().contains_key(&request.new_key)
            || !self.serious_events.is_empty()
            || self.schedules.values().any(|s| {
                s.powers.len() != 4
                    || !s
                        .powers
                        .iter()
                        .any(|p| p.pool == request.pool && p.consensus == request.old_key)
            })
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
        if projected.powers.len() != 4
            || !projected
                .powers
                .iter()
                .any(|p| p.pool == request.pool && p.consensus == request.old_key)
        {
            return Err(Reject::Authorization);
        }
        self.maximum_encoded_bytes()?;
        self.rotation = Some(RotationReceipt {
            request: request.clone(),
            accepted_height: self.height,
            accepted_operation: operation,
            emitted_height: None,
            effective_height: None,
        });
        Ok(())
    }
    /// Called only while composing a future snapshot, after stable-pool security
    /// filtering. Never changes current/H+1 or any historical promised vector.
    pub(super) fn rotate_selection(&self, powers: &mut [Power], height: u64) {
        let Some(r) = &self.rotation else { return };
        let Ok(h) = self.routine_snapshot_including(r.accepted_height) else {
            return;
        };
        // An ineligible first H leaves a retained unresolved request. Later
        // economics cannot silently restart the missed rotation clock.
        if height == h || r.emitted_height.is_some_and(|emitted| height >= emitted) {
            for p in powers.iter_mut().filter(|p| p.pool == r.request.pool) {
                p.consensus = r.request.new_key;
            }
        }
    }
    pub(super) fn observe_rotation(&mut self) -> Result<()> {
        let Some(r) = &self.rotation else {
            return Ok(());
        };
        let h = self.routine_snapshot_including(r.accepted_height)?;
        let e = h.checked_add(2).ok_or(Reject::Bounds)?;
        let successor = |p: &Power| p.pool == r.request.pool && p.consensus == r.request.new_key;
        let emitted = self
            .history
            .get(&e)
            .is_some_and(|p| p.iter().any(successor))
            || self
                .schedules
                .get(&e)
                .is_some_and(|s| s.emitted_height == h && s.powers.iter().any(successor));
        let effective = self.history_record(e)?.is_some()
            && self
                .history
                .get(&e)
                .is_some_and(|p| p.iter().any(successor));
        let r = self.rotation.as_mut().ok_or(Reject::State)?;
        if emitted && r.emitted_height.is_none() {
            r.emitted_height = Some(h);
        }
        if effective && r.effective_height.is_none() {
            r.effective_height = Some(e);
        }
        Ok(())
    }
    pub(super) fn validate_rotation(&self) -> Result<()> {
        let Some(r) = &self.rotation else {
            return Ok(());
        };
        if !self.config.rotation_history() || self.retirement.is_some() {
            return Err(Reject::State);
        }
        self.check_rotation(&r.request, r.request.context, &[])?;
        let c = r.request.context;
        if c.network != self.genesis.allocations().bootstrap().network
            || c.genesis != self.genesis.artifact_identity()
            || c.profile != self.genesis.context().proof
            || !self.history_record(r.accepted_height)?.is_some()
            || self.used_consensus_keys().len() != 5
        {
            return Err(Reject::Context);
        }
        let h = self.routine_snapshot_including(r.accepted_height)?;
        let e = h.checked_add(2).ok_or(Reject::Bounds)?;
        let successor = |p: &Power| p.pool == r.request.pool && p.consensus == r.request.new_key;
        let emitted = self
            .history
            .get(&e)
            .is_some_and(|p| p.iter().any(successor))
            || self
                .schedules
                .get(&e)
                .is_some_and(|s| s.emitted_height == h && s.powers.iter().any(successor));
        let effective = self.history_record(e)?.is_some()
            && self
                .history
                .get(&e)
                .is_some_and(|p| p.iter().any(successor));
        if r.emitted_height != emitted.then_some(h) || r.effective_height != effective.then_some(e)
        {
            return Err(Reject::State);
        }
        // Codec reconstruction independently authenticates every historical and
        // scheduled vector, including absence if a security boundary wins.
        for (height, powers) in self
            .history
            .iter()
            .chain(self.schedules.iter().map(|(h, s)| (h, &s.powers)))
        {
            for p in powers {
                let original = self.account(p.pool)?.consensus;
                let expected =
                    if p.pool == r.request.pool && r.emitted_height.is_some() && *height >= e {
                        r.request.new_key
                    } else {
                        original
                    };
                if p.consensus != expected {
                    return Err(Reject::State);
                }
            }
        }
        Ok(())
    }
}
