//! B10 first-admission permissions, bound by the existing canonical staking
//! state and its authenticated block history. These rows create no money,
//! payment application, private intent, or timeout release authority.
use super::*;
use cec_core::pndr_dpos_b10_binding as b10;

impl State {
    pub fn admission_permission_count(&self) -> usize {
        self.admission_permissions.len()
    }

    /// Read an authenticated original permission. The common evaluator still
    /// owns exact candidate policy, native context and current-authority checks.
    pub fn admission_permission(&self, candidate: &Id) -> Result<Option<u64>> {
        self.validate_admission_permissions()?;
        Ok(self.admission_permissions.get(candidate).copied())
    }

    /// Called by the common evaluator only after owner proof/authorization and
    /// inclusive deadline validation in the current authenticated native block.
    /// A retained permission is immutable; it cannot be renewed at a later H.
    pub(crate) fn record_admission_permission(&mut self, candidate: Id, height: u64) -> Result<()> {
        self.validate_admission_permissions()?;
        if !self.config.admission_deadlines()
            || self.in_progress.is_none()
            || height != self.height
            || height < b10::INITIAL_HEIGHT
            || height > self.max_native_height()
            || !self.history_record(height)?.is_some()
        {
            return Err(Reject::Authorization);
        }
        if let Some(original_height) = self.admission_permissions.get(&candidate) {
            return if *original_height == height {
                Ok(())
            } else {
                Err(Reject::Conflict)
            };
        }
        if self.admission_permissions.len() >= self.config.admission_marker_limit() {
            return Err(Reject::Bounds);
        }
        let previous = self.config.retained_history().then(|| self.clone());
        self.admission_permissions.insert(candidate, height);
        if let Some(previous) = previous {
            self.validate()?;
            self.inherit_checked_reward_history(&previous)?;
        }
        Ok(())
    }

    /// Check retained original permissions against their exact history rows.
    /// The A1 reader authenticates bounded point reads; this does not remove
    /// the owning native/durable history audit or bound the complete caller.
    pub(super) fn validate_admission_permissions(&self) -> Result<()> {
        if (!self.config.admission_deadlines() && !self.admission_permissions.is_empty())
            || self.admission_permissions.len() > self.config.admission_marker_limit()
        {
            return Err(Reject::State);
        }
        for height in self.admission_permissions.values() {
            if *height < b10::INITIAL_HEIGHT
                || *height > self.max_native_height()
                || *height > self.height
                || self.history_record(*height)?.is_none()
            {
                return Err(Reject::State);
            }
        }
        Ok(())
    }
}
