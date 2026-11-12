//! Fresh closed B01 capability; historical local profiles keep their action sets.
use super::*;

pub fn native_lifecycle_profile() -> Id {
    digest(b"CEC/DPoS/B01-native-lifecycle/local/v1", &[&s07_profile(),
        b"one-original-operator-retire-or-emergency-remove-sequence1-or-rotate-sequence1-optionally-same-pool-remove-sequence2;genuine-new-key-pop;authenticated-exact-retries;canonical-operation-position;routine-H+2;direct-R+2;preserve-prior-promises;bounded-five-native-keys;original-four-financial-slots;M01-PR01-H;guarded-excluded-signing-refusal;12000ms;five-block-epochs;skip-timeout-commit-false"])
}

impl State {
    /// Decode must enforce the same closed history as fresh admission. A union
    /// of receipt codecs alone must not authorize crossed administrative families.
    pub(super) fn validate_native_lifecycle(&self) -> Result<()> {
        if self.config.native_lifecycle()
            && ((self.retirement.is_some()
                && (self.rotation.is_some()
                    || self.emergency_removal.is_some()
                    || self.removal_after_rotation.is_some()))
                || (self.emergency_removal.is_some()
                    && (self.rotation.is_some() || self.removal_after_rotation.is_some())))
        {
            return Err(Reject::State);
        }
        Ok(())
    }
}
