//! Admission fencing is operational only; it never edits signing history.
//! Successful native STATUS is an epoch barrier for earlier catch-up requests.

use cec_api::{Code, Result};
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Default)]
struct State {
    generation: u64,
    paused: bool,
    in_flight: bool,
}

#[derive(Default)]
pub struct Admission(Mutex<State>);

pub struct RequestGuard {
    admission: Arc<Admission>,
    generation: u64,
}

pub(crate) struct ReadGuard<'a>(MutexGuard<'a, State>);
impl ReadGuard<'_> {
    pub(crate) fn paused(&self) -> bool {
        self.0.paused
    }
}

impl Admission {
    pub(crate) fn read_guard(&self) -> Result<ReadGuard<'_>> {
        self.0.lock().map(ReadGuard).map_err(|_| Code::SafetyHalt)
    }

    pub fn paused(&self) -> bool {
        self.0.lock().map_or(true, |state| state.paused)
    }

    pub fn begin(self: &Arc<Self>) -> Result<RequestGuard> {
        let mut state = self.0.lock().map_err(|_| Code::SafetyHalt)?;
        if state.in_flight {
            return Err(Code::Busy);
        }
        state.paused = true;
        if state.generation == u64::MAX {
            state.in_flight = true; // permanently closed, no stale token can resume
            return Err(Code::SafetyHalt);
        }
        state.generation = state.generation.checked_add(1).ok_or(Code::SafetyHalt)?;
        state.in_flight = true;
        Ok(RequestGuard {
            admission: self.clone(),
            generation: state.generation,
        })
    }

    /// Obtain before a *new* native STATUS barrier and coherent local/native
    /// readiness reads. A status reply from before this token cannot resume.
    /// Do not query control while a request guard is live: STATUS would fence
    /// off that request's own expected epoch before it can be evaluated.
    pub fn recovery_token(&self) -> Option<u64> {
        let state = self.0.lock().ok()?;
        (state.paused && !state.in_flight).then_some(state.generation)
    }

    /// Caller must have observed a fresh, healthy STATUS with neither block
    /// sync nor a pending transition, followed by matching native/writer heads.
    /// The native status epoch prevents a late prior request from restarting
    /// after this observation. A concurrent newer request changes generation.
    pub fn resume(&self, token: u64) -> bool {
        let Ok(mut state) = self.0.lock() else {
            return false;
        };
        if state.generation != token || state.in_flight || !state.paused {
            return false;
        }
        state.paused = false;
        true
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.admission.0.lock()
            && state.generation == self.generation
        {
            // Cancellation/EOF is uncertain. It ends the local in-flight
            // section but cannot itself resume admission or refund cooldown.
            state.in_flight = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canceled_request_remains_paused_until_fresh_recovery() {
        let admission = Arc::new(Admission::default());
        assert!(!admission.paused());
        let request = admission.begin().unwrap();
        assert!(admission.paused());
        assert_eq!(admission.recovery_token(), None);
        assert!(matches!(admission.begin(), Err(Code::Busy)));
        drop(request);
        assert!(admission.paused());
        let token = admission.recovery_token().unwrap();
        assert!(admission.resume(token));
        assert!(!admission.paused());
        assert!(!admission.resume(token));
    }

    #[test]
    fn stale_readiness_cannot_clear_newer_inflight_or_finished_request() {
        let admission = Arc::new(Admission::default());
        drop(admission.begin().unwrap());
        let old = admission.recovery_token().unwrap();
        let next = admission.begin().unwrap();
        assert!(!admission.resume(old));
        drop(next);
        assert!(!admission.resume(old));
        assert!(admission.paused());
        assert!(admission.resume(admission.recovery_token().unwrap()));
    }

    #[test]
    fn generation_exhaustion_never_wraps_or_unpauses() {
        let admission = Arc::new(Admission::default());
        admission.0.lock().unwrap().generation = u64::MAX;
        assert!(matches!(admission.begin(), Err(Code::SafetyHalt)));
        assert!(admission.paused());
        assert_eq!(admission.recovery_token(), None);
    }
}
