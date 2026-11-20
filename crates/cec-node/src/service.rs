//! Volatile operator observations. These facts never confer signing authority.
use cec_api::{Code, Result};
use serde_json::{Value, json};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

pub(crate) const FRESH_FOR: Duration = Duration::from_secs(15);
pub(crate) const RETAINED_LIVE_PROGRESS_FOR: Duration =
    Duration::from_millis(3 * cec_core::pndr_dpos_b10_a7_binding::BLOCK_INTERVAL_MS);
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    Starting,
    Serving,
    Quiescing,
    Drained,
    Stopped,
}
impl Lifecycle {
    fn code(self) -> &'static str {
        match self {
            Self::Starting => "STARTING",
            Self::Serving => "SERVING",
            Self::Quiescing => "QUIESCING",
            Self::Drained => "FINANCIAL_DRAINED",
            Self::Stopped => "APPLICATION_STOPPED",
        }
    }
}
struct Observation {
    at: Instant,
    ready: bool,
    synchronized_height: Option<u64>,
    guard: Option<Value>,
}
struct NativeProgress {
    height: u64,
    since: Instant,
    advanced: bool,
    stall_reported: bool,
}
struct State {
    armed: bool,
    incarnation: Option<String>,
    epoch: u64,
    generation: u64,
    lifecycle: Lifecycle,
    observation: Option<Observation>,
    track_native_progress: bool,
    native_progress: Option<NativeProgress>,
}
impl State {
    fn fresh_observation(&self, now: Instant) -> Option<&Observation> {
        self.observation.as_ref().filter(|o| {
            self.lifecycle == Lifecycle::Serving && now.duration_since(o.at) <= FRESH_FOR
        })
    }

    fn native_progress(&self, observation: Option<&Observation>) -> Option<&NativeProgress> {
        let height = observation
            .filter(|o| o.guard.is_some())?
            .synchronized_height?;
        self.native_progress.as_ref().filter(|p| p.height == height)
    }
}
impl NativeProgress {
    fn recent(&self, now: Instant) -> bool {
        self.advanced && now.duration_since(self.since) <= RETAINED_LIVE_PROGRESS_FOR
    }
}
pub(crate) struct Service(Mutex<State>);
impl Default for Service {
    fn default() -> Self {
        Self(Mutex::new(State {
            armed: false,
            incarnation: None,
            epoch: 0,
            generation: 0,
            lifecycle: Lifecycle::Starting,
            observation: None,
            track_native_progress: false,
            native_progress: None,
        }))
    }
}
impl Service {
    pub fn arm(&self, track_native_progress: bool) -> Result<()> {
        let mut s = self.0.lock().map_err(|_| Code::SafetyHalt)?;
        if s.armed {
            return Err(Code::SafetyHalt);
        }
        let mut incarnation = [0_u8; 16];
        getrandom::fill(&mut incarnation).map_err(|_| Code::Unavailable)?;
        s.incarnation = Some(hex::encode(incarnation));
        s.armed = true;
        s.track_native_progress = track_native_progress;
        Ok(())
    }
    pub fn ticket(&self) -> Result<u64> {
        Ok(self.0.lock().map_err(|_| Code::SafetyHalt)?.epoch)
    }
    pub fn observe(
        &self,
        epoch: u64,
        ready: bool,
        synchronized_height: Option<u64>,
        guard: Option<Value>,
    ) -> Result<bool> {
        let mut s = self.0.lock().map_err(|_| Code::SafetyHalt)?;
        if epoch != s.epoch
            || matches!(
                s.lifecycle,
                Lifecycle::Quiescing | Lifecycle::Drained | Lifecycle::Stopped
            )
        {
            return Ok(false);
        }
        s.generation = s.generation.checked_add(1).ok_or(Code::SafetyHalt)?;
        let now = Instant::now();
        if s.track_native_progress
            && guard.is_some()
            && let Some(height) = synchronized_height
            && s.native_progress.as_ref().is_none_or(|p| height > p.height)
        {
            // An advancing monitor generation does not commit a block.
            s.native_progress = Some(NativeProgress {
                height,
                since: now,
                advanced: s.native_progress.is_some(),
                stall_reported: false,
            });
        }
        let mut stalled_height = None;
        if guard.is_some()
            && let Some(p) = s.native_progress.as_mut()
            && synchronized_height == Some(p.height)
            && !p.stall_reported
            && now.duration_since(p.since) > RETAINED_LIVE_PROGRESS_FOR
        {
            p.stall_reported = true;
            stalled_height = Some(p.height);
        }
        s.observation = Some(Observation {
            at: now,
            ready,
            synchronized_height,
            guard,
        });
        s.lifecycle = Lifecycle::Serving;
        drop(s);
        if let Some(height) = stalled_height {
            eprintln!(
                "CEC_NATIVE_PROGRESS state=NO_RECENT_PROGRESS height={height} window_ms={}",
                RETAINED_LIVE_PROGRESS_FOR.as_millis()
            );
        }
        Ok(true)
    }
    pub fn fresh_ready(&self) -> bool {
        self.0
            .lock()
            .is_ok_and(|s| !s.armed || s.fresh_observation(Instant::now()).is_some_and(|o| o.ready))
    }
    pub fn consensus_ready(&self) -> bool {
        self.0.lock().is_ok_and(|s| {
            let now = Instant::now();
            let observation = s.fresh_observation(now);
            if s.track_native_progress {
                s.native_progress(observation)
                    .is_some_and(|p| p.recent(now))
            } else {
                !s.armed || observation.is_some_and(|o| o.ready)
            }
        })
    }
    pub fn closing(&self) -> bool {
        self.0.lock().map_or(true, |s| {
            matches!(
                s.lifecycle,
                Lifecycle::Quiescing | Lifecycle::Drained | Lifecycle::Stopped
            )
        })
    }
    pub fn quiesce(&self) -> Result<()> {
        let mut s = self.0.lock().map_err(|_| Code::SafetyHalt)?;
        if !matches!(
            s.lifecycle,
            Lifecycle::Quiescing | Lifecycle::Drained | Lifecycle::Stopped
        ) {
            s.epoch = s.epoch.checked_add(1).ok_or(Code::SafetyHalt)?;
            s.lifecycle = Lifecycle::Quiescing;
        }
        Ok(())
    }
    pub fn drained(&self) -> Result<()> {
        let mut s = self.0.lock().map_err(|_| Code::SafetyHalt)?;
        if s.lifecycle != Lifecycle::Quiescing {
            return Err(Code::SafetyHalt);
        }
        s.lifecycle = Lifecycle::Drained;
        Ok(())
    }
    pub fn stopped(&self) -> Result<()> {
        let mut s = self.0.lock().map_err(|_| Code::SafetyHalt)?;
        if s.lifecycle != Lifecycle::Drained {
            return Err(Code::SafetyHalt);
        }
        s.lifecycle = Lifecycle::Stopped;
        Ok(())
    }
    pub fn projection(
        &self,
        snapshot_mode: bool,
        paused: bool,
        financial: Option<bool>,
        halted: bool,
        height: u64,
        queued: usize,
        active: usize,
    ) -> Result<Value> {
        let s = self.0.lock().map_err(|_| Code::SafetyHalt)?;
        let now = Instant::now();
        let age = s.observation.as_ref().map(|o| now.duration_since(o.at));
        let serving = s.lifecycle == Lifecycle::Serving;
        let observation = s
            .fresh_observation(now)
            .filter(|o| snapshot_mode || o.guard.is_some());
        let known = observation.is_some();
        let guard = observation.and_then(|o| o.guard.as_ref());
        let progress = s.native_progress(observation);
        let synchronized = if s.track_native_progress {
            progress.is_some()
        } else {
            observation.is_some_and(|o| o.ready)
        };
        let recent_progress = progress.is_some_and(|p| p.recent(now));
        let consensus_available = if snapshot_mode || !known {
            None
        } else if s.track_native_progress {
            // Local synchronization cannot diagnose why a tip has stopped.
            recent_progress.then_some(true)
        } else {
            Some(synchronized)
        };
        let mut native = json!({"state":if snapshot_mode{"UNAVAILABLE"}else if !known{"UNKNOWN"}else if synchronized{"VERIFIED_SYNCHRONIZED"}else{"NOT_READY"},"consensus_available":consensus_available,"source":if snapshot_mode{"signed-history-without-live-consensus"}else{"native-rpc-abci-writer-and-owner-control"},"guard":guard});
        if s.track_native_progress {
            let progress_age = progress.map(|p| now.duration_since(p.since));
            native["progress"] = json!({
                "state": if recent_progress { "RECENT_PROGRESS" }
                    else if progress_age.is_some_and(|age| age > RETAINED_LIVE_PROGRESS_FOR) { "NO_RECENT_PROGRESS" }
                    else if progress.is_some() { "AWAITING_PROGRESS" }
                    else { "UNKNOWN" },
                "height": progress.map(|p| p.height),
                "age_ms": progress_age.map(|age| age.as_millis().min(u64::MAX as u128) as u64),
                "window_ms": RETAINED_LIVE_PROGRESS_FOR.as_millis(),
            });
        }
        Ok(
            json!({"schema":"cec-operator-service-v1","incarnation_id":s.incarnation,"observation_scope":"native monitor observation; writer and lifecycle sampled at query","generation":s.generation,"lifecycle_epoch":s.epoch,
            "observation_age_ms":age.map(|a|a.as_millis().min(u64::MAX as u128) as u64),"fresh_for_ms":FRESH_FOR.as_millis(),
            "lifecycle":{"state":s.lifecycle.code(),"admission_closed":!serving,"queued":queued,"collectors_active":active,"native_signing_barrier":false},
            "native":native,
            "sync":{"state":if snapshot_mode{"SNAPSHOT_ONLY"}else if !known{"UNKNOWN"}else if paused{"BARRIER_PAUSED"}else if synchronized{"CONSISTENT"}else{"NOT_READY"},"application_writer_height":height},
            "signer":{"financial_signing_halted":halted,"native_private_signing_floor":guard.and_then(|g|g.get("private_signing_height")),"state":if halted{"GUARDED"}else if !known||snapshot_mode{"UNKNOWN"}else if guard.and_then(|g|g.get("signer_usable")).and_then(Value::as_bool)==Some(true){"USABLE"}else if guard.and_then(|g|g.get("signer_usable")).and_then(Value::as_bool)==Some(false){"GUARDED"}else{"UNKNOWN"}},
            "financial":{"ready":financial,"signing_halted":halted,"source":"current-durable-writer","receipt_is_wallet_spendability":false}}),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn late_monitor_cannot_reopen_quiescing_or_stopped_epoch() {
        let s = Service::default();
        s.arm(false).unwrap();
        let old = s.ticket().unwrap();
        assert!(!s.fresh_ready());
        assert!(s.observe(old, true, None, None).unwrap());
        assert!(s.fresh_ready());
        s.quiesce().unwrap();
        assert!(!s.observe(old, true, None, None).unwrap());
        assert!(!s.fresh_ready());
        s.drained().unwrap();
        s.stopped().unwrap();
        assert!(!s.observe(s.ticket().unwrap(), true, None, None).unwrap());
        assert!(s.closing());
    }
    #[test]
    fn missing_guard_is_unknown_and_financial_pause_does_not_hide_native_consistency() {
        let s = Service::default();
        s.arm(false).unwrap();
        s.observe(0, false, None, None).unwrap();
        let unknown = s
            .projection(false, false, Some(true), false, 7, 0, 0)
            .unwrap();
        assert_eq!(unknown["native"]["state"], "UNKNOWN");
        assert!(unknown["native"]["consensus_available"].is_null());
        s.observe(
            0,
            true,
            Some(7),
            Some(json!({"committed_height":"7","private_signing_height":"8","signer_usable":true})),
        )
        .unwrap();
        let p = s
            .projection(false, false, Some(false), false, 7, 1, 1)
            .unwrap();
        assert_eq!(p["native"]["state"], "VERIFIED_SYNCHRONIZED");
        assert_eq!(p["financial"]["ready"], false);
        assert_eq!(p["signer"]["native_private_signing_floor"], "8");
        assert_eq!(p["sync"]["application_writer_height"], 7);
    }
    #[test]
    fn stale_native_observation_is_unknown_without_hiding_financial_state() {
        let s = Service::default();
        s.arm(false).unwrap();
        s.observe(0, true, Some(7), Some(json!({"native_height":7})))
            .unwrap();
        s.0.lock().unwrap().observation.as_mut().unwrap().at =
            Instant::now() - FRESH_FOR - Duration::from_secs(1);
        assert!(!s.fresh_ready());
        let p = s
            .projection(false, false, Some(false), false, 7, 0, 0)
            .unwrap();
        assert_eq!(p["native"]["state"], "UNKNOWN");
        assert!(p["native"]["guard"].is_null());
        assert_eq!(p["financial"]["ready"], false);
    }

    #[test]
    fn retained_live_stall_and_recovery_require_committed_progress() {
        let s = Service::default();
        s.arm(true).unwrap();
        let guard = |height: u64| {
            Some(
                json!({"committed_height": height, "private_signing_height": height + 1, "signer_usable": true}),
            )
        };
        s.observe(0, true, Some(7), guard(7)).unwrap();
        assert!(!s.consensus_ready());
        let awaiting = s
            .projection(false, false, Some(true), false, 7, 0, 0)
            .unwrap();
        assert_eq!(awaiting["native"]["progress"]["state"], "AWAITING_PROGRESS");
        s.observe(0, true, Some(8), guard(8)).unwrap();
        assert!(s.consensus_ready());
        s.0.lock().unwrap().native_progress.as_mut().unwrap().since =
            Instant::now() - RETAINED_LIVE_PROGRESS_FOR - Duration::from_secs(1);
        s.observe(0, true, Some(8), guard(8)).unwrap();
        assert!(s.fresh_ready());
        assert!(!s.consensus_ready());
        let stalled = s
            .projection(false, false, Some(false), false, 8, 0, 0)
            .unwrap();
        assert_eq!(stalled["native"]["state"], "VERIFIED_SYNCHRONIZED");
        assert!(stalled["native"]["consensus_available"].is_null());
        assert_eq!(stalled["native"]["progress"]["state"], "NO_RECENT_PROGRESS");
        assert_eq!(stalled["native"]["progress"]["height"], 8);
        assert_eq!(stalled["signer"]["native_private_signing_floor"], 9);
        assert_eq!(stalled["financial"]["ready"], false);

        // A missing or unmatched owner observation cannot manufacture an advance.
        s.observe(0, false, Some(9), None).unwrap();
        assert!(!s.consensus_ready());
        let unavailable = s
            .projection(false, false, Some(false), false, 8, 0, 0)
            .unwrap();
        assert_eq!(unavailable["native"]["progress"]["state"], "UNKNOWN");
        s.observe(0, true, Some(8), guard(8)).unwrap();
        assert!(!s.consensus_ready());

        s.observe(0, false, Some(9), guard(9)).unwrap();
        assert!(s.consensus_ready());
        assert!(!s.fresh_ready());
        let resumed = s
            .projection(false, false, Some(false), false, 9, 0, 0)
            .unwrap();
        assert_eq!(resumed["native"]["progress"]["state"], "RECENT_PROGRESS");
        assert_eq!(resumed["native"]["consensus_available"], true);
        assert_eq!(resumed["financial"]["ready"], false);
    }
}
