//! Volatile operator observations. These facts never confer signing authority.
use cec_api::{Code, Result};
use serde_json::{Value, json};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

pub(crate) const FRESH_FOR: Duration = Duration::from_secs(15);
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
    guard: Option<Value>,
}
struct State {
    armed: bool,
    incarnation: Option<String>,
    epoch: u64,
    generation: u64,
    lifecycle: Lifecycle,
    observation: Option<Observation>,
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
        }))
    }
}
impl Service {
    pub fn arm(&self) -> Result<()> {
        let mut s = self.0.lock().map_err(|_| Code::SafetyHalt)?;
        if s.armed {
            return Err(Code::SafetyHalt);
        }
        let mut incarnation = [0_u8; 16];
        getrandom::fill(&mut incarnation).map_err(|_| Code::Unavailable)?;
        s.incarnation = Some(hex::encode(incarnation));
        s.armed = true;
        Ok(())
    }
    pub fn ticket(&self) -> Result<u64> {
        Ok(self.0.lock().map_err(|_| Code::SafetyHalt)?.epoch)
    }
    pub fn observe(&self, epoch: u64, ready: bool, guard: Option<Value>) -> Result<bool> {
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
        s.observation = Some(Observation {
            at: Instant::now(),
            ready,
            guard,
        });
        s.lifecycle = Lifecycle::Serving;
        Ok(true)
    }
    pub fn fresh_ready(&self) -> bool {
        self.0.lock().is_ok_and(|s| {
            !s.armed
                || (s.lifecycle == Lifecycle::Serving
                    && s.observation
                        .as_ref()
                        .is_some_and(|o| o.ready && o.at.elapsed() <= FRESH_FOR))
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
        let age = s.observation.as_ref().map(|o| o.at.elapsed());
        let fresh = age.is_some_and(|a| a <= FRESH_FOR);
        let serving = s.lifecycle == Lifecycle::Serving;
        let known = serving
            && fresh
            && (snapshot_mode || s.observation.as_ref().is_some_and(|o| o.guard.is_some()));
        let ready = known && s.observation.as_ref().is_some_and(|o| o.ready);
        let guard = if known {
            s.observation.as_ref().and_then(|o| o.guard.clone())
        } else {
            None
        };
        Ok(
            json!({"schema":"cec-operator-service-v1","incarnation_id":s.incarnation,"observation_scope":"native monitor observation; writer and lifecycle sampled at query","generation":s.generation,"lifecycle_epoch":s.epoch,
            "observation_age_ms":age.map(|a|a.as_millis().min(u64::MAX as u128) as u64),"fresh_for_ms":FRESH_FOR.as_millis(),
            "lifecycle":{"state":s.lifecycle.code(),"admission_closed":!serving,"queued":queued,"collectors_active":active,"native_signing_barrier":false},
            "native":{"state":if snapshot_mode{"UNAVAILABLE"}else if !known{"UNKNOWN"}else if ready{"VERIFIED_SYNCHRONIZED"}else{"NOT_READY"},"consensus_available":if snapshot_mode||!known{None}else{Some(ready)},"source":if snapshot_mode{"signed-history-without-live-consensus"}else{"native-rpc-abci-writer-and-owner-control"},"guard":guard},
            "sync":{"state":if snapshot_mode{"SNAPSHOT_ONLY"}else if !known{"UNKNOWN"}else if paused{"BARRIER_PAUSED"}else if ready{"CONSISTENT"}else{"NOT_READY"},"application_writer_height":height},
            "signer":{"financial_signing_halted":halted,"native_private_signing_floor":guard.as_ref().and_then(|g|g.get("private_signing_height")).cloned(),"state":if halted{"GUARDED"}else if !known||snapshot_mode{"UNKNOWN"}else if guard.as_ref().and_then(|g|g.get("signer_usable")).and_then(Value::as_bool)==Some(true){"USABLE"}else if guard.as_ref().and_then(|g|g.get("signer_usable")).and_then(Value::as_bool)==Some(false){"GUARDED"}else{"UNKNOWN"}},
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
        s.arm().unwrap();
        let old = s.ticket().unwrap();
        assert!(!s.fresh_ready());
        assert!(s.observe(old, true, None).unwrap());
        assert!(s.fresh_ready());
        s.quiesce().unwrap();
        assert!(!s.observe(old, true, None).unwrap());
        assert!(!s.fresh_ready());
        s.drained().unwrap();
        s.stopped().unwrap();
        assert!(!s.observe(s.ticket().unwrap(), true, None).unwrap());
        assert!(s.closing());
    }
    #[test]
    fn missing_guard_is_unknown_and_financial_pause_does_not_hide_native_consistency() {
        let s = Service::default();
        s.arm().unwrap();
        s.observe(0, false, None).unwrap();
        let unknown = s
            .projection(false, false, Some(true), false, 7, 0, 0)
            .unwrap();
        assert_eq!(unknown["native"]["state"], "UNKNOWN");
        assert!(unknown["native"]["consensus_available"].is_null());
        s.observe(
            0,
            true,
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
        s.arm().unwrap();
        s.observe(0, true, Some(json!({"native_height":7})))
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
}
