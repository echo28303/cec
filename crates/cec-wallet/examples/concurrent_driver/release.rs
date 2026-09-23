//! W08 root-selected experiment policy, not protocol rules or transport authority.
//!
//! Pure monotonic state only. No IO, crypto, wallet access, unlocking or dispatch.
//! A future caller must authenticate bytes/stages, persist intents before sending,
//! record actual dispatch observations, and connect cancellation/closeout. This
//! module deliberately cannot establish that those external actions occurred.
use std::array;

pub const COUNT: usize = 6;
pub const SPACING_NS: u64 = 10_000_000_000;
pub const OFFERED_NS: u64 = 60_000_000_000;
pub const HOLD_NS: u64 = 30_000_000_000;
pub const ACTION_NS: u64 = 120_000_000_000;
pub const DRAIN_NS: u64 = 120_000_000_000;
pub const CAPACITY: usize = 3;
pub const MAX_ATTEMPTS: usize = 3; // first dispatch plus two exact retries
pub const MAX_BYTES: usize = 1024 * 1024; // memory bound, not a wire validity rule
pub type Result<T> = std::result::Result<T, &'static str>;

pub fn valid_schedule(
    count: usize,
    spacing_ms: u64,
    offered_ms: Option<u64>,
    drain_s: u64,
) -> bool {
    count == COUNT && spacing_ms == 10_000 && offered_ms == Some(60_000) && drain_s == 120
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Cec,
    BftControl,
}

/// Caller-verified valid operation. The pure module checks shape and exact
/// retention only, never claims cryptographic authentication from these bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    pub tx: [u8; 32],
    pub payment: Vec<u8>,
    pub reserve: Option<Vec<u8>>,
    pub publication: Option<Vec<u8>>,
}
impl Operation {
    fn validate(&self, mode: Mode) -> Result<()> {
        fn bounded(v: &[u8]) -> bool {
            !v.is_empty() && v.len() <= MAX_BYTES
        }
        if !bounded(&self.payment) {
            return Err("W08_PAYMENT_BOUND");
        }
        match mode {
            Mode::Cec
                if self.reserve.as_deref().is_some_and(bounded)
                    && self.publication.as_deref().is_some_and(bounded) =>
            {
                Ok(())
            }
            Mode::BftControl if self.reserve.is_none() && self.publication.is_none() => Ok(()),
            _ => Err("W08_MODE_STAGE"),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Scheduled,
    Queued,
    Acquiring,
    ReadyWaiting,
    Held,
    Dispatching,
    Released,
    Expired,
    Cancelled,
}
impl Phase {
    fn occupies(self) -> bool {
        matches!(
            self,
            Self::Acquiring | Self::ReadyWaiting | Self::Held | Self::Dispatching
        )
    }
    fn ordering_done(self) -> bool {
        matches!(self, Self::Released | Self::Expired | Self::Cancelled)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub intent_ns: u64,
    pub finished_ns: Option<u64>,
    pub dispatched_ns: Option<u64>,
    pub error: Option<&'static str>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    pub scheduled_ns: u64,
    pub deadline_ns: u64,
    pub phase: Phase,
    pub offered_ns: Option<u64>,
    pub slot_ns: Option<u64>,
    pub ready_ns: Option<u64>,
    pub hold_ns: Option<u64>,
    pub target_ns: Option<u64>,
    pub expired_ns: Option<u64>,
    pub cancelled_ns: Option<u64>,
    pub cancel_reason: Option<&'static str>,
    pub released_ns: Option<u64>,
    pub operation: Option<Operation>,
    pub attempts: Vec<Attempt>,
}
#[derive(Debug)]
pub struct Release {
    mode: Mode,
    last_ns: u64,
    stop_ns: u64,
    actions: [Action; COUNT],
    primary_error: Option<&'static str>,
}
impl Release {
    pub fn new(mode: Mode, arrival_start_ns: u64) -> Result<Self> {
        let stop_ns = arrival_start_ns
            .checked_add(OFFERED_NS)
            .and_then(|v| v.checked_add(DRAIN_NS))
            .ok_or("W08_CLOCK_BOUND")?;
        let actions = array::from_fn(|i| {
            let scheduled_ns = arrival_start_ns + i as u64 * SPACING_NS;
            Action {
                scheduled_ns,
                deadline_ns: (scheduled_ns + ACTION_NS).min(stop_ns),
                phase: Phase::Scheduled,
                offered_ns: None,
                slot_ns: None,
                ready_ns: None,
                hold_ns: None,
                target_ns: None,
                expired_ns: None,
                cancelled_ns: None,
                cancel_reason: None,
                released_ns: None,
                operation: None,
                attempts: Vec::new(),
            }
        });
        Ok(Self {
            mode,
            last_ns: arrival_start_ns,
            stop_ns,
            actions,
            primary_error: None,
        })
    }
    pub fn actions(&self) -> &[Action; COUNT] {
        &self.actions
    }
    pub fn stop_ns(&self) -> u64 {
        self.stop_ns
    }
    pub fn primary_error(&self) -> Option<&'static str> {
        self.primary_error
    }
    pub fn occupancy(&self) -> usize {
        self.actions.iter().filter(|a| a.phase.occupies()).count()
    }
    pub fn held(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| matches!(a.phase, Phase::Held | Phase::Dispatching))
            .count()
    }
    pub fn ready_waiting(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.phase == Phase::ReadyWaiting)
            .count()
    }
    fn index(index: usize) -> Result<usize> {
        if (1..=COUNT).contains(&index) {
            Ok(index - 1)
        } else {
            Err("W08_ACTION_INDEX")
        }
    }
    /// All six declared actions remain represented, even an offer never delivered
    /// by the caller. Expiration never discards bytes, attempts or pending locks.
    pub fn advance(&mut self, now: u64) -> Result<()> {
        if now < self.last_ns {
            return Err("W08_CLOCK_REVERSED");
        }
        self.last_ns = now;
        for a in &mut self.actions {
            if now >= a.deadline_ns && !a.phase.ordering_done() {
                a.phase = Phase::Expired;
                a.expired_ns = Some(now);
            }
        }
        Ok(())
    }
    pub fn offer(&mut self, index: usize, now: u64) -> Result<()> {
        let i = Self::index(index)?;
        if now < self.actions[i].scheduled_ns
            || self.actions[i].offered_ns.is_some()
            || self.actions[..i].iter().any(|a| a.offered_ns.is_none())
        {
            return Err("W08_OFFER_ORDER");
        }
        self.advance(now)?;
        self.actions[i].offered_ns = Some(now);
        if self.actions[i].phase == Phase::Scheduled {
            self.actions[i].phase = Phase::Queued;
        }
        Ok(())
    }
    /// Admit before acquisition, in action order; zero bytes are assumed ready.
    /// Offers remain queued when full; no replacement or rescheduling occurs.
    pub fn admit(&mut self, now: u64) -> Result<Vec<usize>> {
        self.advance(now)?;
        let mut admitted = Vec::new();
        if self.primary_error.is_some() {
            return Ok(admitted);
        }
        let mut free = CAPACITY - self.occupancy();
        for (i, a) in self.actions.iter_mut().enumerate() {
            if free == 0 {
                break;
            }
            if a.phase == Phase::Scheduled {
                break;
            }
            if a.phase == Phase::Queued {
                a.phase = Phase::Acquiring;
                a.slot_ns = Some(now);
                admitted.push(i + 1);
                free -= 1;
            }
        }
        Ok(admitted)
    }
    pub fn ready(&mut self, index: usize, now: u64, operation: Operation) -> Result<()> {
        let i = Self::index(index)?;
        operation.validate(self.mode)?;
        self.advance(now)?;
        if self.actions[i].phase != Phase::Acquiring {
            return Err("W08_ACQUISITION_REQUIRED");
        }
        if self
            .actions
            .iter()
            .any(|a| a.operation.as_ref().is_some_and(|v| v.tx == operation.tx))
        {
            return Err("W08_DUPLICATE_TRANSACTION");
        }
        let a = &mut self.actions[i];
        a.operation = Some(operation);
        a.ready_ns = Some(now);
        a.phase = Phase::ReadyWaiting;
        Ok(())
    }
    pub fn enter_hold(&mut self, index: usize, now: u64) -> Result<()> {
        let i = Self::index(index)?;
        let target = now.checked_add(HOLD_NS).ok_or("W08_CLOCK_BOUND")?;
        self.advance(now)?;
        let a = &mut self.actions[i];
        if a.phase != Phase::ReadyWaiting {
            return Err("W08_READY_REQUIRED");
        }
        a.hold_ns = Some(now);
        a.target_ns = Some(target);
        a.phase = Phase::Held;
        Ok(())
    }
    /// Creates an intent, not a release. A future transport must recheck the
    /// deadline at its actual dispatch and report an observation separately.
    pub fn begin_dispatch(&mut self, index: usize, now: u64, exact: &Operation) -> Result<()> {
        let i = Self::index(index)?;
        self.advance(now)?;
        if self.primary_error.is_some() {
            return Err("W08_CANCELLED");
        }
        if self.actions[..i].iter().any(|a| !a.phase.ordering_done()) {
            return Err("W08_RELEASE_ORDER");
        }
        let a = &mut self.actions[i];
        if a.cancelled_ns.is_some() {
            return Err("W08_CANCELLED");
        }
        if !matches!(a.phase, Phase::Held | Phase::Released) || now >= a.deadline_ns {
            return Err("W08_DISPATCH_STATE");
        }
        if a.operation.as_ref() != Some(exact) {
            return Err("W08_EXACT_BYTES_CHANGED");
        }
        if now < a.target_ns.ok_or("W08_HOLD_REQUIRED")? {
            return Err("W08_RELEASE_EARLY");
        }
        if a.attempts.len() >= MAX_ATTEMPTS
            || a.attempts.last().is_some_and(|v| v.finished_ns.is_none())
        {
            return Err("W08_ATTEMPT_BOUND");
        }
        a.attempts.push(Attempt {
            intent_ns: now,
            finished_ns: None,
            dispatched_ns: None,
            error: None,
        });
        // Retrying an already observed release does not reacquire a slot or
        // reverse ordering. Outstanding attempt is tracked independently.
        if a.released_ns.is_none() {
            a.phase = Phase::Dispatching;
        }
        Ok(())
    }
    /// Preserve late/failed observations, including after cancellation. `None`
    /// means known not dispatched, never unknown transport completion. Unknown
    /// completion must remain an unfinished attempt until separately resolved.
    pub fn finish_attempt(
        &mut self,
        index: usize,
        now: u64,
        dispatched_ns: Option<u64>,
        error: Option<&'static str>,
    ) -> Result<()> {
        let i = Self::index(index)?;
        let a = &self.actions[i];
        let attempt = a.attempts.last().ok_or("W08_INTENT_REQUIRED")?;
        if attempt.finished_ns.is_some()
            || now < attempt.intent_ns
            || dispatched_ns.is_some_and(|t| t < attempt.intent_ns || t > now)
        {
            return Err("W08_ATTEMPT_OBSERVATION");
        }
        self.advance(now)?;
        let a = &mut self.actions[i];
        let attempt = a.attempts.last_mut().ok_or("W08_INTENT_REQUIRED")?;
        attempt.finished_ns = Some(now);
        attempt.dispatched_ns = dispatched_ns;
        attempt.error = error;
        if let Some(at) = dispatched_ns {
            if at >= a.deadline_ns {
                return Err("W08_LATE_DISPATCH_RETAINED");
            }
            if a.cancelled_ns.is_some_and(|cancelled| at >= cancelled) {
                return Err("W08_CANCELLED_DISPATCH_RETAINED");
            }
            if a.released_ns.is_none() {
                a.released_ns = Some(at);
            }
            // Late observation never rewrites an already censored/cancelled row.
            if !matches!(a.phase, Phase::Expired | Phase::Cancelled) {
                a.phase = Phase::Released;
            }
        } else if a.phase == Phase::Dispatching {
            a.phase = Phase::Held;
        }
        Ok(())
    }
    pub fn cancel(&mut self, index: usize, now: u64, error: &'static str) -> Result<()> {
        let i = Self::index(index)?;
        self.advance(now)?;
        let a = &mut self.actions[i];
        a.cancelled_ns.get_or_insert(now);
        a.cancel_reason.get_or_insert(error);
        if !a.phase.ordering_done() {
            a.phase = Phase::Cancelled;
        }
        Ok(())
    }
    pub fn cancel_all(&mut self, now: u64, error: &'static str) -> Result<()> {
        self.advance(now)?;
        self.primary_error.get_or_insert(error);
        for a in &mut self.actions {
            // A released action can still have an outstanding exact retry.
            // Preserve its original release while recording cancellation of
            // that attempt and preventing any later retry.
            a.cancelled_ns.get_or_insert(now);
            a.cancel_reason.get_or_insert(error);
            if !a.phase.ordering_done() {
                a.phase = Phase::Cancelled;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "release_tests.rs"]
mod tests;
