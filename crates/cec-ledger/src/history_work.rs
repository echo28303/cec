//! Process-local cooperative execution of exact historical work. No task,
//! scheduling permit or registration can be serialized into ledger authority.
//! Each poll resumes at most one existing bounded history step. Total response
//! latency and total exact hashing still grow with the selected history.
use cec_nam::dpos::{Reject, Result};
use std::{
    cell::{Cell, RefCell},
    io,
    marker::PhantomData,
    rc::Rc,
    sync::{
        Arc, Condvar, Mutex, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
static NEXT_TASK: AtomicU64 = AtomicU64::new(1);
thread_local! {
    static CURRENT: RefCell<Option<Arc<Gate>>> = const { RefCell::new(None) };
    static CRITICAL: Cell<usize> = const { Cell::new(0) };
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Running,
    Paused,
    Finished,
}
struct State {
    phase: Phase,
    permit: bool,
    cancelled: bool,
    effects: bool,
    progress: u64,
}
struct Gate {
    id: u64,
    state: Mutex<State>,
    changed: Condvar,
}
/// Opaque task liveness, not a checked-prefix result or client capability.
#[derive(Clone)]
pub struct Registration {
    gate: Weak<Gate>,
    id: u64,
}
impl Registration {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }
    pub(crate) fn live(&self) -> bool {
        self.gate
            .upgrade()
            .is_some_and(|gate| gate.state.lock().is_ok_and(|state| !state.cancelled))
    }
}
pub(crate) fn registration() -> Option<Registration> {
    CURRENT.with(|value| {
        value.borrow().as_ref().map(|gate| Registration {
            gate: Arc::downgrade(gate),
            id: gate.id,
        })
    })
}
struct Scope(Option<Arc<Gate>>);
impl Scope {
    fn enter(gate: Arc<Gate>) -> Self {
        Self(CURRENT.with(|current| current.replace(Some(gate))))
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|current| {
            current.replace(self.0.take());
        });
    }
}
/// A writer critical section must never park while retaining private locks.
/// A missing preparation fails closed; it is not permission to drain history.
pub struct CriticalSection(PhantomData<Rc<()>>);
pub fn critical_section() -> CriticalSection {
    CRITICAL.with(|depth| depth.set(depth.get() + 1));
    CriticalSection(PhantomData)
}
impl Drop for CriticalSection {
    fn drop(&mut self) {
        CRITICAL.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}
/// Called immediately before a bounded step, never once per historical row.
pub fn checkpoint() -> Result<()> {
    if CRITICAL.with(Cell::get) != 0 {
        return Err(Reject::State);
    }
    let Some(gate) = CURRENT.with(|current| current.borrow().clone()) else {
        return Ok(());
    };
    let mut state = gate.state.lock().map_err(|_| Reject::State)?;
    if state.cancelled {
        return Err(Reject::State);
    }
    state.phase = Phase::Paused;
    state.progress = state.progress.checked_add(1).ok_or(Reject::Bounds)?;
    gate.changed.notify_all();
    while !state.permit && !state.cancelled {
        state = gate.changed.wait(state).map_err(|_| Reject::State)?;
    }
    if state.cancelled {
        return Err(Reject::State);
    }
    state.permit = false;
    state.phase = Phase::Running;
    Ok(())
}
/// Local cancellation observation for other bounded worker phases.
pub fn cancelled() -> bool {
    CURRENT.with(|current| {
        current
            .borrow()
            .as_ref()
            .is_some_and(|gate| gate.state.lock().map_or(true, |state| state.cancelled))
    })
}
/// The single cancellation/effect fence. The private owner still performs all
/// current context, signing-history, reservation, authority and durability checks.
/// Once this fence starts, a lost reply is reconciled as the same original.
pub fn before_effect() -> Result<()> {
    let Some(gate) = CURRENT.with(|current| current.borrow().clone()) else {
        return Ok(());
    };
    let mut state = gate.state.lock().map_err(|_| Reject::State)?;
    if state.cancelled {
        return Err(Reject::State);
    }
    state.effects = true;
    Ok(())
}
#[derive(Clone)]
pub struct Executor {
    maximum: usize,
    active: Arc<AtomicUsize>,
}
impl Executor {
    /// Supplied by the owning service's existing concurrency admission.
    pub fn new(maximum: usize) -> io::Result<Self> {
        if maximum == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero historical task admission",
            ));
        }
        Ok(Self {
            maximum,
            active: Arc::new(AtomicUsize::new(0)),
        })
    }
    pub fn start<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<Pending<T>> {
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < self.maximum).then_some(active + 1)
            })
            .map_err(|_| {
                io::Error::new(io::ErrorKind::WouldBlock, "historical task admission full")
            })?;
        let permit = Admission(self.active.clone());
        let id = NEXT_TASK
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| {
                io::Error::new(io::ErrorKind::Other, "historical task coordinate exhausted")
            })?;
        let gate = Arc::new(Gate {
            id,
            state: Mutex::new(State {
                phase: Phase::Running,
                permit: false,
                cancelled: false,
                effects: false,
                progress: 0,
            }),
            changed: Condvar::new(),
        });
        let result = Arc::new(Mutex::new(None));
        let output = result.clone();
        let worker_gate = gate.clone();
        let worker = thread::Builder::new()
            .name("cec-checked-history".into())
            .spawn(move || {
                let _permit = permit;
                let _scope = Scope::enter(worker_gate.clone());
                let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
                if let Ok(mut output) = output.lock() {
                    *output = Some(value.map_err(|_| ()));
                }
                if let Ok(mut state) = worker_gate.state.lock() {
                    state.phase = Phase::Finished;
                    state.progress = state.progress.saturating_add(1);
                    worker_gate.changed.notify_all();
                }
            })?;
        Ok(Pending {
            gate,
            result,
            worker: Some(worker),
            seen: 0,
        })
    }
}
struct Admission(Arc<AtomicUsize>);
impl Drop for Admission {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
#[derive(Clone)]
pub struct Cancellation {
    gate: Arc<Gate>,
}
impl Cancellation {
    pub fn cancel(&self) -> bool {
        let Ok(mut state) = self.gate.state.lock() else {
            return false;
        };
        if state.effects {
            return false;
        }
        state.cancelled = true;
        self.gate.changed.notify_all();
        true
    }
}
pub enum Poll<T> {
    Pending,
    Ready(T),
    CancelledBeforeEffects,
    Failed,
}
pub struct Pending<T> {
    gate: Arc<Gate>,
    result: Arc<Mutex<Option<std::result::Result<T, ()>>>>,
    worker: Option<JoinHandle<()>>,
    seen: u64,
}
impl<T> Pending<T> {
    pub fn cancellation(&self) -> Cancellation {
        Cancellation {
            gate: self.gate.clone(),
        }
    }
    /// Grants at most one history chunk and returns immediately. It never
    /// computes or drains historical rows on the polling caller's stack.
    pub fn poll(&mut self) -> Poll<T> {
        let Ok(mut state) = self.gate.state.lock() else {
            return Poll::Failed;
        };
        self.seen = state.progress;
        if state.phase == Phase::Finished {
            let cancelled = state.cancelled && !state.effects;
            drop(state);
            if let Some(worker) = self.worker.take() {
                if worker.join().is_err() {
                    return Poll::Failed;
                }
            }
            if cancelled {
                return Poll::CancelledBeforeEffects;
            }
            return match self.result.lock().ok().and_then(|mut value| value.take()) {
                Some(Ok(value)) => Poll::Ready(value),
                _ => Poll::Failed,
            };
        }
        if state.phase == Phase::Paused && !state.permit {
            state.permit = true;
            self.gate.changed.notify_all();
        }
        Poll::Pending
    }
    pub fn wait_for_progress(&self, maximum: Duration) {
        if let Ok(state) = self.gate.state.lock() {
            let _ = self
                .gate
                .changed
                .wait_timeout_while(state, maximum, |state| {
                    state.progress == self.seen && state.phase != Phase::Finished
                });
        }
    }
    /// True proves cancellation preceded the canonical effect fence. False
    /// means effects may already exist: finish/join and reconcile the original.
    pub fn cancel(&self) -> bool {
        self.cancellation().cancel()
    }
}
impl<T> Drop for Pending<T> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.gate.state.lock() {
            if !state.effects {
                state.cancelled = true;
            }
            state.permit = true;
            self.gate.changed.notify_all();
        }
        // After effects start, finish the original; never abandon its private
        // durability or signing work because a network reply disappeared.
        while self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
        {
            if let Ok(mut state) = self.gate.state.lock() {
                state.permit = true;
                self.gate.changed.notify_all();
            }
            if let Ok(state) = self.gate.state.lock() {
                let _ = self
                    .gate
                    .changed
                    .wait_timeout(state, Duration::from_millis(20));
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Instant;

    fn paused<T>(pending: &Pending<T>, progress: u64) {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut state = pending.gate.state.lock().unwrap();
        while state.phase != Phase::Paused || state.progress != progress {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("worker checkpoint deadline");
            state = pending
                .gate
                .changed
                .wait_timeout(state, remaining)
                .unwrap()
                .0;
        }
    }

    fn finish<T>(pending: &mut Pending<T>) -> Poll<T> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match pending.poll() {
                Poll::Pending => {
                    assert!(Instant::now() < deadline, "worker completion deadline");
                    pending.wait_for_progress(Duration::from_millis(10));
                }
                result => return result,
            }
        }
    }

    #[test]
    fn pending_grants_one_chunk_and_keeps_exact_admission() {
        let executor = Executor::new(1).unwrap();
        let steps = Arc::new(AtomicUsize::new(0));
        let observed = steps.clone();
        let mut pending = executor
            .start(move || {
                for _ in 0..3 {
                    checkpoint().unwrap();
                    observed.fetch_add(1, Ordering::AcqRel);
                }
                73
            })
            .unwrap();
        paused(&pending, 1);
        assert_eq!(steps.load(Ordering::Acquire), 0);
        assert!(executor.start(|| ()).is_err());
        assert!(matches!(pending.poll(), Poll::Pending));
        paused(&pending, 2);
        assert_eq!(steps.load(Ordering::Acquire), 1);
        assert!(executor.start(|| ()).is_err());
        assert!(matches!(pending.poll(), Poll::Pending));
        paused(&pending, 3);
        assert_eq!(steps.load(Ordering::Acquire), 2);
        assert!(matches!(finish(&mut pending), Poll::Ready(73)));
        assert_eq!(steps.load(Ordering::Acquire), 3);
        assert_eq!(executor.active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn pending_cancel_refuses_effect_and_private_lock_never_parks() {
        let executor = Executor::new(1).unwrap();
        let effects = Arc::new(AtomicUsize::new(0));
        let observed = effects.clone();
        let mut pending = executor
            .start(move || {
                assert!(checkpoint().is_err());
                if before_effect().is_ok() {
                    observed.fetch_add(1, Ordering::AcqRel);
                }
            })
            .unwrap();
        paused(&pending, 1);
        assert!(pending.cancel());
        assert!(matches!(finish(&mut pending), Poll::CancelledBeforeEffects));
        assert_eq!(effects.load(Ordering::Acquire), 0);
        let mut locked = executor
            .start(|| {
                let _guard = critical_section();
                checkpoint()
            })
            .unwrap();
        assert!(matches!(
            finish(&mut locked),
            Poll::Ready(Err(Reject::State))
        ));
        // Trusted direct calls must prepare OUTSIDE the private writer lock.
        // Missing executor admission never permits a critical-section drain.
        {
            let _guard = critical_section();
            assert_eq!(checkpoint(), Err(Reject::State));
        }
        assert!(checkpoint().is_ok());
    }

    #[test]
    fn pending_after_effect_drop_finishes_same_original() {
        let executor = Executor::new(1).unwrap();
        let (entered, observed) = mpsc::sync_channel(1);
        let finished = Arc::new(AtomicUsize::new(0));
        let effect = finished.clone();
        let pending = executor
            .start(move || {
                before_effect().unwrap();
                entered.send(()).unwrap();
                for _ in 0..3 {
                    checkpoint().unwrap();
                }
                effect.fetch_add(1, Ordering::AcqRel);
            })
            .unwrap();
        observed.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(!pending.cancel(), "effect fence already crossed");
        assert!(executor.start(|| ()).is_err());
        drop(pending);
        assert_eq!(finished.load(Ordering::Acquire), 1);
        assert_eq!(executor.active.load(Ordering::Acquire), 0);
    }
}
