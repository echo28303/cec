//! Closed, non-authorizing diagnostics. No request, grant, object or path data.
use super::*;
#[derive(Clone, Copy, Debug)]
pub(in super::super) enum Stage {
    ParentInitial,
    ParentRechecked,
    ControlLength,
    ClosureBound,
    CatalogHead,
    CatalogPage,
    SlotReuseRead,
    SlotSelect,
    ProposeSets,
    MissingCount,
    SchedulePreflight,
}
#[derive(Clone, Copy, Debug)]
pub(in super::super) enum Reason {
    Propagated,
    InvalidInput,
    ReceiptCountOverflow,
    ReceiptBytesOverflow,
    ArchiveBytesOverflow,
    NoEligibleWholeArchive,
    MissingCountOverflow,
}
thread_local! { static ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
pub(in super::super) struct Scope(bool);
impl Scope {
    pub(in super::super) fn enter() -> Self {
        Self(ACTIVE.with(|v| v.replace(true)))
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with(|v| v.set(self.0));
    }
}
pub(in super::super) fn failure(stage: Stage, reason: Reason, error: Error) -> Error {
    // Error is a closed unit enum; never format arbitrary source errors.
    if ACTIVE.with(|v| v.get()) {
        eprintln!("S23_PREFLIGHT stage={stage:?} reason={reason:?} class={error:?}");
    }
    error
}
pub(in super::super) fn at<T>(stage: Stage, action: impl FnOnce() -> Result<T>) -> Result<T> {
    action().map_err(|e| {
        failure(
            stage,
            if e == Error::Invalid {
                Reason::InvalidInput
            } else {
                Reason::Propagated
            },
            e,
        )
    })
}
pub(in super::super) fn slot(
    slot: usize,
    requested: (u64, u64),
    used: (u64, u64),
    reserved: (u64, u64),
    limits: (u64, u64, u32),
    eligible: (bool, bool, bool),
) {
    if ACTIVE.with(|v| v.get()) {
        eprintln!(
            "S23_SLOT slot={slot} requested_objects={} requested_bytes={} lifetime_objects={} lifetime_bytes={} control_objects={} control_bytes={} max_objects={} max_bytes={} max_object={} object_fit={} count_fit={} bytes_fit={} outstanding=UNKNOWN",
            requested.0,
            requested.1,
            used.0,
            used.1,
            reserved.0,
            reserved.1,
            limits.0,
            limits.1,
            limits.2,
            eligible.0,
            eligible.1,
            eligible.2
        );
    }
}
