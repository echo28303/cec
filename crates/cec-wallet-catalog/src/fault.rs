//! In-process and child fault seams exist only in the unit-test binary.
use crate::{Error, Result};
use std::{cell::RefCell, path::PathBuf};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    Nonce,
    BeforeSelection,
    AfterSelection,
    AfterDurable,
    ResyncFile,
    ResyncDirectory,
    CheckpointReadback,
    ReceiptPublish,
    AdoptionGuardDurable,
    AdoptionLeaseDurable,
}
enum Effect {
    Error(Error),
    Stop(PathBuf),
}
thread_local! { static NEXT: RefCell<Option<(Point, Effect)>> = const { RefCell::new(None) }; }

pub(crate) fn fail(point: Point, error: Error) {
    NEXT.with(|v| *v.borrow_mut() = Some((point, Effect::Error(error))));
}
pub(crate) fn stop_after_durable(marker: PathBuf) {
    NEXT.with(|v| *v.borrow_mut() = Some((Point::AfterDurable, Effect::Stop(marker))));
}
pub(crate) fn stop_after_adoption_guard(marker: PathBuf) {
    NEXT.with(|v| *v.borrow_mut() = Some((Point::AdoptionGuardDurable, Effect::Stop(marker))));
}
pub(crate) fn hit(point: Point) -> Result<()> {
    let effect = NEXT.with(|v| {
        let mut next = v.borrow_mut();
        if next.as_ref().is_some_and(|(p, _)| *p == point) {
            next.take().map(|(_, e)| e)
        } else {
            None
        }
    });
    match effect {
        Some(Effect::Error(e)) => Err(e),
        Some(Effect::Stop(marker)) => {
            std::fs::write(marker, b"published-before-reply").unwrap();
            // The parent observes this exact owned child's marker, kills it, and
            // waits/reaps it. No allocation reply escapes this test-only seam.
            loop {
                std::thread::park();
            }
        }
        None => Ok(()),
    }
}
