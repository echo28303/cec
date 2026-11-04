//! Fault injection exists only in the test target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Point {
    BeforePrepare,
    AfterPrepare,
    AfterDatabase,
    AfterCommit,
    BeforeSign,
    AfterSign,
    BeforeReturn,
    BeforeCheckpointReturn,
}
#[derive(Clone, Copy, Debug)]
pub(crate) enum Action {
    Exit,
    Error,
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fault {
    pub point: Point,
    pub action: Action,
    pub occurrence: usize,
    pub seen: usize,
}
