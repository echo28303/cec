//! Semantic wallet outcomes. None is an authority token: transitions require
//! independently authenticated protocol evidence and durable local continuity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationStatus {
    Pending,
    Resolving,
    FinalNotYetSpendable,
    Checkpointed,
    Conflicted,
    Recovered,
    Guarded,
    Unknown,
}
