//! Maintained bounded DPoS claim association and Q4096 arithmetic.
//! Proof verification establishes ownership and data binding. Native economic
//! authority, live nullifier consumption and durable effects belong to the ledger.
pub mod admin;
mod claim;
pub(crate) mod gadget;
mod proof;
#[cfg(test)]
mod tests;
mod units;
pub(crate) use claim::ENTRY_OWNER_TAG;
pub use claim::{
    Action, Claim, Class, CommissionSelection, EXIT_SECONDS, Evidence, Exposure, MAX_CLAIM_BYTES,
    MAX_CLAIM_SHARES, MAX_CLAIMS, MAX_HISTORIES, MAX_METADATA_BYTES, MAX_STATEMENT_BYTES, Metadata,
    ReserveSelection, Statement, Witness, split_metadata,
};
pub use proof::{Artifacts, CheckedClaim};
pub use units::{ENCODED_LEN, Entry, MAX, Pool, Q, Shares, Units, exact_basis_split};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Encoding,
    Bounds,
    Context,
    State,
    Conflict,
    Proof,
    Artifact,
    Authorization,
}
pub type Result<T> = std::result::Result<T, Reject>;
impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DPOS_{self:?}")
    }
}
impl std::error::Error for Reject {}
