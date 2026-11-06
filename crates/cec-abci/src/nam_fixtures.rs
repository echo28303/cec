//! Shared test-only helpers, deliberately excluding store test registrations.
#![allow(dead_code, unused_imports)]
#[path = "../../cec-store/tests/nam/fixture.rs"]
mod base;
pub(crate) use base::*;
pub(crate) mod financial_handover {
    use super::*;
    use cec_core::{certificate::Roster, handover::Capacity};
    use cec_store::VoteOutcome;
    include!("../../cec-store/tests/nam/financial_fixture.rs");
}
pub(crate) mod swaps {
    use super::*;
    use cec_ledger::native_context::{EngineAppState, NativeGenesisBinding};
    use cec_nam::swap::{self, Branch, EscrowOpening, NativeIntent};
    use sha2::{Digest, Sha256};
    include!("../../cec-store/tests/nam/swaps_fixture.rs");
}
