//! Bounded, process-local ledger preparations. Private writer state is never retained.
use cec_core::{Id, wire::Context};
use cec_ledger::{Ledger, PreparedCheckpoint};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

const MAX_CANDIDATES: usize = 4;
const MAX_BYTES: usize = 128 * 1024 * 1024;
// im15.1 ordered nodes contain up to64 key/value slots and65 children.
// Id/Id and Id/(u64,u32) nodes fit8KiB. Even the deliberately loose
// 64-level binary-height bound charges3 changed map keys per payment.
// The remaining512KiB covers vector path/tail copies, two32-level tree
// paths, verified token buffers and metadata. At most4 current-parent
// candidate snapshots retain history; obsolete parents are removed.
const PAYMENT_DERIVED_BOUND: usize = 2 * 1024 * 1024;
// Root history has at mostu64::MAX entries: im's64-way vector has at
// most12 levels. Root membership has <=2^32 distinct tree roots. Charge
// a conservative32-level binary-height bound for membership plus the vector
// path and retained metadata, including zero-payment checkpoints.
const ROOT_DERIVED_BOUND: usize = 512 * 1024;
struct Candidate {
    key: Id,
    prepared: PreparedCheckpoint,
    charge: usize,
}
#[derive(Default)]
pub(crate) struct CandidateCache {
    entries: VecDeque<Candidate>,
    bytes: usize,
}

fn key(context: Context, parent: Id, height: u64, entries: &[Vec<u8>]) -> Id {
    let mut digest = Sha256::new();
    digest.update(b"CEC-P1-CANDIDATE-v1\0");
    digest.update(context.network);
    digest.update(context.config);
    digest.update(context.profile);
    digest.update(parent);
    digest.update(height.to_le_bytes());
    digest.update((entries.len() as u64).to_le_bytes());
    for entry in entries {
        digest.update((entry.len() as u64).to_le_bytes());
        digest.update(entry);
    }
    digest.finalize().into()
}
impl CandidateCache {
    fn retain_parent(&mut self, ledger: &Ledger) {
        self.entries.retain(|candidate| {
            candidate.prepared.context() == ledger.context()
                && candidate.prepared.previous_hash() == ledger.state_hash()
                && ledger.height().checked_add(1) == Some(candidate.prepared.height())
        });
        self.bytes = self.entries.iter().map(|candidate| candidate.charge).sum();
    }
    pub(crate) fn get(
        &mut self,
        ledger: &Ledger,
        height: u64,
        entries: &[Vec<u8>],
    ) -> Option<PreparedCheckpoint> {
        self.retain_parent(ledger);
        let lookup = key(ledger.context(), ledger.state_hash(), height, entries);
        self.entries
            .iter()
            .find(|candidate| {
                candidate.key == lookup
                    && candidate.prepared.height() == height
                    && candidate.prepared.entries() == entries
            })
            .map(|candidate| candidate.prepared.clone())
    }
    pub(crate) fn insert(&mut self, ledger: &Ledger, prepared: PreparedCheckpoint) {
        self.retain_parent(ledger);
        if prepared.context() != ledger.context()
            || prepared.previous_hash() != ledger.state_hash()
            || ledger.height().checked_add(1) != Some(prepared.height())
        {
            return;
        }
        // Exact entry payload and structural upper bounds for derived nodes;
        // at most four retained ledger snapshots, all tied to the current parent.
        let charge = prepared
            .entries()
            .iter()
            .try_fold(0usize, |sum, e| sum.checked_add(e.len()))
            .and_then(|bytes| {
                bytes.checked_add(
                    prepared
                        .payments()
                        .len()
                        .checked_mul(PAYMENT_DERIVED_BOUND)?,
                )
            })
            .and_then(|bytes| bytes.checked_add(ROOT_DERIVED_BOUND));
        let Some(charge) = charge.filter(|n| *n <= MAX_BYTES) else {
            return;
        };
        let lookup = key(
            ledger.context(),
            ledger.state_hash(),
            prepared.height(),
            prepared.entries(),
        );
        if self.entries.iter().any(|candidate| {
            candidate.key == lookup && candidate.prepared.entries() == prepared.entries()
        }) {
            return;
        }
        while self.entries.len() >= MAX_CANDIDATES || self.bytes > MAX_BYTES - charge {
            let Some(old) = self.entries.pop_front() else {
                return;
            };
            self.bytes -= old.charge;
        }
        self.bytes += charge;
        self.entries.push_back(Candidate {
            key: lookup,
            prepared,
            charge,
        });
    }
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn candidate_keys_bind_context_parent_height_order_and_framing() {
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let entries = vec![vec![1, 2], vec![3]];
        let a = key(context, [4; 32], 8, &entries);
        assert_ne!(a, key(context, [5; 32], 8, &entries));
        assert_ne!(a, key(context, [4; 32], 9, &entries));
        assert_ne!(a, key(context, [4; 32], 8, &[vec![1], vec![2, 3]]));
        assert_ne!(a, key(context, [4; 32], 8, &[vec![3], vec![1, 2]]));
        assert_ne!(
            a,
            key(
                Context {
                    profile: [9; 32],
                    ..context
                },
                [4; 32],
                8,
                &entries
            )
        );
    }
}
