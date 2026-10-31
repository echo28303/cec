//! Bounded, process-local ledger preparations. Private writer state is never retained.
use cec_core::{Id, block_context::BlockContext, wire::Context};
use cec_ledger::{Ledger, PreparedCheckpoint};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

pub(crate) const MAX_CANDIDATES: usize = 4;
// Nine local validators together retain at most 4.5 GiB by this accounting.
// The conservative 2 MiB/payment bound admits representative 100-payment
// preparations; larger candidates still use the fully verified cold path.
pub(crate) const MAX_BYTES: usize = 512 * 1024 * 1024;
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
pub(crate) struct CandidateCache {
    entries: VecDeque<Candidate>,
    bytes: usize,
}
impl Default for CandidateCache {
    fn default() -> Self {
        crate::callback_metrics::candidate_cache_created();
        Self {
            entries: VecDeque::new(),
            bytes: 0,
        }
    }
}
impl Drop for CandidateCache {
    fn drop(&mut self) {
        crate::callback_metrics::candidate_cache_dropped(self.entries.len(), self.bytes);
    }
}

#[cfg(test)]
fn key(context: Context, parent: Id, height: u64, entries: &[Vec<u8>]) -> Id {
    key_with_context(
        context,
        parent,
        BlockContext {
            engine_hash: None,
            height,
            time: None,
        },
        entries,
    )
}
fn key_with_context<T: AsRef<[u8]>>(
    context: Context,
    parent: Id,
    block: BlockContext,
    entries: &[T],
) -> Id {
    let mut digest = Sha256::new();
    digest.update(b"CEC-P1-CANDIDATE-v1\0");
    digest.update(context.network);
    digest.update(context.config);
    digest.update(context.profile);
    digest.update(parent);
    digest.update(block.height.to_le_bytes());
    if let Some(time) = block.time {
        digest.update(b"CEC-CONSENSUS-TIME-v1\0");
        digest.update(time.seconds.to_le_bytes());
        digest.update(time.nanos.to_le_bytes());
    }
    match block.engine_hash {
        Some(hash) => {
            digest.update([1]);
            digest.update(hash);
        }
        None => digest.update([0]),
    }
    digest.update((entries.len() as u64).to_le_bytes());
    for entry in entries {
        let entry = entry.as_ref();
        digest.update((entry.len() as u64).to_le_bytes());
        digest.update(entry);
    }
    digest.finalize().into()
}
fn candidate_charge(entry_bytes: usize, payments: usize) -> Option<usize> {
    payments
        .checked_mul(PAYMENT_DERIVED_BOUND)
        .and_then(|derived| entry_bytes.checked_add(derived))
        .and_then(|bytes| bytes.checked_add(ROOT_DERIVED_BOUND))
}

impl CandidateCache {
    fn retain_parent(&mut self, ledger: &Ledger) {
        let previous_count = self.entries.len();
        let previous_bytes = self.bytes;
        self.entries.retain(|candidate| {
            candidate.prepared.context() == ledger.context()
                && candidate.prepared.previous_hash() == ledger.state_hash()
                && ledger.height().checked_add(1) == Some(candidate.prepared.height())
        });
        self.bytes = self.entries.iter().map(|candidate| candidate.charge).sum();
        crate::callback_metrics::candidate_removed(
            previous_count - self.entries.len(),
            previous_bytes - self.bytes,
            crate::callback_metrics::CandidateRemoval::ObsoleteParent,
        );
    }
    #[cfg(test)]
    pub(crate) fn get(
        &mut self,
        ledger: &Ledger,
        height: u64,
        entries: &[Vec<u8>],
    ) -> Option<PreparedCheckpoint> {
        self.get_with_context(
            ledger,
            BlockContext {
                engine_hash: None,
                height,
                time: None,
            },
            entries,
        )
    }
    pub(crate) fn contains_with_context<T: AsRef<[u8]>>(
        &mut self,
        ledger: &Ledger,
        block: BlockContext,
        entries: &[T],
    ) -> bool {
        self.lookup(ledger, block, entries).is_some()
    }
    pub(crate) fn get_with_context<T: AsRef<[u8]>>(
        &mut self,
        ledger: &Ledger,
        block: BlockContext,
        entries: &[T],
    ) -> Option<PreparedCheckpoint> {
        self.lookup(ledger, block, entries).cloned()
    }
    fn lookup<T: AsRef<[u8]>>(
        &mut self,
        ledger: &Ledger,
        block: BlockContext,
        entries: &[T],
    ) -> Option<&PreparedCheckpoint> {
        self.retain_parent(ledger);
        let lookup = key_with_context(ledger.context(), ledger.state_hash(), block, entries);
        let prepared = self
            .entries
            .iter()
            .find(|candidate| {
                candidate.key == lookup
                    && candidate.prepared.block_context() == block
                    && candidate.prepared.entries().len() == entries.len()
                    && candidate
                        .prepared
                        .entries()
                        .iter()
                        .zip(entries)
                        .all(|(stored, requested)| stored.as_slice() == requested.as_ref())
            })
            .map(|candidate| &candidate.prepared);
        crate::callback_metrics::candidate_lookup(prepared.is_some());
        prepared
    }
    pub(crate) fn insert(&mut self, ledger: &Ledger, prepared: PreparedCheckpoint) {
        // DPoS proposal checks have no authenticated full evidence or finalized
        // economic effects. FinalizeBlock always takes the explicit native path.
        if ledger.staking().is_some() {
            return;
        }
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
                candidate_charge(
                    bytes,
                    prepared
                        .payments()
                        .len()
                        .checked_add(prepared.delta().recovery_controls().len())?,
                )
            });
        let Some(charge) = charge.filter(|n| *n <= MAX_BYTES) else {
            crate::callback_metrics::candidate_retention_refused(charge.is_none());
            return;
        };
        let lookup = key_with_context(
            ledger.context(),
            ledger.state_hash(),
            prepared.block_context(),
            prepared.entries(),
        );
        if self.entries.iter().any(|candidate| {
            candidate.key == lookup
                && candidate.prepared.block_context() == prepared.block_context()
                && candidate.prepared.entries() == prepared.entries()
        }) {
            return;
        }
        while self.entries.len() >= MAX_CANDIDATES || self.bytes > MAX_BYTES - charge {
            let Some(old) = self.entries.pop_front() else {
                return;
            };
            self.bytes -= old.charge;
            crate::callback_metrics::candidate_removed(
                1,
                old.charge,
                crate::callback_metrics::CandidateRemoval::Capacity,
            );
        }
        self.bytes += charge;
        self.entries.push_back(Candidate {
            key: lookup,
            prepared,
            charge,
        });
        crate::callback_metrics::candidate_inserted(charge);
    }
    pub(crate) fn clear(&mut self) {
        let count = self.entries.len();
        let bytes = self.bytes;
        self.entries.clear();
        self.bytes = 0;
        crate::callback_metrics::candidate_removed(
            count,
            bytes,
            crate::callback_metrics::CandidateRemoval::Clear,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finite_charge_admits_representative_blocks_and_rejects_large_retention() {
        assert!(candidate_charge(100 * 10_255, 100).unwrap() <= MAX_BYTES);
        assert!(candidate_charge(1000 * 10_255, 1000).unwrap() > MAX_BYTES);
        assert_eq!(candidate_charge(0, 0), Some(ROOT_DERIVED_BOUND));
        assert_eq!(candidate_charge(usize::MAX, 0), None);
        assert_eq!(candidate_charge(0, usize::MAX), None);
        let exact_entry_bytes = MAX_BYTES - ROOT_DERIVED_BOUND - PAYMENT_DERIVED_BOUND;
        assert_eq!(candidate_charge(exact_entry_bytes, 1), Some(MAX_BYTES));
        assert_eq!(
            candidate_charge(exact_entry_bytes + 1, 1),
            Some(MAX_BYTES + 1)
        );
    }

    #[test]
    fn candidate_keys_bind_exact_consensus_time() {
        use cec_core::block_context::ConsensusTime;
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let at = BlockContext {
            engine_hash: None,
            height: 8,
            time: Some(ConsensusTime {
                seconds: 100,
                nanos: 1,
            }),
        };
        let raw = [vec![1, 2]];
        let a = key_with_context(context, [4; 32], at, &raw);
        assert_ne!(
            a,
            key_with_context(
                context,
                [4; 32],
                BlockContext {
                    engine_hash: Some([9; 32]),
                    ..at
                },
                &raw
            )
        );
        assert_ne!(
            a,
            key_with_context(context, [4; 32], BlockContext { time: None, ..at }, &raw)
        );
        assert_ne!(
            a,
            key_with_context(
                context,
                [4; 32],
                BlockContext {
                    time: Some(ConsensusTime {
                        seconds: 100,
                        nanos: 2
                    }),
                    ..at
                },
                &raw
            )
        );
        assert_ne!(
            a,
            key_with_context(
                context,
                [4; 32],
                BlockContext {
                    time: Some(ConsensusTime {
                        seconds: 101,
                        nanos: 1
                    }),
                    ..at
                },
                &raw
            )
        );
        assert_eq!(a, key_with_context(context, [4; 32], at, &raw));
    }
    #[test]
    fn candidate_keys_bind_context_parent_height_order_and_framing() {
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let entries = vec![vec![1, 2], vec![3]];
        let a = key(context, [4; 32], 8, &entries);
        let borrowed = entries
            .iter()
            .cloned()
            .map(prost::bytes::Bytes::from)
            .collect::<Vec<_>>();
        let block = BlockContext {
            engine_hash: None,
            height: 8,
            time: None,
        };
        assert_eq!(a, key_with_context(context, [4; 32], block, &borrowed));
        assert_ne!(a, key(context, [4; 32], 8, &[vec![1, 2], vec![4]]));
        for changed in [
            Context {
                network: [9; 32],
                ..context
            },
            Context {
                config: [9; 32],
                ..context
            },
        ] {
            assert_ne!(a, key_with_context(changed, [4; 32], block, &borrowed));
        }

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
