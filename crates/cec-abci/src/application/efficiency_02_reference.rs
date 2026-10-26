// Original PrepareProposal path from 3e46846, retained only as a differential oracle.
use super::*;
impl CecApplication {
    pub(super) fn efficiency_02_reference_prepare_proposal(
        &self,
        request: RequestPrepareProposal,
    ) -> ResponsePrepareProposal {
        let _span = crate::callback_metrics::Span::new(2);
        let snapshot = self.snapshot();
        if u64::try_from(request.height).ok() != snapshot.height().checked_add(1)
            || request.max_tx_bytes < 0
        {
            require::<()>(Err("unexpected native PrepareProposal height/bound"));
        }
        let context = require(block_context(
            &snapshot,
            request.height as u64,
            request.time.as_ref(),
            None,
        ));
        crate::callback_metrics::native_prepare_limit(request.max_tx_bytes);
        let limits = snapshot.descriptor().limits();
        let crypto = self.crypto.clone();
        let mut offered = request.txs;
        if snapshot.descriptor().swaps_enabled() {
            // Reserve the finite verification window for completion-shaped
            // entries first; the common evaluator still authenticates each.
            offered.sort_by_key(|entry| !terminal_hint(entry));
        }
        offered.truncate(limits.max_checkpoint_transactions.saturating_mul(4));
        let raw = offered
            .iter()
            .map(|entry| entry.to_vec())
            .collect::<Vec<_>>();
        let checked = snapshot.validate_checkpoint_candidates_with_context(&crypto, context, &raw);
        let mut candidates = offered
            .into_iter()
            .zip(checked)
            .filter_map(|(bytes, result)| match result {
                Ok(entry) => Some((entry.entry_id(), bytes, entry)),
                Err(error) => {
                    reject_or_stop(&error);
                    None
                }
            })
            .collect::<Vec<_>>();
        candidates.sort_unstable_by(|a, b| {
            terminal_priority(a.2.swap_control())
                .cmp(&terminal_priority(b.2.swap_control()))
                .then(a.0.cmp(&b.0))
                .then(a.1.cmp(&b.1))
        });
        let mut ids = BTreeSet::new();
        let mut nullifiers = BTreeSet::new();
        let mut monetary_ids = BTreeSet::new();
        let mut work_ids = BTreeSet::new();
        let mut monetary_count = 0usize;
        let mut new_lock_count = 0usize;
        let mut ordinary_count = 0u64;
        let mut includes_recovery = false;
        let mut bytes = 0_usize;
        let mut native_bytes = 0_usize;
        let mut selected = Vec::new();
        for (id, entry, checked) in candidates {
            if selected.len() == limits.max_checkpoint_transactions {
                break;
            }
            if ids.contains(&id) {
                continue;
            }
            let Some(next_bytes) = bytes.checked_add(entry.len()) else {
                continue;
            };
            let Some(next_native) =
                native_transaction_size(entry.len()).and_then(|n| native_bytes.checked_add(n))
            else {
                continue;
            };
            if next_bytes > limits.max_checkpoint_bytes
                || next_native as u128 > request.max_tx_bytes as u128
            {
                continue;
            }
            if checked.seal_id().is_some_and(|id| work_ids.contains(&id)) {
                continue;
            }
            let scope = match checked.swap_control() {
                Some(cec_core::swap::Control::Fund { resolution }) => snapshot
                    .swap_records()
                    .get(&resolution.seal_id)
                    .map(|r| r.scope),
                _ => None,
            };
            let (deferred_scope, new_locks) = swap_selection_effects(checked.swap_control(), scope);
            if new_locks > 0 && deferred_scope.is_none() {
                continue;
            }
            if deferred_scope.is_some_and(|scope| scope.iter().any(|nf| nullifiers.contains(nf))) {
                continue;
            }
            if checked.payments().iter().any(|p| {
                p.nullifiers().iter().any(|nf| nullifiers.contains(nf))
                    || monetary_ids.contains(p.tx_id())
                    || ids.contains(p.tx_id())
            }) || monetary_ids.contains(&id)
            {
                continue;
            }
            let Some(next_monetary_count) = monetary_count.checked_add(checked.payments().len())
            else {
                continue;
            };
            let Some(next_lock_count) = new_lock_count.checked_add(new_locks) else {
                continue;
            };
            let new_ordinary_count = checked
                .payments()
                .iter()
                .filter(|p| p.kind() == cec_crypto::PaymentKind::Ordinary)
                .count() as u64;
            let Some(next_ordinary_count) = ordinary_count.checked_add(new_ordinary_count) else {
                continue;
            };
            let next_includes_recovery = includes_recovery
                || checked
                    .payments()
                    .iter()
                    .any(|p| p.kind() == cec_crypto::PaymentKind::Recovery);
            if snapshot
                .checkpoint_capacity_with_swap_locks(
                    next_monetary_count,
                    next_ordinary_count,
                    next_includes_recovery,
                    next_lock_count,
                )
                .is_err()
            {
                continue;
            }
            if let Some(scope) = deferred_scope {
                nullifiers.extend(scope);
            }
            for p in checked.payments() {
                nullifiers.extend(p.nullifiers().iter().copied());
                monetary_ids.insert(*p.tx_id());
            }
            if let Some(id) = checked.seal_id() {
                work_ids.insert(id);
            }
            monetary_count = next_monetary_count;
            new_lock_count = next_lock_count;
            ordinary_count = next_ordinary_count;
            includes_recovery = next_includes_recovery;
            ids.insert(id);
            bytes = next_bytes;
            native_bytes = next_native;
            selected.push((id, entry));
        }
        // Priority controls admission only. Consensus retains canonical ID order.
        selected.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let selected = selected
            .into_iter()
            .map(|(_, entry)| entry)
            .collect::<Vec<_>>();
        let raw = selected
            .iter()
            .map(|entry| entry.to_vec())
            .collect::<Vec<_>>();
        // Verify the full selected batch, including arithmetic/root semantics.
        let prepared = require(snapshot.prepare_with_context(&crypto, context, &raw));
        require(
            self.candidates
                .lock()
                .map_err(|_| "candidate cache lock poisoned"),
        )
        .insert(&snapshot, prepared);
        ResponsePrepareProposal { txs: selected }
    }
}
