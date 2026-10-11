//! Native deferred escrow: no generic payment effect can release these outputs.
use crate::state_view::{CheckedEntry, Evaluator, Overlay, StateView};
use crate::*;
use cec_core::recovery_v2::{Disposition, Resolve};
use cec_core::swap::Control as SwapControl;
use cec_crypto::swap::{SwapBranch, VerifiedSwapLock};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SwapStatus {
    Sealed = 1,
    Active = 2,
    OrdinarySelected = 3,
    Guarded = 4,
    Claimed = 5,
    Refunded = 6,
}
#[derive(Clone)]
pub struct SwapRecord {
    pub seal_id: Id,
    pub lock_id: Id,
    pub lock: Vec<u8>,
    pub scope: [Id; 2],
    pub first_height: u64,
    pub status: SwapStatus,
    pub selected: Vec<Id>,
    pub resolution_height: Option<u64>,
    pub resolution_index: Option<u32>,
    pub first_position: Option<u64>,
}
impl SwapRecord {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = b"CEC-SWAP-RECORD-v1\0".to_vec();
        out.extend(self.seal_id);
        out.extend(self.lock_id);
        for nf in self.scope {
            out.extend(nf);
        }
        out.extend(self.first_height.to_le_bytes());
        out.push(self.status as u8);
        out.extend(self.resolution_height.unwrap_or(0).to_le_bytes());
        out.extend(self.resolution_index.unwrap_or(u32::MAX).to_le_bytes());
        out.extend(self.first_position.unwrap_or(u64::MAX).to_le_bytes());
        out.push(self.selected.len() as u8);
        for id in &self.selected {
            out.extend(id);
        }
        put_bytes(&mut out, &self.lock)?;
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, cec_crypto::swap::SWAP_LOCK_BYTES + 512)?;
        if r.take(b"CEC-SWAP-RECORD-v1\0".len())? != b"CEC-SWAP-RECORD-v1\0" {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let seal_id = r.fixed()?;
        let lock_id = r.fixed()?;
        let scope = [r.fixed()?, r.fixed()?];
        let first_height = r.u64()?;
        let status = match r.u8()? {
            1 => SwapStatus::Sealed,
            2 => SwapStatus::Active,
            3 => SwapStatus::OrdinarySelected,
            4 => SwapStatus::Guarded,
            5 => SwapStatus::Claimed,
            6 => SwapStatus::Refunded,
            _ => return Err(LedgerError::PublicStateCorrupt),
        };
        let height = r.u64()?;
        let resolution_index = r.u32()?;
        let pos = r.u64()?;
        let count = r.u8()?;
        if count > 2 {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let mut selected = Vec::new();
        for _ in 0..count {
            selected.push(r.fixed()?);
        }
        let lock = r.bytes(cec_crypto::swap::SWAP_LOCK_BYTES)?.to_vec();
        r.finish()?;
        let record = Self {
            seal_id,
            lock_id,
            scope,
            first_height,
            status,
            selected,
            lock,
            resolution_height: if height == 0 { None } else { Some(height) },
            resolution_index: if resolution_index == u32::MAX {
                None
            } else {
                Some(resolution_index)
            },
            first_position: if pos == u64::MAX { None } else { Some(pos) },
        };
        if scope[0] >= scope[1]
            || first_height == 0
            || record.lock.len() != cec_crypto::swap::SWAP_LOCK_BYTES
            || record.selected.windows(2).any(|p| p[0] >= p[1])
            || record.resolution_height.is_some_and(|h| h < first_height)
            || match status {
                SwapStatus::Sealed | SwapStatus::Guarded => !record.selected.is_empty(),
                SwapStatus::OrdinarySelected => record.selected.is_empty(),
                _ => record.selected != vec![lock_id],
            }
            || record.encode()? != raw
            || if matches!(status, SwapStatus::Claimed | SwapStatus::Refunded) {
                record.resolution_height.is_none()
                    || record.resolution_index.is_none()
                    || record.first_position.is_none()
            } else {
                record.resolution_height.is_some()
                    || record.resolution_index.is_some()
                    || record.first_position.is_some()
            }
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        Ok(record)
    }
    pub fn reserved_leaves(&self) -> u64 {
        if self.status == SwapStatus::Active {
            2
        } else {
            0
        }
    }
    pub fn digest(&self) -> Result<Id> {
        let mut h = Sha256::new();
        h.update(b"CEC-SWAP-RECORD-v1\0");
        h.update(self.seal_id);
        h.update(self.lock_id);
        h.update(Sha256::digest(&self.lock));
        for nf in self.scope {
            h.update(nf);
        }
        h.update(self.first_height.to_le_bytes());
        h.update([self.status as u8]);
        h.update(self.resolution_height.unwrap_or(0).to_le_bytes());
        h.update(self.resolution_index.unwrap_or(u32::MAX).to_le_bytes());
        h.update(self.first_position.unwrap_or(u64::MAX).to_le_bytes());
        h.update((self.selected.len() as u32).to_le_bytes());
        for id in &self.selected {
            h.update(id);
        }
        Ok(h.finalize().into())
    }
}
impl Ledger {
    pub fn swap_records(&self) -> &OrdMap<Id, SwapRecord> {
        &self.state.swaps
    }
    pub fn swap_record(&self, id: &Id) -> Option<&SwapRecord> {
        self.state
            .swaps
            .get(id)
            .or_else(|| self.state.swaps.values().find(|r| r.lock_id == *id))
    }
    pub fn committed_swap_releases(&self) -> impl Iterator<Item = &SwapRecord> {
        self.state
            .swaps
            .values()
            .filter(|r| matches!(r.status, SwapStatus::Claimed | SwapStatus::Refunded))
    }
    pub fn reserved_swap_leaves(&self) -> u64 {
        self.state
            .swaps
            .values()
            .map(SwapRecord::reserved_leaves)
            .sum()
    }
    pub fn validate_checkpoint_entry_with_context(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        raw: &[u8],
    ) -> Result<ValidatedEntry> {
        let mut view = state_view::MemoryView { ledger: self };
        let checked = Evaluator::new(&mut view, self.descriptor(), self.context())
            .with_block_context(block)
            .validate_checkpoint_entry(crypto, raw)?;
        Ok(ValidatedEntry::from_checked(checked))
    }
    pub fn validate_swap_report(
        &self,
        crypto: &NativeCrypto,
        seal_id: &Id,
        report: &cec_core::recovery_v2::Report,
        candidates: &[cec_core::recovery_v2::Candidate],
    ) -> Result<()> {
        let mut view = state_view::MemoryView { ledger: self };
        let mut evaluator = Evaluator::new(&mut view, self.descriptor(), self.context());
        let record = evaluator
            .view
            .swap(seal_id)?
            .ok_or(cec_core::Error::InvalidState)?;
        if record.seal_id != *seal_id {
            return Err(cec_core::Error::InvalidState.into());
        }
        if record.status != SwapStatus::Sealed {
            return Err(LedgerError::Spent);
        }
        report.verify(&self.context(), self.descriptor().roster())?;
        if report.seal_id != record.seal_id
            || report.seal_height != record.first_height
            || report.scope != record.scope
            || report.candidates.len() != candidates.len()
        {
            return Err(cec_core::Error::InvalidCertificate.into());
        }
        evaluator.verify_swap_record(crypto, &record)?;
        let seal = state_view::SealData {
            seal_id: record.seal_id,
            payment: vec![],
            recovery_id: record.lock_id,
            scope: record.scope,
            first_height: record.first_height,
            resolve_applied: false,
            disposition: None,
            selected: vec![],
        };
        for (id, candidate) in report.candidates.iter().zip(candidates) {
            if *id != candidate.id {
                return Err(cec_core::Error::InvalidCertificate.into());
            }
            evaluator.verify_candidate(crypto, &seal, candidate)?;
        }
        Ok(())
    }
    pub fn build_swap_funding(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        seal_id: Id,
        reports: Vec<cec_core::recovery_v2::Report>,
        candidates: Vec<cec_core::recovery_v2::Candidate>,
    ) -> Result<SwapControl> {
        let mut view = state_view::MemoryView { ledger: self };
        let mut evaluator =
            Evaluator::new(&mut view, self.descriptor(), self.context()).with_block_context(block);
        let record = evaluator
            .view
            .swap(&seal_id)?
            .ok_or(cec_core::Error::InvalidState)?;
        if record.seal_id != seal_id {
            return Err(cec_core::Error::InvalidState.into());
        }
        let (disposition, payments) =
            evaluator.select_swap_funding(crypto, &record, &candidates)?;
        let selected = if disposition == Disposition::RecoverySelected {
            vec![record.lock_id]
        } else {
            payments.iter().map(|p| *p.tx_id()).collect()
        };
        let control = SwapControl::Fund {
            resolution: Resolve {
                context: self.context(),
                seal_id,
                reports,
                candidates,
                selected,
                disposition,
            },
        };
        evaluator.validate_checkpoint_entry(crypto, &control.encode_entry()?)?;
        Ok(control)
    }
}
struct SwapRoots {
    roots: Vec<Id>,
}
impl cec_crypto::RootMembership for SwapRoots {
    fn contains_root(&self, root: &Id) -> bool {
        self.roots.contains(root)
    }
}
impl<'a, V: StateView> Evaluator<'a, V> {
    pub(crate) fn verify_swap(
        &mut self,
        crypto: &NativeCrypto,
        bytes: &[u8],
    ) -> Result<VerifiedSwapLock> {
        let context = self.payment_context();
        let genesis = self.view.genesis_hash();
        let hints = cec_crypto::swap::unverified_swap_anchor_hints(bytes, &context, &genesis)?;
        let mut roots = Vec::new();
        for root in hints {
            if self.view.accepted_root(&root)? {
                roots.push(root);
            }
        }
        Ok(crypto.verify_swap_lock(bytes, &context, &genesis, &SwapRoots { roots })?)
    }
    fn verify_swap_record(
        &mut self,
        crypto: &NativeCrypto,
        record: &SwapRecord,
    ) -> Result<VerifiedSwapLock> {
        let lock = self.verify_swap(crypto, &record.lock)?;
        if *lock.lock_id() != record.lock_id
            || *lock.nullifiers() != record.scope
            || (SwapControl::Seal {
                lock: record.lock.clone(),
            })
            .id()?
                != record.seal_id
        {
            return Err(cec_core::Error::InvalidState.into());
        }
        Ok(lock)
    }
    fn time(&self) -> Result<ConsensusTime> {
        self.block_context
            .time
            .ok_or(cec_core::Error::InvalidState)?
            .validate()
            .map_err(Into::into)
    }
    fn activation_time(&self, lock: &VerifiedSwapLock) -> Result<()> {
        let time = self.time()?;
        let terms = lock.terms();
        if terms.expiry_unix_seconds > cec_core::block_context::MAX_CONSENSUS_SECONDS
            || self.descriptor.swap_fee_policy_id() != Some(terms.fee_policy_id)
            || !time.at_or_before_second(terms.activation_cutoff_unix_seconds)
            || !time.at_or_before_second(
                terms
                    .expiry_unix_seconds
                    .checked_sub(terms.minimum_remaining_seconds)
                    .ok_or(LedgerError::Arithmetic)?,
            )
        {
            return Err(cec_core::Error::InvalidState.into());
        }
        Ok(())
    }
    pub(crate) fn select_swap_funding(
        &mut self,
        crypto: &NativeCrypto,
        record: &SwapRecord,
        candidates: &[cec_core::recovery_v2::Candidate],
    ) -> Result<(Disposition, Vec<VerifiedPayment>)> {
        let lock = self.verify_swap_record(crypto, record)?;
        let seal = state_view::SealData {
            seal_id: record.seal_id,
            payment: vec![],
            recovery_id: record.lock_id,
            scope: record.scope,
            first_height: record.first_height,
            resolve_applied: false,
            disposition: None,
            selected: vec![],
        };
        let mut payments = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for candidate in candidates {
            let payment = self.verify_candidate(crypto, &seal, candidate)?;
            if self.unspent(&payment)? {
                for nf in payment.nullifiers() {
                    if !seen.insert(*nf) {
                        return Err(LedgerError::Spent);
                    }
                }
                payments.push(payment);
            }
        }
        if !payments.is_empty() {
            return Ok((Disposition::OrdinarySelected, payments));
        }
        let mut all_unspent = true;
        let mut winning = true;
        for nf in &record.scope {
            all_unspent &= self.view.spend(nf)?.is_none();
            winning &= self.view.sealed_by(nf)? == Some(record.seal_id);
        }
        if all_unspent && winning {
            if self.activation_time(&lock).is_ok() {
                Ok((Disposition::RecoverySelected, vec![]))
            } else {
                Ok((Disposition::Superseded, vec![]))
            }
        } else {
            Ok((Disposition::Superseded, vec![]))
        }
    }
    pub(crate) fn validate_swap(
        &mut self,
        crypto: &NativeCrypto,
        control: SwapControl,
    ) -> Result<CheckedEntry> {
        if !self.descriptor.swaps_enabled() {
            return Err(cec_core::Error::InvalidState.into());
        }
        self.time()?;
        let id = control.id()?;
        if self.view.control_position(&id)?.is_some() {
            return Err(LedgerError::Spent);
        }
        let mut checked = CheckedEntry {
            id,
            payments: vec![],
            control: None,
            seal_payment: None,
            swap_control: Some(control.clone()),
            swap_verified: None,
            swap_work_id: None,
        };
        match &control {
            SwapControl::Seal { lock } => {
                if self.view.swap(&id)?.is_some() {
                    return Err(LedgerError::Spent);
                }
                let verified = self.verify_swap(crypto, lock)?;
                if self.view.swap(verified.lock_id())?.is_some() {
                    return Err(LedgerError::Spent);
                }
                self.activation_time(&verified)?;
                for nf in verified.nullifiers() {
                    if self.view.spend(nf)?.is_some() {
                        return Err(LedgerError::Spent);
                    }
                }
                checked.swap_work_id = Some(id);
                checked.swap_verified = Some(verified);
            }
            SwapControl::Fund { resolution: r } => {
                let record = self
                    .view
                    .swap(&r.seal_id)?
                    .ok_or(cec_core::Error::InvalidState)?;
                if record.seal_id != r.seal_id {
                    return Err(cec_core::Error::InvalidState.into());
                }
                if record.status != SwapStatus::Sealed {
                    return Err(LedgerError::Spent);
                }
                for report in &r.reports {
                    if report.seal_height != record.first_height || report.scope != record.scope {
                        return Err(cec_core::Error::InvalidCertificate.into());
                    }
                }
                let (disposition, payments) =
                    self.select_swap_funding(crypto, &record, &r.candidates)?;
                let selected = if disposition == Disposition::RecoverySelected {
                    vec![record.lock_id]
                } else {
                    payments.iter().map(|p| *p.tx_id()).collect()
                };
                if r.disposition != disposition || r.selected != selected {
                    return Err(cec_core::Error::InvalidCertificate.into());
                }
                checked.payments = payments;
                checked.swap_work_id = Some(record.seal_id);
            }
            SwapControl::Claim { lock_id, .. } | SwapControl::Refund { lock_id } => {
                let record = self
                    .view
                    .swap(lock_id)?
                    .ok_or(cec_core::Error::InvalidState)?;
                if record.lock_id != *lock_id {
                    return Err(cec_core::Error::InvalidState.into());
                }
                if record.status != SwapStatus::Active {
                    return Err(LedgerError::Spent);
                }
                let lock = self.verify_swap_record(crypto, &record)?;
                for nf in &record.scope {
                    if self.view.spend(nf)? != Some(record.lock_id) {
                        return Err(cec_core::Error::InvalidState.into());
                    }
                }
                match &control {
                    SwapControl::Claim { secret, .. } => {
                        if !self.time()?.before_second(lock.terms().expiry_unix_seconds)
                            || cec_crypto::swap::secret_hash(secret) != lock.terms().secret_hash
                        {
                            return Err(cec_core::Error::InvalidAuthorization.into());
                        }
                    }
                    _ => {
                        if self.time()?.before_second(lock.terms().expiry_unix_seconds) {
                            return Err(cec_core::Error::InvalidState.into());
                        }
                    }
                }
                checked.swap_verified = Some(lock);
                checked.swap_work_id = Some(record.seal_id);
            }
        }
        Ok(checked)
    }
    pub(crate) fn fold_swap(
        &mut self,
        next: &mut Overlay,
        checked: &CheckedEntry,
        height: u64,
        index: u32,
    ) -> Result<()> {
        let Some(control) = &checked.swap_control else {
            return Ok(());
        };
        let work_id = checked.swap_work_id.ok_or(cec_core::Error::InvalidState)?;
        if next.swaps.contains_key(&work_id) {
            return Err(LedgerError::Spent);
        }
        match control {
            SwapControl::Seal { lock } => {
                let verified = checked
                    .swap_verified
                    .as_ref()
                    .ok_or(cec_core::Error::InvalidState)?;
                if work_id != checked.id
                    || self.view.swap(&checked.id)?.is_some()
                    || self.view.swap(verified.lock_id())?.is_some()
                    || next
                        .swaps
                        .values()
                        .any(|r| r.lock_id == *verified.lock_id())
                {
                    return Err(LedgerError::Spent);
                }
                for nf in verified.nullifiers() {
                    if !next.sealed.contains_key(nf) && self.view.sealed_by(nf)?.is_none() {
                        next.sealed.insert(*nf, checked.id);
                    }
                }
                next.swaps.insert(
                    checked.id,
                    SwapRecord {
                        seal_id: checked.id,
                        lock_id: *verified.lock_id(),
                        lock: lock.clone(),
                        scope: *verified.nullifiers(),
                        first_height: height,
                        status: SwapStatus::Sealed,
                        selected: vec![],
                        resolution_height: None,
                        resolution_index: None,
                        first_position: None,
                    },
                );
            }
            SwapControl::Fund { resolution: r } => {
                let mut record = self
                    .view
                    .swap(&r.seal_id)?
                    .ok_or(cec_core::Error::InvalidState)?;
                if record.seal_id != r.seal_id || record.seal_id != work_id {
                    return Err(cec_core::Error::InvalidState.into());
                }
                if record.status != SwapStatus::Sealed {
                    return Err(LedgerError::Spent);
                }
                record.selected = r.selected.clone();
                record.status = match r.disposition {
                    Disposition::RecoverySelected => SwapStatus::Active,
                    Disposition::OrdinarySelected => SwapStatus::OrdinarySelected,
                    _ => SwapStatus::Guarded,
                };
                if record.status == SwapStatus::Active {
                    for nf in record.scope {
                        if next.spends.insert(nf, record.lock_id).is_some() {
                            return Err(LedgerError::Spent);
                        }
                    }
                    next.burned = next
                        .burned
                        .checked_add(u128::from(self.descriptor.fee()))
                        .ok_or(LedgerError::Arithmetic)?;
                }
                next.swaps.insert(r.seal_id, record);
            }
            SwapControl::Claim { lock_id, .. } | SwapControl::Refund { lock_id } => {
                let mut record = self
                    .view
                    .swap(lock_id)?
                    .ok_or(cec_core::Error::InvalidState)?;
                if record.lock_id != *lock_id || record.seal_id != work_id {
                    return Err(cec_core::Error::InvalidState.into());
                }
                if record.status != SwapStatus::Active {
                    return Err(LedgerError::Spent);
                }
                let lock = checked
                    .swap_verified
                    .as_ref()
                    .ok_or(cec_core::Error::InvalidState)?;
                let branch = if matches!(control, SwapControl::Claim { .. }) {
                    SwapBranch::Claim
                } else {
                    SwapBranch::Refund
                };
                record.first_position =
                    Some(self.view.summary().tree_size + next.commitments.len() as u64);
                record.resolution_height = Some(height);
                record.resolution_index = Some(index);
                next.commitments.extend(lock.commitments(branch));
                record.status = if branch == SwapBranch::Claim {
                    SwapStatus::Claimed
                } else {
                    SwapStatus::Refunded
                };
                next.swaps.insert(record.seal_id, record);
            }
        };
        next.controls.insert(checked.id, (height, index));
        Ok(())
    }
}
pub(crate) fn swap_digest<V: StateView>(view: &mut V, effects: &Overlay) -> Result<Id> {
    let mut count = 0u64;
    view.visit_swaps(&mut |r| {
        if !effects.swaps.contains_key(&r.seal_id) {
            count = count.checked_add(1).ok_or(LedgerError::Arithmetic)?;
        }
        Ok(())
    })?;
    count = count
        .checked_add(effects.swaps.len() as u64)
        .ok_or(LedgerError::Arithmetic)?;
    let mut h = Sha256::new();
    h.update(b"CEC-SWAP-STATE-v1\0");
    h.update(count.to_le_bytes());
    let mut pending = effects.swaps.iter().peekable();
    let mut previous = None;
    view.visit_swaps(&mut |r| {
        if previous.is_some_and(|id| id >= r.seal_id) {
            return Err(LedgerError::PublicStateCorrupt);
        }
        previous = Some(r.seal_id);
        while pending.peek().is_some_and(|(id, _)| **id < r.seal_id) {
            let (_, record) = pending.next().ok_or(LedgerError::Arithmetic)?;
            h.update(record.digest()?);
        }
        if pending.peek().is_some_and(|(id, _)| **id == r.seal_id) {
            let (_, record) = pending.next().ok_or(LedgerError::Arithmetic)?;
            h.update(record.digest()?);
        } else {
            h.update(r.digest()?);
        }
        Ok(())
    })?;
    for (_, record) in pending {
        h.update(record.digest()?);
    }
    Ok(h.finalize().into())
}
