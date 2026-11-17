use super::*;
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceStatus {
    Complete,
    Unresolved,
}
/// Decoded authenticated native evidence. `validator=None` preserves unclassifiable evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceAssessment {
    pub deadline_seconds: u64,
    pub deadline_nanos: u32,
    pub timely: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedEvidence {
    pub identity: Id,
    pub validator: Option<Id>,
    pub offense_height: u64,
    pub offense_seconds: u64,
    pub offense_nanos: u32,
    pub finalized_height: u64,
    pub finalized_seconds: u64,
    pub finalized_nanos: u32,
    pub kind: u32,
}
/// Economic dimension is authenticated in the immutable result identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitDimension {
    Shares,
    Reserve { result: Id },
}
#[derive(Clone, PartialEq, Eq)]
pub struct ExitResult {
    pub request: Id,
    pub statement: Id,
    pub effective_height: u64,
    pub effective_seconds: u64,
    pub effective_nanos: u32,
    pub block: Id,
    pub dimension: ExitDimension,
    /// Zero for the asset-valued Reserve dimension.
    pub quote_backing: Units,
    pub quote_supply: Shares,
    pub requested_units: Shares,
    pub metadata: Metadata,
    pub liability_deadline: u64,
}
impl ExitResult {
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(
            b"CEC/DPoS/immutable-exit/v2",
            &[
                &match self.dimension {
                    ExitDimension::Shares => vec![0],
                    ExitDimension::Reserve { result } => [vec![1], result.to_vec()].concat(),
                },
                &self.request,
                &self.statement,
                &self.effective_height.to_le_bytes(),
                &self.effective_seconds.to_le_bytes(),
                &self.effective_nanos.to_le_bytes(),
                &self.block,
                &self.quote_backing.encode(),
                &self.quote_supply.encode(),
                &self.requested_units.encode(),
                &self.metadata.encode()?,
                &self.liability_deadline.to_le_bytes(),
            ],
        ))
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(super) enum RequestMode {
    Fixed,
    Move(redelegation::MoveRecord),
    Target(TargetSelection),
    Reserve { result: Id },
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Request {
    pub mode: RequestMode,
    pub statement: Id,
    pub pending: Metadata,
    pub requested_height: u64,
    pub requested_seconds: u64,
    pub effective_height: Option<u64>,
    pub result: Option<ExitResult>,
    pub realized: bool,
}
impl Request {
    pub(super) fn finished(&self) -> bool {
        self.result.is_some() || matches!(&self.mode, RequestMode::Move(m) if m.result.is_some())
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Scheduled {
    pub emitted_height: u64,
    pub powers: Vec<Power>,
    pub requests: Vec<Id>,
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct BlockRecord {
    pub seconds: u64,
    pub nanos: u32,
    pub block: Id,
    pub evidence_hash: Id,
    pub reward_atoms: u64,
    pub fee_atoms: u64,
    pub authority: Id,
    pub allocations: BTreeMap<Id, PoolAccrual>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolAccrual {
    pub allocation_atoms: u64,
    pub quote_backing: Units,
    pub quote_supply: Units,
    pub reserve_before: Units,
    pub commission: Units,
    pub minted: Units,
    pub cost: Units,
    pub rate_carry: u32,
}
/// Read-only funded accounting from an actual finalized block, in stable pool order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockFunding {
    pub reward_atoms: u64,
    pub fee_atoms: u64,
    pub authority: Id,
    pub allocations: BTreeMap<Id, PoolAccrual>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEffects {
    /// Native update emitted at H, interpreted by the pinned engine at H+2.
    pub validator_update: Option<Vec<Power>>,
    pub effective: Vec<Power>,
    pub exits: Vec<Id>,
    pub reward_atoms: u64,
    pub fee_atoms: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalHaltReason {
    NoEligibleValidators,
}
impl TerminalHaltReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoEligibleValidators => "HALTED_NO_ELIGIBLE_VALIDATORS",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalHalt {
    pub height: u64,
    pub block: Id,
    pub reason: TerminalHaltReason,
}
impl State {
    /// Derived from the authenticated terminal tag and the existing final block
    /// record. This is committed authority only after the containing ledger's
    /// guarded activation; a prepared clone is completion fencing only.
    pub fn terminal_halt(&self) -> Option<TerminalHalt> {
        self.halted_no_eligible.then(|| TerminalHalt {
            height: self.height,
            block: self.blocks[&self.height].block,
            reason: TerminalHaltReason::NoEligibleValidators,
        })
    }
    pub(super) fn security_transition_at(&self, height: u64) -> bool {
        self.config.pr01_h()
            && self
                .serious_events
                .values()
                .any(|event| event.finalized_height == height)
    }
    pub fn committed_native_context(&self, height: u64) -> Result<crate::BlockContext> {
        if self.in_progress.is_some() && height == self.height {
            return Err(Reject::Context);
        }
        let b = self.history_record(height)?.ok_or(Reject::Context)?;
        Ok(crate::BlockContext {
            height,
            engine_hash: Some(b.block),
            time: Some(crate::ConsensusTime {
                seconds: i64::try_from(b.seconds).map_err(|_| Reject::Bounds)?,
                nanos: b.nanos,
            }),
        })
    }
    pub fn funding_record(&self, height: u64) -> Result<BlockFunding> {
        if self.in_progress.is_some() && height == self.height {
            return Err(Reject::Context);
        }
        let block = self.history_record(height)?.ok_or(Reject::Context)?;
        Ok(BlockFunding {
            reward_atoms: block.reward_atoms,
            fee_atoms: block.fee_atoms,
            authority: block.authority,
            allocations: block.allocations.clone(),
        })
    }
    pub fn funded_subsidy_atoms(&self) -> u128 {
        if self.config.retained_history() {
            return self.retained_funded_subsidy;
        }
        self.blocks
            .values()
            .map(|b| u128::from(b.reward_atoms))
            .sum()
    }
    pub fn funded_fee_atoms(&self) -> u128 {
        if self.config.retained_history() {
            return self.retained_funded_fees;
        }
        self.blocks.values().map(|b| u128::from(b.fee_atoms)).sum()
    }
    pub fn finalized_native_input(&self, height: u64) -> Result<crate::NativeBlockInput> {
        let block = self.history_record(height)?.ok_or(Reject::Context)?;
        Ok(crate::NativeBlockInput {
            current: native_powers(self.authority_at(height)?),
            next: native_powers(self.authority_at(height.checked_add(1).ok_or(Reject::Bounds)?)?),
            evidence_hash: block.evidence_hash,
            evidence: self.checked_observed_evidence_at(height)?,
        })
    }
    pub fn current(&self) -> Vec<Power> {
        self.current.clone()
    }
    pub fn next(&self) -> Vec<Power> {
        self.authority_at(self.height + 1)
            .expect("validated bounded height")
    }
    /// Retained native rosters, plus already emitted immutable updates. After a
    /// terminal halt, future snapshots are frozen metadata only; they grant no
    /// execution or signing authority beyond the terminal block.
    pub fn authority_snapshot(&self, height: u64) -> Result<AuthoritySnapshot> {
        // A proposal can fold ownership at a prospective height without a
        // native record. Only actual retained records extend authority history.
        let retained_height = self
            .blocks
            .last_key_value()
            .map(|(h, _)| *h)
            .unwrap_or(self.config.initial_height - 1);
        if height < self.config.initial_height
            || height > retained_height.checked_add(2).ok_or(Reject::Bounds)?
        {
            return Err(Reject::Context);
        }
        let selected = if self.config.retained_history() {
            let archived = self
                .retained_authority
                .as_ref()
                .ok_or(Reject::State)?
                .floor(height)?;
            let resident = self
                .history
                .range(..=height)
                .next_back()
                .map(|(h, p)| (*h, p.clone()));
            let scheduled = (height > retained_height)
                .then(|| {
                    self.schedules
                        .range(..=height)
                        .next_back()
                        .map(|(h, s)| (*h, s.powers.clone()))
                })
                .flatten();
            let mut selected: Option<(u64, Vec<Power>)> = None;
            for candidate in [archived, resident, scheduled].into_iter().flatten() {
                if let Some((effective, powers)) = &selected {
                    if *effective == candidate.0 && *powers != candidate.1 {
                        return Err(Reject::State);
                    }
                    if *effective >= candidate.0 {
                        continue;
                    }
                }
                selected = Some(candidate);
            }
            selected
        } else if height > retained_height {
            self.schedules
                .range(..=height)
                .next_back()
                .map(|(h, s)| (*h, s.powers.clone()))
                .or_else(|| {
                    self.history
                        .range(..=height)
                        .next_back()
                        .map(|(h, p)| (*h, p.clone()))
                })
        } else {
            self.history
                .range(..=height)
                .next_back()
                .map(|(h, p)| (*h, p.clone()))
        };
        let (effective_height, powers) = selected.ok_or(Reject::State)?;
        registry::validate(&powers)?;
        let mut bytes = Vec::new();
        for p in &powers {
            bytes.extend(p.pool);
            bytes.extend(p.consensus);
            bytes.extend(p.power.to_le_bytes());
        }
        let identity = digest(
            b"CEC/DPoS/immutable-authority-snapshot/v2",
            &[&self.binding, &effective_height.to_le_bytes(), &bytes],
        );
        Ok(AuthoritySnapshot {
            effective_height,
            identity,
            powers,
        })
    }
    pub fn authority_at(&self, height: u64) -> Result<Vec<Power>> {
        Ok(self.authority_snapshot(height)?.powers)
    }
    /// Retain only a small resident projection. Every evicted authority row is
    /// already published under the exact selected immutable archive root.
    fn retain_authority_projection(&mut self) -> Result<()> {
        if !self.config.retained_history() {
            return Ok(());
        }
        let archive = self.retained_authority.as_ref().ok_or(Reject::State)?;
        for (height, powers) in &self.history {
            if archive.floor(*height)? != Some((*height, powers.clone())) {
                return Err(Reject::State);
            }
        }
        while self.history.len() > 2 {
            self.history.pop_first();
        }
        Ok(())
    }
    pub fn historical(&self, height: u64) -> Result<Vec<Power>> {
        if !self.history_record(height)?.is_some() {
            return Err(Reject::Context);
        }
        self.authority_at(height)
    }
    pub(super) fn is_snapshot(&self, height: u64) -> bool {
        height >= self.config.initial_height
            && (height - self.config.initial_height + 1) % self.config.epoch_blocks() == 0
    }
    pub fn result_checked(&self, id: Id) -> Result<Option<ExitResult>> {
        Ok(self.request_record(id)?.and_then(|r| r.result))
    }
    pub fn result(&self, request: Id) -> Option<&ExitResult> {
        assert!(!self.config.retained_frontier(), "use checked exit result");
        self.requests.get(&request)?.result.as_ref()
    }
    pub fn evidence_status(&self) -> EvidenceStatus {
        if self.config.pr01_h() {
            return if self.evidence.iter().all(|observed| {
                self.evidence_verdicts.iter().any(|record| {
                    record.finalized_height == observed.finalized_height
                        && record.verdict.identity == observed.identity
                })
            }) {
                EvidenceStatus::Complete
            } else {
                EvidenceStatus::Unresolved
            };
        }
        // There is no supported
        // unrelated evidence class or penalty allocator; retain every observation
        // as an unresolved hold instead of guessing that an unknown key is safe.
        if self.evidence.is_empty() {
            EvidenceStatus::Complete
        } else {
            EvidenceStatus::Unresolved
        }
    }
    pub fn evidence_assessment(&self, e: &ObservedEvidence) -> Result<EvidenceAssessment> {
        let deadline_seconds = e
            .offense_seconds
            .checked_add(self.config.evidence_seconds)
            .ok_or(Reject::Bounds)?;
        Ok(EvidenceAssessment {
            deadline_seconds,
            deadline_nanos: e.offense_nanos,
            timely: (e.finalized_seconds, e.finalized_nanos) <= (deadline_seconds, e.offense_nanos),
        })
    }
    /// V2 exposes the current inclusion batch here. Exact older batches use
    /// checked_observed_evidence_at so callers never mistake residency for history.
    pub fn observed_evidence(&self) -> &[ObservedEvidence] {
        &self.evidence
    }
    /// Fold selected SHARE ownership for proposal checking only. There is no
    /// native block, timestamp, evidence, authority activation or reward here.
    /// The existing incomplete-phase marker makes durable encoding refuse this
    /// clone; the evaluator also keeps native_authenticated=false, so ledger
    /// activation and native-candidate reuse remain closed.
    pub(crate) fn begin_commission_proposal(&mut self, height: u64) -> Result<()> {
        if self.halted_no_eligible
            || !(self.config.native_commission_shares()
                || self.config.local_profile == commission_core_profile()
                || self.config.local_profile == financial_handover_core_profile()
                || self.config.reserve_capture())
            || self.history_record(height)?.is_some()
            || self.history_count()? >= self.max_native_height()
        {
            return Err(Reject::Authorization);
        }
        if self.in_progress.is_some() {
            // Continue the same ordered hypothetical fold, retaining its live
            // cursor, consumption, claim anchor and terminal-capacity checks.
            return if self.height == height {
                Ok(())
            } else {
                Err(Reject::Context)
            };
        }
        if height != self.height.checked_add(1).ok_or(Reject::Bounds)? {
            return Err(Reject::Context);
        }
        let mut next = self.clone();
        if next.config.retained_history() {
            next.monetary
                .as_mut()
                .ok_or(Reject::State)?
                .begin_retained_candidate();
        }
        next.height = height;
        next.in_progress = Some(BlockEffects {
            validator_update: None,
            effective: next.current.clone(),
            exits: vec![],
            reward_atoms: 0,
            fee_atoms: 0,
        });
        let mut monetary = next.monetary.clone();
        // Pure hypothetical economic DATA, never an authenticated block token.
        // The incomplete-phase marker keeps this fold outside durable state.
        let proposal_block = digest(
            b"CEC/DPoS/hypothetical-economic-fold/v1",
            &[&next.binding, &height.to_le_bytes()],
        );
        let entry_ids = next
            .entries
            .iter()
            .filter(|(_, r)| r.effective_height == Some(height) && r.result.is_none())
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in entry_ids {
            let pending = next.entries[&id].pending.clone();
            let q = entry::apply_entry(&mut next.pools, &pending, monetary.as_mut())?;
            if let Some(book) = monetary.as_mut() {
                let result = entry::make_result(
                    id,
                    &next.entries[&id],
                    height,
                    next.seconds,
                    next.nanos,
                    proposal_block,
                    Some(q.clone()),
                );
                next.economic_activate_entry(book, &result)?;
                let mut accounts = next.pools.clone();
                next.economic_sync(book, &mut accounts)?;
                next.pools = accounts;
            }
            next.transient_entry_units
                .insert(id, (pending.pool, pending.role, q.units));
        }
        // Reuse the same beginning-of-block arithmetic for a hypothetical E,
        // without timestamps, accepted result bytes, or durable authority.
        if let Some(scheduled) = next.schedules.remove(&height) {
            for id in scheduled.requests {
                let r = next.requests.get(&id).ok_or(Reject::State)?.clone();
                if r.finished() || r.effective_height != Some(height) {
                    return Err(Reject::State);
                }
                if let RequestMode::Move(m) = &r.mode {
                    if let Some(book) = monetary.as_mut() {
                        let (_, _, result) = next.economic_move(
                            book,
                            id,
                            &r,
                            height,
                            next.seconds,
                            next.nanos,
                            proposal_block,
                        )?;
                        if let Some(quote) = result.quote {
                            next.transient_move_flows
                                .insert(id, (r.pending.pool, m.destination, quote.cost));
                        }
                        let mut accounts = next.pools.clone();
                        next.economic_sync(book, &mut accounts)?;
                        next.pools = accounts;
                    } else {
                        let q =
                            redelegation::apply_move(&mut next.pools, &r.pending, m.destination)?;
                        next.transient_move_flows
                            .insert(id, (r.pending.pool, m.destination, q.cost));
                    }
                    continue;
                }
                if let Some(book) = monetary.as_mut() {
                    next.economic_exit(
                        book,
                        id,
                        &r,
                        next.account(r.pending.pool)?.pool,
                        height,
                        next.seconds,
                        next.nanos,
                        proposal_block,
                    )?;
                    let mut accounts = next.pools.clone();
                    next.economic_sync(book, &mut accounts)?;
                    next.pools = accounts;
                    continue;
                }
                let p = next.account_mut(r.pending.pool)?;
                let (pool, assets) = p.pool.exit(r.pending.units)?;
                p.pool = pool;
                p.debit_role(r.pending.role, r.pending.units)?;
                p.held = p.held.checked_add(assets)?;
            }
            next.current = scheduled.powers.clone();
            if next.config.retained_history() {
                next.retained_authority
                    .as_mut()
                    .ok_or(Reject::State)?
                    .put(height, &scheduled.powers)?;
            }
            next.history.insert(height, scheduled.powers);
            next.in_progress.as_mut().ok_or(Reject::State)?.effective = next.current.clone();
        }
        next.monetary = monetary;
        next.retain_authority_projection()?;
        next.validate()?;
        *self = next;
        Ok(())
    }
    /// ONLY the common ledger's authenticated finalized/replay path calls this.
    /// Ingest the complete native evidence set before E and any owner closure.
    /// The common ledger keeps this prepared clone private until finish and activation.
    #[cfg(test)]
    pub(crate) fn begin_finalized(
        &mut self,
        height: u64,
        seconds: u64,
        nanos: u32,
        block: Id,
        evidence_hash: Id,
        evidence: &[ObservedEvidence],
    ) -> Result<BlockEffects> {
        self.begin_finalized_checked(height, seconds, nanos, block, evidence_hash, evidence, None)
    }
    pub(crate) fn begin_finalized_checked(
        &mut self,
        height: u64,
        seconds: u64,
        nanos: u32,
        block: Id,
        evidence_hash: Id,
        evidence: &[ObservedEvidence],
        checked: Option<&crate::evidence_verifier::CheckedEvidenceBatch>,
    ) -> Result<BlockEffects> {
        if self.halted_no_eligible {
            return Err(Reject::Authorization);
        }
        if checked.is_some_and(|batch| {
            !batch.matches_block(height, seconds, nanos, block, evidence_hash, evidence)
        }) {
            return Err(Reject::Context);
        }
        if (self.config.pr01_h() && !evidence.is_empty() && checked.is_none())
            || (!self.config.pr01_h() && checked.is_some())
        {
            return Err(Reject::Authorization);
        }
        if (self.config.reward_only() && !evidence.is_empty())
            || self.in_progress.is_some()
            || height != self.height.checked_add(1).ok_or(Reject::Bounds)?
            || nanos >= 1_000_000_000
            || (seconds, nanos) < (self.seconds, self.nanos)
            || block == [0; 32]
            || evidence_hash == [0; 32]
            || self.history_count()? >= self.max_native_height()
        {
            return Err(Reject::Context);
        }
        let mut next = self.clone();
        if next.config.retained_history() {
            next.monetary
                .as_mut()
                .ok_or(Reject::State)?
                .begin_retained_candidate();
        }
        next.archive_current_evidence()?;
        for e in evidence {
            if e.identity == [0; 32]
                || e.finalized_height != height
                || e.finalized_seconds != seconds
                || e.finalized_nanos != nanos
                || e.offense_nanos >= 1_000_000_000
                || (e.offense_seconds, e.offense_nanos) > (seconds, nanos)
                || e.offense_height < next.config.initial_height
                || e.offense_height > height
                || e.offense_seconds > seconds
                || next.evidence.iter().any(|old| {
                    old.identity == e.identity
                        && (!next.config.pr01_h() || old.finalized_height == height)
                })
                || next.evidence.len() >= MAX_CLAIMS
            {
                return Err(Reject::Context);
            }
            next.evidence_assessment(e)?;
            next.evidence.push(e.clone());
        }
        next.height = height;
        next.seconds = seconds;
        next.nanos = nanos;
        next.blocks.insert(
            height,
            BlockRecord {
                seconds,
                nanos,
                block,
                evidence_hash,
                reward_atoms: 0,
                fee_atoms: 0,
                authority: [0; 32],
                allocations: BTreeMap::new(),
            },
        );
        next.settle_entries(height, seconds, nanos, block)?;
        let mut exits = Vec::new();
        if let Some(scheduled) = next.schedules.remove(&height) {
            for id in scheduled.requests {
                let r = next.requests.get(&id).ok_or(Reject::State)?;
                if r.finished() || r.effective_height != Some(height) {
                    return Err(Reject::State);
                }
                next.settle_request(id)?;
                if let RequestMode::Move(movement) =
                    &mut next.requests.get_mut(&id).ok_or(Reject::State)?.mode
                {
                    movement.result.as_mut().ok_or(Reject::State)?.vector =
                        redelegation::vector_digest(&scheduled.powers);
                }
                exits.push(id);
            }
            next.current = scheduled.powers.clone();
            if next.config.retained_history() {
                next.retained_authority
                    .as_mut()
                    .ok_or(Reject::State)?
                    .put(height, &scheduled.powers)?;
            }
            next.history.insert(height, scheduled.powers);
        }
        // S07-M01's monetary population is the canonical beginning-of-height
        // state, including scheduled activations. Offender attribution at this
        // height must also use that now-effective authority. Owner operations
        // and the height's rewards have not run.
        if let Some(checked) = checked {
            next.ingest_checked_evidence(height, block, evidence, checked.records())?;
            let events = next
                .serious_events
                .values()
                .filter(|event| event.finalized_height == height)
                .cloned()
                .collect::<Vec<_>>();
            if !events.is_empty() {
                let cuts = events
                    .iter()
                    .map(|event| (event.validator, event.attribution_height))
                    .collect();
                let (_, snapshots) = next.reconstruct_monetary(&cuts)?;
                next.update_economic(|state, book| {
                    state.economic_assess(book, &events, &snapshots, &state.current)
                })?;
            }
        }
        let effects = BlockEffects {
            validator_update: None,
            effective: next.current.clone(),
            exits,
            reward_atoms: 0,
            fee_atoms: 0,
        };
        next.in_progress = Some(effects.clone());
        // Completion debt is enforced after owner operations, not before the
        // exact-fit continuation has a chance to discharge its reserved step.
        next.retain_authority_projection()?;
        next.archive_completed_operations()?;
        next.validate()?;
        next.inherit_checked_reward_history(self)?;
        *self = next;
        Ok(effects)
    }
    pub(super) fn settle_request(&mut self, id: Id) -> Result<()> {
        let r = self.requests.get(&id).ok_or(Reject::State)?.clone();
        if r.finished() || r.effective_height.is_some_and(|h| h != self.height) {
            return Err(Reject::State);
        }
        if matches!(r.mode, RequestMode::Move(_)) {
            return self.settle_move(id);
        }
        let quote = self.account(r.pending.pool)?.pool;
        let (pool, assets, result) = if self.config.pr01_h() {
            let mut book = self.monetary.clone().ok_or(Reject::State)?;
            let result = self.economic_exit(
                &mut book,
                id,
                &r,
                quote,
                self.height,
                self.seconds,
                self.nanos,
                self.history_record(self.height)?
                    .ok_or(Reject::State)?
                    .block,
            )?;
            self.monetary = Some(book);
            result
        } else {
            exit_result(
                id,
                &r,
                quote,
                self.height,
                self.seconds,
                self.nanos,
                self.history_record(self.height)?
                    .ok_or(Reject::State)?
                    .block,
                self.config,
                None,
            )?
        };
        if !matches!(r.mode, RequestMode::Reserve { .. }) {
            let p = self.account_mut(r.pending.pool)?;
            p.pool = pool;
            p.debit_role(r.pending.role, r.pending.units)?;
            p.held = p.held.checked_add(assets)?;
        }
        let r = self.requests.get_mut(&id).ok_or(Reject::State)?;
        r.effective_height = Some(self.height);
        r.result = Some(result);
        Ok(())
    }
    /// Complete the prepared block using only common-ledger funded amounts.
    pub(crate) fn finish_finalized(
        &mut self,
        reward_atoms: u64,
        fee_atoms: u64,
    ) -> Result<BlockEffects> {
        if self.config.reward_only() && fee_atoms != 0 {
            return Err(Reject::Authorization);
        }
        let mut next = self.clone();
        let mut begun = next.in_progress.take().ok_or(Reject::Context)?;
        let height = next.height;
        // R01/30C.1: an inactive pool with no emitted future backing commitment
        // starts unbonding at this request's finalized checkpoint, before rewards.
        let immediate = next
            .requests
            .iter()
            .filter(|(_, r)| {
                r.pending.units != Units::ZERO
                    && !r.finished()
                    && r.effective_height.is_none()
                    && !matches!(r.mode, RequestMode::Move(_))
                    && (matches!(r.mode, RequestMode::Reserve { .. })
                        || (!next.current.iter().any(|p| p.pool == r.pending.pool)
                            && !next
                                .schedules
                                .values()
                                .any(|s| s.powers.iter().any(|p| p.pool == r.pending.pool))))
            })
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in immediate {
            next.settle_request(id)?;
            begun.exits.push(id);
        }
        let gross = reward_atoms.checked_add(fee_atoms).ok_or(Reject::Bounds)?;
        let allocations = registry::allocate(gross, &next.current)?;
        let authority = next.authority_snapshot(height)?.identity;
        let mut records = BTreeMap::new();
        let mut monetary = next.monetary.clone();
        for (id, atoms) in allocations {
            let rate = next.commission_rate(id)?;
            let p = next.account(id)?;
            let accrual = if let Some(book) = monetary.as_mut() {
                next.economic_accrue(
                    book,
                    id,
                    height,
                    next.history_record(height)?.ok_or(Reject::State)?.block,
                    p.commission.reserve,
                    Units::from_atoms(atoms)?,
                    rate,
                    p.commission.rate_carry,
                )?
            } else if atoms == 0 {
                rewards::Accrual {
                    pool: p.pool,
                    commission: Units::ZERO,
                    minted: Units::ZERO,
                    cost: Units::ZERO,
                    reserve: p.commission.reserve,
                    rate_carry: p.commission.rate_carry,
                }
            } else {
                rewards::accrue(
                    p.pool,
                    p.commission.reserve,
                    Units::from_atoms(atoms)?,
                    rate,
                    p.commission.rate_carry,
                )?
            };
            records.insert(
                id,
                PoolAccrual {
                    allocation_atoms: atoms,
                    quote_backing: p.pool.backing,
                    quote_supply: p.pool.supply,
                    reserve_before: p.commission.reserve,
                    commission: accrual.commission,
                    minted: accrual.minted,
                    cost: accrual.cost,
                    rate_carry: accrual.rate_carry,
                },
            );
            let p = next.account_mut(id)?;
            p.pool = accrual.pool;
            p.operator = p.operator.checked_add(accrual.minted)?;
            p.commission.minted = p.commission.minted.checked_add(accrual.minted)?;
            p.commission.reserve = accrual.reserve;
            p.commission.rate_carry = accrual.rate_carry;
            p.funded_rewards = p
                .funded_rewards
                .checked_add(u128::from(Units::from_atoms(atoms)?.get()))
                .ok_or(Reject::Bounds)?;
            if let Some(book) = monetary.as_ref() {
                let mut accounts = next.pools.clone();
                next.economic_sync(book, &mut accounts)?;
                next.pools = accounts;
            }
        }
        if let Some(book) = monetary {
            let mut accounts = next.pools.clone();
            next.economic_sync(&book, &mut accounts)?;
            next.pools = accounts;
            next.monetary = Some(book);
        }
        if next.config.retained_history() {
            next.retained_funded_subsidy = next
                .retained_funded_subsidy
                .checked_add(u128::from(reward_atoms))
                .ok_or(Reject::Bounds)?;
            next.retained_funded_fees = next
                .retained_funded_fees
                .checked_add(u128::from(fee_atoms))
                .ok_or(Reject::Bounds)?;
        }
        let record = next.blocks.get_mut(&height).ok_or(Reject::State)?;
        record.reward_atoms = reward_atoms;
        record.fee_atoms = fee_atoms;
        record.authority = authority;
        record.allocations = records;
        let mut validator_update = None;
        if next.is_snapshot(height) {
            let effective = height.checked_add(2).ok_or(Reject::Bounds)?;
            let ids = next
                .requests
                .iter()
                .filter(|(_, r)| {
                    r.pending.units != Units::ZERO && !r.finished() && r.effective_height.is_none()
                })
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            let entry_ids = next
                .entries
                .iter()
                .filter(|(_, r)| r.effective_height.is_none())
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            if next.config.pr01_h() {
                let candidate =
                    pr01::candidate(&next, &next.pools, &next.current, &entry_ids, &ids, height)?;
                if candidate.powers.is_empty() {
                    next.halted_no_eligible = true;
                } else {
                    next.pools = candidate.accounts;
                    next.monetary = Some(candidate.monetary);
                    for (id, result) in candidate.results {
                        let request = next.requests.get_mut(&id).ok_or(Reject::State)?;
                        request.effective_height = Some(result.effective_height);
                        let RequestMode::Move(movement) = &mut request.mode else {
                            return Err(Reject::State);
                        };
                        movement.result = Some(result);
                    }
                    for id in &candidate.entries.refused {
                        let entry_block = next.history_record(height)?.ok_or(Reject::State)?.block;
                        let request = next.entries.get_mut(id).ok_or(Reject::State)?;
                        request.effective_height = Some(height);
                        request.result = Some(entry::make_result(
                            *id,
                            request,
                            height,
                            next.seconds,
                            next.nanos,
                            entry_block,
                            None,
                        ));
                        let result = next.entries[id]
                            .result
                            .as_ref()
                            .ok_or(Reject::State)?
                            .clone();
                        next.update_economic(|state, book| {
                            state.economic_activate_entry(book, &result)
                        })?;
                    }
                    for id in &candidate.entries.scheduled {
                        next.entries
                            .get_mut(id)
                            .ok_or(Reject::State)?
                            .effective_height = Some(effective);
                    }
                    for id in &candidate.scheduled {
                        next.requests
                            .get_mut(id)
                            .ok_or(Reject::State)?
                            .effective_height = Some(effective);
                    }
                    let powers = candidate.powers;
                    if next
                        .schedules
                        .insert(
                            effective,
                            Scheduled {
                                emitted_height: height,
                                powers: powers.clone(),
                                requests: candidate.scheduled,
                            },
                        )
                        .is_some()
                    {
                        return Err(Reject::Conflict);
                    }
                    validator_update = Some(powers);
                }
            } else {
                let entries =
                    entry::projection(&next, &next.pools, &next.current, &entry_ids, &ids, height)?;
                let mut projected = Cow::Borrowed(&next);
                if entries.monetary.is_some() {
                    let projected = projected.to_mut();
                    projected.monetary = entries.monetary.clone();
                    projected.pools = entries.accounts.clone();
                }
                let projection = redelegation::projection(
                    &projected,
                    &entries.accounts,
                    &next.current,
                    &ids,
                    height,
                )?;
                if projection.powers.is_empty() {
                    // No future block exists. Retain every earlier emitted promise
                    // and every still-pending operation exactly as it stands at H;
                    // do not invent H+2 results, refunds or an empty activation.
                    next.halted_no_eligible = true;
                } else {
                    for id in &entries.refused {
                        let entry_block = next.history_record(height)?.ok_or(Reject::State)?.block;
                        let r = next.entries.get_mut(id).ok_or(Reject::State)?;
                        r.effective_height = Some(height);
                        r.result = Some(entry::make_result(
                            *id,
                            r,
                            height,
                            next.seconds,
                            next.nanos,
                            entry_block,
                            None,
                        ));
                        if next.config.pr01_h() {
                            let result = next.entries[id]
                                .result
                                .as_ref()
                                .ok_or(Reject::State)?
                                .clone();
                            next.update_economic(|state, book| {
                                state.economic_activate_entry(book, &result)
                            })?;
                        }
                    }
                    for id in &entries.scheduled {
                        next.entries
                            .get_mut(id)
                            .ok_or(Reject::State)?
                            .effective_height = Some(effective);
                    }
                    let powers = projection.powers;
                    for id in &projection.no_moves {
                        let r = &next.requests[id];
                        let result = redelegation::make_result(
                            *id,
                            r,
                            height,
                            next.seconds,
                            next.nanos,
                            next.history_record(height)?.ok_or(Reject::State)?.block,
                            None,
                            next.config,
                            next.binding,
                        )?;
                        let r = next.requests.get_mut(id).ok_or(Reject::State)?;
                        r.effective_height = Some(height);
                        let RequestMode::Move(m) = &mut r.mode else {
                            return Err(Reject::State);
                        };
                        m.result = Some(result);
                        if next.config.pr01_h() {
                            next.update_economic(|_, book| book.release_branches(2))?;
                        }
                    }
                    for id in &projection.scheduled {
                        let r = next.requests.get_mut(id).ok_or(Reject::State)?;
                        r.effective_height = Some(effective);
                    }
                    let ids = projection.scheduled;
                    if next
                        .schedules
                        .insert(
                            effective,
                            Scheduled {
                                emitted_height: height,
                                powers: powers.clone(),
                                requests: ids,
                            },
                        )
                        .is_some()
                    {
                        return Err(Reject::Conflict);
                    }
                    validator_update = Some(powers);
                }
            }
        } else if next.emergency_removal_accepted_at(height)
            || next
                .serious_events
                .values()
                .any(|event| event.finalized_height == height)
        {
            // A correction preserves all previously emitted promises. Starting
            // from the latest pending vector also preserves H-1's H+1 stake
            // effects; security/admin exclusions do not reprice that promise.
            let mut powers = next
                .schedules
                .values()
                .next_back()
                .map_or_else(|| next.current.clone(), |schedule| schedule.powers.clone());
            next.exclude_tombstones(&mut powers, height)?;
            if powers.is_empty() {
                next.halted_no_eligible = true;
            } else {
                registry::validate(&powers)?;
                if next
                    .schedules
                    .insert(
                        height.checked_add(2).ok_or(Reject::Bounds)?,
                        Scheduled {
                            emitted_height: height,
                            powers: powers.clone(),
                            requests: Vec::new(),
                        },
                    )
                    .is_some()
                {
                    return Err(Reject::Conflict);
                }
                validator_update = Some(powers);
            }
        }
        if let Some(receipt) = &next.retirement {
            let h = next.routine_snapshot_including(receipt.accepted_height)?;
            let emitted = next.history.contains_key(&(h + 2))
                || next
                    .schedules
                    .get(&(h + 2))
                    .is_some_and(|s| s.emitted_height == h);
            let receipt = next.retirement.as_mut().ok_or(Reject::State)?;
            if emitted && receipt.emitted_height.is_none() {
                receipt.emitted_height = Some(h);
            }
            if emitted && height >= h + 2 && receipt.effective_height.is_none() {
                receipt.effective_height = Some(h + 2);
            }
        }
        next.observe_rotation()?;
        next.observe_emergency_removal()?;
        next.observe_remove_after_rotation()?;
        next.retain_authority_projection()?;
        next.validate()?;
        let effects = BlockEffects {
            validator_update,
            effective: next.current.clone(),
            exits: begun.exits,
            reward_atoms,
            fee_atoms,
        };
        if next.config.retained_history() {
            let previous_history_scope = next.history_append_scope()?;
            let record = next.blocks.get(&height).ok_or(Reject::State)?.clone();
            let indexed = record
                .allocations
                .values()
                .filter(|a| a.minted != Units::ZERO)
                .count();
            next.monetary
                .as_mut()
                .ok_or(Reject::State)?
                .charge_retained_history_index(
                    retained_work::MINT_INDEX_ROW.checked_mul(indexed as u64)?,
                )?;
            next.retained_blocks
                .as_mut()
                .ok_or(Reject::State)?
                .put(height, &record)?;
            next.advance_checked_history_append(previous_history_scope)?;
            next.blocks.retain(|h, _| *h == height);
        }
        next.inherit_checked_reward_history(self)?;
        *self = next;
        Ok(effects)
    }
    pub fn closure_metadata(&self, input: &Metadata) -> Result<Metadata> {
        if self.config.pr01_h() {
            return self.economic_closure_at(input, self.height, self.seconds, false);
        }
        self.closure_metadata_at(
            input,
            self.height,
            self.seconds,
            self.evidence_status() == EvidenceStatus::Complete,
        )
    }
    /// Audit an already included settlement against its retained canonical block.
    /// This does not grant current settlement or future redemption authority.
    /// The caller separately establishes the claim's actual inclusion and lineage.
    pub fn historical_closure_metadata(&self, input: &Metadata, height: u64) -> Result<Metadata> {
        if self.in_progress.is_some() && height == self.height {
            return Err(Reject::Context);
        }
        let block = self.history_record(height)?.ok_or(Reject::Context)?;
        if self.config.pr01_h() {
            return self.economic_closure_at(input, height, block.seconds, true);
        }
        self.closure_metadata_at(
            input,
            height,
            block.seconds,
            !self.evidence.iter().any(|e| e.finalized_height <= height),
        )
    }
    fn closure_metadata_at(
        &self,
        input: &Metadata,
        height: u64,
        seconds: u64,
        no_observed_evidence: bool,
    ) -> Result<Metadata> {
        if input.class != Class::Exit
            || !self.pools.contains_key(&input.pool)
            || (input.role == Role::SelfBond && !self.config.operator_share_exits())
        {
            return Err(Reject::Authorization);
        }
        // The maintained no-penalty case must already have zero liabilities.
        // In particular, settlement never clears unsupported nonzero debt.
        self.check_cohort(input)?;
        let (effective_height, liability_deadline) = if let Some(pair) = self.move_closure(input)? {
            pair
        } else {
            let result = self
                .requests
                .values()
                .filter(|r| r.realized)
                .filter_map(|r| r.result.as_ref())
                .find(|r| r.metadata == *input)
                .ok_or(Reject::Context)?;
            (result.effective_height, result.liability_deadline)
        };
        self.check_move_clearance(input, height, seconds, no_observed_evidence)?;
        // Every block from initialized height to the present was ingested contiguously.
        // All liable offenses ended before E; the E-based deadline is conservative.
        if height < effective_height
            || u128::from(seconds) < input.maturity_seconds
            || seconds <= liability_deadline
            || !no_observed_evidence
        {
            return Err(Reject::Authorization);
        }
        let mut output = input.clone();
        output.class = Class::Resolved;
        output.encode()?;
        Ok(output)
    }
}

/// Native wire order is consensus-key order, distinct from stable pool allocation order.
pub(crate) fn native_powers(powers: Vec<Power>) -> Vec<crate::NativePower> {
    let mut result = powers
        .into_iter()
        .map(|p| crate::NativePower {
            consensus: p.consensus,
            power: p.power,
        })
        .collect::<Vec<_>>();
    result.sort_by_key(|p| p.consensus);
    result
}

/// One canonical exit construction shared by effective and inactive finality phases.
pub(super) fn exit_result(
    id: Id,
    r: &Request,
    quote: Pool,
    height: u64,
    seconds: u64,
    nanos: u32,
    block: Id,
    config: Config,
    owned: Option<Units>,
) -> Result<(Pool, Units, ExitResult)> {
    let (pool, assets, dimension, quote_backing, quote_supply) = match r.mode {
        RequestMode::Reserve { result } => (
            quote,
            r.pending.units.units()?,
            ExitDimension::Reserve { result },
            Units::ZERO,
            Shares::ZERO,
        ),
        _ => {
            let (pool, assets) = if let Some(assets) = owned {
                (quote, assets)
            } else {
                quote.exit(r.pending.units.units()?)?
            };
            (
                pool,
                assets,
                ExitDimension::Shares,
                owned.unwrap_or(quote.backing),
                if owned.is_some() {
                    r.pending.units
                } else {
                    quote.supply.into()
                },
            )
        }
    };
    let mut metadata = r.pending.clone();
    metadata.class = Class::Exit;
    metadata.reservation = [0; 32];
    if config.pr01_h() {
        // Authenticated existing request identity disambiguates equal-value
        // same-origin exits; its earlier lineage remains in request.pending.
        metadata.target_lineage = id;
    }
    metadata.units = assets.into();
    metadata.effective_height = height;
    metadata.maturity_seconds = u128::from(
        seconds
            .checked_add(config.unbonding_seconds)
            .and_then(|v| v.checked_add(u64::from(nanos > 0)))
            .ok_or(Reject::Bounds)?,
    );
    metadata.encode()?;
    let result = ExitResult {
        request: id,
        statement: r.statement,
        effective_height: height,
        effective_seconds: seconds,
        effective_nanos: nanos,
        block,
        dimension,
        quote_backing,
        quote_supply,
        requested_units: r.pending.units,
        metadata,
        liability_deadline: seconds
            .checked_add(config.evidence_seconds)
            .ok_or(Reject::Bounds)?,
    };
    Ok((pool, assets, result))
}
