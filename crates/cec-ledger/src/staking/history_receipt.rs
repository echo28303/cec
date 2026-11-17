//! Scheduled exact historical reads. Receipts are local checked work, never
//! serialized authority. Every use binds the exact immutable source again.
use super::*;
use cec_nam::dpos::{Action, Statement};

pub const HISTORY_WORK_ROWS: usize = retained_history::PREFIX_STEP_ROWS;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PrefixQuery {
    Credit {
        pool: Id,
        kind: u8,
        from: u64,
        through: u64,
        units: u128,
        after_reward: bool,
        predecessor: u64,
    },
    Reserve {
        pool: Id,
        predecessor: u64,
        through: u64,
        prior: Id,
    },
}
#[derive(Clone, Default)]
struct HistoryFacts {
    scope: Option<Id>,
    minted: BTreeMap<(Id, u64), Shares>,
    prefixes: BTreeMap<PrefixQuery, Id>,
    registrations: BTreeMap<(u64, Id), (u64, crate::history_work::Registration)>,
}
#[derive(Default)]
pub(super) struct CheckedHistoryCache {
    facts: std::sync::Mutex<HistoryFacts>,
    pub(super) required: bool,
}
impl Clone for CheckedHistoryCache {
    fn clone(&self) -> Self {
        Self {
            facts: std::sync::Mutex::new(
                self.facts
                    .lock()
                    .map(|facts| facts.clone())
                    .unwrap_or_default(),
            ),
            required: self.required,
        }
    }
}
// Operational scheduling state has no economic/codec identity.
impl PartialEq for CheckedHistoryCache {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for CheckedHistoryCache {}

/// Only `HistoricalPreparation::finish` constructs this receipt. It cannot be
/// decoded, imported from a client, or used to replace genesis/native validation.
#[derive(Clone)]
pub struct CheckedHistoricalRead {
    scope: Id,
    minted: BTreeMap<(Id, u64), Shares>,
    prefixes: BTreeMap<PrefixQuery, Id>,
}

enum Phase<'a> {
    Minted {
        rows: retained_blocks::HistoryRecords<'a>,
        expected: u64,
        total: Shares,
        predecessor_total: Shares,
    },
    Prefix(retained_history::PrefixCursor<'a>),
    Tail {
        cursor: retained_history::PrefixCursor<'a>,
        at: u64,
    },
    Done,
}
enum Selection<'a> {
    Credit {
        pool: Id,
        kind: CommissionKind,
        through: u64,
        after_reward: bool,
        predecessor: u64,
    },
    Reserve {
        prior: super::reserve::ReservePrior<'a>,
    },
}
/// A borrowed frozen state prevents the source changing while work is pending.
/// One step visits at most 64 historical rows. Total exact query work still
/// grows with history; callers schedule successive steps outside a block lock.
pub struct HistoricalPreparation<'a> {
    state: &'a State,
    scope: Id,
    selection: Selection<'a>,
    phase: Phase<'a>,
    minted: BTreeMap<(Id, u64), Shares>,
    query: Option<PrefixQuery>,
    identity: Option<Id>,
}
impl HistoricalPreparation<'_> {
    pub fn step(&mut self, budget: usize) -> Result<bool> {
        if budget == 0 || budget > HISTORY_WORK_ROWS {
            return Err(Reject::Bounds);
        }
        if !matches!(self.phase, Phase::Done | Phase::Prefix(_)) {
            crate::history_work::checkpoint()?;
        }
        match &mut self.phase {
            Phase::Done => return Ok(true),
            Phase::Tail { cursor, at } => {
                let Selection::Reserve { prior, .. } = &mut self.selection else {
                    return Err(Reject::State);
                };
                if *at == prior.len {
                    // Check exhaustion in its OWN bounded poll, not as a 65th
                    // source visit after a full 64-row tail step.
                    if let Some(extra) = prior.rows.next() {
                        extra?;
                        return Err(Reject::State);
                    }
                    let Phase::Tail { cursor, .. } =
                        std::mem::replace(&mut self.phase, Phase::Done)
                    else {
                        return Err(Reject::State);
                    };
                    self.identity = Some(cursor.finish()?);
                    return Ok(true);
                }
                for _ in 0..budget {
                    if *at == prior.len {
                        break;
                    }
                    let (generation, identity) = prior.rows.next().ok_or(Reject::Context)??;
                    if generation != *at {
                        return Err(Reject::State);
                    }
                    cursor.tail(&generation.to_le_bytes())?;
                    cursor.tail(&identity)?;
                    *at = at.checked_add(1).ok_or(Reject::Bounds)?;
                }
                return Ok(false);
            }
            Phase::Minted {
                rows,
                expected,
                total,
                predecessor_total,
            } => {
                let Selection::Credit {
                    pool,
                    kind,
                    through,
                    after_reward,
                    predecessor,
                } = self.selection
                else {
                    return Err(Reject::State);
                };
                for _ in 0..budget {
                    let Some(row) = rows.next() else {
                        if *expected != through.checked_add(1).ok_or(Reject::Bounds)? {
                            return Err(Reject::Context);
                        }
                        self.minted.insert((pool, predecessor), *predecessor_total);
                        self.minted.insert((pool, through), *total);
                        let p = self.state.account(pool)?;
                        if *predecessor_total != p.commission.claimed_units {
                            return Err(Reject::State);
                        }
                        let units = total.checked_sub(p.commission.claimed_units)?;
                        if units == Shares::ZERO {
                            return Err(Reject::Authorization);
                        }
                        let from = predecessor.checked_add(1).ok_or(Reject::Bounds)?;
                        self.query = Some(PrefixQuery::Credit {
                            pool,
                            kind: kind_tag(kind),
                            from,
                            through,
                            units: units.get(),
                            after_reward,
                            predecessor: 0,
                        });
                        self.phase = Phase::Prefix(self.state.credit_prefix_cursor(
                            pool,
                            kind,
                            from,
                            through,
                            units,
                            after_reward,
                            0,
                        ));
                        return Ok(false);
                    };
                    let (height, record) = row?;
                    if height != *expected {
                        return Err(Reject::Context);
                    }
                    *expected = expected.checked_add(1).ok_or(Reject::Bounds)?;
                    *total = total.checked_add(
                        record
                            .allocations
                            .get(&pool)
                            .map_or(Units::ZERO, |a| a.minted),
                    )?;
                    if height <= predecessor {
                        *predecessor_total = *total;
                    }
                }
                return Ok(false);
            }
            Phase::Prefix(cursor) => {
                if !cursor.step(budget)? {
                    return Ok(false);
                }
            }
        }
        let Phase::Prefix(cursor) = std::mem::replace(&mut self.phase, Phase::Done) else {
            return Err(Reject::State);
        };
        if let Selection::Reserve { .. } = &self.selection {
            self.phase = Phase::Tail { cursor, at: 0 };
            return Ok(false);
        }
        self.identity = Some(cursor.finish()?);
        Ok(true)
    }
    pub fn finish(self) -> Result<CheckedHistoricalRead> {
        if !matches!(self.phase, Phase::Done) {
            return Err(Reject::State);
        }
        Ok(CheckedHistoricalRead {
            scope: self.scope,
            minted: self.minted,
            prefixes: BTreeMap::from([(
                self.query.ok_or(Reject::State)?,
                self.identity.ok_or(Reject::State)?,
            )]),
        })
    }
}
impl PrefixQuery {
    fn through(&self) -> u64 {
        match self {
            Self::Credit { through, .. } | Self::Reserve { through, .. } => *through,
        }
    }
}
fn prepare_cache(cache: &mut HistoryFacts, scope: Id) {
    if cache.scope != Some(scope) {
        *cache = HistoryFacts {
            scope: Some(scope),
            ..Default::default()
        };
    } else if cache.prefixes.len() >= MAX_CLAIMS || cache.minted.len() >= MAX_CLAIMS * 2 {
        // Operational eviction changes only when exact work is repeated; it
        // cannot alter acceptance or manufacture a checked-prefix result.
        cache.prefixes.clear();
        cache.minted.clear();
    }
    cache
        .registrations
        .retain(|_, (_, registration)| registration.live());
}
fn kind_tag(kind: CommissionKind) -> u8 {
    match kind {
        CommissionKind::Shares => 1,
        CommissionKind::Reserve => 2,
    }
}
impl State {
    fn historical_read_scope(&self) -> Result<Id> {
        // Every source publication/reopen gets a distinct token, including
        // divergent appends from cloned predecessors. Only the owning append
        // transition can carry already-installed immutable prefix facts forward.
        // Current selection/authority and rights are checked separately.
        let history = self.retained_blocks.as_ref().ok_or(Reject::Context)?;
        Ok(digest(
            b"CEC/DPoS/checked-historical-source/v2",
            &[
                &self.binding,
                &self.genesis.artifact_identity(),
                &codec::config_bytes(self.config),
                &history.reader_scope().to_le_bytes(),
            ],
        ))
    }
    // Called only immediately after the owning scheduler's successful append.
    // A cache sealed to that exact pre-append source contains only cutoffs at
    // or below its old archived end. Those bytes are unchanged by this append.
    pub(super) fn advance_checked_history_append(&mut self, previous_scope: Id) -> Result<()> {
        let scope = self.historical_read_scope()?;
        if let Some(evidence) = &self.retained_evidence {
            evidence.advance_checked_scope(previous_scope, scope)?;
        }
        let mut cache = self
            .checked_historical_reads
            .facts
            .lock()
            .map_err(|_| Reject::State)?;
        if cache.scope == Some(previous_scope) {
            cache.scope = Some(scope);
        } else {
            *cache = HistoryFacts {
                scope: Some(scope),
                ..Default::default()
            };
        }
        Ok(())
    }
    pub(super) fn history_append_scope(&self) -> Result<Id> {
        self.historical_read_scope()
    }
    /// Called only by the owning snapshot boundary while its writer lock still
    /// selects this exact immutable source. The opaque registration is created
    /// by a bounded local pending task, never decoded from a request or disk.
    pub fn register_pending_history_work(&self) -> Result<()> {
        if !self.config.retained_history() {
            return Ok(());
        }
        let Some(registration) = crate::history_work::registration() else {
            return Ok(());
        };
        let scope = self.historical_read_scope()?;
        let through = self
            .config
            .initial_height
            .checked_add(
                self.retained_blocks
                    .as_ref()
                    .ok_or(Reject::Context)?
                    .count(),
            )
            .and_then(|height| height.checked_sub(1))
            .ok_or(Reject::Bounds)?;
        let mut cache = self
            .checked_historical_reads
            .facts
            .lock()
            .map_err(|_| Reject::State)?;
        prepare_cache(&mut cache, scope);
        let key = (registration.id(), scope);
        if !cache.registrations.contains_key(&key) && cache.registrations.len() >= MAX_CLAIMS {
            return Err(Reject::Bounds);
        }
        cache.registrations.insert(key, (through, registration));
        Ok(())
    }
    fn check_archived_prefix(&self, through: u64) -> Result<()> {
        let history = self.retained_blocks.as_ref().ok_or(Reject::Context)?;
        let end = self
            .config
            .initial_height
            .checked_add(history.count())
            .ok_or(Reject::Bounds)?;
        if through < self.config.initial_height - 1
            || through >= end
            || self.blocks.len() > HISTORY_WORK_ROWS
        {
            return Err(Reject::Context);
        }
        for (height, row) in self.blocks.range(..=through) {
            if history.get(*height)?.as_ref() != Some(row) {
                return Err(Reject::State);
            }
        }
        Ok(())
    }
    /// Freeze one exact financial historical query before acceptance. `None`
    /// means this action does not use a commission/reserve prefix identity.
    pub fn prepare_statement_history(
        &self,
        s: &Statement,
    ) -> Result<Option<HistoricalPreparation<'_>>> {
        if !self.config.retained_history() {
            return Ok(None);
        }
        s.encode()?;
        if s.binding != self.binding || s.nam_context != self.genesis.context().identity() {
            return Err(Reject::Context);
        }
        if s.action == Action::CaptureReserve {
            let selected = s.reserve_selection.ok_or(Reject::Encoding)?;
            return self
                .prepare_reserve_history(
                    selected.pool,
                    selected.predecessor,
                    self.height.checked_sub(1).ok_or(Reject::Bounds)?,
                )
                .map(Some);
        }
        if !matches!(s.action, Action::Adopt | Action::AdoptCommission)
            || (s.action == Action::Adopt && self.entitlement(s.entitlement).is_ok())
        {
            return Ok(None);
        }
        let pool = s.outputs.first().ok_or(Reject::Encoding)?.1.pool;
        let through = s
            .commission_selection
            .map_or(self.completed_height(), |s| s.through_height);
        self.prepare_commission_history(
            pool,
            if s.commission_selection.is_some() {
                CommissionKind::Shares
            } else {
                CommissionKind::Reserve
            },
            through,
            s.action == Action::AdoptCommission,
        )
        .map(Some)
    }
    pub fn prepare_commission_history(
        &self,
        pool: Id,
        kind: CommissionKind,
        through: u64,
        after_reward: bool,
    ) -> Result<HistoricalPreparation<'_>> {
        if !self.config.retained_history()
            || !self.config.commission_enabled()
            || through > self.completed_height()
            || through < self.config.initial_height
            || (after_reward && (through != self.height || self.in_progress.is_some()))
        {
            return Err(Reject::Authorization);
        }
        let p = self.account(pool)?;
        let predecessor = self.credit_predecessor(pool, kind)?;
        if through <= predecessor {
            return Err(Reject::Conflict);
        }
        let scope = self.historical_read_scope()?;
        let mut minted = BTreeMap::new();
        let units = if kind == CommissionKind::Shares {
            let history = self.retained_blocks.as_ref().ok_or(Reject::Context)?;
            match (
                history.minted_through(pool, predecessor)?,
                history.minted_through(pool, through)?,
            ) {
                (Some(prior), Some(total)) => {
                    self.check_archived_prefix(through)?;
                    if prior != p.commission.claimed_units {
                        return Err(Reject::State);
                    }
                    minted.insert((pool, predecessor), prior);
                    minted.insert((pool, through), total);
                    total.checked_sub(p.commission.claimed_units)?
                }
                _ => {
                    return Ok(HistoricalPreparation {
                        state: self,
                        scope,
                        selection: Selection::Credit {
                            pool,
                            kind,
                            through,
                            after_reward,
                            predecessor,
                        },
                        phase: Phase::Minted {
                            rows: self.history_records(self.config.initial_height, through),
                            expected: self.config.initial_height,
                            total: Shares::ZERO,
                            predecessor_total: Shares::ZERO,
                        },
                        minted,
                        query: None,
                        identity: None,
                    });
                }
            }
        } else {
            if through != self.completed_height() {
                return Err(Reject::Authorization);
            }
            p.commission.reserve.into()
        };
        if units == Shares::ZERO {
            return Err(Reject::Authorization);
        }
        let from = predecessor.checked_add(1).ok_or(Reject::Bounds)?;
        let reserve_predecessor = if kind == CommissionKind::Reserve {
            p.commission.reserve_predecessor
        } else {
            0
        };
        let query = Self::credit_query(
            pool,
            kind,
            from,
            through,
            units,
            after_reward,
            reserve_predecessor,
        );
        let identity = self.lookup_prefix(&query)?;
        let phase = if identity.is_some() {
            Phase::Done
        } else {
            Phase::Prefix(self.credit_prefix_cursor(
                pool,
                kind,
                from,
                through,
                units,
                after_reward,
                reserve_predecessor,
            ))
        };
        Ok(HistoricalPreparation {
            state: self,
            scope,
            selection: Selection::Credit {
                pool,
                kind,
                through,
                after_reward,
                predecessor,
            },
            phase,
            minted,
            query: Some(query),
            identity,
        })
    }
    pub fn prepare_reserve_history(
        &self,
        pool: Id,
        predecessor: u64,
        through: u64,
    ) -> Result<HistoricalPreparation<'_>> {
        if !self.config.retained_history()
            || through > self.completed_height()
            || through < self.config.initial_height - 1
        {
            return Err(Reject::Context);
        }
        let prior = self.reserve_origin_prior(pool, predecessor)?;
        let query = PrefixQuery::Reserve {
            pool,
            predecessor,
            through,
            prior: prior.identity,
        };
        let identity = self.lookup_prefix(&query)?;
        let phase = if identity.is_some() {
            Phase::Done
        } else {
            Phase::Prefix(self.reserve_prefix_cursor(pool, predecessor, through, &prior)?)
        };
        Ok(HistoricalPreparation {
            state: self,
            scope: self.historical_read_scope()?,
            selection: Selection::Reserve { prior },
            phase,
            minted: BTreeMap::new(),
            query: Some(query),
            identity,
        })
    }
    /// Freshly bind checked work to this exact selected source. This never
    /// authenticates genesis, native inclusion, authority or private history.
    pub fn accept_history_receipt(&self, receipt: CheckedHistoricalRead) -> Result<()> {
        let scope = self.historical_read_scope()?;
        if receipt.scope != scope {
            let through = receipt
                .minted
                .keys()
                .map(|(_, through)| *through)
                .chain(receipt.prefixes.keys().map(PrefixQuery::through))
                .max()
                .ok_or(Reject::Context)?;
            let cache = self
                .checked_historical_reads
                .facts
                .lock()
                .map_err(|_| Reject::State)?;
            if cache.scope != Some(scope)
                || !cache
                    .registrations
                    .iter()
                    .any(|((_, source), (cut, registration))| {
                        *source == receipt.scope && *cut >= through && registration.live()
                    })
            {
                return Err(Reject::Context);
            }
        }
        for (_, through) in receipt.minted.keys() {
            self.check_archived_prefix(*through)?;
        }
        for query in receipt.prefixes.keys() {
            self.check_archived_prefix(query.through())?;
        }
        let mut cache = self
            .checked_historical_reads
            .facts
            .lock()
            .map_err(|_| Reject::State)?;
        prepare_cache(&mut cache, scope);
        cache.minted.extend(receipt.minted);
        cache.prefixes.extend(receipt.prefixes);
        Ok(())
    }
    /// Owning evaluators select this after scheduling preparation. A missing
    /// receipt fails closed rather than starting an unbounded synchronous read.
    /// This is operational state, excluded from durable bytes and state equality.
    pub fn require_history_receipts(&mut self, required: bool) {
        self.checked_historical_reads.required = required;
    }
    pub(super) fn checked_minted_prefix(&self, pool: Id, through: u64) -> Result<Option<Shares>> {
        if !self.config.retained_history() {
            return Ok(None);
        }
        self.check_archived_prefix(through)?;
        let cache = self
            .checked_historical_reads
            .facts
            .lock()
            .map_err(|_| Reject::State)?;
        let result = if cache.scope == Some(self.historical_read_scope()?) {
            cache.minted.get(&(pool, through)).copied()
        } else {
            None
        };
        if result.is_none() && self.checked_historical_reads.required {
            return Err(Reject::State);
        }
        Ok(result)
    }
    fn lookup_prefix(&self, query: &PrefixQuery) -> Result<Option<Id>> {
        self.check_archived_prefix(query.through())?;
        let cache = self
            .checked_historical_reads
            .facts
            .lock()
            .map_err(|_| Reject::State)?;
        Ok(if cache.scope == Some(self.historical_read_scope()?) {
            cache.prefixes.get(query).copied()
        } else {
            None
        })
    }
    pub(super) fn checked_prefix(&self, query: &PrefixQuery) -> Result<Option<Id>> {
        if !self.config.retained_history() {
            return Ok(None);
        }
        let result = self.lookup_prefix(query)?;
        if result.is_none() && self.checked_historical_reads.required {
            return Err(Reject::State);
        }
        Ok(result)
    }
    pub(super) fn retain_checked_prefix(&self, query: PrefixQuery, identity: Id) -> Result<()> {
        if !self.config.retained_history() {
            return Ok(());
        }
        self.check_archived_prefix(query.through())?;
        let scope = self.historical_read_scope()?;
        let mut cache = self
            .checked_historical_reads
            .facts
            .lock()
            .map_err(|_| Reject::State)?;
        prepare_cache(&mut cache, scope);
        cache.prefixes.insert(query, identity);
        Ok(())
    }
    pub(super) fn retain_checked_minted(
        &self,
        pool: Id,
        through: u64,
        shares: Shares,
    ) -> Result<()> {
        if !self.config.retained_history() {
            return Ok(());
        }
        self.check_archived_prefix(through)?;
        let scope = self.historical_read_scope()?;
        let mut cache = self
            .checked_historical_reads
            .facts
            .lock()
            .map_err(|_| Reject::State)?;
        prepare_cache(&mut cache, scope);
        cache.minted.insert((pool, through), shares);
        Ok(())
    }
    pub(super) fn credit_query(
        pool: Id,
        kind: CommissionKind,
        from: u64,
        through: u64,
        units: Shares,
        after_reward: bool,
        predecessor: u64,
    ) -> PrefixQuery {
        PrefixQuery::Credit {
            pool,
            kind: kind_tag(kind),
            from,
            through,
            units: units.get(),
            after_reward,
            predecessor,
        }
    }
}
