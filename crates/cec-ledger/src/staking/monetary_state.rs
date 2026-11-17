//! Join the economic partition to accepted funding and continuation history.
//! Economic origins are public funding/accrual records, never owner identities.
//! A commission adoption selects a prefix of independently dated accruals; it
//! cannot make later commission accountable to an earlier offense.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonetaryAssessment {
    pub basis: Units,
    pub nominal: Units,
    pub collected: Units,
    pub debt: Units,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum EconomicDebitKind {
    ReserveBranches { count: u32 },
    Redeem { domain: Id },
    RefundEntry { source: Id },
    Merge,
}

/// Only the accepted payout facts absent from the older pool aggregate history.
/// A decoded row supplies no authorization: normal acceptance still verifies the
/// original proof, nullifiers and current claim-specific history first.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct EconomicDebit {
    pub height: u64,
    pub operation_index: u32,
    pub statement: Id,
    pub nullifier: Id,
    pub second_nullifier: Option<Id>,
    pub pool: Id,
    pub role: Role,
    pub kind: EconomicDebitKind,
    pub input_units: Units,
    pub payout_atoms: u64,
    pub carry: Units,
}

/// The units in one authenticated public economic bucket. A private claim may
/// select several commission accrual buckets, but never declares their weights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EconomicPortion {
    pub origin: Id,
    pub domain: Id,
    pub shares: Units,
}

impl State {
    pub(super) fn economic_debit_records(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<EconomicDebit>> + '_>> {
        if self.config.retained_frontier() {
            Ok(Box::new(
                self.monetary
                    .as_ref()
                    .ok_or(Reject::State)?
                    .economic_debit_records()?,
            ))
        } else {
            Ok(Box::new(self.monetary_debits.iter().cloned().map(Ok)))
        }
    }
    pub(super) fn economic_debits_at(&self, height: u64) -> Result<Vec<EconomicDebit>> {
        if self.config.retained_frontier() {
            self.monetary
                .as_ref()
                .ok_or(Reject::State)?
                .economic_debits_at(height)
        } else {
            Ok(self
                .monetary_debits
                .iter()
                .filter(|row| row.height == height)
                .cloned()
                .collect())
        }
    }
    pub(super) fn economic_debit_count(&self) -> Result<u64> {
        if self.config.retained_frontier() {
            self.monetary
                .as_ref()
                .ok_or(Reject::State)?
                .economic_debit_count()
        } else {
            u64::try_from(self.monetary_debits.len()).map_err(|_| Reject::Bounds)
        }
    }
    pub(super) fn paid_at(&self, pool: Id, height: u64) -> Result<Option<u128>> {
        if !self.config.retained_frontier() {
            return Ok(self
                .pools
                .get(&pool)
                .ok_or(Reject::Context)?
                .paid_by_height
                .get(&height)
                .copied());
        }
        let paid = self
            .economic_debits_at(height)?
            .into_iter()
            .filter(|r| r.pool == pool)
            .try_fold(0u128, |sum, r| {
                sum.checked_add(u128::from(Units::from_atoms(r.payout_atoms)?.get()))
                    .ok_or(Reject::Bounds)
            })?;
        Ok((paid != 0).then_some(paid))
    }
    // Commission Shares may select a wide exact prefix without materializing
    // every economic origin. Other claim families retain their typed lineage.
    fn paged_commission_selection(&self, metadata: &Metadata) -> Result<Option<(Id, u64)>> {
        if !self.config.retained_frontier()
            || !matches!(metadata.class, Class::Active | Class::Reserved)
            || metadata.role != Role::SelfBond
            || metadata.move_lineage != [0; 32]
            || metadata.target_lineage != [0; 32]
            || metadata.exposures.len() != 1
        {
            return Ok(None);
        }
        let Some(credit) =
            self.commission_credit_record(metadata.pool, metadata.exposures[0].history)?
        else {
            return Ok(None);
        };
        if credit.kind != CommissionKind::Shares
            || metadata.units > credit.metadata.units
            || metadata.units == Units::ZERO
        {
            return Ok(None);
        }
        let expected = if metadata.units == credit.metadata.units {
            credit.metadata.clone()
        } else {
            cec_nam::dpos::split_metadata(&credit.metadata, metadata.units)
                .map_err(|_| Reject::Context)?
                .remove(0)
        };
        let mut actual = metadata.clone();
        actual.class = expected.class;
        actual.reservation = [0; 32];
        if actual != expected
            || (metadata.class == Class::Reserved) != (metadata.reservation != [0; 32])
        {
            return Ok(None);
        }
        let count = self
            .retained_blocks
            .as_ref()
            .ok_or(Reject::Context)?
            .mint_count(metadata.pool, credit.from_height, credit.through_height)?
            .ok_or(Reject::Context)?;
        if count == 0 {
            return Err(Reject::State);
        }
        let selected = digest(
            b"CEC/DPoS/paged-exit-selection/v2",
            &[&self.binding, &metadata.encode()?],
        );
        Ok(Some((selected, count)))
    }
    pub(super) fn economic_prepare_origins(
        &self,
        book: &mut monetary::MonetaryBook,
        metadata: &Metadata,
    ) -> Result<()> {
        if let Some((selection, count)) = self.paged_commission_selection(metadata)? {
            let mut seen = 0u64;
            self.visit_economic_portions(metadata, &mut |portion| {
                book.check_paged_origin(portion.origin, metadata.pool, portion.shares)?;
                seen = seen.checked_add(1).ok_or(Reject::Bounds)?;
                Ok(())
            })?;
            if seen != count {
                return Err(Reject::State);
            }
            return if metadata.class == Class::Active {
                Ok(())
            } else {
                book.reserve_paged_exit(metadata.pool, metadata.reservation, selection, count)
            };
        }
        if book.retained_enabled() {
            for portion in self.economic_portions(metadata)? {
                book.promote_retained(portion.origin)?;
            }
            book.sync_retained()?;
        }
        Ok(())
    }
    /// Read-only COMPONENT inspection of an actually emitted move, not an
    /// admission/authorization bypass or a forecast of its effective result.
    #[cfg(feature = "local-fault-tests")]
    pub fn s07_component_emitted_move(
        &self,
        request: Id,
    ) -> Result<(u64, redelegation::MoveQuote)> {
        let r = self.request_record(request)?.ok_or(Reject::Context)?;
        let scheduler::RequestMode::Move(m) = &r.mode else {
            return Err(Reject::Context);
        };
        Ok((
            r.effective_height.ok_or(Reject::Context)?,
            m.result
                .as_ref()
                .and_then(|r| r.quote.clone())
                .ok_or(Reject::Context)?,
        ))
    }

    /// Test-input selection DATA only: forecast one partial exit followed by
    /// empty economic heights, so its entire remaining Active claim can move.
    /// Placeholder blocks and the unproved request never leave this clone.
    /// This returns no state, verified token, signature or authority. Zero source
    /// commission keeps its future economic-origin IDs known; the signed trace
    /// independently checks both actual effective results against these scalars.
    #[cfg(feature = "local-fault-tests")]
    pub fn s07_component_exit_move_forecast(
        &self,
        exit: &cec_nam::dpos::Statement,
        end_height: u64,
        reward_atoms: u64,
        destination: Id,
    ) -> Result<(Units, Units, Pool)> {
        use cec_nam::dpos::Action;
        let steps = end_height.checked_sub(self.height).ok_or(Reject::Bounds)?;
        if !self.config.pr01_h()
            || self.in_progress.is_some()
            || !(1..=9).contains(&steps)
            || exit.action != Action::RequestExit
            || exit.inputs.len() != 1
            || exit.outputs.len() != 2
            || exit.nullifiers.len() != 1
            || exit.inputs[0].class != Class::Active
            || exit.inputs[0].role != Role::Delegation
            || exit.inputs[0].pool == destination
            || self.commission_rate(exit.inputs[0].pool)? != 0
            || exit.inputs[0].move_lineage != [0; 32]
            || !self.serious_events.is_empty()
        {
            return Err(Reject::Authorization);
        }
        self.check(exit)?;
        let request = exit.nullifiers[0].bytes();
        let statement = digest(b"CEC/DPoS/owner-request/v1", &[&exit.encode()?]);
        let mut forecast = self.clone();
        while forecast.height < end_height {
            let height = forecast.height.checked_add(1).ok_or(Reject::Bounds)?;
            let seconds = forecast.seconds.checked_add(1).ok_or(Reject::Bounds)?;
            let block = digest(
                b"CEC/DPoS/S07/test-only-empty-forecast/v1",
                &[&self.binding, &height.to_le_bytes()],
            );
            let evidence = digest(b"CEC/DPoS/S07/test-only-empty-evidence/v1", &[&block]);
            forecast.begin_finalized_checked(
                height,
                seconds,
                forecast.nanos,
                block,
                evidence,
                &[],
                None,
            )?;
            if height == self.height + 1 {
                // Public request DATA uses the same scheduler, completion and
                // monetary-reservation primitives as checked owner application.
                // No unchecked-application API or CheckedClaim is constructed.
                forecast.check(exit)?;
                let before = forecast.clone();
                forecast.reserved_slots = forecast
                    .reserved_slots
                    .checked_sub(forecast.claim_reserved_slots(&exit.inputs[0]))
                    .and_then(|n| {
                        exit.outputs.iter().try_fold(n, |n, (_, metadata)| {
                            n.checked_add(forecast.claim_reserved_slots(metadata))
                        })
                    })
                    .ok_or(Reject::Bounds)?;
                forecast
                    .commitments
                    .extend(exit.outputs.iter().map(|(cm, _)| *cm));
                forecast.spent.insert(request);
                forecast.requests.insert(
                    request,
                    scheduler::Request {
                        mode: scheduler::RequestMode::Fixed,
                        statement,
                        pending: exit.outputs[1].1.clone(),
                        requested_height: height,
                        requested_seconds: seconds,
                        effective_height: None,
                        result: None,
                        realized: false,
                    },
                );
                forecast.apply_completion_transition(&before, exit, false)?;
                let debit = EconomicDebit {
                    height,
                    operation_index: 0,
                    statement,
                    nullifier: request,
                    second_nullifier: None,
                    pool: exit.inputs[0].pool,
                    role: exit.inputs[0].role,
                    kind: EconomicDebitKind::ReserveBranches {
                        count: u32::try_from(before.economic_reservation_count(exit)?)
                            .map_err(|_| Reject::Bounds)?,
                    },
                    input_units: Units::ZERO,
                    payout_atoms: 0,
                    carry: Units::ZERO,
                };
                if !forecast.config.retained_frontier() {
                    forecast.monetary_debits.push(debit.clone());
                }
                forecast.update_economic(|state, book| state.economic_apply_debit(book, &debit))?;
            }
            forecast.finish_finalized(reward_atoms, 0)?;
        }
        Ok((
            forecast
                .result_checked(request)?
                .ok_or(Reject::Context)?
                .metadata
                .units
                .units()?,
            forecast.owned_assets(&exit.outputs[0].1)?,
            forecast.account(destination)?.pool,
        ))
    }

    /// Bounded retained-Move economic selection DATA, before owner proving.
    /// Only this clone receives placeholder headers and the unproved full-lot
    /// request. The returned lot is not authenticated history or authorization;
    /// the real execution must independently compare its quote and H/E heights.
    /// The current owning check remains intact. This retained native-financial
    /// profile owns finite completion debt in its financial path; the forecast
    /// stops at H and never substitutes for the real retained-segment selector.
    /// Its shared immutable PageStore publications incur real charged IO even
    /// though no canonical selected state or authority is returned or changed.
    #[cfg(feature = "local-fault-tests")]
    pub fn retained_move_component_forecast(
        &self,
        movement: &cec_nam::dpos::Statement,
        inclusion: u64,
        reward_atoms: u64,
    ) -> Result<MoveResult> {
        use cec_nam::dpos::Action;
        let steps = inclusion.checked_sub(self.height).ok_or(Reject::Bounds)?;
        if !self.config.retained_history()
            || !self.config.pr01_h()
            || self.in_progress.is_some()
            || !(1..=4).contains(&steps)
            || inclusion % self.config.epoch_blocks() != 0
            || movement.action != Action::RequestMove
            || movement.inputs.len() != 1
            || movement.outputs.len() != 1
            || movement.nullifiers.len() != 1
            || movement.inputs[0].class != Class::Active
            || movement.inputs[0].role != Role::Delegation
            || movement.inputs[0].units != movement.outputs[0].1.units
            || movement.inputs[0].move_lineage != [0; 32]
            || movement.inputs[0].target_lineage != [0; 32]
            || self
                .requests
                .values()
                .any(|r| matches!(r.mode, scheduler::RequestMode::Move(_)))
            || !self.serious_events.is_empty()
        {
            return Err(Reject::Authorization);
        }
        self.check(movement)?;
        let request = movement.nullifiers[0].bytes();
        let statement = digest(b"CEC/DPoS/owner-request/v1", &[&movement.encode()?]);
        let destination = movement.move_destination.ok_or(Reject::Encoding)?;
        let mut forecast = self.clone();
        while forecast.height < inclusion {
            let height = forecast.height.checked_add(1).ok_or(Reject::Bounds)?;
            let seconds = forecast.seconds.checked_add(12).ok_or(Reject::Bounds)?;
            let block = digest(
                b"CEC/DPoS/retained-move/component-forecast/v1",
                &[&self.binding, &height.to_le_bytes()],
            );
            let evidence = digest(b"CEC/DPoS/retained-move/component-evidence/v1", &[&block]);
            forecast.begin_finalized_checked(
                height,
                seconds,
                forecast.nanos,
                block,
                evidence,
                &[],
                None,
            )?;
            if height == inclusion {
                forecast.check(movement)?;
                let before = forecast.clone();
                forecast.reserved_slots = forecast
                    .reserved_slots
                    .checked_sub(forecast.claim_reserved_slots(&movement.inputs[0]))
                    .and_then(|n| {
                        movement.outputs.iter().try_fold(n, |n, (_, m)| {
                            n.checked_add(forecast.claim_reserved_slots(m))
                        })
                    })
                    .ok_or(Reject::Bounds)?;
                forecast
                    .commitments
                    .extend(movement.outputs.iter().map(|(cm, _)| *cm));
                forecast.spent.insert(request);
                forecast.requests.insert(
                    request,
                    scheduler::Request {
                        mode: scheduler::RequestMode::Move(redelegation::MoveRecord {
                            accepted_operation: 0,
                            destination,
                            result: None,
                        }),
                        statement,
                        pending: movement.outputs[0].1.clone(),
                        requested_height: height,
                        requested_seconds: seconds,
                        effective_height: None,
                        result: None,
                        realized: false,
                    },
                );
                forecast.apply_completion_transition(&before, movement, false)?;
                let debit = EconomicDebit {
                    height,
                    operation_index: 0,
                    statement,
                    nullifier: request,
                    second_nullifier: None,
                    pool: movement.inputs[0].pool,
                    role: movement.inputs[0].role,
                    kind: EconomicDebitKind::ReserveBranches {
                        count: u32::try_from(before.economic_reservation_count(movement)?)
                            .map_err(|_| Reject::Bounds)?,
                    },
                    input_units: Units::ZERO,
                    payout_atoms: 0,
                    carry: Units::ZERO,
                };
                if !forecast.config.retained_frontier() {
                    forecast.monetary_debits.push(debit.clone());
                }
                forecast.update_economic(|state, book| state.economic_apply_debit(book, &debit))?;
            }
            forecast.finish_finalized(reward_atoms, 0)?;
        }
        forecast
            .move_result_checked(request)?
            .ok_or(Reject::Context)
    }

    /// Bounded owning inspection of a committed H lot's H+1 attribution,
    /// before another native signature. This returns scalar DATA, no trusted
    /// token or replacement history. Promoting the disposable clone publishes
    /// immutable shared PageStore objects and charges their physical work;
    /// canonical selected roots and authority remain unchanged, not all IO.
    #[cfg(feature = "local-fault-tests")]
    pub fn retained_move_component_attribution(
        &self,
        request: Id,
    ) -> Result<(Units, Units, usize)> {
        use cec_core::pndr_dpos_b10_a1_binding as a1;
        let lot = self.move_result_checked(request)?.ok_or(Reject::Context)?;
        if !self.config.retained_history()
            || self.in_progress.is_some()
            || self.height != lot.settled_height
            || lot.effective_height != self.height.checked_add(2).ok_or(Reject::Bounds)?
            || lot.quote.is_none()
        {
            return Err(Reject::Authorization);
        }
        let rows = self
            .height
            .checked_sub(self.config.initial_height)
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_mul(2))
            .ok_or(Reject::Bounds)?;
        if rows > a1::HISTORY_STEP_ROWS as u64 {
            return Err(Reject::Bounds);
        }
        let portions = self.economic_portions(&lot.source)?;
        if portions.len() != 1 {
            return Err(Reject::Context);
        }
        let origin = portions[0].origin;
        let mut book = self.monetary.as_ref().ok_or(Reject::Context)?.clone();
        book.begin_retained_candidate();
        let limits = retained_work::Limits::selected();
        let liabilities = book.events.values().try_fold(0usize, |sum, event| {
            sum.checked_add(event.groups.len()).ok_or(Reject::Bounds)
        })?;
        for height in self.config.initial_height..=self.height {
            let record = self.history_record(height)?.ok_or(Reject::Context)?;
            for pool in [lot.source.pool, lot.destination] {
                if record
                    .allocations
                    .get(&pool)
                    .is_some_and(|a| a.minted != Units::ZERO)
                {
                    let commission = digest(
                        b"CEC/DPoS/commission-economic-origin/v1",
                        &[&self.binding, &pool, &height.to_le_bytes(), &record.block],
                    );
                    if !book.origins.contains_key(&commission) {
                        limits.check_dense(
                            book.origins.len().checked_add(1).ok_or(Reject::Bounds)?,
                            book.branches.len().checked_add(1).ok_or(Reject::Bounds)?,
                            book.reserved_branches,
                            book.events.len(),
                            liabilities,
                        )?;
                    }
                    book.promote_retained(commission)?;
                }
            }
        }
        limits.check_dense(
            book.origins.len(),
            book.branches.len(),
            book.reserved_branches,
            book.events.len(),
            liabilities,
        )?;
        book.validate()?;
        let height = self.height.checked_add(1).ok_or(Reject::Bounds)?;
        let authority = self.authority_at(height)?;
        let source = self.economic_snapshot(&book, lot.source.pool, height, &authority)?;
        let destination = book.snapshot(lot.destination)?;
        Ok((
            *source.basis.get(&origin).ok_or(Reject::Context)?,
            *destination.basis.get(&origin).ok_or(Reject::Context)?,
            source.scopes.get(&origin).ok_or(Reject::Context)?.len(),
        ))
    }

    pub(super) fn economic_reservation_count(
        &self,
        statement: &cec_nam::dpos::Statement,
    ) -> Result<usize> {
        use cec_nam::dpos::Action;
        let partial = match statement.action {
            Action::Split => true,
            Action::RequestExit | Action::RequestMove => statement.outputs.len() == 2,
            Action::RequestTarget => {
                let input = statement.inputs.first().ok_or(Reject::Encoding)?;
                let (retained, withdrawn) = target::select_private_target(
                    self.owned_assets(input)?,
                    input.units,
                    input.units,
                    statement.target_atoms.ok_or(Reject::Encoding)?,
                )?;
                retained != Units::ZERO && withdrawn != Units::ZERO
            }
            _ => false,
        };
        let portions = if partial {
            self.economic_portion_count(statement.inputs.first().ok_or(Reject::Encoding)?)?
        } else {
            0
        };
        let base = portions.checked_mul(2).ok_or(Reject::Bounds)?;
        base.checked_add(if statement.action == Action::RequestMove {
            2
        } else {
            0
        })
        .ok_or(Reject::Bounds)
    }

    pub(super) fn update_economic<T>(
        &mut self,
        change: impl FnOnce(&Self, &mut monetary::MonetaryBook) -> Result<T>,
    ) -> Result<T> {
        let mut book = self.monetary.clone().ok_or(Reject::State)?;
        let result = change(self, &mut book)?;
        book.sync_retained()?;
        book.validate()?;
        self.check_monetary_capacity(&book)?;
        let mut accounts = self.pools.clone();
        self.economic_sync(&book, &mut accounts)?;
        self.pools = accounts;
        self.monetary = Some(book);
        Ok(result)
    }

    pub(super) fn economic_accept_entry(
        &self,
        book: &mut monetary::MonetaryBook,
        source: Id,
        record: &entry::EntryRecord,
    ) -> Result<()> {
        use monetary::*;
        book.add_origin(
            source,
            Origin {
                kind: OriginKind::Funding,
                accepted_height: record.accepted_height,
            },
            source,
            Branch {
                parent: None,
                domain: source,
                origin: source,
                pool: record.pending.pool,
                kind: BranchKind::Pending,
                shares: record.pending.units.units()?,
                economic_shares: Units::ZERO,
                lag_reward_weight: Units::ZERO,
                assets: record.pending.units.units()?,
            },
        )?;
        // Optional funding admission protects both possible mandatory outputs.
        book.reserve_branches(2)
    }

    pub(super) fn economic_activate_entry(
        &self,
        book: &mut monetary::MonetaryBook,
        result: &EntryResult,
    ) -> Result<()> {
        use monetary::*;
        let identity = result.identity()?;
        let Some(quote) = &result.quote else {
            let branch = book.branches.get_mut(&result.source).ok_or(Reject::State)?;
            if branch.kind != BranchKind::Pending || branch.assets != result.pending.units {
                return Err(Reject::State);
            }
            branch.domain = identity;
            book.release_branches(2)?;
            return Ok(());
        };
        if quote.residual == Units::ZERO {
            book.relocate(
                result.source,
                result.pending.pool,
                identity,
                BranchKind::Bonded(result.pending.role),
                quote.units,
            )?;
            book.release_branches(2)?;
        } else {
            let mut next = book.clone();
            let source = next.branches.get_mut(&result.source).ok_or(Reject::State)?;
            if source.assets != result.pending.units || source.kind != BranchKind::Pending {
                return Err(Reject::State);
            }
            source.assets = Units::ZERO;
            source.shares = Units::ZERO;
            source.economic_shares = Units::ZERO;
            source.kind = BranchKind::Terminal;
            next.reserved_branches = next
                .reserved_branches
                .checked_sub(2)
                .ok_or(Reject::Bounds)?;
            next.branches.insert(
                identity,
                Branch {
                    parent: Some(result.source),
                    domain: identity,
                    origin: result.source,
                    pool: result.pending.pool,
                    kind: BranchKind::Bonded(result.pending.role),
                    shares: quote.units,
                    economic_shares: quote.units,
                    lag_reward_weight: Units::ZERO,
                    assets: quote.cost,
                },
            );
            let residual = digest(
                b"CEC/DPoS/entry-economic-residual/v1",
                &[&self.binding, &identity],
            );
            next.branches.insert(
                residual,
                Branch {
                    parent: Some(result.source),
                    domain: identity,
                    origin: result.source,
                    pool: result.pending.pool,
                    kind: BranchKind::Pending,
                    shares: quote.residual,
                    economic_shares: Units::ZERO,
                    lag_reward_weight: Units::ZERO,
                    assets: quote.residual,
                },
            );
            next.validate()?;
            *book = next;
        }
        book.revalue(result.pending.pool)
    }

    pub(super) fn economic_take(
        &self,
        book: &mut monetary::MonetaryBook,
        metadata: &Metadata,
        domain: Id,
        kind: monetary::BranchKind,
    ) -> Result<Units> {
        if kind == monetary::BranchKind::Held {
            if let Some((selection, count)) = self.paged_commission_selection(metadata)? {
                if metadata.reservation != domain {
                    return Err(Reject::Context);
                }
                let required = self.request_is_known(domain)?;
                return book.take_paged_selection(
                    metadata.pool,
                    domain,
                    selection,
                    count,
                    required,
                    |candidate, quote| {
                        let mut total = Units::ZERO;
                        let mut seen = 0u64;
                        let mut split = false;
                        self.visit_economic_portions(metadata, &mut |portion| {
                            let (assets, partial) = candidate.take_paged_portion(
                                portion.origin,
                                metadata.pool,
                                domain,
                                portion.shares,
                                quote,
                            )?;
                            total = total.checked_add(assets)?;
                            split |= partial;
                            seen = seen.checked_add(1).ok_or(Reject::Bounds)?;
                            Ok(())
                        })?;
                        if seen != count {
                            return Err(Reject::State);
                        }
                        Ok((total, split))
                    },
                );
            }
        }
        let portions = self.economic_portions(metadata)?;
        if book.retained_enabled() {
            // Charge/materialize the exact selected origins before changing
            // their branches. Old roots and ownership remain selected on error.
            for portion in &portions {
                book.promote_retained(portion.origin)?;
            }
        }
        let mut assets = Units::ZERO;
        for portion in portions {
            let (source, branch) =
                self.economic_branch(book, &portion, metadata.pool, metadata.role)?;
            let total = branch.shares;
            if portion.shares == total {
                assets = assets.checked_add(branch.assets)?;
                book.relocate(source, metadata.pool, domain, kind, total)?;
            } else {
                let residual = digest(
                    b"CEC/DPoS/economic-retained/v1",
                    &[&self.binding, &domain, &portion.origin, &source],
                );
                let child = digest(
                    b"CEC/DPoS/economic-exit/v1",
                    &[&self.binding, &domain, &portion.origin, &source],
                );
                assets = assets.checked_add(book.split_branch(
                    source,
                    residual,
                    child,
                    portion.shares,
                    metadata.pool,
                    domain,
                    kind,
                    true,
                )?)?;
            }
        }
        Ok(assets)
    }

    pub(super) fn economic_exit(
        &self,
        book: &mut monetary::MonetaryBook,
        id: Id,
        request: &scheduler::Request,
        quote: Pool,
        height: u64,
        seconds: u64,
        nanos: u32,
        block: Id,
    ) -> Result<(Pool, Units, ExitResult)> {
        let assets = if let scheduler::RequestMode::Reserve { result } = request.mode {
            let ids = book
                .branches
                .iter()
                .filter(|(_, b)| {
                    b.domain == result
                        && b.pool == request.pending.pool
                        && b.kind == monetary::BranchKind::Reserve
                })
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            if ids.len() != 1 {
                return Err(Reject::State);
            }
            let branch = &book.branches[&ids[0]];
            let assets = branch.assets;
            book.relocate(
                ids[0],
                branch.pool,
                id,
                monetary::BranchKind::Held,
                branch.shares,
            )?;
            assets
        } else {
            self.economic_take(book, &request.pending, id, monetary::BranchKind::Held)?
        };
        let (after, _, mut result) = scheduler::exit_result(
            id,
            request,
            quote,
            height,
            seconds,
            nanos,
            block,
            self.config,
            Some(assets),
        )?;
        result.metadata.units = assets.into();
        let after = if matches!(request.mode, scheduler::RequestMode::Reserve { .. }) {
            after
        } else {
            Pool::new(
                book.pool_assets(request.pending.pool, None)?,
                book.pool_economic_shares(request.pending.pool)?,
            )?
        };
        Ok((after, assets, result))
    }

    pub(super) fn economic_move(
        &self,
        book: &mut monetary::MonetaryBook,
        id: Id,
        request: &scheduler::Request,
        height: u64,
        seconds: u64,
        nanos: u32,
        block: Id,
    ) -> Result<(Pool, Pool, MoveResult)> {
        let scheduler::RequestMode::Move(movement) = &request.mode else {
            return Err(Reject::State);
        };
        // Price the original source in this chronological book. Durable replay
        // already retains the final MoveResult, whose outputs do not exist yet
        // at the historical projection or beginning-of-height conversion.
        // Extract only from a fully collected chronological book. The take
        // may split/rebase source branches; quote D only after that operation.
        book.collect()?;
        let source = Pool::new(
            book.pool_assets(request.pending.pool, None)?,
            book.pool_economic_shares(request.pending.pool)?,
        )?;
        let destination = Pool::new(
            book.pool_assets(movement.destination, None)?,
            book.pool_economic_shares(movement.destination)?,
        )?;
        let assets = book.with_source_work(|current, work| {
            self.economic_source_assets_with_work(current, &request.pending, work)
        })?;
        let key = redelegation::lot_key(
            self.binding,
            id,
            request,
            height,
            height.checked_add(2).ok_or(Reject::Bounds)?,
        );
        if destination.backing == Units::ZERO
            || destination.supply == Units::ZERO
            || assets == Units::ZERO
        {
            book.release_branches(2)?;
            let mut result = redelegation::make_result(
                id,
                request,
                height,
                seconds,
                nanos,
                block,
                None,
                self.config,
                self.binding,
            )?;
            result.refusal = Some(if assets == Units::ZERO {
                MoveRefusal::ZeroValue
            } else {
                MoveRefusal::Destination
            });
            return Ok((source, destination, result));
        }
        if self.economic_take(book, &request.pending, key, monetary::BranchKind::Held)? != assets {
            return Err(Reject::State);
        }
        let (destination, entry) = book.issuance_quote(movement.destination, assets)?;
        let units = entry.units;
        let destination_after = Pool::new(
            destination.backing.checked_add(entry.cost)?,
            destination.supply.checked_add(units)?,
        )?;
        let quote = MoveQuote {
            source_backing: source.backing,
            source_supply: source.supply,
            destination_backing: destination.backing,
            destination_supply: destination.supply,
            assets,
            destination_units: units,
            cost: entry.cost,
            residual: entry.carry,
        };
        let result = redelegation::make_result(
            id,
            request,
            height,
            seconds,
            nanos,
            block,
            Some(quote),
            self.config,
            self.binding,
        )?;
        let destination_metadata = result.destination_metadata()?.ok_or(Reject::State)?;
        let branches = book
            .branches
            .iter()
            .filter(|(_, b)| b.domain == key && b.kind == monetary::BranchKind::Held)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        if branches.len() != 1 {
            return Err(Reject::Context);
        } // delegation origins are singular
        let branch = branches[0];
        if entry.carry == Units::ZERO {
            book.relocate(
                branch,
                movement.destination,
                destination_metadata.exposures[0].history,
                monetary::BranchKind::Bonded(Role::Delegation),
                units,
            )?;
            book.release_branches(2)?;
        } else {
            let residual_domain = result.residual_domain()?;
            let mut next = book.clone();
            let old = next.branches.get(&branch).ok_or(Reject::State)?.clone();
            let source_branch = next.branches.get_mut(&branch).ok_or(Reject::State)?;
            source_branch.assets = Units::ZERO;
            source_branch.shares = Units::ZERO;
            source_branch.economic_shares = Units::ZERO;
            source_branch.kind = monetary::BranchKind::Terminal;
            next.reserved_branches = next
                .reserved_branches
                .checked_sub(2)
                .ok_or(Reject::Bounds)?;
            let dest_id = digest(
                b"CEC/DPoS/economic-moved/v1",
                &[&self.binding, &key, &old.origin],
            );
            let residual_id = digest(
                b"CEC/DPoS/economic-move-residual/v1",
                &[&self.binding, &key, &old.origin],
            );
            next.branches.insert(
                dest_id,
                monetary::Branch {
                    parent: Some(branch),
                    domain: destination_metadata.exposures[0].history,
                    origin: old.origin,
                    pool: movement.destination,
                    kind: monetary::BranchKind::Bonded(Role::Delegation),
                    shares: units,
                    economic_shares: units,
                    lag_reward_weight: Units::ZERO,
                    assets: entry.cost,
                },
            );
            next.branches.insert(
                residual_id,
                monetary::Branch {
                    parent: Some(branch),
                    domain: residual_domain,
                    origin: old.origin,
                    pool: old.pool,
                    kind: monetary::BranchKind::Held,
                    shares: entry.carry,
                    economic_shares: Units::ZERO,
                    lag_reward_weight: Units::ZERO,
                    assets: entry.carry,
                },
            );
            next.validate()?;
            *book = next;
        }
        book.revalue(movement.destination)?;
        Ok((
            Pool::new(
                book.pool_assets(request.pending.pool, None)?,
                book.pool_economic_shares(request.pending.pool)?,
            )?,
            destination_after,
            result,
        ))
    }

    /// Shared chronological reward/collection/commission transition. Commission
    /// is owned once in reserve, excluded from bonded B until its actual issue.
    pub(super) fn economic_accrue(
        &self,
        book: &mut monetary::MonetaryBook,
        pool: Id,
        height: u64,
        block: Id,
        reserve: Units,
        gross: Units,
        rate: u32,
        carry: u32,
    ) -> Result<rewards::Accrual> {
        use cec_nam::genesis_partition::COMMISSION_SCALE;
        if rate > COMMISSION_SCALE || carry >= COMMISSION_SCALE {
            return Err(Reject::State);
        }
        let before = Pool::new(
            book.pool_assets(pool, None)?,
            book.pool_economic_shares(pool)?,
        )?;
        before.backing.checked_add(reserve)?.checked_add(gross)?;
        let numerator = u128::from(gross.get()) * u128::from(rate) + u128::from(carry);
        let commission = Units::new(
            u64::try_from(numerator / u128::from(COMMISSION_SCALE)).map_err(|_| Reject::Bounds)?,
        )?;
        let rate_carry = (numerator % u128::from(COMMISSION_SCALE)) as u32;
        let available = reserve.checked_add(commission)?;
        let lag = before.backing == Units::ZERO
            && before.supply == Units::ZERO
            && book.has_lag_reward_beneficiaries(pool)?;
        if gross != Units::ZERO
            && !lag
            && (before.backing == Units::ZERO || before.supply == Units::ZERO)
        {
            return Err(Reject::State);
        }
        if book.reward(pool, gross.checked_sub(commission)?)? != Units::ZERO {
            return Err(Reject::State);
        }
        let post = Pool::new(
            book.pool_assets(pool, None)?,
            book.pool_economic_shares(pool)?,
        )?;
        let mut accrual = rewards::Accrual {
            pool: post,
            commission,
            minted: Units::ZERO,
            cost: Units::ZERO,
            reserve: available,
            rate_carry,
        };
        // A zero quota and the existing zero-net removal-lag path are not
        // issuance. Neither revives a depleted cohort or normalizes freely.
        if gross == Units::ZERO || lag || available == Units::ZERO {
            return Ok(accrual);
        }
        let (price, entry) = book.issuance_quote(pool, available)?;
        let id = digest(
            b"CEC/DPoS/commission-economic-origin/v1",
            &[&self.binding, &pool, &height.to_le_bytes(), &block],
        );
        book.add_origin(
            id,
            monetary::Origin {
                kind: monetary::OriginKind::Commission,
                accepted_height: height,
            },
            id,
            monetary::Branch {
                parent: None,
                domain: id,
                origin: id,
                pool,
                kind: monetary::BranchKind::Bonded(Role::SelfBond),
                shares: entry.units,
                economic_shares: entry.units,
                lag_reward_weight: Units::ZERO,
                assets: entry.cost,
            },
        )?;
        book.revalue(pool)?;
        accrual.pool = Pool::new(
            price.backing.checked_add(entry.cost)?,
            price.supply.checked_add(entry.units)?,
        )?;
        accrual.minted = entry.units;
        accrual.cost = entry.cost;
        accrual.reserve = entry.carry;
        Ok(accrual)
    }

    pub(super) fn economic_capture(
        &self,
        book: &mut monetary::MonetaryBook,
        result: &ReserveResult,
    ) -> Result<()> {
        if result.amount == Units::ZERO {
            return Ok(());
        }
        book.add_origin(
            result.identity,
            monetary::Origin {
                kind: monetary::OriginKind::Commission,
                accepted_height: result.applied_height,
            },
            result.identity,
            monetary::Branch {
                parent: None,
                domain: result.identity,
                origin: result.identity,
                pool: result.pool,
                kind: monetary::BranchKind::Reserve,
                shares: result.amount,
                economic_shares: Units::ZERO,
                lag_reward_weight: Units::ZERO,
                assets: result.amount,
            },
        )
    }

    pub(super) fn economic_reserve_credit(
        &self,
        book: &mut monetary::MonetaryBook,
        credit: &CommissionCredit,
    ) -> Result<()> {
        if credit.kind != CommissionKind::Reserve {
            return Ok(());
        }
        book.add_origin(
            credit.identity,
            monetary::Origin {
                kind: monetary::OriginKind::Commission,
                accepted_height: credit.applied_height,
            },
            credit.identity,
            monetary::Branch {
                parent: None,
                domain: credit.identity,
                origin: credit.identity,
                pool: credit.metadata.pool,
                kind: monetary::BranchKind::Reserve,
                shares: credit.metadata.units.units()?,
                economic_shares: Units::ZERO,
                lag_reward_weight: Units::ZERO,
                assets: credit.metadata.units.units()?,
            },
        )
    }

    pub(super) fn economic_sync(
        &self,
        book: &monetary::MonetaryBook,
        accounts: &mut BTreeMap<Id, PoolAccount>,
    ) -> Result<()> {
        for (id, pool) in accounts {
            pool.pool = Pool::new(
                book.pool_assets(*id, None)?,
                book.pool_economic_shares(*id)?,
            )?;
            pool.operator = book.pool_shares(*id, Some(Role::SelfBond))?;
            pool.delegation = book.pool_shares(*id, Some(Role::Delegation))?;
            pool.held = book
                .branches
                .values()
                .filter(|b| {
                    b.pool == *id
                        && matches!(
                            b.kind,
                            monetary::BranchKind::Held | monetary::BranchKind::Reserve
                        )
                })
                .try_fold(Units::ZERO, |sum, b| sum.checked_add(b.assets))?
                .checked_add(book.paged_held(*id))?;
            for ((carry_pool, _), carry) in &book.released_carries {
                if carry_pool == id {
                    pool.held = pool.held.checked_add(*carry)?;
                }
            }
            pool.unbonded = book
                .branches
                .values()
                .filter(|b| b.pool == *id && b.kind == monetary::BranchKind::Pending)
                .try_fold(Units::ZERO, |sum, b| sum.checked_add(b.assets))?;
        }
        Ok(())
    }

    pub(super) fn economic_assess(
        &self,
        book: &mut monetary::MonetaryBook,
        events: &[SeriousEventReference],
        snapshots: &BTreeMap<(Id, u64), monetary::Snapshot>,
        effective: &[Power],
    ) -> Result<()> {
        #[cfg(test)]
        let started = std::time::Instant::now();
        let mut inputs = Vec::with_capacity(events.len());
        for event in events {
            let snapshot = snapshots
                .get(&(event.validator, event.attribution_height))
                .ok_or(Reject::Context)?;
            inputs.push(monetary::AssessmentInput {
                order: monetary::EventOrder {
                    finalized_height: event.finalized_height,
                    identity: event.identity,
                },
                validator: event.validator,
                reference_height: event.attribution_height,
                basis: snapshot.basis.clone(),
                scopes: snapshot.scopes.clone(),
                paged: snapshot.paged.clone(),
            });
        }
        book.assess_batch_with_lag(inputs, &effective.iter().map(|p| p.pool).collect())?;
        #[cfg(test)]
        if !events.is_empty() {
            eprintln!(
                "S07 economic assessment: events={} elapsed_us={}",
                events.len(),
                started.elapsed().as_micros()
            );
        }
        Ok(())
    }

    pub(super) fn economic_apply_debit(
        &self,
        book: &mut monetary::MonetaryBook,
        debit: &EconomicDebit,
    ) -> Result<()> {
        self.economic_apply_debit_inner(book, debit, None)?;
        if self.config.retained_frontier() {
            book.append_economic_debit(debit)?;
        }
        Ok(())
    }

    /// Incomplete ordered proposal DATA only. Payout readiness comes from the
    /// last already authenticated block; a proposed timestamp cannot mature it.
    /// The caller discards this book and appends no accepted debit history.
    pub(super) fn economic_preview_debit(
        &self,
        book: &mut monetary::MonetaryBook,
        debit: &EconomicDebit,
    ) -> Result<()> {
        if !self.config.authority_continuity()
            || self.in_progress.is_none()
            || self.height != debit.height
            || self.history_record(self.height)?.is_some()
            || !matches!(
                debit.kind,
                EconomicDebitKind::Redeem { .. }
                    | EconomicDebitKind::RefundEntry { .. }
                    | EconomicDebitKind::Merge
            )
            || (matches!(debit.kind, EconomicDebitKind::Merge) && debit.payout_atoms == 0)
        {
            return Err(Reject::Context);
        }
        let prior = self
            .history_record(self.height.checked_sub(1).ok_or(Reject::Bounds)?)?
            .ok_or(Reject::Context)?;
        if prior.block == [0; 32] || (self.seconds, self.nanos) != (prior.seconds, prior.nanos) {
            return Err(Reject::Context);
        }
        self.economic_apply_debit_inner(book, debit, Some(prior.seconds))
    }

    /// One monetary reducer; only the private preview wrapper can supply the
    /// already authenticated predecessor time. Finalization still reads H itself.
    fn economic_apply_debit_inner(
        &self,
        book: &mut monetary::MonetaryBook,
        debit: &EconomicDebit,
        predecessor_seconds: Option<u64>,
    ) -> Result<()> {
        if debit.carry.get() >= cec_nam::dpos::Q {
            return Err(Reject::Bounds);
        }
        let paid = Units::from_atoms(debit.payout_atoms)?;
        let value = paid.checked_add(debit.carry)?;
        match debit.kind {
            EconomicDebitKind::ReserveBranches { count } => {
                if (count == 0 && !self.config.retained_history())
                    || value != Units::ZERO
                    || debit.input_units != Units::ZERO
                    || debit.second_nullifier.is_some()
                {
                    return Err(Reject::State);
                }
                if self.config.retained_history() {
                    if let Some(request) = self.request_record(debit.nullifier)? {
                        if request.statement != debit.statement
                            || request.requested_height != debit.height
                            || request.pending.pool != debit.pool
                            || request.pending.role != debit.role
                        {
                            return Err(Reject::Context);
                        }
                        if !matches!(request.mode, scheduler::RequestMode::Reserve { .. }) {
                            // NO_EXCESS has no withdrawn economic portion. Its
                            // internal zero pending placeholder has no exposure;
                            // the authenticated original still owns every origin
                            // and must be checked/prepared for the return duty.
                            let source = match &request.mode {
                                scheduler::RequestMode::Target(target)
                                    if target.withdrawn_units == Units::ZERO =>
                                {
                                    &target.original
                                }
                                _ => &request.pending,
                            };
                            self.economic_prepare_origins(book, source)?;
                        }
                    } else if count == 0 {
                        return Err(Reject::Context);
                    }
                }
                book.reserve_branches(count as usize)?;
                return Ok(());
            }
            EconomicDebitKind::Redeem { domain } => {
                let (original, effective, deadline, realized) = self.economic_exit_facts(domain)?;
                let seconds = match predecessor_seconds {
                    Some(seconds) => seconds,
                    None => {
                        self.history_record(debit.height)?
                            .ok_or(Reject::Context)?
                            .seconds
                    }
                };
                if original.pool != debit.pool
                    || original.role != debit.role
                    || !realized
                    || debit.height < effective
                    || u128::from(seconds) < original.maturity_seconds
                    || seconds <= deadline
                    || debit.input_units > original.units
                    || !self.claim_evidence_clear(&original, debit.height)?
                {
                    return Err(Reject::Authorization);
                }
                let paged = book.pay_paged_exit(debit.pool, domain)?;
                let branches = book
                    .branches
                    .iter()
                    .filter(|(_, b)| {
                        b.domain == domain
                            && b.pool == debit.pool
                            && b.kind == monetary::BranchKind::Held
                    })
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>();
                if branches.is_empty() && paged.is_none() {
                    return Err(Reject::Context);
                }
                let total = branches
                    .into_iter()
                    .try_fold(paged.unwrap_or(Units::ZERO), |sum, id| {
                        sum.checked_add(book.pay(id)?)
                    })?;
                if total != value || value > debit.input_units {
                    return Err(Reject::State);
                }
            }
            EconomicDebitKind::RefundEntry { source } => {
                let record = self.entry_record_checked(source)?.ok_or(Reject::Context)?;
                if record.pending.pool != debit.pool
                    || record.pending.role != debit.role
                    || record.refunded_height != Some(debit.height)
                {
                    return Err(Reject::State);
                }
                let domain = record.result.as_ref().ok_or(Reject::Context)?.identity()?;
                let branches = book
                    .branches
                    .iter()
                    .filter(|(_, b)| {
                        b.origin == source
                            && b.domain == domain
                            && b.kind == monetary::BranchKind::Pending
                    })
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>();
                let total = branches
                    .into_iter()
                    .try_fold(Units::ZERO, |sum, id| sum.checked_add(book.pay(id)?))?;
                if total != value || value != debit.input_units {
                    return Err(Reject::State);
                }
            }
            EconomicDebitKind::Merge => {
                if debit.input_units != value {
                    return Err(Reject::State);
                }
                book.debit_carry(debit.pool, debit.role, debit.input_units)?
            }
        }
        book.credit_carry(debit.pool, debit.role, debit.carry)
    }

    pub(super) fn economic_exit_facts(&self, domain: Id) -> Result<(Metadata, u64, u64, bool)> {
        if let Some(request) = self.request_record(domain)? {
            let result = request.result.as_ref().ok_or(Reject::Context)?;
            return Ok((
                result.metadata.clone(),
                result.effective_height,
                result.liability_deadline,
                request.realized,
            ));
        }
        if let Some(request) = self.request_by_move_residual(domain)? {
            if let scheduler::RequestMode::Move(movement) = &request.mode {
                if let Some(result) = &movement.result {
                    if let Some(activation) = self.move_activation(result.request)? {
                        if let Some(residual) =
                            result.residual_metadata(activation.maturity_seconds)?
                        {
                            if residual.exposures[0].history != domain {
                                return Err(Reject::State);
                            }
                            return Ok((
                                residual,
                                result.effective_height,
                                activation.liability_deadline,
                                request.realized,
                            ));
                        }
                    }
                }
            }
        }
        Err(Reject::Context)
    }

    pub(super) fn economic_owner_book_at(&self, height: u64) -> Result<monetary::MonetaryBook> {
        let mut cuts = self
            .serious_events
            .values()
            .filter(|event| event.finalized_height <= height)
            .map(|event| (event.validator, event.attribution_height))
            .collect::<BTreeSet<_>>();
        cuts.insert((*self.pools.keys().next().ok_or(Reject::State)?, height));
        let (mut book, snapshots) = self.reconstruct_monetary(&cuts)?;
        let events = self
            .serious_events
            .values()
            .filter(|event| event.finalized_height == height)
            .cloned()
            .collect::<Vec<_>>();
        self.economic_assess(&mut book, &events, &snapshots, &self.authority_at(height)?)?;
        Ok(book)
    }

    pub(super) fn economic_closure_at(
        &self,
        input: &Metadata,
        height: u64,
        seconds: u64,
        historical: bool,
    ) -> Result<Metadata> {
        if input.class != Class::Exit || !self.pools.contains_key(&input.pool) {
            return Err(Reject::Authorization);
        }
        let domain = self.economic_exit_domain(input)?;
        let (original, effective, deadline, realized) = self.economic_exit_facts(domain)?;
        if original != *input
            || !realized
            || height < effective
            || u128::from(seconds) < original.maturity_seconds
            || seconds <= deadline
            || !self.claim_evidence_clear(&original, height)?
        {
            return Err(Reject::Authorization);
        }
        self.check_move_clearance(&original, height, seconds, true)?;
        let assets = if historical {
            self.economic_assets(&self.economic_owner_book_at(height)?, &original)?
        } else {
            self.owned_assets(&original)?
        };
        let mut output = original;
        output.class = Class::Resolved;
        output.units = assets.into();
        output.encode()?;
        Ok(output)
    }

    pub(super) fn claim_evidence_clear(&self, metadata: &Metadata, height: u64) -> Result<bool> {
        if !self.config.pr01_h() {
            return Ok(!self.evidence.iter().any(|e| e.finalized_height <= height));
        }
        self.check_cohort(metadata)?;
        if self.config.retained_frontier() {
            if metadata.move_lineage != [0; 32] {
                let lot = self.move_by_identity(metadata.move_lineage)?;
                if self
                    .archived_move_source_portion(metadata.move_lineage)?
                    .is_none()
                {
                    // A just-emitted live result has not reached the immutable
                    // archive hook yet; derive its source from checked prior
                    // facts. Fresh canonical replay audits every archived fact.
                    self.move_source_portion(&lot)?;
                }
            }
        } else {
            let mut lineage = metadata.move_lineage;
            let mut visited = BTreeSet::new();
            while lineage != [0; 32] {
                if !visited.insert(lineage) {
                    return Err(Reject::Context);
                }
                lineage = self.move_by_identity(lineage)?.source.move_lineage;
            }
        }
        // Every accepted record has a terminal verified disposition. Missing
        // authenticated adjudication cannot establish innocence or clear a hold.
        for observed in self
            .evidence
            .iter()
            .filter(|e| e.finalized_height <= height)
        {
            if !self.evidence_verdicts.iter().any(|r| {
                r.finalized_height == observed.finalized_height
                    && r.verdict.identity == observed.identity
            }) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// H+1 source attribution only. Retained results and the chronological book
    /// reconstruct this cut for the complete normal timely-evidence window.
    /// Nothing here credits cash, issues shares, or grants reward weight.
    pub(super) fn economic_snapshot(
        &self,
        book: &monetary::MonetaryBook,
        pool: Id,
        height: u64,
        current: &[Power],
    ) -> Result<monetary::Snapshot> {
        let mut snapshot = book.snapshot(pool)?;
        if !current.iter().any(|p| p.pool == pool && p.power != 0) {
            return Ok(snapshot);
        }
        for (_, request) in
            self.requests_settled_at(height.checked_sub(1).ok_or(Reject::Bounds)?)?
        {
            let scheduler::RequestMode::Move(movement) = &request.mode else {
                continue;
            };
            let Some(lot) = &movement.result else {
                continue;
            };
            let Some(quote) = &lot.quote else {
                continue;
            };
            if lot.source.pool != pool
                || lot.settled_height.checked_add(1) != Some(height)
                || lot.effective_height != height.checked_add(1).ok_or(Reject::Bounds)?
            {
                continue;
            }
            let mut portion = None;
            self.visit_economic_portions(&lot.source, &mut |next| {
                if portion.replace(next).is_some() {
                    return Err(Reject::Context);
                }
                Ok(())
            })?;
            let origin = portion.ok_or(Reject::Context)?.origin;
            let destination = lot.destination_metadata()?.ok_or(Reject::State)?;
            let destination_domain = destination.exposures[0].history;
            let residual_domain = lot.residual_domain()?;
            let mut roots = BTreeSet::new();
            let mut destination_units = Units::ZERO;
            let mut residual_value = Units::ZERO;
            for (id, branch) in &book.branches {
                if branch.origin != origin {
                    continue;
                }
                if branch.domain == destination_domain {
                    if branch.pool != lot.destination
                        || branch.kind != monetary::BranchKind::Bonded(Role::Delegation)
                    {
                        return Err(Reject::State);
                    }
                    roots.insert(*id);
                    destination_units = destination_units.checked_add(branch.shares)?;
                } else if quote.residual != Units::ZERO && branch.domain == residual_domain {
                    if branch.pool != pool || branch.kind != monetary::BranchKind::Held {
                        return Err(Reject::State);
                    }
                    roots.insert(*id);
                    residual_value = residual_value.checked_add(branch.assets)?;
                }
            }
            // Later canonical H lots can re-apportion destination backing.
            // Historical source basis remains the immutable extracted X, while
            // physical coverage follows the original private quantity/roots.
            if destination_units != quote.destination_units
                || residual_value != quote.residual
                || roots.len() != 1 + usize::from(quote.residual != Units::ZERO)
                || quote.cost.checked_add(quote.residual)? != quote.assets
            {
                return Err(Reject::State);
            }
            let basis = snapshot.basis.entry(origin).or_insert(Units::ZERO);
            *basis = basis.checked_add(quote.assets)?;
            snapshot.scopes.entry(origin).or_default().extend(roots);
        }
        // Keep one canonical antichain per origin. An ancestor already covers
        // its physical descendants and never multiplies a single obligation.
        for roots in snapshot.scopes.values_mut() {
            let all = roots.clone();
            for root in &all {
                let mut parent = book.branches.get(root).ok_or(Reject::State)?.parent;
                for _ in 0..=book.branches.len() {
                    let Some(id) = parent else {
                        break;
                    };
                    if all.contains(&id) {
                        roots.remove(root);
                        break;
                    }
                    parent = book.branches.get(&id).ok_or(Reject::State)?.parent;
                }
            }
        }
        Ok(snapshot)
    }

    pub fn monetary_assessment(&self, validator: Id) -> Option<MonetaryAssessment> {
        let event = self
            .monetary
            .as_ref()?
            .events
            .values()
            .find(|event| event.validator == validator)?;
        let collected = event.collected().ok()?;
        Some(MonetaryAssessment {
            basis: event.basis,
            nominal: event.nominal,
            collected,
            debt: event.nominal.checked_sub(collected).ok()?,
        })
    }

    pub fn owned_assets(&self, metadata: &Metadata) -> Result<Units> {
        let book = self.monetary.as_ref().ok_or(Reject::Authorization)?;
        self.economic_assets(book, metadata)
    }

    pub(super) fn economic_assets(
        &self,
        book: &monetary::MonetaryBook,
        metadata: &Metadata,
    ) -> Result<Units> {
        let domain_assets = |domain: Id, kind: monetary::BranchKind| -> Result<Units> {
            let dense = book
                .branches
                .values()
                .filter(|b| b.domain == domain && b.pool == metadata.pool && b.kind == kind)
                .try_fold(Units::ZERO, |sum, b| sum.checked_add(b.assets))?;
            dense.checked_add(if kind == monetary::BranchKind::Held {
                book.paged_domain_assets(metadata.pool, domain)?
            } else {
                Units::ZERO
            })
        };
        if metadata.class == Class::Mature {
            return metadata.units.units();
        }
        if metadata.class == Class::PendingEntry {
            let record = self
                .entry_record_checked(metadata.reservation)?
                .ok_or(Reject::Context)?;
            if record.pending != *metadata {
                return Err(Reject::Context);
            }
            return book
                .branches
                .values()
                .filter(|b| {
                    b.origin == metadata.reservation
                        && !matches!(
                            b.kind,
                            monetary::BranchKind::Terminal | monetary::BranchKind::Paid
                        )
                })
                .try_fold(Units::ZERO, |sum, b| sum.checked_add(b.assets));
        }
        if metadata.class == Class::EntryResidual {
            let history = metadata.exposures.first().ok_or(Reject::Context)?.history;
            return domain_assets(history, monetary::BranchKind::Pending);
        }
        if metadata.class == Class::BondedReserve {
            return domain_assets(
                metadata.exposures.first().ok_or(Reject::Context)?.history,
                monetary::BranchKind::Reserve,
            );
        }
        if matches!(
            metadata.class,
            Class::Reserved | Class::ReserveReserved | Class::MoveReserved | Class::TargetReserved
        ) {
            let request = self
                .request_record(metadata.reservation)?
                .ok_or(Reject::Context)?;
            match &request.mode {
                scheduler::RequestMode::Target(target) => {
                    if request.result.is_none() {
                        return self.economic_assets(book, &target.original);
                    }
                    let held = domain_assets(metadata.reservation, monetary::BranchKind::Held)?;
                    if target.retained_units == Units::ZERO {
                        return Ok(held);
                    }
                    let retained = if target.withdrawn_units == Units::ZERO {
                        target.original.clone()
                    } else {
                        cec_nam::dpos::split_metadata(&target.original, target.retained_units)?
                            .remove(0)
                    };
                    return held.checked_add(self.economic_assets(book, &retained)?);
                }
                scheduler::RequestMode::Move(movement) => {
                    if let Some(result) = &movement.result {
                        if result.quote.is_none() {
                            return self.economic_source_assets(book, &result.source);
                        }
                        let destination = result.destination_metadata()?.ok_or(Reject::State)?;
                        return self.economic_assets(book, &destination)?.checked_add(
                            domain_assets(result.residual_domain()?, monetary::BranchKind::Held)?,
                        );
                    }
                }
                _ => {
                    if request.result.is_some() {
                        return domain_assets(metadata.reservation, monetary::BranchKind::Held);
                    }
                }
            }
            if metadata.class == Class::ReserveReserved {
                return domain_assets(
                    metadata.exposures.first().ok_or(Reject::Context)?.history,
                    monetary::BranchKind::Reserve,
                );
            }
        }
        if matches!(metadata.class, Class::Exit | Class::Resolved) {
            let domain = self.economic_exit_domain(metadata)?;
            return domain_assets(domain, monetary::BranchKind::Held);
        }
        self.economic_source_assets(book, metadata)
    }

    /// Value the original authenticated share portions against the supplied
    /// book, without following this request's later result. Prior move ancestry
    /// remains part of economic_portions and is never cleared or rewritten.
    fn economic_source_assets(
        &self,
        book: &monetary::MonetaryBook,
        metadata: &Metadata,
    ) -> Result<Units> {
        self.economic_source_assets_with_work(
            book,
            metadata,
            &mut retained_work::Limits::selected().candidate,
        )
    }
    fn economic_source_assets_with_work(
        &self,
        book: &monetary::MonetaryBook,
        metadata: &Metadata,
        work: &mut monetary_population::Work,
    ) -> Result<Units> {
        let quotes = book.source_quotes(metadata.pool, work)?;
        let mut sum = Units::ZERO;
        self.visit_economic_portions(metadata, &mut |portion| {
            let branch = self.economic_branch_with_source(
                book,
                &portion,
                metadata.pool,
                metadata.role,
                &quotes,
                work,
            )?;
            if portion.shares > branch.1.shares || branch.1.shares == Units::ZERO {
                return Err(Reject::Bounds);
            }
            let assets = Units::new(
                u64::try_from(
                    u128::from(branch.1.assets.get()) * u128::from(portion.shares.get())
                        / u128::from(branch.1.shares.get()),
                )
                .map_err(|_| Reject::Bounds)?,
            )?;
            sum = sum.checked_add(assets)?;
            Ok(())
        })?;
        Ok(sum)
    }

    pub(super) fn economic_branch(
        &self,
        book: &monetary::MonetaryBook,
        portion: &EconomicPortion,
        pool: Id,
        role: Role,
    ) -> Result<(Id, monetary::Branch)> {
        let mut branches = book.branches.iter().filter(|(_, branch)| {
            branch.origin == portion.origin
                && branch.domain == portion.domain
                && branch.pool == pool
                && branch.kind == monetary::BranchKind::Bonded(role)
        });
        let (id, branch) = branches.next().ok_or(Reject::Context)?;
        if branches.next().is_some() {
            return Err(Reject::State);
        }
        Ok((*id, branch.clone()))
    }

    fn economic_branch_with_source(
        &self,
        book: &monetary::MonetaryBook,
        portion: &EconomicPortion,
        pool: Id,
        role: Role,
        quotes: &BTreeMap<Id, monetary_population::FrozenValuation>,
        work: &mut monetary_population::Work,
    ) -> Result<(Id, monetary::Branch)> {
        if book.branches.values().any(|b| {
            b.origin == portion.origin
                && b.domain == portion.domain
                && b.pool == pool
                && b.kind == monetary::BranchKind::Bonded(role)
        }) {
            return self.economic_branch(book, portion, pool, role);
        }
        let (id, branch) = book
            .retained_priced_origin(portion.origin, quotes, work)?
            .ok_or(Reject::Context)?;
        if branch.origin != portion.origin
            || branch.domain != portion.domain
            || branch.pool != pool
            || branch.kind != monetary::BranchKind::Bonded(role)
        {
            return Err(Reject::Context);
        }
        Ok((id, branch))
    }
    /// Match immutable accepted history while permitting a freshly reduced
    /// Resolved amount. Original commitments and maturity are never rewritten.
    pub(super) fn economic_exit_domain(&self, metadata: &Metadata) -> Result<Id> {
        let same = |original: &Metadata| {
            let mut candidate = metadata.clone();
            candidate.class = Class::Exit;
            candidate.units = original.units;
            candidate == *original
        };
        if metadata.target_lineage != [0; 32] {
            let request = self
                .request_record(metadata.target_lineage)?
                .ok_or(Reject::Context)?;
            let result = request.result.as_ref().ok_or(Reject::Context)?;
            return if same(&result.metadata) {
                Ok(metadata.target_lineage)
            } else {
                Err(Reject::Context)
            };
        }
        if self.config.retained_frontier() {
            let domain = metadata.exposures.first().ok_or(Reject::Context)?.history;
            let request = self
                .request_by_move_residual(domain)?
                .ok_or(Reject::Context)?;
            let scheduler::RequestMode::Move(movement) = &request.mode else {
                return Err(Reject::State);
            };
            let result = movement.result.as_ref().ok_or(Reject::State)?;
            let activation = self
                .move_activation(result.request)?
                .ok_or(Reject::Context)?;
            let residual = result
                .residual_metadata(activation.maturity_seconds)?
                .ok_or(Reject::Context)?;
            return if same(&residual) {
                Ok(domain)
            } else {
                Err(Reject::Context)
            };
        }
        for (id, request) in &self.requests {
            if request
                .result
                .as_ref()
                .is_some_and(|result| same(&result.metadata))
            {
                return Ok(*id);
            }
            if let scheduler::RequestMode::Move(movement) = &request.mode {
                if let Some(result) = &movement.result {
                    let Some(activation) = self.move_activation(result.request)? else {
                        continue;
                    };
                    if let Some(residual) = result.residual_metadata(activation.maturity_seconds)? {
                        if same(&residual) {
                            return Ok(residual.exposures[0].history);
                        }
                    }
                }
            }
        }
        Err(Reject::Context)
    }
    pub fn locked_treasury(&self) -> Units {
        self.monetary.as_ref().map_or(Units::ZERO, |b| b.treasury)
    }

    pub fn penalty_outflows(&self) -> BTreeMap<Id, Units> {
        self.monetary
            .as_ref()
            .map_or_else(BTreeMap::new, |b| b.penalty_outflows.clone())
    }

    pub fn held_penalty_outflows(&self) -> BTreeMap<Id, Units> {
        self.monetary
            .as_ref()
            .map_or_else(BTreeMap::new, |book| book.held_penalty_outflows.clone())
    }

    pub(super) fn monetary_limits(&self) -> Result<monetary::Limits> {
        if self.config.retained_history() {
            let limits = retained_work::Limits::selected();
            return Ok(monetary::Limits {
                pools: MAX_LIVE_POOLS,
                origins: limits.complex_origins,
                branches: limits.branches,
                events: limits.events,
                liabilities: limits.liabilities,
            });
        }
        // A removal must not shrink the retained book's immutable decode limits.
        // The original selected population bounds every lifetime reward row.
        let selected = if self.config.live_registry() {
            32
        } else {
            self.genesis
                .partition()
                .pools()
                .iter()
                .filter(|pool| pool.selected)
                .count()
        };
        let pool_bound = if self.config.live_registry() {
            MAX_LIVE_POOLS
        } else {
            self.pools.len()
        };
        let accruals = (self.lifetime_native_height() as usize)
            .checked_mul(selected)
            .ok_or(Reject::Bounds)?;
        let origins = accruals
            .checked_add(MAX_CLAIMS)
            .and_then(|n| n.checked_add(self.genesis.partition().entitlements().len()))
            .ok_or(Reject::Bounds)?;
        Ok(monetary::Limits {
            pools: pool_bound,
            origins,
            branches: MAX_STATE_BYTES / 162,
            events: pool_bound,
            liabilities: MAX_STATE_BYTES / 92,
        })
    }

    pub(super) fn initial_monetary_book(&self) -> Result<monetary::MonetaryBook> {
        use monetary::{Branch, BranchKind, MonetaryBook, Origin, OriginKind};
        let mut book = MonetaryBook::new(self.monetary_limits()?);
        for entitlement in self.genesis.partition().entitlements() {
            let units = Units::from_atoms(entitlement.amount)?;
            book.add_origin(
                entitlement.identity,
                Origin {
                    kind: OriginKind::Genesis,
                    accepted_height: self.config.initial_height,
                },
                entitlement.identity,
                Branch {
                    parent: None,
                    origin: entitlement.identity,
                    domain: entitlement.identity,
                    pool: entitlement.pool,
                    kind: BranchKind::Bonded(entitlement.role),
                    shares: units,
                    economic_shares: units,
                    lag_reward_weight: Units::ZERO,
                    assets: units,
                },
            )?;
        }
        if self.config.retained_history() {
            let limits = retained_work::Limits::selected();
            book.enable_retained(monetary_retained::RetainedBook::open(
                &self
                    .retained_directory()
                    .ok_or(Reject::Context)?
                    .join("monetary"),
                Self::retained_store_identity(&self.genesis, self.config),
                Self::retained_page_context(&self.genesis, self.config),
                self.binding,
                monetary_population::Limits {
                    max_buckets: limits.weight_classes,
                    max_count_queries: limits.hamilton_queries,
                },
            )?)?;
            book.begin_retained_candidate();
        }
        Ok(book)
    }

    pub(super) fn commission_origin(&self, pool: Id, height: u64) -> Result<Id> {
        let block = self.history_record(height)?.ok_or(Reject::Context)?;
        if block
            .allocations
            .get(&pool)
            .is_none_or(|a| a.minted == Units::ZERO)
        {
            return Err(Reject::Context);
        }
        Ok(digest(
            b"CEC/DPoS/commission-economic-origin/v1",
            &[&self.binding, &pool, &height.to_le_bytes(), &block.block],
        ))
    }

    pub(super) fn economic_portions(&self, m: &Metadata) -> Result<Vec<EconomicPortion>> {
        let mut portions = Vec::new();
        self.visit_economic_portions(m, &mut |portion| {
            if self.config.retained_history()
                && portions.len() >= retained_work::Limits::selected().complex_origins
            {
                return Err(Reject::Bounds);
            }
            portions.push(portion);
            Ok(())
        })?;
        Ok(portions)
    }

    /// Read-only component observation of already installed canonical claim
    /// lineage. This does not adopt a preview or supply spending authority.
    #[cfg(feature = "local-fault-tests")]
    pub fn s07_component_economic_portion_count(&self, metadata: &Metadata) -> Result<usize> {
        self.economic_portion_count(metadata)
    }

    pub(super) fn economic_portion_count(&self, m: &Metadata) -> Result<usize> {
        let mut count = 0usize;
        self.visit_economic_portions(m, &mut |_| {
            count = count.checked_add(1).ok_or(Reject::Bounds)?;
            Ok(())
        })?;
        Ok(count)
    }

    /// Read-only consumers fold exact portions without retaining all origins.
    /// The callback can run before a later validation error; callers must keep
    /// its effects local until the complete traversal succeeds.
    pub(super) fn visit_economic_portions(
        &self,
        m: &Metadata,
        visitor: &mut dyn FnMut(EconomicPortion) -> Result<()>,
    ) -> Result<()> {
        if self.config.retained_frontier() && m.move_lineage != [0; 32] {
            if m.exposures.len() != 1 || m.role != Role::Delegation {
                return Err(Reject::Context);
            }
            let lot = self.move_by_identity(m.move_lineage)?;
            let mut portion = match self.archived_move_source_portion(m.move_lineage)? {
                Some(portion) => portion,
                None => self.move_source_portion(&lot)?,
            };
            let exposure = &m.exposures[0];
            if let Some(quote) = &lot.quote {
                let destination = lot.destination_metadata()?.ok_or(Reject::State)?;
                if m.pool != destination.pool
                    || exposure.history != destination.exposures[0].history
                    || exposure.basis > quote.destination_units
                {
                    return Err(Reject::Context);
                }
                portion.domain = exposure.history;
                portion.shares = exposure.basis.units()?;
            } else {
                portion.shares = Shares::from(portion.shares)
                    .exact_split(exposure.basis, lot.source.exposures[0].basis)?
                    .units()?;
            }
            return visitor(portion);
        }
        self.visit_economic_portions_inner(
            m,
            if self.config.retained_frontier() {
                1
            } else {
                self.requests.len() + 1
            },
            visitor,
        )
    }

    /// Exact single source fact authored by the ordinary Move reducer. Prior
    /// canonical Move facts make current work independent of lineage age;
    /// every original source/result remains retained for fresh replay.
    pub(super) fn move_source_portion(&self, lot: &MoveResult) -> Result<EconomicPortion> {
        let mut portion = None;
        self.visit_economic_portions(&lot.source, &mut |next| {
            if portion.replace(next).is_some() {
                return Err(Reject::Context);
            }
            Ok(())
        })?;
        portion.ok_or(Reject::Context)
    }
    fn visit_economic_portions_inner(
        &self,
        m: &Metadata,
        remaining: usize,
        visitor: &mut dyn FnMut(EconomicPortion) -> Result<()>,
    ) -> Result<()> {
        if !self.config.pr01_h() || remaining == 0 || m.exposures.len() != 1 {
            return Err(Reject::Context);
        }
        let exposure = &m.exposures[0];
        if m.move_lineage != [0; 32] {
            let lot = self.move_by_identity(m.move_lineage)?;
            if let Some(quote) = &lot.quote {
                // Direct moves are delegation-only and require exactly one
                // funding origin before that origin may be relabelled.
                let mut portion = None;
                self.visit_economic_portions_inner(&lot.source, remaining - 1, &mut |next| {
                    if portion.replace(next).is_some() {
                        return Err(Reject::Context);
                    }
                    Ok(())
                })?;
                let mut portion = portion.ok_or(Reject::Context)?;
                if m.role != Role::Delegation {
                    return Err(Reject::Context);
                }
                let destination = lot.destination_metadata()?.ok_or(Reject::State)?;
                if m.pool != destination.pool
                    || exposure.history != destination.exposures[0].history
                    || exposure.basis > quote.destination_units
                {
                    return Err(Reject::Context);
                }
                portion.domain = exposure.history;
                portion.shares = exposure.basis.units()?;
                return visitor(portion);
            }
            return self.visit_economic_portions_inner(
                &lot.source,
                remaining - 1,
                &mut |mut portion| {
                    portion.shares = Shares::from(portion.shares)
                        .exact_split(exposure.basis, lot.source.exposures[0].basis)?
                        .units()?;
                    visitor(portion)
                },
            );
        }
        if let Ok(entitlement) = self.entitlement(exposure.history) {
            if entitlement.pool != m.pool
                || entitlement.role != m.role
                || exposure.basis > Units::from_atoms(entitlement.amount)?
            {
                return Err(Reject::Context);
            }
            return visitor(EconomicPortion {
                origin: entitlement.identity,
                domain: entitlement.identity,
                shares: exposure.basis.units()?,
            });
        }
        if let Ok(entry) = self.entry_by_identity(exposure.history) {
            let result = entry.result.as_ref().ok_or(Reject::Context)?;
            let quote = result.quote.as_ref().ok_or(Reject::Context)?;
            if result.pending.pool != m.pool
                || result.pending.role != m.role
                || exposure.basis > quote.units
            {
                return Err(Reject::Context);
            }
            return visitor(EconomicPortion {
                origin: entry.pending.reservation,
                domain: exposure.history,
                shares: exposure.basis.units()?,
            });
        }
        let credit = self
            .commission_credit_record(m.pool, exposure.history)?
            .ok_or(Reject::Context)?;
        if credit.kind != CommissionKind::Shares
            || m.role != Role::SelfBond
            || exposure.basis > credit.metadata.units
        {
            return Err(Reject::Context);
        }
        let mut any = false;
        let mut total = Shares::ZERO;
        let mut visit_mint = |height: u64, minted: Units, block: Id| -> Result<()> {
            // Refuse an optional fractional split when it is proposed, never
            // at mandatory realization of an already accepted whole claim.
            let shares = Shares::from(minted)
                .exact_split(exposure.basis, credit.metadata.units)?
                .units()?;
            // This is the same exact origin domain as commission_origin;
            // the checked sparse row already owns the containing block bytes.
            let origin = digest(
                b"CEC/DPoS/commission-economic-origin/v1",
                &[&self.binding, &m.pool, &height.to_le_bytes(), &block],
            );
            visitor(EconomicPortion {
                origin,
                domain: origin,
                shares,
            })?;
            any = true;
            total = total.checked_add(shares)?;
            Ok(())
        };
        let mut sparse = false;
        if let Some(history) = &self.retained_blocks {
            if history
                .mint_count(m.pool, credit.from_height, credit.through_height)?
                .is_some()
            {
                sparse = true;
                let mut after = None;
                loop {
                    let rows = history
                        .mint_page(
                            m.pool,
                            credit.from_height,
                            credit.through_height,
                            after,
                            retained_blocks::HISTORY_PAGE_ROWS,
                        )?
                        .ok_or(Reject::State)?;
                    if rows.is_empty() {
                        break;
                    }
                    after = rows.last().map(|row| row.height);
                    for row in rows {
                        visit_mint(row.height, row.minted, row.block)?;
                    }
                    if after == Some(credit.through_height) {
                        break;
                    }
                }
            }
        }
        if !sparse {
            // Cold independently decoded sources build their sparse index in
            // this existing source traversal, never a second preparatory scan.
            for row in self.history_records(credit.from_height, credit.through_height) {
                let (height, block) = row?;
                let minted = block
                    .allocations
                    .get(&m.pool)
                    .map_or(Units::ZERO, |a| a.minted);
                if minted != Units::ZERO {
                    visit_mint(height, minted, block.block)?;
                }
            }
        }
        if total != exposure.basis || !any {
            return Err(Reject::State);
        }
        Ok(())
    }
}
