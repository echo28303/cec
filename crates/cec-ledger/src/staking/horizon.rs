//! CORE resource admission for accepted ownership continuations. These counters
//! reserve finite block work; they neither value assets nor grant spend authority.
use super::*;
use cec_nam::dpos::{Action, Statement};
use scheduler::{Request, RequestMode};

#[derive(Default)]
struct Work {
    steps: u32,
    active: u32,
    carries: u32,
    /// A pending move prepays the destination carry separately from the source.
    destination_carry: Option<Id>,
    unrequested: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a6_target_completion_work_reads_live_and_archived_selection() {
        // RESOURCE DATA: genuine fixture metadata, with a synthetic NO_EXCESS
        // request isolating lookup/counter behavior. No native inclusion or
        // proof/signing authority is claimed by these rows.
        let mut state = crate::staking::redelegation_fixture();
        let entitlement = state
            .genesis
            .partition()
            .entitlements()
            .iter()
            .find(|row| row.role == Role::Delegation)
            .unwrap()
            .identity;
        let original = state.initial_metadata(entitlement).unwrap();
        let pool = state.account(original.pool).unwrap().pool;
        let request_id = [217; 32];
        let target_atoms = cec_nam::supply::TOTAL_CEC as u64;
        let (retained_units, withdrawn_units) = target::select_private_target(
            pool.backing,
            pool.supply.into(),
            original.units,
            target_atoms,
        )
        .unwrap();
        assert_eq!(retained_units, original.units);
        assert_eq!(withdrawn_units, Shares::ZERO);
        let selection = TargetSelection {
            height: 1,
            operation_index: 0,
            quote_backing: pool.backing,
            quote_supply: pool.supply.into(),
            original_units: original.units,
            target_atoms,
            retained_units,
            withdrawn_units,
            source: request_id,
            original,
        };
        let lock = selection.owner_lock();
        let mut request = Request {
            pending: selection.pending().unwrap(),
            mode: RequestMode::Target(selection),
            statement: [218; 32],
            requested_height: 1,
            requested_seconds: 12,
            effective_height: None,
            result: None,
            realized: false,
        };
        state.config.local_profile = cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile();
        state.requests.insert(request_id, request.clone());
        let check = |state: &State| {
            let work = state.completion_work(&lock).unwrap();
            assert_eq!(
                (work.steps, work.active, work.carries, work.unrequested),
                (5, 1, 1, 0)
            );
            assert_eq!(work.destination_carry, None);
        };
        check(&state); // Pending native request is still in the live scheduler.
        let mut crossed = lock.clone();
        crossed.target_lineage[0] ^= 1;
        assert!(matches!(
            state.completion_work(&crossed),
            Err(Reject::Context)
        ));
        state.requests.remove(&request_id);
        assert!(matches!(state.completion_work(&lock), Err(Reject::Context)));

        let directory =
            std::env::temp_dir().join(format!("cec-target-completion-v2-{}", std::process::id()));
        assert!(!directory.exists());
        let context = crate::page_store::Context {
            network: [219; 32],
            config: [220; 32],
            genesis: [221; 32],
            profile: state.config.local_profile,
        };
        let mut archive = retained_operations::RetainedOperations::open(
            &directory,
            [222; 32],
            context,
            state.config,
        )
        .unwrap();
        request.realized = true;
        let mut limits = retained_work::Limits::selected();
        archive
            .put_request(
                request_id,
                &request,
                3,
                None,
                None,
                &mut limits.candidate,
                &mut limits.candidate_rows,
            )
            .unwrap();
        let cold = retained_operations::RetainedOperations::open(
            &directory,
            [222; 32],
            context,
            state.config,
        )
        .unwrap()
        .select(&archive.encode())
        .unwrap();
        state.retained_operations = Some(cold);
        check(&state); // Private realization may occur after the row is paged.
        assert!(matches!(
            state.completion_work(&crossed),
            Err(Reject::Context)
        ));
        drop(state);
        drop(archive);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn h_settled_move_keeps_wait_and_clock_until_authenticated_e() {
        // RESOURCE DATA only: synthetic lot/clock rows isolate admission debt.
        // Genuine common-state settlement/replay is checked by the joined path.
        let mut state = crate::staking::redelegation_fixture();
        state.config.local_profile = s07_profile();
        let entitlement = state
            .genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.role == Role::Delegation)
            .unwrap()
            .identity;
        let mut pending = state.initial_metadata(entitlement).unwrap();
        let destination = state
            .pool_ids()
            .into_iter()
            .find(|p| *p != pending.pool)
            .unwrap();
        let id = [211; 32];
        pending.class = Class::MoveReserved;
        pending.reservation = id;
        let quote = redelegation::convert(
            state.account(pending.pool).unwrap().pool,
            state.account(destination).unwrap().pool,
            pending.units.units().unwrap(),
        )
        .unwrap()
        .2;
        state.height = 5;
        state.seconds = 5;
        let mut request = Request {
            mode: RequestMode::Move(redelegation::MoveRecord {
                accepted_operation: 0,
                destination,
                result: None,
            }),
            statement: [212; 32],
            pending: pending.clone(),
            requested_height: 4,
            requested_seconds: 4,
            effective_height: Some(7),
            result: None,
            realized: false,
        };
        state.requests.insert(id, request.clone());
        let work = state.completion_work(&pending).unwrap();
        state
            .change_completion_work(pending.pool, pending.role, work, true)
            .unwrap();
        let promised = state.completion_block_reserve().unwrap();
        assert_eq!(promised, 18); // Seven steps, eight active, two wait, one clock.
        let lot = redelegation::MoveResult {
            key: [213; 32],
            request: id,
            statement: request.statement,
            source: pending.clone(),
            destination,
            settled_height: 5,
            effective_height: 7,
            vector: redelegation::vector_digest(&state.current),
            quote: Some(quote),
            refusal: None,
        };
        let RequestMode::Move(movement) = &mut request.mode else {
            unreachable!()
        };
        movement.result = Some(lot);
        state.requests.insert(id, request.clone());
        assert_eq!(state.completion_block_reserve().unwrap(), promised);
        state.seconds = u64::MAX / 2;
        state.halted_no_eligible = true;
        assert_eq!(state.move_activation(id).unwrap(), None);
        assert_eq!(state.completion_block_reserve().unwrap(), promised);

        state.halted_no_eligible = false;
        state.height = 7;
        state.seconds = 7;
        state.blocks.insert(
            7,
            scheduler::BlockRecord {
                seconds: 7,
                nanos: 1,
                block: [214; 32],
                evidence_hash: [215; 32],
                reward_atoms: 0,
                fee_atoms: 0,
                authority: redelegation::vector_digest(&state.current),
                allocations: BTreeMap::new(),
            },
        );
        state.history.insert(7, state.current.clone());
        let activation = state.move_activation(id).unwrap().unwrap();
        assert_eq!(state.completion_block_reserve().unwrap(), promised - 2);
        state.seconds = u64::try_from(activation.maturity_seconds).unwrap() - 1;
        assert_eq!(state.completion_block_reserve().unwrap(), promised - 2);
        state.seconds += 1;
        assert_eq!(state.completion_block_reserve().unwrap(), promised - 3);
        assert_eq!(state.completion_steps, 7);
        assert_eq!(
            state.account(pending.pool).unwrap().completion_carries[1],
            1
        );
        assert_eq!(state.account(destination).unwrap().completion_carries[1], 1);

        state.blocks.remove(&7);
        state.history.remove(&7);
        let RequestMode::Move(movement) = &mut request.mode else {
            unreachable!()
        };
        let no_move = movement.result.as_mut().unwrap();
        no_move.quote = None;
        no_move.refusal = Some(redelegation::MoveRefusal::Admission);
        state.requests.insert(id, request);
        assert_eq!(state.completion_block_reserve().unwrap(), promised - 3);
    }
}
impl State {
    fn completion_work(&self, metadata: &Metadata) -> Result<Work> {
        if metadata.class == Class::PendingEntry {
            return Ok(Work {
                steps: 6,
                active: 1,
                carries: 2,
                destination_carry: None,
                unrequested: 0,
            });
        }
        if metadata.class == Class::EntryResidual {
            return Ok(Work {
                steps: 1,
                active: 0,
                carries: 1,
                destination_carry: None,
                unrequested: 0,
            });
        }
        if metadata.class == Class::MoveReserved {
            let request = self
                .requests
                .get(&metadata.reservation)
                .ok_or(Reject::Context)?;
            let RequestMode::Move(movement) = &request.mode else {
                return Err(Reject::Context);
            };
            if request.pending != *metadata || movement.destination == metadata.pool {
                return Err(Reject::Context);
            }
            // One realization, four future destination exit steps and two
            // source-residual steps. Neither a zero residual nor a NO_MOVE
            // result releases this prepaid work before private realization.
            return Ok(Work {
                steps: 7,
                active: 1,
                carries: 1,
                destination_carry: Some(movement.destination),
                unrequested: 0,
            });
        }
        let (steps, active, carries) = match metadata.class {
            Class::BondedReserve => {
                // Existing direct legacy credits remain outside the captured
                // withdrawal lane. Public class labels cannot create its debt.
                let captured = match metadata.exposures.first() {
                    Some(e) => self
                        .find_reserve_result(e.history)?
                        .is_some_and(|r| r.metadata().is_ok_and(|m| m == *metadata)),
                    None => false,
                };
                if captured { (4, 0, 1) } else { (0, 0, 0) }
            }
            Class::Reserved | Class::ReserveReserved => (3, 0, 1),
            Class::Exit => (2, 0, 1),
            Class::Resolved => (1, 0, 1),
            Class::Mature if self.config.pr01_h() && metadata.units == Units::ZERO => (0, 0, 0),
            Class::Mature => (0, 0, 1),
            Class::Active
                if metadata.target_lineage != [0; 32]
                    || metadata.move_lineage != [0; 32]
                    || metadata
                        .exposures
                        .first()
                        .is_some_and(|e| self.entry_by_identity(e.history).is_ok()) =>
            {
                (4, 1, 1)
            }
            Class::TargetReserved => {
                let selection = self
                    .target_selection_checked(metadata.reservation)?
                    .ok_or(Reject::Context)?;
                if selection.owner_lock() != *metadata {
                    return Err(Reject::Context);
                }
                let retained = u32::from(selection.retained_units != Units::ZERO);
                let withdrawn = u32::from(selection.withdrawn_units != Units::ZERO);
                (
                    1 + 4 * retained + 2 * withdrawn,
                    retained,
                    retained + withdrawn,
                )
            }
            _ => (0, 0, 0),
        };
        Ok(Work {
            steps,
            active,
            carries,
            destination_carry: None,
            unrequested: u32::from(metadata.class == Class::BondedReserve && steps != 0),
        })
    }
    fn change_completion_work(
        &mut self,
        pool: Id,
        role: Role,
        work: Work,
        add: bool,
    ) -> Result<()> {
        let change = |old: u32, amount: u32| {
            if add {
                old.checked_add(amount)
            } else {
                old.checked_sub(amount)
            }
            .ok_or(Reject::Bounds)
        };
        self.completion_steps = change(self.completion_steps, work.steps)?;
        self.completion_active = change(self.completion_active, work.active)?;
        self.completion_unrequested = change(self.completion_unrequested, work.unrequested)?;
        let index = usize::from(role == Role::Delegation);
        let p = self.account_mut(pool)?;
        p.completion_carries[index] = change(p.completion_carries[index], work.carries)?;
        if let Some(destination) = work.destination_carry {
            let p = self.account_mut(destination)?;
            p.completion_carries[index] = change(p.completion_carries[index], 1)?;
        }
        Ok(())
    }
    pub(super) fn apply_completion_transition(
        &mut self,
        before: &State,
        statement: &Statement,
        conservative: bool,
    ) -> Result<()> {
        if !self.config.reserve_withdrawal() {
            return Ok(());
        }
        match statement.action {
            Action::CaptureReserve => {
                let pool = statement.reserve_selection.ok_or(Reject::Encoding)?.pool;
                if conservative || before.account(pool)?.commission.reserve != Units::ZERO {
                    self.change_completion_work(
                        pool,
                        Role::SelfBond,
                        Work {
                            steps: 5,
                            active: 0,
                            carries: 1,
                            destination_carry: None,
                            unrequested: 1,
                        },
                        true,
                    )?;
                }
            }
            Action::RealizeReserve => {
                let result = before.reserve_result_by_identity(statement.entitlement)?;
                self.change_completion_work(
                    result.pool,
                    Role::SelfBond,
                    Work {
                        steps: 5,
                        active: 0,
                        carries: 1,
                        destination_carry: None,
                        unrequested: 1,
                    },
                    false,
                )?;
            }
            _ => (),
        }
        for input in &statement.inputs {
            self.change_completion_work(
                input.pool,
                input.role,
                before.completion_work(input)?,
                false,
            )?;
        }
        for (_, output) in &statement.outputs {
            let work = if conservative && output.class == Class::TargetReserved {
                // Prepared target quotes can change before canonical execution.
                Work {
                    steps: 7,
                    active: 1,
                    carries: 2,
                    destination_carry: None,
                    unrequested: 0,
                }
            } else {
                self.completion_work(output)?
            };
            self.change_completion_work(output.pool, output.role, work, true)?;
        }
        Ok(())
    }
    fn completion_wait(&self, request: &Request) -> Result<usize> {
        // A successful H economic result is final without being activated.
        // Only the retained authenticated E observation can retire this wait.
        let activated = match &request.mode {
            RequestMode::Move(movement) => match &movement.result {
                Some(result) if result.quote.is_some() => {
                    self.move_activation(result.request)?.is_some()
                }
                Some(_) => true, // Pre-emission NO_MOVE starts no E clock.
                None => false,
            },
            _ => request.finished(),
        };
        if activated
            || request.pending.units == Units::ZERO
            || matches!(request.mode, RequestMode::Reserve { .. })
        {
            return Ok(0);
        }
        let effective = match request.effective_height {
            Some(height) => height,
            None => {
                let offset = request
                    .requested_height
                    .checked_sub(self.config.initial_height)
                    .ok_or(Reject::Context)?;
                self.config
                    .initial_height
                    .checked_add(
                        (offset / self.config.epoch_blocks() + 1)
                            .checked_mul(self.config.epoch_blocks())
                            .ok_or(Reject::Bounds)?,
                    )
                    .and_then(|h| h.checked_add(1))
                    .ok_or(Reject::Bounds)?
            }
        };
        usize::try_from(effective.saturating_sub(self.height)).map_err(|_| Reject::Bounds)
    }
    fn completion_clock_pending(&self, request: &Request) -> Result<bool> {
        if request.pending.units == Units::ZERO {
            return Ok(false);
        }
        match &request.mode {
            RequestMode::Move(movement) => match &movement.result {
                None => Ok(true),
                Some(result) if result.quote.is_none() => Ok(false),
                Some(result) => {
                    Ok(self
                        .move_activation(result.request)?
                        .is_none_or(|activation| {
                            activation.maturity_seconds > u128::from(self.seconds)
                                || u128::from(activation.liability_deadline)
                                    >= u128::from(self.seconds)
                        }))
                }
            },
            _ => Ok(request
                .result
                .as_ref()
                .is_none_or(|r| r.metadata.maturity_seconds > u128::from(self.seconds))),
        }
    }
    /// Future CORE blocks reserved for accepted transitions, possible same-role
    /// carry merges, latent retained SHARE exits and immutable scheduled waits.
    pub fn completion_block_reserve(&self) -> Result<usize> {
        if !self.config.reserve_withdrawal() {
            return Ok(0);
        }
        let mut required = (self.completion_steps as usize)
            .checked_add(self.completion_unrequested as usize)
            .ok_or(Reject::Bounds)?;
        for pool in self.pools.values() {
            for carries in pool.completion_carries {
                required = required
                    .checked_add(carries.saturating_sub(1) as usize)
                    .ok_or(Reject::Bounds)?;
            }
        }
        required = required
            .checked_add(
                (self.completion_active as usize)
                    .checked_mul((self.config.epoch_blocks() + 3) as usize)
                    .ok_or(Reject::Bounds)?,
            )
            .ok_or(Reject::Bounds)?;
        for request in self.requests.values() {
            let clock = usize::from(self.completion_clock_pending(request)?);
            required = required
                .checked_add(self.completion_wait(request)?)
                .and_then(|n| n.checked_add(clock))
                .ok_or(Reject::Bounds)?;
        }
        for r in self.entries.values().filter(|r| r.result.is_none()) {
            let effective = r.effective_height.unwrap_or(
                self.config.initial_height
                    + ((r.accepted_height - self.config.initial_height)
                        / self.config.epoch_blocks()
                        + 1)
                        * self.config.epoch_blocks()
                    + 1,
            );
            required = required
                .checked_add(
                    usize::try_from(effective.saturating_sub(self.height))
                        .map_err(|_| Reject::Bounds)?,
                )
                .ok_or(Reject::Bounds)?;
        }
        Ok(required)
    }
    /// Read-only proposal resource preview; this creates no finalized block,
    /// timestamp, result, authority update or serializable state.
    pub fn check_completion_horizon_at(&self, height: u64, extra: usize) -> Result<()> {
        if !self.config.reserve_withdrawal() || self.config.native_financial() {
            return Ok(());
        }
        if height < self.height || height > self.height.checked_add(1).ok_or(Reject::Bounds)? {
            return Err(Reject::Context);
        }
        let mut preview = self.clone();
        preview.height = height;
        preview.check_completion_horizon(extra)
    }
    /// Read-only resource preview at a supplied prospective consensus time.
    /// This cannot authorize a proof prepared before current maturity readiness.
    pub fn check_completion_horizon_at_time(
        &self,
        height: u64,
        seconds: u64,
        nanos: u32,
        extra: usize,
    ) -> Result<()> {
        if !self.config.reserve_withdrawal() || self.config.native_financial() {
            return Ok(());
        }
        if height < self.height
            || height > self.height.checked_add(1).ok_or(Reject::Bounds)?
            || nanos >= 1_000_000_000
            || (seconds, nanos) < (self.seconds, self.nanos)
        {
            return Err(Reject::Context);
        }
        let mut preview = self.clone();
        preview.height = height;
        preview.seconds = seconds;
        preview.nanos = nanos;
        preview.check_completion_horizon(extra)
    }
    /// Extra already-retained block obligations can share this same allowance.
    pub fn check_completion_horizon(&self, extra: usize) -> Result<()> {
        if !self.config.reserve_withdrawal() || self.config.native_financial() {
            return Ok(());
        }
        let terminal = self
            .config
            .initial_height
            .checked_add(self.lifetime_native_height() - 1)
            .ok_or(Reject::Bounds)?;
        let remaining = terminal.checked_sub(self.height).ok_or(Reject::Bounds)?;
        let required = self
            .completion_block_reserve()?
            .checked_add(extra)
            .ok_or(Reject::Bounds)?;
        if u64::try_from(required).map_err(|_| Reject::Bounds)? > remaining {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
    pub(super) fn validate_completion_counters(&self) -> Result<()> {
        let mut carries = 0u32;
        for pool in self.pools.values() {
            for count in pool.completion_carries {
                if count as usize > MAX_CLAIMS {
                    return Err(Reject::Bounds);
                }
                carries = carries.checked_add(count).ok_or(Reject::Bounds)?;
            }
        }
        if self
            .completion_steps
            .checked_add(carries)
            .ok_or(Reject::Bounds)?
            > self.reserved_slots
            || self
                .completion_active
                .checked_mul(4)
                .ok_or(Reject::Bounds)?
                > self.completion_steps
            || self.completion_unrequested > self.completion_steps
            || (!self.config.reserve_withdrawal()
                && (self.completion_steps != 0
                    || self.completion_active != 0
                    || self.completion_unrequested != 0
                    || carries != 0))
        {
            return Err(Reject::State);
        }
        Ok(())
    }
    pub(super) fn check_completion_statement(&self, statement: &Statement) -> Result<()> {
        if !self.config.reserve_withdrawal() {
            return Ok(());
        }
        let mut projected = self.clone();
        if projected.in_progress.is_none() && statement.action != Action::AdoptCommission {
            projected.height = projected.height.checked_add(1).ok_or(Reject::Bounds)?;
        }
        if statement.action == Action::Deposit {
            projected.accept_entry(
                statement.entitlement,
                [1; 32],
                statement.outputs[0].1.clone(),
            )?;
        }
        if matches!(
            statement.action,
            Action::RequestExit
                | Action::RequestTarget
                | Action::RequestReserve
                | Action::RequestMove
        ) {
            let id = statement.nullifiers[0].bytes();
            let (mode, mut pending) = if statement.action == Action::RequestTarget {
                let selected = projected.select_target(
                    &statement.inputs[0],
                    statement.target_atoms.ok_or(Reject::Encoding)?,
                    id,
                    0,
                )?;
                let pending = selected.pending()?;
                (RequestMode::Target(selected), pending)
            } else {
                let mode = match statement.action {
                    Action::RequestReserve => RequestMode::Reserve {
                        result: statement.inputs[0].exposures[0].history,
                    },
                    Action::RequestMove => RequestMode::Move(redelegation::MoveRecord {
                        accepted_operation: 0,
                        destination: statement.move_destination.ok_or(Reject::Encoding)?,
                        result: None,
                    }),
                    _ => RequestMode::Fixed,
                };
                (
                    mode,
                    statement.outputs.last().ok_or(Reject::Encoding)?.1.clone(),
                )
            };
            if statement.action == Action::RequestTarget {
                // The worst prospective target has a nonempty exit even when
                // today's quote says NO_EXCESS. This placeholder is not encoded.
                pending.units = statement.inputs[0].units;
            }
            // Inactive, never-emitted pools become effective within this same
            // block. No timestamp/result is fabricated by this resource fold.
            let immediate = !projected.current.iter().any(|p| p.pool == pending.pool)
                && !projected
                    .schedules
                    .values()
                    .any(|s| s.powers.iter().any(|p| p.pool == pending.pool));
            projected.requests.insert(
                id,
                Request {
                    mode,
                    statement: [0; 32],
                    pending,
                    requested_height: projected.height,
                    requested_seconds: projected.seconds,
                    effective_height: immediate.then_some(projected.height),
                    result: None,
                    realized: false,
                },
            );
        }
        projected.apply_completion_transition(self, statement, true)?;
        projected.check_completion_horizon(0)
    }
}
