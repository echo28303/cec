use super::*;
use cec_nam::dpos::{Action, Artifacts, CheckedClaim, Metadata, Statement, split_metadata};

#[derive(Clone, PartialEq, Eq)]
pub struct ClaimEffects {
    pub native_commitment: Option<FieldBytes>,
    pub payout_atoms: u64,
    pub outputs: Vec<FieldBytes>,
}
impl State {
    /// Public facts for owner composition. These do not grant acceptance.
    pub fn requested_metadata(
        &self,
        input: &Metadata,
        units: impl Into<Shares>,
        request: Id,
    ) -> Result<Vec<Metadata>> {
        let units = units.into();
        if !input.class.is_shares()
            || !self.pools.contains_key(&input.pool)
            || (input.role == Role::SelfBond && !self.config.operator_share_exits())
            || units == Units::ZERO
            || units > input.units
            || request == [0; 32]
        {
            return Err(Reject::Authorization);
        }
        self.check_cohort(input)?;
        let mut outputs = if units == input.units {
            vec![input.clone()]
        } else {
            split_metadata(input, input.units.checked_sub(units)?)?
        };
        let pending = outputs.last_mut().ok_or(Reject::State)?;
        pending.class = Class::Reserved;
        pending.reservation = request;
        pending.encode()?;
        let pending = pending.clone();
        if self.config.pr01_h() {
            let mut book = self.monetary.clone().ok_or(Reject::State)?;
            for (id, request) in self.requests.iter().filter(|(_, r)| {
                self.economically_pending(r)
                    && r.pending.units != Units::ZERO
                    && !matches!(r.mode, scheduler::RequestMode::Reserve { .. })
            }) {
                self.economic_take(&mut book, &request.pending, *id, monetary::BranchKind::Held)?;
            }
            if outputs.len() == 2 {
                book.reserve_branches(
                    self.economic_portion_count(&pending)?
                        .checked_mul(2)
                        .ok_or(Reject::Bounds)?,
                )?;
            }
            self.economic_take(&mut book, &pending, request, monetary::BranchKind::Held)?;
            let mut accounts = self.pools.clone();
            self.economic_sync(&book, &mut accounts)?;
            let operator = accounts
                .keys()
                .map(|id| Ok((*id, book.pool_assets(*id, Some(Role::SelfBond))?)))
                .collect::<Result<BTreeMap<_, _>>>()?;
            let mut prospective = registry::select_all_with_operator_assets(
                &accounts,
                &self.current.iter().map(|p| p.pool).collect(),
                &self.live,
                &operator,
                false,
            )?;
            self.exclude_tombstones(&mut prospective, self.height)?;
            self.validate_fixed_members(&prospective)?;
            return Ok(outputs);
        }
        // Pending exits reserve their actual role without changing the effective
        // financial book. A self-bond shortfall removes eligibility, not ownership.
        let mut accounts = self.pools.clone();
        for r in self
            .requests
            .values()
            .filter(|r| self.economically_pending(r) && r.pending.units != Units::ZERO)
        {
            let p = accounts.get_mut(&r.pending.pool).ok_or(Reject::State)?;
            p.pool = p.pool.exit(r.pending.units)?.0;
            p.debit_role(r.pending.role, r.pending.units)?;
        }
        let p = accounts.get_mut(&input.pool).ok_or(Reject::State)?;
        p.pool = p.pool.exit(units)?.0;
        p.debit_role(input.role, units)?;
        let prospective = registry::select_all(
            &accounts,
            &self.current.iter().map(|p| p.pool).collect(),
            &self.live,
        )?;
        if self.config.funded_entry() {
            self.validate_fixed_members(&prospective)?;
        }
        Ok(outputs)
    }
    /// Entire accepted captured asset claim; this never quotes or exits shares.
    pub fn requested_reserve_metadata(&self, input: &Metadata, request: Id) -> Result<Metadata> {
        if !self.config.reserve_withdrawal()
            || input.class != Class::BondedReserve
            || request == [0; 32]
        {
            return Err(Reject::Authorization);
        }
        self.check_cohort(input)?;
        let result = self.reserve_result_by_identity(input.exposures[0].history)?;
        if result.metadata()? != *input || result.realized_height.is_none() {
            return Err(Reject::Context);
        }
        // Completion work is protected by the common post-transition horizon
        // rank, including accepted carries and unrelated outstanding claims.
        let mut pending = input.clone();
        pending.class = Class::ReserveReserved;
        pending.reservation = request;
        pending.encode()?;
        Ok(pending)
    }
    /// Audit accepted request ownership without consulting current clearance.
    pub fn historical_reserve_request(&self, request: Id) -> Result<(Id, u64, Metadata)> {
        self.validate_durable_for_read()?;
        let r = self.request_record(request)?.ok_or(Reject::Context)?;
        let scheduler::RequestMode::Reserve { result } = r.mode else {
            return Err(Reject::Context);
        };
        Ok((
            r.statement,
            r.requested_height,
            self.reserve_result_by_identity(result)?.metadata()?,
        ))
    }
    pub(super) fn check_cohort(&self, m: &Metadata) -> Result<()> {
        let p = self.account(m.pool)?;
        if m.move_lineage != [0; 32] {
            return self.check_move_cohort(m);
        }
        if m.exposures.len() != 1 {
            return Err(Reject::Context);
        }
        let e = &m.exposures[0];
        if e.accounted != Units::ZERO
            || e.paid != Units::ZERO
            || e.debt != Units::ZERO
            || ((m.class.is_shares()
                || matches!(
                    m.class,
                    Class::Reserved | Class::TargetReserved | Class::MoveReserved
                ))
                && e.basis != m.units)
        {
            return Err(Reject::Context);
        }
        // A captured Reserve has its own typed accepted history. It cannot be
        // relabelled as a SHARE cohort or a legacy commission Reserve credit.
        if let Some(result) = self.find_reserve_result(e.history)? {
            if !self.config.reserve_withdrawal()
                || m.role != Role::SelfBond
                || !matches!(
                    m.class,
                    Class::BondedReserve | Class::ReserveReserved | Class::Exit | Class::Resolved
                )
                || result.pool != m.pool
                || result.amount != m.units
                || e.basis != result.amount
                || result.realized_height.is_none()
                || !self.source_consumed_checked(result.identity)?
                || !self.source_consumed_checked(result.source)?
                || (m.target_lineage != [0; 32]
                    && !(self.config.pr01_h() && matches!(m.class, Class::Exit | Class::Resolved)))
                || (matches!(m.class, Class::BondedReserve | Class::ReserveReserved)
                    && m.effective_height != result.origin_height)
            {
                return Err(Reject::Context);
            }
            return Ok(());
        }
        if matches!(m.class, Class::BondedReserve | Class::ReserveReserved) {
            return Err(Reject::Context);
        }
        if self.check_entry_cohort(m)? {
            return Ok(());
        }
        if self.config.pr01_h() {
            if let Ok(origin) = self.entitlement(e.history) {
                if origin.pool != m.pool
                    || origin.role != m.role
                    || e.basis > Units::from_atoms(origin.amount)?
                    || ((m.class.is_shares() || m.class.is_reserved())
                        && m.effective_height != self.config.initial_height)
                {
                    return Err(Reject::Context);
                }
                return Ok(());
            }
        }
        if e.history == p.cohort {
            return if self.config.pr01_h() {
                // A shared pre-P2 pool cohort cannot identify which original
                // economic interest owns a fixed debt or a later deposit.
                Err(Reject::Context)
            } else {
                Ok(())
            };
        }
        // Only an accepted SHARE prefix can introduce another history. Proof
        // membership and the predecessor relation retain its exact private chain;
        // its finite original basis cannot be inflated or relabelled Delegation.
        let c = self
            .commission_credit_record(m.pool, e.history)?
            .ok_or(Reject::Context)?;
        if !self.config.operator_share_exits()
            || m.role != Role::SelfBond
            || c.kind != CommissionKind::Shares
            || c.identity != e.history
            || c.metadata.pool != m.pool
            || c.metadata.role != Role::SelfBond
            || c.metadata.exposures
                != vec![cec_nam::dpos::Exposure::new(c.identity, c.metadata.units)]
            || !self.source_consumed_checked(c.identity)?
            || e.basis > c.metadata.units
            || ((m.class.is_shares()
                || matches!(
                    m.class,
                    Class::Reserved | Class::TargetReserved | Class::MoveReserved
                ))
                && m.effective_height != c.metadata.effective_height)
        {
            return Err(Reject::Context);
        }
        Ok(())
    }
    pub fn realized_metadata(&self, input: &Metadata) -> Result<Metadata> {
        if !matches!(input.class, Class::Reserved | Class::ReserveReserved) {
            return Err(Reject::Authorization);
        }
        let r = self
            .request_record(input.reservation)?
            .ok_or(Reject::Authorization)?;
        if !matches!(
            r.mode,
            scheduler::RequestMode::Fixed | scheduler::RequestMode::Reserve { .. }
        ) || r.realized
            || &r.pending != input
        {
            return Err(Reject::Conflict);
        }
        r.result
            .as_ref()
            .map(|r| r.metadata.clone())
            .ok_or(Reject::Authorization)
    }
    pub fn redeemed_metadata(&self, input: &Metadata) -> Result<(Metadata, u64)> {
        if self.config.pr01_h() {
            if input.class != Class::Resolved {
                return Err(Reject::Authorization);
            }
            let domain = self.economic_exit_domain(input)?;
            let (original, _, _, _) = self.economic_exit_facts(domain)?;
            let current = self.economic_closure_at(&original, self.height, self.seconds, false)?;
            if current.units > input.units || input.units > original.units {
                return Err(Reject::Context);
            }
            return Self::redemption_output(&current);
        }
        let exit = Self::redemption_exit(input)?;
        // Resolved is not a readiness waiver. Recheck the immutable realized
        // result, original maturity/deadline, current cohort and zero liability
        // under current evidence before accepting any payout. The checked claim
        // additionally proves membership of the accepted Settle output.
        if self.closure_metadata(&exit)? != *input {
            return Err(Reject::Context);
        }
        Self::redemption_output(input)
    }
    /// Audit an already included redemption at its retained canonical block.
    /// The caller must independently establish accepted Settle/Redeem lineage,
    /// proof, native output and inclusion; this grants no current payout permit.
    pub fn historical_redeemed_metadata(
        &self,
        input: &Metadata,
        height: u64,
    ) -> Result<(Metadata, u64)> {
        if self.config.pr01_h() {
            if input.class != Class::Resolved {
                return Err(Reject::Authorization);
            }
            let domain = self.economic_exit_domain(input)?;
            let debits = self.economic_debits_at(height)?;
            let debit=debits.iter().find(|debit|matches!(debit.kind,monetary_state::EconomicDebitKind::Redeem{domain:recorded}if recorded==domain) && debit.input_units==input.units).ok_or(Reject::Context)?;
            let mut output = input.clone();
            output.units = Units::from_atoms(debit.payout_atoms)?
                .checked_add(debit.carry)?
                .into();
            return Self::redemption_output(&output);
        }
        let exit = Self::redemption_exit(input)?;
        if self.historical_closure_metadata(&exit, height)? != *input {
            return Err(Reject::Context);
        }
        Self::redemption_output(input)
    }
    fn redemption_exit(input: &Metadata) -> Result<Metadata> {
        if input.class != Class::Resolved {
            return Err(Reject::Authorization);
        }
        let mut exit = input.clone();
        exit.class = Class::Exit;
        Ok(exit)
    }
    fn redemption_output(input: &Metadata) -> Result<(Metadata, u64)> {
        let (atoms, carry) = input.units.units()?.atoms_and_carry();
        Ok((
            Metadata {
                pool: input.pool,
                role: input.role,
                class: Class::Mature,
                units: carry.into(),
                effective_height: input.effective_height,
                maturity_seconds: 0,
                reservation: [0; 32],
                target_lineage: [0; 32],
                move_lineage: [0; 32],
                exposures: vec![],
            },
            atoms,
        ))
    }
    pub fn merged_metadata(&self, a: &Metadata, b: &Metadata) -> Result<(Metadata, u64)> {
        if !self.pools.contains_key(&a.pool)
            || a.pool != b.pool
            || a.role != b.role
            || a.class != Class::Mature
            || b.class != Class::Mature
        {
            return Err(Reject::Authorization);
        }
        a.encode()?;
        b.encode()?;
        let (atoms, carry) = a.units.checked_add(b.units)?.units()?.atoms_and_carry();
        let mut output = a.clone();
        output.units = carry.into();
        output.effective_height = a.effective_height.max(b.effective_height);
        Ok((output, atoms))
    }
    pub fn check(&self, s: &Statement) -> Result<()> {
        self.check_at(s, self.checkpoint())
    }
    fn check_at(&self, s: &Statement, checkpoint: Id) -> Result<()> {
        if self.config.reward_only()
            || (!self.config.funded_entry()
                && self.config.native_commission_shares()
                && (s.action != Action::Adopt || s.commission_selection.is_none()))
            || (!self.config.funded_entry()
                && self.config.native_reserve_capture()
                && !matches!(s.action, Action::CaptureReserve | Action::RealizeReserve))
            || (self.config.native_financial()
                && !self.config.funded_entry()
                && !self.config.native_commission_shares()
                && !self.config.native_reserve_capture()
                && !matches!(s.action, Action::Adopt | Action::RequestExit))
        {
            return Err(Reject::Authorization);
        }
        s.encode()?;
        if matches!(
            s.action,
            Action::Deposit | Action::RealizeEntry | Action::RefundEntry
        ) && !self.config.funded_entry()
        {
            return Err(Reject::Authorization);
        }
        if matches!(s.action, Action::RequestMove | Action::RealizeMove)
            && !self.config.reserve_withdrawal()
        {
            return Err(Reject::Authorization);
        }
        if s.action == Action::RequestReserve && !self.config.reserve_withdrawal() {
            return Err(Reject::Authorization);
        }
        if matches!(s.action, Action::RequestTarget | Action::RealizeTarget)
            && !self.config.target_withdrawal()
        {
            return Err(Reject::Authorization);
        }
        if (matches!(s.action, Action::CaptureReserve | Action::RealizeReserve)
            || s.reserve_selection.is_some())
            && !self.config.reserve_capture()
        {
            return Err(Reject::Authorization);
        }
        // P5 adopts only authenticated original genesis entitlements. The normal
        // commission-credit fallback is outside its prospective action permit.
        if self.config.native_financial()
            && !self.config.native_commission_shares()
            && !self.config.owner_claim_admission()
            && s.action == Action::Adopt
        {
            self.entitlement(s.entitlement)?;
        }
        if s.nam_context != self.genesis.context().identity()
            || s.binding != self.binding
            || s.profile != Artifacts::profile()
        {
            return Err(Reject::Context);
        }
        if (matches!(
            s.action,
            Action::Adopt | Action::AdoptCommission | Action::Deposit
        ) && self.source_consumed_checked(s.entitlement)?)
            || s.nullifiers.iter().try_fold(false, |spent, n| {
                Ok::<_, Reject>(spent || self.claim_spent_checked(n.bytes())?)
            })?
        {
            return Err(Reject::Conflict);
        }
        if s.checkpoint != checkpoint {
            return Err(Reject::Context);
        }
        if matches!(s.action, Action::CaptureReserve | Action::RealizeReserve) {
            self.check_reserve_statement(s)?;
            self.check_completion_statement(s)?;
            self.check_claim_append(&s.outputs.iter().map(|(cm, _)| *cm).collect::<Vec<_>>())?;
            return Ok(());
        }
        let outputs = s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>();
        if s.action == Action::Deposit {
            let pending = outputs.first().ok_or(Reject::Encoding)?;
            if self.source_consumed_checked(s.entitlement)?
                || self.entry_record_checked(s.entitlement)?.is_some()
            {
                return Err(Reject::Conflict);
            }
            if outputs
                != vec![self.pending_entry_metadata(
                    pending.pool,
                    pending.role,
                    pending.units,
                    s.entitlement,
                )?]
                || (pending.role == Role::SelfBond
                    && s.genesis_owner != self.financial_owner(pending.pool)?)
            {
                return Err(Reject::Context);
            }
        } else if matches!(s.action, Action::Adopt | Action::AdoptCommission) {
            if self.source_consumed_checked(s.entitlement)? {
                return Err(Reject::Conflict);
            }
            let (owner, metadata) = if s.action == Action::Adopt
                && let Ok(e) = self.entitlement(s.entitlement)
            {
                if s.commission_selection.is_some() {
                    return Err(Reject::Authorization);
                }
                (e.owner, self.initial_metadata(s.entitlement)?)
            } else {
                (
                    self.financial_owner(outputs[0].pool)?,
                    self.statement_credit(s)?.metadata,
                )
            };
            if owner != s.genesis_owner || outputs != vec![metadata] {
                return Err(Reject::Context);
            }
        } else {
            if s.root != self.root()? {
                return Err(Reject::Context);
            }
            if s.nullifiers.iter().try_fold(false, |spent, n| {
                Ok::<_, Reject>(spent || self.claim_spent_checked(n.bytes())?)
            })? {
                return Err(Reject::Conflict);
            }
            let input = &s.inputs[0];
            let (expected, payout) = match s.action {
                Action::Split => {
                    self.check_cohort(input)?;
                    if !input.class.is_shares() {
                        return Err(Reject::Authorization);
                    }
                    (split_metadata(input, outputs[0].units)?, 0)
                }
                Action::RequestExit => {
                    let pending = outputs.last().ok_or(Reject::Encoding)?;
                    let id = s.nullifiers[0].bytes();
                    if self.request_is_known(id)? {
                        return Err(Reject::Conflict);
                    }
                    (self.requested_metadata(input, pending.units, id)?, 0)
                }
                Action::RequestMove => {
                    let id = s.nullifiers[0].bytes();
                    if self.request_is_known(id)? {
                        return Err(Reject::Conflict);
                    }
                    (
                        self.requested_move_metadata(
                            input,
                            outputs.last().ok_or(Reject::Encoding)?.units,
                            s.move_destination.ok_or(Reject::Encoding)?,
                            id,
                        )?,
                        0,
                    )
                }
                Action::RealizeMove => (self.realized_move_metadata(input)?, 0),
                Action::RealizeEntry => (self.realized_entry_metadata(input)?, 0),
                Action::RefundEntry => {
                    let (m, p) = self.entry_refund_metadata(input)?;
                    (vec![m], p)
                }
                Action::RequestReserve => {
                    let id = s.nullifiers[0].bytes();
                    if self.request_is_known(id)? {
                        return Err(Reject::Conflict);
                    }
                    (vec![self.requested_reserve_metadata(input, id)?], 0)
                }
                Action::RequestTarget => {
                    let id = s.nullifiers[0].bytes();
                    if self.request_is_known(id)? {
                        return Err(Reject::Conflict);
                    }
                    (
                        self.requested_target_metadata(
                            input,
                            s.target_atoms.ok_or(Reject::Encoding)?,
                            id,
                        )?,
                        0,
                    )
                }
                Action::RealizeTarget => (self.realized_target_metadata(input)?, 0),
                Action::RealizeExit => (vec![self.realized_metadata(input)?], 0),
                Action::Settle => (vec![self.closure_metadata(input)?], 0),
                Action::Redeem => {
                    let (m, p) = self.redeemed_metadata(input)?;
                    (vec![m], p)
                }
                Action::Merge => {
                    let (m, p) = self.merged_metadata(input, &s.inputs[1])?;
                    (vec![m], p)
                }
                // No arbitrary source, new cohort, immediate exit or unsupported settlement.
                _ => return Err(Reject::Authorization),
            };
            if outputs != expected || s.payout_atoms != payout {
                return Err(Reject::Context);
            }
            if self.config.pr01_h() {
                for output in &outputs {
                    if output.class.is_shares()
                        || matches!(output.class, Class::Reserved | Class::MoveReserved)
                    {
                        // A prefix of accrued commission may span several
                        // independently accountable origins. Admit an optional
                        // split only if every origin share remains representable.
                        // Later debt never changes this original share partition.
                        self.economic_portion_count(output)?;
                    }
                }
            }
        }
        if s.payout_atoms > 0
            && Units::from_atoms(s.payout_atoms)?
                > if s.action == Action::RefundEntry {
                    self.account(s.inputs[0].pool)?.unbonded
                } else {
                    self.account(s.inputs[0].pool)?.held
                }
        {
            return Err(Reject::Bounds);
        }
        let freed = if matches!(s.action, Action::Adopt | Action::AdoptCommission) {
            if self.entitlement(s.entitlement).is_ok() {
                8
            } else {
                self.commission_claim_budget(&self.statement_credit(s)?)
            }
        } else {
            s.inputs.iter().map(|m| self.claim_reserved_slots(m)).sum()
        };
        let added: u32 = s
            .outputs
            .iter()
            .map(|(_, m)| self.claim_reserved_slots(m))
            .sum();
        let reserved = self
            .reserved_slots
            .checked_sub(freed)
            .and_then(|v| v.checked_add(added))
            .ok_or(Reject::State)?;
        if self.config.retained_frontier()
            && (reserved as usize)
                .checked_add(self.reserve_record_slots())
                .ok_or(Reject::Bounds)?
                > MAX_CLAIMS
        {
            return Err(Reject::Bounds);
        }
        if !self.config.retained_frontier()
            && (self.commitments.len()
                + s.outputs.len()
                + reserved as usize
                + self.reserve_record_slots()
                > MAX_CLAIMS
                || self.consumed.len()
                    + usize::from(matches!(
                        s.action,
                        Action::Adopt | Action::AdoptCommission | Action::Deposit
                    ))
                    + reserved as usize
                    > MAX_CLAIMS)
        {
            return Err(Reject::Bounds);
        }
        self.check_claim_append(&s.outputs.iter().map(|(cm, _)| *cm).collect::<Vec<_>>())?;
        self.check_completion_statement(s)?;
        if self.config.pr01_h() {
            let count = self.economic_reservation_count(s)?;
            let mut book = self.monetary.clone().ok_or(Reject::State)?;
            if self.config.retained_history()
                && matches!(
                    s.action,
                    Action::RequestExit | Action::RequestMove | Action::RequestTarget
                )
            {
                self.economic_prepare_origins(&mut book, &s.inputs[0])?;
            }
            book.reserve_branches(count)?;
            self.check_monetary_capacity(&book)?;
        }
        Ok(())
    }
    /// Opaque proof verification is mandatory before this transactional state update.
    /// The caller appends the returned native commitment in its SAME prepared clone.
    pub fn apply_checked(&mut self, checked: &CheckedClaim) -> Result<ClaimEffects> {
        if matches!(
            checked.statement().action,
            Action::AdoptCommission | Action::Deposit
        ) {
            return Err(Reject::Authorization);
        }
        self.apply_checked_at_position(checked, self.checkpoint(), None, false)
    }
    /// Actual canonical operation position, supplied by the common evaluator.
    pub(crate) fn apply_checked_at_operation(
        &mut self,
        checked: &CheckedClaim,
        operation_index: u32,
    ) -> Result<ClaimEffects> {
        if checked.statement().action == Action::AdoptCommission {
            return Err(Reject::Authorization);
        }
        self.apply_checked_at_position(checked, self.checkpoint(), Some(operation_index), false)
    }
    /// Deferred association, after exact finalized funding, in the same common transition.
    pub(crate) fn apply_commission_after_reward(
        &mut self,
        checked: &CheckedClaim,
        checkpoint: Id,
    ) -> Result<ClaimEffects> {
        if self.in_progress.is_some() || checked.statement().action != Action::AdoptCommission {
            return Err(Reject::Authorization);
        }
        // This is the existing deferred association inside the same H
        // evaluation, after funding. The public entry points cannot use it to
        // execute a later financial operation on the terminal state.
        self.apply_checked_at_position(checked, checkpoint, None, true)
    }
    fn apply_checked_at_position(
        &mut self,
        checked: &CheckedClaim,
        checkpoint: Id,
        operation_index: Option<u32>,
        same_block_commission: bool,
    ) -> Result<ClaimEffects> {
        if self.halted_no_eligible && !same_block_commission {
            return Err(Reject::Authorization);
        }
        let s = checked.statement();
        if matches!(
            s.action,
            Action::RequestTarget
                | Action::RequestReserve
                | Action::RequestMove
                | Action::Deposit
                | Action::RealizeEntry
                | Action::RefundEntry
        ) && (self.in_progress.is_none() || operation_index.is_none())
        {
            return Err(Reject::Context);
        }
        if matches!(s.action, Action::CaptureReserve | Action::RealizeReserve)
            && self.in_progress.is_none()
        {
            return Err(Reject::Context);
        }
        if checked.profile() != Artifacts::profile() {
            return Err(Reject::Context);
        }
        self.check_at(s, checkpoint)?;
        let mut next = self.clone();
        let (freed, added) = if matches!(s.action, Action::CaptureReserve | Action::RealizeReserve)
        {
            self.reserve_freed_added(s)?
        } else {
            let freed = if matches!(s.action, Action::Adopt | Action::AdoptCommission) {
                if self.entitlement(s.entitlement).is_ok() {
                    8
                } else {
                    self.commission_claim_budget(&self.statement_credit(s)?)
                }
            } else {
                s.inputs.iter().map(|m| self.claim_reserved_slots(m)).sum()
            };
            (
                freed,
                s.outputs
                    .iter()
                    .map(|(_, m)| self.claim_reserved_slots(m))
                    .sum(),
            )
        };
        next.reserved_slots = next
            .reserved_slots
            .checked_sub(freed)
            .and_then(|v| v.checked_add(added))
            .ok_or(Reject::State)?;
        next.append_claims(&s.outputs.iter().map(|(cm, _)| *cm).collect::<Vec<_>>())?;
        if s.action == Action::Deposit {
            next.accept_entry(
                s.entitlement,
                digest(b"CEC/DPoS/owner-request/v1", &[&s.encode()?]),
                s.outputs[0].1.clone(),
            )?;
            if next.config.retirement()
                || next.config.removal_history()
                || next.config.live_registry()
            {
                next.entries
                    .get_mut(&s.entitlement)
                    .ok_or(Reject::State)?
                    .accepted_operation = operation_index.ok_or(Reject::Context)?;
            }
        } else if matches!(s.action, Action::CaptureReserve | Action::RealizeReserve) {
            next.apply_reserve_statement(s)?;
            if next.config.pr01_h() && s.action == Action::CaptureReserve {
                if next.history_record(next.height)?.is_some() {
                    // Only the authenticated finalized block can create the
                    // result identity, accrual origin and execution timestamp.
                    let result = next
                        .reserve_result(
                            s.reserve_selection.ok_or(Reject::Encoding)?.pool,
                            s.entitlement,
                        )?
                        .clone();
                    next.update_economic(|state, book| state.economic_capture(book, &result))?;
                } else {
                    // Ordered proposal DATA has consumed the exact source but
                    // has no block/result yet. Preserve its held assets in the
                    // same monetary projection under that source, without
                    // manufacturing a realizable ReserveResult. The existing
                    // incomplete/transient fences forbid durable encoding.
                    let (pool, _, amount) = *next
                        .transient_reserve_captures
                        .get(&s.entitlement)
                        .ok_or(Reject::State)?;
                    let source = s.entitlement;
                    let height = next.height;
                    if amount != Units::ZERO {
                        next.update_economic(|_, book| {
                            book.add_origin(
                                source,
                                monetary::Origin {
                                    kind: monetary::OriginKind::Commission,
                                    accepted_height: height,
                                },
                                source,
                                monetary::Branch {
                                    parent: None,
                                    domain: source,
                                    origin: source,
                                    pool,
                                    kind: monetary::BranchKind::Reserve,
                                    shares: amount,
                                    economic_shares: Units::ZERO,
                                    lag_reward_weight: Units::ZERO,
                                    assets: amount,
                                },
                            )
                        })?;
                    }
                }
            }
        } else if matches!(s.action, Action::Adopt | Action::AdoptCommission) {
            if self.entitlement(s.entitlement).is_err() {
                next.materialize_credit(self.statement_credit(s)?)?;
            }
            next.consume_source(s.entitlement)?;
        } else {
            for n in &s.nullifiers {
                next.spend_claim(n.bytes())?;
            }
        }
        if s.action == Action::RequestExit {
            next.requests.insert(
                s.nullifiers[0].bytes(),
                scheduler::Request {
                    mode: scheduler::RequestMode::Fixed,
                    statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode()?]),
                    pending: s.outputs.last().ok_or(Reject::Encoding)?.1.clone(),
                    requested_height: self.height,
                    requested_seconds: self.seconds,
                    effective_height: None,
                    result: None,
                    realized: false,
                },
            );
        }
        if s.action == Action::RequestMove {
            next.requests.insert(
                s.nullifiers[0].bytes(),
                scheduler::Request {
                    mode: scheduler::RequestMode::Move(redelegation::MoveRecord {
                        accepted_operation: if self.config.removal_history()
                            || self.config.live_registry()
                        {
                            operation_index.ok_or(Reject::Context)?
                        } else {
                            0
                        },
                        destination: s.move_destination.ok_or(Reject::Encoding)?,
                        result: None,
                    }),
                    statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode()?]),
                    pending: s.outputs.last().ok_or(Reject::Encoding)?.1.clone(),
                    requested_height: self.height,
                    requested_seconds: self.seconds,
                    effective_height: None,
                    result: None,
                    realized: false,
                },
            );
        }
        if s.action == Action::RequestReserve {
            let id = s.nullifiers[0].bytes();
            next.requests.insert(
                id,
                scheduler::Request {
                    mode: scheduler::RequestMode::Reserve {
                        result: s.inputs[0].exposures[0].history,
                    },
                    statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode()?]),
                    pending: s.outputs[0].1.clone(),
                    requested_height: self.height,
                    requested_seconds: self.seconds,
                    effective_height: None,
                    result: None,
                    realized: false,
                },
            );
            // Actual finalized operation position, before rewards. Proposals
            // retain only the opaque lock and cannot fabricate result time.
            if next.history_record(next.height)?.is_some() {
                next.settle_request(id)?;
                next.in_progress
                    .as_mut()
                    .ok_or(Reject::Context)?
                    .exits
                    .push(id);
            }
        }
        if s.action == Action::RequestTarget {
            let id = s.nullifiers[0].bytes();
            let selected = self.select_target(
                &s.inputs[0],
                s.target_atoms.ok_or(Reject::Encoding)?,
                id,
                operation_index.ok_or(Reject::Context)?,
            )?;
            let pending = selected.pending()?;
            next.requests.insert(
                id,
                scheduler::Request {
                    mode: scheduler::RequestMode::Target(selected),
                    statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode()?]),
                    pending,
                    requested_height: self.height,
                    requested_seconds: self.seconds,
                    effective_height: None,
                    result: None,
                    realized: false,
                },
            );
        }
        if matches!(
            s.action,
            Action::RealizeExit | Action::RealizeTarget | Action::RealizeMove
        ) {
            next.update_request_record(s.inputs[0].reservation, |r| {
                r.realized = true;
                Ok(())
            })?;
        }
        if s.action == Action::RealizeEntry {
            next.update_entry_record(s.inputs[0].reservation, |r| {
                r.realized_height = Some(self.height);
                Ok(())
            })?;
        }
        if s.action == Action::RefundEntry {
            let history = s.inputs[0].exposures[0].history;
            let source = next.entry_by_identity(history)?.pending.reservation;
            next.update_entry_record(source, |r| {
                r.refunded_height = Some(self.height);
                Ok(())
            })?;
            let p = next.account_mut(s.inputs[0].pool)?;
            p.unbonded = p.unbonded.checked_sub(s.inputs[0].units)?;
            p.held = p.held.checked_add(s.outputs[0].1.units)?;
        }
        let paid = Units::from_atoms(s.payout_atoms)?;
        if paid != Units::ZERO {
            let height = next.height;
            let retained = next.config.retained_frontier();
            let p = next.account_mut(s.inputs[0].pool)?;
            if !retained {
                let flow = p.paid_by_height.entry(height).or_default();
                *flow = flow
                    .checked_add(u128::from(paid.get()))
                    .ok_or(Reject::Bounds)?;
            }
            if s.action != Action::RefundEntry {
                p.held = p.held.checked_sub(paid)?;
            }
            p.paid_native = p
                .paid_native
                .checked_add(u128::from(paid.get()))
                .ok_or(Reject::Bounds)?;
        }
        if !matches!(s.action, Action::CaptureReserve | Action::RealizeReserve) {
            next.apply_completion_transition(self, s, false)?;
        }
        if next.config.pr01_h() {
            use monetary_state::{EconomicDebit, EconomicDebitKind};
            let count = self.economic_reservation_count(s)?;
            let kind = if count != 0
                || (next.config.retained_history()
                    && matches!(
                        s.action,
                        Action::RequestExit | Action::RequestMove | Action::RequestTarget
                    )) {
                Some(EconomicDebitKind::ReserveBranches {
                    count: u32::try_from(count).map_err(|_| Reject::Bounds)?,
                })
            } else {
                match s.action {
                    Action::Redeem => Some(EconomicDebitKind::Redeem {
                        domain: self.economic_exit_domain(&s.inputs[0])?,
                    }),
                    Action::RefundEntry => Some(EconomicDebitKind::RefundEntry {
                        source: self
                            .entry_by_identity(s.inputs[0].exposures[0].history)?
                            .pending
                            .reservation,
                    }),
                    Action::Merge if s.payout_atoms != 0 => Some(EconomicDebitKind::Merge),
                    _ => None,
                }
            };
            if let Some(kind) = kind {
                let operation_index = operation_index.ok_or(Reject::Context)?;
                if next.in_progress.is_none() {
                    return Err(Reject::Context);
                }
                let reservation = matches!(kind, EconomicDebitKind::ReserveBranches { .. });
                // The B03 ordered advisory fold has an incomplete proposal,
                // never a fabricated finalized block, timestamp, evidence or E.
                // Exit, Move and Target requests must still charge their exact
                // branch capacity in that ephemeral book. This creates no E,
                // timestamp, finalized EconomicDebit/history, payout or native
                // authorization; the incomplete-state encoding fence remains.
                if next.config.authority_continuity()
                    && !next.history_record(next.height)?.is_some()
                    && matches!(
                        s.action,
                        Action::RequestExit | Action::RequestMove | Action::RequestTarget
                    )
                    && reservation
                {
                    next.update_economic(|state, book| {
                        state.economic_prepare_origins(book, &s.inputs[0])?;
                        book.reserve_branches(count)
                    })?;
                } else {
                    let debit = EconomicDebit {
                        height: next.height,
                        operation_index,
                        statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode()?]),
                        nullifier: s.nullifiers.first().ok_or(Reject::Encoding)?.bytes(),
                        second_nullifier: if s.action == Action::Merge {
                            Some(s.nullifiers[1].bytes())
                        } else {
                            None
                        },
                        pool: s.inputs[0].pool,
                        role: s.inputs[0].role,
                        kind,
                        input_units: if reservation {
                            Units::ZERO
                        } else {
                            s.inputs
                                .iter()
                                .try_fold(Units::ZERO, |sum, m| sum.checked_add(m.units))?
                        },
                        payout_atoms: if reservation { 0 } else { s.payout_atoms },
                        carry: if reservation {
                            Units::ZERO
                        } else {
                            s.outputs[0].1.units.units()?
                        },
                    };
                    if next.config.authority_continuity()
                        && !next.history_record(next.height)?.is_some()
                    {
                        // Full ordered monetary preview, with already observed
                        // maturity and identical payout/carry accounting. No
                        // finalized block, E or debit history is manufactured.
                        next.update_economic(|state, book| {
                            state.economic_preview_debit(book, &debit)
                        })?;
                    } else {
                        if !next.history_record(next.height)?.is_some() {
                            return Err(Reject::Context);
                        }
                        if !next.config.retained_frontier() {
                            if next.monetary_debits.last().is_some_and(|old| {
                                (old.height, old.operation_index)
                                    >= (debit.height, debit.operation_index)
                            }) {
                                return Err(Reject::Conflict);
                            }
                            next.monetary_debits.push(debit.clone());
                        }
                        next.update_economic(|state, book| {
                            state.economic_apply_debit(book, &debit)
                        })?;
                    }
                }
            }
        }
        next.archive_completed_operations()?;
        next.validate()?;
        next.inherit_checked_reward_history(self)?;
        let effects = ClaimEffects {
            native_commitment: s.payout_commitment,
            payout_atoms: s.payout_atoms,
            outputs: s.outputs.iter().map(|(c, _)| *c).collect(),
        };
        *self = next;
        Ok(effects)
    }
}
