//! I3 fixed-cohort owner intent -> existing scheduler -> immutable exit reserve.
//! Selected component blocks are not native finality or a monetary ledger.
use super::*;
use crate::{
    effective::{
        self, Accounting, ComponentBlock, Event, Fraction, Outcome, Position, Reducer, Roster,
    },
    registry::{Funded, Registry},
};

#[derive(Clone, PartialEq, Eq)]
pub struct ExitResult {
    pub request: Id,
    pub statement: Id,
    pub source_state: Id,
    pub transition: Id,
    pub effective_height: u64,
    pub effective_seconds: u64,
    pub quote_backing: Units,
    pub quote_supply: Units,
    pub requested_units: Units,
    pub metadata: Metadata,
}
impl ExitResult {
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(
            b"DPoS/I3/executed-exit-result/v1",
            &[
                &self.request,
                &self.statement,
                &self.source_state,
                &self.transition,
                &self.effective_height.to_le_bytes(),
                &self.effective_seconds.to_le_bytes(),
                &self.quote_backing.encode(),
                &self.quote_supply.encode(),
                &self.requested_units.encode(),
                &self.metadata.encode()?,
            ],
        ))
    }
}
#[derive(Clone, PartialEq, Eq)]
enum RequestState {
    Staged,
    Pending,
    Effective(ExitResult),
}
#[derive(Clone, PartialEq, Eq)]
struct Request {
    statement: Id,
    pending: Metadata,
    requested_at: u64,
    requested_seconds: u64,
    state: RequestState,
    realized: bool,
}

/// There is ONE writable monetary book: claims.pools/held/source/released/sink.
/// Role units are exact attribution of S, not a second asset balance.
#[derive(Clone, PartialEq, Eq)]
struct Book {
    claims: Harness,
    roles: BTreeMap<(Id, u8), Units>,
    requests: BTreeMap<Id, Request>,
}
fn role_key(role: Role) -> u8 {
    match role {
        Role::SelfBond => 1,
        Role::Delegation => 2,
    }
}
fn role_id(pool: Id, role: u8) -> Id {
    digest(b"DPoS/I3/public-role-unit-bucket/v1", &[&pool, &[role]])
}
fn statement_id(s: &Statement) -> Result<Id> {
    Ok(digest(b"DPoS/I3/owner-exit-intent/v1", &[&s.encode()?]))
}
fn native_role_atoms(p: Pool, units: Units) -> Result<u128> {
    Pool::new(p.backing, p.supply)?;
    if units > p.supply {
        return Err(Reject::Bounds);
    }
    if p.supply == Units::ZERO {
        return Ok(0);
    }
    let numerator = u128::from(p.backing.get()) * u128::from(units.get());
    let denominator = u128::from(p.supply.get()) * u128::from(Q);
    if numerator % denominator != 0 {
        return Err(Reject::Bounds);
    }
    Ok(numerator / denominator)
}

fn requested_outputs(input: &Metadata, units: Units, request: Id) -> Result<Vec<Metadata>> {
    if !input.class.is_shares() || units == Units::ZERO || units > input.units || request == [0; 32]
    {
        return Err(Reject::Bounds);
    }
    let mut outputs = if units == input.units {
        vec![input.clone()]
    } else {
        Harness::split_metadata(input, input.units.checked_sub(units)?)?
    };
    let pending = outputs.last_mut().ok_or(Reject::State)?;
    pending.class = Class::Reserved;
    pending.reservation = request;
    pending.encode()?;
    Ok(outputs)
}

impl Book {
    fn accept_request(
        &mut self,
        event: &Event,
        height: u64,
        seconds: u64,
        checkpoint: Id,
    ) -> Result<()> {
        let effective::Operation::AuthorizedExit {
            position,
            units,
            statement,
            proof: _,
        } = &event.operation
        else {
            return Ok(());
        };
        let s = Statement::decode(statement)?;
        if s.action != Action::RequestExit
            || s.nullifiers.len() != 1
            || s.payout_atoms != 0
            || s.nullifiers[0].bytes() != event.id
            || *position != event.id
            || self.requests.contains_key(&event.id)
            || self.requests.len() >= MAX_CLAIMS
        {
            return Err(Reject::Authorization);
        }
        self.claims.check_claim_context(&s, checkpoint)?;
        let expected = requested_outputs(&s.inputs[0], *units, event.id)?;
        if s.outputs.iter().map(|(_, m)| m).ne(expected.iter()) {
            return Err(Reject::Context);
        }
        // Receipt storage is allocated now, together with every future append.
        let mut claims = self.claims.clone();
        claims.append_claims(&s)?;
        let request = Request {
            statement: statement_id(&s)?,
            pending: expected.last().unwrap().clone(),
            requested_at: height,
            requested_seconds: seconds,
            state: RequestState::Staged,
            realized: false,
        };
        self.claims = claims;
        self.requests.insert(event.id, request);
        Ok(())
    }
    fn exact_role_atoms(&self, pool: Id, units: Units) -> Result<u128> {
        let p = self.claims.pools.get(&pool).ok_or(Reject::Context)?;
        native_role_atoms(*p, units)
    }
}
impl Accounting for Book {
    fn begin_block(&mut self, _height: u64, time: u64) -> Result<()> {
        self.claims.observe_time(u128::from(time))
    }
    fn funded(&self) -> Result<BTreeMap<Id, Funded>> {
        self.claims
            .pools
            .keys()
            .map(|pool| {
                Ok((
                    *pool,
                    Funded {
                        self_bond: self.exact_role_atoms(
                            *pool,
                            *self.roles.get(&(*pool, 1)).unwrap_or(&Units::ZERO),
                        )?,
                        delegation: self.exact_role_atoms(
                            *pool,
                            *self.roles.get(&(*pool, 2)).unwrap_or(&Units::ZERO),
                        )?,
                    },
                ))
            })
            .collect()
    }
    fn position(&self, id: Id) -> Result<Position> {
        let r = self.requests.get(&id).ok_or(Reject::Authorization)?;
        if !matches!(r.state, RequestState::Staged | RequestState::Pending) {
            return Err(Reject::State);
        }
        Ok(Position {
            pool: r.pending.pool,
            role: match r.pending.role {
                Role::SelfBond => crate::genesis_plan::Role::SelfBond,
                Role::Delegation => crate::genesis_plan::Role::Delegation,
            },
            shares: Fraction::atoms(u128::from(r.pending.units.get())),
        })
    }
    fn reward_positions(&self, current: &Roster) -> Vec<Id> {
        self.roles
            .iter()
            .filter_map(|((p, r), u)| {
                (current.contains(*p) && *u != Units::ZERO).then_some(role_id(*p, *r))
            })
            .collect()
    }
    fn pending_ids(&self) -> Vec<Id> {
        self.requests
            .iter()
            .filter_map(|(id, r)| matches!(r.state, RequestState::Pending).then_some(*id))
            .collect()
    }
    fn has_outgoing(&self, id: Id) -> bool {
        self.requests
            .get(&id)
            .is_some_and(|r| !matches!(r.state, RequestState::Staged))
    }
    fn queue_outgoing(
        &mut self,
        id: Id,
        position: Id,
        units: Fraction,
        destination: Option<Id>,
    ) -> Result<()> {
        let r = self.requests.get_mut(&id).ok_or(Reject::Authorization)?;
        if id != position
            || destination.is_some()
            || !matches!(r.state, RequestState::Staged)
            || units.whole()? != u128::from(r.pending.units.get())
        {
            return Err(Reject::Authorization);
        }
        r.state = RequestState::Pending;
        Ok(())
    }
    fn queue_deposit(
        &mut self,
        _id: Id,
        _pool: Id,
        _role: crate::genesis_plan::Role,
        _amount: Fraction,
    ) -> Result<()> {
        Err(Reject::Authorization)
    }
    fn net_reward(&mut self, pool: Id, amount: Fraction) -> Result<()> {
        let quanta = Units::from_atoms(
            u64::try_from(amount.positive_atoms()?).map_err(|_| Reject::Bounds)?,
        )?;
        let p = *self.claims.pools.get(&pool).ok_or(Reject::Context)?;
        let (next, source) = p.reward(quanta, self.claims.source_assets)?;
        self.claims.pools.insert(pool, next);
        self.claims.source_assets = source;
        self.claims.check_assets()
    }
    fn settle(
        &mut self,
        ids: &[Id],
        height: u64,
        time: u64,
        source_state: Id,
        transition: Id,
    ) -> Result<()> {
        if source_state == [0; 32] || transition == [0; 32] {
            return Err(Reject::Context);
        }
        for id in ids {
            let r = self.requests.get(id).ok_or(Reject::State)?.clone();
            if !matches!(r.state, RequestState::Pending) || r.realized {
                return Err(Reject::Conflict);
            }
            let old = *self
                .claims
                .pools
                .get(&r.pending.pool)
                .ok_or(Reject::Context)?;
            let (next, assets) = old.exit(r.pending.units)?;
            let role = self
                .roles
                .get_mut(&(r.pending.pool, role_key(r.pending.role)))
                .ok_or(Reject::State)?;
            *role = role.checked_sub(r.pending.units)?;
            self.claims.pools.insert(r.pending.pool, next);
            self.claims.held_assets = self.claims.held_assets.checked_add(assets)?;
            let mut metadata = r.pending.clone();
            metadata.class = Class::Exit;
            metadata.reservation = [0; 32];
            metadata.units = assets;
            metadata.effective_height = height;
            metadata.maturity_seconds = u128::from(time) + u128::from(EXIT_SECONDS);
            metadata.encode()?;
            let result = ExitResult {
                request: *id,
                statement: r.statement,
                source_state,
                transition,
                effective_height: height,
                effective_seconds: time,
                quote_backing: old.backing,
                quote_supply: old.supply,
                requested_units: r.pending.units,
                metadata,
            };
            self.requests.get_mut(id).unwrap().state = RequestState::Effective(result);
        }
        self.conserved()
    }
    fn conserved(&self) -> Result<()> {
        self.claims.check_assets()?;
        for (id, p) in &self.claims.pools {
            let sum = u128::from(
                self.roles
                    .get(&(*id, 1))
                    .copied()
                    .unwrap_or(Units::ZERO)
                    .get(),
            ) + u128::from(
                self.roles
                    .get(&(*id, 2))
                    .copied()
                    .unwrap_or(Units::ZERO)
                    .get(),
            );
            if sum != u128::from(p.supply.get()) {
                return Err(Reject::State);
            }
        }
        for ((pool, role), units) in &self.roles {
            let reserved = self
                .requests
                .values()
                .filter(|r| {
                    r.pending.pool == *pool
                        && role_key(r.pending.role) == *role
                        && matches!(r.state, RequestState::Staged | RequestState::Pending)
                })
                .map(|r| u128::from(r.pending.units.get()))
                .sum::<u128>();
            if reserved > u128::from(units.get()) {
                return Err(Reject::Bounds);
            }
        }
        Ok(())
    }
    fn bytes(&self) -> Vec<u8> {
        let mut b = self.claims.checkpoint().to_vec();
        b.extend((self.claims.commitments.len() as u32).to_le_bytes());
        for c in &self.claims.commitments {
            b.extend(c.bytes());
        }
        b.extend(self.claims.reserved.to_le_bytes());
        for set in [&self.claims.spent, &self.claims.consumed_entitlements] {
            b.extend((set.len() as u32).to_le_bytes());
            for id in set {
                b.extend(id);
            }
        }
        b.extend((self.roles.len() as u32).to_le_bytes());
        for ((p, r), u) in &self.roles {
            b.extend(p);
            b.push(*r);
            b.extend(u.encode());
        }
        b.extend((self.requests.len() as u32).to_le_bytes());
        for (id, r) in &self.requests {
            b.extend(id);
            b.extend(r.statement);
            b.extend(r.pending.identity().expect("checked metadata"));
            b.extend(r.requested_at.to_le_bytes());
            b.extend(r.requested_seconds.to_le_bytes());
            b.push(u8::from(r.realized));
            match &r.state {
                RequestState::Staged => b.push(1),
                RequestState::Pending => b.push(2),
                RequestState::Effective(e) => {
                    b.push(3);
                    b.extend(e.identity().expect("derived checked result"));
                }
            }
        }
        b
    }
    fn initial_ids(&self) -> BTreeSet<Id> {
        self.claims
            .genesis
            .partition()
            .entitlements()
            .iter()
            .map(|e| e.identity)
            .collect()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Bridge {
    reducer: Reducer<Book>,
}
impl Bridge {
    /// Reward source is separately selected component funding taken out of the
    /// authenticated liquid allocation envelope, never added on top of genesis.
    pub fn new(
        genesis: &Genesis,
        trust: Trust,
        plan: &gp::Plan,
        clock: effective::EpochClock,
        selected: Option<SelectedHistory>,
        reward_source_atoms: u64,
    ) -> Result<Self> {
        let mut claims = Harness::new(genesis, trust, clock.initial_height, selected)?;
        claims.allocated_source = Units::from_atoms(reward_source_atoms)?;
        claims.source_assets = claims.allocated_source;
        claims.check_assets()?;
        let mut roles = BTreeMap::new();
        for e in genesis.partition().entitlements() {
            let entry = roles
                .entry((e.pool, role_key(e.role)))
                .or_insert(Units::ZERO);
            *entry = entry.checked_add(Units::from_atoms(e.amount)?)?;
        }
        let context = digest(
            b"DPoS/I3/authenticated-scheduler-context/v1",
            &[
                &claims.binding,
                &claims.profile,
                &clock.initial_height.to_le_bytes(),
                &claims.allocated_source.encode(),
            ],
        );
        let registry = Registry::from_authenticated_genesis(genesis, &trust, plan, context)?;
        let book = Book {
            claims,
            roles,
            requests: BTreeMap::new(),
        };
        book.conserved()?;
        Ok(Self {
            reducer: Reducer::from_accounting(registry, context, clock, book)?,
        })
    }
    fn book(&self) -> &Book {
        self.reducer.accounting()
    }
    fn book_mut(&mut self) -> &mut Book {
        self.reducer.accounting_mut()
    }
    pub fn binding(&self) -> Id {
        self.reducer.state_binding()
    }
    pub fn context(&self) -> Id {
        self.reducer.context()
    }
    pub fn network(&self) -> Id {
        self.reducer.registry().network()
    }
    pub fn height(&self) -> u64 {
        self.reducer.height()
    }
    pub fn roster(&self, height: u64) -> Result<&Roster> {
        self.reducer.historical_roster(height)
    }
    pub fn scheduled(&self) -> &BTreeMap<u64, effective::Scheduled> {
        self.reducer.scheduled()
    }
    pub fn pending_count(&self) -> usize {
        self.book().pending_ids().len()
    }
    pub fn pool(&self, pool: Id) -> Result<Pool> {
        self.book()
            .claims
            .pools
            .get(&pool)
            .copied()
            .ok_or(Reject::Context)
    }
    pub fn role_units(&self, pool: Id, role: Role) -> Units {
        self.book()
            .roles
            .get(&(pool, role_key(role)))
            .copied()
            .unwrap_or(Units::ZERO)
    }
    pub fn role_atoms(&self, pool: Id, role: Role) -> Result<u128> {
        self.book()
            .exact_role_atoms(pool, self.role_units(pool, role))
    }
    pub fn asset_totals(&self) -> (u128, Units, Units, Units, Units) {
        let (b, h, r, p) = self.book().claims.asset_totals();
        (b, h, r, p, self.book().claims.source_assets)
    }
    pub fn capacity(&self) -> (usize, u32, usize) {
        (
            self.book().claims.commitments.len(),
            self.book().claims.reserved,
            self.book().requests.len(),
        )
    }
    pub fn result(&self, request: Id) -> Option<&ExitResult> {
        match &self.book().requests.get(&request)?.state {
            RequestState::Effective(r) => Some(r),
            _ => None,
        }
    }
    fn authenticate_result(&self, result: &ExitResult) -> Result<&Request> {
        let r = self
            .book()
            .requests
            .get(&result.request)
            .ok_or(Reject::Authorization)?;
        if r.realized
            || !matches!(&r.state,RequestState::Effective(actual) if actual==result)
            || self.reducer.applied_transition(result.effective_height) != Some(result.transition)
        {
            return Err(Reject::Context);
        }
        Ok(r)
    }
    pub fn adoption(&self, id: Id, secret: Fp) -> Result<Witness> {
        let mut w = self.book().claims.adoption(id, secret)?;
        w.statement.checkpoint = self.binding();
        Ok(w)
    }
    pub fn continuation(
        &self,
        inputs: &[Claim],
        secret: Fp,
        outputs: Vec<Metadata>,
        action: Action,
        payout: u64,
    ) -> Result<Witness> {
        if matches!(
            action,
            Action::Exit | Action::RequestExit | Action::RealizeExit
        ) {
            return Err(Reject::Authorization);
        }
        let w = self.book().claims.continuation_unchecked(
            inputs,
            secret,
            outputs,
            action,
            payout,
            self.binding(),
        )?;
        self.book().claims.check_accounting(&w.statement, None)?;
        Ok(w)
    }
    pub fn selected_metadata(&self, input: &Metadata) -> Result<Metadata> {
        self.book().claims.selected_metadata(input)
    }
    pub fn redeem_metadata(&self, input: &Metadata) -> Result<(Metadata, u64)> {
        self.book().claims.redeem_metadata(input)
    }
    pub fn admit_claim(&mut self, a: &Artifacts, e: &Evidence) -> Result<()> {
        if matches!(
            e.statement.action,
            Action::Exit | Action::RequestExit | Action::RealizeExit
        ) {
            return Err(Reject::Authorization);
        }
        if e.statement.action == Action::AttachSelectedHistory
            && self
                .book()
                .claims
                .selected
                .as_ref()
                .is_some_and(|s| s.height > self.height())
        {
            return Err(Reject::State);
        }
        let checkpoint = self.binding();
        let mut next = self.clone();
        next.book_mut()
            .claims
            .admit_selected_at(a, e, None, checkpoint)?;
        next.book().conserved()?;
        *self = next;
        Ok(())
    }
    pub fn request_witness(&self, input: &Claim, secret: Fp, units: Units) -> Result<Witness> {
        let h = &self.book().claims;
        let id = input.nullifier(h.binding, h.profile, secret)?.bytes();
        let outputs = requested_outputs(&input.metadata, units, id)?;
        h.continuation_unchecked(
            &[input.clone()],
            secret,
            outputs,
            Action::RequestExit,
            0,
            self.binding(),
        )
    }
    pub fn request_event(e: &Evidence) -> Result<Event> {
        let s = &e.statement;
        s.fields()?;
        if s.action != Action::RequestExit {
            return Err(Reject::Encoding);
        }
        let id = s.nullifiers[0].bytes();
        let m = &s.outputs.last().ok_or(Reject::Encoding)?.1;
        Ok(Event {
            id,
            operation: effective::Operation::AuthorizedExit {
                position: id,
                units: m.units,
                statement: s.encode()?,
                proof: e.proof.clone(),
            },
        })
    }
    pub fn prepare(&self, a: &Artifacts, b: &ComponentBlock) -> Result<Outcome> {
        let mut copy = self.clone();
        copy.apply_block(a, b)
    }
    pub fn apply_block(&mut self, a: &Artifacts, b: &ComponentBlock) -> Result<Outcome> {
        let checkpoint = b.state;
        let replay = b.height <= self.height();
        let mut next = self.clone();
        let mut proofs = vec![];
        let outcome = next
            .reducer
            .apply_selected_block_with(b, |book, event, h, t| {
                if matches!(
                    event.operation,
                    effective::Operation::Exit { .. }
                        | effective::Operation::Redelegate { .. }
                        | effective::Operation::Deposit { .. }
                ) {
                    return Err(Reject::Authorization);
                }
                book.accept_request(event, h, t, checkpoint)?;
                if let effective::Operation::AuthorizedExit {
                    statement, proof, ..
                } = &event.operation
                {
                    proofs.push(Evidence {
                        statement: Statement::decode(statement)?,
                        proof: proof.clone(),
                    });
                }
                Ok(())
            })?;
        if replay {
            return Ok(outcome);
        }
        // Unsupported whole-power/empty-roster inputs refuse before becoming
        // binding. No candidate reservation/result is published until ALL actual
        // owner proofs verify. This is staged accounting, never a verified flag.
        next.reducer.check_exit_domain()?;
        for evidence in &proofs {
            a.verify(evidence)?;
        }
        *self = next;
        Ok(outcome)
    }
    /// Wider selected comparison horizon for already-effective terminal rights.
    /// Complete every accepted pending request first. This is not a new native
    /// timestamp or authorization to request/backdate another exit past u64.
    pub fn observe_terminal_maturity(&mut self, seconds: u128) -> Result<()> {
        if self.pending_count() != 0 {
            return Err(Reject::State);
        }
        self.book_mut().claims.observe_time(seconds)
    }
    pub fn realization_witness(
        &self,
        input: &Claim,
        secret: Fp,
        result: &ExitResult,
    ) -> Result<Witness> {
        let r = self.authenticate_result(result)?;
        if input.metadata != r.pending {
            return Err(Reject::Context);
        }
        self.book().claims.continuation_unchecked(
            &[input.clone()],
            secret,
            vec![result.metadata.clone()],
            Action::RealizeExit,
            0,
            self.binding(),
        )
    }
    pub fn admit_realization(
        &mut self,
        a: &Artifacts,
        e: &Evidence,
        result: &ExitResult,
    ) -> Result<()> {
        let s = &e.statement;
        let r = self.authenticate_result(result)?;
        self.book().claims.check_claim_context(s, self.binding())?;
        if s.action != Action::RealizeExit
            || s.payout_atoms != 0
            || s.inputs != vec![r.pending.clone()]
            || s.outputs.len() != 1
            || s.outputs[0].1 != result.metadata
        {
            return Err(Reject::Context);
        }
        let mut next = self.clone();
        next.book_mut().claims.append_claims(s)?;
        a.verify(e)?;
        next.book_mut()
            .requests
            .get_mut(&result.request)
            .unwrap()
            .realized = true;
        next.book().conserved()?;
        *self = next;
        Ok(())
    }
    pub fn record_liability(&mut self, history: Id, total: Units) -> Result<()> {
        self.book_mut().claims.record_liability(history, total)
    }
    pub fn settlement_witness(
        &self,
        input: &Claim,
        secret: Fp,
        selected: &Settlement,
    ) -> Result<Witness> {
        let h = &self.book().claims;
        let nf = input.nullifier(h.binding, h.profile, secret)?;
        let (out, _) = h.resolution_metadata(&input.metadata, nf, selected)?;
        h.continuation_unchecked(
            &[input.clone()],
            secret,
            vec![out],
            Action::Settle,
            0,
            self.binding(),
        )
    }
    pub fn admit_settlement(
        &mut self,
        a: &Artifacts,
        e: &Evidence,
        selected: &Settlement,
    ) -> Result<()> {
        if e.statement.action != Action::Settle {
            return Err(Reject::Encoding);
        }
        let checkpoint = self.binding();
        let mut next = self.clone();
        next.book_mut()
            .claims
            .admit_selected_at(a, e, Some(selected), checkpoint)?;
        next.book().conserved()?;
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
#[path = "i3_tests.rs"]
mod tests;
