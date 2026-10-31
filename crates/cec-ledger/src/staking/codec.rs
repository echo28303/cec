use super::*;
use scheduler::{BlockRecord, ExitResult, ObservedEvidence, Request, Scheduled};
const MAGIC: &[u8; 8] = b"CECSTK\x02\x00";
pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
pub(super) fn config_bytes(c: Config) -> Vec<u8> {
    let mut b = Vec::new();
    for n in [
        c.initial_height,
        c.protocol_minimum,
        c.trust_seconds,
        c.evidence_seconds,
        c.unbonding_seconds,
    ] {
        b.extend(n.to_le_bytes());
    }
    b.extend(c.local_profile);
    b
}
fn u64b(b: &mut Vec<u8>, v: u64) {
    b.extend(v.to_le_bytes());
}
fn count(b: &mut Vec<u8>, n: usize) -> Result<()> {
    b.extend(u32::try_from(n).map_err(|_| Reject::Bounds)?.to_le_bytes());
    Ok(())
}
fn bytes(b: &mut Vec<u8>, v: &[u8]) -> Result<()> {
    count(b, v.len())?;
    b.extend(v);
    Ok(())
}
fn power(b: &mut Vec<u8>, p: Power) {
    b.extend(p.pool);
    b.extend(p.consensus);
    u64b(b, p.power);
}
fn result(b: &mut Vec<u8>, r: &ExitResult) -> Result<()> {
    b.extend(r.request);
    b.extend(r.statement);
    u64b(b, r.effective_height);
    u64b(b, r.effective_seconds);
    b.extend(r.effective_nanos.to_le_bytes());
    b.extend(r.block);
    for u in [r.quote_backing, r.quote_supply, r.requested_units] {
        b.extend(u.encode());
    }
    bytes(b, &r.metadata.encode()?)?;
    u64b(b, r.liability_deadline);
    Ok(())
}
impl State {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        self.validate_durable()?;
        let mut b = MAGIC.to_vec();
        b.extend(self.genesis.artifact_identity());
        b.extend(self.genesis.partition().state_digest());
        b.extend(config_bytes(self.config));
        for u in [
            self.pool.backing,
            self.pool.supply,
            self.operator,
            self.delegation,
            self.held,
        ] {
            b.extend(u.encode());
        }
        b.extend(self.paid_native.to_le_bytes());
        b.extend(self.funded_rewards.to_le_bytes());
        for u in [
            self.commission.minted,
            self.commission.reserve,
            self.commission.claimed_units,
            self.commission.claimed_reserve,
        ] {
            b.extend(u.encode());
        }
        b.extend(self.commission.rate_carry.to_le_bytes());
        count(&mut b, self.commission.credits.len())?;
        for (id, c) in &self.commission.credits {
            b.extend(id);
            b.push(match c.kind {
                CommissionKind::Shares => 1,
                CommissionKind::Reserve => 2,
            });
            u64b(&mut b, c.from_height);
            u64b(&mut b, c.through_height);
            u64b(&mut b, c.applied_height);
            b.push(u8::from(c.after_reward));
            bytes(&mut b, &c.metadata.encode()?)?;
        }
        count(&mut b, self.commitments.len())?;
        for c in &self.commitments {
            b.extend(c.bytes());
        }
        for set in [&self.spent, &self.consumed] {
            count(&mut b, set.len())?;
            for id in set {
                b.extend(id);
            }
        }
        b.extend(self.reserved_slots.to_le_bytes());
        count(&mut b, self.requests.len())?;
        for (id, r) in &self.requests {
            b.extend(id);
            b.extend(r.statement);
            bytes(&mut b, &r.pending.encode()?)?;
            u64b(&mut b, r.requested_height);
            u64b(&mut b, r.requested_seconds);
            b.push(u8::from(r.effective_height.is_some()));
            if let Some(h) = r.effective_height {
                u64b(&mut b, h);
            }
            b.push(u8::from(r.result.is_some()));
            if let Some(v) = &r.result {
                result(&mut b, v)?;
            }
            b.push(u8::from(r.realized));
        }
        u64b(&mut b, self.height);
        u64b(&mut b, self.seconds);
        b.extend(self.nanos.to_le_bytes());
        count(&mut b, self.blocks.len())?;
        for (h, r) in &self.blocks {
            u64b(&mut b, *h);
            u64b(&mut b, r.seconds);
            b.extend(r.nanos.to_le_bytes());
            b.extend(r.block);
            b.extend(r.evidence_hash);
            u64b(&mut b, r.reward_atoms);
            u64b(&mut b, r.fee_atoms);
            for u in [
                r.quote_backing,
                r.quote_supply,
                r.reserve_before,
                r.commission,
                r.minted,
                r.cost,
            ] {
                b.extend(u.encode());
            }
            b.extend(r.rate_carry.to_le_bytes());
        }
        power(&mut b, self.current);
        count(&mut b, self.schedules.len())?;
        for (h, s) in &self.schedules {
            u64b(&mut b, *h);
            u64b(&mut b, s.emitted_height);
            power(&mut b, s.power);
            count(&mut b, s.requests.len())?;
            for id in &s.requests {
                b.extend(id);
            }
        }
        count(&mut b, self.history.len())?;
        for (h, p) in &self.history {
            u64b(&mut b, *h);
            power(&mut b, *p);
        }
        count(&mut b, self.evidence.len())?;
        for e in &self.evidence {
            b.extend(e.identity);
            b.push(u8::from(e.validator.is_some()));
            if let Some(v) = e.validator {
                b.extend(v);
            }
            for n in [
                e.offense_height,
                e.offense_seconds,
                e.finalized_height,
                e.finalized_seconds,
            ] {
                u64b(&mut b, n);
            }
            b.extend(e.offense_nanos.to_le_bytes());
            b.extend(e.finalized_nanos.to_le_bytes());
            b.extend(e.kind.to_le_bytes());
            let assessed = self.evidence_assessment(e)?;
            u64b(&mut b, assessed.deadline_seconds);
            b.extend(assessed.deadline_nanos.to_le_bytes());
            b.push(u8::from(assessed.timely));
        }
        if b.len() > MAX_STATE_BYTES {
            return Err(Reject::Bounds);
        }
        Ok(b)
    }
    pub fn state_hash(&self) -> Result<Id> {
        Ok(digest(b"CEC/DPoS/durable-state/v1", &[&self.encode()?]))
    }
    /// Rebuild immutable construction from independently authenticated genesis; no fallback/reset.
    pub fn decode(genesis: &Genesis, trust: &Trust, config: Config, b: &[u8]) -> Result<Self> {
        if b.len() > MAX_STATE_BYTES {
            return Err(Reject::Bounds);
        }
        let mut r = Reader { b, pos: 0 };
        if r.take(8)? != MAGIC {
            return Err(Reject::Encoding);
        }
        let mut s = Self::initialize(genesis, trust, config)?;
        if r.id()? != genesis.artifact_identity()
            || r.id()? != genesis.partition().state_digest()
            || r.take(72)? != config_bytes(config)
        {
            return Err(Reject::Context);
        }
        s.pool = Pool::new(r.units()?, r.units()?)?;
        s.operator = r.units()?;
        s.delegation = r.units()?;
        s.held = r.units()?;
        s.paid_native = r.u128()?;
        s.funded_rewards = r.u128()?;
        s.commission.minted = r.units()?;
        s.commission.reserve = r.units()?;
        s.commission.claimed_units = r.units()?;
        s.commission.claimed_reserve = r.units()?;
        s.commission.rate_carry = r.u32()?;
        let n = r.count(MAX_CLAIMS)?;
        for _ in 0..n {
            let identity = r.id()?;
            let kind = match r.take(1)?[0] {
                1 => CommissionKind::Shares,
                2 => CommissionKind::Reserve,
                _ => return Err(Reject::Encoding),
            };
            let credit = CommissionCredit {
                identity,
                kind,
                from_height: r.u64()?,
                through_height: r.u64()?,
                applied_height: r.u64()?,
                after_reward: r.boolean()?,
                metadata: r.metadata()?,
            };
            if s.commission.credits.insert(identity, credit).is_some() {
                return Err(Reject::Encoding);
            }
        }
        let n = r.count(MAX_CLAIMS)?;
        s.commitments = Vec::with_capacity(n);
        for _ in 0..n {
            s.commitments
                .push(FieldBytes::new(r.id()?).map_err(|_| Reject::Encoding)?);
        }
        for set in [&mut s.spent, &mut s.consumed] {
            let n = r.count(MAX_CLAIMS)?;
            for _ in 0..n {
                if !set.insert(r.id()?) {
                    return Err(Reject::Encoding);
                }
            }
        }
        s.reserved_slots = r.u32()?;
        let n = r.count(MAX_CLAIMS)?;
        for _ in 0..n {
            let id = r.id()?;
            let statement = r.id()?;
            let pending = r.metadata()?;
            let requested_height = r.u64()?;
            let requested_seconds = r.u64()?;
            let effective_height = if r.boolean()? { Some(r.u64()?) } else { None };
            let result = if r.boolean()? {
                Some(r.result()?)
            } else {
                None
            };
            let realized = r.boolean()?;
            if s.requests
                .insert(
                    id,
                    Request {
                        statement,
                        pending,
                        requested_height,
                        requested_seconds,
                        effective_height,
                        result,
                        realized,
                    },
                )
                .is_some()
            {
                return Err(Reject::Encoding);
            }
        }
        s.height = r.u64()?;
        s.seconds = r.u64()?;
        s.nanos = r.u32()?;
        let n = r.count(MAX_BLOCKS)?;
        for _ in 0..n {
            let h = r.u64()?;
            let v = BlockRecord {
                seconds: r.u64()?,
                nanos: r.u32()?,
                block: r.id()?,
                evidence_hash: r.id()?,
                reward_atoms: r.u64()?,
                fee_atoms: r.u64()?,
                quote_backing: r.units()?,
                quote_supply: r.units()?,
                reserve_before: r.units()?,
                commission: r.units()?,
                minted: r.units()?,
                cost: r.units()?,
                rate_carry: r.u32()?,
            };
            if s.blocks.insert(h, v).is_some() {
                return Err(Reject::Encoding);
            }
        }
        s.current = r.power()?;
        let n = r.count(2)?;
        for _ in 0..n {
            let h = r.u64()?;
            let emitted_height = r.u64()?;
            let power = r.power()?;
            let m = r.count(MAX_CLAIMS)?;
            let mut requests = Vec::with_capacity(m);
            for _ in 0..m {
                requests.push(r.id()?);
            }
            if s.schedules
                .insert(
                    h,
                    Scheduled {
                        emitted_height,
                        power,
                        requests,
                    },
                )
                .is_some()
            {
                return Err(Reject::Encoding);
            }
        }
        s.history.clear();
        let n = r.count(MAX_BLOCKS)?;
        for _ in 0..n {
            let h = r.u64()?;
            let p = r.power()?;
            if s.history.insert(h, p).is_some() {
                return Err(Reject::Encoding);
            }
        }
        let n = r.count(MAX_CLAIMS)?;
        for _ in 0..n {
            let identity = r.id()?;
            let validator = if r.boolean()? { Some(r.id()?) } else { None };
            let observed = ObservedEvidence {
                identity,
                validator,
                offense_height: r.u64()?,
                offense_seconds: r.u64()?,
                finalized_height: r.u64()?,
                finalized_seconds: r.u64()?,
                offense_nanos: r.u32()?,
                finalized_nanos: r.u32()?,
                kind: r.u32()?,
            };
            let deadline = r.u64()?;
            let deadline_nanos = r.u32()?;
            let timely = r.boolean()?;
            let actual = s.evidence_assessment(&observed)?;
            if actual.deadline_seconds != deadline
                || actual.deadline_nanos != deadline_nanos
                || actual.timely != timely
            {
                return Err(Reject::State);
            }
            s.evidence.push(observed);
        }
        if r.pos != b.len() {
            return Err(Reject::Encoding);
        }
        s.validate()?;
        s.validate_durable()?;
        if s.encode()? != b {
            return Err(Reject::Encoding);
        }
        Ok(s)
    }
    fn validate_durable(&self) -> Result<()> {
        if self.in_progress.is_some() {
            return Err(Reject::State);
        }
        let base = self.config.initial_height - 1;
        if self.height < base || self.blocks.len() as u64 != self.height - base {
            return Err(Reject::State);
        }
        let mut time = (0, 0);
        let mut funded = 0_u128;
        let mut pool = Pool::new(self.initial_assets, self.initial_assets)?;
        let mut reserve = Units::ZERO;
        let mut rate_carry = 0;
        let mut minted = Units::ZERO;
        for (index, (h, b)) in self.blocks.iter().enumerate() {
            if *h != self.config.initial_height + index as u64
                || b.nanos >= 1_000_000_000
                || (b.seconds, b.nanos) < time
                || b.block == [0; 32]
                || b.evidence_hash == [0; 32]
            {
                return Err(Reject::State);
            }
            time = (b.seconds, b.nanos);
            // Replay the actual economic order: E exits, owner materialization, net and commission.
            for r in self
                .requests
                .values()
                .filter_map(|r| r.result.as_ref())
                .filter(|r| r.effective_height == *h)
            {
                if pool.backing != r.quote_backing || pool.supply != r.quote_supply {
                    return Err(Reject::State);
                }
                pool = pool.exit(r.requested_units)?.0;
            }
            for c in self.commission.credits.values().filter(|c| {
                c.applied_height == *h && !c.after_reward && c.kind == CommissionKind::Reserve
            }) {
                if reserve != c.metadata.units {
                    return Err(Reject::State);
                }
                reserve = reserve.checked_sub(c.metadata.units)?;
            }
            if pool.backing != b.quote_backing
                || pool.supply != b.quote_supply
                || reserve != b.reserve_before
            {
                return Err(Reject::State);
            }
            let gross =
                Units::from_atoms(b.reward_atoms)?.checked_add(Units::from_atoms(b.fee_atoms)?)?;
            let a = rewards::accrue(pool, reserve, gross, self.commission_rate(), rate_carry)?;
            if a.commission != b.commission
                || a.minted != b.minted
                || a.cost != b.cost
                || a.rate_carry != b.rate_carry
            {
                return Err(Reject::State);
            }
            pool = a.pool;
            reserve = a.reserve;
            rate_carry = a.rate_carry;
            minted = minted.checked_add(a.minted)?;
            for c in self.commission.credits.values().filter(|c| {
                c.applied_height == *h && c.after_reward && c.kind == CommissionKind::Reserve
            }) {
                if reserve != c.metadata.units {
                    return Err(Reject::State);
                }
                reserve = reserve.checked_sub(c.metadata.units)?;
            }
            let reward = u128::from(Units::from_atoms(b.reward_atoms)?.get());
            let fees = u128::from(Units::from_atoms(b.fee_atoms)?.get());
            funded = funded
                .checked_add(reward)
                .and_then(|v| v.checked_add(fees))
                .ok_or(Reject::Bounds)?;
        }
        if pool != self.pool
            || reserve != self.commission.reserve
            || rate_carry != self.commission.rate_carry
            || minted != self.commission.minted
            || time != (self.seconds, self.nanos)
            || funded != self.funded_rewards
        {
            return Err(Reject::State);
        }
        let valid_power = |p: Power| {
            p.pool == self.pool_id
                && p.consensus == self.consensus
                && p.power > 0
                && p.power <= i64::MAX as u64 / 8
        };
        if !valid_power(self.current)
            || self.history.keys().next() != Some(&self.config.initial_height)
            || self
                .history
                .range(..=self.height.max(self.config.initial_height))
                .next_back()
                .map(|(_, p)| *p)
                != Some(self.current)
        {
            return Err(Reject::State);
        }
        for (h, p) in &self.history {
            if !valid_power(*p)
                || (*h != self.config.initial_height
                    && (*h < 2 || !self.is_snapshot(h.saturating_sub(2)) || *h > self.height))
            {
                return Err(Reject::State);
            }
        }
        let mut scheduled = BTreeSet::new();
        for (h, s) in &self.schedules {
            if *h <= self.height
                || *h != s.emitted_height.checked_add(2).ok_or(Reject::Bounds)?
                || !self.is_snapshot(s.emitted_height)
                || !valid_power(s.power)
                || !self.blocks.contains_key(&s.emitted_height)
            {
                return Err(Reject::State);
            }
            for id in &s.requests {
                let r = self.requests.get(id).ok_or(Reject::State)?;
                if !scheduled.insert(*id) || r.effective_height != Some(*h) || r.result.is_some() {
                    return Err(Reject::State);
                }
            }
        }
        for h in self.blocks.keys().filter(|h| self.is_snapshot(**h)) {
            let effective = h.checked_add(2).ok_or(Reject::Bounds)?;
            if effective <= self.height {
                if !self.history.contains_key(&effective) {
                    return Err(Reject::State);
                }
            } else if !self.schedules.contains_key(&effective) {
                return Err(Reject::State);
            }
        }
        let mut results = 0_u128;
        let mut exited = Units::ZERO;
        for (id, r) in &self.requests {
            if *id == [0; 32]
                || r.statement == [0; 32]
                || r.pending.class != Class::Reserved
                || r.pending.reservation != *id
                || r.pending.role != Role::Delegation
                || r.pending.pool != self.pool_id
                || r.requested_height > self.height
                || r.requested_seconds > self.seconds
                || !self.spent.contains(id)
            {
                return Err(Reject::State);
            }
            r.pending.encode()?;
            if let Some(v) = &r.result {
                let b = self.blocks.get(&v.effective_height).ok_or(Reject::State)?;
                let (quoted, assets) =
                    Pool::new(v.quote_backing, v.quote_supply)?.exit(v.requested_units)?;
                let _ = quoted;
                let mut expected = r.pending.clone();
                expected.class = Class::Exit;
                expected.reservation = [0; 32];
                expected.units = assets;
                expected.effective_height = v.effective_height;
                expected.maturity_seconds = u128::from(
                    v.effective_seconds
                        .checked_add(self.config.unbonding_seconds)
                        .and_then(|time| time.checked_add(u64::from(v.effective_nanos > 0)))
                        .ok_or(Reject::Bounds)?,
                );
                if v.request != *id
                    || v.statement != r.statement
                    || Some(v.effective_height) != r.effective_height
                    || v.effective_seconds != b.seconds
                    || v.effective_nanos != b.nanos
                    || v.block != b.block
                    || v.requested_units != r.pending.units
                    || v.metadata != expected
                    || v.liability_deadline
                        != v.effective_seconds
                            .checked_add(self.config.evidence_seconds)
                            .ok_or(Reject::Bounds)?
                {
                    return Err(Reject::State);
                }
                results = results
                    .checked_add(u128::from(assets.get()))
                    .ok_or(Reject::Bounds)?;
                exited = exited.checked_add(r.pending.units)?;
            } else if r.realized || r.effective_height.is_some() && !scheduled.contains(id) {
                return Err(Reject::State);
            }
        }
        let genesis_pool = &self.genesis.partition().pools()[0];
        if self.operator
            != Units::from_atoms(
                u64::try_from(genesis_pool.self_bond).map_err(|_| Reject::Bounds)?,
            )?
            .checked_add(self.commission.minted)?
            || self.delegation.checked_add(exited)?
                != Units::from_atoms(
                    u64::try_from(genesis_pool.delegation).map_err(|_| Reject::Bounds)?,
                )?
        {
            return Err(Reject::State);
        }
        if results
            .checked_add(u128::from(self.commission.claimed_reserve.get()))
            .ok_or(Reject::Bounds)?
            != u128::from(self.held.get())
                .checked_add(self.paid_native)
                .ok_or(Reject::Bounds)?
        {
            return Err(Reject::State);
        }
        for id in &self.consumed {
            if !self.commission.credits.contains_key(id) {
                self.entitlement(*id)?;
            }
        }
        let mut seen = BTreeSet::new();
        for e in &self.evidence {
            let b = self.blocks.get(&e.finalized_height).ok_or(Reject::State)?;
            if e.identity == [0; 32]
                || !seen.insert(e.identity)
                || e.finalized_seconds != b.seconds
                || e.finalized_nanos != b.nanos
                || e.offense_nanos >= 1_000_000_000
                || (e.offense_seconds, e.offense_nanos) > (e.finalized_seconds, e.finalized_nanos)
                || e.offense_height < self.config.initial_height
                || e.offense_height > e.finalized_height
                || e.offense_seconds > e.finalized_seconds
            {
                return Err(Reject::State);
            }
        }
        Ok(())
    }
}
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Reject::Encoding)?;
        let v = self.b.get(self.pos..end).ok_or(Reject::Encoding)?;
        self.pos = end;
        Ok(v)
    }
    fn id(&mut self) -> Result<Id> {
        self.take(32)?.try_into().map_err(|_| Reject::Encoding)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| Reject::Encoding)?,
        ))
    }
    fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(
            self.take(16)?.try_into().map_err(|_| Reject::Encoding)?,
        ))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| Reject::Encoding)?,
        ))
    }
    fn count(&mut self, max: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Reject::Bounds);
        }
        Ok(n)
    }
    fn boolean(&mut self) -> Result<bool> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Reject::Encoding),
        }
    }
    fn units(&mut self) -> Result<Units> {
        Units::decode(self.take(8)?)
    }
    fn metadata(&mut self) -> Result<Metadata> {
        let n = self.count(4096)?;
        Metadata::decode(self.take(n)?)
    }
    fn power(&mut self) -> Result<Power> {
        Ok(Power {
            pool: self.id()?,
            consensus: self.id()?,
            power: self.u64()?,
        })
    }
    fn result(&mut self) -> Result<ExitResult> {
        Ok(ExitResult {
            request: self.id()?,
            statement: self.id()?,
            effective_height: self.u64()?,
            effective_seconds: self.u64()?,
            effective_nanos: self.u32()?,
            block: self.id()?,
            quote_backing: self.units()?,
            quote_supply: self.units()?,
            requested_units: self.units()?,
            metadata: self.metadata()?,
            liability_deadline: self.u64()?,
        })
    }
}
