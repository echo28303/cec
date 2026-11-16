//! G1 leading candidate: scalar reward state plus two explicitly bounded pins.
//! No candidate query/update can read State or a hidden history oracle. State is
//! used only by the unchanged reference and explicit bounded pin acquisition.
//! These are reducer/statement DATA tests, not native or cryptographic acceptance.
use super::*;
use cec_nam::dpos::Shares;

const MAX_PINS: usize = 2;
const MAX_ROWS_PER_PIN: usize = 4;
const MAX_ORIGIN_ROW_BYTES: usize = 8 + 32 + 8 + 8 + 32 + 1 + 8 + 6 * 8 + 4;
const MAX_CREDIT_BYTES: usize = 32 + 1 + 3 * 8 + 1 + 8 + 4 + cec_nam::dpos::MAX_METADATA_BYTES;
const MAX_PIN_BYTES: usize = MAX_CREDIT_BYTES + 4 + MAX_ROWS_PER_PIN * (4 + MAX_ORIGIN_ROW_BYTES);
const MAX_Q_BYTES: usize = 256 + 4 + MAX_PINS * MAX_PIN_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Missing {
    Refused(Reject),
    Dependency,
    PinCapacity,
}

#[derive(Clone)]
struct PinnedCredit {
    credit: CommissionCredit,
    // Exact per-pool identity/economic-origin dependencies; all retained bytes
    // are charged here. This is capped at four rows, never an archive pointer.
    origin_rows: Vec<Vec<u8>>,
}
impl PinnedCredit {
    fn capture(reference: &State, pool: Id, through: u64) -> Result<Self> {
        let credit = reference.commission_credit_through(pool, through)?;
        let mut origin_rows = Vec::new();
        for (height, block) in reference
            .blocks
            .range(reference.config.initial_height..=through)
        {
            if origin_rows.len() == MAX_ROWS_PER_PIN {
                return Err(Reject::Bounds);
            }
            let mut row = height.to_le_bytes().to_vec();
            row.extend(block.block);
            row.extend(block.reward_atoms.to_le_bytes());
            row.extend(block.fee_atoms.to_le_bytes());
            row.extend(block.authority);
            row.push(u8::from(block.allocations.contains_key(&pool)));
            if let Some(a) = block.allocations.get(&pool) {
                row.extend(a.allocation_atoms.to_le_bytes());
                for units in [
                    a.quote_backing,
                    a.quote_supply,
                    a.reserve_before,
                    a.commission,
                    a.minted,
                    a.cost,
                ] {
                    row.extend(units.encode());
                }
                row.extend(a.rate_carry.to_le_bytes());
            } else {
                row.extend(0u64.to_le_bytes());
            }
            assert!(row.len() <= MAX_ORIGIN_ROW_BYTES);
            origin_rows.push(row);
        }
        Ok(Self {
            credit,
            origin_rows,
        })
    }
    fn encode(&self) -> Vec<u8> {
        let c = &self.credit;
        let mut b = c.identity.to_vec();
        b.push(match c.kind {
            CommissionKind::Shares => 1,
            CommissionKind::Reserve => 2,
        });
        for n in [c.from_height, c.through_height, c.applied_height] {
            b.extend(n.to_le_bytes());
        }
        b.push(u8::from(c.after_reward));
        b.extend(c.reserve_predecessor.to_le_bytes());
        let metadata = c.metadata.encode().unwrap();
        b.extend((metadata.len() as u32).to_le_bytes());
        b.extend(metadata);
        b.extend((self.origin_rows.len() as u32).to_le_bytes());
        for row in &self.origin_rows {
            b.extend((row.len() as u32).to_le_bytes());
            b.extend(row);
        }
        assert!(b.len() <= MAX_PIN_BYTES);
        b
    }
}

#[derive(Clone)]
struct Q {
    binding: Id,
    pool: Id,
    initial_height: u64,
    head: u64,
    book: Pool,
    minted: Shares,
    reserve: Units,
    rate_carry: u32,
    claimed_shares: Shares,
    claimed_reserve: Shares,
    shares_cutoff: u64,
    reserve_cutoff: u64,
    reserve_generation: u64,
    pins: Vec<PinnedCredit>,
}
impl Q {
    fn project_initial(reference: &State, pool: Id) -> Self {
        assert_eq!(reference.height(), 0);
        assert!(reference.blocks.is_empty());
        let p = &reference.pools[&pool];
        Self {
            binding: reference.binding(),
            pool,
            initial_height: reference.config.initial_height,
            head: 0,
            book: p.pool,
            minted: Shares::ZERO,
            reserve: p.commission.reserve,
            rate_carry: p.commission.rate_carry,
            claimed_shares: Shares::ZERO,
            claimed_reserve: Shares::ZERO,
            shares_cutoff: 0,
            reserve_cutoff: 0,
            reserve_generation: 0,
            pins: Vec::new(),
        }
    }
    /// Domain: one unchanged pool/authority, constant supported commission,
    /// no control, evidence, deposit, exit or existing materialized credit.
    /// Current economics reuse production rounding, not a second reducer.
    fn step_q(&mut self, height: u64, reward_atoms: u64, fee_atoms: u64, rate: u32) -> Result<()> {
        if height != self.head + 1 {
            return Err(Reject::Context);
        }
        let gross = reward_atoms.checked_add(fee_atoms).ok_or(Reject::Bounds)?;
        if gross == 0 {
            // Match finish_finalized's zero-allocation branch: no reserve
            // conversion or carry adjustment occurs without funded atoms.
            self.head = height;
            return Ok(());
        }
        let a = super::super::rewards::accrue(
            self.book,
            self.reserve,
            Units::from_atoms(gross)?,
            rate,
            self.rate_carry,
        )?;
        self.book = a.pool;
        self.reserve = a.reserve;
        self.minted = self.minted.checked_add(a.minted)?;
        self.rate_carry = a.rate_carry;
        self.head = height;
        Ok(())
    }
    fn pin(&mut self, pin: PinnedCredit) -> std::result::Result<(), Missing> {
        if self.pins.len() == MAX_PINS {
            return Err(Missing::PinCapacity);
        }
        assert!(pin.origin_rows.len() <= MAX_ROWS_PER_PIN);
        assert_eq!(pin.credit.metadata.pool, self.pool);
        self.pins.push(pin);
        Ok(())
    }
    fn query(
        &self,
        kind: CommissionKind,
        through: u64,
    ) -> std::result::Result<CommissionCredit, Missing> {
        if through < self.initial_height || through > self.head {
            return Err(Missing::Refused(Reject::Authorization));
        }
        let predecessor = match kind {
            CommissionKind::Shares => self.shares_cutoff,
            CommissionKind::Reserve => self.reserve_cutoff,
        };
        if through <= predecessor {
            return Err(Missing::Refused(Reject::Conflict));
        }
        if kind == CommissionKind::Reserve && through != self.head {
            return Err(Missing::Refused(Reject::Authorization));
        }
        let p = self
            .pins
            .iter()
            .find(|pin| {
                pin.credit.kind == kind
                    && pin.credit.through_height == through
                    && !pin.credit.after_reward
                    && pin.credit.from_height == predecessor + 1
            })
            .ok_or(Missing::Dependency)?;
        let mut credit = p.credit.clone();
        credit.applied_height = self.head + 1;
        Ok(credit)
    }
    /// Candidate-only cache transition. This does not authorize a financial
    /// effect; a production consumer still owns proof/current-state acceptance.
    fn materialize_q(
        &mut self,
        kind: CommissionKind,
        through: u64,
    ) -> std::result::Result<(), Missing> {
        let credit = self.query(kind, through)?;
        match kind {
            CommissionKind::Shares => {
                self.claimed_shares = self
                    .claimed_shares
                    .checked_add(credit.metadata.units)
                    .unwrap();
                self.shares_cutoff = through;
            }
            CommissionKind::Reserve => {
                self.claimed_reserve = self
                    .claimed_reserve
                    .checked_add(credit.metadata.units)
                    .unwrap();
                self.reserve = self.reserve.checked_sub(credit.metadata.units).unwrap();
                self.reserve_cutoff = through;
                self.reserve_generation += 1;
            }
        }
        Ok(())
    }
    fn encode(&self) -> Vec<u8> {
        let mut b = b"G1QDATA1".to_vec();
        b.extend(self.binding);
        b.extend(self.pool);
        for n in [
            self.initial_height,
            self.head,
            self.shares_cutoff,
            self.reserve_cutoff,
            self.reserve_generation,
        ] {
            b.extend(n.to_le_bytes());
        }
        for n in [self.book.backing, self.book.supply, self.reserve] {
            b.extend(n.encode());
        }
        for n in [self.minted, self.claimed_shares, self.claimed_reserve] {
            b.extend(n.encode());
        }
        b.extend(self.rate_carry.to_le_bytes());
        assert!(b.len() <= 256);
        b.extend((self.pins.len() as u32).to_le_bytes());
        for pin in &self.pins {
            b.extend(pin.encode());
        }
        assert!(b.len() <= MAX_Q_BYTES);
        b
    }
}
fn same_credit(a: &CommissionCredit, b: &CommissionCredit) {
    assert_eq!(a.identity, b.identity);
    assert_eq!(a.metadata.encode().unwrap(), b.metadata.encode().unwrap());
    assert_eq!(
        (
            a.from_height,
            a.through_height,
            a.applied_height,
            a.after_reward,
            a.reserve_predecessor
        ),
        (
            b.from_height,
            b.through_height,
            b.applied_height,
            b.after_reward,
            b.reserve_predecessor
        )
    );
}
fn step(reference: &mut State, q: &mut Q, height: u64, reward: u64, block_id: Id) {
    let rate = reference.commission_rate(q.pool).unwrap();
    reference
        .begin_finalized(height, height, 0, block_id, [99; 32], &[])
        .unwrap();
    reference.finish_finalized(reward, 0).unwrap();
    q.step_q(height, reward, 0, rate).unwrap();
    let p = &reference.pools[&q.pool];
    assert_eq!(q.book, p.pool);
    assert_eq!(q.reserve, p.commission.reserve);
    assert_eq!(q.minted, p.commission.minted);
    assert_eq!(q.rate_carry, p.commission.rate_carry);
}

#[test]
fn g1_scalar_with_bounded_pins_cannot_answer_dormant_unpinned_cutoff() {
    let f = build_fixture_sized(100_000, true);
    let mut reference = f.state.clone();
    let pool = only(&reference);
    let mut q = Q::project_initial(&reference, pool);
    for height in 1..=4 {
        step(
            &mut reference,
            &mut q,
            height,
            if height == 4 { 0 } else { 4_000_000 },
            [height as u8; 32],
        );
        if height == 1 || height == 2 {
            q.pin(PinnedCredit::capture(&reference, pool, height).unwrap())
                .unwrap();
        }
    }
    same_credit(
        &q.query(CommissionKind::Shares, 1).unwrap(),
        &reference.commission_credit_through(pool, 1).unwrap(),
    );
    same_credit(
        &q.query(CommissionKind::Shares, 2).unwrap(),
        &reference.commission_credit_through(pool, 2).unwrap(),
    );
    let dormant = reference.commission_credit_through(pool, 3).unwrap();
    assert!(dormant.metadata.units > Units::ZERO);
    assert!(matches!(
        q.query(CommissionKind::Shares, 3),
        Err(Missing::Dependency)
    ));
    // Pin objects include their actual origin bytes; both pin slots are
    // exhausted, and all three retained rows are charged explicitly.
    assert_eq!(q.pins.len(), 2);
    assert_eq!(q.pins.iter().map(|p| p.origin_rows.len()).sum::<usize>(), 3);
    assert!(q.pins.iter().all(|p| p.credit.through_height <= 2));
    let zero_progress = reference.commission_credit_through(pool, 4).unwrap();
    assert_eq!(zero_progress.metadata.units, dormant.metadata.units);
    assert_ne!(zero_progress.identity, dormant.identity);
    assert!(q.encode().len() <= MAX_Q_BYTES);
    assert_eq!(
        q.pin(PinnedCredit::capture(&reference, pool, 4).unwrap())
            .err(),
        Some(Missing::PinCapacity)
    );
    // This predecessor/cache seam uses the real materialization routine as
    // DATA only, not apply_checked or a claimed valid cryptographic transition.
    let credit = reference.commission_credit_through(pool, 1).unwrap();
    reference.materialize_credit(credit).unwrap();
    q.materialize_q(CommissionKind::Shares, 1).unwrap();
    assert_eq!(
        reference.commission_credit_through(pool, 1).err(),
        Some(Reject::Conflict)
    );
    assert!(matches!(
        q.query(CommissionKind::Shares, 1),
        Err(Missing::Refused(Reject::Conflict))
    ));
    assert_eq!(
        reference.commission_credit_through(pool, 0).err(),
        Some(Reject::Authorization)
    );
    assert!(matches!(
        q.query(CommissionKind::Shares, 0),
        Err(Missing::Refused(Reject::Authorization))
    ));
}

#[test]
fn g1_equal_candidate_bytes_lose_real_statement_entitlement_identity() {
    let f = build_fixture_sized(100_000, true);
    let mut a = f.state.clone();
    let mut b = f.state.clone();
    let pool = only(&a);
    let mut qa = Q::project_initial(&a, pool);
    let mut qb = Q::project_initial(&b, pool);
    for height in 1..=4 {
        let id = [height as u8; 32];
        let different = if height == 2 { [22; 32] } else { id };
        step(&mut a, &mut qa, height, 4_000_000, id);
        step(&mut b, &mut qb, height, 4_000_000, different);
        if height == 1 {
            qa.pin(PinnedCredit::capture(&a, pool, 1).unwrap()).unwrap();
            qb.pin(PinnedCredit::capture(&b, pool, 1).unwrap()).unwrap();
        }
    }
    assert_eq!(qa.encode(), qb.encode());
    assert_eq!(a.binding(), b.binding());
    assert!(a.encode().is_ok() && b.encode().is_ok());
    let ca = a.commission_credit_through(pool, 2).unwrap();
    let cb = b.commission_credit_through(pool, 2).unwrap();
    assert_eq!(ca.metadata.units, cb.metadata.units);
    assert_ne!(ca.identity, cb.identity);
    assert!(matches!(
        qa.query(CommissionKind::Shares, 2),
        Err(Missing::Dependency)
    ));
    assert!(matches!(
        qb.query(CommissionKind::Shares, 2),
        Err(Missing::Dependency)
    ));
    let witness = Witness::adoption(
        a.binding(),
        a.checkpoint(),
        ca.identity,
        scalar(77).field(),
        ca.metadata.clone(),
        a.genesis.context().identity(),
        a.genesis.root(),
    )
    .unwrap()
    .with_commission_selection(ca.selection())
    .unwrap();
    // Earliest production consumer of this exact credit entitlement. It does
    // not inspect the differing state checkpoint, isolating prefix identity.
    same_credit(&a.statement_credit(&witness.statement).unwrap(), &ca);
    assert_eq!(
        b.statement_credit(&witness.statement).err(),
        Some(Reject::Authorization)
    );
    // Both histories are reached through the normal component block reducer
    // from the SAME independently validated genesis. Block IDs are synthetic;
    // no claim of native replay, proof verification or signed reachability.
    assert_eq!(a.genesis.artifact_identity(), b.genesis.artifact_identity());
}
