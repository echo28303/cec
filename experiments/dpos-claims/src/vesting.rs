//! Native vesting component, initialized only by authenticated plan DATA.
//! No note issuance, spending, clock, RPC finality claim, or durable redemption.
use crate::{
    Id, Reject, Result,
    genesis_plan::{AllocationKey, InitializationPlan, LockedGrant, Schedule, TRILLION},
};
use cec_nam::note::FieldBytes;

/// The future application must construct this only from its verified committed
/// finality boundary. This component cannot verify finality certificates and its
/// test constructor does not claim otherwise. No boolean can upgrade an RPC tip.
#[derive(Clone, Copy)]
pub struct FinalizedHeight(u64);
impl FinalizedHeight {
    pub fn from_verified_application(height: u64) -> Self {
        Self(height)
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Vesting {
    plan: Id,
    allocation: AllocationKey,
    owner: FieldBytes,
    schedule: Schedule,
    locked_initial: u64,
    initial_unlocked: u64,
    last_height: u64,
    eligible: u8,
    consumed: u8,
}
#[derive(Clone, PartialEq, Eq)]
pub struct ReleasedEntitlement {
    owner: FieldBytes,
    amount: u64,
    through: u8,
    plan: Id,
}
impl ReleasedEntitlement {
    pub fn owner(&self) -> FieldBytes {
        self.owner
    }
    pub fn amount(&self) -> u64 {
        self.amount
    }
    pub fn through(&self) -> u8 {
        self.through
    }
    pub fn plan(&self) -> Id {
        self.plan
    }
}
impl Vesting {
    pub fn from_plan(plan: &InitializationPlan) -> Result<Self> {
        Self::checked(plan.identity(), plan.locked_grant())
    }
    fn checked(plan: Id, g: LockedGrant) -> Result<Self> {
        g.schedule.validate()?;
        if g.amount != 45 * TRILLION || g.initial_unlocked != 5 * TRILLION || g.owner.is_zero() {
            return Err(Reject::Bounds);
        }
        Ok(Self {
            plan,
            allocation: g.allocation,
            owner: g.owner,
            schedule: g.schedule,
            locked_initial: g.amount,
            initial_unlocked: g.initial_unlocked,
            last_height: g.schedule.origin_height,
            eligible: 0,
            consumed: 0,
        })
    }
    /// Reclassification of already-issued backing, not credit/issuance. Skipped
    /// observations account for every newly eligible tranche exactly once.
    pub fn observe(&mut self, height: FinalizedHeight) -> Result<u64> {
        if height.0 < self.last_height {
            return Err(Reject::State);
        }
        let elapsed = height
            .0
            .checked_sub(self.schedule.origin_height)
            .ok_or(Reject::Bounds)?;
        let eligible = (elapsed / self.schedule.interval_blocks).min(45) as u8;
        let newly = (eligible - self.eligible) as u64 * TRILLION;
        self.last_height = height.0;
        self.eligible = eligible;
        Ok(newly)
    }
    /// Cumulative idempotent component redemption. The destination is fixed by
    /// the authenticated allocation, with no operator/admin/recipient override.
    /// This returned DATA cannot spend native CEC; actual proof, storage and note
    /// creation require the future common native consumer.
    pub fn release_through(&mut self, tranche: u8) -> Result<ReleasedEntitlement> {
        if tranche == 0 || tranche > 45 || tranche > self.eligible {
            return Err(Reject::State);
        }
        if tranche < self.consumed {
            return Err(Reject::State);
        }
        let amount = (tranche - self.consumed) as u64 * TRILLION;
        self.consumed = tranche;
        Ok(ReleasedEntitlement {
            owner: self.owner,
            amount,
            through: tranche,
            plan: self.plan,
        })
    }
    pub fn eligible_amount(&self) -> u64 {
        self.eligible as u64 * TRILLION
    }
    pub fn consumed_amount(&self) -> u64 {
        self.consumed as u64 * TRILLION
    }
    pub fn still_locked(&self) -> u64 {
        self.locked_initial - self.eligible_amount()
    }
    pub fn available_amount(&self) -> u64 {
        self.eligible_amount() - self.consumed_amount()
    }
    pub fn initial_unlocked(&self) -> u64 {
        self.initial_unlocked
    }
    pub fn owner(&self) -> FieldBytes {
        self.owner
    }
    pub fn allocation(&self) -> AllocationKey {
        self.allocation
    }
    pub fn last_height(&self) -> u64 {
        self.last_height
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use pasta_curves::Fp;
    fn fixture() -> Vesting {
        Vesting::checked(
            [1; 32],
            LockedGrant {
                allocation: AllocationKey {
                    asset: [0; 32],
                    ordinal: 2,
                },
                owner: FieldBytes::from_field(Fp::from(9)),
                amount: 45 * TRILLION,
                initial_unlocked: 5 * TRILLION,
                schedule: Schedule {
                    origin_height: 10,
                    interval_blocks: 172800,
                },
            },
        )
        .unwrap()
    }
    #[test]
    fn height_vesting_boundaries_and_no_double_release() {
        let mut v = fixture();
        assert_eq!(v.initial_unlocked(), 5 * TRILLION);
        let snapshot = v.clone();
        assert!(v.release_through(1).is_err());
        assert!(v == snapshot);
        assert_eq!(v.observe(FinalizedHeight(10)).unwrap(), 0);
        assert_eq!(v.observe(FinalizedHeight(172809)).unwrap(), 0);
        assert_eq!(v.available_amount(), 0);
        let halted = v.clone();
        assert_eq!(v.observe(FinalizedHeight(172809)).unwrap(), 0);
        assert!(v == halted);
        assert_eq!(v.observe(FinalizedHeight(172810)).unwrap(), TRILLION);
        let release = v.release_through(1).unwrap();
        assert_eq!(release.amount(), TRILLION);
        assert!(release.owner() == v.owner());
        assert_eq!(v.release_through(1).unwrap().amount(), 0);
        assert_eq!(v.consumed_amount(), TRILLION);
        let snapshot = v.clone();
        assert!(v.release_through(2).is_err());
        assert!(v == snapshot);
        assert_eq!(v.observe(FinalizedHeight(172811)).unwrap(), 0);
        assert_eq!(v.observe(FinalizedHeight(518410)).unwrap(), 2 * TRILLION);
        assert_eq!(v.eligible_amount(), 3 * TRILLION);
        assert_eq!(v.release_through(3).unwrap().amount(), 2 * TRILLION);
        let snapshot = v.clone();
        assert!(v.observe(FinalizedHeight(518409)).is_err());
        assert!(v == snapshot);
        assert!(v.release_through(2).is_err());
        assert!(v == snapshot);
        assert_eq!(v.observe(FinalizedHeight(7776009)).unwrap(), 41 * TRILLION);
        assert_eq!(v.still_locked(), TRILLION);
        assert_eq!(v.observe(FinalizedHeight(7776010)).unwrap(), TRILLION);
        assert_eq!(v.still_locked(), 0);
        assert_eq!(v.observe(FinalizedHeight(7776011)).unwrap(), 0);
        assert_eq!(v.observe(FinalizedHeight(7948810)).unwrap(), 0);
        assert_eq!(v.eligible_amount(), 45 * TRILLION);
        assert_eq!(v.release_through(45).unwrap().amount(), 42 * TRILLION);
        assert_eq!(v.available_amount(), 0);
        assert_eq!(v.release_through(45).unwrap().amount(), 0);
        let snapshot = v.clone();
        assert!(v.release_through(46).is_err());
        assert!(v == snapshot);
    }
    #[test]
    fn schedules_fail_closed() {
        assert_eq!(
            Schedule {
                origin_height: 10,
                interval_blocks: 172800
            }
            .height(1),
            Ok(172810)
        );
        assert_eq!(
            Schedule {
                origin_height: 10,
                interval_blocks: 172800
            }
            .height(45),
            Ok(7776010)
        );
        assert!(
            Schedule {
                origin_height: 0,
                interval_blocks: 0
            }
            .validate()
            .is_err()
        );
        assert!(
            Schedule {
                origin_height: u64::MAX,
                interval_blocks: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Schedule {
                origin_height: 0,
                interval_blocks: u64::MAX
            }
            .validate()
            .is_err()
        );
        assert!(
            Schedule {
                origin_height: 0,
                interval_blocks: 1
            }
            .height(46)
            .is_err()
        );
    }
}
