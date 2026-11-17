//! The locked principal was issued at genesis. Delivery consumes one original
//! right and never enters pool power, subsidy issuance or reward backing.
use super::*;
use cec_nam::vesting::{Statement, source};

impl State {
    pub fn locked_allocation(&self) -> Option<&cec_nam::genesis_partition::Locked> {
        self.genesis.partition().locked()
    }
    pub fn check_vesting(&self, statement: &Statement, height: u64) -> Result<()> {
        if self.config.local_profile != cec_core::pndr_dpos_b08_binding::profile()
            && !self.config.supply_vesting_admission()
        {
            return Err(Reject::Authorization);
        }
        statement
            .check_locked(
                self.locked_allocation().ok_or(Reject::State)?,
                self.genesis.context(),
                self.binding,
                self.config.local_profile,
                height,
            )
            .map_err(|_| Reject::Authorization)?;
        if self.source_consumed_checked(statement.source())? {
            return Err(Reject::Conflict);
        }
        Ok(())
    }
    /// The common evaluator already verified the exact monetary proof. Its
    /// native fold or nonpersistable proposal clone owns the height cursor.
    pub(crate) fn apply_vesting(&mut self, statement: &Statement) -> Result<()> {
        if self.in_progress.is_none() {
            return Err(Reject::State);
        }
        self.check_vesting(statement, self.height)?;
        self.consume_source(statement.source())?;
        Ok(())
    }
    pub fn vesting_consumed_bitmap_checked(&self) -> Result<u64> {
        let Some(locked) = self.locked_allocation() else {
            return Ok(0);
        };
        (1..=45).try_fold(0, |bitmap, tranche| {
            Ok(bitmap
                | (u64::from(self.source_consumed_checked(source(locked.identity, tranche))?)
                    << (tranche - 1)))
        })
    }
    pub fn vesting_consumed_bitmap(&self) -> u64 {
        self.vesting_consumed_bitmap_checked()
            .expect("claim storage authentication")
    }
    pub fn vesting_delivered_atoms(&self) -> u128 {
        u128::from(self.vesting_consumed_bitmap().count_ones())
            * u128::from(cec_nam::genesis_partition::TRILLION)
    }
    /// Eligibility follows the authenticated native cursor and never consumes a
    /// right or changes the immutable genesis initialization counters.
    pub fn vesting_eligible_tranches(&self) -> u8 {
        self.locked_allocation().map_or(0, |locked| {
            (1..=45)
                .filter(|tranche| {
                    locked
                        .schedule
                        .height(*tranche)
                        .is_ok_and(|h| h <= self.height)
                })
                .count() as u8
        })
    }
    pub fn vesting_locked_atoms(&self) -> u128 {
        self.locked_allocation().map_or(0, |l| u128::from(l.amount))
            - self.vesting_delivered_atoms()
    }
    pub(super) fn is_vesting_source(&self, id: &Id) -> bool {
        (self.config.local_profile == cec_core::pndr_dpos_b08_binding::profile()
            || self.config.supply_vesting_admission())
            && self.locked_allocation().is_some_and(|locked| {
                (1..=45).any(|tranche| {
                    source(locked.identity, tranche) == *id
                        && locked
                            .schedule
                            .height(u64::from(tranche))
                            .is_ok_and(|h| h <= self.height)
                })
            })
    }
}
