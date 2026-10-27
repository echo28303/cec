//! Finite I2 accounting in integer asset quanta and recorded pool units.
//!
//! One native atom is Q quanta. Optional entry pays ceil(B*u/S); exit receives
//! floor(B*u/S), and final exit receives all backing. Rounding stays in backing.
//! Supplied excess and sub-atom exit carry remain owned by the original owner.
//! Rewards move funded assets from an owned source; empty pools leave that
//! source untouched. Products fit u128 because MAX < 2^62. This is accounting,
//! not native payment, historical pool-wide slash, or recovery implementation.
//! There is one eight-byte encoding and no rational reader or fallback.

use crate::{Reject, Result};

pub const Q: u64 = 4096;
pub const MAX: u64 = (cec_nam::supply::TOTAL_CEC as u64) * Q;
pub const ENCODED_LEN: usize = 8;
const _: () = assert!(cec_nam::supply::TOTAL_CEC <= u64::MAX as u128);
const _: () = assert!(MAX < (1_u64 << 62));

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Units(u64);

impl Units {
    pub const ZERO: Self = Self(0);

    pub fn new(value: u64) -> Result<Self> {
        if value > MAX {
            return Err(Reject::Bounds);
        }
        Ok(Self(value))
    }

    pub fn from_atoms(atoms: u64) -> Result<Self> {
        Self::new(atoms.checked_mul(Q).ok_or(Reject::Bounds)?)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn encode(self) -> [u8; ENCODED_LEN] {
        self.0.to_le_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; ENCODED_LEN] = bytes.try_into().map_err(|_| Reject::Encoding)?;
        Self::new(u64::from_le_bytes(bytes))
    }

    pub fn checked_add(self, other: Self) -> Result<Self> {
        Self::new(self.0.checked_add(other.0).ok_or(Reject::Bounds)?)
    }

    pub fn checked_sub(self, other: Self) -> Result<Self> {
        Self::new(self.0.checked_sub(other.0).ok_or(Reject::Bounds)?)
    }

    pub fn mul_small(self, factor: u64) -> Result<Self> {
        Self::new(self.0.checked_mul(factor).ok_or(Reject::Bounds)?)
    }

    /// This accounting split does not establish native note spendability.
    pub const fn atoms_and_carry(self) -> (u64, Self) {
        (self.0 / Q, Self(self.0 % Q))
    }

    fn from_wide(value: u128) -> Result<Self> {
        Self::new(u64::try_from(value).map_err(|_| Reject::Bounds)?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pool {
    pub backing: Units,
    pub supply: Units,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub units: Units,
    pub cost: Units,
    pub carry: Units,
}

impl Pool {
    pub fn new(backing: Units, supply: Units) -> Result<Self> {
        if supply == Units::ZERO && backing != Units::ZERO {
            return Err(Reject::Bounds);
        }
        Ok(Self { backing, supply })
    }

    /// Optional entry; a depleted pool refuses until separately funded backing
    /// is restored. Returned carry remains the supplying owner's property.
    pub fn deposit_units(self, units: Units, supplied: Units) -> Result<(Self, Entry)> {
        Self::new(self.backing, self.supply)?;
        if units == Units::ZERO {
            return Err(Reject::Bounds);
        }
        let cost = if self.supply == Units::ZERO {
            units
        } else {
            if self.backing == Units::ZERO {
                return Err(Reject::Bounds);
            }
            let product = u128::from(self.backing.0) * u128::from(units.0);
            let denominator = u128::from(self.supply.0);
            Units::from_wide(product / denominator + u128::from(product % denominator != 0))?
        };
        let next = Self::new(
            self.backing.checked_add(cost)?,
            self.supply.checked_add(units)?,
        )?;
        let carry = supplied.checked_sub(cost)?;
        Ok((next, Entry { units, cost, carry }))
    }

    /// Positive owned units always exit, even with zero backing. The final
    /// exit returns exactly all backing, leaving an empty pool.
    pub fn exit(self, units: Units) -> Result<(Self, Units)> {
        Self::new(self.backing, self.supply)?;
        if units == Units::ZERO || units > self.supply {
            return Err(Reject::Bounds);
        }
        let payout = Units::from_wide(
            u128::from(self.backing.0) * u128::from(units.0) / u128::from(self.supply.0),
        )?;
        let next = Self::new(
            self.backing.checked_sub(payout)?,
            self.supply.checked_sub(units)?,
        )?;
        Ok((next, payout))
    }

    /// Source plus backing must fit the funded global envelope. Every funded
    /// reward is representable for outstanding units. With no units, the
    /// original source owner retains the entire source unchanged.
    pub fn reward(self, amount: Units, source: Units) -> Result<(Self, Units)> {
        Self::new(self.backing, self.supply)?;
        self.backing.checked_add(source)?;
        let remainder = source.checked_sub(amount)?;
        if self.supply == Units::ZERO {
            return Ok((self, source));
        }
        Ok((
            Self::new(self.backing.checked_add(amount)?, self.supply)?,
            remainder,
        ))
    }
}

/// Optional liability split: refuse a fractional quantum instead of rounding
/// liabilities or implicitly reallocating a remainder.
pub fn exact_basis_split(basis: Units, left: Units, total: Units) -> Result<Units> {
    if total == Units::ZERO || left > total {
        return Err(Reject::Bounds);
    }
    let product = u128::from(basis.0) * u128::from(left.0);
    let denominator = u128::from(total.0);
    if product % denominator != 0 {
        return Err(Reject::Bounds);
    }
    Units::from_wide(product / denominator)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn u(value: u64) -> Units {
        Units::new(value).unwrap()
    }
    fn pool(backing: u64, supply: u64) -> Pool {
        Pool::new(u(backing), u(supply)).unwrap()
    }

    #[test]
    fn s04_i2_units_native_cap_u32_edges_and_quantum_codec() {
        for atoms in [
            0,
            1,
            u32::MAX as u64,
            u32::MAX as u64 + 1,
            1_000_000_000_000,
            cec_nam::supply::TOTAL_CEC as u64,
        ] {
            let value = Units::from_atoms(atoms).unwrap();
            assert_eq!(value.get(), atoms * Q);
            assert_eq!(value.atoms_and_carry(), (atoms, Units::ZERO));
            assert_eq!(Units::decode(&value.encode()), Ok(value));
        }
        for value in [0, 1, Q - 1, Q, Q + 1, MAX - 1, MAX] {
            let value = u(value);
            assert_eq!(Units::decode(&value.encode()), Ok(value));
            let (atoms, carry) = value.atoms_and_carry();
            assert!(carry.get() < Q);
            assert_eq!(
                Units::from_atoms(atoms).unwrap().checked_add(carry),
                Ok(value)
            );
        }
        assert_eq!(Units::decode(&[0; 7]), Err(Reject::Encoding));
        assert_eq!(Units::decode(&[0; 9]), Err(Reject::Encoding));
        assert_eq!(Units::decode(&(MAX + 1).to_le_bytes()), Err(Reject::Bounds));
        assert_eq!(Units::decode(&u64::MAX.to_le_bytes()), Err(Reject::Bounds));
        assert_eq!(
            Units::from_atoms(cec_nam::supply::TOTAL_CEC as u64 + 1),
            Err(Reject::Bounds)
        );
        assert_eq!(Units::from_atoms(u64::MAX), Err(Reject::Bounds));
        assert_eq!(u(MAX).checked_add(u(1)), Err(Reject::Bounds));
        assert_eq!(u(0).checked_sub(u(1)), Err(Reject::Bounds));
        assert_eq!(u(MAX).mul_small(2), Err(Reject::Bounds));
        assert_eq!(u(MAX).mul_small(u64::MAX), Err(Reject::Bounds));
        assert_eq!(u(0).mul_small(u64::MAX), Ok(Units::ZERO));
        assert_eq!(u(3).mul_small(7), Ok(u(21)));
    }

    #[test]
    fn s04_i2_units_zero_depleted_max_mandatory_reward_and_whole_exit() {
        let empty = pool(0, 0);
        assert_eq!(empty.reward(u(1), u(2)), Ok((empty, u(2))));
        assert_eq!(empty.reward(u(MAX), u(MAX)), Ok((empty, u(MAX))));
        assert_eq!(empty.exit(u(1)), Err(Reject::Bounds));
        assert_eq!(empty.deposit_units(u(0), u(1)), Err(Reject::Bounds));
        assert_eq!(Pool::new(u(1), u(0)), Err(Reject::Bounds));
        let malformed = Pool {
            backing: u(1),
            supply: u(0),
        };
        assert_eq!(malformed.reward(u(0), u(0)), Err(Reject::Bounds));
        assert_eq!(malformed.exit(u(1)), Err(Reject::Bounds));
        assert_eq!(malformed.deposit_units(u(1), u(1)), Err(Reject::Bounds));
        let depleted = pool(0, MAX);
        assert_eq!(depleted.deposit_units(u(1), u(1)), Err(Reject::Bounds));
        assert_eq!(depleted.exit(u(MAX)), Ok((empty, u(0))));
        let (restored, source) = depleted.reward(u(1), u(1)).unwrap();
        assert_eq!(source, u(0));
        assert_eq!(restored.exit(u(MAX)), Ok((empty, u(1))));
        let full = pool(MAX, MAX);
        assert_eq!(full.reward(u(0), u(0)), Ok((full, u(0))));
        assert_eq!(full.reward(u(0), u(1)), Err(Reject::Bounds));
        assert_eq!(full.reward(u(1), u(0)), Err(Reject::Bounds));
        assert_eq!(full.exit(u(MAX)), Ok((empty, u(MAX))));
        assert_eq!(full.deposit_units(u(1), u(1)), Err(Reject::Bounds));
        assert_eq!(pool(0, 1).reward(u(MAX), u(MAX)), Ok((pool(MAX, 1), u(0))));
        assert_eq!(pool(MAX - 1, MAX).reward(u(1), u(1)), Ok((full, u(0))));
        assert_eq!(full, pool(MAX, MAX));
        assert_eq!(depleted, pool(0, MAX));
        let (entered, entry) = empty.deposit_units(u(Q + 3), u(2 * Q + 7)).unwrap();
        assert_eq!(entry.carry, u(Q + 4));
        let (exited, owner_value) = entered.exit(entry.units).unwrap();
        assert_eq!(exited, empty);
        assert_eq!(owner_value.atoms_and_carry(), (1, u(3)));
        assert_eq!(owner_value.checked_add(entry.carry), Ok(u(2 * Q + 7)));
        assert_eq!(entry.carry.atoms_and_carry(), (1, u(4)));
        // Representative envelope extremes: reward never changes supply and
        // never fails for a valid funded amount, even for depleted/max supply.
        for backing in [0, 1, MAX / 2, MAX - 1, MAX] {
            for supply in [0, 1, MAX] {
                if supply == 0 && backing != 0 {
                    continue;
                }
                let before = pool(backing, supply);
                for source in [0, MAX - backing] {
                    for amount in [0, source / 2, source] {
                        let (after, retained) = before.reward(u(amount), u(source)).unwrap();
                        assert_eq!(after.supply, before.supply);
                        assert_eq!(after.backing.get() + retained.get(), backing + source);
                        if supply == 0 {
                            assert_eq!((after, retained), (before, u(source)));
                        } else {
                            assert_eq!(after.backing.get(), backing + amount);
                            assert_eq!(retained.get(), source - amount);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn s04_i2_units_small_entry_exit_no_profit_and_split_exit_bound() {
        for backing in 0..=12 {
            for supply in 0..=12 {
                if supply == 0 && backing != 0 {
                    continue;
                }
                let original = pool(backing, supply);
                for issued in 1..=12 {
                    let result = original.deposit_units(u(issued), u(1000));
                    if backing == 0 && supply > 0 {
                        assert_eq!(result, Err(Reject::Bounds));
                        assert_eq!(original, pool(backing, supply));
                        continue;
                    }
                    let (entered, entry) = result.unwrap();
                    let (after, paid) = entered.exit(u(issued)).unwrap();
                    assert!(paid <= entry.cost);
                    assert_eq!(after.backing.checked_add(paid), Ok(entered.backing));
                    assert_eq!(after.supply, original.supply);
                    assert_eq!(entry.cost.checked_add(entry.carry), Ok(u(1000)));
                    assert_eq!(
                        original.deposit_units(u(issued), entry.cost.checked_sub(u(1)).unwrap()),
                        Err(Reject::Bounds)
                    );
                    assert_eq!(original, pool(backing, supply));
                }
                for total in 1..=supply {
                    let (_, whole_paid) = original.exit(u(total)).unwrap();
                    for left in 1..total {
                        let (middle, first) = original.exit(u(left)).unwrap();
                        let (_, second) = middle.exit(u(total - left)).unwrap();
                        let split_paid = first.get() + second.get();
                        // Two sequential floors can retain at most one extra
                        // quantum compared with a single combined exit.
                        assert!(split_paid <= whole_paid.get());
                        assert!(whole_paid.get() - split_paid <= 1);
                    }
                }
            }
        }
    }

    fn assert_assets(state: Pool, source: Units, owners: &[Units], total: u64) {
        assert_eq!(
            state.backing.get() + source.get() + owners.iter().map(|v| v.get()).sum::<u64>(),
            total
        );
    }

    #[test]
    fn s04_i2_units_interleaved_global_assets_and_recorded_units() {
        for reward_before in [false, true] {
            let (mut state, entry) = pool(0, 0).deposit_units(u(12), u(17)).unwrap();
            let mut alice = entry.units;
            let mut source = u(20);
            let mut alice_cash = entry.carry;
            let mut bob_cash = u(16);
            let total = 53;
            assert_assets(state, source, &[alice_cash, bob_cash], total);
            if reward_before {
                (state, source) = state.reward(u(7), source).unwrap();
                assert_assets(state, source, &[alice_cash, bob_cash], total);
            }
            let (next, entry) = state.deposit_units(u(6), bob_cash).unwrap();
            state = next;
            bob_cash = entry.carry;
            let mut bob = entry.units;
            assert_eq!(alice.checked_add(bob), Ok(state.supply));
            assert_assets(state, source, &[alice_cash, bob_cash], total);
            if !reward_before {
                (state, source) = state.reward(u(7), source).unwrap();
                assert_assets(state, source, &[alice_cash, bob_cash], total);
            }
            let left = u(4);
            let right = alice.checked_sub(left).unwrap();
            let basis = u(18);
            let left_basis = exact_basis_split(basis, left, alice).unwrap();
            let right_basis = basis.checked_sub(left_basis).unwrap();
            assert_eq!(left_basis.checked_add(right_basis), Ok(basis));
            assert_eq!(
                left.checked_add(right).unwrap().checked_add(bob),
                Ok(state.supply)
            );
            assert_assets(state, source, &[alice_cash, bob_cash], total);
            alice = left.checked_add(right).unwrap();
            let (next, paid) = state.exit(alice).unwrap();
            state = next;
            alice_cash = alice_cash.checked_add(paid).unwrap();
            alice = Units::ZERO;
            assert_eq!(alice.checked_add(bob), Ok(state.supply));
            assert_assets(state, source, &[alice_cash, bob_cash], total);
            (state, source) = state.reward(u(3), source).unwrap();
            let (next, paid) = state.exit(bob).unwrap();
            state = next;
            bob_cash = bob_cash.checked_add(paid).unwrap();
            bob = Units::ZERO;
            assert_eq!(alice.checked_add(bob), Ok(state.supply));
            assert_eq!(state, pool(0, 0));
            assert_assets(state, source, &[alice_cash, bob_cash], total);
        }
    }

    #[test]
    fn s04_i2_units_max_product_and_exact_liability_split() {
        let product = u128::from(MAX) * u128::from(MAX);
        assert!(product < (1_u128 << 124));
        assert_eq!(exact_basis_split(u(MAX), u(MAX), u(MAX)), Ok(u(MAX)));
        assert_eq!(exact_basis_split(u(12), u(2), u(3)), Ok(u(8)));
        assert_eq!(exact_basis_split(u(12), u(0), u(3)), Ok(u(0)));
        assert_eq!(exact_basis_split(u(1), u(1), u(3)), Err(Reject::Bounds));
        assert_eq!(exact_basis_split(u(1), u(4), u(3)), Err(Reject::Bounds));
        assert_eq!(exact_basis_split(u(0), u(0), u(0)), Err(Reject::Bounds));
        let original = pool(MAX, MAX);
        assert_eq!(original.exit(u(MAX - 1)), Ok((pool(1, 1), u(MAX - 1))));
        assert_eq!(original, pool(MAX, MAX));
    }

    #[test]
    fn s04_i2_units_rounding_errors_less_than_one_quantum() {
        for backing in 1..=12_u64 {
            for supply in 1..=12_u64 {
                let original = pool(backing, supply);
                for issued in 1..=12_u64 {
                    let (_, entry) = original.deposit_units(u(issued), u(1000)).unwrap();
                    let exact = u128::from(backing) * u128::from(issued);
                    let rounded = u128::from(entry.cost.get()) * u128::from(supply);
                    assert!(rounded >= exact);
                    assert!(rounded - exact < u128::from(supply));
                }
                for removed in 1..=supply {
                    let (_, paid) = original.exit(u(removed)).unwrap();
                    let exact = u128::from(backing) * u128::from(removed);
                    let rounded = u128::from(paid.get()) * u128::from(supply);
                    assert!(exact >= rounded);
                    assert!(exact - rounded < u128::from(supply));
                }
            }
        }
    }

    #[test]
    fn s04_i2_units_cumulative_bounds_and_price_monotonicity() {
        let mut state = pool(17, 13);
        let mut source = u(100);
        let mut entry_errors = Vec::new();
        let mut exit_errors = Vec::new();
        for issued in [1, 3, 2, 5, 1, 4] {
            let before = state;
            let (next, entry) = state.deposit_units(u(issued), u(100)).unwrap();
            let denominator = u128::from(before.supply.get());
            let error = u128::from(entry.cost.get()) * denominator
                - u128::from(before.backing.get()) * u128::from(issued);
            entry_errors.push((error, denominator));
            assert!(
                u128::from(next.backing.get()) * u128::from(before.supply.get())
                    >= u128::from(before.backing.get()) * u128::from(next.supply.get())
            );
            state = next;
            (state, source) = state.reward(u(1), source).unwrap();
            let before = state;
            let (next, paid) = state.exit(u(1)).unwrap();
            let denominator = u128::from(before.supply.get());
            let error = u128::from(before.backing.get()) - u128::from(paid.get()) * denominator;
            exit_errors.push((error, denominator));
            assert!(
                u128::from(next.backing.get()) * u128::from(before.supply.get())
                    >= u128::from(before.backing.get()) * u128::from(next.supply.get())
            );
            assert!(next.backing.get() <= MAX && next.supply.get() <= MAX);
            state = next;
        }
        // Each local error is <1 quantum. A common integer denominator proves
        // their cumulative loss is strictly below the number of operations.
        for errors in [&entry_errors, &exit_errors] {
            let denominator: u128 = errors.iter().map(|(_, d)| d).product();
            let sum: u128 = errors.iter().map(|(n, d)| n * (denominator / d)).sum();
            assert!(sum < errors.len() as u128 * denominator);
        }
        assert_eq!(state.exit(state.supply), Ok((pool(0, 0), state.backing)));
    }

    #[test]
    fn s04_i2_units_historical_rational_denominator_counterexample() {
        // HISTORICAL: the removed exact rational candidate admitted 1/D and
        // 3-1/D. Reward factor 4/3 needed reduced 4/(3D), beyond its u64
        // denominator. This is historical integer mathematics, neither a
        // current representation nor a current expected transition refusal.
        let d = u128::from(u64::MAX);
        assert_eq!(1 + (3 * d - 1), 3 * d);
        assert!(3 * d > u128::from(u64::MAX));
        let (mut left, mut right) = (4, 3 * d);
        while right != 0 {
            (left, right) = (right, left % right);
        }
        assert_eq!(left, 1);
    }
}
