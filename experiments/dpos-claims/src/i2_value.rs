//! One finite exact candidate, not a production closure claim.
//!
//! A value is a reduced nonnegative `u128/u64`, with positive denominator,
//! unique zero `0/1`, and value at most NAM's precision-zero native issuance
//! cap. Thus every accepted numerator is at most `CAP * u64::MAX < 2^114`.
//! Encoding is exactly 24 little-endian bytes (numerator then denominator),
//! with no sign, version, allocation, field reduction, or alternate encoding.
//!
//! Arithmetic first cancels common factors, then uses checked u128 integer
//! products/sums and reduces before requiring a u64 denominator. Denominator
//! products fit u128; numerator products/sums must independently fit u128.
//! Any intermediate or final capacity failure returns `Bounds` without mutation
//! or rounding, even when a wider temporary representation could find a result.
//! Comparisons use Euclidean quotients/remainders, never cross-products. Whole
//! withdrawal returns the exact fractional remainder to the same owner.
//!
//! These bounds do NOT make accepted positions closed under future required
//! rewards. The executable `s04_i2_value_existing_owner_reward_capacity_blocker`
//! preserves a counterexample: an existing owner has 1/D, D=u64::MAX, in a
//! pool backed by exactly 3; one auto-compounded reward requires 4/(3D), whose
//! reduced denominator cannot fit. Other ownership 3-1/D is representable.
//! Refusing that already-required transition is a capacity error and an A01
//! economic/recovery blocker, not economic PASS or permission to lock value,
//! round, introduce a minimum stake, or confiscate an owner-held remainder.

use crate::{Reject, Result};
use std::cmp::Ordering;

pub const CAP: u128 = cec_nam::supply::TOTAL_CEC;
pub const ENCODED_LEN: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rational {
    numerator: u128,
    denominator: u64,
}

impl Rational {
    pub const ZERO: Self = Self {
        numerator: 0,
        denominator: 1,
    };

    /// Accept an already canonical value; do not silently normalize wire input.
    pub fn new(numerator: u128, denominator: u64) -> Result<Self> {
        if denominator == 0
            || gcd(numerator, u128::from(denominator)) != 1
            || numerator > CAP * u128::from(denominator)
        {
            return Err(Reject::Bounds);
        }
        Ok(Self {
            numerator,
            denominator,
        })
    }

    /// Reduce an exact arithmetic input; canonical decoding uses `new` instead.
    pub fn normalized(numerator: u128, denominator: u64) -> Result<Self> {
        Self::reduce(numerator, u128::from(denominator))
    }

    pub fn integer(value: u64) -> Result<Self> {
        Self::new(u128::from(value), 1)
    }

    pub const fn numerator(self) -> u128 {
        self.numerator
    }

    pub const fn denominator(self) -> u64 {
        self.denominator
    }

    pub const fn is_zero(self) -> bool {
        self.numerator == 0
    }

    pub fn encode(self) -> [u8; ENCODED_LEN] {
        let mut bytes = [0; ENCODED_LEN];
        bytes[..16].copy_from_slice(&self.numerator.to_le_bytes());
        bytes[16..].copy_from_slice(&self.denominator.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ENCODED_LEN {
            return Err(Reject::Encoding);
        }
        let numerator = u128::from_le_bytes(bytes[..16].try_into().unwrap());
        let denominator = u64::from_le_bytes(bytes[16..].try_into().unwrap());
        Self::new(numerator, denominator)
    }

    pub fn checked_add(self, other: Self) -> Result<Self> {
        let (left, right, denominator) = self.common_terms(other)?;
        Self::reduce(left.checked_add(right).ok_or(Reject::Bounds)?, denominator)
    }

    pub fn checked_sub(self, other: Self) -> Result<Self> {
        let (left, right, denominator) = self.common_terms(other)?;
        Self::reduce(left.checked_sub(right).ok_or(Reject::Bounds)?, denominator)
    }

    pub fn mul_ratio(self, numerator: u64, denominator: u64) -> Result<Self> {
        if denominator == 0 {
            return Err(Reject::Bounds);
        }
        if self.is_zero() || numerator == 0 {
            return Ok(Self::ZERO);
        }
        let ratio_gcd = gcd(u128::from(numerator), u128::from(denominator));
        let mut factor_n = u128::from(numerator) / ratio_gcd;
        let mut factor_d = u128::from(denominator) / ratio_gcd;
        let mut value_n = self.numerator;
        let mut value_d = u128::from(self.denominator);
        let cancel_n = gcd(value_n, factor_d);
        value_n /= cancel_n;
        factor_d /= cancel_n;
        let cancel_d = gcd(factor_n, value_d);
        factor_n /= cancel_d;
        value_d /= cancel_d;
        Self::reduce(
            value_n.checked_mul(factor_n).ok_or(Reject::Bounds)?,
            value_d.checked_mul(factor_d).ok_or(Reject::Bounds)?,
        )
    }

    /// Split the whole-atom portion from the same owner's fractional remainder.
    /// This arithmetic result does not establish native note spendability.
    pub fn whole_and_carry(self) -> (u64, Self) {
        let denominator = u128::from(self.denominator);
        // Canonical invariants prove quotient <= CAP < u64::MAX and carry
        // denominator <= the original. No new capacity condition is introduced.
        let whole = (self.numerator / denominator) as u64;
        let remainder = self.numerator % denominator;
        let divisor = gcd(remainder, denominator);
        (
            whole,
            Self {
                numerator: remainder / divisor,
                denominator: (denominator / divisor) as u64,
            },
        )
    }

    fn common_terms(self, other: Self) -> Result<(u128, u128, u128)> {
        let left_d = u128::from(self.denominator);
        let right_d = u128::from(other.denominator);
        let divisor = gcd(left_d, right_d);
        let left_factor = right_d / divisor;
        let right_factor = left_d / divisor;
        Ok((
            self.numerator
                .checked_mul(left_factor)
                .ok_or(Reject::Bounds)?,
            other
                .numerator
                .checked_mul(right_factor)
                .ok_or(Reject::Bounds)?,
            left_d.checked_mul(left_factor).ok_or(Reject::Bounds)?,
        ))
    }

    fn reduce(numerator: u128, denominator: u128) -> Result<Self> {
        if denominator == 0 {
            return Err(Reject::Bounds);
        }
        let divisor = gcd(numerator, denominator);
        Self::new(
            numerator / divisor,
            u64::try_from(denominator / divisor).map_err(|_| Reject::Bounds)?,
        )
    }
}

fn gcd(mut left: u128, mut right: u128) -> u128 {
    while right != 0 {
        (left, right) = (right, left % right);
    }
    left
}

impl Ord for Rational {
    fn cmp(&self, other: &Self) -> Ordering {
        let (mut left_n, mut left_d) = (self.numerator, u128::from(self.denominator));
        let (mut right_n, mut right_d) = (other.numerator, u128::from(other.denominator));
        let mut reversed = false;
        loop {
            let order = (left_n / left_d).cmp(&(right_n / right_d));
            if order != Ordering::Equal {
                return if reversed { order.reverse() } else { order };
            }
            let (left_r, right_r) = (left_n % left_d, right_n % right_d);
            if left_r == 0 || right_r == 0 {
                let order = left_r.cmp(&right_r);
                return if reversed { order.reverse() } else { order };
            }
            (left_n, left_d) = (left_d, left_r);
            (right_n, right_d) = (right_d, right_r);
            reversed = !reversed;
        }
    }
}

impl PartialOrd for Rational {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(n: u128, d: u64) -> Rational {
        Rational::new(n, d).unwrap()
    }

    fn wire(n: u128, d: u64) -> Vec<u8> {
        [n.to_le_bytes().as_slice(), d.to_le_bytes().as_slice()].concat()
    }

    #[test]
    fn s04_i2_value_full_range_seeds_and_general_fractions() {
        for amount in [
            1,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            1_000_000_000_000,
            3_000_000_000_000,
            45_000_000_000_000,
            200_000_000_000_000,
            CAP as u64,
        ] {
            let value = Rational::integer(amount).unwrap();
            assert_eq!(Rational::decode(&value.encode()), Ok(value));
            assert_eq!(value.whole_and_carry(), (amount, Rational::ZERO));
        }
        for (n, d) in [
            (1, 11),
            (100, 109),
            (300, 11),
            (1180, 11),
            (1510, 3),
            (302, 3),
            (13, 17),
            (19, 23),
            (29, 31),
        ] {
            let value = r(n, d);
            assert_eq!(Rational::decode(&value.encode()), Ok(value));
            let (whole, carry) = value.whole_and_carry();
            assert_eq!(
                Rational::integer(whole).unwrap().checked_add(carry),
                Ok(value)
            );
        }
    }

    #[test]
    fn s04_i2_value_canonical_codec_and_bounds() {
        assert_eq!(Rational::new(0, 1), Ok(Rational::ZERO));
        for (n, d) in [(1, 0), (0, 2), (2, 2), (u128::MAX, 1), (CAP + 1, 1)] {
            assert_eq!(Rational::new(n, d), Err(Reject::Bounds));
            assert_eq!(Rational::decode(&wire(n, d)), Err(Reject::Bounds));
        }
        assert_eq!(Rational::normalized(4, 6), Ok(r(2, 3)));
        assert_eq!(Rational::normalized(0, 19), Ok(Rational::ZERO));
        assert_eq!(Rational::normalized(0, 0), Err(Reject::Bounds));
        assert_eq!(Rational::decode(&[0; 23]), Err(Reject::Encoding));
        let mut trailing = r(13, 17).encode().to_vec();
        trailing.push(0);
        assert_eq!(Rational::decode(&trailing), Err(Reject::Encoding));
        let max = Rational::integer(CAP as u64).unwrap();
        assert_eq!(max.checked_add(r(1, 11)), Err(Reject::Bounds));
        assert_eq!(r(1, 11).checked_sub(r(2, 11)), Err(Reject::Bounds));
        assert_eq!(max.mul_ratio(2, 1), Err(Reject::Bounds));
        assert_eq!(r(1, 11).mul_ratio(1, 0), Err(Reject::Bounds));
        assert_eq!(max, Rational::integer(CAP as u64).unwrap());
    }

    #[test]
    fn s04_i2_value_exact_split_recombine_and_owned_final_carry() {
        let original = Rational::integer(3_000_000_000_000).unwrap();
        let split = original.mul_ratio(13, 17).unwrap();
        let rest = original.checked_sub(split).unwrap();
        assert_eq!(split.checked_add(rest), Ok(original));
        assert_eq!(split.mul_ratio(17, 13), Ok(original));

        // A full exit exposes whole atoms and its own exact carry. Another
        // owner's carry is neither absorbed nor rounded into this withdrawal.
        let alice = r(300, 11);
        let bob = r(8, 11);
        assert_eq!(alice.checked_add(bob), Ok(Rational::integer(28).unwrap()));
        let (paid, alice_reserve) = alice.whole_and_carry();
        assert_eq!((paid, alice_reserve), (27, r(3, 11)));
        assert_eq!(
            alice_reserve.checked_add(bob),
            Ok(Rational::integer(1).unwrap())
        );
        assert_eq!(alice_reserve.whole_and_carry(), (0, alice_reserve));
        assert_eq!(bob.whole_and_carry(), (0, bob));
        assert!(Rational::integer(1).unwrap() > alice_reserve);
        assert_eq!(
            Rational::integer(paid).unwrap().checked_add(alice_reserve),
            Ok(alice)
        );
    }

    #[test]
    fn s04_i2_value_overflow_free_comparison_and_checked_intermediates() {
        let d = u64::MAX;
        let lower = r(CAP * u128::from(d) - 1, d);
        let upper = r(CAP * u128::from(d - 1) - 1, d - 1);
        // Both naive cross-products exceed u128, yet comparison is exact.
        assert!(lower.numerator().checked_mul(u128::from(d - 1)).is_none());
        assert!(lower > upper);
        assert!(lower < Rational::integer(CAP as u64).unwrap());
        assert_eq!(lower.checked_add(upper), Err(Reject::Bounds));
        assert_eq!(r(1, d).checked_add(r(u128::from(d - 1), d)), Ok(r(1, 1)));
        assert_eq!(r(2, 3).cmp(&r(3, 4)), Ordering::Less);
        assert_eq!(r(2, 3).cmp(&r(2, 3)), Ordering::Equal);
        assert_eq!(Rational::ZERO.cmp(&r(1, d)), Ordering::Less);
    }

    #[test]
    fn s04_i2_value_existing_owner_reward_capacity_blocker() {
        let d = u64::MAX;
        let tiny_owner = r(1, d);
        let other_owner = r(3 * u128::from(d) - 1, d);
        let backing = Rational::integer(3).unwrap();
        assert_eq!(tiny_owner.checked_add(other_owner), Ok(backing));
        assert_eq!(backing.whole_and_carry(), (3, Rational::ZERO));
        assert_eq!(tiny_owner.whole_and_carry(), (0, tiny_owner));
        assert_eq!(other_owner.whole_and_carry(), (2, r(u128::from(d - 1), d)));

        // Mandatory auto-compounding of one reward applies 4/3 to every
        // ownership position. 4/(3D) is irreducible and 3D exceeds u64.
        assert_eq!(gcd(4, 3 * u128::from(d)), 1);
        assert!(3 * u128::from(d) > u128::from(u64::MAX));
        let required_reward_transition = tiny_owner.mul_ratio(4, 3);
        assert_eq!(required_reward_transition, Err(Reject::Bounds));
        assert_eq!(tiny_owner, r(1, d));
        assert_eq!(tiny_owner.checked_add(other_owner), Ok(backing));
        // This test passing records the expected arithmetic capacity error;
        // it does not establish economic closure or recovery readiness.
    }
}
