//! Exact rational fee-rate ordering without a widening type or cross product.
use crate::{Reject, Result};
use std::cmp::Ordering;

/// Compare nonnegative offers per positive work unit. Euclid's algorithm
/// compares continued fractions; every arithmetic operation is bounded by its
/// original u128 operand, including when either cross product would overflow.
pub fn compare_rates(
    mut fee_a: u128,
    mut work_a: u128,
    mut fee_b: u128,
    mut work_b: u128,
) -> Result<Ordering> {
    if work_a == 0 || work_b == 0 {
        return Err(Reject::Bounds);
    }
    let mut reversed = false;
    loop {
        let qa = fee_a / work_a;
        let qb = fee_b / work_b;
        if qa != qb {
            return Ok(if reversed { qb.cmp(&qa) } else { qa.cmp(&qb) });
        }
        let ra = fee_a % work_a;
        let rb = fee_b % work_b;
        let answer = match (ra == 0, rb == 0) {
            (true, true) => Some(Ordering::Equal),
            (true, false) => Some(Ordering::Less),
            (false, true) => Some(Ordering::Greater),
            _ => None,
        };
        if let Some(order) = answer {
            return Ok(if reversed { order.reverse() } else { order });
        }
        fee_a = work_a;
        work_a = ra;
        fee_b = work_b;
        work_b = rb;
        reversed = !reversed;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_rates_include_cross_product_overflow_and_zero() {
        assert_eq!(compare_rates(0, 1, 0, u128::MAX), Ok(Ordering::Equal));
        assert_eq!(
            compare_rates(u128::MAX, u128::MAX - 1, u128::MAX - 1, u128::MAX),
            Ok(Ordering::Greater)
        );
        assert_eq!(compare_rates(7, 3, 14, 6), Ok(Ordering::Equal));
        assert_eq!(compare_rates(1, 0, 1, 1), Err(Reject::Bounds));
        for a in 0..24u128 {
            for b in 1..24u128 {
                for c in 0..24u128 {
                    for d in 1..24u128 {
                        assert_eq!(compare_rates(a, b, c, d), Ok((a * d).cmp(&(c * b))));
                    }
                }
            }
        }
    }
}
