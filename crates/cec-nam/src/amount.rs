//! Atomic units at client boundaries; no floating point or display denomination.
use crate::{Reject, Result};
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Atomic(pub u128);
impl Atomic {
    pub fn parse(s: &str) -> Result<Self> {
        if s.is_empty() || s.len() > 39 || (s.len() > 1 && s.starts_with('0')) {
            return Err(Reject::Encoding);
        }
        let mut n = 0u128;
        for b in s.bytes() {
            if !b.is_ascii_digit() {
                return Err(Reject::Encoding);
            }
            n = n
                .checked_mul(10)
                .and_then(|n| n.checked_add((b - b'0') as u128))
                .ok_or(Reject::Overflow)?;
        }
        Ok(Self(n))
    }
    pub fn note(self) -> Result<u64> {
        let n = u64::try_from(self.0).map_err(|_| Reject::Bounds)?;
        if n == 0 {
            return Err(Reject::Bounds);
        }
        Ok(n)
    }
    pub fn fee(self) -> Result<u64> {
        u64::try_from(self.0).map_err(|_| Reject::Bounds)
    }
}
impl std::fmt::Display for Atomic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_decimal_boundaries() {
        for n in [0, 1, u64::MAX as u128, u128::MAX] {
            let s = n.to_string();
            assert_eq!(Atomic::parse(&s), Ok(Atomic(n)));
        }
        for s in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1.0",
            "1e3",
            "١",
            "340282366920938463463374607431768211456",
        ] {
            assert!(Atomic::parse(s).is_err(), "{s}");
        }
        assert!(Atomic(0).note().is_err());
        assert!(Atomic(u64::MAX as u128 + 1).note().is_err());
        assert_eq!(Atomic(0).fee(), Ok(0));
    }
}
