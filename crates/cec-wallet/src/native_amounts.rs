//! Exact amount DATA for native hosts: canonical atom strings and denominated text.
//!
//! This module performs no ledger reads, authentication, spending or disclosure
//! authorization. The host supplies its current authenticated registry and an
//! independently selected context to [`Denomination::select`], and still owns Lock
//! and publication. Decoding a registry or constructing a fixture is not chain
//! authentication. Presentation text is never a canonical atomic wire value.

use cec_nam::{Id, Reject, amount::Atomic, operation::Context, registry::Registry, supply};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;

/// A local input bound, not a protocol or monetary limit.
pub const MAX_DISPLAY_INPUT_BYTES: usize = 64;

/// Bounded refusals that never retain or echo the supplied private input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AmountError {
    #[error("invalid amount syntax")]
    Syntax,
    #[error("amount input is too long")]
    TooLong,
    #[error("amount arithmetic overflow")]
    Overflow,
    #[error("amount is outside the selected field range")]
    Range,
    #[error("asset precision is unavailable or unsupported")]
    PrecisionUnavailable,
    #[error("registry context does not match the independently selected context")]
    ContextMismatch,
    #[error("selected asset is unavailable in this registry")]
    AssetUnavailable,
    #[error("native CEC precision must be zero")]
    NativePrecisionConflict,
    #[error("CEC fee entry requires native CEC denomination")]
    NotNativeCec,
}

/// A nonnegative u128 quantity, serialized only as a canonical atomic string.
///
/// This scalar is reusable in nested frontend DTOs. Deserialization validates
/// data only; it confers no spending, session or trust authority. Use
/// `Option<Amount>` only when absence really means unavailable, never zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Amount(Atomic);

impl Amount {
    pub fn parse_canonical(input: &str) -> Result<Self, AmountError> {
        Atomic::parse(input).map(Self).map_err(|error| match error {
            Reject::Overflow => AmountError::Overflow,
            _ => AmountError::Syntax,
        })
    }

    pub fn atomic(self) -> Atomic {
        self.0
    }

    /// Explicit positive-u64 note narrowing; totals are never implicitly narrowed.
    pub fn note(self) -> Result<u64, AmountError> {
        self.0.note().map_err(|_| AmountError::Range)
    }

    /// Explicit raw-atom nonnegative-u64 narrowing, not a fee-policy decision.
    /// Denominated CEC fee input uses [`Denomination::parse_cec_fee`].
    pub fn fee(self) -> Result<u64, AmountError> {
        self.0.fee().map_err(|_| AmountError::Range)
    }
}

impl From<Atomic> for Amount {
    fn from(value: Atomic) -> Self {
        Self(value)
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Amount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AmountVisitor;
        impl de::Visitor<'_> for AmountVisitor {
            type Value = Amount;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a canonical atomic amount string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Amount, E> {
                Amount::parse_canonical(value).map_err(E::custom)
            }
        }
        deserializer.deserialize_str(AmountVisitor)
    }
}

/// Range-checked precision for pure computation. This is DATA, not asset metadata
/// or evidence of authentication. Native projections select it from a registry
/// with [`Denomination::select`] instead of trusting renderer-supplied decimals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Precision {
    digits: u8,
    scale: u128,
}

impl Precision {
    pub fn new(digits: u8) -> Result<Self, AmountError> {
        if digits > supply::MAX_PRECISION {
            return Err(AmountError::PrecisionUnavailable);
        }
        let scale = 10u128
            .checked_pow(u32::from(digits))
            .ok_or(AmountError::Overflow)?;
        Ok(Self { digits, scale })
    }

    pub fn digits(self) -> u8 {
        self.digits
    }

    /// Exact units, without rounding, shortening or locale-dependent formatting.
    pub fn format(self, amount: Amount) -> AmountText {
        let whole = (amount.0.0 / self.scale).to_string();
        let remainder = amount.0.0 % self.scale;
        let mut fraction = String::new();
        if remainder != 0 {
            fraction = format!("{:0width$}", remainder, width = usize::from(self.digits));
            fraction.truncate(fraction.trim_end_matches('0').len());
            fraction.insert(0, '.');
        }
        let mut display = String::with_capacity(whole.len() + whole.len() / 3 + fraction.len());
        for (index, digit) in whole.chars().enumerate() {
            if index != 0 && (whole.len() - index).is_multiple_of(3) {
                display.push(',');
            }
            display.push(digit);
        }
        display.push_str(&fraction);
        AmountText {
            display,
            copy: whole + &fraction,
        }
    }

    /// Strict bounded comma/dot entry grammar. No trimming or punctuation repair.
    pub fn parse(self, input: &str) -> Result<Amount, AmountError> {
        if input.len() > MAX_DISPLAY_INPUT_BYTES {
            return Err(AmountError::TooLong);
        }
        let (whole, fraction) = match input.split_once('.') {
            Some((whole, fraction)) => {
                if fraction.is_empty()
                    || fraction.len() > usize::from(self.digits)
                    || !fraction.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(AmountError::Syntax);
                }
                (whole, fraction)
            }
            None => (input, ""),
        };
        check_whole(whole)?;
        // Group separators are discarded only after the entire grammar passes.
        let whole = parse_digits(whole.bytes().filter(|byte| *byte != b','))?;
        let fraction_value = parse_digits(fraction.bytes())?;
        let fraction_scale = 10u128
            .checked_pow(u32::from(self.digits) - fraction.len() as u32)
            .ok_or(AmountError::Overflow)?;
        let atoms = whole
            .checked_mul(self.scale)
            .and_then(|value| {
                fraction_value
                    .checked_mul(fraction_scale)
                    .and_then(|fraction| value.checked_add(fraction))
            })
            .ok_or(AmountError::Overflow)?;
        Ok(Amount(Atomic(atoms)))
    }

    /// Pure precision-specific DATA parsing followed by existing note bounds.
    pub fn parse_note(self, input: &str) -> Result<u64, AmountError> {
        self.parse(input)?.note()
    }
}

fn check_whole(whole: &str) -> Result<(), AmountError> {
    if whole.contains(',') {
        let mut groups = whole.split(',');
        let first = groups.next().ok_or(AmountError::Syntax)?;
        if !(1..=3).contains(&first.len())
            || !matches!(first.as_bytes().first(), Some(b'1'..=b'9'))
            || !first.bytes().all(|byte| byte.is_ascii_digit())
            || !groups
                .all(|group| group.len() == 3 && group.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(AmountError::Syntax);
        }
    } else if whole.is_empty()
        || (whole.len() > 1 && whole.starts_with('0'))
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(AmountError::Syntax);
    }
    Ok(())
}

fn parse_digits(mut digits: impl Iterator<Item = u8>) -> Result<u128, AmountError> {
    digits.try_fold(0u128, |value, digit| {
        value
            .checked_mul(10)
            .and_then(|value| value.checked_add(u128::from(digit - b'0')))
            .ok_or(AmountError::Overflow)
    })
}

/// Presentation values only; neither field is a canonical atomic wire input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AmountText {
    pub display: String,
    /// Exact denominated units without grouping, suitable for default copy.
    pub copy: String,
}

/// An immutable native-selected denomination, not proof of authenticated state.
/// No Deserialize implementation permits a renderer DTO to construct selection.
#[derive(Clone)]
pub struct Denomination {
    asset: Id,
    context: Context,
    precision: Precision,
}

impl Denomination {
    /// The native owner must supply its current authenticated registry and select
    /// `expected_context` independently of that registry and renderer input.
    /// This function cross-checks them; it does not authenticate either one.
    pub fn select(
        registry: &Registry,
        expected_context: &Context,
        asset: Id,
    ) -> Result<Self, AmountError> {
        if registry.context() != expected_context {
            return Err(AmountError::ContextMismatch);
        }
        let digits = if asset == [0; 32] {
            if registry.native().precision != 0 {
                return Err(AmountError::NativePrecisionConflict);
            }
            0
        } else {
            let row = registry
                .tokens()
                .get(&asset)
                .ok_or(AmountError::AssetUnavailable)?;
            if row.asset != asset {
                return Err(AmountError::AssetUnavailable);
            }
            row.precision
        };
        Ok(Self {
            asset,
            context: expected_context.clone(),
            precision: Precision::new(digits)?,
        })
    }

    pub fn asset(&self) -> Id {
        self.asset
    }

    pub fn context(&self) -> &Context {
        &self.context
    }

    pub fn precision(&self) -> Precision {
        self.precision
    }

    pub fn parse(&self, input: &str) -> Result<Amount, AmountError> {
        self.precision.parse(input)
    }

    pub fn parse_note(&self, input: &str) -> Result<u64, AmountError> {
        self.parse(input)?.note()
    }

    /// CEC-only parsing and nonnegative-u64 narrowing; existing operation fee
    /// policy still applies, including whether a zero fee is permissible.
    pub fn parse_cec_fee(&self, input: &str) -> Result<u64, AmountError> {
        if self.asset != [0; 32] {
            return Err(AmountError::NotNativeCec);
        }
        self.parse(input)?.fee()
    }

    /// Projection is DATA: it asserts no ownership, spendability or supply cap.
    pub fn project(&self, amount: Amount) -> AmountProjection {
        self.precision.project(self.asset, amount)
    }
}

impl Precision {
    pub(crate) fn project(self, asset: Id, amount: Amount) -> AmountProjection {
        let asset = if asset == [0; 32] {
            "CEC".to_owned()
        } else {
            format!("asset:{}", hex::encode(asset))
        };
        let presentation = self.format(amount);
        let copy_with_asset = format!("{} {}", presentation.copy, asset);
        AmountProjection {
            atoms: amount,
            presentation,
            copy_with_asset,
            asset,
            precision: self.digits(),
        }
    }
}

/// New native-to-frontend boundary. Monetary atoms always serialize as a string;
/// precision remains a non-monetary number. This DTO is not spending authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AmountProjection {
    pub atoms: Amount,
    pub presentation: AmountText,
    pub copy_with_asset: String,
    /// `CEC` or `asset:` followed by the full lowercase 64-hex identity.
    pub asset: String,
    pub precision: u8,
}
