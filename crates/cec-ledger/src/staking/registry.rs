use super::*;
use cec_nam::dpos::Q;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Power {
    pub pool: Id,
    pub consensus: Id,
    pub power: u64,
}

// P01: compare the exact operator entitlement, then floor aggregate backing once.
pub(super) fn select(
    pool: Id,
    consensus: Id,
    p: Pool,
    operator: Units,
    minimum: u64,
) -> Result<Power> {
    if minimum == 0
        || minimum > cec_nam::supply::TOTAL_CEC as u64
        || operator > p.supply
        || p.supply == Units::ZERO
        || u128::from(p.backing.get()) * u128::from(operator.get())
            < u128::from(minimum) * u128::from(Q) * u128::from(p.supply.get())
    {
        return Err(Reject::Authorization);
    }
    let power = p.backing.get() / Q;
    if power == 0 || power > i64::MAX as u64 / 8 {
        return Err(Reject::Bounds);
    }
    Ok(Power {
        pool,
        consensus,
        power,
    })
}

/// One immutable emitted/effective authority snapshot; keys never imply old weights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthoritySnapshot {
    pub effective_height: u64,
    pub identity: Id,
    pub power: Power,
}
