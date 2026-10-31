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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoritySnapshot {
    pub effective_height: u64,
    pub identity: Id,
    pub powers: Vec<Power>,
}

/// Canonical stable-ID order, unique pool/key bindings and checked aggregate power.
pub(super) fn validate(powers: &[Power]) -> Result<u64> {
    if powers.is_empty() || powers.len() > 32 {
        return Err(Reject::Bounds);
    }
    let mut prior = None;
    let mut keys = BTreeSet::new();
    let mut sum = 0u64;
    for p in powers {
        if p.pool == [0; 32]
            || p.consensus == [0; 32]
            || p.power == 0
            || prior.is_some_and(|id| id >= p.pool)
            || !keys.insert(p.consensus)
        {
            return Err(Reject::Context);
        }
        prior = Some(p.pool);
        sum = sum.checked_add(p.power).ok_or(Reject::Bounds)?;
    }
    if sum > i64::MAX as u64 / 8 {
        return Err(Reject::Bounds);
    }
    Ok(sum)
}
pub(super) fn select_all(
    accounts: &BTreeMap<Id, PoolAccount>,
    incumbents: &BTreeSet<Id>,
    genesis: &Genesis,
) -> Result<Vec<Power>> {
    let mut candidates = Vec::new();
    for (id, p) in accounts {
        let registration = &genesis
            .partition()
            .pools()
            .iter()
            .find(|g| g.registration.pool == *id)
            .ok_or(Reject::Context)?
            .registration;
        if registration.paused || registration.retired {
            continue;
        }
        match select(*id, p.consensus, p.pool, p.operator, p.minimum) {
            Ok(power) => candidates.push((power, p.pool.backing)),
            Err(Reject::Authorization) => continue,
            Err(e) => return Err(e),
        }
    }
    candidates.sort_by(|(a, av), (b, bv)| {
        bv.cmp(av)
            .then_with(|| {
                incumbents
                    .contains(&b.pool)
                    .cmp(&incumbents.contains(&a.pool))
            })
            .then_with(|| a.pool.cmp(&b.pool))
    });
    candidates.truncate(32);
    let mut powers = candidates.into_iter().map(|(p, _)| p).collect::<Vec<_>>();
    powers.sort_by_key(|p| p.pool);
    validate(&powers)?;
    Ok(powers)
}
/// Approved S05-R01: one whole-atom allocation of combined actual block sources.
pub(super) fn allocate(gross: u64, powers: &[Power]) -> Result<BTreeMap<Id, u64>> {
    let total = u128::from(validate(powers)?);
    if u128::from(gross) > cec_nam::supply::TOTAL_CEC {
        return Err(Reject::Bounds);
    }
    let mut result = BTreeMap::new();
    let mut remainders = Vec::new();
    let mut assigned = 0u64;
    for p in powers {
        let numerator = u128::from(gross)
            .checked_mul(u128::from(p.power))
            .ok_or(Reject::Bounds)?;
        let base = u64::try_from(numerator / total).map_err(|_| Reject::Bounds)?;
        assigned = assigned.checked_add(base).ok_or(Reject::Bounds)?;
        result.insert(p.pool, base);
        remainders.push((numerator % total, p.pool));
    }
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let left = gross.checked_sub(assigned).ok_or(Reject::State)? as usize;
    if left >= powers.len() {
        return Err(Reject::State);
    }
    for (_, id) in remainders.into_iter().take(left) {
        *result.get_mut(&id).ok_or(Reject::State)? += 1;
    }
    Ok(result)
}
