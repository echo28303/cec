//! Owner-scoped commission ownership DATA, shared by the closed live wrappers
//! and source-bound P8 core. This module returns no replay or writer capability.
use super::*;
use cec_ledger::{
    NetworkDescriptor,
    staking::{CommissionKind, ReserveResult, State},
};
use cec_nam::dpos::{Action, Artifacts, Claim, Class, Statement, Units};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InventoryCompletion {
    /// Ordinary archive retention must preserve uncertain plans and locks.
    Retain,
    /// Unsupported uncertain or included-but-unconfirmed state stays guarded.
    Complete,
}
#[derive(Serialize)]
pub(crate) struct InventorySummary {
    pub(crate) claims: Vec<serde_json::Value>,
    pub(crate) results: Vec<serde_json::Value>,
    pub(crate) pools: Vec<serde_json::Value>,
}
#[derive(Clone, Copy)]
enum Domain {
    Shares,
    Reserve,
    MixedCore,
}
impl Domain {
    fn select(d: &NetworkDescriptor) -> Result<Self> {
        if d.dpos_share_recovery() {
            return Ok(Self::Shares);
        }
        if d.dpos_reserve_recovery() {
            return Ok(Self::Reserve);
        }
        if d.staking_config()
            .is_some_and(|c| c.local_profile == cec_ledger::staking::reserve_core_profile())
            && !d.network_admission_allowed()
        {
            return Ok(Self::MixedCore);
        }
        Err(WalletError::Network)
    }
    fn allows(self, s: &Statement) -> bool {
        let share = s.action == Action::Adopt
            && s.commission_selection.is_some()
            && s.reserve_selection.is_none()
            && s.outputs.len() == 1;
        let reserve = matches!(s.action, Action::CaptureReserve | Action::RealizeReserve)
            && s.commission_selection.is_none()
            && ((s.action == Action::CaptureReserve
                && s.reserve_selection.is_some()
                && s.outputs.is_empty())
                || (s.action == Action::RealizeReserve
                    && s.reserve_selection.is_none()
                    && s.outputs.len() == 1));
        match self {
            Self::Shares => share,
            Self::Reserve => reserve,
            Self::MixedCore => share || reserve,
        }
    }
}
pub(super) fn supports(d: &NetworkDescriptor) -> bool {
    Domain::select(d).is_ok()
}

fn statement_pool(s: &Statement) -> Result<Id> {
    s.reserve_selection
        .map(|r| r.pool)
        .or_else(|| s.outputs.first().map(|(_, m)| m.pool))
        .ok_or(WalletError::History)
}
fn common(s: &Statement, state: &State, d: &NetworkDescriptor, domain: Domain) -> Result<Id> {
    let pool = statement_pool(s)?;
    if !domain.allows(s)
        || s.binding != state.binding()
        || s.profile != Artifacts::profile()
        || s.nam_context != d.nam_context().identity()
        || !s.inputs.is_empty()
        || !s.nullifiers.is_empty()
        || s.payout_atoms != 0
        || s.payout_commitment.is_some()
        || state
            .financial_owner(pool)
            .map_err(|_| WalletError::History)?
            != s.genesis_owner
    {
        return Err(WalletError::History);
    }
    Ok(pool)
}
/// Validate the public effect against the accountant, including foreign owners.
/// The view already owns proof/finality authentication; private candidate proof
/// verification below owns the retained witness-to-public-statement boundary.
fn included(s: &Statement, state: &State, pool: Id, height: u64) -> Result<()> {
    match s.action {
        Action::Adopt => {
            let c = state
                .commission_credits(pool)
                .map_err(|_| WalletError::History)?
                .get(&s.entitlement)
                .ok_or(WalletError::History)?;
            if c.kind != CommissionKind::Shares
                || c.after_reward
                || Some(c.selection()) != s.commission_selection
                || c.applied_height != height
                || s.outputs[0].1 != c.metadata
                || c.metadata.class != Class::Active
                || c.metadata.role != cec_nam::genesis_partition::Role::SelfBond
                || c.metadata.units == Units::ZERO
                || !state.source_consumed(s.entitlement)
            {
                return Err(WalletError::History);
            }
        }
        Action::CaptureReserve => {
            let r = state
                .reserve_result(pool, s.entitlement)
                .map_err(|_| WalletError::History)?;
            if r.applied_height != height
                || Some(cec_nam::dpos::ReserveSelection {
                    pool,
                    predecessor: r.predecessor,
                }) != s.reserve_selection
                || r.statement
                    != cec_nam::digest(
                        b"CEC/DPoS/reserve-owner-request/v1",
                        &[&s.encode().map_err(|_| WalletError::Artifact)?],
                    )
                || !state.source_consumed(r.source)
            {
                return Err(WalletError::History);
            }
        }
        Action::RealizeReserve => {
            let r = state
                .reserve_result_by_identity(s.entitlement)
                .map_err(|_| WalletError::History)?;
            if r.pool != pool
                || r.realized_height != Some(height)
                || r.amount == Units::ZERO
                || s.outputs[0].1 != r.metadata().map_err(|_| WalletError::History)?
                || !state.source_consumed(r.identity)
            {
                return Err(WalletError::History);
            }
        }
        _ => return Err(WalletError::History),
    }
    for (cm, _) in &s.outputs {
        if !state.commitments().contains(cm) {
            return Err(WalletError::History);
        }
    }
    Ok(())
}
fn pending(s: &Statement, state: &State, pool: Id) -> Result<()> {
    match s.action {
        Action::Adopt => {
            let c = state
                .commission_credit_through(
                    pool,
                    s.commission_selection
                        .ok_or(WalletError::History)?
                        .through_height,
                )
                .map_err(|_| WalletError::History)?;
            if c.identity != s.entitlement
                || Some(c.selection()) != s.commission_selection
                || s.outputs[0].1 != c.metadata
            {
                return Err(WalletError::History);
            }
        }
        Action::CaptureReserve => {
            if Some(
                state
                    .reserve_selection(pool)
                    .map_err(|_| WalletError::History)?,
            ) != s.reserve_selection
                || state
                    .reserve_source(pool)
                    .map_err(|_| WalletError::History)?
                    != s.entitlement
            {
                return Err(WalletError::History);
            }
        }
        Action::RealizeReserve => {
            let r = state
                .reserve_result_by_identity(s.entitlement)
                .map_err(|_| WalletError::History)?;
            if r.pool != pool
                || r.realized_height.is_some()
                || r.metadata().map_err(|_| WalletError::History)? != s.outputs[0].1
            {
                return Err(WalletError::History);
            }
        }
        _ => return Err(WalletError::History),
    }
    if state.source_consumed(s.entitlement) {
        return Err(WalletError::History);
    }
    Ok(())
}
fn opening_summary(
    opening: &Claim,
    s: &Statement,
    secret: cec_nam::note::FieldBytes,
    state: &State,
) -> Result<serde_json::Value> {
    let (cm, metadata) = s.outputs.first().ok_or(WalletError::Artifact)?;
    let nf = opening
        .nullifier(s.binding, s.profile, secret.field())
        .map_err(|_| WalletError::Crypto)?;
    if opening
        .commitment(s.binding, s.profile)
        .map_err(|_| WalletError::Crypto)?
        != *cm
        || opening.owner() != s.genesis_owner
        || opening.metadata != *metadata
        || opening.origin() != s.entitlement
        || state.claim_spent(nf.bytes())
    {
        return Err(WalletError::History);
    }
    let source =
        crate::wallet_store::dpos_owner_store::financial_source(s)?.ok_or(WalletError::History)?;
    Ok(serde_json::json!({
        "claim":hex::encode(cm.bytes()),"opening_sha256":hex::encode(Sha256::digest(opening.encode().map_err(|_| WalletError::Artifact)?)),
        "owner_nullifier_sha256":hex::encode(Sha256::digest(nf.bytes())),"owner":hex::encode(s.genesis_owner.bytes()),
        "pool":hex::encode(metadata.pool),"units":metadata.units.get(),"class":metadata.class as u8,
        "dimension":if metadata.class == Class::Active {"SHARE_UNITS"} else {"ASSET_QUANTA"},
        "origin_height":metadata.effective_height,"source":hex::encode(source),"origin":hex::encode(opening.origin()),
        "metadata_sha256":hex::encode(Sha256::digest(metadata.encode().map_err(|_| WalletError::Artifact)?)),
        "predecessor":s.commission_selection.map(|v|v.predecessor),"through_height":s.commission_selection.map(|v|v.through_height)
    }))
}

pub(crate) fn audit_commission_inventory(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    completion: InventoryCompletion,
) -> Result<InventorySummary> {
    let d = genesis.descriptor();
    let domain = Domain::select(d)?;
    if view.note_tree()? != (genesis.root(), genesis.tree_size()) {
        return Err(WalletError::History);
    }
    store.audit_dpos_owner()?;
    store.audit_p10_empty_ordinary_rows()?;
    let state = view.staking()?.ok_or(WalletError::Network)?;
    if genesis
        .staking()
        .is_none_or(|initial| initial.binding() != state.binding())
    {
        return Err(WalletError::Network);
    }
    let secret = crate::nam_spending_secret(&*store.seed_copy()?)?;
    let owner = cec_nam::note::owner(secret.field())
        .map(cec_nam::note::FieldBytes::from_field)
        .map_err(|_| WalletError::Crypto)?;
    let m = store.metadata()?;
    if m.network != genesis.context().network
        || m.profile != genesis.context().profile
        || m.binding.as_ref().is_none_or(|b| {
            b.genesis != genesis.genesis_hash() || b.config != genesis.context().config
        })
        || d.nam_genesis()
            .partition()
            .liquid_allocations()
            .iter()
            .any(|a| a.owner == owner)
    {
        return Err(WalletError::Network);
    }
    let verifier = cec_nam::proof::Verifier::new(d.nam_context().clone(), d.nam_artifacts())
        .map_err(|_| WalletError::Artifact)?;
    // Complete public operation coverage is distinct from private claim count.
    // Captures have zero outputs; foreign claims are valid without local openings.
    let mut public = BTreeMap::new();
    let mut public_claims = BTreeSet::new();
    let mut public_sources = BTreeSet::new();
    for i in 0..view.payment_count()? {
        let row = view.payment(i)?;
        let c = cec_nam::operation::Candidate::decode(&row.payment)
            .map_err(|_| WalletError::Artifact)?;
        let cec_nam::operation::Kind::DposClaim { statement } = &c.body.kind else {
            return Err(WalletError::History);
        };
        let s = Statement::decode(statement).map_err(|_| WalletError::Artifact)?;
        let pool = common(&s, &state, d, domain)?;
        if c.identity().map_err(|_| WalletError::Artifact)? != row.tx
            || &c.body.context != d.nam_context()
            || c.body.root != s.native_root
            || c.body.fee != 0
            || !c.body.outputs.is_empty()
            || !c.body.nullifiers.is_empty()
            || !row.output_positions.is_empty()
            || !row.nullifiers.is_empty()
            || view.applied(&row.tx)? != Some((row.height, row.index))
            || !view.accepted_root(&s.native_root.bytes())?
            || !public_sources.insert(s.entitlement)
            || public
                .insert(row.tx, (s.clone(), (row.height, row.index)))
                .is_some()
        {
            return Err(WalletError::History);
        }
        included(&s, &state, pool, row.height)?;
        for (cm, _) in &s.outputs {
            if !public_claims.insert(cm.bytes()) {
                return Err(WalletError::History);
            }
        }
    }
    if public_claims != state.commitments().iter().map(|cm| cm.bytes()).collect() {
        return Err(WalletError::History);
    }
    // Scan positions are a separate wallet index: prove their complete
    // bijection with authenticated public operations, including zero-output
    // captures and foreign activity. Counters alone cannot hide orphan rows.
    let count = view.payment_count()?;
    if store.metadata()?.public_scan_count != count {
        return Err(WalletError::History);
    }
    let prefix = CurrentIndexKey::new(b"public-payment/")?;
    let mut after = None;
    let mut positions = BTreeSet::new();
    loop {
        let page = store.engine.prefix(
            prefix.as_bytes(),
            after.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (key, raw) in page.rows {
            let position: PaymentPositionData = decode(&raw)?;
            if position.global_index >= count || !positions.insert(position.global_index) {
                return Err(WalletError::History);
            }
            let row = view.payment(position.global_index)?;
            if current_key(b"public-payment/", &row.tx)?.as_bytes() != key
                || (position.height, position.index, position.first_position)
                    != (row.height, row.index, row.first_position)
            {
                return Err(WalletError::History);
            }
        }
        after = page.next;
        if after.is_none() {
            break;
        }
    }
    if positions.len() as u64 != count {
        return Err(WalletError::History);
    }
    let mut seen_tx = BTreeSet::new();
    let mut seen_share = BTreeSet::new();
    let mut seen_capture = BTreeSet::new();
    let mut seen_realize = BTreeSet::new();
    let mut summary = InventorySummary {
        claims: vec![],
        results: vec![],
        pools: vec![],
    };
    for plan in store.dpos_plans()? {
        let witness = plan.witness(secret)?;
        let s = &witness.statement;
        let pool = common(s, &state, d, domain)?;
        if s.genesis_owner != owner || !view.accepted_root(&plan.native_root)? {
            return Err(WalletError::History);
        }
        let status = store.dpos_status(&plan.id)?;
        let candidate = store.dpos_candidate(&plan.id)?;
        if let Some(c) = &candidate {
            let checked = verifier
                .verify(
                    &cec_api::decode(&c.bytes, cec_nam::operation::MAX_CANDIDATE)
                        .map_err(|_| WalletError::Artifact)?,
                )
                .map_err(|_| WalletError::Crypto)?;
            if checked.identity() != c.id || checked.dpos_claim().is_none_or(|v| v.statement() != s)
            {
                return Err(WalletError::History);
            }
        }
        let actual = match &candidate {
            Some(c) => view.applied(&c.id)?,
            None => None,
        };
        if completion == InventoryCompletion::Complete && status.confirmed.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let Some(at) = actual else {
            if status.confirmed.is_some() {
                return Err(WalletError::History);
            }
            pending(s, &state, pool)?;
            continue;
        };
        let c = candidate.ok_or(WalletError::Artifact)?;
        if status.tx != Some(c.id)
            || status.confirmed.is_some_and(|v| v != at)
            || public
                .get(&c.id)
                .is_none_or(|(ps, pa)| ps != s || *pa != at)
            || !seen_tx.insert(c.id)
        {
            return Err(WalletError::History);
        }
        included(s, &state, pool, at.0)?;
        match s.action {
            Action::Adopt => {
                if !seen_share.insert((pool, s.entitlement)) {
                    return Err(WalletError::History);
                }
            }
            Action::CaptureReserve => {
                let r = state
                    .reserve_result(pool, s.entitlement)
                    .map_err(|_| WalletError::History)?;
                if !seen_capture.insert(r.identity) {
                    return Err(WalletError::History);
                }
                if status.confirmed.is_some() {
                    let row = store.dpos_result(&r.identity)?;
                    if row.plan != plan.id
                        || row.transaction != c.id
                        || row.index != at.1
                        || !row.matches(r)
                    {
                        return Err(WalletError::History);
                    }
                }
            }
            Action::RealizeReserve => {
                if !seen_realize.insert(s.entitlement) {
                    return Err(WalletError::History);
                }
            }
            _ => return Err(WalletError::History),
        }
        if let Some(opening) = witness.output_claims().first() {
            let mut row = opening_summary(opening, s, secret, &state)?;
            if status.confirmed.is_some() {
                let private = store.dpos_claim(&s.outputs[0].0.bytes())?;
                if private.plan != plan.id
                    || private.binding != s.binding
                    || private.profile != s.profile
                    || private.claim != plan.outputs[0]
                {
                    return Err(WalletError::History);
                }
            }
            row["inclusion_height"] = at.0.into();
            row["inclusion_index"] = at.1.into();
            row["plan"] = hex::encode(plan.id).into();
            row["transaction"] = hex::encode(c.id).into();
            row["unspent"] = true.into();
            summary.claims.push(row);
        }
    }
    if public
        .iter()
        .any(|(tx, (s, _))| s.genesis_owner == owner && !seen_tx.contains(tx))
    {
        return Err(WalletError::History);
    }
    for pool in state.pool_ids() {
        let owned = state
            .financial_owner(pool)
            .map_err(|_| WalletError::History)?
            == owner;
        let mut cursor = state.config().initial_height - 1;
        let mut units = Units::ZERO;
        let mut credits = state
            .commission_credits(pool)
            .map_err(|_| WalletError::History)?
            .values()
            .collect::<Vec<_>>();
        credits.sort_by_key(|c| c.through_height);
        for c in credits {
            if c.kind != CommissionKind::Shares
                || c.from_height != cursor.checked_add(1).ok_or(WalletError::Limit)?
                || !public_sources.contains(&c.identity)
                || (owned && !seen_share.contains(&(pool, c.identity)))
            {
                return Err(WalletError::History);
            }
            cursor = c.through_height;
            units = units
                .checked_add(c.metadata.units)
                .map_err(|_| WalletError::History)?;
        }
        let mut predecessor = 0u64;
        let mut pending_q = Units::ZERO;
        let mut realized_q = Units::ZERO;
        let mut pending_count = 0;
        let mut results = state
            .reserve_results(pool)
            .map_err(|_| WalletError::History)?
            .values()
            .collect::<Vec<_>>();
        results.sort_by_key(|r| r.applied_height);
        for r in results {
            if r.predecessor != predecessor
                || !public_sources.contains(&r.source)
                || (owned && !seen_capture.contains(&r.identity))
                || (r.realized_height.is_some()
                    && (!public_sources.contains(&r.identity)
                        || (owned && !seen_realize.contains(&r.identity))))
            {
                return Err(WalletError::History);
            }
            predecessor = predecessor.checked_add(1).ok_or(WalletError::Limit)?;
            if r.realized_height.is_some() {
                realized_q = realized_q
                    .checked_add(r.amount)
                    .map_err(|_| WalletError::History)?;
            } else if r.amount != Units::ZERO {
                pending_count += 1;
                pending_q = pending_q
                    .checked_add(r.amount)
                    .map_err(|_| WalletError::History)?;
            }
            if owned {
                summary.results.push(result_summary(r));
            }
        }
        let diag = state
            .diagnostics_for(pool)
            .map_err(|_| WalletError::History)?;
        if units != diag.commission_materialized_units
            || pending_q != diag.commission_pending_reserve
            || realized_q != diag.commission_materialized_reserve
            || pending_count > 1
            || diag.paid_native != 0
            || pending_q
                .checked_add(realized_q)
                .map_err(|_| WalletError::History)?
                != diag.held_reserve
        {
            return Err(WalletError::History);
        }
        let outstanding = diag
            .commission_units
            .checked_sub(units)
            .map_err(|_| WalletError::History)?;
        if matches!(domain, Domain::Shares)
            && (pending_q != Units::ZERO || realized_q != Units::ZERO)
        {
            return Err(WalletError::History);
        }
        summary.pools.push(serde_json::json!({"pool":hex::encode(pool),"owned":owned,"cursor":cursor,
            "claimed_units":units.get(),"minted_units":diag.commission_units.get(),"unmaterialized_units":outstanding.get(),
            "pending_asset_quanta":pending_q.get(),"realized_asset_quanta":realized_q.get(),"held_asset_quanta":diag.held_reserve.get()}));
    }
    summary.claims.sort_by_key(|r| {
        (
            r["pool"].as_str().unwrap_or("").to_owned(),
            r["through_height"].as_u64(),
        )
    });
    Ok(summary)
}
fn result_summary(r: &ReserveResult) -> serde_json::Value {
    serde_json::json!({"identity":hex::encode(r.identity),"source":hex::encode(r.source),"pool":hex::encode(r.pool),
        "predecessor":r.predecessor,"amount_asset_quanta":r.amount.get(),"origin":hex::encode(r.origin),"origin_height":r.origin_height,
        "applied_height":r.applied_height,"realized_height":r.realized_height,"status":if r.amount == Units::ZERO {"EMPTY"} else if r.realized_height.is_some(){"REALIZED"}else{"PENDING"}})
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_nam::{
        dpos::{CommissionSelection, Metadata, ReserveSelection, Witness},
        genesis_partition::Role,
        note::FieldBytes,
    };

    #[test]
    fn narrow_policy_does_not_follow_the_inventory_shape() {
        let mut bytes = [0; 32];
        bytes[0] = 7;
        let secret = FieldBytes::new(bytes).unwrap();
        let metadata = Metadata {
            pool: [1; 32],
            role: Role::SelfBond,
            class: Class::Active,
            units: Units::new(17).unwrap(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            exposures: vec![],
        };
        let adoption = Witness::adoption(
            [2; 32],
            [3; 32],
            [4; 32],
            secret.field(),
            metadata,
            [5; 32],
            secret,
        )
        .unwrap();
        assert!(!Domain::Shares.allows(&adoption.statement));
        let share = adoption
            .with_commission_selection(CommissionSelection {
                predecessor: 0,
                through_height: 1,
            })
            .unwrap();
        let reserve = Witness::reserve_capture(
            [2; 32],
            [3; 32],
            ReserveSelection {
                pool: [1; 32],
                predecessor: 0,
            },
            secret.field(),
            [5; 32],
            secret,
        )
        .unwrap();
        assert!(Domain::Shares.allows(&share.statement));
        assert!(!Domain::Shares.allows(&reserve.statement));
        assert!(Domain::Reserve.allows(&reserve.statement));
        assert!(!Domain::Reserve.allows(&share.statement));
        assert!(Domain::MixedCore.allows(&share.statement));
        assert!(Domain::MixedCore.allows(&reserve.statement));
    }
}
