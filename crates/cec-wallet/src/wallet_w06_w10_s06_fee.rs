//! Read-only S06 fixture evidence from authenticated finalized ledger records.
//! Fee holdings are consumed into staking; their terminal balance is not a fee counter.
use cec_api::Code;
use cec_ledger::{Ledger, staking};
use cec_nam::operation::{Candidate, Kind};
use serde_json::{Value, json};

fn stock(state: &staking::State) -> Option<u128> {
    let d = state.diagnostics();
    u128::from(d.backing.get())
        .checked_add(u128::from(d.held_reserve.get()))?
        .checked_add(u128::from(d.commission_reserve.get()))?
        .checked_add(u128::from(d.unbonded.get()))?
        .checked_add(d.paid_native)?
        .checked_add(u128::from(state.locked_treasury().get()))
}

/// Check the single selected transfer and its fee across actual signed replay.
/// `before` is the authenticated H2 predecessor and `after` its authenticated H4
/// successor. This does not create finalized inputs, infer application from height,
/// or establish the private output openings (the wallet separately checks 5/994).
pub(super) fn finalized_payment_evidence(
    before: &Ledger,
    after: &Ledger,
    candidate: &Candidate,
) -> cec_api::Result<Value> {
    let invalid = || Code::InvalidProof;
    let id = candidate.identity().map_err(|_| invalid())?;
    if before.height() != 2
        || after.height() != 4
        || before.context() != after.context()
        || candidate.body.kind != Kind::Transfer
        || candidate.body.fee != 1
        || candidate.body.nullifiers.len() != 1
        || candidate.body.outputs.len() != 2
        || before.applied().contains_key(&id)
        || after.applied().get(&id) != Some(&(3, 0))
        || after.applied().len().checked_sub(before.applied().len()) != Some(1)
        || after.spends().len().checked_sub(before.spends().len()) != Some(1)
        || after
            .committed_payments()
            .len()
            .checked_sub(before.committed_payments().len())
            != Some(1)
    {
        return Err(invalid());
    }
    let nf = candidate.body.nullifiers[0].bytes();
    if before.spends().contains_key(&nf) || after.spends().get(&nf) != Some(&id) {
        return Err(invalid());
    }
    let payment = after
        .committed_payments()
        .get(before.committed_payments().len())
        .ok_or_else(invalid)?;
    let checked = payment.payment();
    if payment.height() != 3
        || payment.index() != 0
        || checked.tx_id() != &id
        || checked.fee() != 1
        || checked.nullifiers() != [nf]
        || checked.commitments()
            != candidate
                .body
                .outputs
                .iter()
                .map(|v| v.bytes())
                .collect::<Vec<_>>()
        || checked
            .nam_candidate()
            .ok_or_else(invalid)?
            .encode()
            .map_err(|_| invalid())?
            != candidate.encode().map_err(|_| invalid())?
    {
        return Err(invalid());
    }
    let prior = before.staking().ok_or_else(invalid)?;
    let final_state = after.staking().ok_or_else(invalid)?;
    let mut block_records = Vec::new();
    let mut fees = 0u128;
    let mut subsidy = 0u128;
    for height in 3..=4 {
        let context = final_state
            .committed_native_context(height)
            .map_err(|_| invalid())?;
        let block = context.engine_hash.ok_or_else(invalid)?;
        let funding = final_state.funding_record(height).map_err(|_| invalid())?;
        let holding = after.fee_holding(&block).ok_or_else(invalid)?;
        let expected_fee = if height == 3 { 1 } else { 0 };
        let allocation = funding
            .allocations
            .values()
            .try_fold(0u128, |sum, a| {
                sum.checked_add(u128::from(a.allocation_atoms))
            })
            .ok_or_else(invalid)?;
        if before.fee_holding(&block).is_some()
            || holding.height != height
            || holding.block != block
            || holding.amount != 0
            || funding.fee_atoms != expected_fee
            || allocation != u128::from(funding.reward_atoms) + u128::from(funding.fee_atoms)
        {
            return Err(invalid());
        }
        fees += u128::from(funding.fee_atoms);
        subsidy += u128::from(funding.reward_atoms);
        block_records.push(json!({"height":height,"block":hex::encode(block),
            "charged_fee_atoms":funding.fee_atoms,"subsidy_atoms":funding.reward_atoms,
            "consumed_fee_holding_atoms":holding.amount.to_string(),
            "reward_allocation_atoms":allocation.to_string(),
            "authority":hex::encode(funding.authority)}));
    }
    let stock_before = stock(prior).ok_or_else(invalid)?;
    let stock_after = stock(final_state).ok_or_else(invalid)?;
    let funded_quanta = fees
        .checked_add(subsidy)
        .and_then(|n| n.checked_mul(u128::from(cec_nam::dpos::Q)))
        .ok_or_else(invalid)?;
    if fees != 1
        || final_state
            .funded_fee_atoms()
            .checked_sub(prior.funded_fee_atoms())
            != Some(fees)
        || final_state
            .funded_subsidy_atoms()
            .checked_sub(prior.funded_subsidy_atoms())
            != Some(subsidy)
        || stock_after.checked_sub(stock_before) != Some(funded_quanta)
        || before.fees() != 0
        || after.fees() != 0
    {
        return Err(invalid());
    }
    Ok(
        json!({"basis":"authenticated committed payment, spent nullifier, consumed holdings and native funding records",
        "transaction":hex::encode(id),"applied_transactions":1,"spent_original_inputs":1,
        "charged_fee_atoms":fees.to_string(),"scheduled_subsidy_atoms":subsidy.to_string(),
        "staking_stock_before_quanta":stock_before.to_string(),
        "staking_stock_after_quanta":stock_after.to_string(),
        "fee_holding_balance_before":before.fees().to_string(),
        "fee_holding_balance_after":after.fees().to_string(),"blocks":block_records}),
    )
}
