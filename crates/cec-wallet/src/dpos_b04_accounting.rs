//! Read-only final B04 reconciliation over the already verified selected ledger.
//! Reuses the maintained S06 stock/flow convention. No proof reruns, owner
//! getters, new services, state changes, or claims of ordinary spendability.
use cec_ledger::Ledger;
use cec_nam::dpos::{Action, Class, Metadata, Q};
use cec_nam::operation::Kind;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Id = [u8; 32];
fn id(value: &Value) -> Id {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn add(sum: &mut u128, amount: u128) {
    *sum = sum.checked_add(amount).unwrap();
}
fn quanta(atoms: u128) -> u128 {
    atoms.checked_mul(u128::from(Q)).unwrap()
}
fn amount(value: u128) -> Value {
    Value::String(value.to_string())
}

/// `owner_status` must be the ACTUAL normal recovered Staking::Status at this
/// exact F. Historical source data and test-created claim records are forbidden.
/// Append the returned object to the existing final result; do not create a
/// second status campaign. The caller separately authenticates F with signed F+1.
pub(super) fn collect(ledger: &Ledger, genesis: &Ledger, owner_status: &Value) -> Value {
    assert_eq!(ledger.context(), genesis.context());
    assert_eq!(ledger.genesis_hash(), genesis.genesis_hash());
    assert_eq!(owner_status["schema"], "cec-dpos-owner-status-v1");
    assert_eq!(owner_status["height"], ledger.height());
    let state = ledger.staking().unwrap();
    assert_eq!(state.height(), ledger.height());
    let partition = genesis.descriptor().nam_genesis().partition();
    let mut fees = 0u128;
    let mut principal = 0u128;
    let mut payouts = 0u128;
    let mut ids = BTreeSet::new();
    let mut ordinary_nullifiers = BTreeSet::new();
    let mut claim_nullifiers = BTreeSet::new();
    let mut output_metadata = BTreeMap::<Id, Metadata>::new();
    let mut deposits = BTreeMap::<Id, (u64, u32, u128)>::new();
    let mut pool_payouts = BTreeMap::<Id, u128>::new();
    let mut carries = BTreeMap::<(Id, u8), (u128, u128)>::new();
    let mut operations = Vec::new();
    let mut requests = Vec::new();
    for row in ledger.committed_payments() {
        let payment = row.payment();
        let transaction = *payment.tx_id();
        let candidate = payment.nam_candidate().unwrap();
        assert_eq!(candidate.identity().unwrap(), transaction);
        assert!(
            ids.insert(transaction),
            "unique accepted original operation"
        );
        assert_eq!(
            ledger.applied().get(&transaction),
            Some(&(row.height(), row.index()))
        );
        add(&mut fees, u128::from(candidate.body.fee));
        for nullifier in payment.nullifiers() {
            assert!(ordinary_nullifiers.insert(*nullifier));
            assert_eq!(ledger.spends().get(nullifier), Some(&transaction));
        }
        for (offset, commitment) in candidate.body.outputs.iter().enumerate() {
            assert_eq!(
                ledger.commitments()[(row.first_position() as usize) + offset],
                commitment.bytes()
            );
        }
        let mut action = None;
        let mut operation_principal = 0u64;
        let mut operation_payout = 0u64;
        match &candidate.body.kind {
            Kind::Transfer => assert!(payment.nam().is_some()),
            Kind::DposAdmin { .. } => {}
            Kind::DposClaim { .. } => {
                let verified = payment.nam().expect("accepted genuine monetary proof");
                let statement = verified.dpos_claim().unwrap().statement();
                action = Some(statement.action as u8);
                operation_principal = statement.principal_atoms().unwrap();
                operation_payout = statement.payout_atoms;
                add(&mut principal, u128::from(operation_principal));
                add(&mut payouts, u128::from(operation_payout));
                if operation_payout > 0 {
                    add(
                        pool_payouts.entry(statement.inputs[0].pool).or_default(),
                        quanta(u128::from(operation_payout)),
                    );
                }
                for nullifier in &statement.nullifiers {
                    assert!(claim_nullifiers.insert(nullifier.bytes()));
                    assert!(state.claim_spent(nullifier.bytes()));
                }
                for (commitment, metadata) in &statement.outputs {
                    assert!(
                        output_metadata
                            .insert(commitment.bytes(), metadata.clone())
                            .is_none()
                    );
                    if metadata.class == Class::Mature {
                        add(
                            &mut carries
                                .entry((metadata.pool, metadata.role as u8))
                                .or_default()
                                .0,
                            metadata.units.get(),
                        );
                    }
                }
                for metadata in &statement.inputs {
                    if metadata.class == Class::Mature {
                        add(
                            &mut carries
                                .entry((metadata.pool, metadata.role as u8))
                                .or_default()
                                .1,
                            metadata.units.get(),
                        );
                    }
                }
                if statement.action == Action::Deposit {
                    assert!(
                        deposits
                            .insert(
                                statement.entitlement,
                                (
                                    row.height(),
                                    row.index(),
                                    quanta(u128::from(operation_principal))
                                )
                            )
                            .is_none()
                    );
                }
                if matches!(
                    statement.action,
                    Action::RequestExit
                        | Action::RequestTarget
                        | Action::RequestReserve
                        | Action::RequestMove
                ) {
                    let request = statement.nullifiers[0].bytes();
                    if statement.action == Action::RequestMove {
                        let result = state.move_result(request);
                        let activation = state.move_activation(request).unwrap();
                        requests.push(json!({"request":hex::encode(request),"action":statement.action as u8,
                            "accepted_height":row.height(),"result":result.map(|r| hex::encode(r.identity().unwrap())),
                            "H":result.map(|r|r.settled_height),"E":result.map(|r|r.effective_height),
                            "E_seconds":activation.map(|a|a.effective_seconds),"liability_deadline":activation.map(|a|a.liability_deadline),
                            "maturity_seconds":activation.map(|a|a.maturity_seconds.to_string()),
                            "observed_clearance":activation.map(|a|state.seconds()>a.liability_deadline && u128::from(state.seconds())>=a.maturity_seconds)}));
                    } else {
                        let result = state.result(request);
                        requests.push(json!({"request":hex::encode(request),"action":statement.action as u8,
                            "accepted_height":row.height(),"result":result.map(|r|hex::encode(r.identity().unwrap())),
                            "E":result.map(|r|r.effective_height),"E_seconds":result.map(|r|r.effective_seconds),
                            "liability_deadline":result.map(|r|r.liability_deadline),
                            "maturity_seconds":result.map(|r|r.metadata.maturity_seconds.to_string()),
                            "observed_clearance":result.map(|r|state.seconds()>r.liability_deadline && u128::from(state.seconds())>=r.metadata.maturity_seconds)}));
                    }
                }
            }
            _ => panic!("unselected operation kind requires an explicit accounting treatment"),
        }
        operations.push(json!({"transaction":hex::encode(transaction),"height":row.height(),"index":row.index(),
            "kind":candidate.body.kind.tag(),"action":action,"fee_atoms":candidate.body.fee,
            "principal_atoms":operation_principal,"payout_atoms":operation_payout,
            "ordinary_nullifiers":payment.nullifiers().iter().map(hex::encode).collect::<Vec<_>>(),
            "ordinary_outputs":candidate.body.outputs.iter().map(|c|hex::encode(c.bytes())).collect::<Vec<_>>()}));
    }
    assert_eq!(ids.len(), ledger.applied().len());
    assert_eq!(deposits.len(), state.entry_records().count());
    for (source, entry) in state.entry_records() {
        assert_eq!(
            deposits[source],
            (
                entry.accepted_height,
                entry.accepted_operation,
                entry.pending.units.get()
            )
        );
        assert!(state.source_consumed(*source));
    }
    let penalties = state.penalty_outflows();
    let held_penalties = state.held_penalty_outflows();
    let mut pool_stock = 0u128;
    let mut pool_rewards = 0u128;
    let mut pool_deposits = 0u128;
    let mut pool_paid = 0u128;
    let mut transfer_in = 0u128;
    let mut transfer_out = 0u128;
    let mut penalty_total = 0u128;
    let mut assessed = 0u128;
    let mut collected = 0u128;
    let mut debt = 0u128;
    let mut pools = Vec::new();
    for pool in state.pool_ids() {
        let d = state.diagnostics_for(pool).unwrap();
        let initial = partition
            .pools()
            .iter()
            .find(|p| p.registration.pool == pool)
            .map_or(0, |p| {
                quanta(p.self_bond.checked_add(p.delegation).unwrap())
            });
        let stock = u128::from(d.backing.get())
            + u128::from(d.commission_reserve.get())
            + u128::from(d.held_reserve.get())
            + u128::from(d.unbonded.get());
        let penalty = penalties.get(&pool).map_or(0, |n| u128::from(n.get()));
        let funding = initial
            .checked_add(d.funded_rewards)
            .and_then(|n| n.checked_add(d.funded_deposits))
            .and_then(|n| n.checked_add(d.transfer_in))
            .and_then(|n| n.checked_sub(d.transfer_out))
            .unwrap();
        assert_eq!(
            stock
                .checked_add(d.paid_native)
                .and_then(|n| n.checked_add(penalty))
                .unwrap(),
            funding
        );
        assert_eq!(d.paid_native, *pool_payouts.get(&pool).unwrap_or(&0));
        add(&mut pool_stock, stock);
        add(&mut pool_rewards, d.funded_rewards);
        add(&mut pool_deposits, d.funded_deposits);
        add(&mut pool_paid, d.paid_native);
        add(&mut transfer_in, d.transfer_in);
        add(&mut transfer_out, d.transfer_out);
        add(&mut penalty_total, penalty);
        let assessment = state.monetary_assessment(pool);
        if let Some(a) = assessment {
            add(&mut assessed, u128::from(a.nominal.get()));
            add(&mut collected, u128::from(a.collected.get()));
            add(&mut debt, u128::from(a.debt.get()));
        }
        let reserves=state.reserve_results(pool).unwrap().values().map(|r|json!({"identity":hex::encode(r.identity),
            "source":hex::encode(r.source),"nominal_quanta":r.amount.get(),"applied_height":r.applied_height,
            "realized_height":r.realized_height})).collect::<Vec<_>>();
        pools.push(json!({"pool":hex::encode(pool),"initial_quanta":amount(initial),"current_stock_quanta":amount(stock),
            "backing_quanta":d.backing.get(),"commission_reserve_quanta":d.commission_reserve.get(),
            "held_including_captured_reserve_and_carry_quanta":d.held_reserve.get(),"unbonded_quanta":d.unbonded.get(),
            "pending_principal_quanta":d.pending_principal.get(),"paid_native_quanta":amount(d.paid_native),
            "funded_rewards_and_fees_quanta":amount(d.funded_rewards),"funded_deposits_quanta":amount(d.funded_deposits),
            "effective_deposit_cost_quanta":amount(d.effective_deposits),"transfer_in_quanta":amount(d.transfer_in),"transfer_out_quanta":amount(d.transfer_out),
            "collected_penalty_outflow_quanta":amount(penalty),"held_penalty_subset_quanta":held_penalties.get(&pool).map_or(0,|n|n.get()),
            "commission_minted_share_units":amount(d.commission_units.get()),"commission_materialized_share_units":amount(d.commission_materialized_units.get()),
            "commission_materialized_reserve_units":amount(d.commission_materialized_reserve.get()),"commission_pending_reserve_quanta":d.commission_pending_reserve.get(),
            "reserve_results_nominal_history":reserves,"reserved_slots":d.reserved_slots,
            "assessed_quanta":assessment.map(|a|a.nominal.get()),"collected_quanta":assessment.map(|a|a.collected.get()),"debt_quanta":assessment.map(|a|a.debt.get())}));
    }
    assert_eq!(pool_deposits, quanta(principal));
    assert_eq!(pool_paid, quanta(payouts));
    assert_eq!(transfer_in, transfer_out);
    assert_eq!(
        pool_rewards,
        quanta(
            state
                .funded_subsidy_atoms()
                .checked_add(state.funded_fee_atoms())
                .unwrap()
        )
    );
    let treasury = u128::from(state.locked_treasury().get());
    assert_eq!(treasury, penalty_total);
    assert_eq!(treasury, collected);
    assert_eq!(assessed, collected.checked_add(debt).unwrap());
    for validator in state.serious_events().keys() {
        assert!(
            state.monetary_assessment(*validator).is_some(),
            "unresolved assessment is not zero debt"
        );
    }
    assert_eq!(
        pool_stock
            .checked_add(treasury)
            .and_then(|n| n.checked_add(quanta(payouts)))
            .unwrap(),
        quanta(
            partition
                .totals()
                .bonded
                .checked_add(principal)
                .and_then(|n| n.checked_add(state.funded_subsidy_atoms()))
                .and_then(|n| n.checked_add(state.funded_fee_atoms()))
                .unwrap()
        )
    );
    let holding = ledger.collected_fees();
    assert_eq!(
        holding,
        ledger
            .fee_holdings()
            .values()
            .map(|h| h.amount)
            .try_fold(0u128, |n, v| n.checked_add(v))
            .unwrap()
    );
    assert_eq!(fees, state.funded_fee_atoms().checked_add(holding).unwrap());
    assert_eq!(
        holding, 0,
        "closed native financial cut has consumed its fee holdings"
    );
    let liquid = partition
        .totals()
        .liquid
        .checked_sub(principal)
        .and_then(|n| n.checked_sub(fees))
        .and_then(|n| n.checked_add(payouts))
        .unwrap();
    let native = ledger.registry().native();
    assert_eq!(native.future_issued, state.funded_subsidy_atoms());
    let issued = native
        .genesis_issued
        .checked_add(native.future_issued)
        .and_then(|n| n.checked_sub(native.burned))
        .unwrap();
    let current = pool_stock
        .checked_add(treasury)
        .and_then(|n| {
            n.checked_add(quanta(
                liquid
                    .checked_add(partition.totals().locked)
                    .and_then(|n| n.checked_add(holding))
                    .unwrap(),
            ))
        })
        .unwrap();
    assert_eq!(current, quanta(issued));

    // Mature carries are already part of Held. Net accepted Mature-output/input
    // flows recover their exact remaining stock without opening private claims.
    let mut carry_by_pool = BTreeMap::<Id, u128>::new();
    let carry_rows = carries
        .into_iter()
        .map(|((pool, role), (outputs, inputs))| {
            let remaining = outputs.checked_sub(inputs).unwrap();
            add(carry_by_pool.entry(pool).or_default(), remaining);
            json!({"pool":hex::encode(pool),"role":role,
            "released_carry_quanta":amount(remaining),"already_in_held":true})
        })
        .collect::<Vec<_>>();
    for (pool, carry) in carry_by_pool {
        assert!(carry <= u128::from(state.diagnostics_for(pool).unwrap().held_reserve.get()));
    }
    let mut consumed = BTreeSet::new();
    let mut expected = BTreeSet::new();
    let mut pending_plans = Vec::new();
    for plan in owner_status["plans"].as_array().unwrap() {
        if plan["tx"].is_string() && ledger.applied().contains_key(&id(&plan["tx"])) {
            for input in plan["inputs"].as_array().unwrap() {
                consumed.insert(id(input));
            }
            for output in plan["outputs"].as_array().unwrap() {
                expected.insert(id(output));
            }
        } else if plan["confirmed"].is_null() {
            pending_plans.push(plan["plan"].clone());
        }
    }
    expected.retain(|cm| !consumed.contains(cm));
    let mut current_claims = BTreeSet::new();
    let mut inventory = Vec::new();
    for row in owner_status["claims"].as_array().unwrap() {
        let cm = id(&row["claim"]);
        if consumed.contains(&cm) {
            continue;
        }
        assert!(current_claims.insert(cm));
        let metadata = output_metadata.get(&cm).unwrap();
        assert!(expected.contains(&cm));
        inventory.push(json!({"commitment":hex::encode(cm),"pool":hex::encode(metadata.pool),"class":metadata.class as u8,
            "immutable_units":amount(metadata.units.get()),"current_assets_quanta":state.owned_assets(metadata).unwrap().get(),
            "maturity_seconds":amount(metadata.maturity_seconds),"move_lineage":hex::encode(metadata.move_lineage),
            "target_lineage":hex::encode(metadata.target_lineage),"locked":row["locked"],
            "ordinary_spendability_claimed":false}));
    }
    assert_eq!(
        current_claims, expected,
        "normal recovered inventory includes every accepted live successor"
    );
    json!({"schema":"cec-dpos-b04-final-accounting-v1","height":ledger.height(),"state_hash":hex::encode(ledger.state_hash()),
        "all_committed_operations":operations,"unique_originals":ids.len(),"all_pools":pools,"requests_and_original_clocks":requests,
        "historical_principal_atoms":amount(principal),"historical_payout_atoms":amount(payouts),"historical_fee_atoms":amount(fees),
        "funded_subsidy_atoms":amount(state.funded_subsidy_atoms()),"historical_funded_fee_atoms":amount(state.funded_fee_atoms()),
        "current_fee_holding_atoms":amount(holding),"current_pool_quanta":amount(pool_stock),"treasury_quanta":amount(treasury),
        "assessed_quanta":amount(assessed),"collected_quanta":amount(collected),"uncollected_debt_quanta":amount(debt),
        "proof_derived_current_liquid_atoms":amount(liquid),"unchanged_genesis_locked_atoms":amount(partition.totals().locked),
        "current_total_quanta":amount(current),"issued_quanta":amount(quanta(issued)),"released_carries_already_in_held":carry_rows,
        "recovered_current_claims":inventory,"retained_unincluded_plans":pending_plans,
        "private_inventory_scope":"normal recovered owner's selected claims only; never a sum of historical spent representations",
        "conservation":"PASS","proof_reruns":0})
}
