//! P12's one genuine two-event move. The integer book below is a read-only
//! expectation, reconstructed from public genesis/funding; it grants no authority.
use super::p11::{assert_funding, hamilton};
use super::*;
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_ledger::{
    InitializationTrust,
    staking::{Diagnostics, EvidenceDisposition, State},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::PathBuf};

type Id = [u8; 32];

#[derive(Clone)]
struct OriginCash {
    shares: u64,
    cash: u64,
}

/// This fixture has one bonded branch per destination origin. Keep origin IDs
/// explicit: commission accruals are distinct origins, not operator aggregates.
#[derive(Clone)]
struct DestinationBook {
    pool: Id,
    origins: BTreeMap<Id, OriginCash>,
}
impl DestinationBook {
    fn backing(&self) -> u64 {
        self.origins.values().map(|v| v.cash).sum()
    }
    fn supply(&self) -> u64 {
        self.origins.values().map(|v| v.shares).sum()
    }
    fn weights(&self) -> BTreeMap<Id, u64> {
        self.origins
            .iter()
            .map(|(id, value)| (*id, value.cash))
            .collect()
    }
    fn revalue(&mut self, total: u64) {
        let weights = self.origins.iter().map(|(id, v)| (*id, v.shares)).collect();
        for (id, cash) in hamilton(total, &weights) {
            self.origins.get_mut(&id).unwrap().cash = cash;
        }
    }
    fn rebase(&mut self) {
        for value in self.origins.values_mut() {
            value.shares = value.cash;
        }
    }
    fn issuance(&mut self, incoming: u64) {
        let (backing, supply) = (self.backing(), self.supply());
        if supply > backing || u128::from(incoming) * u128::from(supply) < u128::from(backing) {
            self.rebase();
        }
    }
    fn quote(&mut self, incoming: u64) -> (u64, u64, u64) {
        self.issuance(incoming);
        let backing = u128::from(self.backing());
        let supply = u128::from(self.supply());
        let units = u128::from(incoming) * supply / backing;
        let product = units * backing;
        let cost = product / supply + u128::from(product % supply != 0);
        (
            u64::try_from(units).unwrap(),
            u64::try_from(cost).unwrap(),
            incoming - u64::try_from(cost).unwrap(),
        )
    }
    fn reward(&mut self, state: &State, height: u64) {
        let funding = state.funding_record(height).unwrap();
        let Some(row) = funding.allocations.get(&self.pool) else {
            return;
        };
        assert_eq!(self.backing(), row.quote_backing.get());
        assert_eq!(self.supply(), row.quote_supply.get());
        self.revalue(self.backing() + row.allocation_atoms * dpos::Q - row.commission.get());
        let incoming = row.reserve_before.get() + row.commission.get();
        if row.minted != Units::ZERO {
            let (units, cost, _) = self.quote(incoming);
            assert_eq!((row.minted.get(), row.cost.get()), (units, cost));
            let block = state
                .committed_native_context(height)
                .unwrap()
                .engine_hash
                .unwrap();
            let id = cec_nam::digest(
                b"CEC/DPoS/commission-economic-origin/v1",
                &[&state.binding(), &self.pool, &height.to_le_bytes(), &block],
            );
            assert!(
                self.origins
                    .insert(
                        id,
                        OriginCash {
                            shares: row.minted.get(),
                            cash: row.cost.get()
                        }
                    )
                    .is_none()
            );
            self.revalue(self.backing());
        } else {
            assert_eq!(row.cost, Units::ZERO);
        }
    }
    fn assert_actual(
        &self,
        state: &State,
        moved_origin: Id,
        moved: &Metadata,
        operator: Id,
        operator_metadata: &Metadata,
    ) {
        assert_eq!(
            self.backing(),
            state.pool_for(self.pool).unwrap().backing.get()
        );
        assert_eq!(
            self.supply(),
            state.pool_for(self.pool).unwrap().supply.get()
        );
        assert_eq!(
            self.origins[&moved_origin].cash,
            state.owned_assets(moved).unwrap().get()
        );
        assert_eq!(
            self.origins[&operator].cash,
            state.owned_assets(operator_metadata).unwrap().get()
        );
    }
    fn rows(&self) -> Value {
        json!(self.origins.iter().map(|(id, v)| json!({"origin":hex::encode(id),"economic_shares":v.shares,"cash":v.cash})).collect::<Vec<_>>())
    }
}

/// Called on the genuine shared prefix at H5, before any H6 reward. Only public
/// entitlements, authenticated accruals and the accepted move result are read.
fn beginning_h6_book(core: &Core, result: &cec_ledger::staking::MoveResult) -> DestinationBook {
    assert_eq!(core.ledger.height(), 5);
    let state = core.ledger.staking().unwrap();
    let pool = result.destination;
    let mut book = DestinationBook {
        pool,
        origins: BTreeMap::new(),
    };
    for entitlement in core
        .initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .filter(|e| e.pool == pool)
    {
        let units = Units::from_atoms(entitlement.amount).unwrap().get();
        book.origins.insert(
            entitlement.identity,
            OriginCash {
                shares: units,
                cash: units,
            },
        );
    }
    for height in 1..=5 {
        book.reward(state, height);
    }
    let quote = result.quote.as_ref().unwrap();
    let (units, cost, residual) = book.quote(quote.assets.get());
    assert_eq!(
        (
            quote.destination_units.get(),
            quote.cost.get(),
            quote.residual.get()
        ),
        (units, cost, residual)
    );
    assert_eq!(book.backing(), quote.destination_backing.get());
    assert_eq!(book.supply(), quote.destination_supply.get());
    let origin = result.source.exposures[0].history;
    assert!(
        book.origins
            .insert(
                origin,
                OriginCash {
                    shares: quote.destination_units.get(),
                    cash: quote.cost.get()
                }
            )
            .is_none()
    );
    book.revalue(book.backing());
    let moved = result.destination_metadata().unwrap().unwrap();
    assert_eq!(
        book.origins[&origin].cash,
        state.owned_assets(&moved).unwrap().get()
    );
    assert_eq!(book.backing(), state.pool_for(pool).unwrap().backing.get());
    assert_eq!(book.supply(), state.pool_for(pool).unwrap().supply.get());
    for entitlement in core
        .initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .filter(|e| e.pool == pool)
    {
        assert_eq!(
            book.origins[&entitlement.identity].cash,
            state
                .owned_assets(&state.initial_metadata(entitlement.identity).unwrap())
                .unwrap()
                .get()
        );
    }
    book
}

fn diagnostics(core: &Core) -> BTreeMap<Id, Diagnostics> {
    let state = core.ledger.staking().unwrap();
    state
        .pool_ids()
        .into_iter()
        .map(|id| (id, state.diagnostics_for(id).unwrap()))
        .collect()
}

/// Exact physical loss then rewards/commission/carry, independently for every
/// pool. Penalty maps count held cash as a subset, never a second debit.
fn assert_block_cash(
    core: &Core,
    before: &BTreeMap<Id, Diagnostics>,
    debits: &BTreeMap<Id, u64>,
    held: &BTreeMap<Id, u64>,
    issued_before: u128,
    stock_before: u128,
    collected: u64,
) {
    let state = core.ledger.staking().unwrap();
    let height = core.ledger.height();
    assert_funding(state, height);
    let funding = state.funding_record(height).unwrap();
    for (pool, before) in before {
        let after = state.diagnostics_for(*pool).unwrap();
        let held_debit = held.get(pool).copied().unwrap_or(0);
        let bonded_debit = debits.get(pool).copied().unwrap_or(0) - held_debit;
        let mut backing = before.backing.get() - bonded_debit;
        let mut reserve = before.commission_reserve.get();
        let mut rate_carry = before.commission_rate_carry;
        let mut rewards = before.funded_rewards;
        if let Some(row) = funding.allocations.get(pool) {
            assert_eq!(row.quote_backing.get(), backing);
            assert_eq!(row.reserve_before.get(), reserve);
            let gross = row.allocation_atoms * dpos::Q;
            let numerator = u128::from(gross) * u128::from(state.commission_rate(*pool).unwrap())
                + u128::from(rate_carry);
            let scale = u128::from(cec_nam::genesis_partition::COMMISSION_SCALE);
            assert_eq!(u128::from(row.commission.get()), numerator / scale);
            assert_eq!(u128::from(row.rate_carry), numerator % scale);
            backing += gross - row.commission.get() + row.cost.get();
            reserve += row.commission.get();
            reserve -= row.cost.get();
            rate_carry = row.rate_carry;
            rewards += u128::from(gross);
        }
        assert_eq!(after.backing.get(), backing);
        assert_eq!(after.commission_reserve.get(), reserve);
        assert_eq!(after.commission_rate_carry, rate_carry);
        assert_eq!(
            after.held_reserve.get(),
            before.held_reserve.get() - held_debit
        );
        assert_eq!(after.funded_rewards, rewards);
        assert_eq!(
            (
                after.transfer_in,
                after.transfer_out,
                after.unbonded,
                after.paid_native
            ),
            (
                before.transfer_in,
                before.transfer_out,
                before.unbonded,
                before.paid_native
            )
        );
    }
    assert_eq!(
        core.ledger.issued() - issued_before,
        u128::from(funding.reward_atoms)
    );
    assert_eq!(
        current_assets(core) + u128::from(collected),
        stock_before + u128::from(funding.reward_atoms) * u128::from(dpos::Q)
    );
    assert_eq!(core.ledger.fees(), 0);
    core.conservation();
}

fn assessment(state: &State, pool: Id, weights: &BTreeMap<Id, u64>, collected: u64) {
    let basis: u64 = weights.values().sum();
    let nominal = basis / 20;
    let actual = state.monetary_assessment(pool).unwrap();
    assert_eq!(
        (
            actual.basis.get(),
            actual.nominal.get(),
            actual.collected.get(),
            actual.debt.get()
        ),
        (basis, nominal, collected, nominal - collected)
    );
    if collected == nominal {
        assert_eq!(
            state.serious_assessment(pool),
            Some(SeriousAssessment::FullyCollected)
        );
    }
}

fn ledger_facts(core: &Core) -> Value {
    let ledger = &core.ledger;
    let state = ledger.staking().unwrap();
    let authority = |height| {
        state.authority_at(height).unwrap().iter().map(|p| json!({"pool":hex::encode(p.pool),"consensus":hex::encode(p.consensus),"power":p.power})).collect::<Vec<_>>()
    };
    json!({"height":ledger.height(),"state_hash":hex::encode(ledger.state_hash()),"root":hex::encode(ledger.root()),
        "applied":ledger.applied().iter().map(|(id, inclusion)| (hex::encode(id), *inclusion)).collect::<Vec<_>>(),
        "spends":ledger.spends().iter().map(|(id, tx)| (hex::encode(id),hex::encode(tx))).collect::<Vec<_>>(),
        "issued":ledger.issued().to_string(),"fees":ledger.fees().to_string(),"accounting":core.public_accounting(),
        "current_authority":authority(ledger.height()),"next_authority":authority(ledger.height()+1),
        "events":state.serious_events().iter().map(|(pool,event)| json!({"pool":hex::encode(pool),"identity":hex::encode(event.identity),"reference":event.attribution_height,"finalized":event.finalized_height})).collect::<Vec<_>>(),
        "treasury":state.locked_treasury().get()})
}

#[test]
#[ignore = "P12 one fresh genuine two-event financial history; primary owns execution"]
fn genuine_two_h1_events_and_successive_exclusions() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/s07-p12");
    assert!(parent.is_dir(), "explicit P12 execution directory required");
    let mut nonce = [0; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let root = parent
        .canonicalize()
        .unwrap()
        .join(format!("joined-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    eprintln!("S07_P12 fresh root={} budget_seconds=600", root.display());
    let mut captured = None;
    let Pr01HMove {
        mut core,
        mut store,
        secret,
        pending,
        result,
        operator_metadata,
        source_operator,
        source_backing_at_h,
        source_basis_at_h1,
        ..
    } = prepare_pr01_h_move_with_h1_cut(&root, false, false, |core, result| {
        captured = Some(beginning_h6_book(core, result))
    });
    let mut book = captured.unwrap();
    let beginning_rows = book.rows();
    let destination_weights = book.weights();
    let initial = core.initial.clone();
    let quote = result.quote.as_ref().unwrap();
    let source = result.source.pool;
    let destination = result.destination;
    let origin = result.source.exposures[0].history;
    let key = result.identity().unwrap();
    let body = result.body_identity().unwrap();
    let state = core.ledger.staking().unwrap();
    let config = state.config();
    assert_eq!(
        (
            result.settled_height,
            result.effective_height,
            core.ledger.height()
        ),
        (5, 7, 7)
    );
    assert_eq!(source_basis_at_h1, quote.source_backing);
    let source_weights = BTreeMap::from([
        (origin, quote.assets.get()),
        (source_operator, source_backing_at_h.get()),
    ]);
    assert_eq!(
        source_weights.values().sum::<u64>(),
        source_basis_at_h1.get()
    );
    let source_assessed = hamilton(source_basis_at_h1.get() / 20, &source_weights);
    let destination_basis: u64 = destination_weights.values().sum();
    let destination_assessed = hamilton(destination_basis / 20, &destination_weights);
    assert!(source_assessed[&origin] > 0 && destination_assessed[&origin] > 0);
    let destination_operator = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == destination && e.role == Role::SelfBond)
        .unwrap()
        .identity;
    let destination_operator_metadata = state.initial_metadata(destination_operator).unwrap();
    let activation = state.move_activation(result.request).unwrap().unwrap();
    assert_eq!(
        (
            activation.effective_height,
            activation.effective_seconds,
            activation.effective_nanos
        ),
        (7, 106, 123)
    );
    assert_eq!(activation.liability_deadline, 106 + config.evidence_seconds);
    assert_eq!(
        activation.maturity_seconds,
        u128::from(106 + config.unbonding_seconds + 1)
    );
    let outputs = state.realized_move_metadata(&pending.metadata).unwrap();
    let moved = outputs[0].clone();
    let residual = outputs.get(1).cloned();
    assert_eq!(moved.units, quote.destination_units);
    assert_eq!(residual.is_some(), quote.residual != Units::ZERO);
    for height in 6..=7 {
        book.reward(state, height);
    }
    book.assert_actual(
        state,
        origin,
        &moved,
        destination_operator,
        &destination_operator_metadata,
    );
    let reference_authority = state.authority_at(6).unwrap();
    let post_move_authority = state.authority_at(7).unwrap();
    let source_duty = reference_authority
        .iter()
        .find(|p| p.pool == source)
        .unwrap()
        .clone();
    let destination_duty = reference_authority
        .iter()
        .find(|p| p.pool == destination)
        .unwrap()
        .clone();
    assert_ne!(source_duty.consensus, destination_duty.consensus);
    let reference_time = state.committed_native_context(6).unwrap().time.unwrap();
    let mut event_rows = Vec::new();
    let mut source_event = None;
    let mut source_collected = 0;
    let mut treasury = 0;
    let mut cumulative = BTreeMap::<Id, u64>::new();
    let mut cumulative_held = BTreeMap::<Id, u64>::new();
    for (r, duty, weights, assessed) in [
        (8, source_duty.clone(), &source_weights, &source_assessed),
        (
            9,
            destination_duty.clone(),
            &destination_weights,
            &destination_assessed,
        ),
    ] {
        let before = diagnostics(&core);
        let issued_before = core.ledger.issued();
        let stock_before = current_assets(&core);
        let state = core.ledger.staking().unwrap();
        let moved_before = state.owned_assets(&moved).unwrap().get();
        let residual_before = residual
            .as_ref()
            .map_or(0, |m| state.owned_assets(m).unwrap().get());
        let operator_before = state
            .owned_assets(&destination_operator_metadata)
            .unwrap()
            .get();
        let source_operator_before = state.owned_assets(&operator_metadata).unwrap().get();
        let book_before = book.rows();
        let mut debits = BTreeMap::<Id, u64>::new();
        let mut held = BTreeMap::new();
        let mut origin_collected = BTreeMap::new();
        let mut moved_debit = 0;
        if r == 8 {
            let moved_branch = if residual.is_none() {
                origin
            } else {
                cec_nam::digest(
                    b"CEC/DPoS/economic-moved/v1",
                    &[&state.binding(), &key, &origin],
                )
            };
            let mut branches = BTreeMap::from([(moved_branch, moved_before)]);
            if residual.is_some() {
                branches.insert(
                    cec_nam::digest(
                        b"CEC/DPoS/economic-move-residual/v1",
                        &[&state.binding(), &key, &origin],
                    ),
                    residual_before,
                );
            }
            let amount = assessed[&origin].min(branches.values().sum());
            let physical = hamilton(amount, &branches);
            moved_debit = physical[&moved_branch];
            let residual_debit = amount - moved_debit;
            book.origins.get_mut(&origin).unwrap().cash -= moved_debit;
            if moved_debit > 0 {
                book.rebase();
            }
            let operator_debit = assessed[&source_operator].min(source_operator_before);
            origin_collected.insert(origin, amount);
            origin_collected.insert(source_operator, operator_debit);
            debits.insert(destination, moved_debit);
            debits.insert(source, operator_debit + residual_debit);
            if residual_debit > 0 {
                held.insert(source, residual_debit);
            }
        } else {
            for (id, nominal) in assessed {
                let cash = &mut book.origins.get_mut(id).unwrap().cash;
                let amount = (*nominal).min(*cash);
                *cash -= amount;
                origin_collected.insert(*id, amount);
                if *id == origin {
                    moved_debit = amount;
                }
            }
            let amount = origin_collected.values().sum();
            debits.insert(destination, amount);
            if amount > 0 {
                book.rebase();
            }
        }
        let collected: u64 = origin_collected.values().sum();
        assert!(moved_debit > 0);
        let predecessor_time = core.ledger.block_context().time.unwrap();
        core.apply_signed_at(
            None,
            99 + r,
            123,
            Some(SignedEvidence {
                case: "duplicate_vote",
                reference_height: 6,
                conflicting_height: 6,
                duplicate_consensus: Some(duty.consensus),
            }),
            r == 9,
        );
        assert_eq!(core.ledger.height(), r);
        let state = core.ledger.staking().unwrap();
        book.reward(state, r);
        book.assert_actual(
            state,
            origin,
            &moved,
            destination_operator,
            &destination_operator_metadata,
        );
        let records = state.evidence_verdicts();
        assert_eq!(records.len(), (r - 7) as usize);
        let record = records.last().unwrap();
        assert_eq!(record.finalized_height, r);
        assert_eq!(
            record.verdict.category,
            Some(EvidenceCategory::DuplicateVote)
        );
        assert_eq!(
            record.verdict.disposition,
            EvidenceDisposition::VerifiedTimely
        );
        assert!(!record.verdict.engine_expired);
        assert_eq!(
            (
                record.verdict.reference_height,
                record.verdict.reference_seconds,
                record.verdict.reference_nanos
            ),
            (6, 105, 123)
        );
        assert_eq!(record.verdict.offenders.len(), 1);
        assert_eq!(
            (
                record.verdict.offenders[0].consensus,
                record.verdict.offenders[0].power,
                record.verdict.offenders[0].attribution_height
            ),
            (duty.consensus, duty.power, 6)
        );
        let event = state.serious_event(duty.pool).unwrap().clone();
        assert_eq!((event.attribution_height, event.finalized_height), (6, r));
        assert!(state.is_tombstoned(duty.pool) && state.consensus_key_tombstoned(duty.consensus));
        assessment(state, duty.pool, weights, collected);
        if r == 8 {
            source_event = Some(event.clone());
            source_collected = collected;
            assert!(state.serious_event(destination).is_none());
        } else {
            assert_eq!(state.serious_event(source), source_event.as_ref());
            assessment(state, source, &source_weights, source_collected);
            assert_ne!(event.identity, source_event.as_ref().unwrap().identity);
        }
        treasury += collected;
        for (id, debit) in &debits {
            *cumulative.entry(*id).or_default() += debit;
        }
        for (id, debit) in &held {
            *cumulative_held.entry(*id).or_default() += debit;
        }
        assert_eq!(state.locked_treasury().get(), treasury);
        assert_eq!(
            state
                .penalty_outflows()
                .into_iter()
                .map(|(id, v)| (id, v.get()))
                .collect::<BTreeMap<_, _>>(),
            cumulative
        );
        assert_eq!(
            state
                .held_penalty_outflows()
                .into_iter()
                .map(|(id, v)| (id, v.get()))
                .collect::<BTreeMap<_, _>>(),
            cumulative_held
        );
        assert_block_cash(
            &core,
            &before,
            &debits,
            &held,
            issued_before,
            stock_before,
            collected,
        );
        let moved_after = state.owned_assets(&moved).unwrap().get();
        let residual_after = residual
            .as_ref()
            .map_or(0, |m| state.owned_assets(m).unwrap().get());
        assert_eq!(
            residual_after,
            residual_before - held.get(&source).copied().unwrap_or(0)
        );
        let moved_reward = moved_after + moved_debit - moved_before;
        assert!(
            moved_reward
                <= state.funding_record(r).unwrap().allocations[&destination].allocation_atoms
                    * dpos::Q
        );
        assert!(state.move_result(result.request).unwrap() == &result);
        assert_eq!(
            state.move_activation(result.request).unwrap(),
            Some(activation)
        );
        assert!(state.realized_move_metadata(&pending.metadata).unwrap() == outputs);
        event_rows.push(json!({"R":r,"validator":hex::encode(duty.pool),"consensus":hex::encode(duty.consensus),"reference_power":duty.power,
            "event_identity":hex::encode(event.identity),"verdict":record.verdict,"basis":weights.values().sum::<u64>(),"nominal":weights.values().sum::<u64>()/20,
            "origin_assessments":assessed.iter().map(|(id, value)| (hex::encode(id),*value)).collect::<Vec<_>>(),
            "origin_collected":origin_collected.iter().map(|(id, value)| (hex::encode(id),*value)).collect::<Vec<_>>(),
            "collected":collected,"debt":weights.values().sum::<u64>()/20-collected,"cumulative_treasury":treasury,
            "moved_before":moved_before,"moved_debit":moved_debit,"moved_reward":moved_reward,"moved_after":moved_after,
            "residual_before":residual_before,"residual_after":residual_after,"destination_operator_before":operator_before,
            "destination_operator_after":state.owned_assets(&destination_operator_metadata).unwrap().get(),"destination_book_before":book_before,"destination_book_after":book.rows(),
            "pool_debits":debits.iter().map(|(id,v)|(hex::encode(id),*v)).collect::<Vec<_>>(),"held_debits":held.iter().map(|(id,v)|(hex::encode(id),*v)).collect::<Vec<_>>(),
            "native_predecessor_seconds":predecessor_time.seconds,"native_predecessor_nanos":predecessor_time.nanos,
            "native_age_blocks":r-1-6,"native_age_seconds":predecessor_time.seconds-reference_time.seconds,"stage_reopen_exact_retry":r==9,
            "accounting":core.public_accounting()}));
    }
    let state = core.ledger.staking().unwrap();
    assert!(state.authority_at(8).unwrap() == post_move_authority);
    assert!(state.authority_at(9).unwrap() == post_move_authority);
    assert!(
        state.authority_at(10).unwrap()
            == post_move_authority
                .iter()
                .filter(|p| p.pool != source)
                .cloned()
                .collect::<Vec<_>>()
    );
    assert!(
        state.authority_at(11).unwrap()
            == post_move_authority
                .iter()
                .filter(|p| p.pool != source && p.pool != destination)
                .cloned()
                .collect::<Vec<_>>()
    );
    let realization = crate::dpos_move::prepare_dpos_move_realization(
        state,
        secret,
        pending,
        initial.descriptor().nam_context().identity(),
        core.ledger.root(),
    )
    .unwrap();
    // commit() requires the actual old reports and target acknowledgements. No
    // owner action is attempted after the target falls below three members.
    let realized = commit(&mut core, &mut store, &realization); // H10, 4 -> 3
    for (index, expected) in outputs.iter().enumerate() {
        assert!(claim(&mut store, &realized, index).metadata == *expected);
    }
    assert_eq!(core.ledger.height(), 10);
    book.reward(core.ledger.staking().unwrap(), 10);
    book.assert_actual(
        core.ledger.staking().unwrap(),
        origin,
        &moved,
        destination_operator,
        &destination_operator_metadata,
    );
    assert_funding(core.ledger.staking().unwrap(), 10);
    assert!(
        !core
            .ledger
            .staking()
            .unwrap()
            .funding_record(10)
            .unwrap()
            .allocations
            .contains_key(&source)
    );
    let at_h10 = diagnostics(&core);
    core.apply(None); // F11 excludes destination; LastCommit10 still has three.
    assert_eq!(core.ledger.height(), 11);
    let state = core.ledger.staking().unwrap();
    assert_eq!(state.authority_at(11).unwrap().len(), 2);
    assert_funding(state, 11);
    for pool in [source, destination] {
        assert!(
            !state
                .funding_record(11)
                .unwrap()
                .allocations
                .contains_key(&pool)
        );
        assert_eq!(
            state.diagnostics_for(pool).unwrap().funded_rewards,
            at_h10[&pool].funded_rewards
        );
    }
    assert_eq!(state.locked_treasury().get(), treasury);
    assert_eq!(state.evidence_verdicts().len(), 2);
    assert!(state.move_result(result.request).unwrap() == &result);
    assert_eq!(
        state
            .move_result(result.request)
            .unwrap()
            .body_identity()
            .unwrap(),
        body
    );
    assert_eq!(
        state.move_activation(result.request).unwrap(),
        Some(activation)
    );
    book.assert_actual(
        state,
        origin,
        &moved,
        destination_operator,
        &destination_operator_metadata,
    );
    let target = core.ledger.cec_roster_at(12).unwrap();
    let survivors = core
        .writers
        .iter()
        .filter(|w| {
            target
                .keys()
                .enumerate()
                .any(|(i, key)| key == w.public_key().unwrap() && target.power(i as u32) > 0)
        })
        .collect::<Vec<_>>();
    assert_eq!(survivors.len(), 2);
    let readiness = survivors.iter().map(|w| {
        let status = w.financial_handover_status().unwrap();
        assert!(!status.ready, "two-member financial authority must stay unready");
        assert_ne!(status.financial, status.effective);
        json!({"key":hex::encode(w.public_key().unwrap()),"ready":status.ready,"financial":format!("{:?}",status.financial),"effective":format!("{:?}",status.effective)})
    }).collect::<Vec<_>>();
    assert_eq!(core.proof_count, 3);
    assert_eq!(core.ledger.applied().len(), 3);
    core.conservation();
    let f_staking = state.encode().unwrap();
    let f_facts = ledger_facts(&core);
    let mut facts = json!({"scope":"genuine offline PR01-H two H+1 first events and F11/H12","profile":hex::encode(config.local_profile),
        "H":5,"reference_height":6,"E":7,"source_R":8,"destination_R":9,"realization":10,"F":11,
        "source":hex::encode(source),"destination":hex::encode(destination),"moved_origin":hex::encode(origin),"source_operator":hex::encode(source_operator),"destination_operator":hex::encode(destination_operator),
        "request":hex::encode(result.request),"result_key":hex::encode(key),"result_body":hex::encode(body),"vector":hex::encode(result.vector),
        "X":quote.assets.get(),"C":quote.cost.get(),"v":quote.destination_units.get(),"residual_quantity":quote.residual.get(),
        "source_H6_basis":source_basis_at_h1.get(),"destination_H6_basis":destination_basis,"destination_beginning_H6":beginning_rows,
        "source_H6_origins":source_weights.iter().map(|(id,v)|(hex::encode(id),*v)).collect::<Vec<_>>(),
        "events":event_rows,"treasury":treasury,"E_seconds":activation.effective_seconds,"E_nanos":activation.effective_nanos,
        "liability_deadline":activation.liability_deadline,"maturity_seconds":activation.maturity_seconds.to_string(),
        "owner_action_proofs":core.proof_count,"duplicate_vote_proofs":2,"misconduct_signatures":4,"stage_height":9,"same_writer_exact_retry":true,
        "two_member_financial_readiness":readiness,"two_member_owner_actions":0,"F11":f_facts,"elapsed_ms":started.elapsed().as_millis()});
    // Save the exact financial cut BEFORE H12. The collector can be continued
    // independently using these public facts and the retained signed history.
    fs::write(root.join("F11-staking.bin"), &f_staking).unwrap();
    fs::write(
        root.join("financial-result.json"),
        serde_json::to_vec_pretty(&facts).unwrap(),
    )
    .unwrap();
    core.apply(None); // H12 genuinely authenticates F11 and LastCommit11's two.
    core.finish_signed();
    facts["H12_post_state_hash"] = json!(hex::encode(core.ledger.state_hash()));
    fs::write(
        root.join("financial-result.json"),
        serde_json::to_vec_pretty(&facts).unwrap(),
    )
    .unwrap();
    finish_public(&root, facts);
    assert!(started.elapsed() < Duration::from_secs(600));
}

/// Public-only continuation shares the exact tail with the genuine journey.
#[test]
#[ignore = "P12 saved financial cut/public history only; zero proofs/signatures/writers"]
fn retained_p12_public_completion() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/s07-p12")
        .canonicalize()
        .unwrap();
    let source = PathBuf::from(
        std::env::var("CEC_S07_P12_OBSERVE_SOURCE").expect("exact completed P12 root required"),
    )
    .canonicalize()
    .unwrap();
    assert_eq!(source.parent().unwrap(), parent);
    assert!(
        source
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("joined-")
    );
    let facts: Value =
        serde_json::from_slice(&fs::read(source.join("financial-result.json")).unwrap()).unwrap();
    finish_public(&source, facts);
}

fn finish_public(source: &Path, mut facts: Value) {
    let mut nonce = [0; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let root = source.join(format!("observation-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let independent = root.join("public-only");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&independent)
        .unwrap();
    for name in ["descriptor.json", "genesis.bin", "pins.json"] {
        fs::copy(source.join(name), independent.join(name)).unwrap();
    }
    p10::copy_public(
        &source.join("signed-public"),
        &independent.join("signed-public"),
        12,
    );
    let replay_root = root.join("replay");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&replay_root)
        .unwrap();
    let observed = Core::observe_s07_p12(&independent, &replay_root);
    assert!(observed.writers.is_empty());
    assert_eq!(observed.proof_count, 0);
    assert_eq!(ledger_facts(&observed), facts["F11"]);
    assert_eq!(
        observed.ledger.staking().unwrap().encode().unwrap(),
        fs::read(source.join("F11-staking.bin")).unwrap()
    );
    assert_eq!(observed.pages.state_hash(), observed.ledger.state_hash());
    let public = independent.join("signed-public");
    let helper = PathBuf::from(std::env::var("CEC_S07_OBSERVER").unwrap());
    let follow = observed
        .signed_replay()
        .verify_follow_on_until(
            observed.signed_genesis(),
            &helper,
            &public.join("engine-genesis.json"),
            &public.join("blocks"),
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    assert_eq!(follow.height, 12);
    if let Some(expected) = facts["H12_post_state_hash"].as_str() {
        assert_eq!(hex::encode(follow.state_hash), expected);
    }
    // H12's predecessor app hash is F11; its returned state is H12 post-state.
    let h12: Value =
        serde_json::from_slice(&fs::read(public.join("blocks/block-12.json")).unwrap()).unwrap();
    assert_eq!(
        h12["block"]["header"]["app_hash"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase(),
        facts["F11"]["state_hash"].as_str().unwrap()
    );
    let source_key: Id = hex::decode(facts["events"][0]["consensus"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let destination_key: Id = hex::decode(facts["events"][1]["consensus"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let address = |key: Id| hex::encode(&Sha256::digest(key)[..20]);
    let mut signatures = 0;
    let mut financial_signatures = 0;
    let mut financial_rows = Vec::new();
    for height in 1..=12 {
        let block: Value = serde_json::from_slice(
            &fs::read(public.join(format!("blocks/block-{height}.json"))).unwrap(),
        )
        .unwrap();
        let transactions = block["block"]["data"]["txs"].as_array();
        if let Some(transactions) = transactions {
            for tx in transactions {
                use cec_core::{
                    certificate::{Receipt, ReceiptProfile},
                    wire::Reader,
                };
                let bytes = cec_api::decode(tx.as_str().unwrap(), 1_048_576).unwrap();
                let mut framed = Reader::new(&bytes, 1_048_576).unwrap();
                let encoded = framed.bytes(1_048_576).unwrap();
                framed.finish().unwrap();
                let receipt = Receipt::decode_selected(
                    encoded,
                    &observed.ledger.context(),
                    &observed.ledger.cec_roster_at(height).unwrap(),
                    1_048_576,
                    ReceiptProfile::Nam,
                )
                .unwrap();
                let reserve = receipt.reserve.certificate().signature_count();
                let publish = receipt.publish.certificate().signature_count();
                financial_signatures += reserve + publish;
                financial_rows.push(json!({"height":height,"reserve_signatures":reserve,"publish_signatures":publish}));
            }
        }
        let rows = &block["block"]["evidence"]["evidence"];
        let evidence = if rows.is_null() {
            0
        } else {
            rows.as_array()
                .expect("native evidence array or null")
                .len()
        };
        assert_eq!(evidence, usize::from(height == 8 || height == 9));
        if height >= 10 {
            let rows = block["block"]["last_commit"]["signatures"]
                .as_array()
                .unwrap();
            assert_eq!(rows.len(), (14 - height) as usize);
            for (key, last) in [(source_key, 10), (destination_key, 11)] {
                let present = rows.iter().any(|row| {
                    row["validator_address"]
                        .as_str()
                        .is_some_and(|v| v.eq_ignore_ascii_case(&address(key)))
                });
                assert_eq!(present, height <= last);
            }
        }
        let commit: Value = serde_json::from_slice(
            &fs::read(public.join(format!("blocks/commit-{height}.json"))).unwrap(),
        )
        .unwrap();
        signatures += commit["signed_header"]["commit"]["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["block_id_flag"] == 2)
            .count();
    }
    assert_eq!(signatures, 43); // 9*4 + 3 + 2 + 2.
    let broken = root.join("missing-h6");
    p10::copy_public(&public, &broken, 12);
    fs::remove_file(broken.join("blocks/block-6.json")).unwrap();
    let initial = &observed.initial;
    let g = initial.descriptor().nam_genesis();
    let trust = InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: g.artifact_identity(),
            proof: g.context().proof,
            policy: g.context().policy,
        },
        descriptor: cec_ledger::descriptor_digest(initial.descriptor().bytes()),
    };
    let broken_genesis = ApplicationGenesis::load_s07_component(
        &helper,
        &broken.join("engine-genesis.json"),
        &broken.join("blocks"),
        observed.signed_genesis().engine_sha256(),
        initial.context().config,
        initial.descriptor().nam_artifacts(),
        &trust,
    )
    .unwrap();
    let refusal = VerifiedReplay::replay_until(
        &broken_genesis,
        &helper,
        &broken.join("engine-genesis.json"),
        &broken.join("blocks"),
        11,
        Instant::now() + Duration::from_secs(120),
    )
    .err()
    .expect("required canonical H6 block must refuse");
    let genesis: Value =
        serde_json::from_slice(&fs::read(public.join("engine-genesis.json")).unwrap()).unwrap();
    assert_eq!(
        genesis["consensus_params"]["evidence"]["max_age_num_blocks"],
        "100000"
    );
    assert_eq!(
        genesis["consensus_params"]["evidence"]["max_age_duration"],
        "172800000000000"
    );
    assert_eq!(
        genesis["consensus_params"]["evidence"]["max_bytes"],
        "1048576"
    );
    facts["native_evidence_params"] = genesis["consensus_params"]["evidence"].clone();
    assert_eq!(financial_signatures, 22); // two four-member and one three-member operation.
    facts["financial_reserve_publish_signatures"] = json!(financial_signatures);
    facts["financial_operation_signatures"] = json!(financial_rows);
    facts["native_precommit_signatures"] = json!(signatures);
    facts["authenticated_follow_on"] = json!(follow.height);
    facts["follow_on_post_state_hash"] = json!(hex::encode(follow.state_hash));
    facts["independent_full_and_paged_F11"] = json!("PASS");
    facts["missing_H6_refusal"] = json!(format!("{refusal:?}"));
    facts["public_tail_new_owner_proofs"] = json!(0);
    facts["public_tail_new_signatures"] = json!(0);
    facts["public_tail_new_writers"] = json!(0);
    fs::write(
        root.join("result.json"),
        serde_json::to_vec_pretty(&facts).unwrap(),
    )
    .unwrap();
    eprintln!(
        "S07_P12_RESULT root={} {}",
        root.display(),
        serde_json::to_string(&facts).unwrap()
    );
}
