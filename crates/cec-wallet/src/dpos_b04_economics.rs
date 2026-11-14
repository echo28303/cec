//! Private B04 orchestration. Every operation is executed by the owning native
//! wallet driver; these helpers neither create proofs nor mutate ledger state.
//! Quantities and immutable clocks below come from the actual authenticated
//! result, never an independently constructed economic result or host maturity.
use cec_ledger::Ledger;
use cec_nam::{
    dpos::Class,
    note::{FieldBytes, NATIVE, Opening},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

type Id = [u8; 32];
pub(super) const PRINCIPAL_ATOMS: u64 = 1_000_000_000_000;
pub(super) const DEPOSIT_FEE: u64 = 7;

/// Twelve-second ordinary spacing and two explicitly SCRIPTED aging advances.
/// H21 clears the original move before a moved-descendant exit is requested;
/// H39 clears that exit before settlement. Each discontinuity requires a fresh
/// independently authenticated trust bootstrap, retaining existing fork floors.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Timeline {
    pub base_seconds: u64,
}
impl Timeline {
    pub fn ending_at(recent_h40_seconds: u64) -> Self {
        Self {
            base_seconds: recent_h40_seconds
                .checked_sub(2 * 604800 + 39 * 12)
                .unwrap(),
        }
    }
    pub fn seconds(self, height: u64) -> u64 {
        assert!((1..=128).contains(&height));
        let advances = u64::from(height >= 21) + u64::from(height >= 39);
        self.base_seconds
            .checked_add((height - 1) * 12 + advances * 604800)
            .unwrap()
    }
    pub fn description(self) -> Value {
        json!({"scope":"signed scripted component economic age; no elapsed-service claim",
            "ordinary_interval_ms":12000,"epoch_blocks":5,"base_seconds":self.base_seconds,
            "move_E":{"height":17,"seconds":self.seconds(17)},
            "move_clearance_advance":{"height":21,"seconds":self.seconds(21),"added_seconds":604800},
            "exit_E":{"height":27,"seconds":self.seconds(27)},
            "exit_clearance_advance":{"height":39,"seconds":self.seconds(39),"added_seconds":604800},
            "recent_tail":{"height":40,"seconds":self.seconds(40)}})
    }
}

/// Read only genuine public genesis openings. The owning wallet still performs
/// normal receive/audit, secret-knowledge proof, selection and atomic reservation.
/// In the operational partition the large owner allocation leaves 120T-40
/// ordinary atoms; the separate 1000-atom note alone is too small to guarantee
/// positive share conversion after the genuine early subsidies.
pub(super) fn liquid_funding(ledger: &Ledger, owner: FieldBytes) -> (u32, Opening) {
    let genesis = ledger.descriptor().nam_genesis();
    let selected = (0..genesis.commitments().len())
        .map(|position| (position as u32, genesis.opening(position).unwrap()))
        .filter(|(_, opening)| opening.asset == NATIVE && opening.owner == owner)
        .max_by_key(|(_, opening)| opening.amount)
        .expect("actual protected-owner native genesis liquidity");
    assert!(selected.1.amount >= PRINCIPAL_ATOMS + DEPOSIT_FEE);
    assert!(genesis.commitments()[selected.0 as usize] == selected.1.commitment().unwrap());
    selected
}

/// Implemented by dpos_b04_native around real NativeWallet runtime commands.
/// `operation` returns its ACTUAL normalized Prepare PlanSummary only after
/// genuine proving/protection/certification, signed inclusion, signed F+1 and
/// normal Confirm. It must not reconstruct outputs from these helper arguments.
/// `advance_authenticated(F)` authenticates F with real signed F+1; ledger() may
/// include that later empty header. `status` returns normal current owner status.
pub(super) trait PrefixDriver {
    fn advance_authenticated(&mut self, finalized_height: u64);
    fn operation(&mut self, command: Value, inclusion_height: u64) -> Value;
    fn ledger(&self) -> &Ledger;
    fn status(&mut self) -> Value;
}

/// Convenience for a caller with enough remaining budget. Finite invocations
/// should normally persist each stage and resume with the next stage function;
/// never call this again after an earlier original has already been prepared.
pub(super) fn run_prefix(
    driver: &mut impl PrefixDriver,
    source_pool: Id,
    destination_pool: Id,
    deposit_source: Id,
) -> ExitStage {
    let entry = funded_entry(driver, source_pool, destination_pool, deposit_source);
    let movement = moved_claim(driver, entry);
    exited_claim(driver, movement)
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct EntryStage {
    pub source_pool: Id,
    pub destination_pool: Id,
    pub deposit_source: Id,
    pub entry_result: Id,
    pub active_claim: String,
    pub active_units: u128,
    pub observations: Value,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct MoveStage {
    pub entry: EntryStage,
    pub request: Id,
    pub move_result: Id,
    pub moved_claim: String,
    pub moved_units: u128,
    pub maturity_seconds: u128,
    pub liability_deadline: u64,
    pub observations: Value,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ExitStage {
    pub movement: MoveStage,
    pub request: Id,
    pub exit_result: Id,
    pub exit_claim: String,
    pub maturity_seconds: u128,
    pub liability_deadline: u64,
    pub observations: Value,
}

fn id(value: &Value) -> Id {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn quantity(value: &Value) -> u128 {
    value.as_u64().map(u128::from).unwrap_or_else(|| {
        let text = value.as_str().unwrap();
        let number = text.parse::<u128>().unwrap();
        assert_eq!(number.to_string(), text);
        number
    })
}
fn selected_claim(status: &Value, prepared: &Value, class: Class, pool: Id) -> (String, u128) {
    assert_eq!(status["schema"], "cec-dpos-owner-status-v1");
    let outputs = prepared["outputs"].as_array().unwrap();
    let matches = status["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| {
            outputs.contains(&row["claim"])
                && row["class"] == class as u8
                && row["pool"] == hex::encode(pool)
                && row["locked"] == false
        })
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "one exact confirmed output of this original plan"
    );
    (
        matches[0]["claim"].as_str().unwrap().to_owned(),
        quantity(&matches[0]["units"]),
    )
}

/// Two proofs; stop at the protected/confirmed H9 durable boundary if desired.
pub(super) fn funded_entry(
    driver: &mut impl PrefixDriver,
    source_pool: Id,
    destination_pool: Id,
    deposit_source: Id,
) -> EntryStage {
    assert_ne!(source_pool, destination_pool);
    let prepared = driver.operation(
        json!({"op":"deposit","admission":{"policy":"no_expiration"},"fee":DEPOSIT_FEE,
        "pool":hex::encode(source_pool),"role":"delegation",
        "principal_atoms":PRINCIPAL_ATOMS,"source":hex::encode(deposit_source)}),
        3,
    );
    assert_eq!(prepared["fee"], DEPOSIT_FEE);
    assert!(!prepared["funding_inputs"].as_array().unwrap().is_empty());
    let (pending, _) = selected_claim(
        &driver.status(),
        &prepared,
        Class::PendingEntry,
        source_pool,
    );
    driver.advance_authenticated(7);
    let state = driver.ledger().staking().unwrap();
    assert_eq!(state.config().epoch_blocks(), 5);
    assert_eq!(state.config().unbonding_seconds, 604800);
    let result = state.entry_result(deposit_source).unwrap();
    assert_eq!((result.accepted_height, result.effective_height), (3, 7));
    let quote = result
        .quote
        .as_ref()
        .expect("actual positive funded entry, never NO_ENTRY");
    assert!(quote.units.get() > 1);
    assert_eq!(
        quote.cost.checked_add(quote.residual).unwrap().get(),
        PRINCIPAL_ATOMS * cec_nam::dpos::Q
    );
    let identity = result.identity().unwrap();
    let observations = json!({"deposit_plan":prepared["plan"],"funding_inputs":prepared["funding_inputs"],
        "principal_atoms":PRINCIPAL_ATOMS,"fee_atoms":DEPOSIT_FEE,"entry_result":hex::encode(identity),
        "accepted_height":result.accepted_height,"E":result.effective_height,
        "E_seconds":result.effective_seconds,"E_nanos":result.effective_nanos,
        "E_block":hex::encode(result.block),"issued_units":quote.units.get(),
        "cost_quanta":quote.cost.get(),"residual_quanta":quote.residual.get()});
    let realized = driver.operation(json!({"op":"realize_entry","admission":{"policy":"no_expiration"},"fee":0,"claim":pending}), 9);
    let (active_claim, active_units) =
        selected_claim(&driver.status(), &realized, Class::Active, source_pool);
    EntryStage {
        source_pool,
        destination_pool,
        deposit_source,
        entry_result: identity,
        active_claim,
        active_units,
        observations,
    }
}

/// Two proofs; records the immutable H lot BEFORE observing H+1 and E.
pub(super) fn moved_claim(driver: &mut impl PrefixDriver, entry: EntryStage) -> MoveStage {
    let units = entry.active_units / 2;
    assert!(units > 0);
    let prepared = driver.operation(json!({"op":"move","admission":{"policy":"no_expiration"},"fee":0,"claim":entry.active_claim,
        "units":crate::dpos_owner::lifetime_value(units),"destination":hex::encode(entry.destination_pool)}), 11);
    let request = id(&prepared["inputs"][0]);
    let (pending, _) = selected_claim(
        &driver.status(),
        &prepared,
        Class::MoveReserved,
        entry.source_pool,
    );
    driver.advance_authenticated(15);
    let state = driver.ledger().staking().unwrap();
    let lot = state.move_result(request).unwrap();
    assert_eq!((lot.settled_height, lot.effective_height), (15, 17));
    assert_eq!(lot.source.exposures[0].history, entry.entry_result);
    let quote = lot
        .quote
        .as_ref()
        .expect("actual emitted positive PR01-H conversion");
    assert!(quote.destination_units.get() > 0);
    assert_eq!(
        quote.cost.checked_add(quote.residual).unwrap(),
        quote.assets
    );
    let move_result = lot.identity().unwrap();
    let body = lot.body_identity().unwrap();
    let observations = json!({"move_plan":prepared["plan"],"request":hex::encode(request),
        "result":hex::encode(move_result),"immutable_body":hex::encode(body),"H":15,"H_plus_1":16,"E":17,
        "source_pool":hex::encode(entry.source_pool),"destination_pool":hex::encode(entry.destination_pool),
        "selected_units":crate::dpos_owner::lifetime_value(units),"assets_quanta":quote.assets.get(),
        "cost_quanta":quote.cost.get(),"residual_quanta":quote.residual.get(),
        "destination_units":quote.destination_units.get()});
    driver.advance_authenticated(16);
    let state = driver.ledger().staking().unwrap();
    assert_eq!(
        state.move_result(request).unwrap().body_identity().unwrap(),
        body
    );
    assert!(
        state
            .funding_record(16)
            .unwrap()
            .allocations
            .contains_key(&entry.source_pool)
    );
    driver.advance_authenticated(17);
    let state = driver.ledger().staking().unwrap();
    assert_eq!(
        state.move_result(request).unwrap().body_identity().unwrap(),
        body
    );
    let activation = state.move_activation(request).unwrap().unwrap();
    assert_eq!(activation.effective_height, 17);
    assert_eq!(
        activation.liability_deadline,
        activation.effective_seconds + state.config().evidence_seconds
    );
    assert_eq!(
        activation.maturity_seconds,
        u128::from(
            activation.effective_seconds + 604800 + u64::from(activation.effective_nanos > 0)
        )
    );
    let realized = driver.operation(
        json!({"op":"realize_move","admission":{"policy":"no_expiration"},"fee":0,"claim":pending}),
        19,
    );
    let (moved_claim, moved_units) = selected_claim(
        &driver.status(),
        &realized,
        Class::Active,
        entry.destination_pool,
    );
    let mut observations = observations;
    observations["E_seconds"] = json!(activation.effective_seconds);
    observations["E_nanos"] = json!(activation.effective_nanos);
    observations["E_block"] = json!(hex::encode(activation.block));
    observations["liability_deadline"] = json!(activation.liability_deadline);
    observations["maturity_seconds"] = json!(activation.maturity_seconds);
    MoveStage {
        entry,
        request,
        move_result,
        moved_claim,
        moved_units,
        maturity_seconds: activation.maturity_seconds,
        liability_deadline: activation.liability_deadline,
        observations,
    }
}

/// First SCRIPTED aging jump must be signed/authenticated before this call's
/// Request. Two proofs; payout remains unavailable until the second aging jump.
pub(super) fn exited_claim(driver: &mut impl PrefixDriver, movement: MoveStage) -> ExitStage {
    driver.advance_authenticated(21);
    let time = driver.ledger().block_context().time.unwrap();
    assert!(u128::try_from(time.seconds).unwrap() >= movement.maturity_seconds);
    assert!(u64::try_from(time.seconds).unwrap() > movement.liability_deadline);
    let prepared = driver.operation(
        json!({"op":"request","admission":{"policy":"no_expiration"},"fee":0,"claim":movement.moved_claim,
        "units":crate::dpos_owner::lifetime_value(movement.moved_units)}),
        23,
    );
    let request = id(&prepared["inputs"][0]);
    let (pending, _) = selected_claim(
        &driver.status(),
        &prepared,
        Class::Reserved,
        movement.entry.destination_pool,
    );
    driver.advance_authenticated(27);
    let state = driver.ledger().staking().unwrap();
    let result = state.result(request).unwrap();
    assert_eq!(result.effective_height, 27);
    assert_eq!(result.metadata.move_lineage, movement.move_result);
    assert_eq!(
        result.metadata.maturity_seconds,
        u128::from(result.effective_seconds + 604800 + u64::from(result.effective_nanos > 0))
    );
    let exit_result = result.identity().unwrap();
    let maturity_seconds = result.metadata.maturity_seconds;
    let liability_deadline = result.liability_deadline;
    let observations = json!({"exit_plan":prepared["plan"],"request":hex::encode(request),
        "result":hex::encode(exit_result),"move_lineage":hex::encode(result.metadata.move_lineage),
        "E":result.effective_height,"E_seconds":result.effective_seconds,"E_nanos":result.effective_nanos,
        "E_block":hex::encode(result.block),"liability_deadline":liability_deadline,
        "maturity_seconds":maturity_seconds,"assets_quanta":result.metadata.units.get()});
    let realized = driver.operation(
        json!({"op":"realize","admission":{"policy":"no_expiration"},"fee":0,"claim":pending}),
        29,
    );
    let (exit_claim, _) = selected_claim(
        &driver.status(),
        &realized,
        Class::Exit,
        movement.entry.destination_pool,
    );
    ExitStage {
        movement,
        request,
        exit_result,
        exit_claim,
        maturity_seconds,
        liability_deadline,
        observations,
    }
}

/// Call only after accepted Pause/Retire has become observed-effective, all-old
/// financial handover is COMPLETE, and source denial is about to begin.
pub(super) fn assert_inactive(ledger: &Ledger, pool: Id) {
    let state = ledger.staking().unwrap();
    assert!(
        state.candidate(pool).is_some_and(|p| p.paused || p.retired) || state.is_tombstoned(pool)
    );
    assert!(
        !state
            .authority_at(ledger.height())
            .unwrap()
            .iter()
            .any(|p| p.pool == pool)
    );
    assert!(
        !state
            .authority_at(ledger.height() + 1)
            .unwrap()
            .iter()
            .any(|p| p.pool == pool)
    );
}

/// Readback only: associate the normal recovered wallet's confirmed ordinary
/// note with the already verified and included Redeem. Never reconstruct its
/// opening from original source custody, and never create an import record here.
pub(super) fn accepted_payout(
    ledger: &Ledger,
    exit: &ExitStage,
    verified: &cec_nam::proof::VerifiedOperation,
    note: &crate::wallet_store::NamNoteData,
) -> Value {
    let statement = verified.dpos_claim().unwrap().statement();
    assert!(statement.action == cec_nam::dpos::Action::Redeem);
    assert_eq!(statement.inputs.len(), 1);
    assert!(statement.inputs[0].class == Class::Resolved);
    assert_eq!(statement.inputs[0].move_lineage, exit.movement.move_result);
    assert_eq!(statement.inputs[0].target_lineage, exit.request);
    assert_eq!(statement.inputs[0].maturity_seconds, exit.maturity_seconds);
    let inclusion = ledger.applied()[&verified.identity()];
    let opening = note.opening().unwrap();
    assert_eq!(opening.asset, NATIVE);
    assert_eq!(opening.amount, statement.payout_atoms);
    assert!(opening.amount > 0);
    assert!(Some(opening.commitment().unwrap()) == statement.payout_commitment);
    assert_eq!(note.origin, verified.identity());
    assert_eq!(note.output_index, 0);
    assert_eq!(note.commitment, opening.commitment().unwrap().bytes());
    assert_eq!(
        ledger.commitments()[note.position as usize],
        note.commitment
    );
    for nullifier in &statement.nullifiers {
        assert!(ledger.staking().unwrap().claim_spent(nullifier.bytes()));
    }
    let (atoms, carry) = statement.inputs[0].units.units().unwrap().atoms_and_carry();
    assert_eq!(atoms, statement.payout_atoms);
    assert_eq!(statement.outputs.len(), 1);
    assert!(statement.outputs[0].1.class == Class::Mature);
    assert_eq!(statement.outputs[0].1.units, carry);
    json!({"redeem_transaction":hex::encode(verified.identity()),"height":inclusion.0,
        "operation":inclusion.1,"payout_atoms":opening.amount,"carry_quanta":carry.get(),
        "payout_commitment":hex::encode(note.commitment),"payout_nullifier":hex::encode(note.nullifier),
        "position":note.position,"move_result":hex::encode(exit.movement.move_result),
        "exit_result":hex::encode(exit.exit_result),"exit_maturity_seconds":exit.maturity_seconds})
}

/// Require the exact ordinary debit and every native fee/change output to be
/// accepted. Use first for payout -> independent recipient, then again with
/// that recipient note as the required input for its onward payment. All notes
/// must come from the respective normal wallet's audited current intake.
pub(super) fn accepted_ordinary_spend(
    ledger: &Ledger,
    candidate: &cec_nam::operation::Candidate,
    required_input: &crate::wallet_store::NamNoteData,
    inputs: &[crate::wallet_store::NamNoteData],
    outputs: &[crate::wallet_store::NamNoteData],
) -> Value {
    assert!(matches!(
        candidate.body.kind,
        cec_nam::operation::Kind::Transfer
    ));
    let transaction = candidate.identity().unwrap();
    let inclusion = ledger.applied()[&transaction];
    assert!(
        inputs
            .iter()
            .any(|note| note.nullifier == required_input.nullifier
                && note.commitment == required_input.commitment
                && note.origin == required_input.origin)
    );
    let mut nullifiers = inputs.iter().map(|note| note.nullifier).collect::<Vec<_>>();
    nullifiers.sort();
    assert_eq!(
        nullifiers,
        candidate
            .body
            .nullifiers
            .iter()
            .map(|nf| nf.bytes())
            .collect::<Vec<_>>()
    );
    for note in inputs {
        assert_eq!(
            ledger.commitments()[note.position as usize],
            note.commitment
        );
        assert_eq!(ledger.spends().get(&note.nullifier), Some(&transaction));
    }
    assert_eq!(outputs.len(), candidate.body.outputs.len());
    for (index, (note, commitment)) in outputs.iter().zip(&candidate.body.outputs).enumerate() {
        assert_eq!(note.origin, transaction);
        assert_eq!(usize::from(note.output_index), index);
        assert_eq!(note.commitment, commitment.bytes());
        assert_eq!(
            ledger.commitments()[note.position as usize],
            note.commitment
        );
    }
    let total = |notes: &[crate::wallet_store::NamNoteData]| {
        notes.iter().fold(0u128, |sum, note| {
            let opening = note.opening().unwrap();
            assert_eq!(opening.asset, NATIVE);
            assert_eq!(note.commitment, opening.commitment().unwrap().bytes());
            sum.checked_add(u128::from(opening.amount)).unwrap()
        })
    };
    assert_eq!(
        total(inputs),
        total(outputs) + u128::from(candidate.body.fee)
    );
    json!({"transaction":hex::encode(transaction),"height":inclusion.0,"operation":inclusion.1,
        "required_input_origin":hex::encode(required_input.origin),
        "required_input_nullifier":hex::encode(required_input.nullifier),
        "all_inputs":inputs.iter().map(|note| hex::encode(note.nullifier)).collect::<Vec<_>>(),
        "outputs":outputs.iter().map(|note| hex::encode(note.commitment)).collect::<Vec<_>>(),
        "input_atoms":total(inputs),"output_atoms":total(outputs),"fee_atoms":candidate.body.fee})
}
