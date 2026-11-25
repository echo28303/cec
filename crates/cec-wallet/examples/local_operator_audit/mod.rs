use super::{
    ChainFiles, ChainSelection, CustodyBinding, Id, Result, StopOriginalId, StopOutcome, check, id,
    marker, open, read_json, read_private, stage,
};
use cec_abci::observer::VerifiedReplay;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    accepted_height: u64,
    pool: String,
    transaction: String,
}

/// Read-only evidence route for the isolated example. It opens public
/// history under the selected S01 profile and never opens a wallet.
fn verified_selection(root: &Path, selection_sha: Id) -> Result<ChainSelection> {
    let selection = stage(
        "audit private selection",
        read_private(&root.join("s12-operator.json"), 4096),
    )?;
    check(
        <Id>::from(Sha256::digest(&selection)) == selection_sha,
        "audit selection digest mismatch",
    )?;
    let selected: serde_json::Value = serde_json::from_slice(&selection)?;
    let gate: ChainSelection = read_json(&root.join("prepared.json"))?;
    check(
        selected["schema"] == "cec-s12-local-operator-selection-v1"
            && selected["authorization_sha256_hex"] == gate.permit_sha256,
        "audit selected operator and S01 permit mismatch",
    )?;
    Ok(gate)
}

pub(super) fn run(root: &Path, output: &Path, selection_sha: Id) -> Result<()> {
    let request: Request = read_json(&output.join("audit-public-request.json"))?;
    let gate = verified_selection(root, selection_sha)?;
    let files = ChainFiles::load(root, &gate)?;
    let pool = id(&request.pool)?;
    let transaction = id(&request.transaction)?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let replay = VerifiedReplay::replay_until(
        &files.genesis,
        &files.helper,
        &files.native_genesis,
        &files.history,
        request.accepted_height,
        deadline,
    )?;
    let successor = replay.verify_follow_on_until(
        &files.genesis,
        &files.helper,
        &files.native_genesis,
        &files.history,
        deadline,
    )?;
    let base = files.genesis.ledger();
    let ledger = replay.ledger();
    let origin = base
        .staking()
        .ok_or_else(|| io::Error::other("audit baseline registry"))?;
    let registry = ledger
        .staking()
        .ok_or_else(|| io::Error::other("audit effective registry"))?;
    let mut expected = origin
        .candidate(pool)
        .ok_or_else(|| io::Error::other("audit missing original pool"))?
        .clone();
    let prior_metadata = expected.metadata.clone();
    let receipt = registry
        .checked_control_receipt(transaction)?
        .ok_or_else(|| io::Error::other("audit missing checked control receipt"))?;
    let control = receipt.request()?;
    let cec_nam::dpos::admin::ControlAction::Metadata { metadata } = &control.action else {
        return Err(io::Error::other("audit expected Metadata control").into());
    };
    let (payment_height, payment_index) = ledger
        .applied_checked(&transaction)?
        .ok_or_else(|| io::Error::other("audit original missing from applied ledger"))?;
    let before_commission = origin.commission_terms_at(pool, base.height())?;
    let after_commission = registry.commission_terms_at(pool, ledger.height())?;
    check(
        control.pool == pool
            && control.sequence == expected.sequence + 1
            && receipt.accepted_height == request.accepted_height
            && ledger.height() == request.accepted_height
            && payment_height == request.accepted_height
            && registry.checked_control_receipts().count() == 1
            && before_commission == after_commission,
        "audit original application or commission mismatch",
    )?;
    expected.sequence = control.sequence;
    expected.metadata.clone_from(metadata);
    check(
        registry.candidate(pool) == Some(&expected)
            && origin.candidates().count() == registry.candidates().count()
            && origin
                .candidates()
                .filter(|(id, _)| **id != pool)
                .all(|(id, row)| Some(row) == registry.candidate(*id)),
        "audit Metadata did not exclusively update the original pool and sequence",
    )?;
    check(
        ledger.payment_count() == base.payment_count() + 1,
        "audit counted more than the single scoped administrative ledger operation",
    )?;
    check(
        ledger.spent_count() == base.spent_count()
            && ledger.tree_size() == base.tree_size()
            && ledger.root() == base.root(),
        "audit counted unexpected spent notes or commitments",
    )?;
    let holding = ledger
        .fee_holding_checked(&replay.native_tip())?
        .ok_or_else(|| io::Error::other("audit missing finalized fee holding"))?;
    check(
        holding.height == request.accepted_height
            && holding.block == replay.native_tip()
            && holding.amount == 0
            && ledger.collected_fees() == base.collected_fees(),
        "audit residual fee holding diverged from the zero-atom receipt",
    )?;
    marker(
        output,
        "audit-public-result.json",
        &json!({
            "schema": "cec-s12-gui-public-ledger-audit-v1",
            "engine_genesis_sha256": hex::encode(replay.engine_genesis_sha256()),
            "accepted_height": receipt.accepted_height,
            "accepted_operation": receipt.accepted_operation,
            "payment_index": payment_index,
            "block_hash": hex::encode(replay.native_tip()),
            "state_hash": hex::encode(ledger.state_hash()),
            "anchor_height": successor.height,
            "anchor_hash": hex::encode(successor.block_hash),
            "pool": hex::encode(pool),
            "transaction": request.transaction,
            "request_id": hex::encode(control.request_id),
            "candidate_sha256": hex::encode(Sha256::digest(&receipt.candidate)),
            "administrator": hex::encode(expected.origin.operator),
            "previous_metadata": prior_metadata,
            "metadata": metadata,
            "sequence": control.sequence,
            "commission_unchanged": true,
            "spent_before": base.spent_count(),
            "spent_after": ledger.spent_count(),
            "note_count_before": base.tree_size(),
            "note_count_after": ledger.tree_size(),
            "fee_atoms_before": base.collected_fees().to_string(),
            "fee_atoms_after": ledger.collected_fees().to_string(),
            "residual_fee_atoms": holding.amount.to_string(),
            "issued_atoms_before": base.issued().to_string(),
            "issued_atoms_after": ledger.issued().to_string(),
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginalRequest {
    first: String,
    last: String,
}

/// Independent cold original read after both desktop processes have joined.
/// It never selects a signer, submits anything, or uses the reviewer input.
pub(super) fn read_originals(root: &Path, output: &Path, selection_sha: Id) -> Result<()> {
    verified_selection(root, selection_sha)?;
    let name = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("audit selected root name"))?;
    let local = root
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other("audit exact local fixture root"))?;
    check(
        name.starts_with("s12-")
            && cec_core::dpos_s01_candidate::checked_run_root(root)
            && output == local.join("s12").join(name)
            && output.canonicalize()? == output
            && fs::symlink_metadata(output.join("custody/network-view-v1"))?.is_file(),
        "audit exact existing protected custody required",
    )?;
    let request: OriginalRequest = read_json(&output.join("audit-stop-originals-request.json"))?;
    let first = StopOriginalId::from_id(id(&request.first)?);
    let last = StopOriginalId::from_id(id(&request.last)?);
    check(first != last, "audit expected two distinct Stop originals")?;
    let binding: CustodyBinding = read_json(&output.join("fixture-custody.json"))?;
    let factor = Zeroizing::new(stage(
        "audit private fixture factor",
        read_private(&output.join("fixture-factor.bin"), 64),
    )?);
    let (mut wallet, session, network, route, other) = open(output, &binding, &factor)?;
    let read = |original| -> Result<_> {
        let actual = wallet
            .local_operator_stop_original(&session, &network, &route, original)?
            .ok_or_else(|| io::Error::other("audit original absent on cold open"))?;
        check(
            actual.installation == selection_sha && actual.original == original,
            "audit original outside selected installation or exact ID",
        )?;
        let StopOutcome::Stopped(receipt) = actual.outcome else {
            return Err(io::Error::other("audit retained Stop lacks completed outcome").into());
        };
        check(
            wallet
                .local_operator_stop_original(&session, &network, &other, original)
                .is_err(),
            "audit wrong-account Stop read unexpectedly passed",
        )?;
        Ok(json!({"original": hex::encode(original.id()), "cut": actual.cut, "receipt": receipt}))
    };
    let first_result = read(first)?;
    let last_result = read(last)?;
    wallet.lock()?;
    check(
        wallet
            .local_operator_stop_original(&session, &network, &route, last)
            .is_err(),
        "audit locked Stop read unexpectedly passed",
    )?;
    marker(
        output,
        "audit-stop-originals-result.json",
        &json!({"first": first_result, "last": last_result}),
    )
}
