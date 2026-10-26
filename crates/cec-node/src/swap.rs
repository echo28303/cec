//! Fixed-purpose public escrow control. Wallet exposure gates precede claim RPC.
use crate::{Node, error, recovery};
use cec_api::{Code, Result};
use cec_core::{Id, block_context::BlockContext, swap::Control};
use cec_ledger::{Ledger, SwapStatus};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

pub(crate) fn enabled(node: &Node) -> Result<()> {
    node.require_network_admission()?;
    if !node.descriptor.swaps_enabled() {
        return Err(Code::FastPathDisabled);
    }
    Ok(())
}

pub(crate) fn capabilities(node: &Node) -> Value {
    json!({"schema_version":"cec-swap-capabilities-v1",
        "enabled":node.descriptor.swaps_enabled(), "native_suite":"CEC-IRONWOOD-V3",
        "swap_version":1, "max_lock_bytes":cec_crypto::swap::SWAP_LOCK_BYTES,
        "fixed_fee_atomic":node.descriptor.fee().to_string(),
        "fee_policy_id_hex":node.descriptor.swap_fee_policy_id().map(hex::encode),
        "quorum":node.descriptor.roster().quorum(),
        "claim_before_expiry":true, "refund_at_or_after_expiry":true,
        "public_status_requires_independent_signed_replay":true})
}

// Admission uses the latest committed time. Consensus rechecks the actual
// proposal time, so a pending claim cannot occupy a terminal escrow outcome.
fn admission_context(ledger: &Ledger) -> Result<BlockContext> {
    let mut block = ledger.block_context();
    block.height = ledger.height().checked_add(1).ok_or(Code::Malformed)?;
    block
        .time
        .ok_or(Code::NotReady)?
        .validate()
        .map_err(error::core)?;
    Ok(block)
}

pub(crate) async fn status(node: Arc<Node>, id: Id) -> Result<Value> {
    enabled(&node)?;
    node.read(move |node| {
        let ledger = node.writer.snapshot().map_err(error::store)?;
        let record = ledger.swap_record(&id).ok_or(Code::NotFound)?;
        let status = match record.status {
            SwapStatus::Sealed => "SEALED",
            SwapStatus::Active => "ACTIVE",
            SwapStatus::OrdinarySelected => "ORDINARY_SELECTED",
            SwapStatus::Guarded => "GUARDED",
            SwapStatus::Claimed => "CLAIMED",
            SwapStatus::Refunded => "REFUNDED",
        };
        Ok(
            json!({"schema_version":"cec-swap-record-v1", "status":status,
            "seal_id_hex":hex::encode(record.seal_id), "lock_id_hex":hex::encode(record.lock_id),
            "lock_b64":cec_api::encode(&record.lock), "scope_hex":record.scope.iter().map(hex::encode).collect::<Vec<_>>(),
            "seal_height":record.first_height, "resolution_height":record.resolution_height,
            "first_commitment_position":record.first_position,
            "reserved_leaves":record.reserved_leaves(),
            "checkpoint_height":ledger.height(), "state_hash_hex":hex::encode(ledger.state_hash()),
            "consensus_time":ledger.block_context().time,
            "assurance":"LOCAL_COMMITTED_REPLAY_REQUIRES_INDEPENDENT_HISTORY_VERIFICATION"}),
        )
    })
    .await
}

pub(crate) async fn report(node: Arc<Node>, seal_id: Id) -> Result<Value> {
    enabled(&node)?;
    let artifact = node
        .clone()
        .blocking(move || node.writer.swap_report(seal_id).map_err(error::store))
        .await?;
    recovery::report_json(seal_id, &artifact)
}

async fn submit(node: Arc<Node>, control: Control) -> Result<Value> {
    let control_id = control.id().map_err(error::core)?;
    let entry = control.encode_entry().map_err(error::core)?;
    let checked = entry.clone();
    let worker = node.clone();
    node.collector_blocking(move || {
        let ledger = worker.writer.snapshot().map_err(error::store)?;
        ledger
            .validate_checkpoint_entry_with_context(
                &worker.writer.crypto(),
                admission_context(&ledger)?,
                &checked,
            )
            .map_err(error::ledger)?;
        Ok(())
    })
    .await?;
    node.engine.submit(&entry).await?;
    Ok(
        json!({"operation_id_hex":hex::encode(control_id), "status":"PENDING_UNKNOWN",
        "receipt_available":false}),
    )
}

pub(crate) async fn seal(node: Arc<Node>, lock_b64: String) -> Result<Value> {
    enabled(&node)?;
    node.require_ready()?;
    node.reservation_space()?;
    let lock = cec_api::decode(&lock_b64, cec_crypto::swap::SWAP_LOCK_BYTES)?;
    let control = Control::Seal { lock };
    let id = control.id().map_err(error::core)?;
    match status(node.clone(), id).await {
        Ok(existing) => return Ok(existing),
        Err(Code::NotFound) => {}
        Err(error) => return Err(error),
    }
    let mut result = submit(node, control).await?;
    result["seal_id_hex"] = json!(hex::encode(id));
    Ok(result)
}

pub(crate) async fn fund(node: Arc<Node>, seal_id: Id) -> Result<Value> {
    enabled(&node)?;
    node.require_ready()?;
    let current = status(node.clone(), seal_id).await?;
    if current["status"] != "SEALED" {
        return Ok(current);
    }
    let _permit = node
        .recovery_collectors
        .clone()
        .try_acquire_owned()
        .map_err(|_| Code::Busy)?;
    let (reports, candidates) = tokio::time::timeout(
        Duration::from_secs(30),
        recovery::collect(node.clone(), seal_id),
    )
    .await
    .map_err(|_| Code::Unavailable)??;
    let worker = node.clone();
    let control = node
        .collector_blocking(move || {
            let ledger = worker.writer.snapshot().map_err(error::store)?;
            ledger
                .build_swap_funding(
                    &worker.writer.crypto(),
                    admission_context(&ledger)?,
                    seal_id,
                    reports,
                    candidates,
                )
                .map_err(error::ledger)
        })
        .await?;
    submit(node, control).await
}

pub(crate) async fn release(node: Arc<Node>, lock_id: Id, secret: Option<Id>) -> Result<Value> {
    enabled(&node)?;
    node.require_ready()?;
    let current = status(node.clone(), lock_id).await?;
    let desired = if secret.is_some() {
        "CLAIMED"
    } else {
        "REFUNDED"
    };
    if current["status"] == desired {
        return Ok(current);
    }
    let control = match secret {
        Some(secret) => Control::Claim { lock_id, secret },
        None => Control::Refund { lock_id },
    };
    submit(node, control).await
}
