//! Narrow owner control of the existing fixed-four guarded financial writer.
//! Staging conveys bytes only; the writer authenticates every installed fact.
use crate::{Node, collector, error};
use cec_api::{
    Code, Result,
    dpos_p5::{Action, Phase, RecordKind},
};
use cec_core::{
    Id,
    handover::{Completion, Manifest},
    wire,
};
use cec_store::VoteOutcome;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub(crate) const CHUNK_BYTES: usize = 64 * 1024;

pub(crate) fn preflight(max_body: usize) -> Result<()> {
    // Base64 expansion plus the finite strict upload envelope must fit the
    // existing HTTP admission bound; this never widens a global transport cap.
    if CHUNK_BYTES.div_ceil(3) * 4 + 1024 > max_body {
        return Err(Code::CapacityExhausted);
    }
    Ok(())
}

pub(crate) struct Staged {
    record: RecordKind,
    hash: Id,
    total: usize,
    bytes: Vec<u8>,
}
impl Staged {
    fn append(
        slot: &mut Option<Self>,
        record: RecordKind,
        hash: Id,
        total: usize,
        offset: usize,
        chunk: &[u8],
    ) -> Result<usize> {
        let maximum = match record {
            RecordKind::Manifest => cec_core::handover::MAX_MANIFEST_BYTES,
            RecordKind::Completion => cec_core::handover::MAX_COMPLETION_BYTES,
        };
        if total == 0
            || total > maximum
            || chunk.is_empty()
            || chunk.len() > CHUNK_BYTES
            || offset
                .checked_add(chunk.len())
                .is_none_or(|end| end > total)
        {
            return Err(Code::Malformed);
        }
        if offset == 0
            && slot.as_ref().is_none_or(|prior| {
                prior.hash != hash || prior.record != record || prior.total != total
            })
        {
            // One authenticated owner may replace a transfer. No retained
            // writer state is changed; partial bytes never become an install.
            *slot = Some(Self {
                record,
                hash,
                total,
                bytes: Vec::with_capacity(total),
            });
        }
        let staged = slot.as_mut().ok_or(Code::Malformed)?;
        if staged.hash != hash
            || staged.record != record
            || staged.total != total
            || offset > staged.bytes.len()
        {
            return Err(Code::Malformed);
        }
        if offset < staged.bytes.len() {
            if staged.bytes.get(offset..offset + chunk.len()) != Some(chunk) {
                return Err(Code::Malformed);
            }
        } else {
            staged.bytes.extend_from_slice(chunk);
        }
        if staged.bytes.len() == staged.total
            && Id::from(Sha256::digest(&staged.bytes)) != staged.hash
        {
            *slot = None;
            return Err(Code::Malformed);
        }
        Ok(slot.as_ref().ok_or(Code::Malformed)?.bytes.len())
    }
    fn complete(&self, record: RecordKind, hash: Id) -> Result<&[u8]> {
        if self.record != record || self.hash != hash || self.bytes.len() != self.total {
            return Err(Code::Malformed);
        }
        Ok(&self.bytes)
    }
}

pub(crate) async fn control(
    node: Arc<Node>,
    action: Action,
    authorization: Option<&str>,
) -> Result<Value> {
    control_for_profile(
        node,
        action,
        authorization,
        cec_core::pndr_s28_capacity::DposP5Local::identity(),
    )
    .await
}

/// Same nonfinancial H01 controls under the exact fresh S10 permit. This API
/// cannot vote, fabricate a receipt or assert readiness by caller declaration.
pub(crate) async fn control_nam_s10(
    node: Arc<Node>,
    action: cec_api::dpos_p6::Action,
    authorization: Option<&str>,
) -> Result<Value> {
    let profile = if node.descriptor.dpos_s06_local() {
        cec_core::pndr_s28_capacity::DposS06Local::identity()
    } else if node.descriptor.nam_s12_local() {
        cec_core::pndr_s28_capacity::NamS12Local::identity()
    } else {
        cec_core::pndr_s28_capacity::NamS10Local::identity()
    };
    control_for_profile(node, action.into(), authorization, profile).await
}

pub(crate) async fn control_p6(
    node: Arc<Node>,
    action: cec_api::dpos_p6::Action,
    authorization: Option<&str>,
) -> Result<Value> {
    control_for_profile(
        node,
        action.into(),
        authorization,
        cec_core::pndr_s28_capacity::DposP6Local::identity(),
    )
    .await
}

pub(crate) async fn control_p7(
    node: Arc<Node>,
    action: cec_api::dpos_p7::Action,
    authorization: Option<&str>,
) -> Result<Value> {
    control_for_profile(
        node,
        action.into(),
        authorization,
        cec_core::pndr_s28_capacity::DposP7Local::identity(),
    )
    .await
}

pub(crate) async fn control_p11(
    node: Arc<Node>,
    action: cec_api::dpos_p11::Action,
    authorization: Option<&str>,
) -> Result<Value> {
    control_for_profile(
        node,
        action.into(),
        authorization,
        cec_core::pndr_s28_capacity::DposP11Local::identity(),
    )
    .await
}

pub(crate) async fn control_p10(
    node: Arc<Node>,
    action: cec_api::dpos_p10::Action,
    authorization: Option<&str>,
) -> Result<Value> {
    control_for_profile(
        node,
        action.into(),
        authorization,
        cec_core::pndr_s28_capacity::DposP10Local::identity(),
    )
    .await
}

pub(crate) async fn control_p9(
    node: Arc<Node>,
    action: cec_api::dpos_p9::Action,
    authorization: Option<&str>,
) -> Result<Value> {
    control_for_profile(
        node,
        action.into(),
        authorization,
        cec_core::pndr_s28_capacity::DposP9Local::identity(),
    )
    .await
}

async fn control_for_profile(
    node: Arc<Node>,
    action: Action,
    authorization: Option<&str>,
    profile: Id,
) -> Result<Value> {
    node.require_network_admission()?;
    if !node.descriptor.dpos_native_financial()
        || node
            .descriptor
            .staking_config()
            .map(|config| config.local_profile)
            != Some(profile)
    {
        return Err(Code::WrongProfile);
    }
    if authorization != Some(node.metrics_authorization.as_str()) {
        return Err(Code::LocalAuthRequired);
    }
    // This allowlist reaches no swap, recovery, arbitrary signing or store setter.
    // Handover/history traffic deliberately does not call financial readiness.
    let install_action = matches!(&action, Action::Install { .. });
    match action {
        Action::Status {} => node.read(|node| {
            let status = node.writer.financial_handover_status().map_err(error::store)?;
            let tag = |tag: Option<cec_core::certificate::AuthorityTag>| tag.map(|tag| hex::encode(tag.encode()));
            Ok(json!({"consensus_ready":node.ready.load(std::sync::atomic::Ordering::Acquire),
                "financial_ready":status.ready,"effective_authority_hex":tag(status.effective),
                "financial_authority_hex":tag(status.financial),"sealed":status.sealed,
                "installed_root_hex":status.installed.map(hex::encode),"reserved_journal_bytes":status.reserved_journal_bytes,"max_journal_bytes":status.max_journal_bytes,
                "transport":{"chunk_bytes":CHUNK_BYTES,"staging_slots":1,
                    "max_report_bytes":cec_core::handover::MAX_REPORT_BYTES,
                    "max_manifest_bytes":cec_core::handover::MAX_MANIFEST_BYTES,
                    "max_completion_bytes":cec_core::handover::MAX_COMPLETION_BYTES}}))
        }).await,
        Action::CandidateStatus { tx_id_hex } => {
            let tx = cec_api::id(&tx_id_hex)?;
            node.read(move |node| {
                let s = node.writer.financial_candidate_status(tx).map_err(error::store)?;
                Ok(json!({"tx_id_hex":hex::encode(tx),"payment_known":s.payment_known,
                    "fact_known":s.fact_known,"restriction_count":s.restriction_count}))
            }).await
        }
        Action::Upload { record, sha256_hex, total_bytes, offset, chunk_b64 } => {
            let hash = cec_api::id(&sha256_hex)?;
            let chunk = cec_api::decode(&chunk_b64, CHUNK_BYTES)?;
            let received = Staged::append(&mut *node.p5_stage.lock().map_err(|_|Code::SafetyHalt)?, record, hash, total_bytes as usize, offset as usize, &chunk)?;
            Ok(json!({"received_bytes":received,"complete":received == total_bytes as usize}))
        }
        Action::Seal {} => {
            let writer = node.writer.clone();
            let report = node.blocking(move || {
                let transition = writer.handover_transition().map_err(error::store)?;
                writer.seal_financial(&transition).map_err(error::store)?.encode().map_err(error::core)
            }).await?;
            Ok(json!({"report_b64":cec_api::encode(&report)}))
        }
        Action::Install { sha256_hex } | Action::Release { sha256_hex } => {
            let install = install_action;
            let hash = cec_api::id(&sha256_hex)?;
            let raw = node.p5_stage.lock().map_err(|_|Code::SafetyHalt)?.as_ref().ok_or(Code::Malformed)?
                .complete(if install {RecordKind::Manifest} else {RecordKind::Completion}, hash)?.to_vec();
            let writer = node.writer.clone();
            node.blocking(move || {
                if install {
                    let manifest = Manifest::decode(&raw).map_err(error::core)?;
                    let ack = writer.install_financial(&manifest).map_err(error::store)?;
                    Ok(json!({"ack_b64":cec_api::encode(&ack.encode().map_err(error::core)?),"installed_root_hex":hex::encode(manifest.root().map_err(error::core)?)}))
                } else {
                    writer.release_financial(&Completion::decode(&raw).map_err(error::core)?).map_err(error::store)?;
                    Ok(json!({"released":true}))
                }
            }).await
        }
        Action::Vote { phase, payment_b64, reservation_b64, continuation } => {
            node.require_ready()?;
            let payment = cec_api::decode(&payment_b64,node.descriptor.limits().max_transaction_bytes)?;
            crate::peer::cheap_payment(&node,&payment)?;
            let rc = reservation_b64.map(|value| cec_api::decode(&value, node.descriptor.limits().max_frame_bytes)).transpose()?;
            if (phase == Phase::Publish) != rc.is_some() { return Err(Code::Malformed); }
            let worker = node.clone();
            let emission_node = node.clone();
            let response = node.blocking(move || {
                worker.require_ready()?;
                if phase == Phase::Reserve { worker.reservation_space()?; }
                let phase = if phase == Phase::Reserve { wire::Phase::Reserve } else { wire::Phase::Publish };
                let outcome = if continuation {
                    worker.writer.continue_financial(phase,&payment,rc.as_deref())
                } else if let Some(rc) = &rc { worker.writer.publish(&payment,rc) }
                else { worker.writer.reserve(&payment) }.map_err(error::store)?;
                match outcome {
                    VoteOutcome::Vote(pending) => {
                        worker.writer.validate_vote_emission(&pending).map_err(error::store)?;
                        Ok(json!({"vote_b64":cec_api::encode(&pending.vote.encode())}))
                    }
                    VoteOutcome::AlreadyCheckpointed => Err(Code::AlreadyCheckpointed),
                    VoteOutcome::SafetyHalt => Err(Code::SafetyHalt),
                }
            }).await?;
            let encoded = response["vote_b64"].as_str().ok_or(Code::SafetyHalt)?;
            let vote = cec_core::certificate::Vote::decode(&cec_api::decode(encoded, 512)?).map_err(error::core)?;
            emission_node.writer.validate_signed_vote_emission(&vote).map_err(error::store)?;
            Ok(response)
        }
        Action::LearnReceipt { receipt_b64 } => {
            let raw = cec_api::decode(&receipt_b64,node.descriptor.limits().max_frame_bytes)?;
            let tx = node.payment_id(node.decode_receipt(&raw)?.payment)?;
            collector::publish_receipt(node,tx,raw).await?;
            Ok(json!({"tx_id_hex":hex::encode(tx),"status":"SUBMITTED_UNKNOWN"}))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chunk_preflight_uses_the_existing_http_window() {
        let required = CHUNK_BYTES.div_ceil(3) * 4 + 1024;
        assert_eq!(preflight(required), Ok(()));
        assert_eq!(preflight(required - 1), Err(Code::CapacityExhausted));
    }
    #[test]
    fn bounded_staging_requires_exact_order_hash_length_and_type() {
        let raw = b"canonical manifest";
        let hash = Sha256::digest(raw).into();
        let mut slot = None;
        assert!(
            Staged::append(
                &mut slot,
                RecordKind::Manifest,
                hash,
                raw.len(),
                2,
                &raw[2..]
            )
            .is_err()
        );
        assert_eq!(
            Staged::append(
                &mut slot,
                RecordKind::Manifest,
                hash,
                raw.len(),
                0,
                &raw[..3]
            ),
            Ok(3)
        );
        assert!(
            slot.as_ref()
                .unwrap()
                .complete(RecordKind::Manifest, hash)
                .is_err()
        );
        assert!(
            Staged::append(&mut slot, RecordKind::Manifest, hash, raw.len(), 1, b"bad").is_err()
        );
        assert_eq!(
            Staged::append(
                &mut slot,
                RecordKind::Manifest,
                hash,
                raw.len(),
                0,
                &raw[..3]
            ),
            Ok(3)
        );
        assert_eq!(
            Staged::append(
                &mut slot,
                RecordKind::Manifest,
                hash,
                raw.len(),
                3,
                &raw[3..]
            ),
            Ok(raw.len())
        );
        assert_eq!(
            slot.as_ref()
                .unwrap()
                .complete(RecordKind::Manifest, hash)
                .unwrap(),
            raw
        );
        assert!(
            slot.as_ref()
                .unwrap()
                .complete(RecordKind::Completion, hash)
                .is_err()
        );
        assert!(
            Staged::append(&mut slot, RecordKind::Manifest, [1; 32], raw.len(), 0, raw).is_err()
        );
        assert!(slot.is_none());
        assert!(
            Staged::append(
                &mut slot,
                RecordKind::Manifest,
                hash,
                cec_core::handover::MAX_MANIFEST_BYTES + 1,
                0,
                raw
            )
            .is_err()
        );
    }
}
