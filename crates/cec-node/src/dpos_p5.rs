//! Narrow owner control of guarded financial handovers.
//! Staging conveys bytes only; the writer authenticates every installed fact.
use crate::{Node, collector, error};
use cec_api::{
    Code, Result,
    dpos_p5::{Action, Phase, RecordKind},
};
use cec_core::{
    Id,
    handover::{Capacity, Completion, Manifest, Transition},
    wire,
};
use cec_store::VoteOutcome;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub(crate) const CHUNK_BYTES: usize = 64 * 1024;

fn swaps_s04_action_allowed(action: &Action) -> bool {
    matches!(
        action,
        Action::Status {}
            | Action::CandidateStatus { .. }
            | Action::Seal {}
            | Action::Upload { .. }
            | Action::Install { .. }
            | Action::Release { .. }
            | Action::Vote { .. }
    )
}

fn b06_handover_action_allowed(action: &Action) -> bool {
    matches!(
        action,
        Action::Status {}
            | Action::Transition {}
            | Action::SealTransition { .. }
            | Action::Upload { .. }
            | Action::Install { .. }
            | Action::Release { .. }
    )
}

/// Exact B06 owner maintenance of the existing guarded financial handover.
/// Uploaded DATA never grants authority; the original writer authenticates the
/// current native target, every report/dependency, target ACK and completion.
pub(crate) async fn control_b06(
    node: Arc<Node>,
    action: Action,
    authorization: Option<&str>,
) -> Result<Value> {
    node.require_network_admission()?;
    if !(node.descriptor.dpos_b06_local() || node.descriptor.dpos_b04_local())
        || !node.descriptor.dpos_native_financial()
        || !node.descriptor.dpos_authority_continuity()
        || node.descriptor.staking_config().map(|c| c.local_profile)
            != Some(cec_ledger::staking::authority_continuity_profile())
    {
        return Err(Code::WrongProfile);
    }
    if authorization != Some(node.metrics_authorization.as_str()) {
        return Err(Code::LocalAuthRequired);
    }
    if !b06_handover_action_allowed(&action) {
        return Err(Code::WrongProfile);
    }
    let selected = node.b06_financial.as_ref().ok_or(Code::WrongProfile)?;
    selected.check(&node.writer)?;
    let result = control_for_profile(
        node.clone(),
        action,
        authorization,
        cec_ledger::staking::authority_continuity_profile(),
    )
    .await?;
    // Async service work cannot export cached reports/ACKs as current after
    // expiry or a changed writer snapshot. Retained records remain untouched.
    selected.check(&node.writer)?;
    Ok(result)
}

/// Current-writer handover controls for the selected live operator services.
/// A live native commit owns target selection.
pub(crate) async fn control_b07(
    node: Arc<Node>,
    action: Action,
    authorization: Option<&str>,
) -> Result<Value> {
    let membership = node.descriptor.dpos_b10_live_membership_local();
    if !(node.descriptor.dpos_b08_local()
        || node.descriptor.dpos_b07_local()
        || node.descriptor.dpos_b10_retained_live_local())
        || !node.descriptor.dpos_authority_continuity()
        || !(b06_handover_action_allowed(&action)
            || membership
                && matches!(
                    &action,
                    Action::ExportEnrollment { .. } | Action::CandidateStatus { .. }
                ))
    {
        return Err(Code::WrongProfile);
    }
    let profile = if node.descriptor.dpos_b08_local() {
        cec_core::pndr_dpos_b08_binding::profile()
    } else if let Some(candidate) = node.descriptor.synthetic_candidate() {
        candidate.profile()
    } else if node.descriptor.dpos_b10_a8_live_local() {
        cec_core::pndr_dpos_b10_a8_binding::profile()
    } else if node.descriptor.dpos_b10_a7_live_local() {
        cec_core::pndr_dpos_b10_a7_binding::profile()
    } else {
        cec_ledger::staking::authority_continuity_profile()
    };
    control_for_profile(node, action, authorization, profile).await
}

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
        capacity: Capacity,
    ) -> Result<usize> {
        let maximum = match record {
            RecordKind::Manifest => capacity.max_manifest_bytes(),
            RecordKind::Completion => capacity.max_completion_bytes(),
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
    fn complete(&self, record: RecordKind, hash: Id, capacity: Capacity) -> Result<&[u8]> {
        let maximum = match record {
            RecordKind::Manifest => capacity.max_manifest_bytes(),
            RecordKind::Completion => capacity.max_completion_bytes(),
        };
        if self.record != record
            || self.hash != hash
            || self.bytes.len() != self.total
            || self.total > maximum
        {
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
    let profile = if node.descriptor.swaps_s08_local() {
        cec_core::pndr_s28_capacity::SwapsS08Local::identity()
    } else if node.descriptor.swaps_s18_local() {
        cec_core::pndr_s28_capacity::SwapsS18Local::identity()
    } else if node.descriptor.swaps_s09_local() {
        cec_core::pndr_s28_capacity::SwapsS09Local::identity()
    } else if node.descriptor.swaps_s07_local() {
        cec_core::pndr_s28_capacity::SwapsS07Local::identity()
    } else if node.descriptor.swaps_s06_local() {
        cec_core::pndr_s28_capacity::SwapsS06Local::identity()
    } else if node.descriptor.swaps_s05_local() {
        cec_core::pndr_s28_capacity::SwapsS05Local::identity()
    } else if node.descriptor.swaps_s04_local() {
        cec_core::pndr_s28_capacity::SwapsS04Local::identity()
    } else if node.descriptor.dpos_s06_local() {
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
    // S04 keeps the original fixed committee, but each epoch still changes its
    // authenticated financial authority. Complete the existing all-old/all-target
    // handover before new votes; callers cannot choose a transition or membership.
    if node.descriptor.swaps_local()
        && !(swaps_s04_action_allowed(&action)
            || node.descriptor.swaps_s18_local()
                && matches!(
                    &action,
                    Action::Transition {} | Action::SealTransition { .. }
                ))
    {
        return Err(Code::WrongProfile);
    }
    // The loaded descriptor has passed admission and the exact profile check.
    // Neither uploaded bytes nor the requested action can choose this bound.
    let continuity_service = node.descriptor.dpos_b07_local()
        || node.descriptor.dpos_b06_local()
        || node.descriptor.dpos_b04_local()
        || node.descriptor.dpos_b10_retained_live_local();
    let capacity = if node.descriptor.dpos_b08_local() {
        Capacity::DposB08Local
    } else if continuity_service {
        Capacity::DposB03Local
    } else if node.descriptor.dpos_s06_local() || node.descriptor.swaps_s18_local() {
        Capacity::DposS06Local
    } else {
        Capacity::Legacy
    };
    // This allowlist reaches no swap, recovery, arbitrary signing or store setter.
    // Handover/history traffic deliberately does not call financial readiness.
    if !matches!(&action, Action::Status {} | Action::CandidateStatus { .. }) {
        node.require_operational_clock()?;
    }
    let install_action = matches!(&action, Action::Install { .. });
    match action {
        Action::ExportEnrollment { floor_height } => {
            #[cfg(feature = "pndr-local-network-candidate")]
            if node.descriptor.dpos_b10_live_membership_local() {
                let worker = node.clone();
                return node.blocking(move || {
                    crate::live_a7::membership::export_enrollment(&worker, floor_height)
                }).await;
            }
            let _ = floor_height;
            Err(Code::WrongProfile)
        }
        Action::LearnReservation { payment_b64, reservation_b64 } => {
            if !node.descriptor.dpos_s06_local() { return Err(Code::WrongProfile); }
            let payment = cec_api::decode(&payment_b64, node.descriptor.limits().max_transaction_bytes)?;
            let rc = cec_api::decode(&reservation_b64, node.descriptor.limits().max_frame_bytes)?;
            let tx = node.payment_id(&payment)?;
            let writer = node.writer.clone();
            node.blocking(move || writer.learn_reservation(&payment, &rc).map_err(error::store)).await?;
            Ok(json!({"tx_id_hex":hex::encode(tx),"reservation_retained":true}))
        }
        Action::Status {} => node.read(move |node| {
            let status = node.writer.financial_handover_status().map_err(error::store)?;
            let extension = node.writer.operational_extension().map_err(error::store)?;
            let effect_lease = node.writer.operational_effect_clock().map_err(error::store)?.and_then(|clock| clock.effect_lease().map(|lease| json!({
                "clock_sha256_hex":hex::encode(clock.clock_sha256()),"selection_sha256_hex":hex::encode(clock.selection_digest()),
                "run_ordinal":lease.run_ordinal,"master_authorization_sha256":hex::encode(lease.master_authorization_sha256),
                "predecessor_clock_sha256":hex::encode(lease.predecessor_clock_sha256),"checkpoint_height":lease.checkpoint.height,
                "checkpoint_block_hash_hex":hex::encode(lease.checkpoint.block_hash),"checkpoint_state_hash_hex":hex::encode(lease.checkpoint.state_hash)})));
            let operational_extension = extension.as_ref().map(|extension| json!({
                "permit_digest_hex":hex::encode(extension.identity()),
                "max_handovers":extension.max_handovers(),
                "max_native_height":extension.max_native_height(),
                "monitor_max_height":extension.monitor_max_height(),"effect_lease":effect_lease}));
            let pending = node.writer.pending_financial_transition().map_err(error::store)?;
            let pending_transition_b64 = pending.as_ref().map(|t| t.encode_with_capacity(capacity).map(|raw| cec_api::encode(&raw))).transpose().map_err(error::core)?;
            let pending_transition_id_hex = pending.as_ref().map(|t| t.id_with_capacity(capacity).map(hex::encode)).transpose().map_err(error::core)?;
            let tag = |tag: Option<cec_core::certificate::AuthorityTag>| tag.map(|tag| hex::encode(tag.encode()));
            let consensus_ready = node.b06_financial.is_none() && if node.descriptor.dpos_b10_retained_live_local() {
                node.admission.service.consensus_ready()
            } else {
                node.ready.load(std::sync::atomic::Ordering::Acquire)
            };
            let mut report = json!({"consensus_ready":consensus_ready,
                "financial_ready":status.ready,"operational_extension":operational_extension,
                "effective_authority_hex":tag(status.effective),
                "financial_authority_hex":tag(status.financial),"sealed":status.sealed,
                "pending_transition_b64":pending_transition_b64,"pending_transition_id_hex":pending_transition_id_hex,
                "installed_root_hex":status.installed.map(hex::encode),"completed_handovers":status.completed_handovers,
                "remaining_handovers":status.remaining_handovers,"reserved_journal_bytes":status.reserved_journal_bytes,"max_journal_bytes":status.max_journal_bytes,
                "transport":{"chunk_bytes":CHUNK_BYTES,"staging_slots":1,
                    "max_report_bytes":capacity.max_report_bytes(),
                    "max_manifest_bytes":capacity.max_manifest_bytes(),
                    "max_completion_bytes":capacity.max_completion_bytes()}});
            if node.descriptor.dpos_synthetic_candidate() {
                report["active_financial_dependencies"] = json!(status.active_financial_dependencies);
                report["archived_financial_dependencies"] = json!(status.archived_financial_dependencies);
                report["retained_public_generation"] = json!(status.retained_public_generation);
                report["retained_private_generation"] = json!(status.retained_private_generation);
            }
            Ok(report)
        }).await,
        Action::CandidateStatus { tx_id_hex } => {
            let tx = cec_api::id(&tx_id_hex)?;
            node.read(move |node| {
                let s = node.writer.financial_candidate_status(tx).map_err(error::store)?;
                let mut report = json!({"tx_id_hex":hex::encode(tx),"payment_known":s.payment_known,
                    "fact_known":s.fact_known,"restriction_count":s.restriction_count});
                if let Some(evidence) = s.a8_evidence {
                    report["checked_height"] = json!(evidence.checked_height);
                    report["checked_state_hash_hex"] = json!(hex::encode(evidence.checked_state_hash));
                    report["historical_duty"] = json!(evidence.historical_duty);
                    if node.descriptor.dpos_synthetic_candidate() {
                        report["settled_archived"] = json!(evidence.settled_archived);
                    }
                }
                Ok(report)
            }).await
        }
        Action::Upload { record, sha256_hex, total_bytes, offset, chunk_b64 } => {
            let hash = cec_api::id(&sha256_hex)?;
            let chunk = cec_api::decode(&chunk_b64, CHUNK_BYTES)?;
            let received = Staged::append(&mut *node.p5_stage.lock().map_err(|_|Code::SafetyHalt)?, record, hash, total_bytes as usize, offset as usize, &chunk, capacity)?;
            Ok(json!({"received_bytes":received,"complete":received == total_bytes as usize}))
        }
        Action::Transition {} => {
            if !(node.descriptor.dpos_s06_local() || node.descriptor.swaps_s18_local() || node.descriptor.dpos_b08_local() || continuity_service) { return Err(Code::WrongProfile); }
            node.read(move |node| {
                let (transition, pending) = node.writer.selected_financial_transition().map_err(error::store)?;
                transition_view_with_capacity(&transition, pending, capacity)
            }).await
        }
        Action::SealTransition { transition_b64 } => {
            if !(node.descriptor.dpos_s06_local() || node.descriptor.swaps_s18_local() || node.descriptor.dpos_b08_local() || continuity_service) { return Err(Code::WrongProfile); }
            let maximum = if node.descriptor.dpos_b08_local() || continuity_service { capacity.max_transition_bytes() } else { 1024 };
            let transition = Transition::decode_with_capacity(&cec_api::decode(&transition_b64, maximum)?, capacity).map_err(error::core)?;
            let writer = node.writer.clone();
            let report = node.blocking(move || writer.seal_financial(&transition).map_err(error::store)?.encode_with_capacity(capacity).map_err(error::core)).await?;
            Ok(json!({"report_b64":cec_api::encode(&report)}))
        }
        Action::Seal {} => {
            if node.descriptor.dpos_s06_local() { return Err(Code::WrongProfile); }
            let writer = node.writer.clone();
            let report = node.blocking(move || {
                let transition = writer.handover_transition().map_err(error::store)?;
                writer.seal_financial(&transition).map_err(error::store)?.encode_with_capacity(capacity).map_err(error::core)
            }).await?;
            Ok(json!({"report_b64":cec_api::encode(&report)}))
        }
        Action::Install { sha256_hex } | Action::Release { sha256_hex } => {
            let install = install_action;
            let retained_live = node.descriptor.dpos_b10_retained_live_local();
            let hash = cec_api::id(&sha256_hex)?;
            let raw = node.p5_stage.lock().map_err(|_|Code::SafetyHalt)?.as_ref().ok_or(Code::Malformed)?
                .complete(if install {RecordKind::Manifest} else {RecordKind::Completion}, hash, capacity)?.to_vec();
            let writer = node.writer.clone();
            node.blocking(move || {
                if install {
                    let manifest = Manifest::decode_with_capacity(&raw, capacity).map_err(error::core)?;
                    let ack = writer.install_financial(&manifest).map_err(error::store)?;
                    Ok(json!({"ack_b64":cec_api::encode(&ack.encode_with_capacity(capacity).map_err(error::core)?),"installed_root_hex":hex::encode(manifest.root_with_capacity(capacity).map_err(error::core)?)}))
                } else {
                    let completion = Completion::decode_with_capacity(&raw, capacity).map_err(error::core)?;
                    if retained_live
                        && !completion.manifest.transition().map_err(error::core)?.target
                            .contains_signer(writer.signer_index().map_err(error::store)?)
                    {
                        // The owning writer verifies the exact completion and
                        // its private predecessor. An excluded operator has
                        // no target ACK to release.
                        writer.observe_financial_completion(&completion).map_err(error::store)?;
                        Ok(json!({"observed":true}))
                    } else {
                        writer.release_financial(&completion).map_err(error::store)?;
                        Ok(json!({"released":true}))
                    }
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
fn transition_view(transition: &Transition, pending: bool) -> Result<Value> {
    transition_view_with_capacity(transition, pending, Capacity::Legacy)
}
fn transition_view_with_capacity(
    transition: &Transition,
    pending: bool,
    capacity: Capacity,
) -> Result<Value> {
    let members = |snapshot: &cec_core::handover::Snapshot| {
        snapshot.members.iter().enumerate().map(|(signer, (key, power))| {
            json!({"signer":signer,"key_hex":hex::encode(key),"power":power})
        }).collect::<Vec<_>>()
    };
    Ok(json!({
        "transition_b64":cec_api::encode(&transition.encode_with_capacity(capacity).map_err(error::core)?),
        "transition_id_hex":hex::encode(transition.id_with_capacity(capacity).map_err(error::core)?),
        "old_authority_hex":hex::encode(transition.old.tag.encode()),
        "target_authority_hex":hex::encode(transition.target.tag.encode()),
        "old_members":members(&transition.old),"target_members":members(&transition.target),
        "old_signers":transition.old.active_signers().collect::<Vec<_>>(),
        "target_signers":transition.target.active_signers().collect::<Vec<_>>(),
        "pending":pending
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn b06_handover_dispatch_allows_only_existing_selected_cut_maintenance() {
        for raw in [
            r#"{"kind":"status"}"#,
            r#"{"kind":"transition"}"#,
            r#"{"kind":"seal_transition","transition_b64":"AA=="}"#,
            r#"{"kind":"upload","record":"manifest","sha256_hex":"00","total_bytes":1,"offset":0,"chunk_b64":"AA=="}"#,
            r#"{"kind":"upload","record":"completion","sha256_hex":"00","total_bytes":1,"offset":0,"chunk_b64":"AA=="}"#,
            r#"{"kind":"install","sha256_hex":"00"}"#,
            r#"{"kind":"release","sha256_hex":"00"}"#,
        ] {
            assert!(b06_handover_action_allowed(
                &serde_json::from_str(raw).unwrap()
            ));
        }
        for raw in [
            r#"{"kind":"seal"}"#,
            r#"{"kind":"candidate_status","tx_id_hex":"00"}"#,
            r#"{"kind":"vote","phase":"reserve","payment_b64":"AA==","reservation_b64":null,"continuation":false}"#,
            r#"{"kind":"learn_receipt","receipt_b64":"AA=="}"#,
            r#"{"kind":"learn_reservation","payment_b64":"AA==","reservation_b64":"AA=="}"#,
        ] {
            assert!(!b06_handover_action_allowed(
                &serde_json::from_str(raw).unwrap()
            ));
        }
        for raw in [
            r#"{"kind":"set_ready","ready":true}"#,
            r#"{"kind":"status","ready":true}"#,
        ] {
            assert!(serde_json::from_str::<Action>(raw).is_err());
        }
    }

    /// Public codec DATA only, not an authenticated report/ACK or handover PASS.
    #[test]
    fn b06_transition_and_ack_wire_use_selected_authority_continuity_capacity() {
        let keys = (1..=5)
            .map(|n| {
                libp2p::identity::Keypair::ed25519_from_bytes([n; 32])
                    .unwrap()
                    .public()
                    .try_into_ed25519()
                    .unwrap()
                    .to_bytes()
            })
            .collect::<Vec<_>>();
        let old = cec_core::certificate::Roster::from_weighted_keys(
            &keys[..4].iter().map(|k| (*k, 1)).collect::<Vec<_>>(),
            1,
            [7; 32],
        )
        .unwrap();
        let target = cec_core::certificate::Roster::from_weighted_keys(
            &keys
                .iter()
                .enumerate()
                .map(|(i, k)| (*k, if i == 0 { 0 } else { 1 }))
                .collect::<Vec<_>>(),
            6,
            [8; 32],
        )
        .unwrap();
        let transition = Transition::new_with_capacity(
            wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            &old,
            &target,
            [9; 32],
            Capacity::DposB03Local,
        )
        .unwrap();
        let view =
            transition_view_with_capacity(&transition, true, Capacity::DposB03Local).unwrap();
        let raw = cec_api::decode(
            view["transition_b64"].as_str().unwrap(),
            Capacity::DposB03Local.max_transition_bytes(),
        )
        .unwrap();
        assert_eq!(
            Transition::decode_with_capacity(&raw, Capacity::DposB03Local).unwrap(),
            transition
        );
        assert!(Transition::decode(&raw).is_err());
        assert_eq!(
            view["transition_id_hex"],
            hex::encode(transition.id_with_capacity(Capacity::DposB03Local).unwrap())
        );
        assert_eq!(view["old_signers"], json!([0, 1, 2, 3]));
        assert_eq!(view["target_signers"], json!([1, 2, 3, 4]));
        let ack = cec_core::handover::InstallAck {
            transition: transition.clone(),
            manifest_root: [10; 32],
            signer: 1,
            signature: [0; 64],
        };
        let raw = ack.encode_with_capacity(Capacity::DposB03Local).unwrap();
        assert_eq!(
            cec_core::handover::InstallAck::decode_with_capacity(&raw, Capacity::DposB03Local)
                .unwrap(),
            ack
        );
        assert!(cec_core::handover::InstallAck::decode(&raw).is_err());
    }

    #[test]
    fn swaps_s04_handover_actions_keep_the_fixed_committee() {
        // These are the exact existing fee_ready maintenance steps. Uploads
        // remain DATA; the guarded writer verifies every manifest/completion.
        for raw in [
            r#"{"kind":"status"}"#,
            r#"{"kind":"candidate_status","tx_id_hex":"00"}"#,
            r#"{"kind":"seal"}"#,
            r#"{"kind":"upload","record":"manifest","sha256_hex":"00","total_bytes":1,"offset":0,"chunk_b64":"AA=="}"#,
            r#"{"kind":"upload","record":"completion","sha256_hex":"00","total_bytes":1,"offset":0,"chunk_b64":"AA=="}"#,
            r#"{"kind":"install","sha256_hex":"00"}"#,
            r#"{"kind":"release","sha256_hex":"00"}"#,
            r#"{"kind":"vote","phase":"reserve","payment_b64":"AA==","reservation_b64":null,"continuation":false}"#,
        ] {
            assert!(swaps_s04_action_allowed(
                &serde_json::from_str(raw).unwrap()
            ));
        }
        for raw in [
            r#"{"kind":"transition"}"#,
            r#"{"kind":"seal_transition","transition_b64":"AA=="}"#,
            r#"{"kind":"learn_receipt","receipt_b64":"AA=="}"#,
            r#"{"kind":"learn_reservation","payment_b64":"AA==","reservation_b64":"AA=="}"#,
        ] {
            assert!(!swaps_s04_action_allowed(
                &serde_json::from_str(raw).unwrap()
            ));
        }
        for raw in [
            r#"{"kind":"set_members","members":[]}"#,
            r#"{"kind":"seal","transition_b64":"AA=="}"#,
            r#"{"kind":"status","ready":true}"#,
        ] {
            assert!(serde_json::from_str::<Action>(raw).is_err());
        }
    }
    #[test]
    fn fixed_transition_view_preserves_all_slots_and_exact_active_members() {
        let keys = (1..=4)
            .map(|n| {
                libp2p::identity::Keypair::ed25519_from_bytes([n; 32])
                    .unwrap()
                    .public()
                    .try_into_ed25519()
                    .unwrap()
                    .to_bytes()
            })
            .collect::<Vec<_>>();
        let old = cec_core::certificate::Roster::from_weighted_keys(
            &keys.iter().map(|key| (*key, 1)).collect::<Vec<_>>(),
            1,
            [7; 32],
        )
        .unwrap();
        let target = cec_core::certificate::Roster::from_weighted_keys(
            &keys
                .iter()
                .enumerate()
                .map(|(i, key)| (*key, if i == 1 { 0 } else { 1 }))
                .collect::<Vec<_>>(),
            2,
            [8; 32],
        )
        .unwrap();
        let transition = Transition::new(
            cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            &old,
            &target,
            [9; 32],
        )
        .unwrap();
        let view = transition_view(&transition, true).unwrap();
        assert_eq!(
            view,
            transition_view_with_capacity(&transition, true, Capacity::DposS06Local).unwrap()
        );
        assert_eq!(
            transition.encode().unwrap(),
            transition
                .encode_with_capacity(Capacity::DposS06Local)
                .unwrap()
        );
        assert_eq!(view["target_members"].as_array().unwrap().len(), 4);
        assert_eq!(view["target_signers"], json!([0, 2, 3]));
        assert_eq!(view["old_signers"], json!([0, 1, 2, 3]));
        assert_eq!(view["target_members"][1]["power"], 0);
        assert_eq!(view["target_members"][1]["key_hex"], hex::encode(keys[1]));
        assert_eq!(view["pending"], true);
        let raw = cec_api::decode(view["transition_b64"].as_str().unwrap(), 1024).unwrap();
        assert_eq!(Transition::decode(&raw).unwrap(), transition);
    }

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
                &raw[2..],
                Capacity::Legacy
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
                &raw[..3],
                Capacity::Legacy
            ),
            Ok(3)
        );
        assert!(
            slot.as_ref()
                .unwrap()
                .complete(RecordKind::Manifest, hash, Capacity::Legacy)
                .is_err()
        );
        assert!(
            Staged::append(
                &mut slot,
                RecordKind::Manifest,
                hash,
                raw.len(),
                1,
                b"bad",
                Capacity::Legacy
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
                &raw[..3],
                Capacity::Legacy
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
                &raw[3..],
                Capacity::Legacy
            ),
            Ok(raw.len())
        );
        assert_eq!(
            slot.as_ref()
                .unwrap()
                .complete(RecordKind::Manifest, hash, Capacity::Legacy)
                .unwrap(),
            raw
        );
        assert!(
            slot.as_ref()
                .unwrap()
                .complete(RecordKind::Completion, hash, Capacity::Legacy)
                .is_err()
        );
        assert!(
            Staged::append(
                &mut slot,
                RecordKind::Manifest,
                [1; 32],
                raw.len(),
                0,
                raw,
                Capacity::Legacy
            )
            .is_err()
        );
        assert!(slot.is_none());
        assert!(
            Staged::append(
                &mut slot,
                RecordKind::Manifest,
                hash,
                cec_core::handover::MAX_MANIFEST_BYTES + 1,
                0,
                raw,
                Capacity::Legacy
            )
            .is_err()
        );
    }
    #[test]
    fn s06_staging_uses_selected_capacity_and_refuses_legacy_reinterpretation() {
        for record in [RecordKind::Manifest, RecordKind::Completion] {
            let maximum = match record {
                RecordKind::Manifest => Capacity::DposS06Local.max_manifest_bytes(),
                RecordKind::Completion => Capacity::DposS06Local.max_completion_bytes(),
            };
            let legacy = match record {
                RecordKind::Manifest => Capacity::Legacy.max_manifest_bytes(),
                RecordKind::Completion => Capacity::Legacy.max_completion_bytes(),
            };
            assert!(maximum > legacy);
            let raw = vec![7u8; legacy + 1];
            let hash = Sha256::digest(&raw).into();
            let mut slot = None;
            assert_eq!(
                Staged::append(
                    &mut slot,
                    record,
                    hash,
                    raw.len(),
                    0,
                    &raw[..1],
                    Capacity::Legacy
                ),
                Err(Code::Malformed)
            );
            assert!(slot.is_none());
            let mut offset = 0;
            for chunk in raw.chunks(CHUNK_BYTES) {
                offset += chunk.len();
                assert_eq!(
                    Staged::append(
                        &mut slot,
                        record,
                        hash,
                        raw.len(),
                        offset - chunk.len(),
                        chunk,
                        Capacity::DposS06Local
                    ),
                    Ok(offset)
                );
            }
            let staged = slot.as_ref().unwrap();
            assert_eq!(
                staged
                    .complete(record, hash, Capacity::DposS06Local)
                    .unwrap(),
                raw.as_slice()
            );
            assert!(staged.complete(record, hash, Capacity::Legacy).is_err());
            assert_eq!(
                Staged::append(
                    &mut slot,
                    record,
                    hash,
                    maximum + 1,
                    0,
                    &raw[..1],
                    Capacity::DposS06Local
                ),
                Err(Code::Malformed)
            );
        }
    }
}
