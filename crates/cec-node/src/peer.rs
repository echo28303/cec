//! Exact document 05 request/response bodies and durable signer dispatch.
use crate::{Node, error};
use cec_api::{Code, Result};
use cec_core::{
    Id,
    certificate::Certificate,
    wire::{Frame, Phase, Reader, put_bytes},
};
use cec_store::{ArtifactKind, VoteOutcome};
use std::sync::Arc;

pub const UNKNOWN: u16 = 0;
pub const PENDING: u16 = 1;
pub const FINAL: u16 = 2;
pub const CHECKPOINTED: u16 = 3;

pub fn response_body(status: u16, artifact: &[u8]) -> Result<Vec<u8>> {
    let mut body = status.to_le_bytes().to_vec();
    put_bytes(&mut body, artifact).map_err(error::core)?;
    Ok(body)
}
pub fn status(node: &Node, tx: Id) -> Result<(u16, Vec<u8>)> {
    node.require_network_admission()?;
    if node
        .writer
        .artifact("checkpoint_tx", &tx)
        .map_err(error::store)?
        .is_some()
    {
        let receipt = node
            .writer
            .artifacts(ArtifactKind::Receipt, tx, 1)
            .map_err(error::store)?
            .pop()
            .unwrap_or_default();
        return Ok((CHECKPOINTED, receipt));
    }
    if let Some(receipt) = node
        .writer
        .artifacts(ArtifactKind::Receipt, tx, 1)
        .map_err(error::store)?
        .pop()
    {
        if cec_core::conditional::FeeGroup::is_group(&receipt) {
            return Ok((PENDING, Vec::new()));
        }
        return Ok((FINAL, receipt));
    }
    if !node
        .writer
        .artifacts(ArtifactKind::Payment, tx, 1)
        .map_err(error::store)?
        .is_empty()
    {
        return Ok((PENDING, Vec::new()));
    }
    Ok((UNKNOWN, Vec::new()))
}
pub fn artifact_kind(kind: u8) -> Result<ArtifactKind> {
    Ok(match kind {
        1 => ArtifactKind::Payment,
        2 => ArtifactKind::ReservationCertificate,
        3 => ArtifactKind::PublishVote,
        4 => ArtifactKind::Receipt,
        _ => return Err(Code::Malformed),
    })
}
/// Cached signature bytes need the same final authority check as a newly
/// signed response. Other artifacts remain available during financial pause.
pub(crate) fn validate_artifact_emission(
    kind: ArtifactKind,
    bytes: &[u8],
    validate: impl FnOnce(&cec_core::certificate::Vote) -> Result<()>,
) -> Result<()> {
    let phase = match kind {
        ArtifactKind::ReserveVote => Phase::Reserve,
        ArtifactKind::PublishVote => Phase::Publish,
        _ => return Ok(()),
    };
    let vote = cec_core::certificate::Vote::decode(bytes).map_err(error::core)?;
    if vote.phase != phase {
        return Err(Code::InvalidCertificate);
    }
    validate(&vote)
}

/// Run after the blocking handler returns, immediately before transport
/// dispatch. Fetch replies select their artifact through the original request;
/// a response-kind-only check would miss cached votes carried by kind 7.
pub(crate) fn validate_response_emission(
    context: &cec_core::wire::Context,
    max: usize,
    request: &[u8],
    kind: u8,
    body: &[u8],
    validate: impl FnOnce(&cec_core::certificate::Vote) -> Result<()>,
) -> Result<()> {
    let direct = match kind {
        2 => Some(ArtifactKind::ReserveVote),
        4 => Some(ArtifactKind::PublishVote),
        16 => {
            let vote = cec_core::certificate::Vote::decode(body).map_err(error::core)?;
            if vote.phase != Phase::ConditionalPublish {
                return Err(Code::InvalidCertificate);
            }
            return validate(&vote);
        }
        _ => None,
    };
    if let Some(selected) = direct {
        return validate_artifact_emission(selected, body, validate);
    }
    if kind != 7 {
        return Ok(());
    }
    let frame = Frame::decode(request, context, max).map_err(error::core)?;
    if frame.message_type != 6 {
        return Err(Code::Malformed);
    }
    let mut r = Reader::new(frame.body, max).map_err(error::core)?;
    let tx: Id = r.fixed().map_err(error::core)?;
    let selected = match r.u8().map_err(error::core)? {
        3 => Some(ArtifactKind::PublishVote),
        _ => None,
    };
    r.finish().map_err(error::core)?;
    let Some(selected) = selected else {
        return Ok(());
    };
    let mut r = Reader::new(body, max).map_err(error::core)?;
    let status = r.u16().map_err(error::core)?;
    let artifact = r.bytes(max).map_err(error::core)?;
    r.finish().map_err(error::core)?;
    match status {
        0 if artifact.is_empty() => Ok(()),
        1 => validate_artifact_emission(selected, artifact, |vote| {
            if vote.tx != tx {
                return Err(Code::InvalidCertificate);
            }
            validate(vote)
        }),
        _ => Err(Code::Malformed),
    }
}
pub fn cheap_payment(node: &Node, raw: &[u8]) -> Result<()> {
    node.require_network_admission()?;
    if node.admission.service.closing() {
        return Err(Code::NotReady);
    }
    if node.descriptor.dpos_reward_only() {
        return Err(Code::FastPathDisabled);
    }
    if raw.len() > node.descriptor.limits().max_transaction_bytes {
        return Err(Code::Malformed);
    }
    // The current descriptor selects canonical NAM ordinary transfers. Parsing
    // remains separate from proof verification and mutable eligibility.
    node.descriptor.payment_id(raw).map_err(error::ledger)?;
    Ok(())
}

fn vote(node: &Node, raw: &[u8], rc: Option<&[u8]>) -> Result<(u8, Vec<u8>)> {
    node.require_ready()?;
    cheap_payment(node, raw)?;
    if rc.is_none() {
        node.reservation_space()?;
    }
    let outcome = match rc {
        Some(rc)
            if node.descriptor.dpos_native_financial()
                && node.certificate_roster(rc)?.authority_tag()
                    != node.current_roster()?.authority_tag() =>
        {
            node.writer
                .continue_financial(cec_core::wire::Phase::Publish, raw, Some(rc))
        }
        Some(rc) => node.writer.publish(raw, rc),
        None => node.writer.reserve(raw),
    }
    .map_err(error::store)?;
    match outcome {
        VoteOutcome::Vote(pending) => {
            node.writer
                .validate_vote_emission(&pending)
                .map_err(error::store)?;
            node.current_roster()?
                .verify_vote(&node.context, &pending.vote)
                .map_err(error::core)?;
            // The outbox remains durable until a later exact retry/status read;
            // a queued transport response alone is not proof of remote receipt.
            Ok((if rc.is_some() { 4 } else { 2 }, pending.vote.encode()))
        }
        VoteOutcome::AlreadyCheckpointed => Err(Code::AlreadyCheckpointed),
        VoteOutcome::SafetyHalt => Err(Code::SafetyHalt),
    }
}
pub fn handle(node: Arc<Node>, bytes: &[u8]) -> Result<(u8, Vec<u8>)> {
    node.require_network_admission()?;
    if node.descriptor.dpos_reward_only() {
        return Err(Code::FastPathDisabled);
    }
    let limits = node.descriptor.limits();
    let frame = Frame::decode(bytes, &node.context, limits.max_frame_bytes).map_err(error::core)?;
    let mut r = Reader::new(frame.body, limits.max_frame_bytes).map_err(error::core)?;
    match frame.message_type {
        15 => crate::fee_market::peer_vote(&node, frame.body),
        1 => {
            let payment = r.bytes(limits.max_transaction_bytes).map_err(error::core)?;
            r.finish().map_err(error::core)?;
            vote(&node, payment, None)
        }
        3 => {
            match crate::publish_reference::resolve(&node, frame.body) {
                Ok(Some((payment, rc))) => return vote(&node, &payment, Some(rc)),
                Ok(None) => {}
                Err(code) => return Ok(crate::publish_reference::failure(code)),
            }
            let payment = r.bytes(limits.max_transaction_bytes).map_err(error::core)?;
            let rc = r
                .bytes(Certificate::max_size(&node.current_roster()?).map_err(error::core)?)
                .map_err(error::core)?;
            r.finish().map_err(error::core)?;
            vote(&node, payment, Some(rc))
        }
        5 => {
            node.require_network_admission()?;
            let compact = crate::receipt_relay::receipt(frame.body)?;
            let receipt = compact.unwrap_or(frame.body);
            // Verification and durable storage complete before either ACK.
            crate::receipt_relay::retain_then_ack(receipt, compact.is_some(), |receipt| {
                if cec_core::conditional::FeeGroup::is_group(receipt) {
                    node.writer.learn_fee_group(receipt).map_err(error::store)
                } else {
                    node.writer.learn_receipt(receipt).map_err(error::store)
                }
            })
        }
        6 => {
            let tx = r.fixed().map_err(error::core)?;
            let kind_byte = r.u8().map_err(error::core)?;
            r.finish().map_err(error::core)?;
            let kind = artifact_kind(kind_byte)?;
            let found = node
                .writer
                .artifacts(kind, tx, 1)
                .map_err(error::store)?
                .pop();
            Ok((
                7,
                response_body(u16::from(found.is_some()), &found.unwrap_or_default())?,
            ))
        }
        8 => {
            let tx = r.fixed().map_err(error::core)?;
            r.finish().map_err(error::core)?;
            let (s, e) = status(&node, tx)?;
            Ok((9, response_body(s, &e)?))
        }
        _ => Err(Code::Malformed),
    }
}
/// Reparse only a previously rejected, completely framed peer request on its
/// existing bounded worker. Receipt framing/certificates are checked before
/// extracting its payment. This hint never changes the original rejection.
pub fn unknown_anchor_hint(node: &Node, bytes: &[u8]) -> Option<Id> {
    node.require_network_admission().ok()?;
    if node.descriptor.dpos_reward_only() {
        return None;
    }
    let limits = node.descriptor.limits();
    let frame = Frame::decode(bytes, &node.context, limits.max_frame_bytes).ok()?;
    let mut reader = Reader::new(frame.body, limits.max_frame_bytes).ok()?;
    let resolved = if frame.message_type == 3 {
        crate::publish_reference::resolve(node, frame.body).ok()?
    } else {
        None
    };
    let payment = match frame.message_type {
        3 if resolved.is_some() => resolved.as_ref()?.0.as_slice(),
        1 | 3 => {
            let payment = reader.bytes(limits.max_transaction_bytes).ok()?;
            if frame.message_type == 3 {
                reader
                    .bytes(Certificate::max_size(&node.current_roster().ok()?).ok()?)
                    .ok()?;
            }
            reader.finish().ok()?;
            payment
        }
        5 => {
            let receipt = crate::receipt_relay::receipt(frame.body)
                .ok()?
                .unwrap_or(frame.body);
            node.decode_receipt(receipt).ok()?.payment
        }
        _ => return None,
    };
    // Reuse the descriptor's public ordinary-kind/context gate; a hint does
    // not need access to any internal verification constructor.
    node.descriptor.payment_id(payment).ok()?;
    let candidate = cec_nam::operation::Candidate::decode(payment).ok()?;
    if candidate.body.context != *node.descriptor.nam_context() || !candidate.body.needs_proof() {
        return None;
    }
    // Unauthenticated DATA from an already rejected request, never proof,
    // inclusion, eligibility or authority to retry financial signing.
    Some(candidate.body.root.bytes())
}
pub fn parse_vote(
    node: &Node,
    bytes: &[u8],
    expected_signer: u32,
    phase: Phase,
    tx: Id,
) -> Result<cec_core::certificate::Vote> {
    parse_vote_context(
        &node.context,
        &node.current_roster()?,
        node.descriptor.limits().max_frame_bytes,
        bytes,
        expected_signer,
        phase,
        tx,
    )
}
pub(crate) fn parse_vote_with_roster(
    node: &Node,
    roster: &cec_core::certificate::Roster,
    bytes: &[u8],
    expected_signer: u32,
    phase: Phase,
    tx: Id,
) -> Result<cec_core::certificate::Vote> {
    parse_vote_context(
        &node.context,
        roster,
        node.descriptor.limits().max_frame_bytes,
        bytes,
        expected_signer,
        phase,
        tx,
    )
}
fn parse_vote_context(
    context: &cec_core::wire::Context,
    roster: &cec_core::certificate::Roster,
    max: usize,
    bytes: &[u8],
    expected_signer: u32,
    phase: Phase,
    tx: Id,
) -> Result<cec_core::certificate::Vote> {
    let frame = Frame::decode(bytes, context, max).map_err(error::core)?;
    if frame.message_type == 10 {
        let mut r = Reader::new(frame.body, 2).map_err(error::core)?;
        let code = Code::try_from(r.u16().map_err(error::core)?)?;
        r.finish().map_err(error::core)?;
        return Err(code);
    }
    if frame.message_type != vote_response_kind(phase) {
        return Err(Code::Malformed);
    }
    let vote = cec_core::certificate::Vote::decode(frame.body).map_err(error::core)?;
    if vote.phase != phase || vote.tx != tx || vote.signer != expected_signer {
        return Err(Code::InvalidCertificate);
    }
    roster.verify_vote(context, &vote).map_err(error::core)?;
    Ok(vote)
}

fn vote_response_kind(phase: Phase) -> u8 {
    match phase {
        Phase::Reserve => 2,
        Phase::Publish => 4,
        Phase::ConditionalPublish => 16,
    }
}

#[cfg(test)]
mod emission_tests {
    use super::*;
    use cec_core::{certificate::Vote, wire::Context};
    use cec_network::fixed;
    use libp2p::identity;

    fn context() -> Context {
        Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        }
    }
    fn vote(key: &identity::Keypair, context: &Context, tx: Id, signer: u32, phase: Phase) -> Vote {
        Vote {
            phase,
            tx,
            signer,
            signature: key
                .sign(&context.statement(phase, tx))
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }
    #[test]
    fn cached_vote_returns_recheck_authority_after_handoff() {
        let context = context();
        let tx = [5; 32];
        let key = identity::Keypair::generate_ed25519();
        for (selected, phase, selector, response_kind) in
            [(ArtifactKind::PublishVote, Phase::Publish, 3, 4)]
        {
            let signed = vote(&key, &context, tx, 0, phase);
            let raw = signed.encode();
            // This is the HTTP cached-artifact dispatch after its read await.
            assert_eq!(
                validate_artifact_emission(selected, &raw, |returned| {
                    assert_eq!(returned, &signed);
                    Err(Code::SafetyHalt)
                }),
                Err(Code::SafetyHalt)
            );
            let mut request_body = tx.to_vec();
            request_body.push(selector);
            let request = fixed::encode(&context, 6, [4; 16], &request_body, 65536).unwrap();
            let body = response_body(1, &raw).unwrap();
            // Fetch response 7 must check the exact cached vote too.
            assert_eq!(
                validate_response_emission(&context, 65536, &request, 7, &body, |returned| {
                    assert_eq!(returned, &signed);
                    Err(Code::SafetyHalt)
                }),
                Err(Code::SafetyHalt)
            );
            assert_eq!(
                validate_response_emission(&context, 65536, &request, response_kind, &raw, |_| {
                    Err(Code::SafetyHalt)
                }),
                Err(Code::SafetyHalt)
            );
            assert!(
                validate_response_emission(
                    &context,
                    65536,
                    &request,
                    7,
                    &body[..body.len() - 1],
                    |_| Ok(())
                )
                .is_err()
            );
            let wrong_tx = vote(&key, &context, [9; 32], 0, phase).encode();
            assert_eq!(
                validate_response_emission(
                    &context,
                    65536,
                    &request,
                    7,
                    &response_body(1, &wrong_tx).unwrap(),
                    |_| panic!("wrong transaction reached emission")
                ),
                Err(Code::InvalidCertificate)
            );
            let wrong_phase = vote(&key, &context, tx, 0, Phase::Reserve).encode();
            assert_eq!(
                validate_artifact_emission(selected, &wrong_phase, |_| panic!(
                    "wrong phase reached emission"
                )),
                Err(Code::InvalidCertificate)
            );
            assert_eq!(
                validate_response_emission(
                    &context,
                    65536,
                    &request,
                    7,
                    &response_body(0, &[]).unwrap(),
                    |_| panic!("missing vote reached emission")
                ),
                Ok(())
            );
        }
        // A financial pause does not close historical data and receipt reads.
        for (selected, selector) in [
            (ArtifactKind::Payment, 1),
            (ArtifactKind::ReservationCertificate, 2),
            (ArtifactKind::Receipt, 4),
        ] {
            assert_eq!(
                validate_artifact_emission(selected, b"historical data", |_| panic!(
                    "history reached signing gate"
                )),
                Ok(())
            );
            let mut request_body = tx.to_vec();
            request_body.push(selector);
            let request = fixed::encode(&context, 6, [4; 16], &request_body, 65536).unwrap();
            assert_eq!(
                validate_response_emission(
                    &context,
                    65536,
                    &request,
                    7,
                    &response_body(1, b"historical data").unwrap(),
                    |_| panic!("history reached signing gate")
                ),
                Ok(())
            );
        }
        assert_eq!(
            validate_response_emission(&context, 65536, &[], 9, b"receipt status", |_| panic!(
                "status reached signing gate"
            )),
            Ok(())
        );
    }
}
