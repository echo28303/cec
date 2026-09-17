//! Exact document 05 request/response bodies and durable signer dispatch.
use crate::{Node, error};
use cec_api::{Code, Result};
use cec_core::{
    Id,
    certificate::{Certificate, Receipt},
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
pub fn cheap_payment(node: &Node, raw: &[u8]) -> Result<()> {
    let limits = node.descriptor.limits();
    let mut reader = Reader::new(raw, limits.max_transaction_bytes).map_err(error::core)?;
    node.context
        .check_header(&mut reader, node.descriptor.fee())
        .map_err(error::core)
}
fn vote(node: &Node, raw: &[u8], rc: Option<&[u8]>) -> Result<(u8, Vec<u8>)> {
    node.require_ready()?;
    cheap_payment(node, raw)?;
    if rc.is_none() {
        node.reservation_space()?;
    }
    let outcome = match rc {
        Some(rc) => node.writer.publish(raw, rc),
        None => node.writer.reserve(raw),
    }
    .map_err(error::store)?;
    match outcome {
        VoteOutcome::Vote(pending) => {
            // The outbox remains durable until a later exact retry/status read;
            // a queued transport response alone is not proof of remote receipt.
            Ok((if rc.is_some() { 4 } else { 2 }, pending.vote.encode()))
        }
        VoteOutcome::AlreadyCheckpointed => Err(Code::AlreadyCheckpointed),
        VoteOutcome::SafetyHalt => Err(Code::SafetyHalt),
    }
}
pub fn handle(node: Arc<Node>, bytes: &[u8]) -> Result<(u8, Vec<u8>)> {
    let limits = node.descriptor.limits();
    let frame = Frame::decode(bytes, &node.context, limits.max_frame_bytes).map_err(error::core)?;
    if node.descriptor.mode() == cec_ledger::Mode::BftControl
        && matches!(frame.message_type, 1 | 3 | 5)
    {
        return Err(Code::FastPathDisabled);
    }
    let mut r = Reader::new(frame.body, limits.max_frame_bytes).map_err(error::core)?;
    match frame.message_type {
        1 => {
            let payment = r.bytes(limits.max_transaction_bytes).map_err(error::core)?;
            r.finish().map_err(error::core)?;
            vote(&node, payment, None)
        }
        3 => {
            let payment = r.bytes(limits.max_transaction_bytes).map_err(error::core)?;
            let rc = r
                .bytes(Certificate::max_size(node.descriptor.roster()).map_err(error::core)?)
                .map_err(error::core)?;
            r.finish().map_err(error::core)?;
            vote(&node, payment, Some(rc))
        }
        5 => {
            node.require_ready()?;
            let receipt = frame.body;
            node.writer.learn_receipt(receipt).map_err(error::store)?;
            Ok((9, response_body(FINAL, receipt)?))
        }
        6 => {
            let tx = r.fixed().map_err(error::core)?;
            let kind = artifact_kind(r.u8().map_err(error::core)?)?;
            r.finish().map_err(error::core)?;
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
    let limits = node.descriptor.limits();
    let frame = Frame::decode(bytes, &node.context, limits.max_frame_bytes).ok()?;
    let mut reader = Reader::new(frame.body, limits.max_frame_bytes).ok()?;
    let payment = match frame.message_type {
        1 | 3 => {
            let payment = reader.bytes(limits.max_transaction_bytes).ok()?;
            if frame.message_type == 3 {
                reader
                    .bytes(Certificate::max_size(node.descriptor.roster()).ok()?)
                    .ok()?;
            }
            reader.finish().ok()?;
            payment
        }
        5 => {
            Receipt::decode(
                frame.body,
                &node.context,
                node.descriptor.roster(),
                limits.max_transaction_bytes,
            )
            .ok()?
            .payment
        }
        _ => return None,
    };
    cec_crypto::unverified_anchor_hint(payment, &node.genesis.ledger().payment_context())
        .ok()
        .map(|hint| hint.root())
}
pub fn parse_vote(
    node: &Node,
    bytes: &[u8],
    expected_signer: u32,
    phase: Phase,
    tx: Id,
) -> Result<cec_core::certificate::Vote> {
    let frame = Frame::decode(
        bytes,
        &node.context,
        node.descriptor.limits().max_frame_bytes,
    )
    .map_err(error::core)?;
    if frame.message_type == 10 {
        let mut r = Reader::new(frame.body, 2).map_err(error::core)?;
        let code = Code::try_from(r.u16().map_err(error::core)?)?;
        r.finish().map_err(error::core)?;
        return Err(code);
    }
    if frame.message_type != (if phase == Phase::Reserve { 2 } else { 4 }) {
        return Err(Code::Malformed);
    }
    let vote = cec_core::certificate::Vote::decode(frame.body).map_err(error::core)?;
    if vote.phase != phase || vote.tx != tx || vote.signer != expected_signer {
        return Err(Code::InvalidCertificate);
    }
    node.descriptor
        .roster()
        .verify_vote(&node.context, &vote)
        .map_err(error::core)?;
    Ok(vote)
}
