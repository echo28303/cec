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
        5 => ArtifactKind::RecoverVote,
        _ => return Err(Code::Malformed),
    })
}
pub fn cheap_payment(node: &Node, raw: &[u8]) -> Result<()> {
    cheap_payment_for(node, raw, 1)
}
/// Public header kinds choose a protocol path only; native verification still
/// authenticates the complete bytes before signing or ledger acceptance.
pub fn payment_kind(node: &Node, raw: &[u8]) -> Result<u8> {
    if node.descriptor.is_pndr_public_candidate() {
        cheap_payment_for(node, raw, 1)?;
        return Ok(1);
    }
    let kind = *raw.get(114).ok_or(Code::Malformed)?;
    cheap_payment_for(node, raw, kind)?;
    Ok(kind)
}
pub fn cheap_payment_for(node: &Node, raw: &[u8], kind: u8) -> Result<()> {
    node.require_network_admission()?;
    if node.descriptor.is_pndr_public_candidate() {
        if kind != 1 {
            return Err(Code::FastPathDisabled);
        }
        if raw.len() > node.descriptor.limits().max_transaction_bytes {
            return Err(Code::Malformed);
        }
        node.writer
            .crypto()
            .selected_anchor_hint(
                raw,
                &node.genesis.ledger().payment_context(),
                &node.genesis.ledger().genesis_hash(),
                node.descriptor.payment_profile(),
            )
            .map_err(error::crypto)?;
        return Ok(());
    }
    cheap_payment_context(
        &node.context,
        node.descriptor.fee(),
        node.descriptor.recovery_enabled() || node.descriptor.recovery_v2_enabled(),
        raw,
        kind,
        node.descriptor.limits().max_transaction_bytes,
    )
}
fn cheap_payment_context(
    context: &cec_core::wire::Context,
    fee: u64,
    recovery_enabled: bool,
    raw: &[u8],
    kind: u8,
    max: usize,
) -> Result<()> {
    match kind {
        1 => {}
        2 if recovery_enabled => {}
        2 => return Err(Code::FastPathDisabled),
        _ => return Err(Code::Malformed),
    }
    let mut reader = Reader::new(raw, max).map_err(error::core)?;
    context
        .check_header_for(&mut reader, fee, kind)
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
    node.require_network_admission()?;
    let limits = node.descriptor.limits();
    let frame = Frame::decode(bytes, &node.context, limits.max_frame_bytes).map_err(error::core)?;
    if node.descriptor.mode() == cec_ledger::Mode::BftControl
        && matches!(frame.message_type, 1 | 3 | 5 | 11)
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
            match crate::publish_reference::resolve(&node, frame.body) {
                Ok(Some((payment, rc))) => return vote(&node, &payment, Some(rc)),
                Ok(None) => {}
                Err(code) => return Ok(crate::publish_reference::failure(code)),
            }
            let payment = r.bytes(limits.max_transaction_bytes).map_err(error::core)?;
            let rc = r
                .bytes(Certificate::max_size(node.descriptor.roster()).map_err(error::core)?)
                .map_err(error::core)?;
            r.finish().map_err(error::core)?;
            vote(&node, payment, Some(rc))
        }
        11 => {
            if !node.descriptor.recovery_enabled() {
                return Err(Code::FastPathDisabled);
            }
            node.require_ready()?;
            let payment = r.bytes(limits.max_transaction_bytes).map_err(error::core)?;
            r.finish().map_err(error::core)?;
            cheap_payment_for(&node, payment, 2)?;
            node.reservation_space()?;
            match node.writer.recover(payment).map_err(error::store)? {
                VoteOutcome::Vote(pending) => Ok((12, pending.vote.encode())),
                VoteOutcome::AlreadyCheckpointed => Err(Code::AlreadyCheckpointed),
                VoteOutcome::SafetyHalt => Err(Code::SafetyHalt),
            }
        }
        5 => {
            node.require_ready()?;
            let compact = crate::receipt_relay::receipt(frame.body)?;
            let receipt = compact.unwrap_or(frame.body);
            // Verification and durable storage complete before either ACK.
            crate::receipt_relay::retain_then_ack(receipt, compact.is_some(), |receipt| {
                node.writer.learn_receipt(receipt).map_err(error::store)
            })
        }
        6 => {
            let tx = r.fixed().map_err(error::core)?;
            let kind_byte = r.u8().map_err(error::core)?;
            r.finish().map_err(error::core)?;
            if kind_byte == crate::recovery::REPORT_ARTIFACT_KIND {
                crate::recovery::enabled(&node)?;
                let artifact = node.writer.recovery_report(tx).map_err(error::store)?;
                let encoded = crate::recovery::encode_report_artifact(&node, &artifact)?;
                return Ok((7, response_body(1, &encoded)?));
            }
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
        1 | 3 | 11 => {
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
            let receipt = crate::receipt_relay::receipt(frame.body)
                .ok()?
                .unwrap_or(frame.body);
            Receipt::decode_selected(
                receipt,
                &node.context,
                node.descriptor.roster(),
                limits.max_transaction_bytes,
                node.descriptor.receipt_profile(),
            )
            .ok()?
            .payment
        }
        _ => return None,
    };
    node.writer
        .crypto()
        .selected_anchor_hint(
            payment,
            &node.genesis.ledger().payment_context(),
            &node.genesis.ledger().genesis_hash(),
            node.descriptor.payment_profile(),
        )
        .ok()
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
        node.descriptor.roster(),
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
        Phase::Recover => 12,
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use cec_core::{
        certificate::{Roster, Vote},
        wire::Context,
    };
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
    fn recovery_header_requires_exact_kind_context_and_opt_in() {
        let context = context();
        let ordinary = context.header(1);
        let mut recovery = ordinary;
        recovery[114] = 2;
        assert_eq!(
            cheap_payment_context(&context, 1, true, &recovery, 2, 10000),
            Ok(())
        );
        assert_eq!(
            cheap_payment_context(&context, 1, true, &recovery, 1, 10000),
            Err(Code::Malformed)
        );
        assert_eq!(
            cheap_payment_context(&context, 1, true, &ordinary, 2, 10000),
            Err(Code::Malformed)
        );
        assert_eq!(
            cheap_payment_context(&context, 1, false, &recovery, 2, 10000),
            Err(Code::FastPathDisabled)
        );
        assert_eq!(
            cheap_payment_context(&context, 1, false, &ordinary, 1, 10000),
            Ok(())
        );
        let mut wrong = context;
        wrong.config[0] ^= 1;
        assert_eq!(
            cheap_payment_context(&wrong, 1, true, &recovery, 2, 10000),
            Err(Code::WrongNetwork)
        );
        assert_eq!(
            cheap_payment_context(&context, 2, true, &recovery, 2, 10000),
            Err(Code::InvalidFee)
        );
        assert_eq!(
            cheap_payment_context(&context, 1, true, &recovery[..114], 2, 10000),
            Err(Code::Malformed)
        );
        assert_eq!(
            cheap_payment_context(&context, 1, true, &recovery, 2, 114),
            Err(Code::Malformed)
        );
    }
    #[test]
    fn recovery_votes_reject_substitutions_and_require_unique_quorum() {
        let context = context();
        let tx = [5; 32];
        let keys = (0..4)
            .map(|_| identity::Keypair::generate_ed25519())
            .collect::<Vec<_>>();
        let roster = Roster::from_keys(
            &keys
                .iter()
                .map(|k| k.public().try_into_ed25519().unwrap().to_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut votes = Vec::new();
        for (signer, key) in keys.iter().take(3).enumerate() {
            let signed = vote(key, &context, tx, signer as u32, Phase::Recover);
            let raw = fixed::encode(&context, 12, [4; 16], &signed.encode(), 65536).unwrap();
            votes.push(
                parse_vote_context(
                    &context,
                    &roster,
                    65536,
                    &raw,
                    signer as u32,
                    Phase::Recover,
                    tx,
                )
                .unwrap(),
            );
            assert_eq!(
                parse_vote_context(
                    &context,
                    &roster,
                    65536,
                    &raw,
                    (signer + 1) as u32,
                    Phase::Recover,
                    tx
                ),
                Err(Code::InvalidCertificate)
            );
            assert_eq!(
                parse_vote_context(
                    &context,
                    &roster,
                    65536,
                    &raw,
                    signer as u32,
                    Phase::Recover,
                    [6; 32]
                ),
                Err(Code::InvalidCertificate)
            );
            assert_eq!(
                parse_vote_context(
                    &context,
                    &roster,
                    65536,
                    &raw,
                    signer as u32,
                    Phase::Publish,
                    tx
                ),
                Err(Code::Malformed)
            );
            let wrong_type = fixed::encode(&context, 4, [4; 16], &signed.encode(), 65536).unwrap();
            assert_eq!(
                parse_vote_context(
                    &context,
                    &roster,
                    65536,
                    &wrong_type,
                    signer as u32,
                    Phase::Recover,
                    tx
                ),
                Err(Code::Malformed)
            );
        }
        assert!(Certificate::collect(&context, &roster, Phase::Recover, tx, &votes[..2]).is_err());
        assert!(
            Certificate::collect(
                &context,
                &roster,
                Phase::Recover,
                tx,
                &[votes[0].clone(), votes[1].clone(), votes[1].clone()]
            )
            .is_err()
        );
        let certificate =
            Certificate::collect(&context, &roster, Phase::Recover, tx, &votes).unwrap();
        assert_eq!(certificate.phase(), Phase::Recover);
        let mut wrong = context;
        wrong.config[0] ^= 1;
        let signed = vote(&keys[0], &wrong, tx, 0, Phase::Recover);
        let raw = fixed::encode(&context, 12, [4; 16], &signed.encode(), 65536).unwrap();
        assert_eq!(
            parse_vote_context(&context, &roster, 65536, &raw, 0, Phase::Recover, tx),
            Err(Code::InvalidCertificate)
        );
        let ordinary_vote = vote(&keys[0], &context, tx, 0, Phase::Publish);
        let raw = fixed::encode(&context, 12, [4; 16], &ordinary_vote.encode(), 65536).unwrap();
        assert_eq!(
            parse_vote_context(&context, &roster, 65536, &raw, 0, Phase::Recover, tx),
            Err(Code::InvalidCertificate)
        );
        let guarded = fixed::encode(
            &context,
            10,
            [4; 16],
            &(Code::RecoveryGuarded as u16).to_le_bytes(),
            65536,
        )
        .unwrap();
        assert_eq!(
            parse_vote_context(&context, &roster, 65536, &guarded, 0, Phase::Recover, tx),
            Err(Code::RecoveryGuarded)
        );
    }
}
