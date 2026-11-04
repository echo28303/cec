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
        5 => ArtifactKind::RecoverVote,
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
        ArtifactKind::RecoverVote => Phase::Recover,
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
        12 => Some(ArtifactKind::RecoverVote),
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
        5 => Some(ArtifactKind::RecoverVote),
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
    cheap_payment_for(node, raw, 1)
}
/// Public header kinds choose a protocol path only; native verification still
/// authenticates the complete bytes before signing or ledger acceptance.
pub fn payment_kind(node: &Node, raw: &[u8]) -> Result<u8> {
    cheap_payment_for(node, raw, 1)?;
    Ok(1)
}
pub fn cheap_payment_for(node: &Node, raw: &[u8], kind: u8) -> Result<()> {
    node.require_network_admission()?;
    if node.descriptor.dpos_reward_only() {
        return Err(Code::FastPathDisabled);
    }
    if kind != 1 {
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
    if node.descriptor.mode() == cec_ledger::Mode::BftControl
        && matches!(frame.message_type, 1 | 3 | 5 | 11)
    {
        return Err(Code::FastPathDisabled);
    }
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
        1 | 3 | 11 => {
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
        Phase::Recover => 12,
        Phase::ConditionalPublish => 16,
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
    fn cached_vote_returns_recheck_authority_after_handoff() {
        let context = context();
        let tx = [5; 32];
        let key = identity::Keypair::generate_ed25519();
        for (selected, phase, selector, response_kind) in [
            (ArtifactKind::PublishVote, Phase::Publish, 3, 4),
            (ArtifactKind::RecoverVote, Phase::Recover, 5, 12),
        ] {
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
