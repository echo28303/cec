//! Bounded collector takeover: exact payment bytes, independently verified
//! votes/certificates, retained artifacts and finite jittered retransmission.
use crate::{Node, error, peer};
use cec_api::{Code, Result};
use cec_core::{
    Id,
    certificate::{Certificate, Receipt, Vote},
    wire::{Frame, Phase, Reader, put_bytes},
};
use cec_ledger::Mode;
use cec_network::fixed;
use cec_store::{ArtifactKind, VoteOutcome};
use futures::{StreamExt, stream::FuturesUnordered};
use libp2p::PeerId;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub fn request_id() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
    Ok(id)
}
async fn request(node: &Node, peer: PeerId, kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    let packet = fixed::encode(
        &node.context,
        kind,
        request_id()?,
        body,
        node.descriptor.limits().max_frame_bytes,
    )
    .map_err(error::network)?;
    node.network
        .request(peer, packet)
        .await
        .map_err(error::network)
}
async fn fetch(node: &Node, peer: PeerId, tx: Id, kind: u8) -> Result<Vec<u8>> {
    let mut body = tx.to_vec();
    body.push(kind);
    let bytes = request(node, peer, 6, &body).await?;
    let frame = Frame::decode(
        &bytes,
        &node.context,
        node.descriptor.limits().max_frame_bytes,
    )
    .map_err(error::core)?;
    if frame.message_type != 7 {
        return Err(Code::Malformed);
    }
    let mut r =
        Reader::new(frame.body, node.descriptor.limits().max_frame_bytes).map_err(error::core)?;
    if r.u16().map_err(error::core)? != 1 {
        return Err(Code::NotFound);
    }
    let found = r
        .bytes(node.descriptor.limits().max_frame_bytes)
        .map_err(error::core)?
        .to_vec();
    r.finish().map_err(error::core)?;
    Ok(found)
}
async fn retained(node: Arc<Node>, tx: Id, kind: u8) -> Option<Vec<u8>> {
    let local_kind = if kind == 2 {
        ArtifactKind::ReservationCertificate
    } else {
        ArtifactKind::Receipt
    };
    if let Ok(mut found) = node
        .read(move |node| {
            node.writer
                .artifacts(local_kind, tx, 1)
                .map_err(error::store)
        })
        .await
        && let Some(bytes) = found.pop()
    {
        return Some(bytes);
    }
    let mut jobs = FuturesUnordered::new();
    for member in node.descriptor.members() {
        let peer = member.transport_peer_id;
        if peer == node.own_peer {
            continue;
        }
        let node = node.clone();
        jobs.push(async move { fetch(&node, peer, tx, kind).await });
    }
    while let Some(result) = jobs.next().await {
        let Ok(raw) = result else {
            continue;
        };
        // Wrong artifacts never poison a cache or preclude a later valid variant.
        let valid = if kind == 2 {
            Certificate::decode(&raw, node.descriptor.roster())
                .and_then(|c| c.verify(&node.context, node.descriptor.roster()))
                .is_ok_and(|c| c.tx_id() == tx && c.phase() == Phase::Reserve)
        } else {
            Receipt::decode(
                &raw,
                &node.context,
                node.descriptor.roster(),
                node.descriptor.limits().max_transaction_bytes,
            )
            .is_ok_and(|r| cec_crypto::transaction_id(r.payment) == tx)
        };
        if valid {
            return Some(raw);
        }
    }
    None
}
async fn phase(
    node: Arc<Node>,
    payment: Arc<Vec<u8>>,
    rc: Option<Arc<Vec<u8>>>,
    phase: Phase,
) -> Result<Certificate> {
    let started = Instant::now();
    let tx = cec_crypto::transaction_id(&payment);
    let mut body = Vec::new();
    put_bytes(&mut body, &payment).map_err(error::core)?;
    if let Some(rc) = &rc {
        put_bytes(&mut body, rc).map_err(error::core)?;
    }
    let body = Arc::new(body);
    let mut jobs = FuturesUnordered::new();
    for (index, member) in node.descriptor.members().iter().enumerate() {
        let target = member.transport_peer_id;
        let node = node.clone();
        let body = body.clone();
        let payment = payment.clone();
        let rc = rc.clone();
        jobs.push(async move {
            if target == node.own_peer {
                let writer = node.writer.clone();
                let admission = node.clone();
                let outcome = node
                    .collector_blocking(move || {
                        admission.require_ready()?;
                        if rc.is_none() {
                            admission.reservation_space()?;
                        }
                        let result = match rc {
                            Some(rc) => writer.publish(&payment, &rc),
                            None => writer.reserve(&payment),
                        }
                        .map_err(error::store);
                        Ok(admission.anchor_result(&payment, result))
                    })
                    .await?;
                let outcome = node.finish_validation(outcome)?;
                match outcome {
                    VoteOutcome::Vote(pending) => {
                        if pending.vote.signer != index as u32
                            || pending.vote.phase != phase
                            || pending.vote.tx != tx
                        {
                            return Err(Code::SafetyHalt);
                        }
                        node.descriptor
                            .roster()
                            .verify_vote(&node.context, &pending.vote)
                            .map_err(error::core)?;
                        let writer = node.writer.clone();
                        let id = pending.id;
                        node.collector_blocking(move || {
                            writer.mark_delivered(id).map_err(error::store)
                        })
                        .await?;
                        Ok(pending.vote)
                    }
                    VoteOutcome::AlreadyCheckpointed => Err(Code::AlreadyCheckpointed),
                    VoteOutcome::SafetyHalt => Err(Code::SafetyHalt),
                }
            } else {
                let raw = request(
                    &node,
                    target,
                    if phase == Phase::Reserve { 1 } else { 3 },
                    &body,
                )
                .await?;
                peer::parse_vote(&node, &raw, index as u32, phase, tx)
            }
        });
    }
    let mut votes: Vec<Vote> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(result) = jobs.next().await {
        if let Ok(vote) = result
            && seen.insert(vote.signer)
        {
            votes.push(vote);
        }
        if votes.len() >= node.descriptor.roster().quorum() {
            node.metrics.phase(phase, started.elapsed());
            return Certificate::collect(
                &node.context,
                node.descriptor.roster(),
                phase,
                tx,
                &votes,
            )
            .map_err(error::core);
        }
    }
    Err(Code::Unavailable)
}
async fn publish_receipt(node: Arc<Node>, receipt: Vec<u8>) -> Result<()> {
    let writer = node.writer.clone();
    let retained = receipt.clone();
    let admission = node.clone();
    let checked = node
        .collector_blocking(move || {
            admission.require_ready()?;
            let result = writer.learn_receipt(&retained).map_err(error::store);
            let hint = if matches!(&result, Err(Code::UnknownAnchor)) {
                Receipt::decode(
                    &retained,
                    &admission.context,
                    admission.descriptor.roster(),
                    admission.descriptor.limits().max_transaction_bytes,
                )
                .ok()
                .and_then(|receipt| {
                    admission
                        .anchor_result(receipt.payment, Err::<(), _>(Code::UnknownAnchor))
                        .1
                })
            } else {
                None
            };
            Ok((result, hint))
        })
        .await?;
    node.finish_validation(checked)?;
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).map_err(error::core)?;
    let receipt = Arc::new(receipt);
    let mut jobs = FuturesUnordered::new();
    for member in node.descriptor.members() {
        if member.transport_peer_id == node.own_peer {
            continue;
        }
        let node = node.clone();
        let receipt = receipt.clone();
        let target = member.transport_peer_id;
        jobs.push(async move {
            for attempt in 0..3 {
                let result = match request(&node, target, 5, &receipt).await {
                    Ok(raw) => receipt_ack(&node, &raw, &receipt),
                    Err(code) => Err(code),
                };
                match result {
                    Err(Code::Busy | Code::NotReady | Code::Unavailable) if attempt < 2 => {
                        let mut jitter = [0];
                        getrandom::fill(&mut jitter).map_err(|_| Code::Unavailable)?;
                        tokio::time::sleep(Duration::from_millis(
                            100 * (1 << attempt) + u64::from(jitter[0]),
                        ))
                        .await;
                    }
                    _ => return result,
                }
            }
            Err(Code::Unavailable)
        });
    }
    // Receipt is already durably available regardless of relay or engine liveness.
    let _ = tokio::join!(node.engine.submit(&entry), async {
        while jobs.next().await.is_some() {}
    });
    Ok(())
}
fn receipt_ack(node: &Node, raw: &[u8], receipt: &[u8]) -> Result<()> {
    let frame = Frame::decode(raw, &node.context, node.descriptor.limits().max_frame_bytes)
        .map_err(error::core)?;
    let mut r =
        Reader::new(frame.body, node.descriptor.limits().max_frame_bytes).map_err(error::core)?;
    if frame.message_type == 10 {
        let code = Code::try_from(r.u16().map_err(error::core)?)?;
        r.finish().map_err(error::core)?;
        return Err(code);
    }
    if frame.message_type != 9
        || !matches!(
            r.u16().map_err(error::core)?,
            peer::FINAL | peer::CHECKPOINTED
        )
        || r.bytes(node.descriptor.limits().max_frame_bytes)
            .map_err(error::core)?
            != receipt
    {
        return Err(Code::Malformed);
    }
    r.finish().map_err(error::core)
}
async fn collect_inner(node: Arc<Node>, payment: Vec<u8>) -> Result<()> {
    let tx = cec_crypto::transaction_id(&payment);
    if node.descriptor.mode() == Mode::BftControl {
        let mut entry = Vec::new();
        put_bytes(&mut entry, &payment).map_err(error::core)?;
        return node.engine.submit(&entry).await;
    }
    if let Some(receipt) = retained(node.clone(), tx, 4).await {
        // Native proof validation is still mandatory even for a certified object.
        if publish_receipt(node.clone(), receipt).await.is_ok() {
            return Ok(());
        }
    }
    let payment = Arc::new(payment);
    let mut reservation = retained(node.clone(), tx, 2).await;
    for attempt in 0..3 {
        node.require_ready()?;
        if reservation.is_none()
            && let Ok(rc) = phase(node.clone(), payment.clone(), None, Phase::Reserve).await
        {
            reservation = Some(rc.encode().map_err(error::core)?);
        }
        if let Some(rc) = &reservation
            && let Ok(pc) = phase(
                node.clone(),
                payment.clone(),
                Some(Arc::new(rc.clone())),
                Phase::Publish,
            )
            .await
        {
            let rc = Certificate::decode(rc, node.descriptor.roster()).map_err(error::core)?;
            let receipt = Receipt::encode(&payment, &rc, &pc).map_err(error::core)?;
            publish_receipt(node.clone(), receipt).await?;
            return Ok(());
        }
        if attempt < 2 {
            let mut jitter = [0];
            getrandom::fill(&mut jitter).map_err(|_| Code::Unavailable)?;
            tokio::time::sleep(Duration::from_millis(
                100 * (1_u64 << attempt) + u64::from(jitter[0]),
            ))
            .await;
        }
    }
    Err(Code::Unavailable)
}
pub async fn collect(node: Arc<Node>, payment: Vec<u8>) -> Result<()> {
    let started = Instant::now();
    let result = collect_inner(node.clone(), payment).await;
    // All terminal paths, including readiness, admission and persistence
    // failures, receive exactly one outcome and one measured duration.
    node.metrics.collect(started.elapsed(), result.is_ok());
    result
}
