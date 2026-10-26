//! Bounded collector takeover: exact payment bytes, independently verified
//! votes/certificates, retained artifacts and finite jittered retransmission.
use crate::{
    Node, error,
    metrics::{Diagnostic, Origin, Outcome, Stage},
    peer, publish_reference, receipt_relay,
};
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

#[cfg(test)]
#[path = "a4_successor_peer_tests.rs"]
mod a4_successor_peer_tests;
#[cfg(test)]
#[path = "publish_reference_collector_tests.rs"]
mod publish_reference_collector_tests;

pub fn request_id() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
    Ok(id)
}
async fn request_observed(
    node: &Node,
    peer: PeerId,
    kind: u8,
    body: &[u8],
) -> std::result::Result<Vec<u8>, (Code, Origin)> {
    request_with_support_observed(node, peer, kind, body, false, None)
        .await
        .map(|response| response.bytes)
}
async fn request_with_support_observed(
    node: &Node,
    peer: PeerId,
    kind: u8,
    body: &[u8],
    require_reference: bool,
    _obligation_body: Option<&[u8]>,
) -> std::result::Result<fixed::AuthenticatedResponse, (Code, Origin)> {
    let packet = fixed::encode(
        &node.context,
        kind,
        request_id().map_err(|code| (code, Origin::Local))?,
        body,
        node.descriptor.limits().max_frame_bytes,
    )
    .map_err(|error| (error::network(error), Origin::Local))?;
    #[cfg(test)]
    if kind == 1 {
        crate::w08_gate::remote_reserve_call(node, body).map_err(|code| (code, Origin::Local))?;
    }
    #[cfg(test)]
    if kind == 3 {
        crate::w08_gate::remote_publish_call(node, peer, _obligation_body.unwrap_or(body))
            .map_err(|code| (code, Origin::Local))?;
    }
    node.network
        .request_with_requirement(peer, packet, require_reference)
        .await
        .map_err(|error| (error::network(error), Origin::Transport))
}
async fn request(node: &Node, peer: PeerId, kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    request_observed(node, peer, kind, body)
        .await
        .map_err(|(code, _)| code)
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
    let stage = if kind == 2 {
        Stage::RetainedReservation
    } else {
        Stage::RetainedReceipt
    };
    let local = node
        .read(move |node| {
            node.writer
                .artifacts(local_kind, tx, 1)
                .map_err(error::store)
        })
        .await;
    node.metrics.diagnostic(
        Diagnostic::new(Some(tx), stage, Origin::Local, Outcome::Started).result(&local),
    );
    if let Ok(mut found) = local
        && let Some(bytes) = found.pop()
    {
        node.metrics.diagnostic(Diagnostic::new(
            Some(tx),
            stage,
            Origin::Local,
            Outcome::Candidate,
        ));
        return Some(bytes);
    }
    let mut jobs = FuturesUnordered::new();
    for (index, member) in node.descriptor.members().iter().enumerate() {
        let peer = member.transport_peer_id;
        if peer == node.own_peer {
            continue;
        }
        let node = node.clone();
        jobs.push(async move { (index as u32, fetch(&node, peer, tx, kind).await) });
    }
    while let Some((index, result)) = jobs.next().await {
        let mut diagnostic =
            Diagnostic::new(Some(tx), stage, Origin::Remote, Outcome::Started).result(&result);
        diagnostic.peer_index = Some(index);
        let Ok(raw) = result else {
            node.metrics.diagnostic(diagnostic);
            continue;
        };
        // Wrong artifacts never poison a cache or preclude a later valid variant.
        let valid = if kind == 2 {
            Certificate::decode(&raw, node.descriptor.roster())
                .and_then(|c| c.verify(&node.context, node.descriptor.roster()))
                .is_ok_and(|c| c.tx_id() == tx && c.phase() == Phase::Reserve)
        } else {
            Receipt::decode_selected(
                &raw,
                &node.context,
                node.descriptor.roster(),
                node.descriptor.limits().max_transaction_bytes,
                node.descriptor.receipt_profile(),
            )
            .is_ok_and(|r| node.payment_id(r.payment) == Ok(tx))
        };
        diagnostic.outcome = if valid {
            Outcome::Success
        } else {
            Outcome::InvalidArtifact
        };
        node.metrics.diagnostic(diagnostic);
        if valid {
            return Some(raw);
        }
    }
    node.metrics.diagnostic(Diagnostic::new(
        Some(tx),
        stage,
        Origin::Collector,
        Outcome::Exhausted,
    ));
    None
}
async fn phase(
    node: Arc<Node>,
    payment: Arc<Vec<u8>>,
    rc: Option<Arc<Vec<u8>>>,
    phase: Phase,
    attempt: u8,
    preferences: Arc<publish_reference::Preferences>,
) -> Result<Certificate> {
    let started = Instant::now();
    let tx = node.payment_id(&payment)?;
    let stage = match phase {
        Phase::Reserve => Stage::Reserve,
        Phase::Publish => Stage::Publish,
        Phase::Recover => Stage::Recover,
    };
    peer::cheap_payment_for(&node, &payment, if phase == Phase::Recover { 2 } else { 1 })?;
    if (phase == Phase::Publish) != rc.is_some() {
        return Err(Code::Malformed);
    }
    let mut summary = Diagnostic::new(Some(tx), stage, Origin::Collector, Outcome::Started);
    summary.attempt = Some(attempt);
    summary.verified_votes = Some(0);
    summary.quorum = Some(node.descriptor.roster().quorum() as u32);
    node.metrics.diagnostic(summary);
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
        let preferences = preferences.clone();
        jobs.push(async move {
            let local = target == node.own_peer;
            let mut origin = if local {
                Origin::Local
            } else {
                Origin::Transport
            };
            let result = async {
                if local {
                    let writer = node.writer.clone();
                    let admission = node.clone();
                    let outcome = node
                        .collector_blocking(move || {
                            admission.require_ready()?;
                            if rc.is_none() {
                                admission.reservation_space()?;
                            }
                            let result = match phase {
                                Phase::Recover => writer.recover(&payment),
                                Phase::Publish => {
                                    let rc = rc.as_ref().ok_or(Code::Malformed)?;
                                    #[cfg(test)]
                                    crate::w08_gate::publish_call(
                                        &admission,
                                        &payment,
                                        rc,
                                        index as u32,
                                        true,
                                    )?;
                                    writer.publish(&payment, rc)
                                }
                                Phase::Reserve => {
                                    #[cfg(test)]
                                    crate::w08_gate::acquire_call(&admission, &payment)?;
                                    writer.reserve(&payment)
                                }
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
                    let reference = phase == Phase::Publish && preferences.prefers(target);
                    let reference_body = if reference {
                        Some(publish_reference::request(
                            tx,
                            &payment,
                            rc.as_ref().ok_or(Code::Malformed)?,
                        )?)
                    } else {
                        None
                    };
                    let response = request_with_support_observed(
                        &node,
                        target,
                        match phase {
                            Phase::Reserve => 1,
                            Phase::Publish => 3,
                            Phase::Recover => 11,
                        },
                        reference_body.as_deref().unwrap_or(&body),
                        reference,
                        Some(&body),
                    )
                    .await
                    .map_err(|(code, source)| {
                        origin = source;
                        // A current stream that negotiates only the legacy
                        // protocol is refused before writing reference bytes.
                        if reference
                            && source == Origin::Transport
                            && code == Code::FastPathDisabled
                        {
                            preferences.downgrade(target);
                        }
                        code
                    })?;
                    origin = Origin::Remote;
                    if reference
                        && let Some(failure) =
                            publish_reference::parse_failure(&node, &response.bytes)?
                    {
                        if failure.permits_full_next_round() {
                            preferences.downgrade(target);
                        }
                        return Err(failure.code());
                    }
                    let vote = peer::parse_vote(&node, &response.bytes, index as u32, phase, tx)?;
                    if phase == Phase::Reserve {
                        // The verified vote binds the complete submitted
                        // payment's selected transaction ID; support belongs
                        // to this authenticated Reserve response stream.
                        preferences.reserved(target, response.publish_reference_v1);
                    }
                    Ok(vote)
                }
            }
            .await;
            #[cfg(test)]
            let result = if phase == Phase::Publish {
                let observed = crate::w08_gate::publish_result(
                    &node,
                    &tx,
                    result.as_ref().map(|_| ()).map_err(|e| *e),
                    index as u32,
                    local,
                );
                match result {
                    Err(primary) => Err(primary),
                    Ok(vote) => observed.map(|_| vote),
                }
            } else {
                result
            };
            (index as u32, origin, result)
        });
    }
    let mut votes: Vec<Vote> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut guarded = false;
    while let Some((index, origin, result)) = jobs.next().await {
        guarded |= matches!(&result, Err(Code::RecoveryGuarded));
        let mut diagnostic = summary.result(&result);
        diagnostic.peer_index = Some(index);
        diagnostic.origin = origin;
        if let Ok(vote) = result
            && seen.insert(vote.signer)
        {
            votes.push(vote);
        }
        summary.verified_votes = Some(votes.len() as u32);
        diagnostic.verified_votes = summary.verified_votes;
        node.metrics.diagnostic(diagnostic);
        if votes.len() >= node.descriptor.roster().quorum() {
            node.metrics.phase(phase, started.elapsed());
            let result =
                Certificate::collect(&node.context, node.descriptor.roster(), phase, tx, &votes)
                    .map_err(error::core);
            node.metrics.diagnostic(summary.result(&result));
            #[cfg(test)]
            if crate::w08_gate::joins_phase_jobs(&node)
                || crate::low_disk_tests::readiness_handoff_tests::joins_phase_jobs(&node, tx)
            {
                // A quorum is genuine, but a dropped future is not a joined
                // acquisition. Only the selected measurement gate waits for
                // already-started ordinary jobs before releasing its slot.
                while let Some((peer_index, origin, remaining)) = jobs.next().await {
                    let mut observed = summary.result(&remaining);
                    observed.peer_index = Some(peer_index);
                    observed.origin = origin;
                    node.metrics.diagnostic(observed);
                }
            }
            return result;
        }
    }
    let code = if phase == Phase::Recover && guarded {
        Code::RecoveryGuarded
    } else {
        Code::Unavailable
    };
    summary.outcome = Outcome::Exhausted;
    summary.code = Some(code);
    node.metrics.diagnostic(summary);
    Err(code)
}
async fn publish_receipt(node: Arc<Node>, tx: Id, receipt: Vec<u8>) -> Result<()> {
    let mut retention = Diagnostic::new(
        Some(tx),
        Stage::ReceiptRetention,
        Origin::Local,
        Outcome::Started,
    );
    retention.receipt_bytes = Some(receipt.len());
    let writer = node.writer.clone();
    let retained = receipt.clone();
    let admission = node.clone();
    let checked = node
        .collector_blocking(move || {
            #[cfg(test)]
            crate::low_disk_tests::readiness_handoff_tests::before_retention(
                &admission, tx, &retained,
            );
            admission.require_ready()?;
            admission.metrics.bench_event(retention);
            let result = writer.learn_receipt(&retained).map_err(error::store);
            // The store has finished retaining this COMPLETE receipt. Capture
            // here before worker completion, anchor handling, relay or engine IO.
            admission.metrics.bench_event(retention.result(&result));
            let hint = if matches!(&result, Err(Code::UnknownAnchor)) {
                Receipt::decode_selected(
                    &retained,
                    &admission.context,
                    admission.descriptor.roster(),
                    admission.descriptor.limits().max_transaction_bytes,
                    admission.descriptor.receipt_profile(),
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
        .await;
    let checked = checked.and_then(|checked| node.finish_validation(checked));
    node.metrics.diagnostic(
        Diagnostic::new(
            Some(tx),
            Stage::ReceiptRetention,
            Origin::Local,
            Outcome::Started,
        )
        .result(&checked),
    );
    checked?;
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).map_err(error::core)?;
    let receipt = Arc::new(receipt);
    let mut jobs = FuturesUnordered::new();
    for (index, member) in node.descriptor.members().iter().enumerate() {
        if member.transport_peer_id == node.own_peer {
            continue;
        }
        let node = node.clone();
        let receipt = receipt.clone();
        let target = member.transport_peer_id;
        jobs.push(async move {
            receipt_relay::relay(
                &node.network,
                &node.context,
                node.descriptor.limits().max_frame_bytes,
                target,
                &receipt,
                |attempt, origin, result| {
                    let mut diagnostic =
                        Diagnostic::new(Some(tx), Stage::ReceiptRelay, origin, Outcome::Started)
                            .result(result);
                    diagnostic.attempt = Some(attempt);
                    diagnostic.peer_index = Some(index as u32);
                    node.metrics.diagnostic(diagnostic);
                },
            )
            .await
        });
    }
    // Receipt is already durably available regardless of relay or engine liveness.
    let _ = tokio::join!(
        async {
            node.metrics.bench_event(Diagnostic::new(
                Some(tx),
                Stage::EngineSubmit,
                Origin::Local,
                Outcome::Started,
            ));
            let result = node.engine.submit(&entry).await;
            node.metrics.diagnostic(
                Diagnostic::new(
                    Some(tx),
                    Stage::EngineSubmit,
                    Origin::Local,
                    Outcome::Started,
                )
                .result(&result),
            );
        },
        async { while jobs.next().await.is_some() {} }
    );
    Ok(())
}
#[cfg(test)]
pub(crate) async fn test_publish_receipt(node: Arc<Node>, tx: Id, receipt: Vec<u8>) -> Result<()> {
    publish_receipt(node, tx, receipt).await
}
async fn collect_inner(node: Arc<Node>, payment: Vec<u8>) -> Result<()> {
    let tx = node.payment_id(&payment)?;
    let recovery = peer::payment_kind(&node, &payment)? == 2;
    if node.descriptor.mode() == Mode::BftControl {
        let mut entry = Vec::new();
        put_bytes(&mut entry, &payment).map_err(error::core)?;
        node.metrics.bench_event(Diagnostic::new(
            Some(tx),
            Stage::EngineSubmit,
            Origin::Local,
            Outcome::Started,
        ));
        let result = node.engine.submit(&entry).await;
        node.metrics.diagnostic(
            Diagnostic::new(
                Some(tx),
                Stage::EngineSubmit,
                Origin::Local,
                Outcome::Started,
            )
            .result(&result),
        );
        return result;
    }
    let mut receipt = retained(node.clone(), tx, 4).await;
    let mut retained_candidate = receipt.is_some();
    #[cfg(test)]
    if retained_candidate {
        crate::w08_gate::reject_receipt_shortcut(&node, &tx)?;
    }
    let payment = Arc::new(payment);
    let preferences = Arc::new(publish_reference::Preferences::default());
    let mut reservation = if receipt.is_none() && !recovery {
        retained(node.clone(), tx, 2).await
    } else {
        None
    };
    #[cfg(test)]
    crate::low_disk_tests::readiness_handoff_tests::after_retained(&node, tx).await;
    // A pause consumes an existing round. It is never a readiness lease or
    // permission to change the packet, certificates, or durable signing state.
    let mut exhausted = Code::NotReady;
    for attempt in 0..3 {
        #[cfg(test)]
        crate::low_disk_tests::readiness_handoff_tests::before_round(&node, tx, attempt);
        let round: Result<bool> = async {
            node.require_ready()?;
            if retained_candidate {
                // Preserve the existing invalid-retained-candidate fallback.
                // Only NotReady keeps this exact candidate for a later round.
                match publish_receipt(node.clone(), tx, receipt.as_ref().unwrap().clone()).await {
                    Ok(()) => return Ok(true),
                    Err(Code::NotReady) => return Err(Code::NotReady),
                    Err(_) => {
                        receipt = None;
                        retained_candidate = false;
                        if !recovery {
                            reservation = retained(node.clone(), tx, 2).await;
                        }
                    }
                }
            }
            if receipt.is_none() && recovery {
                match phase(
                    node.clone(),
                    payment.clone(),
                    None,
                    Phase::Recover,
                    attempt,
                    preferences.clone(),
                )
                .await
                {
                    Ok(certificate) => {
                        receipt = Some(
                            Receipt::encode_recovery(&payment, &certificate)
                                .map_err(error::core)?,
                        );
                    }
                    Err(Code::RecoveryGuarded) => return Err(Code::RecoveryGuarded),
                    Err(_) => {}
                }
            } else if receipt.is_none() {
                if reservation.is_none()
                    && let Ok(rc) = phase(
                        node.clone(),
                        payment.clone(),
                        None,
                        Phase::Reserve,
                        attempt,
                        preferences.clone(),
                    )
                    .await
                {
                    reservation = Some(rc.encode().map_err(error::core)?);
                }
                if let Some(rc) = &reservation {
                    #[cfg(test)]
                    let selected_rc = crate::w08_gate::before_publish(&node, &payment, rc).await?;
                    #[cfg(test)]
                    let rc = &selected_rc;
                    let publication = phase(
                        node.clone(),
                        payment.clone(),
                        Some(Arc::new(rc.clone())),
                        Phase::Publish,
                        attempt,
                        preferences.clone(),
                    )
                    .await;
                    #[cfg(test)]
                    crate::w08_gate::phase_result(&node, &tx, &publication)?;
                    if let Ok(pc) = publication {
                        let rc = Certificate::decode(rc, node.descriptor.roster())
                            .map_err(error::core)?;
                        receipt = Some(
                            Receipt::encode_selected(
                                &payment,
                                &rc,
                                &pc,
                                node.descriptor.receipt_profile(),
                            )
                            .map_err(error::core)?,
                        );
                    }
                }
            }
            if let Some(receipt) = &receipt {
                publish_receipt(node.clone(), tx, receipt.clone()).await?;
                return Ok(true);
            }
            Ok(false)
        }
        .await;
        match round {
            Ok(true) => return Ok(()),
            Ok(false) => exhausted = Code::Unavailable,
            Err(Code::NotReady) => {}
            Err(code) => return Err(code),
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
    Err(exhausted)
}

pub async fn collect(node: Arc<Node>, payment: Vec<u8>) -> Result<()> {
    node.require_network_admission()?;
    let started = Instant::now();
    let tx = node.payment_id(&payment)?;
    let diagnostic = Diagnostic::new(
        Some(tx),
        Stage::Collector,
        Origin::Collector,
        Outcome::Started,
    );
    node.metrics.diagnostic(diagnostic);
    #[cfg(test)]
    let admitted = crate::w08_gate::before_collect(&node, &payment).await;
    #[cfg(test)]
    let result = match admitted {
        Err(primary) => Err(primary),
        Ok(()) => {
            let result = collect_inner(node.clone(), payment).await;
            let observed = crate::w08_gate::after_collect(&node, &tx, &result);
            match result {
                Err(primary) => Err(primary),
                Ok(()) => observed,
            }
        }
    };
    #[cfg(not(test))]
    let result = collect_inner(node.clone(), payment).await;
    node.metrics.diagnostic(diagnostic.result(&result));
    // All terminal paths, including readiness, admission and persistence
    // failures, receive exactly one outcome and one measured duration.
    node.metrics.collect(started.elapsed(), result.is_ok());
    result
}
