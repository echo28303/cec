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
use cec_network::fixed;
use cec_store::{ArtifactKind, ImportedReservation, VoteOutcome};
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
    let routes = crate::live_a7::membership::transport_routes(&node.descriptor).ok()?;
    for (index, peer) in routes {
        if peer == node.own_peer {
            continue;
        }
        let node = node.clone();
        jobs.push(async move { (index, fetch(&node, peer, tx, kind).await) });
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
            node.decode_certificate(&raw)
                .is_ok_and(|c| c.tx_id() == tx && c.phase() == Phase::Reserve)
        } else {
            node.decode_receipt(&raw)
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
pub(crate) async fn phase(
    node: Arc<Node>,
    payment: Arc<Vec<u8>>,
    rc: Option<Arc<Vec<u8>>>,
    phase: Phase,
    attempt: u8,
    preferences: Arc<publish_reference::Preferences>,
) -> Result<Certificate> {
    phase_in_authority(node, payment, rc, phase, attempt, preferences, None).await
}

async fn phase_in_authority(
    node: Arc<Node>,
    payment: Arc<Vec<u8>>,
    rc: Option<Arc<Vec<u8>>>,
    phase: Phase,
    attempt: u8,
    preferences: Arc<publish_reference::Preferences>,
    continuation: Option<ImportedReservation>,
) -> Result<Certificate> {
    let started = Instant::now();
    let tx = node.payment_id(&payment)?;
    let (roster, routes) = crate::live_a7::membership::current_routes(&node)?;
    if continuation.is_some_and(|selected| {
        phase != Phase::Publish || roster.authority_tag() != Some(selected.authority())
    }) {
        return Err(Code::NotReady);
    }
    let roster = Arc::new(roster);
    let stage = match phase {
        Phase::Reserve => Stage::Reserve,
        Phase::Publish => Stage::Publish,
        Phase::ConditionalPublish => return Err(Code::Malformed),
    };
    peer::cheap_payment(&node, &payment)?;
    if (phase == Phase::Publish) != rc.is_some() {
        return Err(Code::Malformed);
    }
    if phase == Phase::Reserve {
        ensure_reservation_admission(&node, &payment).await?;
    }
    let mut summary = Diagnostic::new(Some(tx), stage, Origin::Collector, Outcome::Started);
    summary.attempt = Some(attempt);
    summary.verified_votes = Some(0);
    // A diagnostic lower-bound count only: weighted acceptance is decided by
    // has_quorum over the authenticated signer identities below.
    summary.quorum = Some(roster.quorum() as u32);
    node.metrics.diagnostic(summary);
    let mut body = Vec::new();
    put_bytes(&mut body, &payment).map_err(error::core)?;
    if let Some(rc) = &rc {
        put_bytes(&mut body, rc).map_err(error::core)?;
    }
    let body = Arc::new(body);
    let mut jobs = FuturesUnordered::new();
    for (index, target) in routes {
        if roster.power(index) == 0 {
            continue;
        }
        let roster = roster.clone();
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
                                Phase::Publish => {
                                    let rc = rc.as_ref().ok_or(Code::Malformed)?;
                                    if let Some(selection) = continuation {
                                        writer.continue_reserved_publish(&payment, rc, selection)
                                    } else if admission.descriptor.dpos_native_financial()
                                        && admission.certificate_roster(rc)?.authority_tag()
                                            != admission.current_roster()?.authority_tag()
                                    {
                                        writer.continue_financial(
                                            Phase::Publish,
                                            &payment,
                                            Some(rc),
                                        )
                                    } else {
                                        writer.publish(&payment, rc)
                                    }
                                }
                                Phase::Reserve => writer.reserve(&payment),
                                Phase::ConditionalPublish => return Err(Code::Malformed),
                            }
                            .map_err(error::store);
                            Ok(admission.anchor_result(&payment, result))
                        })
                        .await?;
                    let outcome = node.finish_validation(outcome)?;
                    match outcome {
                        VoteOutcome::Vote(pending) => {
                            node.writer
                                .validate_vote_emission(&pending)
                                .map_err(error::store)?;
                            if pending.vote.signer != index
                                || pending.vote.phase != phase
                                || pending.vote.tx != tx
                            {
                                return Err(Code::SafetyHalt);
                            }
                            roster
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
                            Phase::ConditionalPublish => return Err(Code::Malformed),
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
                    let vote = peer::parse_vote_with_roster(
                        &node,
                        &roster,
                        &response.bytes,
                        index,
                        phase,
                        tx,
                    )?;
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
            (index, origin, result)
        });
    }
    let mut votes: Vec<Vote> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while let Some((index, origin, result)) = jobs.next().await {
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
        if roster.has_quorum(votes.iter().map(|vote| vote.signer)) {
            if node.current_roster()?.authority_tag() != roster.authority_tag() {
                return Err(Code::NotReady);
            }
            node.metrics.phase(phase, started.elapsed());
            let result = Certificate::collect(&node.context, &roster, phase, tx, &votes)
                .map_err(error::core);
            node.metrics.diagnostic(summary.result(&result));
            #[cfg(test)]
            if crate::low_disk_tests::readiness_handoff_tests::joins_phase_jobs(&node, tx) {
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
    let code = Code::Unavailable;
    summary.outcome = Outcome::Exhausted;
    summary.code = Some(code);
    node.metrics.diagnostic(summary);
    Err(code)
}

/// A finite candidate first needs its exact admission committed by consensus.
/// Broadcast acceptance is only a queue result; the ordinary exact-original
/// retry must observe the marker in the writer's authenticated committed state.
pub(crate) async fn ensure_reservation_admission(node: &Arc<Node>, payment: &[u8]) -> Result<()> {
    let candidate = cec_nam::operation::Candidate::decode(payment).map_err(|_| Code::Malformed)?;
    let cec_nam::operation::AdmissionPolicy::ThroughHeight(deadline) = candidate.body.admission
    else {
        return Ok(());
    };
    let entry = cec_ledger::admission::encode(payment).map_err(error::ledger)?;
    ensure_admission_entry(node, payment, entry, deadline).await
}
/// A contribution's own finite permission uses the same canonical native map,
/// but admission must authenticate its real target and full original Reserve.
/// Queue acceptance never creates a conditional duty or substitutes for Commit.
pub(crate) async fn ensure_conditional_admission(
    node: &Arc<Node>,
    target: &[u8],
    payment: &[u8],
    reserve: &[u8],
) -> Result<()> {
    crate::fee_market::require_acceleration(node)?;
    let candidate = cec_nam::operation::Candidate::decode(payment).map_err(|_| Code::Malformed)?;
    if !matches!(
        candidate.body.kind,
        cec_nam::operation::Kind::FeeContribution { .. }
    ) {
        return Err(Code::Malformed);
    }
    let cec_nam::operation::AdmissionPolicy::ThroughHeight(deadline) = candidate.body.admission
    else {
        return Ok(());
    };
    let entry = cec_ledger::admission::encode_conditional(payment, target, reserve)
        .map_err(error::ledger)?;
    ensure_admission_entry(node, payment, entry, deadline).await
}

/// Both finite envelope forms use the owning common evaluator before broadcast.
/// Proof work yields no financial duty; current permission, head and inclusive
/// next-height eligibility are checked again immediately before queueing.
async fn ensure_admission_entry(
    node: &Arc<Node>,
    payment: &[u8],
    entry: Vec<u8>,
    deadline: u64,
) -> Result<()> {
    let checked_entry = entry.clone();
    let retained = payment.to_vec();
    let local = node.clone();
    let source = node
        .collector_blocking(move || {
            local.require_ready()?;
            let snapshot = local.writer.snapshot().map_err(error::store)?;
            if snapshot
                .reservation_admitted(&retained)
                .map_err(error::ledger)?
            {
                return Ok(None);
            }
            // The common native checker owns the envelope's real proofs and
            // current eligibility, including contextual target/Reserve when present.
            // It returns DATA evidence only; neither Stage nor signing occurs here.
            snapshot
                .validate_checkpoint_entry(&local.writer.crypto(), &checked_entry)
                .map_err(error::ledger)?;
            Ok(Some(snapshot.state_hash()))
        })
        .await?;
    let Some(source) = source else {
        return Ok(());
    };
    // Proof work may yield to a native Commit. Recheck the current head cheaply:
    // a newly committed exact marker wins; expiry must not queue a stale offer.
    let retained = payment.to_vec();
    let admitted = node
        .read(move |node| {
            node.require_ready()?;
            let snapshot = node.writer.snapshot().map_err(error::store)?;
            if snapshot
                .reservation_admitted(&retained)
                .map_err(error::ledger)?
            {
                return Ok(true);
            }
            if snapshot.height() >= deadline {
                return Err(error::ledger(cec_ledger::LedgerError::AdmissionExpired));
            }
            if snapshot.state_hash() != source {
                return Err(Code::NotReady);
            }
            Ok(false)
        })
        .await?;
    if admitted {
        return Ok(());
    }
    node.require_ready()?;
    node.engine.submit(&entry).await?;
    Err(Code::NotReady)
}

pub(crate) async fn publish_receipt(node: Arc<Node>, tx: Id, receipt: Vec<u8>) -> Result<()> {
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
            admission.require_consensus_ready()?;
            admission.metrics.bench_event(retention);
            let result = writer.learn_receipt(&retained).map_err(error::store);
            // The store has finished retaining this COMPLETE receipt. Capture
            // here before worker completion, anchor handling, relay or engine IO.
            admission.metrics.bench_event(retention.result(&result));
            let hint = if matches!(&result, Err(Code::UnknownAnchor)) {
                admission
                    .decode_receipt(&retained)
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
    for (index, target) in crate::live_a7::membership::transport_routes(&node.descriptor)? {
        if target == node.own_peer {
            continue;
        }
        let node = node.clone();
        let receipt = receipt.clone();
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
                    diagnostic.peer_index = Some(index);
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

fn encode_receipt(node: &Node, payment: &[u8], rc: &[u8], pc: &Certificate) -> Result<Vec<u8>> {
    let original = node.certificate_roster(rc)?;
    let reserve = Certificate::decode(rc, &original).map_err(error::core)?;
    Receipt::encode_selected(payment, &reserve, pc, node.descriptor.receipt_profile())
        .map_err(error::core)
}

/// Continue only the reservation selected by the owning writer's completed
/// cut. The ordinary Submit collector keeps its own retry and Reserve policy.
pub(crate) async fn continue_reserved_payment(
    node: Arc<Node>,
    payment_b64: String,
    reserve_b64: String,
    check_only: bool,
) -> Result<serde_json::Value> {
    if !node.descriptor.dpos_b10_live_membership_local() {
        return Err(Code::WrongProfile);
    }
    node.require_ready()?;
    let _permit = if check_only {
        None
    } else {
        Some(
            node.fee_collectors
                .clone()
                .try_acquire_owned()
                .map_err(|_| Code::Busy)?,
        )
    };
    let limits = node.descriptor.limits();
    let payment = Arc::new(cec_api::decode(&payment_b64, limits.max_transaction_bytes)?);
    let reserve = Arc::new(cec_api::decode(&reserve_b64, limits.max_frame_bytes)?);
    let tx = node.payment_id(&payment)?;
    let (original_payment, original_reserve) = (payment.clone(), reserve.clone());
    let issuer = node.clone();
    let selection = node
        .blocking(move || {
            issuer.require_ready()?;
            issuer
                .writer
                .select_imported_reservation(&original_payment, &original_reserve)
                .map_err(error::store)
        })
        .await?;
    if check_only {
        return Ok(serde_json::json!({
            "tx_id_hex":hex::encode(tx),
            "status":"IMPORTED_RESERVATION_READY"
        }));
    }
    let publication = phase_in_authority(
        node.clone(),
        payment.clone(),
        Some(reserve.clone()),
        Phase::Publish,
        0,
        Arc::new(publish_reference::Preferences::default()),
        Some(selection),
    )
    .await?;
    let receipt = encode_receipt(&node, &payment, &reserve, &publication)?;
    publish_receipt(node, tx, receipt).await?;
    Ok(serde_json::json!({"tx_id_hex":hex::encode(tx),"status":"SUBMITTED_UNKNOWN"}))
}

async fn collect_inner(node: Arc<Node>, payment: Vec<u8>) -> Result<()> {
    let tx = node.payment_id(&payment)?;
    peer::cheap_payment(&node, &payment)?;
    let mut receipt = retained(node.clone(), tx, 4).await;
    let mut retained_candidate = receipt.is_some();
    let payment = Arc::new(payment);
    let preferences = Arc::new(publish_reference::Preferences::default());
    let mut reservation = if receipt.is_none() {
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
            node.require_consensus_ready()?;
            if retained_candidate {
                // Preserve the existing invalid-retained-candidate fallback.
                // Only NotReady keeps this exact candidate for a later round.
                match publish_receipt(node.clone(), tx, receipt.as_ref().unwrap().clone()).await {
                    Ok(()) => return Ok(true),
                    Err(Code::NotReady) => return Err(Code::NotReady),
                    Err(_) => {
                        receipt = None;
                        retained_candidate = false;
                        reservation = retained(node.clone(), tx, 2).await;
                    }
                }
            }
            // Valid historical receipts remain relayable while a financial
            // handover pauses only new signatures.
            node.require_ready()?;
            if receipt.is_none() {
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
                    #[cfg(feature = "pndr-local-network-candidate")]
                    crate::swaps_s18_hold::before_publish(
                        node.clone(),
                        payment.clone(),
                        rc.clone(),
                    )
                    .await?;
                    let publication = phase(
                        node.clone(),
                        payment.clone(),
                        Some(Arc::new(rc.clone())),
                        Phase::Publish,
                        attempt,
                        preferences.clone(),
                    )
                    .await;
                    if let Ok(pc) = publication {
                        receipt = Some(encode_receipt(&node, &payment, rc, &pc)?);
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
    let result = collect_inner(node.clone(), payment).await;
    node.metrics.diagnostic(diagnostic.result(&result));
    // All terminal paths, including readiness, admission and persistence
    // failures, receive exactly one outcome and one measured duration.
    node.metrics.collect(started.elapsed(), result.is_ok());
    result
}
