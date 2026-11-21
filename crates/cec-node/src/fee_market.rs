//! Ordinary bounded fee-market API/peer dispatch. A Reserve response is exclusion
//! evidence, and an engine submission is availability; neither is native finality.
use crate::{
    Node, collector, error,
    metrics::{Diagnostic, Origin, Outcome, Stage},
    peer, publish_reference, receipt_relay,
};
use cec_api::{Code, Result};
use cec_core::{
    Id,
    certificate::{Certificate, Vote},
    conditional::{ConditionalBinding, ConditionalEntry, FeeGroup},
    wire::{Phase, Reader, put_bytes},
};
use cec_store::VoteOutcome;
use futures::{StreamExt, stream::FuturesUnordered};
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::{Arc, atomic::Ordering}};

fn enabled(node: &Node) -> Result<()> {
    node.require_ready()?;
    if !node.descriptor.nam_fee_local() {
        return Err(Code::FastPathDisabled);
    }
    Ok(())
}
pub(crate) fn require_acceleration(node: &Node) -> Result<()> {
    if !node.descriptor.fee_acceleration_allowed() {
        return Err(Code::FastPathDisabled);
    }
    Ok(())
}
pub(crate) fn vote(
    node: &Node,
    target: &[u8],
    payment: &[u8],
    reserve: &[u8],
    binding: ConditionalBinding,
) -> Result<Vote> {
    node.metrics
        .conditional_vote_requests
        .fetch_add(1, Ordering::Relaxed);
    require_acceleration(node)?;
    enabled(node)?;
    let outcome = node
        .writer
        .conditional_publish(target, payment, reserve, binding)
        .map_err(error::store)?;
    match outcome {
        VoteOutcome::Vote(pending) => {
            node.writer
                .validate_vote_emission(&pending)
                .map_err(error::store)?;
            node.current_roster()?
                .verify_vote(&node.context, &pending.vote)
                .map_err(error::core)?;
            node.writer
                .mark_delivered(pending.id)
                .map_err(error::store)?;
            Ok(pending.vote)
        }
        VoteOutcome::AlreadyCheckpointed => Err(Code::AlreadyCheckpointed),
        VoteOutcome::SafetyHalt => Err(Code::SafetyHalt),
    }
}
pub(crate) fn peer_vote(node: &Node, body: &[u8]) -> Result<(u8, Vec<u8>)> {
    require_acceleration(node)?;
    enabled(node)?;
    let mut r = Reader::new(body, node.descriptor.limits().max_frame_bytes).map_err(error::core)?;
    let target = r
        .bytes(node.descriptor.limits().max_transaction_bytes)
        .map_err(error::core)?;
    let payment = r
        .bytes(node.descriptor.limits().max_transaction_bytes)
        .map_err(error::core)?;
    let reserve = r
        .bytes(cec_core::conditional::MAX_CERTIFICATE_BYTES)
        .map_err(error::core)?;
    let binding =
        ConditionalBinding::decode(r.take(ConditionalBinding::SIZE).map_err(error::core)?)
            .map_err(error::core)?;
    r.finish().map_err(error::core)?;
    Ok((16, vote(node, target, payment, reserve, binding)?.encode()))
}
async fn conditional(
    node: Arc<Node>,
    target: Vec<u8>,
    payment: Vec<u8>,
    reserve: Vec<u8>,
    binding: ConditionalBinding,
) -> Result<Certificate> {
    let (roster, routes) = crate::live_a7::membership::current_routes(&node)?;
    let roster = Arc::new(roster);
    let statement = binding.statement_id().map_err(error::core)?;
    let mut body = Vec::new();
    put_bytes(&mut body, &target).map_err(error::core)?;
    put_bytes(&mut body, &payment).map_err(error::core)?;
    put_bytes(&mut body, &reserve).map_err(error::core)?;
    body.extend(binding.encode().map_err(error::core)?);
    let body = Arc::new(body);
    let mut jobs = FuturesUnordered::new();
    for (index, peer) in routes {
        if roster.power(index) == 0 {
            continue;
        }
        let node = node.clone();
        let roster = roster.clone();
        let body = body.clone();
        let target = target.clone();
        let payment = payment.clone();
        let reserve = reserve.clone();
        jobs.push(async move {
            let mut origin = Origin::Local;
            let result = async {
                if peer == node.own_peer {
                    let local = node.clone();
                    node.collector_blocking(move || vote(&local, &target, &payment, &reserve, binding))
                        .await
                } else {
                    origin = Origin::Transport;
                    let packet = cec_network::fixed::encode(
                        &node.context,
                        15,
                        collector::request_id()?,
                        &body,
                        node.descriptor.limits().max_frame_bytes,
                    )
                    .map_err(error::network)?;
                    let raw = node
                        .network
                        .request(peer, packet)
                        .await
                        .map_err(error::network)?;
                    origin = Origin::Remote;
                    peer::parse_vote_with_roster(
                        &node,
                        &roster,
                        &raw,
                        index,
                        Phase::ConditionalPublish,
                        statement,
                    )
                }
            }
            .await;
            // The offer may never have been published. Record its bounded
            // result and public roster slot without identifying the original.
            let mut diagnostic =
                Diagnostic::new(None, Stage::ConditionalPublish, origin, Outcome::Started)
                    .result(&result);
            diagnostic.peer_index = Some(index);
            node.metrics.diagnostic(diagnostic);
            result
        });
    }
    let mut votes = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(result) = jobs.next().await {
        if let Ok(v) = result {
            if seen.insert(v.signer) {
                votes.push(v);
            }
        }
        if roster.has_quorum(votes.iter().map(|v| v.signer)) {
            if node.current_roster()?.authority_tag() != roster.authority_tag() {
                return Err(Code::NotReady);
            }
            let certificate = Certificate::collect(
                &node.context,
                &roster,
                Phase::ConditionalPublish,
                statement,
                &votes,
            )
            .map_err(error::core)?;
            // Join the original bounded dispatch before exposing a completed
            // response. Later continuation cannot be confused with a delayed
            // fourth original signature; it performs no new vote request.
            while jobs.next().await.is_some() {}
            if node.current_roster()?.authority_tag() != roster.authority_tag() {
                return Err(Code::NotReady);
            }
            return Ok(certificate);
        }
    }
    Err(Code::Unavailable)
}
async fn retain_submit(node: Arc<Node>, group: FeeGroup, submit: bool) -> Result<Vec<u8>> {
    enabled(&node)?;
    let raw = group.encode().map_err(error::core)?;
    let retained = raw.clone();
    let local = node.clone();
    node.collector_blocking(move || {
        local
            .writer
            .learn_fee_group(&retained)
            .map_err(error::store)
    })
    .await?;
    if !submit {
        return Ok(raw);
    }
    let mut entry = Vec::new();
    put_bytes(&mut entry, &raw).map_err(error::core)?;
    // Preserve actual exact bytes on every retry; relay verifies full retention.
    let mut jobs = FuturesUnordered::new();
    for (_, peer) in crate::live_a7::membership::transport_routes(&node.descriptor)? {
        if peer == node.own_peer {
            continue;
        }
        let node = node.clone();
        let raw = raw.clone();
        jobs.push(async move {
            receipt_relay::relay(
                &node.network,
                &node.context,
                node.descriptor.limits().max_frame_bytes,
                peer,
                &raw,
                |_, _, _| {},
            )
            .await
        });
    }
    let (submitted, _) = tokio::join!(node.engine.submit(&entry), async {
        while jobs.next().await.is_some() {}
    });
    submitted?;
    Ok(raw)
}
/// Syntactic routing only. Every accepted route still passes node validation
/// and the existing quorum collector's independently guarded writer votes.
fn reserve_claim_only(
    candidate: &cec_nam::operation::Candidate,
    s06: bool,
    membership: bool,
) -> Result<bool> {
    match &candidate.body.kind {
        cec_nam::operation::Kind::Transfer if !candidate.body.nullifiers.is_empty() => Ok(false),
        cec_nam::operation::Kind::DposClaim { .. } if s06 => Ok(true),
        cec_nam::operation::Kind::DposClaim { statement } if membership => {
            let claim = cec_nam::dpos::Statement::decode(statement).map_err(|_| Code::Malformed)?;
            if claim.action == cec_nam::dpos::Action::Deposit {
                Ok(true)
            } else {
                Err(Code::Malformed)
            }
        }
        _ => Err(Code::Malformed),
    }
}
pub(crate) async fn reserve(node: Arc<Node>, payment_b64: String) -> Result<Value> {
    node.metrics.fee_reserve_requests.fetch_add(1, Ordering::Relaxed);
    enabled(&node)?;
    node.require_network_admission()?;
    let _permit = node
        .fee_collectors
        .clone()
        .try_acquire_owned()
        .map_err(|_| Code::Busy)?;
    let payment = cec_api::decode(&payment_b64, node.descriptor.limits().max_transaction_bytes)?;
    let candidate = cec_nam::operation::Candidate::decode(&payment).map_err(|_| Code::Malformed)?;
    let claim_only = reserve_claim_only(
        &candidate,
        node.descriptor.dpos_s06_local(),
        node.descriptor.dpos_b10_live_membership_local(),
    )?;
    let tx = node.validate(payment.clone()).await?;
    let cert = collector::phase(
        node.clone(),
        Arc::new(payment.clone()),
        None,
        Phase::Reserve,
        0,
        Arc::new(publish_reference::Preferences::default()),
    )
    .await?;
    let rc = cert.encode().map_err(error::core)?;
    if claim_only {
        let local = node.clone();
        let retained_payment = payment.clone();
        let retained_rc = rc.clone();
        node.collector_blocking(move || {
            local
                .writer
                .learn_reservation(&retained_payment, &retained_rc)
                .map_err(error::store)
        })
        .await?;
    } else {
        // Conditional fee groups retain their original Transfer-only target
        // contract. A claim Reserve leaves the collector's durable votes and
        // candidate intact, without publishing or synthesizing a fee group.
        let group = FeeGroup {
            target: payment,
            reserve: rc.clone(),
            publish: None,
            additions: vec![],
        };
        let raw = group.encode().map_err(error::core)?;
        let local = node.clone();
        node.collector_blocking(move || local.writer.learn_fee_group(&raw).map_err(error::store))
            .await?;
    }
    Ok(
        json!({"tx_id_hex":hex::encode(tx),"status":"RESERVED_NOT_PUBLISHED","reserve_b64":cec_api::encode(&rc)}),
    )
}
pub(crate) async fn contribute(
    node: Arc<Node>,
    target_b64: String,
    reserve_b64: String,
    payment_b64: String,
    slot: u8,
    submit: bool,
) -> Result<Value> {
    let attempts = if submit {
        &node.metrics.fee_contribution_submissions
    } else {
        &node.metrics.fee_certify_requests
    };
    attempts.fetch_add(1, Ordering::Relaxed);
    require_acceleration(&node)?;
    enabled(&node)?;
    let _permit = node
        .fee_collectors
        .clone()
        .try_acquire_owned()
        .map_err(|_| Code::Busy)?;
    let target = cec_api::decode(&target_b64, node.descriptor.limits().max_transaction_bytes)?;
    let reserve = cec_api::decode(&reserve_b64, cec_core::conditional::MAX_CERTIFICATE_BYTES)?;
    let payment = cec_api::decode(&payment_b64, node.descriptor.limits().max_transaction_bytes)?;
    let candidate = cec_nam::operation::Candidate::decode(&payment).map_err(|_| Code::Malformed)?;
    let (target_id, exclusion) = match candidate.body.kind {
        cec_nam::operation::Kind::FeeContribution { target, exclusion } => (target, exclusion),
        _ => return Err(Code::Malformed),
    };
    let id = candidate.identity().map_err(|_| Code::Malformed)?;
    let binding = ConditionalBinding {
        context: candidate.body.context.identity(),
        target: target_id,
        contribution: id,
        exclusion,
        slot,
    };
    binding.check().map_err(error::core)?;
    // A complete retained certificate is authoritative retry data. Recollecting
    // would unnecessarily ask a previously unasked validator to sign again.
    if let Some(raw) = node
        .writer
        .artifact("fee_contribution", &id)
        .map_err(error::store)?
    {
        let old = FeeGroup::decode(&raw).map_err(error::core)?;
        let addition = old
            .additions
            .iter()
            .find(|a| a.binding.contribution == id)
            .ok_or(Code::SafetyHalt)?;
        if old.target != target
            || old.reserve != reserve
            || addition.payment != payment
            || addition.binding != binding
        {
            return Err(Code::InvalidCertificate);
        }
        let certificate = addition.certificate.clone();
        let snapshot = node.writer.snapshot().map_err(error::store)?;
        let terminal = snapshot
            .applied_checked(&target_id)
            .map_err(error::ledger)?
            .is_some();
        let collected = snapshot
            .applied_checked(&id)
            .map_err(error::ledger)?
            .is_some();
        if submit && !terminal {
            retain_submit(node.clone(), old, true).await?;
        }
        return Ok(
            json!({"tx_id_hex":hex::encode(id),"target_id_hex":hex::encode(target_id),
            "status":if collected {"CHECKPOINTED"} else if terminal {"RETIRED_UNCOLLECTED"} else if submit {"ACCEPTED"} else {"CERTIFIED_NOT_SUBMITTED"},
            "binding_b64":cec_api::encode(&binding.encode().map_err(error::core)?),"certificate_b64":cec_api::encode(&certificate),"group_b64":cec_api::encode(&raw)}),
        );
    }
    // A fresh finite offer must queue its own fully contextual native marker.
    // The exact retry proceeds only after committed permission is observable;
    // the serialized writer still owns the last guard before any financial duty.
    collector::ensure_conditional_admission(&node, &target, &payment, &reserve).await?;
    let certificate = conditional(
        node.clone(),
        target.clone(),
        payment.clone(),
        reserve.clone(),
        binding,
    )
    .await?
    .encode()
    .map_err(error::core)?;
    let group = FeeGroup {
        target,
        reserve,
        publish: None,
        additions: vec![ConditionalEntry {
            payment,
            binding,
            certificate: certificate.clone(),
        }],
    };
    let raw = retain_submit(node, group, submit).await?;
    Ok(
        json!({"tx_id_hex":hex::encode(id),"target_id_hex":hex::encode(target_id),"status":if submit {"ACCEPTED"} else {"CERTIFIED_NOT_SUBMITTED"},"binding_b64":cec_api::encode(&binding.encode().map_err(error::core)?),"certificate_b64":cec_api::encode(&certificate),"group_b64":cec_api::encode(&raw)}),
    )
}
pub(crate) async fn submit(node: Arc<Node>, group_b64: String) -> Result<Value> {
    node.metrics.fee_group_submissions.fetch_add(1, Ordering::Relaxed);
    enabled(&node)?;
    let _permit = node
        .fee_collectors
        .clone()
        .try_acquire_owned()
        .map_err(|_| Code::Busy)?;
    let raw = cec_api::decode(&group_b64, node.descriptor.limits().max_frame_bytes)?;
    let group = FeeGroup::decode(&raw).map_err(error::core)?;
    if !group.additions.is_empty() {
        require_acceleration(&node)?;
    }
    let id = cec_nam::operation::Candidate::decode(&group.target)
        .map_err(|_| Code::Malformed)?
        .identity()
        .map_err(|_| Code::Malformed)?;
    let exact = retain_submit(node, group, true).await?;
    Ok(json!({"tx_id_hex":hex::encode(id),"status":"ACCEPTED","group_b64":cec_api::encode(&exact)}))
}

/// Public immutable evidence remains readable during a financial handover pause.
pub(crate) fn query(node: &Node, kind: &str, id: Id) -> Result<Value> {
    node.require_network_admission()?;
    if !node.descriptor.nam_fee_local() {
        return Err(Code::FastPathDisabled);
    }
    let raw = node
        .writer
        .artifact(kind, &id)
        .map_err(error::store)?
        .ok_or(Code::NotFound)?;
    let group = FeeGroup::decode(&raw).map_err(error::core)?;
    let target = cec_nam::operation::Candidate::decode(&group.target)
        .map_err(|_| Code::Malformed)?
        .identity()
        .map_err(|_| Code::Malformed)?;
    Ok(
        json!({"tx_id_hex":hex::encode(id),"target_id_hex":hex::encode(target),"group_b64":cec_api::encode(&raw)}),
    )
}

#[cfg(test)]
mod reserve_tests {
    use super::*;
    use cec_nam::{
        dpos::{Class, Metadata, Shares, Witness},
        genesis_partition::Role,
        note::FieldBytes,
        operation::{Body, Candidate, Context, Kind},
    };

    #[test]
    fn s06_claim_reserve_route_preserves_transfer_fee_group_and_refusals() {
        let field = |n| {
            let mut bytes = [0; 32];
            bytes[0] = n;
            FieldBytes::new(bytes).unwrap()
        };
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let witness = Witness::adoption(
            [5; 32],
            [6; 32],
            [7; 32],
            field(8).field(),
            Metadata {
                pool: [9; 32],
                role: Role::Delegation,
                class: Class::Active,
                units: Shares::new(4096),
                effective_height: 1,
                maturity_seconds: 0,
                reservation: [0; 32],
                target_lineage: [0; 32],
                move_lineage: [0; 32],
                exposures: vec![],
            },
            context.identity(),
            field(10),
        )
        .unwrap();
        // COMPONENT DATA: maintained claim/wire construction and routing,
        // not a monetary proof or collector/native acceptance assertion.
        let claim = Candidate {
            body: Body {
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                context,
                root: field(10),
                nullifiers: vec![],
                outputs: vec![],
                fee: 0,
                kind: Kind::DposClaim {
                    statement: witness.statement.encode().unwrap(),
                },
            },
            proof: vec![1],
            signature: None,
        };
        let raw = claim.encode().unwrap();
        let decoded = Candidate::decode(&raw).unwrap();
        assert_eq!(reserve_claim_only(&decoded, true, false), Ok(true));
        assert_eq!(
            reserve_claim_only(&decoded, false, false),
            Err(Code::Malformed)
        );
        assert!(Candidate::decode(&raw[..raw.len() - 1]).is_err());
        let mut transfer = decoded.clone();
        transfer.body.kind = Kind::Transfer;
        transfer.body.nullifiers = vec![field(11)];
        transfer.body.outputs = vec![field(12)];
        let raw_transfer = transfer.encode().unwrap();
        let transfer = Candidate::decode(&raw_transfer).unwrap();
        for s06 in [false, true] {
            assert_eq!(reserve_claim_only(&transfer, s06, false), Ok(false));
        }
        let group = FeeGroup {
            target: raw_transfer.clone(),
            reserve: vec![1],
            publish: None,
            additions: vec![],
        };
        let retained = FeeGroup::decode(&group.encode().unwrap()).unwrap();
        assert_eq!(retained.target, raw_transfer);
        assert!(retained.publish.is_none());
        assert!(retained.additions.is_empty());
        let mut invalid = transfer.clone();
        invalid.body.nullifiers.clear();
        assert_eq!(
            reserve_claim_only(&invalid, true, false),
            Err(Code::Malformed)
        );
        for kind in [
            Kind::FeeContribution {
                target: [13; 32],
                exclusion: [14; 32],
            },
            Kind::NativeReward {
                eligible_index: 1,
                amount: 1,
            },
        ] {
            invalid.body.kind = kind;
            for s06 in [false, true] {
                assert_eq!(
                    reserve_claim_only(&invalid, s06, false),
                    Err(Code::Malformed)
                );
            }
        }
    }
}
