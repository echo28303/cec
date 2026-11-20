//! Bounded publication availability relay and selected S06 receipt completion.
//!
//! A retained local PUBLISH vote is the durable eligibility marker. Relay the
//! exact T and one retained valid RC using the existing PUBLISH_REQUEST; the
//! receiver performs its normal complete native validation and durable publish.
//! S06 may assemble a PC from those checked votes and retain the exact receipt.
//! No new wire type, timeout unlock, owner submission or history pruning.
use crate::{
    Node, collector, error,
    metrics::{Diagnostic, Origin, Outcome, Stage},
    peer,
};
use cec_api::{Code, Result};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Roster, Vote},
    wire::{Context, Phase, put_bytes},
};
use cec_network::fixed;
use cec_store::{ArtifactKind, PublicationArtifact};
use futures::{Stream, StreamExt, stream};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

const PEER_CONCURRENCY: usize = 2;
const PAGE_SIZE: usize = 8;
const PUBLICATION_DEADLINE: Duration = Duration::from_secs(5);

/// A complete durable scan rotates its first peer, even if the previous
/// attempt timed out with only its first two request futures polled. There is
/// no per-transaction cache and no dependence on response arrival order.
fn rotate_peers<T>(peers: &mut [T], cursor: usize) {
    if !peers.is_empty() {
        let first = cursor % peers.len();
        peers.rotate_left(first);
    }
}

/// Complete only the original signed publication. The caller authenticates the
/// two roster snapshots separately; an old RC is not a current signing lease.
/// Candidate proof/economic checks and durability remain with publish_receipt.
fn receipt_from_publications(
    context: &Context,
    current: &Roster,
    original: &Roster,
    artifact: &PublicationArtifact,
    votes: &[Vote],
    profile: ReceiptProfile,
) -> Result<Option<Vec<u8>>> {
    let reserve =
        Certificate::decode(&artifact.reservation_certificate, original).map_err(error::core)?;
    let checked = reserve.verify(context, original).map_err(error::core)?;
    if checked.phase() != Phase::Reserve || checked.tx_id() != artifact.tx {
        return Err(Code::InvalidCertificate);
    }
    let mut unique = BTreeMap::new();
    for vote in votes {
        if vote.phase != Phase::Publish || vote.tx != artifact.tx {
            return Err(Code::InvalidCertificate);
        }
        if unique
            .insert(vote.signer, vote.clone())
            .is_some_and(|prior| prior != *vote)
        {
            return Err(Code::InvalidCertificate);
        }
    }
    if !current.has_quorum(unique.keys().copied()) {
        return Ok(None);
    }
    let publish = Certificate::collect(
        context,
        current,
        Phase::Publish,
        artifact.tx,
        &unique.into_values().collect::<Vec<_>>(),
    )
    .map_err(error::core)?;
    Receipt::encode_selected(&artifact.payment, &reserve, &publish, profile)
        .map(Some)
        .map_err(error::core)
}

/// S06 stops acquisition at an actual weighted quorum. Legacy scans still
/// drain their bounded peer pass. The stream's two-future bound is unchanged.
async fn publication_votes<S>(
    roster: &Roster,
    local: Option<Vote>,
    replies: &mut S,
    finish_at_quorum: bool,
    mut observe: impl FnMut(u32, Origin, &Result<Vote>, usize),
) -> Result<(usize, Vec<Vote>)>
where
    S: Stream<Item = (u32, Origin, Result<Vote>)> + Unpin,
{
    let mut votes = BTreeMap::new();
    if let Some(vote) = local {
        votes.insert(vote.signer, vote);
    }
    let mut accepted = 0;
    if finish_at_quorum && roster.has_quorum(votes.keys().copied()) {
        return Ok((accepted, votes.into_values().collect()));
    }
    while let Some((index, origin, reply)) = replies.next().await {
        if let Ok(vote) = &reply {
            accepted += 1;
            if finish_at_quorum
                && votes
                    .insert(vote.signer, vote.clone())
                    .is_some_and(|prior| prior != *vote)
            {
                return Err(Code::InvalidCertificate);
            }
        }
        observe(index, origin, &reply, accepted);
        if finish_at_quorum && roster.has_quorum(votes.keys().copied()) {
            return Ok((accepted, votes.into_values().collect()));
        }
    }
    Ok((accepted, votes.into_values().collect()))
}

/// One attempt per other roster member, at most two relay request futures. A
/// response is only an independently checked publication vote; it is never a
/// finality claim. The outer relay bounds the whole attempt to five seconds.
/// A cancelled transport request may remain inside libp2p until its configured
/// deadline; the transport's separate per-peer/global/frame-byte caps still
/// apply. Two futures is not a claim of only two underlying retained requests.
pub(crate) async fn relay_one(
    node: Arc<Node>,
    artifact: &PublicationArtifact,
    peer_cursor: usize,
) -> Result<usize> {
    node.require_ready()?;
    let (roster, routes) = crate::live_a7::membership::current_routes(&node)?;
    let roster = Arc::new(roster);
    // A recovery payment never enters the ordinary Publish relay. Durable
    // store selection additionally excludes fenced old publication history.
    peer::cheap_payment(&node, &artifact.payment)?;
    let mut body = Vec::new();
    put_bytes(&mut body, &artifact.payment).map_err(error::core)?;
    put_bytes(&mut body, &artifact.reservation_certificate).map_err(error::core)?;
    let body = Arc::new(body);
    let mut peers = routes
        .into_iter()
        .filter(|(index, peer)| *peer != node.own_peer && roster.power(*index) > 0)
        .collect::<Vec<_>>();
    rotate_peers(&mut peers, peer_cursor);
    let tx = artifact.tx;
    let finalize = node.descriptor.dpos_s06_local();
    // Only this exact admitted profile gains terminal recovery. Other profiles
    // keep the existing availability-only relay behavior.
    let original_roster = if finalize {
        Some(node.certificate_roster(&artifact.reservation_certificate)?)
    } else {
        None
    };
    // Seed the selected acquisition with the actual retained current local
    // Publish vote. Never wait for a withholding peer before using its power.
    let local = if finalize {
        let local_roster = roster.clone();
        node.read(move |node| {
            node.require_ready()?;
            let raw = node
                .writer
                .artifacts(ArtifactKind::PublishVote, tx, 1)
                .map_err(error::store)?
                .pop();
            let Some(raw) = raw else { return Ok(None) };
            let vote = Vote::decode(&raw).map_err(error::core)?;
            if vote.phase != Phase::Publish
                || vote.tx != tx
                || vote.signer != node.writer.signer_index().map_err(error::store)?
            {
                return Err(Code::InvalidCertificate);
            }
            node.writer
                .validate_signed_vote_emission(&vote)
                .map_err(error::store)?;
            local_roster
                .verify_vote(&node.context, &vote)
                .map_err(error::core)?;
            Ok(Some(vote))
        })
        .await?
    } else {
        None
    };
    let mut replies = stream::iter(peers)
        .map(|(index, target)| {
            let node = node.clone();
            let body = body.clone();
            let roster = roster.clone();
            async move {
                let mut origin = Origin::Local;
                let result = async {
                    node.require_ready()?;
                    let packet = fixed::encode(
                        &node.context,
                        3,
                        collector::request_id()?,
                        &body,
                        node.descriptor.limits().max_frame_bytes,
                    )
                    .map_err(error::network)?;
                    origin = Origin::Transport;
                    let reply = node
                        .network
                        .request(target, packet)
                        .await
                        .map_err(error::network)?;
                    origin = Origin::Remote;
                    let vote = peer::parse_vote_with_roster(
                        &node,
                        &roster,
                        &reply,
                        index,
                        Phase::Publish,
                        tx,
                    )?;
                    if node.current_roster()?.authority_tag() != roster.authority_tag() {
                        return Err(cec_api::Code::NotReady);
                    }
                    Ok::<Vote, cec_api::Code>(vote)
                }
                .await;
                (index, origin, result)
            }
        })
        .buffer_unordered(PEER_CONCURRENCY);
    let (accepted, votes) = publication_votes(
        &roster,
        local,
        &mut replies,
        finalize,
        |index, origin, reply, accepted| {
            let mut diagnostic =
                Diagnostic::new(Some(tx), Stage::PublicationRelay, origin, Outcome::Started)
                    .result(reply);
            diagnostic.peer_index = Some(index);
            diagnostic.verified_votes = Some(accepted as u32);
            diagnostic.quorum = Some(roster.quorum() as u32);
            node.metrics.diagnostic(diagnostic);
        },
    )
    .await?;
    // Do not poll or await remaining Publish peers once the selected quorum is
    // present. The common receipt path owns its separate existing relay bounds.
    drop(replies);
    if let Some(original) = original_roster {
        node.require_ready()?;
        if node.current_roster()?.authority_tag() != roster.authority_tag() {
            return Err(Code::NotReady);
        }
        if let Some(receipt) = receipt_from_publications(
            &node.context,
            &roster,
            &original,
            artifact,
            &votes,
            node.descriptor.receipt_profile(),
        )? {
            node.require_ready()?;
            if node.current_roster()?.authority_tag() != roster.authority_tag() {
                return Err(Code::NotReady);
            }
            // Common guarded receipt retention precedes any network/native IO.
            // Cancellation afterwards leaves the existing checkpoint scanner
            // owning the same retained receipt, without another owner Submit.
            collector::publish_receipt(node.clone(), tx, receipt).await?;
        }
    }
    Ok(accepted)
}

// Release builds use the original Arc<Node> directly. Only unit-test builds
// can supply a scripted edge to the same loop; there is no runtime fault mode.
#[cfg(not(test))]
type LoopSource = Arc<Node>;

#[cfg(test)]
enum LoopSource {
    Node(Arc<Node>),
    Script(Arc<tests::ScriptedLoop>),
}

macro_rules! loop_source {
    ($source:expr, |$node:ident| $native:expr, |$script:ident| $scripted:expr) => {{
        #[cfg(not(test))]
        {
            let $node = $source;
            $native
        }
        #[cfg(test)]
        {
            match $source {
                LoopSource::Node($node) => $native,
                LoopSource::Script($script) => $scripted,
            }
        }
    }};
}

pub(crate) async fn run(node: Arc<Node>) {
    #[cfg(test)]
    let node = LoopSource::Node(node);
    run_loop(node).await;
}

async fn run_loop(node: LoopSource) {
    let mut after = None;
    let mut completed_passes = 0u32;
    let mut peer_cursor = 0usize;
    let remote_peers = loop_source!(
        &node,
        |node| if node.descriptor.dpos_b10_live_membership_local() {
            cec_core::pndr_dpos_b10_a8_binding::FINANCIAL_SLOT
        } else {
            node.descriptor.members().len().saturating_sub(1)
        },
        |_script| 3usize
    );
    loop {
        if loop_source!(&node, |node| node.ready.load(Ordering::Acquire)
            && !node.awaiting_a8_financial_binding.load(Ordering::Acquire), |script| {
            script.ready.load(Ordering::Acquire)
        }) && let Ok(page) = loop_source!(
            &node,
            |node| node
                .read(move |node| {
                    node.writer
                        .pending_publications(after, PAGE_SIZE)
                        .map_err(error::store)
                })
                .await,
            |script| script.page(after, PAGE_SIZE)
        ) {
            after = page.next;
            for artifact in page.entries {
                // Cancellation leaves durable T/RC/vote/history intact;
                // the next bounded pass can retry the same exact bytes.
                loop_source!(
                    &node,
                    |node| node.metrics.diagnostic(Diagnostic::new(
                        Some(artifact.tx),
                        Stage::PublicationRelay,
                        Origin::Collector,
                        Outcome::Started
                    )),
                    |_script| ()
                );
                let result = tokio::time::timeout(PUBLICATION_DEADLINE, async {
                    loop_source!(
                        &node,
                        |node| relay_one(Arc::clone(node), &artifact, peer_cursor).await,
                        |script| script.relay(&artifact, peer_cursor).await
                    )
                })
                .await;
                loop_source!(
                    &node,
                    |node| {
                        let mut diagnostic = Diagnostic::new(
                            Some(artifact.tx),
                            Stage::PublicationRelay,
                            Origin::Collector,
                            Outcome::Deadline,
                        );
                        if let Ok(result) = &result {
                            diagnostic = diagnostic.result(result);
                            diagnostic.verified_votes =
                                result.as_ref().ok().map(|count| *count as u32);
                        }
                        diagnostic.quorum = node
                            .current_roster()
                            .ok()
                            .map(|roster| roster.quorum() as u32);
                        node.metrics.diagnostic(diagnostic);
                    },
                    |_script| {
                        let _ = result;
                    }
                );
            }
            if after.is_some() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            // Unlike the backoff counter, this cursor must never saturate.
            // After a finite complete scan, each remote peer gets the first
            // position within one rotation, including scans of skipped votes.
            if remote_peers != 0 {
                peer_cursor = (peer_cursor + 1) % remote_peers;
            }
            completed_passes = completed_passes.saturating_add(1).min(6);
        }
        let mut jitter = [0u8];
        let _ = loop_source!(&node, |_node| getrandom::fill(&mut jitter), |script| {
            jitter[0] = script.jitter;
            Ok::<(), getrandom::Error>(())
        });
        let base_ms = (500_u64 << completed_passes).min(30_000);
        let wait = tokio::time::sleep(Duration::from_millis(base_ms + u64::from(jitter[0])));
        #[cfg(test)]
        if let LoopSource::Script(script) = &node {
            script.sleeping(completed_passes, peer_cursor, wait.deadline());
        }
        wait.await;
    }
}

#[cfg(test)]
mod tests {
    use super::{LoopSource, PAGE_SIZE, PEER_CONCURRENCY, rotate_peers, run_loop};
    use cec_core::Id;
    use cec_store::{PendingPublicationPage, PublicationArtifact};
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };
    use tokio::{
        sync::mpsc,
        time::{Instant, advance, timeout},
    };

    fn signed_fixture() -> (
        cec_core::wire::Context,
        Vec<libp2p::identity::Keypair>,
        cec_core::certificate::Roster,
        cec_core::certificate::Roster,
        PublicationArtifact,
    ) {
        use cec_nam::{
            note::FieldBytes,
            operation::{Body, Candidate, Context, Kind},
        };
        let keys = (11..15)
            .map(|n| libp2p::identity::Keypair::ed25519_from_bytes([n; 32]).unwrap())
            .collect::<Vec<_>>();
        let members = keys
            .iter()
            .zip([40, 30, 20, 10])
            .map(|(key, power)| (key.public().try_into_ed25519().unwrap().to_bytes(), power))
            .collect::<Vec<_>>();
        let old = cec_core::certificate::Roster::from_weighted_keys(&members, 1, [4; 32]).unwrap();
        let current =
            cec_core::certificate::Roster::from_weighted_keys(&members, 2, [5; 32]).unwrap();
        let context = cec_core::wire::Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let field = |n| {
            let mut raw = [0; 32];
            raw[0] = n;
            FieldBytes::new(raw).unwrap()
        };
        // Canonical NAM candidate DATA and genuine Ed25519 protocol signatures.
        // Its opaque proof is deliberately not a monetary-validity fixture;
        // common guarded receipt retention owns that check in native execution.
        let candidate = Candidate {
            body: Body {
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                context: Context {
                    bootstrap: [1; 32],
                    genesis: [2; 32],
                    proof: [3; 32],
                    policy: [4; 32],
                },
                root: field(1),
                nullifiers: vec![field(2)],
                outputs: vec![field(3)],
                fee: 1,
                kind: Kind::Transfer,
            },
            proof: vec![1],
            signature: None,
        };
        let tx = candidate.identity().unwrap();
        let votes = [0, 1]
            .into_iter()
            .map(|signer| {
                sign(
                    &keys,
                    &context,
                    &current,
                    signer,
                    cec_core::wire::Phase::Reserve,
                    tx,
                )
            })
            .collect::<Vec<_>>();
        let reserve = cec_core::certificate::Certificate::collect(
            &context,
            &current,
            cec_core::wire::Phase::Reserve,
            tx,
            &votes,
        )
        .unwrap();
        let artifact = PublicationArtifact {
            tx,
            payment: candidate.encode().unwrap(),
            reservation_certificate: reserve.encode().unwrap(),
        };
        (context, keys, old, current, artifact)
    }
    fn sign(
        keys: &[libp2p::identity::Keypair],
        context: &cec_core::wire::Context,
        roster: &cec_core::certificate::Roster,
        signer: u32,
        phase: cec_core::wire::Phase,
        tx: Id,
    ) -> cec_core::certificate::Vote {
        cec_core::certificate::Vote {
            phase,
            tx,
            signer,
            signature: keys[signer as usize]
                .sign(&roster.statement(context, phase, tx))
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }
    #[test]
    fn s06_checked_publication_quorum_recovers_exact_receipt_without_reserve() {
        use cec_core::{
            certificate::{Certificate, Receipt, ReceiptProfile},
            wire::Phase,
        };
        let (context, keys, old, current, mut artifact) = signed_fixture();
        let local = sign(&keys, &context, &current, 0, Phase::Publish, artifact.tx);
        let remote = sign(&keys, &context, &current, 1, Phase::Publish, artifact.tx);
        let original_payment = artifact.payment.clone();
        let original_rc = artifact.reservation_certificate.clone();
        assert!(
            super::receipt_from_publications(
                &context,
                &current,
                &current,
                &artifact,
                std::slice::from_ref(&remote),
                ReceiptProfile::Nam
            )
            .unwrap()
            .is_none()
        );
        let votes = [remote.clone(), local.clone()];
        let receipt = super::receipt_from_publications(
            &context,
            &current,
            &current,
            &artifact,
            &votes,
            ReceiptProfile::Nam,
        )
        .unwrap()
        .unwrap();
        let checked =
            Receipt::decode_selected(&receipt, &context, &current, 67000, ReceiptProfile::Nam)
                .unwrap();
        assert_eq!(checked.payment, original_payment);
        assert_eq!(checked.reserve.authority_tag(), current.authority_tag());
        assert_eq!(checked.publish.authority_tag(), current.authority_tag());
        assert_eq!(checked.reserve.certificate().encode().unwrap(), original_rc);
        assert_eq!(artifact.payment, original_payment);
        assert_eq!(artifact.reservation_certificate, original_rc);
        // Exact duplicates cannot add voting power or change the receipt.
        let duplicate = [local.clone(), remote.clone(), remote.clone()];
        assert_eq!(
            super::receipt_from_publications(
                &context,
                &current,
                &current,
                &artifact,
                &duplicate,
                ReceiptProfile::Nam
            )
            .unwrap()
            .unwrap(),
            receipt
        );
        assert!(
            super::receipt_from_publications(
                &context,
                &current,
                &current,
                &artifact,
                &[remote.clone(), remote.clone()],
                ReceiptProfile::Nam
            )
            .unwrap()
            .is_none()
        );
        // An authenticated historical RC remains original; its current PC is
        // a separate signing epoch, never a rewritten Reserve decision.
        let prior_votes = [0, 1]
            .into_iter()
            .map(|i| sign(&keys, &context, &old, i, Phase::Reserve, artifact.tx))
            .collect::<Vec<_>>();
        artifact.reservation_certificate =
            Certificate::collect(&context, &old, Phase::Reserve, artifact.tx, &prior_votes)
                .unwrap()
                .encode()
                .unwrap();
        let receipt = super::receipt_from_publications(
            &context,
            &current,
            &old,
            &artifact,
            &votes,
            ReceiptProfile::Nam,
        )
        .unwrap()
        .unwrap();
        let checked = Receipt::decode_selected_resolved(
            &receipt,
            &context,
            &current,
            67000,
            ReceiptProfile::Nam,
            |tag| {
                if old.authority_tag() == Some(tag) {
                    Ok(old.clone())
                } else if current.authority_tag() == Some(tag) {
                    Ok(current.clone())
                } else {
                    Err(cec_core::Error::InvalidRoster)
                }
            },
        )
        .unwrap();
        assert_eq!(checked.reserve.authority_tag(), old.authority_tag());
        assert_eq!(checked.publish.authority_tag(), current.authority_tag());
        assert_eq!(
            checked.reserve.certificate().encode().unwrap(),
            artifact.reservation_certificate
        );
    }
    #[tokio::test(start_paused = true)]
    async fn s06_quorum_finishes_before_stalled_peer_deadline() {
        use cec_core::{
            certificate::{Receipt, ReceiptProfile},
            wire::Phase,
        };
        use futures::{StreamExt, stream};
        let (context, keys, _, current, artifact) = signed_fixture();
        // Local40 + responsive20 + responsive10 is a genuine >2/3 quorum.
        // The first remote30 withholds beyond the unchanged five-second bound.
        for selected in [true, false] {
            let stalled_finished = Arc::new(AtomicBool::new(false));
            let local = sign(&keys, &context, &current, 0, Phase::Publish, artifact.tx);
            let remote = [1, 2, 3]
                .into_iter()
                .map(|i| sign(&keys, &context, &current, i, Phase::Publish, artifact.tx))
                .collect::<Vec<_>>();
            let mut replies = stream::iter(remote)
                .map(|vote| {
                    let stalled_finished = stalled_finished.clone();
                    async move {
                        if vote.signer == 1 {
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            stalled_finished.store(true, Ordering::Release);
                        } else {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        (vote.signer, crate::metrics::Origin::Remote, Ok(vote))
                    }
                })
                .buffer_unordered(PEER_CONCURRENCY);
            let started = Instant::now();
            let mut observed = vec![];
            let acquisition = timeout(
                super::PUBLICATION_DEADLINE,
                super::publication_votes(
                    &current,
                    selected.then_some(local),
                    &mut replies,
                    selected,
                    |index, _, _, _| observed.push(index),
                ),
            )
            .await;
            if selected {
                let (accepted, votes) = acquisition.unwrap().unwrap();
                assert_eq!(accepted, 2);
                assert_eq!(observed, [2, 3]);
                assert!(Instant::now() - started < super::PUBLICATION_DEADLINE);
                let receipt = super::receipt_from_publications(
                    &context,
                    &current,
                    &current,
                    &artifact,
                    &votes,
                    ReceiptProfile::Nam,
                )
                .unwrap()
                .unwrap();
                let checked = Receipt::decode_selected(
                    &receipt,
                    &context,
                    &current,
                    67000,
                    ReceiptProfile::Nam,
                )
                .unwrap();
                assert_eq!(checked.payment, artifact.payment);
            } else {
                // Legacy availability-only passes retain their existing drain
                // behavior; the selected terminal path cannot leak into them.
                assert!(acquisition.is_err());
            }
            assert!(!stalled_finished.load(Ordering::Acquire));
        }
    }

    #[test]
    fn s06_receipt_completion_refuses_forged_stale_wrong_bindings() {
        use cec_core::{
            certificate::{Certificate, ReceiptProfile},
            wire::Phase,
        };
        let (context, keys, old, current, artifact) = signed_fixture();
        let votes = [0, 1]
            .into_iter()
            .map(|i| sign(&keys, &context, &current, i, Phase::Publish, artifact.tx))
            .collect::<Vec<_>>();
        let attempt = |context: &cec_core::wire::Context,
                       artifact: &PublicationArtifact,
                       votes: &[cec_core::certificate::Vote]| {
            super::receipt_from_publications(
                context,
                &current,
                &current,
                artifact,
                votes,
                ReceiptProfile::Nam,
            )
        };
        let mut forged = votes.clone();
        forged[0].signature[0] ^= 1;
        assert!(attempt(&context, &artifact, &forged).is_err());
        let stale = [
            sign(&keys, &context, &old, 0, Phase::Publish, artifact.tx),
            votes[1].clone(),
        ];
        assert!(attempt(&context, &artifact, &stale).is_err());
        let mut wrong_phase = votes.clone();
        wrong_phase[0].phase = Phase::Reserve;
        assert!(attempt(&context, &artifact, &wrong_phase).is_err());
        let mut wrong_tx = votes.clone();
        wrong_tx[0].tx[0] ^= 1;
        assert!(attempt(&context, &artifact, &wrong_tx).is_err());
        let mut wrong_context = context;
        wrong_context.config[0] ^= 1;
        assert!(attempt(&wrong_context, &artifact, &votes).is_err());
        let conflicting = [votes[0].clone(), forged[0].clone(), votes[1].clone()];
        assert!(attempt(&context, &artifact, &conflicting).is_err());
        let mut wrong_rc = artifact.clone();
        wrong_rc.reservation_certificate =
            Certificate::collect(&context, &current, Phase::Publish, artifact.tx, &votes)
                .unwrap()
                .encode()
                .unwrap();
        assert!(attempt(&context, &wrong_rc, &votes).is_err());
        let prior = [0, 1]
            .into_iter()
            .map(|i| sign(&keys, &context, &old, i, Phase::Reserve, artifact.tx))
            .collect::<Vec<_>>();
        wrong_rc.reservation_certificate =
            Certificate::collect(&context, &old, Phase::Reserve, artifact.tx, &prior)
                .unwrap()
                .encode()
                .unwrap();
        assert!(attempt(&context, &wrong_rc, &votes).is_err());
        let mut changed = artifact.clone();
        changed.tx[0] ^= 1;
        assert!(attempt(&context, &changed, &votes).is_err());
        let mut candidate = cec_nam::operation::Candidate::decode(&artifact.payment).unwrap();
        candidate.body.fee += 1;
        changed = artifact.clone();
        changed.payment = candidate.encode().unwrap();
        assert!(attempt(&context, &changed, &votes).is_err());
    }

    // This is scheduling evidence only. The immutable row below stands in for
    // an already durable eligible publication; it is deliberately not a valid
    // proof or certificate. Real pending_publications durability/native checks
    // remain covered by the existing store/native tests, not by this clock test.
    pub(super) struct ScriptedLoop {
        pub(super) ready: AtomicBool,
        available: AtomicBool,
        pub(super) jitter: u8,
        retained: PublicationArtifact,
        trace: Mutex<Trace>,
        sleeping: mpsc::Sender<Sleeping>,
    }

    #[derive(Clone, Debug)]
    struct Attempt {
        at: Instant,
        peer_cursor: usize,
        artifact: PublicationArtifact,
        accepted: Option<usize>,
    }

    #[derive(Clone, Debug, Default)]
    struct Trace {
        pages: Vec<(Option<Id>, usize)>,
        attempts: Vec<Attempt>,
    }

    #[derive(Clone, Copy, Debug)]
    struct Sleeping {
        at: Instant,
        until: Instant,
        completed_passes: u32,
        peer_cursor: usize,
    }

    impl ScriptedLoop {
        fn new(jitter: u8) -> (Arc<Self>, mpsc::Receiver<Sleeping>) {
            let (sleeping, receiver) = mpsc::channel(16);
            (
                Arc::new(Self {
                    ready: AtomicBool::new(true),
                    available: AtomicBool::new(false),
                    jitter,
                    retained: PublicationArtifact {
                        tx: [0x54; 32],
                        payment: b"SYNTHETIC_SCHEDULER_PAYMENT".to_vec(),
                        reservation_certificate: b"SYNTHETIC_SCHEDULER_RC".to_vec(),
                    },
                    trace: Mutex::new(Trace::default()),
                    sleeping,
                }),
                receiver,
            )
        }

        pub(super) fn page(
            &self,
            after: Option<Id>,
            limit: usize,
        ) -> cec_api::Result<PendingPublicationPage> {
            let mut trace = self.trace.lock().unwrap();
            assert!(trace.pages.len() < 16, "finite scripted page budget");
            trace.pages.push((after, limit));
            Ok(PendingPublicationPage {
                entries: vec![self.retained.clone()],
                next: None,
            })
        }

        pub(super) async fn relay(
            &self,
            artifact: &PublicationArtifact,
            peer_cursor: usize,
        ) -> cec_api::Result<usize> {
            let index = {
                let mut trace = self.trace.lock().unwrap();
                assert!(trace.attempts.len() < 16, "finite scripted relay budget");
                let index = trace.attempts.len();
                trace.attempts.push(Attempt {
                    at: Instant::now(),
                    peer_cursor,
                    artifact: artifact.clone(),
                    accepted: None,
                });
                index
            };
            tokio::time::sleep(Duration::from_millis(10)).await;
            // relay_one normally returns Ok(0) when every peer reply fails;
            // the unchanged outer loop ignores this count and finishes its scan.
            let accepted = if self.available.load(Ordering::Acquire) {
                3
            } else {
                0
            };
            self.trace.lock().unwrap().attempts[index].accepted = Some(accepted);
            Ok(accepted)
        }

        pub(super) fn sleeping(&self, completed_passes: u32, peer_cursor: usize, until: Instant) {
            self.sleeping
                .try_send(Sleeping {
                    at: Instant::now(),
                    until,
                    completed_passes,
                    peer_cursor,
                })
                .expect("finite scripted sleep-event budget");
        }

        fn trace(&self) -> Trace {
            self.trace.lock().unwrap().clone()
        }
    }

    async fn next_sleep(receiver: &mut mpsc::Receiver<Sleeping>) -> Sleeping {
        timeout(Duration::from_secs(40), receiver.recv())
            .await
            .expect("the actual loop must reach its next bounded sleep")
            .expect("the actual loop must still own its scripted sender")
    }

    fn assert_scans(script: &ScriptedLoop, count: usize, last_accepted: usize) {
        let trace = script.trace();
        assert_eq!(trace.pages.len(), count);
        assert_eq!(trace.attempts.len(), count);
        // Every complete retry scans again from the beginning. The same exact
        // retained row is handed to relay after failure and after availability
        // recovery; no successful vote/receipt is fabricated by the loop test.
        assert!(trace.pages.iter().all(|page| *page == (None, PAGE_SIZE)));
        for (index, attempt) in trace.attempts.iter().enumerate() {
            assert_eq!(attempt.artifact, script.retained);
            assert_eq!(attempt.peer_cursor, index % 3);
            assert_eq!(
                attempt.accepted,
                Some(if index + 1 == count { last_accepted } else { 0 })
            );
        }
    }

    async fn recover_during_sleep(failed_scans: usize, jitter: u8, expected_delay: Duration) {
        let (script, mut receiver) = ScriptedLoop::new(jitter);
        let task = tokio::spawn(run_loop(LoopSource::Script(script.clone())));
        let mut sleeping = None;
        for count in 1..=failed_scans {
            let observed = next_sleep(&mut receiver).await;
            assert_eq!(observed.completed_passes, (count as u32).min(6));
            assert_eq!(observed.peer_cursor, count % 3);
            assert_scans(&script, count, 0);
            sleeping = Some(observed);
        }
        let sleeping = sleeping.unwrap();
        assert_eq!(sleeping.until - sleeping.at, expected_delay);
        // The sleep future is already registered by the actual loop. Readiness
        // and peer availability recover ten milliseconds into that sleep.
        script.ready.store(false, Ordering::Release);
        advance(Duration::from_millis(10)).await;
        script.available.store(true, Ordering::Release);
        script.ready.store(true, Ordering::Release);
        let recovered = Instant::now();

        advance(Duration::from_millis(8358)).await;
        tokio::task::yield_now().await;
        assert_eq!(Instant::now() - recovered, Duration::from_millis(8358));
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_scans(&script, failed_scans, 0);
        assert!(Instant::now() < sleeping.until);

        // Check immediately before the previously recorded due time, then let
        // the real Tokio timer wake the same loop (no manual relay invocation).
        advance(sleeping.until - Instant::now() - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_scans(&script, failed_scans, 0);
        let next = next_sleep(&mut receiver).await;
        let trace = script.trace();
        let attempt = trace.attempts.last().unwrap();
        assert!(attempt.at >= sleeping.until);
        // Tokio's timer wheel has millisecond granularity. This is an explicit
        // clock-test tolerance, not a native/network performance assertion.
        assert!(attempt.at <= sleeping.until + Duration::from_millis(1));
        assert_scans(&script, failed_scans + 1, 3);
        assert_eq!(next.completed_passes, ((failed_scans + 1) as u32).min(6));
        assert_eq!(next.peer_cursor, (failed_scans + 1) % 3);
        assert_eq!(
            next.until - next.at,
            Duration::from_millis(30_000 + u64::from(jitter))
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn retry_loop_preserves_fifth_failed_scan_sleep_after_readiness_recovery() {
        for jitter in [0, 255] {
            recover_during_sleep(5, jitter, Duration::from_millis(16_000 + u64::from(jitter)))
                .await;
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn retry_loop_retains_saturated_sleep_and_identical_item_after_peer_recovery() {
        for jitter in [0, 255] {
            recover_during_sleep(7, jitter, Duration::from_millis(30_000 + u64::from(jitter)))
                .await;
        }
    }

    #[test]
    fn timed_out_prefix_cannot_starve_any_roster_peer_across_scans() {
        // Model the worst case: each five-second attempt polls only its first
        // two futures before cancellation. For n=7, even if two Byzantine
        // peers withhold every reply, all six remotes become the first peer.
        // This verifies scheduling only, not transport or native propagation.
        for remote_count in [0, 1, 2, 3, 6, 10, 30, 63] {
            let mut first_counts = vec![0; remote_count];
            let mut polled_counts = vec![0; remote_count];
            let rounds = remote_count.max(1);
            for cursor in 0..rounds {
                let mut peers = (0..remote_count).collect::<Vec<_>>();
                rotate_peers(&mut peers, cursor);
                if let Some(first) = peers.first() {
                    first_counts[*first] += 1;
                }
                for peer in peers.iter().take(PEER_CONCURRENCY) {
                    polled_counts[*peer] += 1;
                }
            }
            assert!(first_counts.iter().all(|count| *count == 1));
            assert!(polled_counts.iter().all(|count| *count > 0));
        }
        let mut peers = vec![0, 1, 2, 3, 4, 5];
        rotate_peers(&mut peers, 8);
        assert_eq!(peers, [2, 3, 4, 5, 0, 1]);
    }
}
