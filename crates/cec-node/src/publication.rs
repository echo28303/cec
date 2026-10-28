//! Bounded publication availability relay, independent of a complete PC.
//!
//! A retained local PUBLISH vote is the durable eligibility marker. Relay the
//! exact T and one retained valid RC using the existing PUBLISH_REQUEST; the
//! receiver performs its normal complete native validation and durable publish.
//! No new wire type, timeout unlock, certificate import or history pruning.
use crate::{
    Node, collector, error,
    metrics::{Diagnostic, Origin, Outcome, Stage},
    peer,
};
use cec_api::Result;
use cec_core::wire::{Phase, put_bytes};
use cec_ledger::Mode;
use cec_network::fixed;
use cec_store::PublicationArtifact;
use futures::{StreamExt, stream};
use std::{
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
    let roster = Arc::new(node.current_roster()?);
    // A recovery payment never enters the ordinary Publish relay. Durable
    // store selection additionally excludes fenced old publication history.
    peer::cheap_payment(&node, &artifact.payment)?;
    let mut body = Vec::new();
    put_bytes(&mut body, &artifact.payment).map_err(error::core)?;
    put_bytes(&mut body, &artifact.reservation_certificate).map_err(error::core)?;
    let body = Arc::new(body);
    let mut peers = node
        .descriptor
        .members()
        .iter()
        .enumerate()
        .filter(|(index, member)| {
            member.transport_peer_id != node.own_peer && roster.power(*index as u32) > 0
        })
        .map(|(index, member)| (index as u32, member.transport_peer_id))
        .collect::<Vec<_>>();
    rotate_peers(&mut peers, peer_cursor);
    let tx = artifact.tx;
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
                    peer::parse_vote_with_roster(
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
                    Ok::<(), cec_api::Code>(())
                }
                .await;
                (index, origin, result)
            }
        })
        .buffer_unordered(PEER_CONCURRENCY);
    let mut accepted = 0;
    while let Some((index, origin, reply)) = replies.next().await {
        // A failed response does not abort this attempt. A withholding prefix
        // cannot starve later peers across complete scans because their first
        // position rotates. No reply counts before exact signature checks.
        if reply.is_ok() {
            accepted += 1;
        }
        let mut diagnostic =
            Diagnostic::new(Some(tx), Stage::PublicationRelay, origin, Outcome::Started)
                .result(&reply);
        diagnostic.peer_index = Some(index);
        diagnostic.verified_votes = Some(accepted as u32);
        diagnostic.quorum = Some(roster.quorum() as u32);
        node.metrics.diagnostic(diagnostic);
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
    if loop_source!(&node, |node| node.descriptor.mode(), |_script| Mode::Cec) != Mode::Cec {
        return;
    }
    let mut after = None;
    let mut completed_passes = 0u32;
    let mut peer_cursor = 0usize;
    let remote_peers = loop_source!(
        &node,
        |node| node.descriptor.members().len().saturating_sub(1),
        |_script| 3usize
    );
    loop {
        if loop_source!(&node, |node| node.ready.load(Ordering::Acquire), |script| {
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
