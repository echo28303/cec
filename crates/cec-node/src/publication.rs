//! Bounded publication availability relay, independent of a complete PC.
//!
//! A retained local PUBLISH vote is the durable eligibility marker. Relay the
//! exact T and one retained valid RC using the existing PUBLISH_REQUEST; the
//! receiver performs its normal complete native validation and durable publish.
//! No new wire type, timeout unlock, certificate import or history pruning.
use crate::{Node, collector, error, peer};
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
    let mut body = Vec::new();
    put_bytes(&mut body, &artifact.payment).map_err(error::core)?;
    put_bytes(&mut body, &artifact.reservation_certificate).map_err(error::core)?;
    let body = Arc::new(body);
    let mut peers = node
        .descriptor
        .members()
        .iter()
        .enumerate()
        .filter(|(_, member)| member.transport_peer_id != node.own_peer)
        .map(|(index, member)| (index as u32, member.transport_peer_id))
        .collect::<Vec<_>>();
    rotate_peers(&mut peers, peer_cursor);
    let tx = artifact.tx;
    let mut replies = stream::iter(peers)
        .map(|(index, target)| {
            let node = node.clone();
            let body = body.clone();
            async move {
                node.require_ready()?;
                let packet = fixed::encode(
                    &node.context,
                    3,
                    collector::request_id()?,
                    &body,
                    node.descriptor.limits().max_frame_bytes,
                )
                .map_err(error::network)?;
                let reply = node
                    .network
                    .request(target, packet)
                    .await
                    .map_err(error::network)?;
                peer::parse_vote(&node, &reply, index, Phase::Publish, tx)?;
                Ok::<(), cec_api::Code>(())
            }
        })
        .buffer_unordered(PEER_CONCURRENCY);
    let mut accepted = 0;
    while let Some(reply) = replies.next().await {
        // A failed response does not abort this attempt. A withholding prefix
        // cannot starve later peers across complete scans because their first
        // position rotates. No reply counts before exact signature checks.
        if reply.is_ok() {
            accepted += 1;
        }
    }
    Ok(accepted)
}

pub(crate) async fn run(node: Arc<Node>) {
    if node.descriptor.mode() != Mode::Cec {
        return;
    }
    let mut after = None;
    let mut completed_passes = 0u32;
    let mut peer_cursor = 0usize;
    let remote_peers = node.descriptor.members().len().saturating_sub(1);
    loop {
        if node.ready.load(Ordering::Acquire)
            && let Ok(page) = node
                .read(move |node| {
                    node.writer
                        .pending_publications(after, PAGE_SIZE)
                        .map_err(error::store)
                })
                .await
        {
            after = page.next;
            for artifact in page.entries {
                // Cancellation leaves durable T/RC/vote/history intact;
                // the next bounded pass can retry the same exact bytes.
                let _ = tokio::time::timeout(
                    PUBLICATION_DEADLINE,
                    relay_one(node.clone(), &artifact, peer_cursor),
                )
                .await;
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
        let _ = getrandom::fill(&mut jitter);
        let base_ms = (500_u64 << completed_passes).min(30_000);
        tokio::time::sleep(Duration::from_millis(base_ms + u64::from(jitter[0]))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{PEER_CONCURRENCY, rotate_peers};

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
