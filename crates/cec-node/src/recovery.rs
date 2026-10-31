//! Bounded public checkpoint recovery driver. No independent recovery receipt,
//! wallet secrets or mutable private candidate histories cross this interface.
use crate::{Node, collector, error, peer};
use cec_api::{Code, Result};
use cec_core::{
    Id,
    certificate::Certificate,
    recovery_v2::{Candidate, MAX_REPORT_BYTES, Report, Seal},
    wire::{Frame, Reader, put_bytes},
};
use cec_store::RecoveryReportArtifact;
use futures::{FutureExt, StreamExt, stream::FuturesUnordered};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

/// Existing authenticated artifact request (type 6), using a v2-only kind.
pub(crate) const REPORT_ARTIFACT_KIND: u8 = 6;
const REPORT_BUNDLE_PREFIX: &[u8] = b"CEC-RCV2-REPORT-BUNDLE-v1\0";
const PAGE_LIMIT: u16 = 8;

pub(crate) fn enabled(node: &Node) -> Result<()> {
    node.require_network_admission()?;
    if !node.descriptor.recovery_v2_enabled() || node.current_roster()?.authority_tag().is_some() {
        return Err(Code::FastPathDisabled);
    }
    Ok(())
}
/// All values are reconciled with actual envelope/peer prefixes before services
/// start. Global checkpoint, native, durable and HTTP ceilings stay unchanged.
pub(crate) fn startup_bounds(
    descriptor: &cec_ledger::NetworkDescriptor,
    api_body: usize,
    connections: usize,
) -> Result<()> {
    if !descriptor.recovery_v2_enabled() {
        return Ok(());
    }
    let roster = descriptor.roster();
    let resolve = cec_core::recovery_v2::max_resolve_entry_bytes(
        roster,
        descriptor.limits().max_transaction_bytes,
    )
    .map_err(error::core)?;
    let seal =
        cec_core::recovery_v2::max_seal_entry_bytes(descriptor.limits().max_transaction_bytes)
            .map_err(error::core)?;
    let envelope = resolve.max(seal);
    // Peer response has an 83-byte header, u16 status and u32 artifact framing.
    let peer = envelope.checked_add(89).ok_or(Code::Malformed)?;
    let b64 = envelope
        .checked_add(2)
        .and_then(|n| n.checked_div(3))
        .and_then(|n| n.checked_mul(4))
        .ok_or(Code::Malformed)?;
    if peer > descriptor.limits().max_frame_bytes
        || envelope > descriptor.limits().max_checkpoint_bytes
        || descriptor.limits().max_checkpoint_bytes > 16 * 1024 * 1024
        || descriptor.limits().max_checkpoint_transactions > 1024
        || envelope > 32 * 1024 * 1024
        || envelope > 64 * 1024 * 1024
        || b64.checked_add(1024).is_none_or(|n| n > api_body)
        || connections
            .checked_mul(api_body)
            .is_none_or(|n| n > 32 * 1024 * 1024)
        || b64.checked_add(1024).is_none_or(|n| n > 64 * 1024 * 1024)
    {
        return Err(Code::Malformed);
    }
    Ok(())
}
fn bundle_bound(node: &Node) -> Result<usize> {
    let candidate = node
        .descriptor
        .limits()
        .max_transaction_bytes
        .checked_add(Certificate::max_size(node.descriptor.roster()).map_err(error::core)?)
        .and_then(|n| n.checked_add(40))
        .ok_or(Code::Malformed)?;
    candidate
        .checked_mul(cec_core::protocol::MAX_INPUT_NULLIFIERS)
        .and_then(|n| n.checked_add(REPORT_BUNDLE_PREFIX.len() + 8 + MAX_REPORT_BYTES))
        .ok_or(Code::Malformed)
}

pub(crate) fn encode_report_artifact(
    node: &Node,
    artifact: &RecoveryReportArtifact,
) -> Result<Vec<u8>> {
    enabled(node)?;
    if artifact.candidates.len() > artifact.report.scope.len() {
        return Err(Code::Malformed);
    }
    let mut bytes = REPORT_BUNDLE_PREFIX.to_vec();
    put_bytes(&mut bytes, &artifact.report.encode().map_err(error::core)?).map_err(error::core)?;
    bytes.extend_from_slice(&(artifact.candidates.len() as u32).to_le_bytes());
    for candidate in &artifact.candidates {
        bytes.extend_from_slice(&candidate.id);
        put_bytes(&mut bytes, &candidate.payment).map_err(error::core)?;
        put_bytes(
            &mut bytes,
            &candidate.reserve.encode().map_err(error::core)?,
        )
        .map_err(error::core)?;
    }
    if bytes.len() > bundle_bound(node)? {
        return Err(Code::Malformed);
    }
    Ok(bytes)
}

fn decode_report_artifact(node: &Node, bytes: &[u8]) -> Result<RecoveryReportArtifact> {
    decode_report_bundle(
        &node.context,
        node.descriptor.roster(),
        bundle_bound(node)?,
        bytes,
    )
}
fn decode_report_bundle(
    context: &cec_core::wire::Context,
    roster: &cec_core::certificate::Roster,
    max: usize,
    bytes: &[u8],
) -> Result<RecoveryReportArtifact> {
    let mut r = Reader::new(bytes, max).map_err(error::core)?;
    if r.take(REPORT_BUNDLE_PREFIX.len()).map_err(error::core)? != REPORT_BUNDLE_PREFIX {
        return Err(Code::Malformed);
    }
    let report = Report::decode(r.bytes(MAX_REPORT_BYTES).map_err(error::core)?, context)
        .map_err(error::core)?;
    let count = r.u32().map_err(error::core)? as usize;
    if count > cec_core::protocol::MAX_INPUT_NULLIFIERS {
        return Err(Code::Malformed);
    }
    let mut candidates = Vec::with_capacity(count);
    for _ in 0..count {
        let id = r.fixed().map_err(error::core)?;
        let payment = r.bytes(max).map_err(error::core)?.to_vec();
        let reserve = Certificate::decode(
            r.bytes(Certificate::max_size(roster).map_err(error::core)?)
                .map_err(error::core)?,
            roster,
        )
        .map_err(error::core)?;
        candidates.push(Candidate {
            id,
            payment,
            reserve,
        });
    }
    r.finish().map_err(error::core)?;
    Ok(RecoveryReportArtifact { report, candidates })
}

pub(crate) async fn submit_seal(node: Arc<Node>, payment_b64: String) -> Result<Value> {
    enabled(&node)?;
    node.require_ready()?;
    let payment = cec_api::decode(&payment_b64, node.descriptor.limits().max_transaction_bytes)?;
    peer::cheap_payment_for(&node, &payment, 2)?;
    let seal = Seal {
        context: node.context,
        payment: payment.clone(),
    };
    let seal_id = seal.id().map_err(error::core)?;
    let existing = node
        .read(move |node| {
            let ledger = node.writer.snapshot().map_err(error::store)?;
            Ok(ledger
                .recovery_seal(&seal_id)
                .map(|seal| seal.first_height()))
        })
        .await?;
    if let Some(height) = existing {
        return Ok(
            json!({"tx_id_hex":hex::encode(cec_crypto::transaction_id(&payment)),"seal_id_hex":hex::encode(seal_id),"status":"SEALED","seal_height":height,"receipt_available":false}),
        );
    }
    node.validate_observed_for(payment.clone(), 2)
        .await
        .map_err(|(code, _)| code)?;
    let entry = seal.encode_entry().map_err(error::core)?;
    node.engine.submit(&entry).await?;
    Ok(
        json!({"tx_id_hex":hex::encode(cec_crypto::transaction_id(&payment)),"seal_id_hex":hex::encode(seal_id),"status":"PENDING_UNKNOWN","receipt_available":false}),
    )
}

pub(crate) async fn work(node: Arc<Node>, after: Option<Id>, limit: u16) -> Result<Value> {
    enabled(&node)?;
    if limit == 0 || limit > PAGE_LIMIT {
        return Err(Code::Malformed);
    }
    let page = node
        .read(move |node| {
            node.writer
                .pending_recovery_work(after, usize::from(limit))
                .map_err(error::store)
        })
        .await?;
    let entries=page.entries.into_iter().map(|entry|json!({"seal_id_hex":hex::encode(entry.seal_id),"payment_b64":cec_api::encode(&entry.payment),"scope_hex":entry.scope.iter().map(hex::encode).collect::<Vec<_>>(),"first_height":entry.first_height})).collect::<Vec<_>>();
    Ok(json!({"work":entries,"next_seal_id_hex":page.next.map(hex::encode)}))
}
pub(crate) async fn report(node: Arc<Node>, seal_id: Id) -> Result<Value> {
    enabled(&node)?;
    let artifact = node
        .clone()
        .blocking(move || node.writer.recovery_report(seal_id).map_err(error::store))
        .await?;
    report_json(seal_id, &artifact)
}

pub(crate) fn report_json(seal_id: Id, artifact: &RecoveryReportArtifact) -> Result<Value> {
    Ok(
        json!({"seal_id_hex":hex::encode(seal_id),"report_b64":cec_api::encode(&artifact.report.encode().map_err(error::core)?),"candidates":artifact.candidates.iter().map(|candidate|Ok(json!({"candidate_id_hex":hex::encode(candidate.id),"payment_b64":cec_api::encode(&candidate.payment),"reserve_b64":cec_api::encode(&candidate.reserve.encode().map_err(error::core)?)}))).collect::<Result<Vec<_>>>()?}),
    )
}

/// A report counts only after its entire attachment set is authenticated. A bad
/// responder therefore cannot occupy one of the q report slots.
fn report_identity(
    context: &cec_core::wire::Context,
    roster: &cec_core::certificate::Roster,
    seal_id: Id,
    signer: u32,
    report: &Report,
) -> Result<()> {
    if report.signer != signer || report.seal_id != seal_id {
        return Err(Code::InvalidCertificate);
    }
    report.verify(context, roster).map_err(error::core)
}
fn validate_artifact(
    node: &Node,
    seal_id: Id,
    signer: u32,
    artifact: &RecoveryReportArtifact,
) -> Result<()> {
    report_identity(
        &node.context,
        node.descriptor.roster(),
        seal_id,
        signer,
        &artifact.report,
    )?;
    let ledger = node.writer.snapshot().map_err(error::store)?;
    if ledger.swap_record(&seal_id).is_some() {
        return ledger
            .validate_swap_report(
                &node.writer.crypto(),
                &seal_id,
                &artifact.report,
                &artifact.candidates,
            )
            .map_err(error::ledger);
    }
    ledger
        .validate_recovery_report(
            &node.writer.crypto(),
            &seal_id,
            &artifact.report,
            &artifact.candidates,
        )
        .map_err(error::ledger)?;
    Ok(())
}
fn merge_artifact(
    reports: &mut BTreeMap<u32, Report>,
    candidates: &mut BTreeMap<Id, Candidate>,
    artifact: RecoveryReportArtifact,
) -> Result<()> {
    if let Some(previous) = reports.get(&artifact.report.signer) {
        if previous != &artifact.report {
            return Err(Code::InvalidCertificate);
        }
        return Ok(());
    }
    // Different valid RC byte strings for the identical native candidate carry
    // equivalent authority; retain the first attachment without rewriting history.
    if artifact.candidates.iter().any(|candidate| {
        candidates
            .get(&candidate.id)
            .is_some_and(|old| old.payment != candidate.payment)
    }) {
        return Err(Code::InvalidCertificate);
    }
    for candidate in artifact.candidates {
        candidates.entry(candidate.id).or_insert(candidate);
    }
    reports.insert(artifact.report.signer, artifact.report);
    Ok(())
}
async fn fetch_report(
    node: Arc<Node>,
    seal_id: Id,
    index: u32,
    peer_id: libp2p::PeerId,
) -> Result<RecoveryReportArtifact> {
    let artifact = if peer_id == node.own_peer {
        let writer = node.writer.clone();
        node.collector_blocking(move || writer.recovery_report(seal_id).map_err(error::store))
            .await
    } else {
        async {
            let mut body = seal_id.to_vec();
            body.push(REPORT_ARTIFACT_KIND);
            let raw = cec_network::fixed::encode(
                &node.context,
                6,
                collector::request_id()?,
                &body,
                node.descriptor.limits().max_frame_bytes,
            )
            .map_err(error::network)?;
            let response = node
                .network
                .request(peer_id, raw)
                .await
                .map_err(error::network)?;
            let frame = Frame::decode(
                &response,
                &node.context,
                node.descriptor.limits().max_frame_bytes,
            )
            .map_err(error::core)?;
            if frame.message_type == 10 {
                let mut status = Reader::new(frame.body, 2).map_err(error::core)?;
                let code = Code::try_from(status.u16().map_err(error::core)?)?;
                status.finish().map_err(error::core)?;
                return Err(code);
            }
            if frame.message_type != 7 {
                return Err(Code::Malformed);
            }
            let mut r = Reader::new(frame.body, node.descriptor.limits().max_frame_bytes)
                .map_err(error::core)?;
            if r.u16().map_err(error::core)? != 1 {
                return Err(Code::NotFound);
            }
            let artifact =
                decode_report_artifact(&node, r.bytes(bundle_bound(&node)?).map_err(error::core)?)?;
            r.finish().map_err(error::core)?;
            Ok(artifact)
        }
        .await
    }?;
    let worker = node.clone();
    let artifact = node
        .collector_blocking(move || {
            validate_artifact(&worker, seal_id, index, &artifact)?;
            Ok(artifact)
        })
        .await?;
    Ok::<_, Code>(artifact)
}
pub(crate) async fn collect(node: Arc<Node>, seal_id: Id) -> Result<(Vec<Report>, Vec<Candidate>)> {
    enabled(&node)?;
    let q = node.descriptor.roster().quorum();
    let n = node.descriptor.roster().len();
    collect_validated(n, q, move |signer| {
        let peer_id = node.descriptor.members()[signer as usize].transport_peer_id;
        fetch_report(node.clone(), seal_id, signer, peer_id)
    })
    .await
}
async fn collect_validated<F, Fut>(
    n: usize,
    q: usize,
    fetch: F,
) -> Result<(Vec<Report>, Vec<Candidate>)>
where
    F: Fn(u32) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = Result<RecoveryReportArtifact>> + Send + 'static,
{
    let mut reports = BTreeMap::new();
    let mut candidates = BTreeMap::new();
    let mut attempts = vec![1usize; n];
    let mut jobs = FuturesUnordered::new();
    for index in 0..n {
        let fetch = fetch.clone();
        jobs.push(async move { (index as u32, fetch(index as u32).await) }.boxed());
    }
    // Busy responses get finite delayed retries while other peers remain in
    // flight. Never wait for every roster member before retrying missing work:
    // q honest successes can finish despite delayed/offline Byzantine peers.
    while let Some((signer, result)) = jobs.next().await {
        let artifact = match result {
            Ok(artifact) => artifact,
            Err(Code::Busy) if attempts[signer as usize] < n => {
                attempts[signer as usize] += 1;
                let fetch = fetch.clone();
                jobs.push(
                    async move {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        (signer, fetch(signer).await)
                    }
                    .boxed(),
                );
                continue;
            }
            Err(_) => continue,
        };
        if merge_artifact(&mut reports, &mut candidates, artifact).is_err() {
            continue;
        }
        if reports.len() == q {
            return Ok((
                reports.into_values().collect(),
                candidates.into_values().collect(),
            ));
        }
    }
    Err(Code::Unavailable)
}

pub(crate) async fn resolve(node: Arc<Node>, seal_id: Id) -> Result<Value> {
    enabled(&node)?;
    node.require_ready()?;
    let _collector_permit = node
        .recovery_collectors
        .clone()
        .try_acquire_owned()
        .map_err(|_| Code::Busy)?;
    // Existing bounded verification permits cover explicit and retained drivers.
    // The caller holds no permit while awaiting peer I/O.
    let (reports, candidates) =
        tokio::time::timeout(Duration::from_secs(30), collect(node.clone(), seal_id))
            .await
            .map_err(|_| Code::Unavailable)??;
    let worker = node.clone();
    let entry = node
        .collector_blocking(move || {
            let ledger = worker.writer.snapshot().map_err(error::store)?;
            let resolve = ledger
                .build_recovery_resolve(&worker.writer.crypto(), &seal_id, reports, candidates)
                .map_err(error::ledger)?;
            resolve.encode_entry().map_err(error::core)
        })
        .await?;
    node.engine.submit(&entry).await?;
    Ok(
        json!({"seal_id_hex":hex::encode(seal_id),"status":"RESOLUTION_PENDING","receipt_available":false}),
    )
}

/// A bounded cursor revisits retained committed public work after collector loss.
/// Exactly one active recovery per node, with bounded backoff and fair paging.
pub(crate) async fn drive(node: Arc<Node>) {
    if !node.descriptor.recovery_v2_enabled() {
        return;
    }
    let mut after = None;
    let mut attempts: BTreeMap<Id, (u8, Instant)> = BTreeMap::new();
    loop {
        if node.require_ready().is_ok() {
            if let Ok(page) = node
                .read(move |node| {
                    node.writer
                        .pending_recovery_work(after, usize::from(PAGE_LIMIT))
                        .map_err(error::store)
                })
                .await
            {
                after = page.next;
                for entry in page.entries {
                    if !attempts.contains_key(&entry.seal_id) && attempts.len() >= 128 {
                        attempts.pop_first();
                    }
                    let state = attempts.entry(entry.seal_id).or_insert((0, Instant::now()));
                    if Instant::now() < state.1 {
                        continue;
                    }
                    state.0 = state.0.saturating_add(1).min(5);
                    state.1 = Instant::now() + Duration::from_millis(500_u64 << state.0);
                    let _ = resolve(node.clone(), entry.seal_id).await;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_core::{
        certificate::{Roster, Vote},
        wire::{Context, Phase},
    };
    use libp2p::identity;
    fn setup() -> (Context, Vec<identity::Keypair>, Roster) {
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let keys = (0..4)
            .map(|_| identity::Keypair::generate_ed25519())
            .collect::<Vec<_>>();
        let roster = Roster::from_keys(
            &keys
                .iter()
                .map(|key| key.public().try_into_ed25519().unwrap().to_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        (context, keys, roster)
    }
    fn signed_report(
        context: Context,
        key: &identity::Keypair,
        signer: u32,
        candidates: Vec<Id>,
    ) -> Report {
        let mut report = Report {
            context,
            seal_id: [4; 32],
            seal_height: 1,
            scope: vec![[5; 32], [6; 32]],
            signer,
            candidates,
            signature: [0; 64],
        };
        report.signature = key
            .sign(&report.statement().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        report
    }
    #[tokio::test]
    async fn collector_retries_busy_without_waiting_for_offline_roster_member() {
        let (context, keys, roster) = setup();
        let honest = keys
            .iter()
            .enumerate()
            .map(|(index, key)| signed_report(context, key, index as u32, vec![]))
            .collect::<Vec<_>>();
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = requests.clone();
        let transcript = tokio::time::timeout(
            Duration::from_secs(1),
            collect_validated(4, 3, move |signer| {
                let report = honest[signer as usize].clone();
                let counted = counted.clone();
                let roster = roster.clone();
                async move {
                    if signer == 3 {
                        return std::future::pending().await;
                    }
                    if signer == 0
                        && counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0
                    {
                        return Err(Code::Busy);
                    }
                    report_identity(&context, &roster, [4; 32], signer, &report)?;
                    Ok(RecoveryReportArtifact {
                        report,
                        candidates: vec![],
                    })
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(transcript.0.len(), 3);
        assert!(transcript.1.is_empty());
        assert_eq!(requests.load(std::sync::atomic::Ordering::Relaxed), 2);
    }
    #[tokio::test]
    async fn malformed_responder_does_not_prevent_three_authentic_reports() {
        let (context, keys, roster) = setup();
        let reports = keys
            .iter()
            .enumerate()
            .map(|(index, key)| signed_report(context, key, index as u32, vec![]))
            .collect::<Vec<_>>();
        let transcript = collect_validated(4, 3, move |signer| {
            let mut report = reports[signer as usize].clone();
            let roster = roster.clone();
            async move {
                if signer == 0 {
                    report.signature[0] ^= 1;
                }
                report_identity(&context, &roster, [4; 32], signer, &report)?;
                Ok(RecoveryReportArtifact {
                    report,
                    candidates: vec![],
                })
            }
        })
        .await
        .unwrap();
        assert_eq!(
            transcript
                .0
                .iter()
                .map(|report| report.signer)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
    }
    #[test]
    fn report_bundle_rejects_oversized_count_trailing_and_truncated_bytes() {
        let (context, keys, roster) = setup();
        let report = signed_report(context, &keys[0], 0, vec![]);
        let mut bytes = REPORT_BUNDLE_PREFIX.to_vec();
        put_bytes(&mut bytes, &report.encode().unwrap()).unwrap();
        let count_offset = bytes.len();
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let artifact = decode_report_bundle(&context, &roster, 1024, &bytes).unwrap();
        assert_eq!(artifact.report, report);
        assert!(artifact.candidates.is_empty());
        let mut malformed = bytes.clone();
        malformed[count_offset..].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            decode_report_bundle(&context, &roster, 1024, &malformed),
            Err(Code::Malformed)
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            decode_report_bundle(&context, &roster, 1024, &trailing),
            Err(Code::Malformed)
        );
        assert!(decode_report_bundle(&context, &roster, 1024, &bytes[..bytes.len() - 1]).is_err());
        assert!(decode_report_bundle(&context, &roster, bytes.len() - 1, &bytes).is_err());
        let mut response = peer::response_body(1, &bytes).unwrap();
        let max = 83 + response.len();
        let frame = cec_network::fixed::encode(&context, 7, [9; 16], &response, max).unwrap();
        assert_eq!(frame.len(), max + 4);
        response.push(0);
        assert!(cec_network::fixed::encode(&context, 7, [9; 16], &response, max).is_err());
    }
    #[test]
    fn invalid_reports_do_not_occupy_honest_quorum_slots() {
        let (context, keys, roster) = setup();
        let mut reports = BTreeMap::new();
        let mut candidates = BTreeMap::new();
        let valid = signed_report(context, &keys[0], 0, vec![]);
        let mut bad = valid.clone();
        bad.signature[0] ^= 1;
        let mut foreign = valid.clone();
        foreign.seal_id = [9; 32];
        for report in [bad, foreign] {
            assert!(report_identity(&context, &roster, [4; 32], 0, &report).is_err());
        }
        for (index, key) in keys.iter().take(roster.quorum()).enumerate() {
            let report = signed_report(context, key, index as u32, vec![]);
            report_identity(&context, &roster, [4; 32], index as u32, &report).unwrap();
            merge_artifact(
                &mut reports,
                &mut candidates,
                RecoveryReportArtifact {
                    report,
                    candidates: vec![],
                },
            )
            .unwrap();
        }
        assert_eq!(reports.len(), roster.quorum());
        assert!(candidates.is_empty());
    }
    fn rc(
        context: &Context,
        keys: &[identity::Keypair],
        roster: &Roster,
        tx: Id,
        indices: &[usize],
    ) -> Certificate {
        let votes = indices
            .iter()
            .map(|&index| Vote {
                phase: Phase::Reserve,
                tx,
                signer: index as u32,
                signature: keys[index]
                    .sign(&context.statement(Phase::Reserve, tx))
                    .unwrap()
                    .try_into()
                    .unwrap(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(context, roster, Phase::Reserve, tx, &votes).unwrap()
    }
    #[test]
    fn equivalent_valid_reservation_certificates_merge_for_identical_native_bytes() {
        let (context, keys, roster) = setup();
        let payment = context.header(1).to_vec();
        let tx = cec_crypto::transaction_id(&payment);
        let first = rc(&context, &keys, &roster, tx, &[0, 1, 2]);
        let second = rc(&context, &keys, &roster, tx, &[0, 1, 3]);
        assert_ne!(first.encode().unwrap(), second.encode().unwrap());
        first.verify(&context, &roster).unwrap();
        second.verify(&context, &roster).unwrap();
        let mut reports = BTreeMap::new();
        let mut candidates = BTreeMap::new();
        for (index, reserve) in [first.clone(), second].into_iter().enumerate() {
            let report = signed_report(context, &keys[index], index as u32, vec![tx]);
            merge_artifact(
                &mut reports,
                &mut candidates,
                RecoveryReportArtifact {
                    report,
                    candidates: vec![Candidate {
                        id: tx,
                        payment: payment.clone(),
                        reserve,
                    }],
                },
            )
            .unwrap();
        }
        assert_eq!(reports.len(), 2);
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[&tx].reserve.encode().unwrap(),
            first.encode().unwrap()
        );
    }
    #[test]
    fn equivocating_report_is_refused_without_mutating_existing_transcript() {
        let (context, keys, _) = setup();
        let original = signed_report(context, &keys[0], 0, vec![]);
        let mut reports = BTreeMap::new();
        let mut candidates = BTreeMap::new();
        merge_artifact(
            &mut reports,
            &mut candidates,
            RecoveryReportArtifact {
                report: original.clone(),
                candidates: vec![],
            },
        )
        .unwrap();
        let mut conflicting = original.clone();
        conflicting.seal_height = 2;
        conflicting.signature = keys[0]
            .sign(&conflicting.statement().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            merge_artifact(
                &mut reports,
                &mut candidates,
                RecoveryReportArtifact {
                    report: conflicting,
                    candidates: vec![]
                }
            ),
            Err(Code::InvalidCertificate)
        );
        assert_eq!(reports[&0], original);
        assert!(candidates.is_empty());
    }
}
