//! Ordinary collector component regression using low_disk_tests' fresh n4/q3
//! genuine lab fixture, real durable writers and authenticated loopback peers.
//! Gates only schedule readiness; they cannot inject votes, receipts or keys.
//! No native engine or coherent native readiness observation is claimed.
use super::*;
use crate::{admission, collector};
use futures::FutureExt;
use std::sync::{OnceLock, atomic::Ordering};
use tokio::{sync::Notify, task::JoinHandle};

type GateKey = (usize, Id);
static GATES: OnceLock<Mutex<BTreeMap<GateKey, Arc<Gate>>>> = OnceLock::new();
#[derive(Default)]
struct Observed {
    rounds: Vec<u8>,
    round_times: Vec<std::time::Instant>,
    receipts: Vec<Vec<u8>>,
    signing: Option<Vec<Option<Vec<u8>>>>,
}
struct Gate {
    reached: Notify,
    release: Notify,
    resume_rounds: bool,
    lose_retention: bool,
    pause_anchor: bool,
    submit_validation: bool,
    financial_pause: std::sync::atomic::AtomicBool,
    nfs: Vec<Id>,
    observed: Mutex<Observed>,
}
struct Installed(GateKey);
impl Drop for Installed {
    fn drop(&mut self) {
        if let Ok(mut gates) = GATES.get().unwrap().lock() {
            if let Some(gate) = gates.remove(&self.0) {
                gate.release.notify_one();
            }
        }
    }
}
fn selected(node: &Node, tx: Id) -> Option<Arc<Gate>> {
    GATES
        .get()?
        .lock()
        .ok()?
        .get(&(node as *const Node as usize, tx))
        .cloned()
}
fn install(
    node: &Node,
    tx: Id,
    nfs: Vec<Id>,
    resume_rounds: bool,
    lose_retention: bool,
    pause_anchor: bool,
    submit_validation: bool,
) -> (Installed, Arc<Gate>) {
    let key = (node as *const Node as usize, tx);
    let gate = Arc::new(Gate {
        reached: Notify::new(),
        release: Notify::new(),
        resume_rounds,
        lose_retention,
        pause_anchor,
        submit_validation,
        financial_pause: std::sync::atomic::AtomicBool::new(false),
        nfs,
        observed: Mutex::new(Observed::default()),
    });
    assert!(
        GATES
            .get_or_init(Mutex::default)
            .lock()
            .unwrap()
            .insert(key, gate.clone())
            .is_none()
    );
    (Installed(key), gate)
}
pub(crate) fn financial_pause(node: &Node, tx: Id) -> bool {
    selected(node, tx).is_some_and(|gate| gate.financial_pause.load(Ordering::Acquire))
}
pub(crate) async fn after_submit_validation(node: &Node, tx: Id) {
    if let Some(gate) = selected(node, tx).filter(|gate| gate.submit_validation) {
        gate.reached.notify_one();
        gate.release.notified().await;
    }
}
pub(crate) async fn after_retained(node: &Node, tx: Id) {
    if let Some(gate) = selected(node, tx) {
        gate.reached.notify_one();
        gate.release.notified().await;
    }
}
pub(crate) fn before_round(node: &Node, tx: Id, attempt: u8) {
    if let Some(gate) = selected(node, tx) {
        {
            let mut observed = gate.observed.lock().unwrap();
            observed.rounds.push(attempt);
            observed.round_times.push(std::time::Instant::now());
        }
        if attempt > 0 && gate.resume_rounds {
            // A test-local monitor stand-in, using the real generation guard.
            // Guard cancellation alone never resumes admission.
            if gate.pause_anchor {
                let token = node.anchor_sync.admission.recovery_token().unwrap();
                assert!(node.anchor_sync.admission.resume(token));
            }
            node.set_ready(true).expect("READY_PUBLICATION");
        }
    }
}
fn signing(node: &Node, tx: Id, nfs: &[Id]) -> TestResult<Vec<Option<Vec<u8>>>> {
    // artifact() deliberately does not expose certified_owner. Preserve exact
    // supported durable rows AND require authentic local signed publication
    // ownership of this verified original complete-input payment; no raw-owner-row
    // snapshot claim is made by this component.
    let mut records = Vec::new();
    let signer = node
        .descriptor
        .members()
        .iter()
        .position(|member| member.transport_peer_id == node.own_peer)
        .ok_or("LOCAL_SIGNER_NOT_IN_ROSTER")? as u32;
    for (family, kind, phase) in [
        ("reserve_votes", ArtifactKind::ReserveVote, Phase::Reserve),
        ("publish_votes", ArtifactKind::PublishVote, Phase::Publish),
    ] {
        let persisted = node.writer.artifact(family, &tx)?;
        let mut votes = node.writer.artifacts(kind, tx, 1)?;
        assert_eq!(votes.len(), 1, "ORIGINAL_LOCAL_SIGNED_VOTE_REQUIRED");
        let bytes = votes.pop().ok_or("ORIGINAL_LOCAL_SIGNED_VOTE_MISSING")?;
        let vote = Vote::decode(&bytes)?;
        assert!(
            vote.signer == signer && vote.phase == phase && vote.tx == tx,
            "ORIGINAL_LOCAL_SIGNED_VOTE_BINDING"
        );
        node.descriptor.roster().verify_vote(&node.context, &vote)?;
        let mut expected_row = vec![1, 1];
        expected_row.extend(node.context.statement(phase, tx));
        expected_row.extend(&bytes);
        assert!(
            persisted.as_deref() == Some(expected_row.as_slice()),
            "EXACT_DURABLE_SIGNED_VOTE_ROW"
        );
        records.push(persisted);
        records.push(Some(bytes));
    }
    for nf in nfs {
        let owner = node.writer.artifact("reserve_history", nf)?;
        assert!(
            owner.as_deref() == Some(tx.as_slice()),
            "ORIGINAL_INPUT_RESERVATION_OWNER"
        );
        records.push(owner);
    }
    let payment = node
        .writer
        .artifacts(ArtifactKind::Payment, tx, 1)?
        .pop()
        .ok_or("ORIGINAL_DURABLE_PAYMENT_MISSING")?;
    let ledger = node.writer.snapshot()?;
    let verified = ledger.verify_payment(&node.writer.crypto(), &payment)?;
    assert!(
        verified.tx_id() == &tx && verified.nullifiers() == nfs,
        "ORIGINAL_SIGNED_PUBLICATION_INPUT_OWNERSHIP"
    );
    let rc = node
        .writer
        .artifacts(ArtifactKind::ReservationCertificate, tx, 1)?
        .pop()
        .ok_or("ORIGINAL_DURABLE_RESERVATION_CERTIFICATE_MISSING")?;
    let certificate = Certificate::decode(&rc, node.descriptor.roster())?
        .verify(&node.context, node.descriptor.roster())?;
    assert!(
        certificate.phase() == Phase::Reserve && certificate.tx_id() == tx,
        "ORIGINAL_SIGNED_PUBLICATION_RESERVATION_BINDING"
    );
    records.push(Some(payment));
    records.push(Some(rc));
    Ok(records)
}
pub(crate) fn before_retention(node: &Node, tx: Id, receipt: &[u8]) {
    if let Some(gate) = selected(node, tx) {
        let mut observed = gate.observed.lock().unwrap();
        observed.receipts.push(receipt.to_vec());
        if observed.receipts.len() == 1 {
            observed.signing = Some(signing(node, tx, &gate.nfs).expect("SIGNING_HISTORY_READ"));
            if gate.financial_pause.load(Ordering::Acquire)
                && node
                    .writer
                    .artifacts(ArtifactKind::Receipt, tx, 1)
                    .unwrap()
                    .is_empty()
            {
                // The original RC and all genuine votes now exist, but this
                // first complete receipt has not yet been retained. RC-only
                // knowledge cannot pass the financial-pause admission gate.
                let payment = node.decode_receipt(receipt).unwrap().payment;
                assert_eq!(
                    node.require_submission_ready(payment, tx),
                    Err(Code::NotReady)
                );
            }
            if gate.lose_retention {
                if gate.pause_anchor {
                    drop(
                        node.anchor_sync
                            .admission
                            .begin()
                            .expect("PAUSE_BEFORE_RETENTION"),
                    );
                    assert!(node.anchor_sync.admission.paused());
                } else {
                    node.set_ready(false).expect("READY_PUBLICATION");
                }
            }
        }
    }
}
fn ordinary_cleanup(node: &Node, tx: Id, result: cec_api::Result<()>) {
    // The collector task's scoped lease owns scheduling cleanup. This helper
    // mirrors only runtime's result observation; it never releases a live ID.
    if let Ok(mut failed) = node.failures.lock() {
        if let Err(code) = result {
            if failed.len() >= 128 {
                failed.pop_first();
            }
            failed.insert(tx, code);
        } else {
            failed.remove(&tx);
        }
    }
}
async fn submit_pending(node: &Arc<Node>, payment: &[u8]) -> TestResult {
    let admitted = crate::assert_json_response(
        node.clone()
            .api(
                Request::SubmitPayment {
                    payment_b64: cec_api::encode(payment),
                },
                None,
            )
            .await,
    )
    .into_result()?;
    assert_eq!(admitted["status"], "PENDING_UNKNOWN");
    Ok(())
}
async fn submitted_packet(node: &Arc<Node>, payment: &[u8]) -> TestResult<admission::Lease> {
    submit_pending(node, payment).await?;
    let lease = tokio::time::timeout(Duration::from_secs(5), node.next_admitted()).await??;
    assert!(
        lease.checked().bytes.as_ref() == payment,
        "ORIGINAL_PAYMENT_BYTES"
    );
    Ok(lease)
}

struct CollectorTask(JoinHandle<cec_api::Result<()>>);
impl Drop for CollectorTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl CollectorTask {
    async fn finish(mut self, bound: Duration) -> TestResult<cec_api::Result<()>> {
        match tokio::time::timeout(bound, &mut self.0).await {
            Ok(joined) => Ok(joined?),
            Err(timeout) => {
                self.0.abort();
                let _ = (&mut self.0).await;
                Err(timeout.into())
            }
        }
    }
}
async fn collect_at_gate(
    node: &Arc<Node>,
    lease: admission::Lease,
    gate: &Gate,
) -> TestResult<CollectorTask> {
    let collector_node = node.clone();
    let mut job = CollectorTask(tokio::spawn(async move {
        let packet = lease.checked().bytes.to_vec();
        admission::ACTIVE_LEASE
            .scope(lease, collector::collect(collector_node, packet))
            .await
    }));
    if let Err(timeout) =
        tokio::time::timeout(Duration::from_secs(5), gate.reached.notified()).await
    {
        job.0.abort();
        let _ = (&mut job.0).await;
        return Err(timeout.into());
    }
    Ok(job)
}
pub(crate) fn joins_phase_jobs(node: &Node, tx: Id) -> bool {
    selected(node, tx).is_some()
}

fn counters(node: &Node, submitted: u64, complete: u64, unresolved: u64) {
    assert_eq!(node.metrics.submitted.load(Ordering::Relaxed), submitted);
    assert_eq!(node.metrics.complete.load(Ordering::Relaxed), complete);
    assert_eq!(node.metrics.unresolved.load(Ordering::Relaxed), unresolved);
}

// Reuse actual generated fixture identities; all peers run production peer::handle
// with their own durable writer. No certificate or vote comes from these gates.
async fn networks(
    template: &Node,
    writers: &[Arc<DurableWriter>],
    configs: &[runtime::Config],
) -> TestResult<(
    Vec<fixed::RunningNetwork>,
    Vec<Arc<Node>>,
    Vec<JoinHandle<()>>,
)> {
    let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse()?;
    let mut networks = Vec::new();
    for config in configs {
        let mut bytes = Vec::new();
        private_file(&config.transport_key, 4096)?
            .take(4097)
            .read_to_end(&mut bytes)?;
        assert!(bytes.len() <= 4096);
        let key = identity::Keypair::from_protobuf_encoding(&bytes)?;
        bytes.fill(0);
        networks.push(
            fixed::start(
                key,
                fixed::NetworkConfig {
                    context: template.context,
                    peers: template
                        .descriptor
                        .members()
                        .iter()
                        .map(|m| (m.transport_peer_id, loopback.clone()))
                        .collect(),
                    max_frame: template.descriptor.limits().max_frame_bytes,
                    max_inflight: 8,
                    max_per_peer: 4,
                    request_timeout: Duration::from_secs(2),
                },
            )
            .await?,
        );
    }
    for network in &networks {
        for (i, remote) in networks.iter().enumerate() {
            network.handle.set_route(
                template.descriptor.members()[i].transport_peer_id,
                remote.listen_address.clone(),
            )?;
        }
    }
    let mut nodes = Vec::new();
    for (i, network) in networks.iter().enumerate() {
        nodes.push(Arc::new(Node {
            writer: writers[i].clone(),
            genesis: template.genesis.clone(),
            descriptor: template.descriptor.clone(),
            context: template.context,
            own_peer: template.descriptor.members()[i].transport_peer_id,
            network: network.handle.clone(),
            engine: Engine {
                address: "127.0.0.1:0".parse()?,
                max_response: 1024,
                expected_chain_id: template.genesis.ledger().chain_id(),
                expected_node_id: configs[i].engine_node_id.clone(),
            },
            ready: AtomicBool::new(true),
            b06_financial: None,
            awaiting_a8_financial_binding: AtomicBool::new(false),
            // Two bounded verification slots let actual exact handlers overlap;
            // collector capacity stays one throughout this fixture.
            workers: Arc::new(Semaphore::new(if i == 0 { 2 } else { 1 })),
            fee_collectors: Arc::new(Semaphore::new(1)),
            readers: Arc::new(Semaphore::new(if i == 0 { 2 } else { 1 })),
            admission: admission::Registry::new(&template.descriptor, 4, 1)?,
            failures: Mutex::new(BTreeMap::new()),
            metrics: Metrics::default(),
            metrics_authorization: "Bearer local-component-unused".into(),
            run_id: template.run_id.clone(),
            provenance: health::provenance()?,
            #[cfg(feature = "pndr-local-network-candidate")]
            operational_launch: None,
            database: configs[i].database.clone(),
            minimum_free_disk_bytes: 1,
            anchor_sync: crate::anchor_sync::Shared::new()?,
            p5_stage: std::sync::Mutex::new(None),
        }));
    }
    let mut jobs = Vec::new();
    for (i, network) in networks.iter_mut().enumerate().skip(1) {
        let (_, empty) = mpsc::channel(1);
        let mut incoming = std::mem::replace(&mut network.incoming, empty);
        let node = nodes[i].clone();
        jobs.push(tokio::spawn(async move {
            while let Some(request) = incoming.recv().await {
                let bytes = request.bytes.clone();
                let worker = node.clone();
                let handled = node.blocking(move || peer::handle(worker, &bytes)).await;
                let (kind, body) =
                    handled.unwrap_or_else(|code| (10, (code as u16).to_le_bytes().to_vec()));
                let _ = request.respond_confirmed(kind, &body).await;
            }
        }));
    }
    Ok((networks, nodes, jobs))
}

fn assert_class(
    node: &Node,
    payment: &[u8],
    tx: Id,
    expected: cec_store::WriterAdmissionClass,
) -> TestResult {
    node.writer.with_admission_view(
        &[cec_store::WriterAdmissionCandidate { tx, payment }],
        |view| {
            assert_eq!(
                view.entries.get(&tx).expect("GENUINE_CLASSIFIED_ID").class,
                expected
            );
        },
    )?;
    Ok(())
}

// Always release the test-owned blocking closure on assertion/error unwind.
// This latch schedules a genuine durable write; it cannot fabricate its result.
struct DurableRelease(Arc<(Mutex<bool>, std::sync::Condvar)>);
impl Drop for DurableRelease {
    fn drop(&mut self) {
        let (released, changed) = &*self.0;
        *released.lock().unwrap() = true;
        changed.notify_all();
    }
}
async fn cancel_durable_reservation(
    node: &Arc<Node>,
    lease: admission::Lease,
    identity: &Path,
    nfs: &[Id],
) -> TestResult {
    let tx = lease.checked().id;
    let payment = lease.checked().bytes.to_vec();
    let duplicate = payment.clone();
    let started = Arc::new(Notify::new());
    let reached = started.clone();
    let release = DurableRelease(Arc::new((Mutex::new(false), std::sync::Condvar::new())));
    let latch = release.0.clone();
    let worker = node.clone();
    let writer = node.writer.clone();
    let task = tokio::spawn(async move {
        admission::ACTIVE_LEASE
            .scope(lease, async move {
                worker
                    .collector_blocking(move || {
                        // Real money verification, guarded intent and WAL publication.
                        // Hold the same started closure after durable reserve returns.
                        writer.reserve(&payment).map_err(crate::error::store)?;
                        reached.notify_one();
                        let (released, changed) = &*latch;
                        let mut released = released.lock().map_err(|_| Code::SafetyHalt)?;
                        while !*released {
                            released = changed.wait(released).map_err(|_| Code::SafetyHalt)?;
                        }
                        Ok(())
                    })
                    .await
            })
            .await
    });
    if let Err(timeout) = tokio::time::timeout(Duration::from_secs(15), started.notified()).await {
        task.abort();
        let _ = task.await;
        return Err(timeout.into());
    }
    let durable = durable_view(&node.writer, identity, tx, nfs)?;
    assert!(
        durable
            .history
            .iter()
            .all(|owner| owner.as_deref() == Some(tx.as_slice()))
    );
    assert_eq!(
        node.writer
            .artifacts(ArtifactKind::ReserveVote, tx, 1)?
            .len(),
        1
    );
    assert_class(node, &duplicate, tx, cec_store::WriterAdmissionClass::Duty)?;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    crate::assert_json_response(
        node.clone()
            .api(
                Request::SubmitPayment {
                    payment_b64: cec_api::encode(&duplicate),
                },
                None,
            )
            .await,
    )
    .into_result()?;
    assert!(
        node.admission.contains(&tx)?,
        "BLOCKING_DURABLE_WORK_RETAINS_ID"
    );
    assert!(
        node.try_dispatch()?.is_none(),
        "BLOCKING_DURABLE_WORK_RETAINS_COLLECTOR_SLOT"
    );
    assert!(
        node.admission
            .snapshot()?
            .1
            .iter()
            .all(|entry| entry.id != tx),
        "ACTIVE_DUPLICATE_NEVER_REQUEUED"
    );
    assert!(durable_view(&node.writer, identity, tx, nfs)? == durable);
    drop(release);
    tokio::time::timeout(Duration::from_secs(15), node.admission.idle()).await?;
    assert!(
        !node.admission.contains(&tx)?,
        "ACTUAL_BLOCKING_COMPLETION_RELEASES_ID"
    );
    assert!(
        durable_view(&node.writer, identity, tx, nfs)? == durable,
        "CANCELLATION_RETAINS_SIGNING_AND_RESERVATION"
    );
    Ok(())
}

async fn run_ordering_case(
    node: &Arc<Node>,
    payment: &[u8],
    contender: &[u8],
    identity: &Path,
) -> TestResult {
    let ledger = node.writer.snapshot()?;
    let crypto = node.writer.crypto();
    let low = ledger.verify_payment(&crypto, payment)?;
    let high = ledger.verify_payment(&crypto, contender)?;
    let low_id = *low.tx_id();
    let high_id = *high.tx_id();
    let low_nfs = low.nullifiers().to_vec();
    let high_nfs = high.nullifiers().to_vec();
    assert!(low_id != high_id && low.fee() > 0 && high.fee() > low.fee());
    assert!(
        low_nfs.iter().all(|nf| !high_nfs.contains(nf)),
        "DISJOINT_GENUINE_FUNDING"
    );
    let low_checked = admission::Checked::verified(&low, &node.descriptor, node.context)?;
    let high_checked = admission::Checked::verified(&high, &node.descriptor, node.context)?;
    assert_eq!(
        low_checked.work, high_checked.work,
        "MATCHED_RESOURCE_SHAPE"
    );
    let pristine_low = durable_view(&node.writer, identity, low_id, &low_nfs)?;
    let pristine_high = durable_view(&node.writer, identity, high_id, &high_nfs)?;

    // The body remains canonical and advertises the higher genuine fee; only
    // its cryptographic proof is damaged. It must not acquire scheduling age.
    let mut invalid = cec_nam::operation::Candidate::decode(contender)?;
    *invalid.proof.last_mut().ok_or("GENUINE_PROOF_REQUIRED")? ^= 1;
    let invalid = invalid.encode()?;
    let response = crate::assert_json_response(
        node.clone()
            .api(
                Request::SubmitPayment {
                    payment_b64: cec_api::encode(&invalid),
                },
                None,
            )
            .await,
    );
    assert_eq!(response.code, Some(Code::InvalidProof));
    assert!(node.admission.is_empty());
    assert!(durable_view(&node.writer, identity, high_id, &high_nfs)? == pristine_high);
    counters(node, 0, 0, 0);

    assert_class(
        node,
        payment,
        low_id,
        cec_store::WriterAdmissionClass::Ordinary,
    )?;
    assert_class(
        node,
        contender,
        high_id,
        cec_store::WriterAdmissionClass::Ordinary,
    )?;
    // Concurrent exact handlers collapse to one canonical entry and one age.
    tokio::try_join!(submit_pending(node, payment), submit_pending(node, payment))?;
    assert_eq!(node.admission.len()?, 1);
    let accepted = node.admission.snapshot()?;
    let ordinal = node.admission.acceptance_ordinal(&low_id)?;
    assert_eq!(ordinal, Some(0), "ONE_ORIGINAL_ACCEPTANCE_ORDINAL");
    submit_pending(node, payment).await?;
    let duplicate = node.admission.snapshot()?;
    assert_eq!(
        accepted.0, duplicate.0,
        "DUPLICATE_RETAINS_ACCEPTANCE_GENERATION"
    );
    assert_eq!(
        node.admission.acceptance_ordinal(&low_id)?,
        ordinal,
        "DUPLICATE_RETAINS_ORIGINAL_ORDINAL"
    );
    assert!(
        Arc::ptr_eq(&accepted.1[0], &duplicate.1[0]),
        "DUPLICATE_RETAINS_IMMUTABLE_FACTS"
    );
    counters(node, 1, 0, 0);

    // Freeze an actual dispatch after its low-only snapshot. A concurrent real
    // high-fee handler changes the queued set. Final transition must retry and
    // select from the complete current set, rather than use stale classification.
    let latch = Arc::new(std::sync::Barrier::new(2));
    node.admission.latch_snapshot(latch.clone());
    let selecting = node.clone();
    let mut dispatch = tokio::task::spawn_blocking(move || selecting.try_dispatch());
    let reached = latch.clone();
    tokio::task::spawn_blocking(move || reached.wait()).await?;
    let higher_admitted = submit_pending(node, contender).await;
    tokio::task::spawn_blocking(move || latch.wait()).await?;
    higher_admitted?;
    let first = tokio::time::timeout(Duration::from_secs(5), &mut dispatch)
        .await???
        .ok_or("GENUINE_HIGHER_RATE_DISPATCH_REQUIRED")?;
    assert_eq!(
        first.checked().id,
        high_id,
        "ACTUAL_HIGHER_RATE_COHERENT_DISPATCH"
    );
    assert!(first.checked().bytes.as_ref() == contender);
    assert!(node.try_dispatch()?.is_none(), "ONE_ACTIVE_COLLECTOR_SLOT");
    counters(node, 2, 0, 0);
    // Explicitly model cancellation before the collector starts: dropping this
    // unstarted lease has no durable effect; this is not financial cancellation.
    drop(first);
    submit_pending(node, contender).await?;

    // Both candidates remain accepted while consensus is paused. Resume drives
    // the production waiter without another incoming payment or changing age.
    let before_pause = node.admission.snapshot()?;
    node.set_ready(false)?;
    assert!(node.try_dispatch()?.is_none());
    let resumed = node.clone();
    let mut waiting = tokio::spawn(async move { resumed.next_admitted().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiting.is_finished(), "CONSENSUS_PAUSE_RETAINS_CANDIDATES");
    assert_eq!(before_pause.0, node.admission.snapshot()?.0);
    assert!(durable_view(&node.writer, identity, low_id, &low_nfs)? == pristine_low);
    // Mutate authoritative durable state after acceptance, before dequeue.
    // The lower fee's real local reservation must supersede ordinary fee order.
    durable_vote(&node.writer, payment, None)?;
    assert_class(node, payment, low_id, cec_store::WriterAdmissionClass::Duty)?;
    node.set_ready(true)?;
    let second = match tokio::time::timeout(Duration::from_secs(5), &mut waiting).await {
        Ok(joined) => joined??,
        Err(timeout) => {
            waiting.abort();
            let _ = waiting.await;
            return Err(timeout.into());
        }
    };
    assert_eq!(
        second.checked().id,
        low_id,
        "REAL_QUEUED_DUTY_RECLASSIFICATION_OVERRIDES_HIGHER_FEE"
    );
    cancel_durable_reservation(node, second, identity, &low_nfs).await?;
    counters(node, 3, 0, 0);
    // Fresh exact acceptance after actual blocking completion continues the
    // same private reservation and original signed vote.
    let second = submitted_packet(node, payment).await?;
    let (installed, gate) = install(node, low_id, low_nfs.clone(), false, false, false, false);
    let active = collect_at_gate(node, second, &gate).await?;
    gate.release.notify_one();
    let outcome = active.finish(Duration::from_secs(30)).await?;
    assert_eq!(outcome, Ok(()));
    ordinary_cleanup(node, low_id, outcome);
    node.admission.idle().await;
    let low_receipt = node
        .writer
        .artifacts(ArtifactKind::Receipt, low_id, 1)?
        .pop()
        .ok_or("GENUINE_LOW_RECEIPT_REQUIRED")?;
    assert!(node.complete_receipt_matches(&low_receipt, payment, low_id));
    assert_class(
        node,
        payment,
        low_id,
        cec_store::WriterAdmissionClass::CompleteReceipt,
    )?;
    let original_signing = signing(node, low_id, &low_nfs)?;
    drop(installed);
    counters(node, 4, 1, 0);

    // A lower-fee exact historical continuation is selected before the still
    // ordinary higher-fee candidate. Financial-only pause preserves that route.
    let (installed, gate) = install(node, low_id, low_nfs.clone(), false, false, false, false);
    gate.financial_pause.store(true, Ordering::Release);
    let retry = submitted_packet(node, payment).await?;
    assert_eq!(
        retry.checked().id,
        low_id,
        "COMPLETE_RECEIPT_OVERRIDES_HIGHER_FEE"
    );
    let active = collect_at_gate(node, retry, &gate).await?;
    gate.release.notify_one();
    let outcome = active.finish(Duration::from_secs(15)).await?;
    assert_eq!(outcome, Ok(()));
    ordinary_cleanup(node, low_id, outcome);
    node.admission.idle().await;
    assert!(
        signing(node, low_id, &low_nfs)? == original_signing,
        "EXACT_RETAINED_RETRY_NO_NEW_SIGNING"
    );
    assert!(
        node.writer
            .artifacts(ArtifactKind::Receipt, low_id, 8)?
            .iter()
            .all(|r| r == &low_receipt)
    );
    drop(installed);
    counters(node, 5, 2, 0);

    let high_lease = node
        .try_dispatch()?
        .ok_or("GENUINE_HIGH_COLLECTOR_DISPATCH_REQUIRED")?;
    assert_eq!(high_lease.checked().id, high_id);
    let (installed, gate) = install(node, high_id, high_nfs.clone(), false, false, false, false);
    let active = collect_at_gate(node, high_lease, &gate).await?;
    gate.release.notify_one();
    let outcome = active.finish(Duration::from_secs(30)).await?;
    assert_eq!(outcome, Ok(()));
    ordinary_cleanup(node, high_id, outcome);
    node.admission.idle().await;
    let high_receipt = node
        .writer
        .artifacts(ArtifactKind::Receipt, high_id, 1)?
        .pop()
        .ok_or("GENUINE_HIGH_RECEIPT_REQUIRED")?;
    assert!(node.complete_receipt_matches(&high_receipt, contender, high_id));
    assert_class(
        node,
        contender,
        high_id,
        cec_store::WriterAdmissionClass::CompleteReceipt,
    )?;
    drop(installed);
    assert!(node.admission.is_empty() && node.failures.lock().unwrap().is_empty());
    counters(node, 5, 3, 0);

    assert_eq!(node.writer.committed_head()?.height, 0);
    println!(
        "S09_GENUINE_DISPATCH_ORDER ordinary_selection={} protected_selection={} fees={},{} invalid_proof=REFUSED retained_retry=EXACT native_finality=NOT_RUN",
        hex::encode(high_id),
        hex::encode(low_id),
        high.fee(),
        low.fee()
    );
    Ok(())
}

pub(super) async fn run_case(
    template: &Arc<Node>,
    writers: &[Arc<DurableWriter>],
    configs: &[runtime::Config],
    payment: &[u8],
    tx: Id,
    nfs: &[Id],
    identity: &Path,
    contender: Option<&[u8]>,
) -> TestResult {
    let (networks, nodes, jobs) = networks(template, writers, configs).await?;
    let node = &nodes[0];
    let result = std::panic::AssertUnwindSafe(async {
        if let Some(contender) = contender {
            return run_ordering_case(node, payment, contender, identity).await;
        }
        let pristine = durable_view(&node.writer, identity, tx, nfs)?;
        // Readiness loss before admission refuses without proof work, DATA,
        // reservations or a collector job. The valid original remains reusable.
        node.set_ready(false).expect("READY_PUBLICATION");
        assert_eq!(
            node.submit_payment(cec_api::encode(payment)).await,
            Err(Code::NotReady)
        );
        assert!(node.admission.is_empty());
        assert!(durable_view(&node.writer, identity, tx, nfs)? == pristine);
        counters(node, 0, 0, 0);
        node.set_ready(true).expect("READY_PUBLICATION");

        // Schedule only the financial readiness condition; keep consensus up
        // and use the genuine payment and unmodified guarded writer. With no
        // complete retained receipt, the real API must refuse before queueing.
        let (installed, gate) = install(node, tx, nfs.to_vec(), false, false, false, false);
        gate.financial_pause.store(true, Ordering::Release);
        assert_eq!(
            node.submit_payment(cec_api::encode(payment)).await,
            Err(Code::NotReady)
        );
        assert!(node.admission.is_empty());
        assert!(durable_view(&node.writer, identity, tx, nfs)? == pristine);
        counters(node, 0, 0, 0);
        drop(installed);

        // Exercise a genuine successful verification followed by readiness loss
        // at the final queue boundary. This must still be a prequeue refusal.
        let (installed, gate) = install(node, tx, nfs.to_vec(), false, false, false, true);
        let submit_node = node.clone();
        let encoded = cec_api::encode(payment);
        let mut submission = tokio::spawn(async move { submit_node.submit_payment(encoded).await });
        if let Err(timeout) =
            tokio::time::timeout(Duration::from_secs(15), gate.reached.notified()).await
        {
            submission.abort();
            let _ = submission.await;
            return Err(timeout.into());
        }
        node.set_ready(false).expect("READY_PUBLICATION");
        gate.release.notify_one();
        let submitted = tokio::time::timeout(Duration::from_secs(5), &mut submission).await;
        if submitted.is_err() {
            submission.abort();
        }
        assert_eq!(submitted??, Err(Code::NotReady));
        assert!(node.admission.is_empty());
        assert!(durable_view(&node.writer, identity, tx, nfs)? == pristine);
        counters(node, 0, 0, 0);
        drop(installed);
        node.set_ready(true).expect("READY_PUBLICATION");

        let (installed, gate) = install(node, tx, nfs.to_vec(), false, false, false, false);
        let packet = submitted_packet(node, payment).await?;
        let active = collect_at_gate(node, packet, &gate).await?;
        // Duplicate admission while this packet remains pending never creates
        // a second queue item or increments the submitted counter.
        crate::assert_json_response(
            node.clone()
                .api(
                    Request::SubmitPayment {
                        payment_b64: cec_api::encode(payment),
                    },
                    None,
                )
                .await,
        )
        .into_result()?;
        assert!(node.admission.snapshot()?.1.is_empty());
        counters(node, 1, 0, 0);
        assert_eq!(node.admission.len()?, 1);
        node.set_ready(false).expect("READY_PUBLICATION");
        gate.release.notify_one();
        let outcome = active.finish(Duration::from_secs(5)).await?;
        assert_eq!(outcome, Err(Code::NotReady));
        {
            let observed = gate.observed.lock().unwrap();
            assert!(observed.rounds == [0, 1, 2]);
            assert!(
                observed.round_times[1].duration_since(observed.round_times[0])
                    >= Duration::from_millis(100)
            );
            assert!(
                observed.round_times[2].duration_since(observed.round_times[1])
                    >= Duration::from_millis(200)
            );
        }
        assert!(gate.observed.lock().unwrap().receipts.is_empty());
        assert!(
            durable_view(&node.writer, identity, tx, nfs)? == pristine,
            "PAUSED_HISTORY_UNCHANGED"
        );
        ordinary_cleanup(node, tx, outcome);
        assert!(node.admission.is_empty());
        assert_eq!(
            node.failures.lock().unwrap().get(&tx),
            Some(&Code::NotReady)
        );
        counters(node, 1, 0, 1);
        drop(installed);

        // An explicit same-packet submission after terminal cleanup owns one
        // new job. This patch adds no automatic requeue or client attempts.
        node.set_ready(true).expect("READY_PUBLICATION");
        let (installed, gate) = install(node, tx, nfs.to_vec(), true, true, false, false);
        let packet = submitted_packet(node, payment).await?;
        let active = collect_at_gate(node, packet, &gate).await?;
        node.set_ready(false).expect("READY_PUBLICATION");
        gate.financial_pause.store(true, Ordering::Release);
        gate.release.notify_one();
        let outcome = active.finish(Duration::from_secs(15)).await?;
        assert_eq!(outcome, Ok(()));
        ordinary_cleanup(node, tx, outcome);
        let observed = gate.observed.lock().unwrap();
        assert!(observed.rounds == [0, 1, 2], "SAME_THREE_ROUNDS");
        assert_eq!(observed.receipts.len(), 2);
        assert!(
            observed.receipts[0] == observed.receipts[1],
            "EXACT_COMPLETE_RECEIPT_RETAINED"
        );
        assert!(
            signing(node, tx, nfs)? == *observed.signing.as_ref().unwrap(),
            "ORIGINAL_SIGNING_RECORDS_UNCHANGED"
        );
        let receipt = observed.receipts[0].clone();
        drop(observed);
        drop(installed);
        let verified = Receipt::decode_selected(
            &receipt,
            &node.context,
            node.descriptor.roster(),
            node.descriptor.limits().max_transaction_bytes,
            node.descriptor.receipt_profile(),
        )?;
        assert!(verified.payment == payment, "EXACT_RECEIPT_PAYMENT");
        assert!(
            node.writer
                .artifacts(ArtifactKind::Receipt, tx, 8)?
                .iter()
                .any(|r| r == &receipt)
        );
        counters(node, 2, 1, 1);
        assert!(node.admission.is_empty() && node.failures.lock().unwrap().is_empty());

        // Explicit genuine API submission of the retained complete receipt
        // while financial readiness is paused. Then anchor pause and generation-
        // guarded test-local resume. No Reserve or Publish phase is needed.
        let signed_before = signing(node, tx, nfs)?;
        assert!(
            signed_before.iter().all(Option::is_some),
            "ORIGINAL_LOCAL_VOTES_AND_OWNERS_EXIST"
        );
        let (installed, gate) = install(node, tx, nfs.to_vec(), true, true, true, false);
        gate.financial_pause.store(true, Ordering::Release);
        assert!(node.complete_receipt_matches(&receipt, payment, tx));
        let mut invalid = receipt.clone();
        invalid[0] ^= 1;
        assert!(!node.complete_receipt_matches(&invalid, payment, tx));
        let mut invalid_signature = receipt.clone();
        *invalid_signature.last_mut().unwrap() ^= 1;
        assert!(!node.complete_receipt_matches(&invalid_signature, payment, tx));
        assert!(!node.complete_receipt_matches(&receipt, payment, [0; 32]));
        assert!(!node.complete_receipt_matches(&receipt, b"different payment", tx));
        let packet = submitted_packet(node, payment).await?;
        let active = collect_at_gate(node, packet, &gate).await?;
        gate.release.notify_one();
        let outcome = active.finish(Duration::from_secs(15)).await?;
        assert_eq!(outcome, Ok(()));
        ordinary_cleanup(node, tx, outcome);
        let observed = gate.observed.lock().unwrap();
        assert!(observed.rounds == [0, 1]);
        assert_eq!(observed.receipts.len(), 2);
        assert!(
            observed
                .receipts
                .iter()
                .all(|candidate| candidate == &receipt)
        );
        assert!(
            signing(node, tx, nfs)? == signed_before,
            "RETRIEVAL_PRESERVES_HISTORY"
        );
        drop(observed);
        drop(installed);
        counters(node, 3, 2, 1);

        // Retention independently rejects wrong-context bytes; readiness is not
        // a validity bypass. This calls the production retention function.
        let before = durable_view(&node.writer, identity, tx, nfs)?;
        let mut wrong = receipt.clone();
        wrong[0] ^= 1;
        assert!(
            collector::test_publish_receipt(node.clone(), tx, wrong)
                .await
                .is_err()
        );
        assert!(
            durable_view(&node.writer, identity, tx, nfs)? == before,
            "INVALID_RECEIPT_NO_DURABLE_CHANGE"
        );
        assert_eq!(node.writer.committed_head()?.height, 0);
        Ok(())
    })
    .catch_unwind()
    .await;
    for job in jobs {
        job.abort();
        let _ = job.await;
    }
    for network in networks {
        network.shutdown().await;
    }
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
