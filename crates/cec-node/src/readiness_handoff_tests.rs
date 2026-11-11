//! Ordinary collector component regression using low_disk_tests' fresh n4/q3
//! genuine lab fixture, real durable writers and authenticated loopback peers.
//! Gates only schedule readiness; they cannot inject votes, receipts or keys.
//! No native engine or coherent native readiness observation is claimed.
use super::*;
use crate::collector;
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
            node.ready.store(true, Ordering::Release);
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
                    node.ready.store(false, Ordering::Release);
                }
            }
        }
    }
}
fn ordinary_cleanup(node: &Node, tx: Id, result: cec_api::Result<()>) {
    // Match runtime's normal return cleanup exactly. This component does not
    // exercise the native runtime supervisor, cancellation or panic cleanup.
    if let Ok(mut pending) = node.collecting.lock() {
        pending.remove(&tx);
    }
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
async fn submitted_packet(
    node: &Arc<Node>,
    receiver: &mut mpsc::Receiver<Vec<u8>>,
    payment: &[u8],
) -> TestResult<Vec<u8>> {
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
    let packet = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await?
        .ok_or("COLLECTOR_QUEUE_CLOSED")?;
    assert!(packet == payment, "ORIGINAL_PAYMENT_BYTES");
    Ok(packet)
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
    packet: Vec<u8>,
    gate: &Gate,
) -> TestResult<CollectorTask> {
    let collector_node = node.clone();
    let mut job = CollectorTask(tokio::spawn(async move {
        collector::collect(collector_node, packet).await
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
    mpsc::Receiver<Vec<u8>>,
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
    let mut submitted = None;
    for (i, network) in networks.iter().enumerate() {
        let (queue, receiver) = mpsc::channel(4);
        if i == 0 {
            submitted = Some(receiver);
        }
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
            workers: Arc::new(Semaphore::new(1)),
            fee_collectors: Arc::new(Semaphore::new(1)),
            readers: Arc::new(Semaphore::new(1)),
            queue,
            collecting: Mutex::new(BTreeSet::new()),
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
    Ok((networks, nodes, jobs, submitted.unwrap()))
}

pub(super) async fn run_case(
    template: &Arc<Node>,
    writers: &[Arc<DurableWriter>],
    configs: &[runtime::Config],
    payment: &[u8],
    tx: Id,
    nfs: &[Id],
    identity: &Path,
) -> TestResult {
    let (networks, nodes, jobs, mut receiver) = networks(template, writers, configs).await?;
    let node = &nodes[0];
    let result = std::panic::AssertUnwindSafe(async {
        let pristine = durable_view(&node.writer, identity, tx, nfs)?;
        // Readiness loss before admission refuses without proof work, DATA,
        // reservations or a collector job. The valid original remains reusable.
        node.ready.store(false, Ordering::Release);
        assert_eq!(
            node.submit_payment(cec_api::encode(payment)).await,
            Err(Code::NotReady)
        );
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(node.collecting.lock().unwrap().is_empty());
        assert!(durable_view(&node.writer, identity, tx, nfs)? == pristine);
        counters(node, 0, 0, 0);
        node.ready.store(true, Ordering::Release);

        // Schedule only the financial readiness condition; keep consensus up
        // and use the genuine payment and unmodified guarded writer. With no
        // complete retained receipt, the real API must refuse before queueing.
        let (installed, gate) = install(node, tx, nfs.to_vec(), false, false, false, false);
        gate.financial_pause.store(true, Ordering::Release);
        assert_eq!(
            node.submit_payment(cec_api::encode(payment)).await,
            Err(Code::NotReady)
        );
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(node.collecting.lock().unwrap().is_empty());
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
        node.ready.store(false, Ordering::Release);
        gate.release.notify_one();
        let submitted = tokio::time::timeout(Duration::from_secs(5), &mut submission).await;
        if submitted.is_err() {
            submission.abort();
        }
        assert_eq!(submitted??, Err(Code::NotReady));
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(node.collecting.lock().unwrap().is_empty());
        assert!(durable_view(&node.writer, identity, tx, nfs)? == pristine);
        counters(node, 0, 0, 0);
        drop(installed);
        node.ready.store(true, Ordering::Release);

        let (installed, gate) = install(node, tx, nfs.to_vec(), false, false, false, false);
        let packet = submitted_packet(node, &mut receiver, payment).await?;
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
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        counters(node, 1, 0, 0);
        assert_eq!(node.collecting.lock().unwrap().len(), 1);
        node.ready.store(false, Ordering::Release);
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
        assert!(node.collecting.lock().unwrap().is_empty());
        assert_eq!(
            node.failures.lock().unwrap().get(&tx),
            Some(&Code::NotReady)
        );
        counters(node, 1, 0, 1);
        drop(installed);

        // An explicit same-packet submission after terminal cleanup owns one
        // new job. This patch adds no automatic requeue or client attempts.
        node.ready.store(true, Ordering::Release);
        let (installed, gate) = install(node, tx, nfs.to_vec(), true, true, false, false);
        let packet = submitted_packet(node, &mut receiver, payment).await?;
        let active = collect_at_gate(node, packet, &gate).await?;
        node.ready.store(false, Ordering::Release);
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
        assert!(
            node.collecting.lock().unwrap().is_empty() && node.failures.lock().unwrap().is_empty()
        );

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
        let packet = submitted_packet(node, &mut receiver, payment).await?;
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
