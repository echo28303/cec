//! Reference node composition. The wallet retains all spending/viewing secrets.
mod anchor_sync;
mod bench_events;
mod collector;
pub mod engine;
mod error;
mod health;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod local_authorization;
mod metrics;
mod peer;
mod publication;
mod publish_reference;
mod receipt_relay;
mod recovery;
pub mod runtime;
mod swap;
mod work;

#[cfg(test)]
mod w08_gate;

#[cfg(test)]
mod low_disk_tests;
#[cfg(test)]
mod never_committed_root_tests;
#[cfg(test)]
mod p1_native_fault_tests;
#[cfg(test)]
mod private_output_tests;
#[cfg(test)]
mod publish_reference_genuine_tests;

pub use cec_api::Request as ApiRequest;

use cec_api::{Code, Request, Response, Result};
use cec_core::{Id, wire::Context};
use cec_ledger::{Mode, NetworkDescriptor};
use cec_store::{ArtifactKind, DurableWriter};
use metrics::{Diagnostic, Origin, Outcome, Stage};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, mpsc};

pub struct Node {
    pub writer: Arc<DurableWriter>,
    pub genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    pub descriptor: NetworkDescriptor,
    pub context: Context,
    pub own_peer: libp2p::PeerId,
    pub network: cec_network::fixed::NetworkHandle,
    pub engine: engine::Engine,
    ready: AtomicBool,
    workers: Arc<Semaphore>,
    readers: Arc<Semaphore>,
    recovery_collectors: Arc<Semaphore>,
    queue: mpsc::Sender<Vec<u8>>,
    collecting: Mutex<BTreeSet<Id>>,
    failures: Mutex<BTreeMap<Id, Code>>,
    metrics: metrics::Metrics,
    metrics_authorization: String,
    run_id: String,
    provenance: Value,
    database: std::path::PathBuf,
    minimum_free_disk_bytes: u64,
    anchor_sync: Arc<anchor_sync::Shared>,
}
impl Node {
    /// Candidate evaluation never authorizes a node API, queue or network path.
    pub(crate) fn payment_id(&self, payment: &[u8]) -> Result<Id> {
        if !self.descriptor.is_pndr_public_candidate() {
            return Ok(cec_crypto::transaction_id(payment));
        }
        self.descriptor.payment_id(payment).map_err(error::ledger)
    }
    pub(crate) fn require_network_admission(&self) -> Result<()> {
        require_network_admission(&self.descriptor)
    }
    /// Called only on bounded blocking workers. This is an operational
    /// admission threshold, never an input to checkpoint validity.
    pub(crate) fn reservation_space(&self) -> Result<()> {
        health::reservation_space(&self.database, self.minimum_free_disk_bytes)
    }
    pub fn require_ready(&self) -> Result<()> {
        self.require_network_admission()?;
        metrics::readiness(self.ready.load(Ordering::Acquire), || {
            self.anchor_sync.admission.paused()
        })
        .map_err(|_| Code::NotReady)?;
        // The writer independently checks its durable halt state at every
        // signing transition. This quick readiness check never blocks I/O.
        Ok(())
    }
    /// Called inside the already bounded worker after ordinary validation.
    /// Parsing yields only an advisory root, never a verified-payment token.
    fn anchor_result<T>(&self, payment: &[u8], result: Result<T>) -> (Result<T>, Option<Id>) {
        let hint = if matches!(&result, Err(Code::UnknownAnchor)) {
            self.writer
                .crypto()
                .selected_anchor_hint(
                    payment,
                    &self.genesis.ledger().payment_context(),
                    &self.genesis.ledger().genesis_hash(),
                    self.descriptor.payment_profile(),
                )
                .ok()
        } else {
            None
        };
        (result, hint)
    }
    /// Queue only after the blocking worker and its proof permit returned.
    /// The caller still receives the original error; retries revalidate fully.
    fn finish_validation<T>(&self, checked: (Result<T>, Option<Id>)) -> Result<T> {
        if matches!(&checked.0, Err(Code::UnknownAnchor))
            && let Some(root) = checked.1
        {
            self.anchor_sync.hint(root);
        }
        checked.0
    }
    pub(crate) async fn read<T, F>(self: &Arc<Self>, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Node) -> Result<T> + Send + 'static,
    {
        let node = self.clone();
        runtime::storage_read(self.readers.clone(), move || f(&node)).await
    }
    pub async fn blocking<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        work::try_run(self.workers.clone(), f).await
    }
    /// Only the configured, bounded collector task set can queue here. A
    /// remote quorum may cancel a local vote future while its durable worker
    /// finishes; retaining the resulting receipt must wait for that worker.
    pub(crate) async fn collector_blocking<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        work::wait_and_run(self.workers.clone(), Duration::from_secs(30), f).await
    }
    async fn validate(self: &Arc<Self>, payment: Vec<u8>) -> Result<Id> {
        let kind = peer::payment_kind(self, &payment)?;
        self.validate_observed_for(payment, kind)
            .await
            .map_err(|(code, _)| code)
    }
    async fn validate_observed_for(
        self: &Arc<Self>,
        payment: Vec<u8>,
        kind: u8,
    ) -> std::result::Result<Id, (Code, Origin)> {
        peer::cheap_payment_for(self, &payment, kind).map_err(|code| (code, Origin::Validation))?;
        let node = self.clone();
        let started = Instant::now();
        let observation = self.metrics.bench_enabled().then(|| {
            let mut event = Diagnostic::new(
                self.payment_id(&payment).ok(),
                Stage::ValidationWorker,
                Origin::Validation,
                Outcome::Started,
            );
            event.tx_bytes = Some(payment.len());
            event
        });
        let result = self
            .blocking(move || {
                // This starts at worker execution, excluding permit scheduling.
                if let Some(event) = observation {
                    node.metrics.bench_event(event);
                }
                let mut origin = Origin::StorageRead;
                let result = (|| {
                    let ledger = node.writer.snapshot().map_err(error::store)?;
                    origin = Origin::Validation;
                    let crypto_event = observation.map(|mut event| {
                        event.stage = Stage::Verification;
                        event
                    });
                    if let Some(event) = crypto_event {
                        node.metrics.bench_event(event);
                    }
                    let verified: Result<cec_crypto::CheckedPayment> =
                        if ledger.descriptor().is_pndr_public_candidate() {
                            ledger
                                .verify_payment_admission(&node.writer.crypto(), &payment)
                                .map_err(error::ledger)
                        } else {
                            node.writer
                                .crypto()
                                .verify_payment_admission_observed(
                                    &payment,
                                    &ledger.payment_context(),
                                    ledger.accepted_roots(),
                                    |started, success| {
                                        if let Some(mut event) = crypto_event {
                                            event.stage = Stage::ColdVerification;
                                            event.outcome = if started {
                                                Outcome::Started
                                            } else if success {
                                                Outcome::Success
                                            } else {
                                                Outcome::Error
                                            };
                                            node.metrics.bench_event(event);
                                        }
                                    },
                                )
                                .map(Into::into)
                                .map_err(error::crypto)
                        };
                    if let Some(event) = crypto_event {
                        node.metrics.bench_event(event.result(&verified));
                    }
                    let verified = verified?;
                    if verified
                        .nullifiers()
                        .iter()
                        .any(|nf| ledger.spends().contains_key(nf))
                    {
                        return Err(Code::AlreadyCheckpointed);
                    }
                    if kind == 1 && verified.nullifiers().iter().any(|nf| ledger.is_sealed(nf)) {
                        return Err(Code::RecoveryGuarded);
                    }
                    Ok(*verified.tx_id())
                })();
                if let Some(event) = observation {
                    node.metrics.bench_event(event.result(&result));
                }
                Ok((node.anchor_result(&payment, result), origin))
            })
            .await;
        self.metrics.verify(started.elapsed());
        let (checked, origin) = result.map_err(|code| {
            (
                code,
                if code == Code::Busy {
                    Origin::VerificationPermit
                } else {
                    Origin::OtherFixed
                },
            )
        })?;
        self.finish_validation(checked)
            .map_err(|code| (code, origin))
    }
    async fn submit_payment(self: &Arc<Self>, payment_b64: String) -> Result<Value> {
        self.submit_kind(payment_b64, 1).await
    }
    async fn submit_kind(self: &Arc<Self>, payment_b64: String, kind: u8) -> Result<Value> {
        self.require_network_admission()?;
        let request_started = self.metrics.bench_timestamp();
        let mut tx = None;
        let mut tx_bytes = None;
        let result = async {
            metrics::readiness(self.ready.load(Ordering::Acquire), || {
                self.anchor_sync.admission.paused()
            })
            .map_err(|origin| (Code::NotReady, origin))?;
            let payment =
                cec_api::decode(&payment_b64, self.descriptor.limits().max_transaction_bytes)
                    .map_err(|code| (code, Origin::Decode))?;
            let id = self
                .payment_id(&payment)
                .map_err(|code| (code, Origin::Decode))?;
            tx = Some(id);
            tx_bytes = Some(payment.len());
            let mut request = Diagnostic::new(
                Some(id),
                Stage::AdmissionRequest,
                Origin::Local,
                Outcome::Started,
            );
            request.tx_bytes = tx_bytes;
            self.metrics.bench_event_at(request, request_started);
            peer::cheap_payment_for(self, &payment, kind)
                .map_err(|code| (code, Origin::Validation))?;
            // Nested result keeps permit rejection distinct from the closure's storage error.
            let checkpointed = self
                .read(move |node| {
                    Ok(node
                        .writer
                        .artifact("checkpoint_tx", &id)
                        .map(|found| found.is_some())
                        .map_err(error::store))
                })
                .await
                .map_err(|code| {
                    (
                        code,
                        if code == Code::Busy {
                            Origin::StorageReadPermit
                        } else {
                            Origin::OtherFixed
                        },
                    )
                })?
                .map_err(|code| (code, Origin::StorageRead))?;
            if checkpointed {
                return self
                    .read(move |node| Ok(node.local_status(id)))
                    .await
                    .map_err(|code| {
                        (
                            code,
                            if code == Code::Busy {
                                Origin::StorageReadPermit
                            } else {
                                Origin::OtherFixed
                            },
                        )
                    })?
                    .map_err(|code| (code, Origin::StorageRead));
            }
            self.validate_observed_for(payment.clone(), kind).await?;
            let mut pending = self
                .collecting
                .lock()
                .map_err(|_| (Code::SafetyHalt, Origin::PendingLock))?;
            if pending.insert(id) {
                let mut queued = Diagnostic::new(
                    Some(id),
                    Stage::PaymentQueue,
                    Origin::PaymentQueue,
                    Outcome::Started,
                );
                queued.tx_bytes = tx_bytes;
                self.metrics.bench_event(queued);
                if self.queue.try_send(payment).is_err() {
                    self.metrics
                        .bench_event(queued.result(&Err::<(), _>(Code::Busy)));
                    pending.remove(&id);
                    return Err((Code::Busy, Origin::PaymentQueue));
                }
                self.metrics.bench_event(queued.result(&Ok::<(), Code>(())));
                self.metrics.submitted.fetch_add(1, Ordering::Relaxed);
            }
            Ok(json!({"tx_id_hex":hex::encode(id),"status":"PENDING_UNKNOWN"}))
        }
        .await;
        // A readiness rejection still needs the public attempted transaction
        // identity. Decode only for this diagnostic, after deciding the original
        // response; failure never changes admission or reaches validation.
        if matches!(&result, Err((Code::NotReady, _))) {
            tx = cec_api::decode(&payment_b64, self.descriptor.limits().max_transaction_bytes)
                .ok()
                .and_then(|payment| self.payment_id(&payment).ok());
        }
        // Rejected before decoding still has a handler timestamp; correlation
        // is unknown unless the original bounded readiness diagnostic found it.
        if tx_bytes.is_none() {
            self.metrics.bench_event_at(
                Diagnostic::new(tx, Stage::AdmissionRequest, Origin::Local, Outcome::Started),
                request_started,
            );
        }
        let origin = result
            .as_ref()
            .err()
            .map(|(_, origin)| *origin)
            .unwrap_or(Origin::Local);
        let result = result.map_err(|(code, _)| code);
        self.metrics.diagnostic(
            Diagnostic::new(tx, Stage::Admission, origin, Outcome::Started).result(&result),
        );
        result
    }
    fn local_status(&self, tx: Id) -> Result<Value> {
        let (status, receipt) = peer::status(self, tx)?;
        let checkpoint = self
            .writer
            .artifact("checkpoint_tx", &tx)
            .map_err(error::store)?
            .map(|b| {
                let mut r = cec_core::wire::Reader::new(&b, 12).map_err(error::core)?;
                let h = r.u64().map_err(error::core)?;
                r.u32().map_err(error::core)?;
                r.finish().map_err(error::core)?;
                Ok(h)
            })
            .transpose()?;
        let queued = self
            .collecting
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .contains(&tx);
        let name = match status {
            peer::CHECKPOINTED => "CHECKPOINTED",
            peer::FINAL => "FINAL_NOT_YET_SPENDABLE",
            peer::PENDING => "PENDING_UNKNOWN",
            _ if queued => "PENDING_UNKNOWN",
            _ => "UNKNOWN",
        };
        let failure = self
            .failures
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .get(&tx)
            .copied();
        Ok(
            json!({"tx_id_hex":hex::encode(tx),"status":name,"receipt_b64":if receipt.is_empty(){None}else{Some(cec_api::encode(&receipt))},"checkpoint_height":checkpoint,"last_error":failure}),
        )
    }
    async fn checkpoint(self: &Arc<Self>, height: u64) -> Result<engine::Checkpoint> {
        let record = self
            .read(move |node| {
                let head = node.writer.committed_head().map_err(error::store)?;
                if height == 0 || height > head.height {
                    return Err(Code::NotFound);
                }
                let record = node
                    .writer
                    .checkpoint_record(height)
                    .map_err(error::store)?
                    .ok_or(Code::NotFound)?;
                if !record.committed {
                    return Err(Code::NotFound);
                }
                Ok(record)
            })
            .await?;
        self.engine
            .checkpoint_sized(height)
            .await?
            .with_replay(&record)
    }
    async fn checkpoint_operation(
        self: &Arc<Self>,
        operation: cec_api::checkpoints::Operation,
    ) -> Result<cec_api::checkpoints::Page> {
        use cec_api::checkpoints::{Operation, Page};
        match operation {
            Operation::Get { height } => Ok(Page::get(self.checkpoint(height).await?.into_raw())),
            Operation::Stream { from_height, limit } => {
                if from_height == 0 || limit == 0 || limit > 16 {
                    return Err(Code::Malformed);
                }
                let tip = self
                    .read(|node| Ok(node.writer.committed_head().map_err(error::store)?.height))
                    .await?;
                engine::checkpoint_page_raw(from_height, limit, tip, |height| {
                    self.checkpoint(height)
                })
                .await
            }
        }
    }
    async fn operation(
        self: &Arc<Self>,
        request: Request,
        authorization: Option<String>,
    ) -> Result<Value> {
        self.require_network_admission()?;
        match request {
            Request::GetSwapCapabilities => Ok(swap::capabilities(self)),
            Request::SubmitSwapSeal { lock_b64 } => swap::seal(self.clone(), lock_b64).await,
            Request::FundSwap { seal_id_hex } => swap::fund(self.clone(), cec_api::id(&seal_id_hex)?).await,
            Request::ClaimSwap { lock_id_hex, secret_b64 } => {
                let secret: [u8; 32] = cec_api::decode(&secret_b64, 32)?.try_into().map_err(|_| Code::Malformed)?;
                swap::release(self.clone(), cec_api::id(&lock_id_hex)?, Some(secret)).await
            },
            Request::RefundSwap { lock_id_hex } => swap::release(self.clone(), cec_api::id(&lock_id_hex)?, None).await,
            Request::GetSwap { lock_id_hex } => swap::status(self.clone(), cec_api::id(&lock_id_hex)?).await,
            Request::GetSwapReport { seal_id_hex } => swap::report(self.clone(), cec_api::id(&seal_id_hex)?).await,
            Request::GetNetwork => Ok(
                json!({"network_descriptor_b64":cec_api::encode(self.descriptor.bytes()),"crypto_profile_b64":cec_api::encode(include_bytes!("../../../artifacts/crypto-profile.json")),"network_id_hex":hex::encode(self.context.network),"config_hash_hex":hex::encode(self.context.config),"profile_id_hex":hex::encode(self.context.profile),"genesis_hash_hex":hex::encode(self.genesis.ledger().genesis_hash()),"engine_genesis_sha256_hex":hex::encode(self.genesis.engine_sha256()),"mode":if self.descriptor.mode()==Mode::Cec{"cec"}else{"bft-control"}}),
            ),
            Request::DryRun { payment_b64 } => {
                let payment =
                    cec_api::decode(&payment_b64, self.descriptor.limits().max_transaction_bytes)?;
                let tx = self.validate(payment).await?;
                Ok(json!({"tx_id_hex":hex::encode(tx),"status":"VALID_NOT_RESERVED"}))
            }
            Request::SubmitPayment { payment_b64 } => self.submit_payment(payment_b64).await,
            Request::SubmitRecovery { payment_b64 } => {
                if self.descriptor.recovery_v2_enabled() {
                    recovery::submit_seal(self.clone(), payment_b64).await
                } else {
                    self.submit_kind(payment_b64, 2).await
                }
            }
            Request::ResolveRecovery { seal_id_hex } => recovery::resolve(self.clone(), cec_api::id(&seal_id_hex)?).await,
            Request::GetRecoveryWork { after_seal_id_hex, limit } => {
                let after = after_seal_id_hex.map(|value| cec_api::id(&value)).transpose()?;
                recovery::work(self.clone(), after, limit).await
            }
            Request::GetRecoveryReport { seal_id_hex } => recovery::report(self.clone(), cec_api::id(&seal_id_hex)?).await,
            Request::GetPaymentStatus { tx_id_hex } => {
                let tx = cec_api::id(&tx_id_hex)?;
                self.read(move |node| node.local_status(tx)).await
            },
            Request::GetArtifact { tx_id_hex, kind } => {
                let tx = cec_api::id(&tx_id_hex)?;
                let selected = match kind {
                    cec_api::ArtifactKind::Payment => ArtifactKind::Payment,
                    cec_api::ArtifactKind::ReservationCertificate => {
                        ArtifactKind::ReservationCertificate
                    }
                    cec_api::ArtifactKind::PublishVote => ArtifactKind::PublishVote,
                    cec_api::ArtifactKind::RecoverVote => ArtifactKind::RecoverVote,
                    cec_api::ArtifactKind::Receipt => ArtifactKind::Receipt,
                };
                let artifact = self.read(move |node| node.writer.artifacts(selected, tx, 1).map_err(error::store)?.pop().ok_or(Code::NotFound)).await?;
                Ok(
                    json!({"tx_id_hex":tx_id_hex,"kind":kind,"artifact_b64":cec_api::encode(&artifact)}),
                )
            }
            Request::GetCheckpoint { height } => {
                let operation=cec_api::checkpoints::Operation::Get {height};
                self.checkpoint_operation(operation).await?.into_json(operation)
            }
            Request::StreamCheckpoints { from_height, limit } => {
                let operation=cec_api::checkpoints::Operation::Stream {from_height,limit};
                self.checkpoint_operation(operation).await?.into_json(operation)
            }
            Request::GetHealth => self.read(|node| {
                // One bounded writer read keeps the retained-payment census,
                // checkpoint and durable sequence coherent. Its lock is
                // released before the separate volatile collector observation.
                let snapshot = node.writer.health_snapshot().map_err(error::store)?;
                let head = snapshot.head;
                let writer = snapshot.status;
                let payment_backlog = health::payment_backlog(snapshot.payment_backlog);
                Ok(
                    json!({"ready":node.ready.load(Ordering::Acquire)&&!node.anchor_sync.admission.paused(),"height":head.height,"state_hash_hex":hex::encode(head.state_hash),"config_hash_hex":hex::encode(node.context.config),"profile_id_hex":hex::encode(node.context.profile),"signing_halted":writer.signing_halted,"reserve_count":writer.reserve_count,"recovery_count":writer.recovery_count,"recovery_budget":writer.recovery_budget,"reserve_budget":writer.reserve_budget,"durable_sequence":writer.durable_sequence,"backlog":node.collecting.lock().map_err(|_|Code::SafetyHalt)?.len(),"payment_backlog":payment_backlog,"verification_active":writer.active_verifications,"verification_queued":writer.queued_verifications,"version":env!("CARGO_PKG_VERSION"),"version_hashes":node.provenance,"disk":health::disk(&node.database),"minimum_free_disk_bytes":node.minimum_free_disk_bytes}),
                )
            }).await,
            Request::GetMetrics => {
                if authorization.as_deref() != Some(self.metrics_authorization.as_str()) {
                    return Err(Code::LocalAuthRequired);
                }
                let mut value = self.metrics.snapshot();
                value["abci"] = cec_abci::callback_metrics::snapshot();
                value["verification"] = self.writer.crypto().verification_stats().as_json();
                value["certificates"] = self.descriptor.roster().verification_metrics();
                value["writer"] = self.writer.performance_metrics();
                let work_pool = work::snapshot(&self.workers)?;
                value["verification_work_pool"] = json!({
                    "schema":"cec-node-verification-work-pool-v1",
                    "scope":"bounded blocking proof and durable work submitted by this node; active, active_peak, and available are sampled independently; excludes the writer verification gate",
                    "active":work_pool.active,
                    "active_peak":work_pool.active_peak,
                    "available":work_pool.available,
                    "limit":work_pool.limit,
                    "admission_refused":work_pool.admission_refused,
                });
                let network = self.network.counters();
                value["transport"] = json!({"logical_frame_bytes_sent":network.bytes_sent,"logical_frame_bytes_received":network.bytes_received,"rejected":network.rejected,"scope":"CEC frame attempts; excludes native engine,TCP,Noise,Yamux"});
                value["network_admission"] = json!({
                    "schema":"cec-network-admission-v1",
                    "scope":"aggregate CEC frame allocations and codec read streams since transport start; counters sampled independently; excludes kernel/Noise/Yamux buffers and caller-owned bytes",
                    "queued_bytes":network.queued_bytes,
                    "queued_bytes_peak":network.queued_bytes_peak,
                    "queued_bytes_limit":network.queued_bytes_limit,
                    "byte_budget_refused":network.byte_budget_refused,
                    "active_read_streams":network.active_read_streams,
                    "read_streams_peak":network.read_streams_peak,
                    "read_streams_limit":network.read_streams_limit,
                    "admitted_requests":network.admitted_requests,
                    "admitted_requests_peak":network.admitted_requests_peak,
                    "admitted_requests_limit":network.admitted_requests_limit,
                    "per_peer_requests_peak":network.per_peer_requests_peak,
                    "per_peer_requests_limit":network.per_peer_requests_limit,
                });
                value["storage"] = self.read(|node| {
                    let snapshot = node.writer.storage_metrics().map_err(error::store)?;
                    let mut storage = metrics::storage(snapshot)?;
                    storage["context"] = json!({
                        "run_id":node.run_id,
                        "mode":if node.descriptor.mode() == Mode::Cec { "cec" } else { "bft-control" },
                        "network_id_hex":hex::encode(node.descriptor.network_id()),
                        "config_hash_hex":hex::encode(node.context.config),
                        "profile_id_hex":hex::encode(node.context.profile),
                        "transport_peer_id":node.own_peer.to_string(),
                        "native_engine_node_id":node.engine.expected_node_id,
                    });
                    Ok(storage)
                }).await?;
                value["diagnostics"]["context"] = value["storage"]["context"].clone();
                value["diagnostics"]["db_open_epoch_hex"] = value["storage"]["db_open_epoch_hex"].clone();
                Ok(value)
            }
        }
    }
    pub async fn api_negotiated(
        self: Arc<Self>,
        request: Request,
        authorization: Option<String>,
        representation: cec_api::checkpoints::Representation,
    ) -> cec_api::http::NegotiatedResponse {
        use cec_api::{
            checkpoints::{Operation, Representation},
            http::NegotiatedResponse,
        };
        if representation == Representation::Binary {
            if let Some(operation) = Operation::from_request(&request) {
                let result = match self.require_network_admission() {
                    Ok(()) => self.checkpoint_operation(operation).await,
                    Err(code) => Err(code),
                };
                if result.is_err() {
                    self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
                }
                return NegotiatedResponse::Checkpoints { operation, result };
            }
        }
        NegotiatedResponse::Json(self.api(request, authorization).await)
    }
    pub async fn api(self: Arc<Self>, request: Request, authorization: Option<String>) -> Response {
        match self.operation(request, authorization).await {
            Ok(v) => Response::success(v),
            Err(code) => {
                self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
                Response::error(code)
            }
        }
    }
}

/// Shared production policy guard, checked before action or API projection.
pub fn require_network_admission(descriptor: &NetworkDescriptor) -> Result<()> {
    if !descriptor.network_admission_allowed() {
        return Err(Code::FastPathDisabled);
    }
    Ok(())
}

#[cfg(all(test, feature = "pndr-ledger-candidate"))]
#[test]
fn pndr_evaluation_descriptor_never_authorizes_node_consumers() {
    let mut descriptor: Value = serde_json::from_slice(include_bytes!(
        "../../../artifacts/ledger-vectors/network-descriptor.json"
    ))
    .unwrap();
    descriptor["schema_version"] = "cec-network-descriptor-pndr-public-v1".into();
    descriptor["profile_id_hex"] = hex::encode(cec_crypto::pndr_public::descriptor_id()).into();
    descriptor["base_profile_id_hex"] = hex::encode(cec_crypto::reference_profile_id()).into();
    descriptor["consensus_limits"]["max_transaction_bytes"] = cec_crypto::pndr_public::T_LEN.into();
    let bytes = cec_core::cj::encode(&descriptor).unwrap();
    assert!(NetworkDescriptor::parse(&bytes).is_err());
    let evaluation = NetworkDescriptor::parse_pndr_evaluation(&bytes).unwrap();
    // This is the exact production guard used before node startup, request
    // dispatch, peer framing, queues, control work and API projections.
    assert_eq!(
        require_network_admission(&evaluation),
        Err(Code::FastPathDisabled)
    );
    let legacy = NetworkDescriptor::parse(include_bytes!(
        "../../../artifacts/ledger-vectors/network-descriptor.json"
    ))
    .unwrap();
    assert_eq!(require_network_admission(&legacy), Ok(()));
    // These unsupported routes are refused by the actual strict API parser,
    // before an operation or owned-note/ciphertext lookup can be constructed.
    for raw in [
        br#"{"operation":"get_owned_notes"}"#.as_slice(),
        br#"{"operation":"get_ciphertext"}"#.as_slice(),
        br#"{"operation":"get_artifact","tx_id_hex":"","kind":"ciphertext"}"#.as_slice(),
    ] {
        assert!(serde_json::from_slice::<cec_api::Request>(raw).is_err());
    }
}
