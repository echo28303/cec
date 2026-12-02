//! Reference node composition. The wallet retains all spending/viewing secrets.
mod admission;
mod anchor_sync;
mod b06_local;
pub use b06_local::FinancialHistory as B06FinancialHistory;
pub use b06_local::FinancialHistory as B04FinancialHistory;
#[cfg(feature = "local-fault-tests")]
pub use b06_local::{
    TestCurrentFinancialSelection, test_bind_current_financial_selection,
    test_current_financial_cut, test_current_financial_selection,
};
mod bench_events;
mod collector;
#[cfg(feature = "local-fault-tests")]
pub mod component_fixture;
mod dpos_p5;
pub mod engine;
mod error;
mod fee_market;
mod health;
mod live_a7;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod local_authorization;
mod metrics;
#[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
pub mod operator;
mod peer;
mod publication;
mod publish_reference;
mod receipt_relay;
pub mod runtime;
mod service;
#[cfg(feature = "pndr-local-network-candidate")]
mod swaps_s18_hold;
mod work;

#[cfg(test)]
mod b10_admission_tests;
#[cfg(test)]
mod low_disk_tests;
#[cfg(test)]
mod p1_native_fault_tests;

pub use cec_api::Request as ApiRequest;

use cec_api::{Code, Request, Response, Result};
use cec_core::{Id, wire::Context};
use cec_ledger::NetworkDescriptor;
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
use tokio::sync::Semaphore;

pub struct Node {
    pub writer: Arc<DurableWriter>,
    pub genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    pub descriptor: NetworkDescriptor,
    pub context: Context,
    pub own_peer: libp2p::PeerId,
    pub network: cec_network::fixed::NetworkHandle,
    pub engine: engine::Engine,
    ready: AtomicBool,
    b06_financial: Option<Arc<b06_local::Selection>>,
    awaiting_a8_financial_binding: AtomicBool,
    workers: Arc<Semaphore>,
    readers: Arc<Semaphore>,
    fee_collectors: Arc<Semaphore>,
    admission: Arc<admission::Registry>,
    failures: Mutex<BTreeMap<Id, Code>>,
    metrics: metrics::Metrics,
    metrics_authorization: String,
    run_id: String,
    provenance: Value,
    #[cfg(feature = "pndr-local-network-candidate")]
    operational_launch: Option<local_authorization::OperationalLaunch>,
    database: std::path::PathBuf,
    minimum_free_disk_bytes: u64,
    anchor_sync: Arc<anchor_sync::Shared>,
    p5_stage: Mutex<Option<dpos_p5::Staged>>,
}
impl Node {
    pub(crate) fn require_operational_clock(&self) -> Result<()> {
        #[cfg(feature = "pndr-local-network-candidate")]
        if self.descriptor.dpos_b10_retained_live_local() {
            self.descriptor
                .local_pndr_authorization()
                .and_then(|permit| permit.retained_live())
                .ok_or(Code::WrongProfile)?
                .check_clock()
                .map_err(error::ledger)?;
        }
        if let Some(selected) = &self.b06_financial {
            selected.check(&self.writer)?;
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(selected) = &self.operational_launch {
            selected.check_live()?;
        }
        Ok(())
    }
    pub(crate) fn current_roster(&self) -> Result<cec_core::certificate::Roster> {
        let ledger = self.writer.snapshot().map_err(error::store)?;
        ledger
            .cec_roster_at(ledger.height().checked_add(1).ok_or(Code::SafetyHalt)?)
            .map_err(error::ledger)
    }
    pub(crate) fn certificate_roster(&self, raw: &[u8]) -> Result<cec_core::certificate::Roster> {
        let ledger = self.writer.snapshot().map_err(error::store)?;
        let current = ledger
            .cec_roster_at(ledger.height().checked_add(1).ok_or(Code::SafetyHalt)?)
            .map_err(error::ledger)?;
        match cec_core::certificate::Certificate::authority_tag_from_bytes(raw)
            .map_err(error::core)?
        {
            Some(tag) => {
                if current.authority_tag().is_none() || tag.effective_height > ledger.height() + 1 {
                    return Err(Code::InvalidCertificate);
                }
                let roster = ledger
                    .cec_roster_at(tag.effective_height)
                    .map_err(error::ledger)?;
                if roster.authority_tag() != Some(tag) {
                    return Err(Code::InvalidCertificate);
                }
                Ok(roster)
            }
            None if current.authority_tag().is_none() => Ok(current),
            None => Err(Code::InvalidCertificate),
        }
    }
    pub(crate) fn decode_certificate(
        &self,
        raw: &[u8],
    ) -> Result<cec_core::certificate::VerifiedCertificate> {
        let roster = self.certificate_roster(raw)?;
        cec_core::certificate::Certificate::decode(raw, &roster)
            .and_then(|certificate| certificate.verify(&self.context, &roster))
            .map_err(error::core)
    }
    pub(crate) fn decode_receipt<'a>(
        &self,
        raw: &'a [u8],
    ) -> Result<cec_core::certificate::Receipt<'a>> {
        let ledger = self.writer.snapshot().map_err(error::store)?;
        let through = ledger.height().checked_add(1).ok_or(Code::SafetyHalt)?;
        let roster = ledger.cec_roster_at(through).map_err(error::ledger)?;
        cec_core::certificate::Receipt::decode_selected_resolved(
            raw,
            &self.context,
            &roster,
            self.descriptor.limits().max_transaction_bytes,
            self.descriptor.receipt_profile(),
            |tag| {
                if roster.authority_tag().is_none() || tag.effective_height > through {
                    return Err(cec_core::Error::InvalidCertificate);
                }
                let original = ledger
                    .cec_roster_at(tag.effective_height)
                    .map_err(|_| cec_core::Error::InvalidCertificate)?;
                if original.authority_tag() != Some(tag) {
                    return Err(cec_core::Error::InvalidCertificate);
                }
                Ok(original)
            },
        )
        .map_err(error::core)
    }
    /// Candidate evaluation never authorizes a node API, queue or network path.
    pub(crate) fn payment_id(&self, payment: &[u8]) -> Result<Id> {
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
    pub(crate) fn require_consensus_ready(&self) -> Result<()> {
        self.require_network_admission()?;
        if let Some(selected) = &self.b06_financial {
            selected.check(&self.writer)?;
        }
        if self.descriptor.dpos_reward_only() {
            return Err(Code::FastPathDisabled);
        }
        metrics::readiness(
            self.ready.load(Ordering::Acquire) && self.admission.service.fresh_ready(),
            || self.anchor_sync.admission.paused(),
        )
        .map_err(|_| Code::NotReady)?;
        // The writer independently checks its durable halt state at every
        // signing transition. This quick readiness check never blocks I/O.
        Ok(())
    }
    pub fn require_ready(&self) -> Result<()> {
        if self.awaiting_a8_financial_binding.load(Ordering::Acquire) {
            return Err(Code::NotReady);
        }
        self.require_operational_clock()?;
        self.require_consensus_ready()?;
        if self.descriptor.dpos_native_financial()
            && !self
                .writer
                .financial_handover_status()
                .map_err(error::store)?
                .ready
        {
            return Err(Code::NotReady);
        }
        Ok(())
    }
    fn require_submission_ready(&self, payment: &[u8], tx: Id) -> Result<()> {
        let readiness = self.require_ready();
        #[cfg(test)]
        let readiness = if readiness.is_ok()
            && crate::low_disk_tests::readiness_handoff_tests::financial_pause(self, tx)
        {
            Err(Code::NotReady)
        } else {
            readiness
        };
        match readiness {
            Ok(()) => return Ok(()),
            Err(Code::NotReady) => self.require_consensus_ready()?,
            Err(code) => return Err(code),
        }
        // Only a complete receipt already retained by this guarded writer can
        // cross a financial pause. Resolve both certificates against authentic
        // historical rosters; RC-only knowledge never authorizes this route.
        // Match the collector's first local variant and exact original bytes.
        let raw = self
            .writer
            .artifacts(ArtifactKind::Receipt, tx, 1)
            .map_err(error::store)?
            .pop()
            .ok_or(Code::NotReady)?;
        if !self.complete_receipt_matches(&raw, payment, tx) {
            return Err(Code::NotReady);
        }
        Ok(())
    }
    fn complete_receipt_matches(&self, raw: &[u8], payment: &[u8], tx: Id) -> bool {
        self.decode_receipt(raw).is_ok_and(|receipt| {
            receipt.payment == payment
                && receipt.reserve.tx_id() == tx
                && receipt.publish.tx_id() == tx
        })
    }
    /// Called inside the already bounded worker after ordinary validation.
    /// Parsing yields only an advisory root, never a verified-payment token.
    fn anchor_result<T>(&self, payment: &[u8], result: Result<T>) -> (Result<T>, Option<Id>) {
        let hint = if matches!(&result, Err(Code::UnknownAnchor)) {
            cec_nam::operation::Candidate::decode(payment)
                .ok()
                .and_then(|candidate| {
                    (candidate.body.context == *self.descriptor.nam_context()
                        && matches!(candidate.body.kind, cec_nam::operation::Kind::Transfer))
                    .then(|| candidate.body.root.bytes())
                })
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
        self.validate_observed_for(payment)
            .await
            .map(|checked| checked.id)
            .map_err(|(code, _)| code)
    }
    async fn validate_observed_for(
        self: &Arc<Self>,
        payment: Vec<u8>,
    ) -> std::result::Result<Arc<admission::Checked>, (Code, Origin)> {
        peer::cheap_payment(self, &payment).map_err(|code| (code, Origin::Validation))?;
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
                    let verified = ledger
                        .verify_payment_admission(&node.writer.crypto(), &payment)
                        .map_err(error::ledger);
                    if let Some(event) = crypto_event {
                        node.metrics.bench_event(event.result(&verified));
                    }
                    let verified = verified?;
                    for nf in verified.nullifiers() {
                        if ledger.spend_checked(nf).map_err(error::ledger)?.is_some() {
                            return Err(Code::AlreadyCheckpointed);
                        }
                    }
                    admission::Checked::verified(&verified, &node.descriptor, node.context)
                        .map(Arc::new)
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
            peer::cheap_payment(self, &payment).map_err(|code| (code, Origin::Validation))?;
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
            // A new candidate must never be acknowledged/queued while its
            // financial authority awaits the authenticated epoch handover.
            // Checkpointed retries above remain read-only observations; exact
            // retained complete receipts retain their historical relay route.
            self.require_submission_ready(&payment, id)
                .map_err(|code| (code, Origin::OtherFixed))?;
            let policy = self
                .descriptor
                .resource_policy()
                .id()
                .map_err(|_| (Code::Malformed, Origin::Validation))?;
            let cached = self
                .admission
                .duplicate(id, &payment, &self.context, policy)
                .map_err(|code| (code, Origin::PendingLock))?;
            let reused = cached.is_some();
            let checked = match cached {
                Some(checked) => checked,
                None => self.validate_observed_for(payment.clone()).await?,
            };
            #[cfg(test)]
            crate::low_disk_tests::readiness_handoff_tests::after_submit_validation(self, id).await;
            let attempt = self
                .read(move |node| node.accept_checked(checked, reused))
                .await;
            let inserted = if reused && attempt == Err(Code::NotFound) {
                // The last original lease finished during this duplicate's
                // observation. A new acceptance must perform fresh admission.
                let checked = self.validate_observed_for(payment.clone()).await?;
                self.read(move |node| node.accept_checked(checked, false))
                    .await
            } else {
                attempt
            }
            .map_err(|code| (code, Origin::PaymentQueue))?;
            if inserted {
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
    pub(crate) fn set_ready(&self, ready: bool) -> Result<()> {
        let mut state = self.admission.state.lock().map_err(|_| Code::SafetyHalt)?;
        let ready = ready && !state.closed;
        state.ready = ready;
        self.ready.store(ready, Ordering::Release);
        drop(state);
        self.admission.changed.notify_one();
        Ok(())
    }
    /// Snapshot identity is checked at the final transition. Concurrent admissions
    /// cause a lock-safe retry, never selection from a partial classification set.
    fn admission_transition(
        &self,
        incoming: Option<Arc<admission::Checked>>,
        reused: bool,
    ) -> Result<(bool, Option<admission::Lease>)> {
        loop {
            let (generation, mut checked) = self.admission.snapshot()?;
            if let Some(candidate) = &incoming {
                if !checked.iter().any(|c| c.id == candidate.id) {
                    checked.push(candidate.clone());
                }
            }
            let candidates: Vec<_> = checked
                .iter()
                .map(|c| cec_store::WriterAdmissionCandidate {
                    tx: c.id,
                    payment: &*c.bytes,
                })
                .collect();
            let transition = self
                .writer
                .with_admission_view(
                    &candidates,
                    |view| -> Result<Option<(bool, Option<admission::Lease>)>> {
                        let fence = self.anchor_sync.admission.read_guard()?;
                        let mut state =
                            self.admission.state.lock().map_err(|_| Code::SafetyHalt)?;
                        if state.generation != generation {
                            return Ok(None);
                        }
                        if state.closed
                            || !state.ready
                            || !self.admission.service.fresh_ready()
                            || fence.paused()
                            || view.signing_halted
                        {
                            return if incoming.is_some() {
                                Err(Code::NotReady)
                            } else {
                                Ok(Some((false, None)))
                            };
                        }
                        let mut tiers = BTreeMap::new();
                        for c in &checked {
                            let entry = view.entries.get(&c.id).ok_or(Code::SafetyHalt)?;
                            let complete =
                                entry.class == cec_store::WriterAdmissionClass::CompleteReceipt;
                            let financial = view.financial_ready;
                            #[cfg(test)]
                            let financial = financial
                                && !crate::low_disk_tests::readiness_handoff_tests::financial_pause(
                                    self, c.id,
                                );
                            let eligible = financial || complete;
                            let tier = if complete {
                                0
                            } else if entry.class == cec_store::WriterAdmissionClass::Duty {
                                1
                            } else {
                                2
                            };
                            tiers.insert(c.id, eligible.then_some(tier));
                        }
                        if let Some(candidate) = &incoming {
                            if tiers.get(&candidate.id).copied().flatten().is_none() {
                                return Err(Code::NotReady);
                            }
                            if reused && !state.contains(&candidate.id) {
                                return Err(Code::NotFound);
                            }
                            let inserted = state.insert(candidate.clone())?;
                            Ok(Some((inserted, None)))
                        } else {
                            let lease =
                                admission::State::take(&self.admission, &mut state, &tiers)?;
                            Ok(Some((false, lease)))
                        }
                    },
                )
                .map_err(error::store)??;
            if let Some(result) = transition {
                if result.0 {
                    self.admission.changed.notify_one();
                }
                return Ok(result);
            }
        }
    }
    fn accept_checked(&self, checked: Arc<admission::Checked>, reused: bool) -> Result<bool> {
        self.admission_transition(Some(checked), reused)
            .map(|r| r.0)
    }
    pub(crate) fn try_dispatch(&self) -> Result<Option<admission::Lease>> {
        self.admission_transition(None, false).map(|r| r.1)
    }
    pub(crate) async fn next_admitted(self: &Arc<Self>) -> Result<admission::Lease> {
        loop {
            let notified = self.admission.changed.notified();
            if let Some(lease) = self.try_dispatch()? {
                return Ok(lease);
            }
            tokio::select! {_=notified=>{},_=tokio::time::sleep(Duration::from_millis(250))=>{}}
        }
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
        let queued = self.admission.contains(&tx)?;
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
    async fn checkpoint(self: &Arc<Self>, height: u64) -> Result<cec_api::checkpoints::Checkpoint> {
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
        Ok(self
            .engine
            .checkpoint_raw(height)
            .await?
            .with_replay(&record))
    }
    async fn checkpoint_operation(
        self: &Arc<Self>,
        operation: cec_api::checkpoints::Operation,
    ) -> Result<cec_api::checkpoints::Page> {
        use cec_api::checkpoints::{Operation, Page};
        match operation {
            Operation::Get { height } => Ok(Page::get(self.checkpoint(height).await?)),
            Operation::Stream { from_height, limit } => {
                if from_height == 0 || limit == 0 || limit > 16 {
                    return Err(Code::Malformed);
                }
                let tip = self
                    .read(|node| Ok(node.writer.committed_head().map_err(error::store)?.height))
                    .await?;
                engine::checkpoint_page(from_height, limit, tip, |height| self.checkpoint(height))
                    .await
            }
        }
    }
    /// Historical validator exports are DATA for the later native verifier.
    #[cfg(feature = "pndr-local-network-candidate")]
    async fn native_validators(self: &Arc<Self>, height: u64) -> Result<Value> {
        let original = self.genesis.ledger();
        let descriptor = original.descriptor();
        if self.context != original.context() || self.descriptor.bytes() != descriptor.bytes() {
            return Err(Code::WrongNetwork);
        }
        // B10 current admission has no fixed-member native-history source.
        // Its normal node remains constructible; history must use the selected
        // independently authenticated offline observer path.
        let retained_live = descriptor.dpos_b10_retained_live_local();
        if descriptor.dpos_b10_unified_local() && !retained_live {
            return Err(Code::WrongProfile);
        }
        let p3 = descriptor.dpos_reward_only();
        let p5 = descriptor.dpos_native_financial();
        let p6 = descriptor.dpos_owner_transfer();
        let p11 = descriptor.dpos_share_recovery();
        let p7 = descriptor.dpos_commission_share() && !p11;
        let p10 = descriptor.dpos_reserve_recovery();
        let p9 = descriptor.dpos_reserve_capture() && !p10;
        let expected_profile = if let Some(candidate) = descriptor.synthetic_candidate() {
            candidate.profile()
        } else if descriptor.dpos_b10_a8_live_local() {
            cec_core::pndr_dpos_b10_a8_binding::profile()
        } else if retained_live {
            cec_core::pndr_dpos_b10_a7_binding::profile()
        } else if descriptor.dpos_b10_swap_local() {
            cec_core::pndr_dpos_b10_p5_binding::profile()
        } else if descriptor.dpos_b10_conditional_local() {
            cec_core::pndr_dpos_b10_p4_binding::profile()
        } else if descriptor.dpos_b08_local() {
            cec_core::pndr_dpos_b08_binding::profile()
        } else if descriptor.dpos_b07_local()
            || descriptor.dpos_b06_local()
            || descriptor.dpos_b04_local()
        {
            cec_ledger::staking::authority_continuity_profile()
        } else if descriptor.swaps_s08_local() {
            cec_core::pndr_s28_capacity::SwapsS08Local::identity()
        } else if descriptor.swaps_s18_local() {
            cec_core::pndr_s28_capacity::SwapsS18Local::identity()
        } else if descriptor.swaps_s09_local() {
            cec_core::pndr_s28_capacity::SwapsS09Local::identity()
        } else if descriptor.swaps_s07_local() {
            cec_core::pndr_s28_capacity::SwapsS07Local::identity()
        } else if descriptor.swaps_s06_local() {
            cec_core::pndr_s28_capacity::SwapsS06Local::identity()
        } else if descriptor.swaps_s05_local() {
            cec_core::pndr_s28_capacity::SwapsS05Local::identity()
        } else if descriptor.swaps_s04_local() {
            cec_core::pndr_s28_capacity::SwapsS04Local::identity()
        } else if descriptor.dpos_s06_local() {
            cec_core::pndr_s28_capacity::DposS06Local::identity()
        } else if descriptor.nam_s12_local() {
            cec_core::pndr_s28_capacity::NamS12Local::identity()
        } else if descriptor.nam_s10_local() {
            cec_core::pndr_s28_capacity::NamS10Local::identity()
        } else if p11 {
            cec_core::pndr_s28_capacity::DposP11Local::identity()
        } else if p10 {
            cec_core::pndr_s28_capacity::DposP10Local::identity()
        } else if p9 {
            cec_core::pndr_s28_capacity::DposP9Local::identity()
        } else if p7 {
            cec_core::pndr_s28_capacity::DposP7Local::identity()
        } else if p6 {
            cec_core::pndr_s28_capacity::DposP6Local::identity()
        } else if p5 {
            cec_core::pndr_s28_capacity::DposP5Local::identity()
        } else if p3 {
            cec_core::pndr_s28_capacity::DposP3Local::identity()
        } else {
            cec_core::pndr_s28_capacity::DposI5Local::identity()
        };
        if !descriptor.network_admission_allowed()
            || !descriptor.nam_genesis().partition().is_dpos()
            || descriptor
                .staking_config()
                .is_none_or(|config| config.local_profile != expected_profile)
            || descriptor.members().len() != if p3 || p5 { 4 } else { 1 }
        {
            return Err(Code::WrongProfile);
        }
        let keys = descriptor
            .members()
            .iter()
            .map(|member| member.comet_public_key)
            .collect::<Vec<_>>();
        let initial = original
            .staking()
            .ok_or(Code::WrongProfile)?
            .authority_at(1)
            .map_err(|_| Code::SafetyHalt)?;
        let initial_keys = initial
            .iter()
            .map(|member| member.consensus)
            .collect::<BTreeSet<_>>();
        if initial.len() != keys.len() || initial_keys != keys.iter().copied().collect() {
            return Err(Code::WrongProfile);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(Code::WrongProfile)?;
        if retained_live
            || descriptor.dpos_b08_local()
            || descriptor.dpos_b07_local()
            || descriptor.dpos_b06_local()
            || descriptor.dpos_b04_local()
        {
            native_validators_exact_source(
                permit.manifest(),
                &self.engine,
                &keys,
                if let Some(candidate) = descriptor.synthetic_candidate() {
                    candidate.authorization_schema()
                } else if descriptor.dpos_b10_a8_live_local() {
                    cec_core::pndr_dpos_b10_a8_binding::AUTHORIZATION_SCHEMA
                } else if retained_live {
                    cec_core::pndr_dpos_b10_a7_binding::AUTHORIZATION_SCHEMA
                } else if descriptor.dpos_b08_local() {
                    cec_core::pndr_dpos_b08_binding::AUTHORIZATION_SCHEMA
                } else if descriptor.dpos_b07_local() {
                    cec_core::pndr_dpos_b07_binding::AUTHORIZATION_SCHEMA
                } else if descriptor.dpos_b04_local() {
                    cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
                } else {
                    cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
                },
                4,
            )?;
        } else if descriptor.dpos_b10_conditional_local() || descriptor.dpos_b10_swap_local() {
            return Err(Code::WrongProfile);
        } else if descriptor.nam_fee_local() {
            native_validators_exact_source(
                permit.manifest(),
                &self.engine,
                &keys,
                if descriptor.swaps_s08_local() {
                    "cec-swaps-s08-local-network-authorization-v1"
                } else if descriptor.swaps_s18_local() {
                    "cec-swaps-s18-local-network-authorization-v1"
                } else if descriptor.swaps_s09_local() {
                    "cec-swaps-s09-local-network-authorization-v1"
                } else if descriptor.swaps_s07_local() {
                    "cec-swaps-s07-local-network-authorization-v1"
                } else if descriptor.swaps_s06_local() {
                    "cec-swaps-s06-local-network-authorization-v1"
                } else if descriptor.swaps_s05_local() {
                    "cec-swaps-s05-local-network-authorization-v1"
                } else if descriptor.swaps_s04_local() {
                    "cec-swaps-s04-local-network-authorization-v1"
                } else if descriptor.dpos_s06_local()
                    && permit.manifest()["schema_version"]
                        == cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
                } else if descriptor.dpos_s06_local()
                    && permit.manifest()["schema_version"]
                        == cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                } else if descriptor.dpos_s06_local()
                    && cec_core::pndr_wallet_gui_s25_binding::verify_manifest(permit.manifest()).is_ok()
                {
                    cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
                } else if descriptor.dpos_s06_local()
                    && cec_core::pndr_wallet_installed_binding::verify_manifest(permit.manifest())
                        .is_ok()
                {
                    cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA
                } else if descriptor.dpos_s06_local() {
                    "cec-dpos-s06-local-network-authorization-v3"
                } else if descriptor.nam_s12_local() {
                    "cec-nam-s12-local-network-authorization-v1"
                } else {
                    "cec-nam-s10-local-network-authorization-v1"
                },
                4,
            )?;
        } else {
            native_validators_members_source(
                permit.manifest(),
                &self.engine,
                &keys,
                p3,
                p5,
                p6,
                p7,
                p9,
                p10,
                p11,
            )?;
        }
        if self.engine.expected_chain_id != original.chain_id() {
            return Err(Code::WrongNetwork);
        }

        let keys = self
            .read(move |node| {
                let ledger = node.writer.snapshot().map_err(error::store)?;
                if ledger.context() != node.context
                    || ledger.descriptor().bytes() != node.genesis.ledger().descriptor().bytes()
                {
                    return Err(Code::WrongNetwork);
                }
                let staking = ledger.staking().ok_or(Code::WrongProfile)?;
                // The guarded writer admits DPoS commits only with authenticated
                // native input. Its retained finalized input, rather than an RPC
                // tip or a caller's height, establishes the historical ceiling.
                if staking.height() != ledger.height() {
                    return Err(Code::SafetyHalt);
                }
                if ledger.height() > 0 {
                    staking
                        .finalized_native_input(ledger.height())
                        .map_err(|_| Code::SafetyHalt)?;
                }
                native_validators_height(height, ledger.height())?;
                let selected = staking
                    .authority_at(height)
                    .map_err(|_| Code::SafetyHalt)?
                    .into_iter()
                    .map(|power| power.consensus)
                    .collect::<Vec<_>>();
                // The live retained profiles use the checked historical authority.
                // Genesis identifies the RPC source, and the engine decoder
                // independently checks the exact returned set and its bounds.
                if node.descriptor.dpos_s06_local() {
                    if !matches!(selected.len(), 3 | 4)
                        || selected.iter().any(|key| !keys.contains(key))
                    {
                        return Err(Code::WrongProfile);
                    }
                } else if !retained_live
                    && (selected.len() != keys.len()
                        || selected.iter().any(|key| !keys.contains(key)))
                {
                    return Err(Code::WrongProfile);
                }
                Ok(selected)
            })
            .await?;
        self.engine.validators_raw_members(height, &keys).await
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    async fn native_validators(self: &Arc<Self>, _height: u64) -> Result<Value> {
        Err(Code::WrongProfile)
    }
    async fn operation(
        self: &Arc<Self>,
        request: Request,
        authorization: Option<String>,
    ) -> Result<Value> {
        // The exact closed operational fixture exposes only read-only health.
        // All transaction, financial-control and peer admission stays closed.
        if !(self.descriptor.dpos_operational_entry() && matches!(&request, Request::GetHealth)) {
            self.require_network_admission()?;
        }
        if self.admission.service.closing()
            && !matches!(
                &request,
                Request::GetHealth
                    | Request::GetMetrics
                    | Request::GetNetwork
                    | Request::GetPaymentStatus { .. }
                    | Request::GetFeeContribution { .. }
                    | Request::GetFeeGroup { .. }
                    | Request::GetArtifact { .. }
            )
        {
            return Err(Code::NotReady);
        }
        // Reward-only admission is enforced before decoding client candidates,
        // scheduling proofs or creating any durable financial reservation.
        if self.descriptor.dpos_reward_only() && !reward_only_read_request(&request) {
            return Err(Code::FastPathDisabled);
        }
        match request {
            Request::DposP5Control { action } => {
                if self.descriptor.dpos_b08_local()
                    || self.descriptor.dpos_b07_local()
                    || self.descriptor.dpos_b10_retained_live_local()
                {
                    dpos_p5::control_b07(self.clone(), action, authorization.as_deref()).await
                } else if self.descriptor.dpos_b06_local() || self.descriptor.dpos_b04_local() {
                    dpos_p5::control_b06(self.clone(), action, authorization.as_deref()).await
                } else {
                    dpos_p5::control(self.clone(), action, authorization.as_deref()).await
                }
            },
            Request::NamS10FeeWindow {height} => {
                if !self.descriptor.nam_fee_local() || !self.descriptor.fee_acceleration_allowed() {return Err(Code::FastPathDisabled);}
                if authorization.as_deref()!=Some(self.metrics_authorization.as_str()) {return Err(Code::LocalAuthRequired);}
                self.writer.set_nam_s10_fee_window(height).map_err(error::store)?;
                Ok(json!({"status":"LOCAL_OPTIONAL_WINDOW","height":height,"head":self.writer.committed_head().map_err(error::store)?.height}))
            },
            Request::NamS10Control { action } => dpos_p5::control_nam_s10(self.clone(),action,authorization.as_deref()).await,
            Request::DposP6Control { action } => dpos_p5::control_p6(self.clone(), action, authorization.as_deref()).await,
            Request::DposP7Control { action } => dpos_p5::control_p7(self.clone(), action, authorization.as_deref()).await,
            Request::DposP9Control { action } => dpos_p5::control_p9(self.clone(), action, authorization.as_deref()).await,
            Request::DposP11Control { action } => dpos_p5::control_p11(self.clone(), action, authorization.as_deref()).await,
            Request::DposP10Control { action } => dpos_p5::control_p10(self.clone(), action, authorization.as_deref()).await,
            Request::GetNetwork => {
                let mut network = json!({"network_descriptor_b64":cec_api::encode(self.descriptor.bytes()),"network_id_hex":hex::encode(self.context.network),"config_hash_hex":hex::encode(self.context.config),"profile_id_hex":hex::encode(self.context.profile),"genesis_hash_hex":hex::encode(self.genesis.ledger().genesis_hash()),"engine_genesis_sha256_hex":hex::encode(self.genesis.engine_sha256()),"mode":"cec"});
                if let Some(candidate) = self.descriptor.synthetic_candidate() {
                    network["candidate"] = serde_json::from_slice(candidate.parameters())
                        .expect("fixed synthetic candidate capability");
                }
                Ok(network)
            },
            Request::GetNativeValidators { height } => self.native_validators(height).await,
            Request::DryRun { payment_b64 } => {
                let payment =
                    cec_api::decode(&payment_b64, self.descriptor.limits().max_transaction_bytes)?;
                let tx = self.validate(payment).await?;
                Ok(json!({"tx_id_hex":hex::encode(tx),"status":"VALID_NOT_RESERVED"}))
            }
            Request::SubmitPayment { payment_b64 } => self.submit_payment(payment_b64).await,
            Request::ContinueReservedPayment { payment_b64, reserve_b64, check_only } => {
                collector::continue_reserved_payment(self.clone(), payment_b64, reserve_b64, check_only).await
            }
            Request::ReservePayment { payment_b64 } => fee_market::reserve(self.clone(),payment_b64).await,
            Request::SubmitFeeContribution { target_b64,reserve_b64,payment_b64,slot } => fee_market::contribute(self.clone(),target_b64,reserve_b64,payment_b64,slot,true).await,
            Request::CertifyFeeContribution { target_b64,reserve_b64,payment_b64,slot } => fee_market::contribute(self.clone(),target_b64,reserve_b64,payment_b64,slot,false).await,
            Request::SubmitFeeGroup { group_b64 } => fee_market::submit(self.clone(),group_b64).await,
            Request::GetFeeContribution {tx_id_hex} => {
                let id=cec_api::id(&tx_id_hex)?;
                self.read(move |node|fee_market::query(node,"fee_contribution",id)).await
            },
            Request::GetFeeGroup {target_id_hex} => {
                let id=cec_api::id(&target_id_hex)?;
                self.read(move |node|fee_market::query(node,"fee_group",id)).await
            },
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
                    cec_api::ArtifactKind::Receipt => ArtifactKind::Receipt,
                };
                let artifact = self.read(move |node| node.writer.artifacts(selected, tx, 1).map_err(error::store)?.pop().ok_or(Code::NotFound)).await?;
                // Recheck after the async read handoff: a seal may have
                // invalidated these cached signature bytes in the meantime.
                peer::validate_artifact_emission(selected, &artifact, |vote| {
                    if self.admission.service.closing() { return Err(Code::NotReady); }
                    self.writer.validate_signed_vote_emission(vote).map_err(error::store)
                })?;
                Ok(
                    json!({"tx_id_hex":tx_id_hex,"kind":kind,"artifact_b64":cec_api::encode(&artifact)}),
                )
            }
            Request::GetCheckpoint { .. } | Request::StreamCheckpoints { .. } => Err(Code::Malformed),
            Request::GetHealth => self.read(|node| {
                let current_financial_snapshot = node.b06_financial.as_ref()
                    .is_none_or(|selected| selected.check(&node.writer).is_ok());
                // One bounded writer read keeps the retained-payment census,
                // checkpoint and durable sequence coherent. Its lock is
                // released before the separate volatile collector observation.
                let snapshot = node.writer.health_snapshot().map_err(error::store)?;
                let head = snapshot.head;
                let writer = snapshot.status;
                let payment_backlog = health::payment_backlog(snapshot.payment_backlog);
                let financial = if node.descriptor.dpos_native_financial()
                    || node.descriptor.dpos_operational_entry() {
                    let status = node.writer.financial_handover_status().map_err(error::store)?;
                    let extension = node.writer.operational_extension().map_err(error::store)?;
                    let effect_lease = node.writer.operational_effect_clock().map_err(error::store)?.and_then(|clock| clock.effect_lease().map(|lease| json!({
                        "clock_sha256_hex":hex::encode(clock.clock_sha256()),"selection_sha256_hex":hex::encode(clock.selection_digest()),
                        "run_ordinal":lease.run_ordinal,"master_authorization_sha256":hex::encode(lease.master_authorization_sha256),
                        "predecessor_clock_sha256":hex::encode(lease.predecessor_clock_sha256),"checkpoint_height":lease.checkpoint.height,
                        "checkpoint_block_hash_hex":hex::encode(lease.checkpoint.block_hash),"checkpoint_state_hash_hex":hex::encode(lease.checkpoint.state_hash)})));
                    let extension = extension.map(|extension| json!({
                        "permit_digest_hex":hex::encode(extension.identity()),
                        "max_handovers":extension.max_handovers(),
                        "max_native_height":extension.max_native_height(),
                        "monitor_max_height":extension.monitor_max_height(),"effect_lease":effect_lease}));
                    let mut financial = json!({"ready":status.ready,"sealed":status.sealed,
                        "installed_root_hex":status.installed.map(hex::encode),
                        "completed_handovers":status.completed_handovers,"remaining_handovers":status.remaining_handovers,
                        "reserved_journal_bytes":status.reserved_journal_bytes,"max_journal_bytes":status.max_journal_bytes});
                    if let Some(extension) = extension { financial["operational_extension"] = extension; }
                    financial
                } else { Value::Null };
                let (queued, active) = node.admission.counts()?;
                let financial_ready = financial.get("ready").and_then(Value::as_bool);
                let operator_service = node.admission.service.projection(node.b06_financial.is_some(), node.anchor_sync.admission.paused(), financial_ready, writer.signing_halted, head.height, queued, active)?;
                let locally_ready = node.ready.load(Ordering::Acquire) && node.admission.service.fresh_ready();
                let consensus_ready = node.b06_financial.is_none() && if node.descriptor.dpos_b10_retained_live_local() {
                    operator_service["native"]["consensus_available"].as_bool() == Some(true)
                } else {
                    locally_ready
                };
                Ok(
                    json!({"operator_service":operator_service,"ready":current_financial_snapshot&&locally_ready&&(node.b06_financial.is_some()||consensus_ready)&&!node.anchor_sync.admission.paused()&&financial_ready!=Some(false)&&!writer.signing_halted,"consensus_ready":consensus_ready,"readiness_source":if node.descriptor.dpos_b04_local(){"b04-independent-signed-history"}else if node.b06_financial.is_some(){"b06-independent-signed-history"}else{"native-engine"},"financial":financial,"height":head.height,"state_hash_hex":hex::encode(head.state_hash),"config_hash_hex":hex::encode(node.context.config),"profile_id_hex":hex::encode(node.context.profile),"signing_halted":writer.signing_halted,"reserve_count":writer.reserve_count,"reserve_budget":writer.reserve_budget,"durable_sequence":writer.durable_sequence,"backlog":node.admission.len()?,"payment_backlog":payment_backlog,"verification_active":writer.active_verifications,"verification_queued":writer.queued_verifications,"version":env!("CARGO_PKG_VERSION"),"version_hashes":node.provenance,"disk":health::disk(&node.database),"minimum_free_disk_bytes":node.minimum_free_disk_bytes}),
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
                        "mode":"cec",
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
    pub async fn api(
        self: Arc<Self>,
        request: Request,
        authorization: Option<String>,
    ) -> cec_api::http::ServerResponse {
        use cec_api::{checkpoints::Operation, http::ServerResponse};
        if self.awaiting_a8_financial_binding.load(Ordering::Acquire)
            && !matches!(
                &request,
                Request::GetHealth
                    | Request::GetMetrics
                    | Request::GetNetwork
                    | Request::GetNativeValidators { .. }
                    | Request::GetPaymentStatus { .. }
                    | Request::GetArtifact { .. }
                    | Request::DposP5Control {
                        action: cec_api::dpos_p5::Action::Status {}
                            | cec_api::dpos_p5::Action::Transition {}
                            | cec_api::dpos_p5::Action::ExportEnrollment { .. },
                    }
            )
        {
            self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
            return ServerResponse::Json(Response::error(Code::NotReady));
        }
        if let Some(operation) = Operation::from_request(&request) {
            let result = match self.require_network_admission() {
                Ok(()) => self.checkpoint_operation(operation).await,
                Err(code) => Err(code),
            };
            if result.is_err() {
                self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
            }
            return ServerResponse::Checkpoints { operation, result };
        }
        ServerResponse::Json(match self.operation(request, authorization).await {
            Ok(value) => Response::success(value),
            Err(code) => {
                self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
                Response::error(code)
            }
        })
    }
}

#[cfg(any(test, feature = "pndr-local-network-candidate"))]
fn native_validators_height(height: u64, committed_native_height: u64) -> Result<()> {
    if height == 0 {
        return Err(Code::Malformed);
    }
    if height
        > committed_native_height
            .checked_add(1)
            .ok_or(Code::SafetyHalt)?
    {
        return Err(Code::NotFound);
    }
    Ok(())
}

#[cfg(feature = "pndr-local-network-candidate")]
fn native_validators_source(manifest: &Value, engine: &engine::Engine, key: &Id) -> Result<()> {
    native_validators_members_source(
        manifest,
        engine,
        &[*key],
        false,
        false,
        false,
        false,
        false,
        false,
        false,
    )
}

#[cfg(feature = "pndr-local-network-candidate")]
fn native_validators_members_source(
    manifest: &Value,
    engine: &engine::Engine,
    keys: &[Id],
    p3: bool,
    p5: bool,
    p6: bool,
    p7: bool,
    p9: bool,
    p10: bool,
    p11: bool,
) -> Result<()> {
    let schema = if p11 {
        "cec-dpos-s05-p11-local-network-authorization-v1"
    } else if p10 {
        "cec-dpos-s05-p10-local-network-authorization-v1"
    } else if p9 {
        "cec-dpos-s05-p9-local-network-authorization-v1"
    } else if p7 {
        "cec-dpos-s05-p7-local-network-authorization-v1"
    } else if p6 {
        "cec-dpos-s05-p6-local-network-authorization-v1"
    } else if p5 {
        "cec-dpos-s05-p5-local-network-authorization-v1"
    } else if p3 {
        "cec-dpos-s05-p3-local-network-authorization-v1"
    } else {
        "cec-dpos-i5-local-network-authorization-v1"
    };
    native_validators_exact_source(
        manifest,
        engine,
        keys,
        schema,
        if p3 || p5 || p6 || p7 || p9 || p10 || p11 {
            4
        } else {
            1
        },
    )
}
#[cfg(feature = "pndr-local-network-candidate")]
fn native_validators_exact_source(
    manifest: &Value,
    engine: &engine::Engine,
    keys: &[Id],
    schema: &str,
    members: usize,
) -> Result<()> {
    if manifest["schema_version"] != schema || keys.len() != members {
        return Err(Code::WrongProfile);
    }
    let selected_count = if matches!(
        schema,
        cec_core::pndr_dpos_b10_a8_binding::AUTHORIZATION_SCHEMA
            | cec_core::dpos_s01_candidate::AUTHORIZATION_SCHEMA
            | cec_core::dpos_s02_candidate::AUTHORIZATION_SCHEMA
    ) {
        cec_core::pndr_dpos_b10_a8_binding::ROLE_COUNT
    } else {
        keys.len()
    };
    let nodes = manifest["nodes"]
        .as_array()
        .filter(|nodes| nodes.len() == selected_count)
        .ok_or(Code::WrongProfile)?;
    let expected = keys.iter().map(hex::encode).collect::<BTreeSet<_>>();
    let actual = nodes
        .get(..keys.len())
        .ok_or(Code::WrongProfile)?
        .iter()
        .map(|node| {
            node["comet_public_key_hex"]
                .as_str()
                .map(str::to_owned)
                .ok_or(Code::WrongNetwork)
        })
        .collect::<Result<BTreeSet<_>>>()?;
    if expected.len() != keys.len()
        || actual != expected
        || !engine.address.ip().is_loopback()
        || engine.address.port() == 0
    {
        return Err(Code::WrongNetwork);
    }
    let own = nodes
        .iter()
        .filter(|node| node["engine_node_id"].as_str() == Some(engine.expected_node_id.as_str()))
        .collect::<Vec<_>>();
    if own.len() != 1 || own[0]["engine_rpc"].as_str() != Some(engine.address.to_string().as_str())
    {
        return Err(Code::WrongNetwork);
    }
    Ok(())
}

/// A P3 node exposes only native observation and operational health. Checkpoint
/// exports use their separate public read route; no client financial operation
/// reaches candidate decoding, CEC collection, or a durable writer command.
fn reward_only_read_request(request: &Request) -> bool {
    matches!(
        request,
        Request::GetNetwork
            | Request::GetNativeValidators { .. }
            | Request::GetHealth
            | Request::GetMetrics
    )
}

#[cfg(test)]
#[test]
fn dpos_p3_client_admission_is_read_only_before_candidate_decode() {
    for request in [
        Request::GetNetwork,
        Request::GetNativeValidators { height: 1 },
        Request::GetHealth,
        Request::GetMetrics,
    ] {
        assert!(reward_only_read_request(&request));
    }
    for request in [
        Request::DryRun {
            payment_b64: "invalid".into(),
        },
        Request::SubmitPayment {
            payment_b64: "invalid".into(),
        },
    ] {
        assert!(!reward_only_read_request(&request));
    }
}

/// Shared production policy guard, checked before action or API projection.
pub fn require_network_admission(descriptor: &NetworkDescriptor) -> Result<()> {
    if !descriptor.network_admission_allowed() {
        return Err(Code::FastPathDisabled);
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn private_lookup_routes_refuse() {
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

#[cfg(test)]
fn assert_json_response(response: cec_api::http::ServerResponse) -> cec_api::Response {
    let cec_api::http::ServerResponse::Json(response) = response else {
        panic!("non-checkpoint operation returned checkpoint data");
    };
    response
}

#[cfg(test)]
#[test]
fn native_validators_height_uses_committed_native_head_plus_one() {
    assert_eq!(native_validators_height(1, 0), Ok(()));
    assert_eq!(native_validators_height(242, 241), Ok(()));
    assert_eq!(native_validators_height(1, 540), Ok(()));
    assert_eq!(native_validators_height(0, 540), Err(Code::Malformed));
    assert_eq!(native_validators_height(542, 540), Err(Code::NotFound));
    assert_eq!(native_validators_height(1, u64::MAX), Err(Code::SafetyHalt));
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn native_validators_source_requires_original_i5_permit_and_bound_loopback() {
    let key = [7; 32];
    let engine = engine::Engine {
        address: "127.0.0.1:26657".parse().unwrap(),
        max_response: cec_api::MAX_NATIVE_VALIDATORS,
        expected_chain_id: "original-chain".into(),
        expected_node_id: "original-node".into(),
    };
    let valid = json!({"schema_version":"cec-dpos-i5-local-network-authorization-v1","nodes":[{
        "engine_rpc":"127.0.0.1:26657","engine_node_id":"original-node","comet_public_key_hex":hex::encode(key)
    }]});
    assert_eq!(native_validators_source(&valid, &engine, &key), Ok(()));
    for (pointer, replacement, expected) in [
        (
            "/schema_version",
            json!("cec-nam-local-network-authorization-v1"),
            Code::WrongProfile,
        ),
        ("/nodes", json!([]), Code::WrongProfile),
        (
            "/nodes/0/engine_rpc",
            json!("127.0.0.1:26658"),
            Code::WrongNetwork,
        ),
        (
            "/nodes/0/engine_node_id",
            json!("other-node"),
            Code::WrongNetwork,
        ),
        (
            "/nodes/0/comet_public_key_hex",
            json!(hex::encode([8; 32])),
            Code::WrongNetwork,
        ),
    ] {
        let mut bad = valid.clone();
        *bad.pointer_mut(pointer).unwrap() = replacement;
        assert_eq!(native_validators_source(&bad, &engine, &key), Err(expected));
    }
    let unbound = engine::Engine {
        address: "192.0.2.1:26657".parse().unwrap(),
        ..engine
    };
    assert_eq!(
        native_validators_source(&valid, &unbound, &key),
        Err(Code::WrongNetwork)
    );
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn dpos_p3_native_validators_source_binds_all_members() {
    let keys = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let engine = engine::Engine {
        address: "127.0.0.1:26657".parse().unwrap(),
        max_response: cec_api::MAX_NATIVE_VALIDATORS,
        expected_chain_id: "p3-chain".into(),
        expected_node_id: "node-2".into(),
    };
    let nodes = keys.iter().enumerate().map(|(i,key)| json!({
        "engine_node_id":format!("node-{i}"),
        "engine_rpc":if i==2 {"127.0.0.1:26657".to_string()} else {format!("127.0.0.1:{}",27000+i)},
        "comet_public_key_hex":hex::encode(key)
    })).collect::<Vec<_>>();
    let valid =
        json!({"schema_version":"cec-dpos-s05-p3-local-network-authorization-v1", "nodes":nodes});
    assert_eq!(
        native_validators_members_source(
            &valid, &engine, &keys, true, false, false, false, false, false, false
        ),
        Ok(())
    );
    assert_eq!(
        native_validators_members_source(
            &valid, &engine, &keys, false, false, false, false, false, false, false
        ),
        Err(Code::WrongProfile)
    );
    let mut wrong = valid.clone();
    wrong["nodes"][3]["comet_public_key_hex"] = json!(hex::encode([9; 32]));
    assert_eq!(
        native_validators_members_source(
            &wrong, &engine, &keys, true, false, false, false, false, false, false
        ),
        Err(Code::WrongNetwork)
    );
    wrong = valid.clone();
    wrong["nodes"][3] = wrong["nodes"][2].clone();
    assert_eq!(
        native_validators_members_source(
            &wrong, &engine, &keys, true, false, false, false, false, false, false
        ),
        Err(Code::WrongNetwork)
    );
    wrong = valid.clone();
    wrong["schema_version"] = json!("cec-dpos-i5-local-network-authorization-v1");
    assert_eq!(
        native_validators_members_source(
            &wrong, &engine, &keys, true, false, false, false, false, false, false
        ),
        Err(Code::WrongProfile)
    );
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn p6_native_history_route_refuses_p5_and_incomplete_members() {
    let keys = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let engine = engine::Engine {
        address: "127.0.0.1:26657".parse().unwrap(),
        max_response: cec_api::MAX_NATIVE_VALIDATORS,
        expected_chain_id: "p6-chain".into(),
        expected_node_id: "node-0".into(),
    };
    let nodes = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({
                "engine_node_id":format!("node-{i}"),
                "engine_rpc":format!("127.0.0.1:{}",26657+i),
                "comet_public_key_hex":hex::encode(key),
            })
        })
        .collect::<Vec<_>>();
    let mut permit =
        json!({"schema_version":"cec-dpos-s05-p6-local-network-authorization-v1","nodes":nodes});
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, true, false, false, false, false
        ),
        Ok(())
    );
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, false, false, false
        ),
        Err(Code::WrongProfile)
    );
    permit["schema_version"] = json!("cec-dpos-s05-p5-local-network-authorization-v1");
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, true, false, false, false, false
        ),
        Err(Code::WrongProfile)
    );
    permit["schema_version"] = json!("cec-dpos-s05-p6-local-network-authorization-v1");
    permit["nodes"][3] = permit["nodes"][2].clone();
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, true, false, false, false, false
        ),
        Err(Code::WrongNetwork)
    );
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn p7_native_history_route_refuses_prior_profiles_and_incomplete_members() {
    let keys = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let engine = engine::Engine {
        address: "127.0.0.1:26657".parse().unwrap(),
        max_response: cec_api::MAX_NATIVE_VALIDATORS,
        expected_chain_id: "p7-chain".into(),
        expected_node_id: "node-0".into(),
    };
    let nodes = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({
                "engine_node_id":format!("node-{i}"),
                "engine_rpc":format!("127.0.0.1:{}",26657+i),
                "comet_public_key_hex":hex::encode(key),
            })
        })
        .collect::<Vec<_>>();
    let mut permit =
        json!({"schema_version":"cec-dpos-s05-p7-local-network-authorization-v1","nodes":nodes});
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, true, false, false, false
        ),
        Ok(())
    );
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, false, false, false
        ),
        Err(Code::WrongProfile)
    );
    permit["schema_version"] = json!("cec-dpos-s05-p5-local-network-authorization-v1");
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, true, false, false, false
        ),
        Err(Code::WrongProfile)
    );
    permit["schema_version"] = json!("cec-dpos-s05-p7-local-network-authorization-v1");
    permit["nodes"][3] = permit["nodes"][2].clone();
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, true, false, false, false
        ),
        Err(Code::WrongNetwork)
    );
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn p10_p11_native_history_routes_refuse_prior_profiles_and_incomplete_members() {
    check_recovery_native_history_route(false);
    check_recovery_native_history_route(true);
}
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
fn check_recovery_native_history_route(p11: bool) {
    let schema = if p11 {
        "cec-dpos-s05-p11-local-network-authorization-v1"
    } else {
        "cec-dpos-s05-p10-local-network-authorization-v1"
    };
    let keys = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let engine = engine::Engine {
        address: "127.0.0.1:26657".parse().unwrap(),
        max_response: cec_api::MAX_NATIVE_VALIDATORS,
        expected_chain_id: "p10-chain".into(),
        expected_node_id: "node-0".into(),
    };
    let nodes = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({
                "engine_node_id":format!("node-{i}"),
                "engine_rpc":format!("127.0.0.1:{}",26657+i),
                "comet_public_key_hex":hex::encode(key),
            })
        })
        .collect::<Vec<_>>();
    let mut permit = json!({"schema_version":schema,"nodes":nodes});
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, false, !p11, p11
        ),
        Ok(())
    );
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, false, false, false
        ),
        Err(Code::WrongProfile)
    );
    permit["schema_version"] = json!("cec-dpos-s05-p5-local-network-authorization-v1");
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, false, !p11, p11
        ),
        Err(Code::WrongProfile)
    );
    permit["schema_version"] = json!(schema);
    permit["nodes"][3] = permit["nodes"][2].clone();
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, false, !p11, p11
        ),
        Err(Code::WrongNetwork)
    );
}
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn p9_native_history_route_refuses_prior_profiles_and_incomplete_members() {
    let keys = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let engine = engine::Engine {
        address: "127.0.0.1:26657".parse().unwrap(),
        max_response: cec_api::MAX_NATIVE_VALIDATORS,
        expected_chain_id: "p9-chain".into(),
        expected_node_id: "node-0".into(),
    };
    let nodes = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({
                "engine_node_id":format!("node-{i}"),
                "engine_rpc":format!("127.0.0.1:{}",26657+i),
                "comet_public_key_hex":hex::encode(key),
            })
        })
        .collect::<Vec<_>>();
    let mut permit =
        json!({"schema_version":"cec-dpos-s05-p9-local-network-authorization-v1","nodes":nodes});
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, true, false, false
        ),
        Ok(())
    );
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, false, false, false
        ),
        Err(Code::WrongProfile)
    );
    permit["schema_version"] = json!("cec-dpos-s05-p5-local-network-authorization-v1");
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, true, false, false
        ),
        Err(Code::WrongProfile)
    );
    permit["schema_version"] = json!("cec-dpos-s05-p9-local-network-authorization-v1");
    permit["nodes"][3] = permit["nodes"][2].clone();
    assert_eq!(
        native_validators_members_source(
            &permit, &engine, &keys, false, true, false, false, true, false, false
        ),
        Err(Code::WrongNetwork)
    );
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn nam_fee_native_history_source_requires_exact_permit_and_complete_roster() {
    let keys = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let engine = engine::Engine {
        address: "127.0.0.1:26657".parse().unwrap(),
        max_response: cec_api::MAX_NATIVE_VALIDATORS,
        expected_chain_id: "s10-component".into(),
        expected_node_id: "node-0".into(),
    };
    let nodes=keys.iter().enumerate().map(|(i,key)|json!({"engine_node_id":format!("node-{i}"),"engine_rpc":format!("127.0.0.1:{}",26657+i),"comet_public_key_hex":hex::encode(key)})).collect::<Vec<_>>();
    for schema in [
        "cec-nam-s10-local-network-authorization-v1",
        "cec-nam-s12-local-network-authorization-v1",
    ] {
        let mut permit = json!({"schema_version":schema,"nodes":nodes});
        let check = |v: &Value| native_validators_exact_source(v, &engine, &keys, schema, 4);
        assert_eq!(check(&permit), Ok(()));
        permit["schema_version"] = json!("cec-dpos-s05-p6-local-network-authorization-v1");
        assert_eq!(check(&permit), Err(Code::WrongProfile));
        permit["schema_version"] = json!(schema);
        permit["nodes"][3] = permit["nodes"][2].clone();
        assert_eq!(check(&permit), Err(Code::WrongNetwork));
    }
    assert!(serde_json::from_value::<Request>(json!({"operation":"nam_s10_control","action":{"kind":"vote","phase":"reserve","payment_b64":"AA==","reservation_b64":null,"continuation":false}})).is_err());
    assert!(
        serde_json::from_value::<Request>(json!({"operation":"nam_s10_fee_window","height":"1"}))
            .is_err()
    );
    assert!(
        serde_json::from_value::<Request>(
            json!({"operation":"nam_s10_fee_window","height":1,"cancel":true})
        )
        .is_err()
    );
}
