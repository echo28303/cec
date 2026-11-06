//! One-note off-chain disclosure jobs. No durable wallet mutation or financial
//! authorization lives here. Only the detached owner field goes to the worker.
use crate::pndr_disclosure::{DisclosurePreview, DisclosureSelector};
use crate::runtime_actor::{JobTicket, TicketScope, WorkerError};
use crate::{Id, Result, WalletError};
use cec_disclosure::{
    SelectedOutputDisclosureV1,
    control::{self, Attachment, ControlBinding, Mode},
};
use cec_nam::note::FieldBytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

pub const CONTROL_LIFETIME: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlMode {
    ControlOnly,
    Nullifier,
}
impl ControlMode {
    pub(crate) fn proof_mode(self) -> Mode {
        match self {
            Self::ControlOnly => Mode::ControlOnly,
            Self::Nullifier => Mode::Nullifier,
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub selector: DisclosureSelector,
    pub mode: ControlMode,
    pub challenge: Id,
}
impl ControlRequest {
    pub fn valid(&self) -> bool {
        self.selector.valid()
    }
}

/// Public cut description, never history authority or a wallet opening.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlCut {
    pub engine_genesis_sha256: Id,
    pub committed_height: u64,
    pub transaction_index: u32,
    pub position: u64,
    pub cut_height: u64,
    pub cut_state_hash: Id,
    pub anchor_height: u64,
    pub anchor_block_hash: Id,
}
impl From<&ControlBinding> for ControlCut {
    fn from(b: &ControlBinding) -> Self {
        Self {
            engine_genesis_sha256: b.engine_genesis_sha256,
            committed_height: b.committed_height,
            transaction_index: b.transaction_index,
            position: b.position,
            cut_height: b.cut_height,
            cut_state_hash: b.cut_state_hash,
            anchor_height: b.anchor_height,
            anchor_block_hash: b.anchor_block_hash,
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPreview {
    pub selection: DisclosurePreview,
    pub request: ControlRequest,
    pub cut: ControlCut,
    pub proof_profile: Id,
    pub statement_digest: Id,
    pub preview_digest: Id,
    /// A disclosed nullifier links this note to its spend, potentially forever.
    pub permanent_spend_link_disclosed: bool,
    pub disclosure_notice: String,
}
impl ControlPreview {
    pub fn valid_for(&self, request: &ControlRequest) -> bool {
        self.request == *request
            && request.valid()
            && self.selection.valid()
            && self.selection.matches_selector(&request.selector)
            && self.cut.committed_height > 0
            && self.cut.committed_height <= self.cut.cut_height
            && self.cut.cut_height.checked_add(1) == Some(self.cut.anchor_height)
            && self.permanent_spend_link_disclosed == (request.mode == ControlMode::Nullifier)
            && self.disclosure_notice == notice(request.mode)
            && self.preview_digest
                == preview_digest(&self.selection.preview_digest, &self.statement_digest)
    }
}
fn notice(mode: ControlMode) -> &'static str {
    match mode {
        ControlMode::ControlOnly => {
            "Owner knowledge at proof generation; this proof discloses no note nullifier and checks no spent status."
        }
        ControlMode::Nullifier => {
            "This selected note nullifier permits linking the note to its spend, potentially indefinitely; the historical cut does not revoke that capability."
        }
    }
}
fn preview_digest(selection: &Id, statement: &Id) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-OWNER-CONTROL-CONSENT-v1\0");
    h.update(selection);
    h.update(statement);
    h.finalize().into()
}

// Neither Debug nor serde for any witness-bearing owner/worker object.
#[derive(Clone)]
pub(crate) struct ControlPlan {
    pub request: ControlRequest,
    pub record: SelectedOutputDisclosureV1,
    pub binding: ControlBinding,
    pub preview: ControlPreview,
}
impl ControlPlan {
    pub(crate) fn new(
        request: ControlRequest,
        selection: DisclosurePreview,
        record: SelectedOutputDisclosureV1,
        binding: ControlBinding,
    ) -> Result<Self> {
        let statement_digest = control::statement_digest(
            &record,
            &binding,
            request.mode.proof_mode(),
            request.challenge,
        )
        .map_err(|_| WalletError::Crypto)?;
        let preview = ControlPreview {
            preview_digest: preview_digest(&selection.preview_digest, &statement_digest),
            selection,
            cut: ControlCut::from(&binding),
            proof_profile: control::profile_identity().map_err(|_| WalletError::Crypto)?,
            statement_digest,
            permanent_spend_link_disclosed: request.mode == ControlMode::Nullifier,
            disclosure_notice: notice(request.mode).into(),
            request: request.clone(),
        };
        if !preview.valid_for(&request) {
            return Err(WalletError::Request);
        }
        Ok(Self {
            request,
            record,
            binding,
            preview,
        })
    }
    pub(crate) fn authorize(&self, secret: FieldBytes) -> Result<Zeroizing<FieldBytes>> {
        let secret = Zeroizing::new(secret);
        if secret.is_zero()
            || cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Note)?
                != self.record.opening.owner.field()
        {
            return Err(WalletError::Note);
        }
        Ok(secret)
    }
}
pub(crate) struct ControlProofJob {
    plan: ControlPlan,
    secret: Zeroizing<FieldBytes>,
}
pub(crate) struct ControlProofOutput {
    pub(crate) attachment: Zeroizing<Vec<u8>>,
}
impl ControlProofJob {
    pub(crate) fn run(self) -> std::result::Result<ControlProofOutput, WorkerError> {
        control::prove(
            &self.plan.record,
            &self.plan.binding,
            self.plan.request.mode.proof_mode(),
            self.plan.request.challenge,
            self.secret,
        )
        .and_then(|attachment| attachment.encode())
        .map(|attachment| ControlProofOutput { attachment })
        .map_err(|_| WorkerError::Failed)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlJobState {
    Pending,
    Ready,
    Cancelled,
}
/// Bounded private response. No unrelated record, witness or seed is transported.
#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlJobResponse {
    pub token: Id,
    pub preview_digest: Id,
    pub state: ControlJobState,
    pub attachment: Vec<u8>,
}
impl Drop for ControlJobResponse {
    fn drop(&mut self) {
        self.attachment.zeroize();
        self.token.zeroize();
    }
}
fn attachment_bytes<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Zeroizing<Vec<u8>>, D::Error> {
    struct Bounded;
    impl<'de> serde::de::Visitor<'de> for Bounded {
        type Value = Zeroizing<Vec<u8>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bounded control attachment")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Zeroizing<Vec<u8>>, A::Error> {
            let mut bytes = Zeroizing::new(Vec::new());
            while let Some(b) = seq.next_element::<u8>()? {
                if bytes.len() == control::MAX_ATTACHMENT_BYTES {
                    return Err(serde::de::Error::custom("control length"));
                }
                bytes.push(b);
            }
            Ok(bytes)
        }
    }
    d.deserialize_seq(Bounded)
}
impl<'de> Deserialize<'de> for ControlJobResponse {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        // Keep a partially decoded private attachment clearing even if any later
        // field, duplicate or unknown-field check refuses the envelope.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            token: Id,
            preview_digest: Id,
            state: ControlJobState,
            #[serde(deserialize_with = "attachment_bytes")]
            attachment: Zeroizing<Vec<u8>>,
        }
        let mut wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            token: wire.token,
            preview_digest: wire.preview_digest,
            state: wire.state,
            attachment: std::mem::take(&mut *wire.attachment),
        })
    }
}
impl ControlJobResponse {
    pub fn valid_for(&self, token: &Id) -> bool {
        self.token == *token
            && match self.state {
                ControlJobState::Ready => Attachment::decode(&self.attachment).is_ok(),
                _ => self.attachment.is_empty(),
            }
    }
}
struct Active {
    token: Id,
    plan: ControlPlan,
    expires: Instant,
    result: Option<ControlProofOutput>,
    reachable: Arc<AtomicBool>,
}
impl Drop for Active {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}
#[derive(Default)]
pub(crate) struct ControlJobs {
    preview: Option<(ControlPlan, Instant)>,
    active: Option<Active>,
    queued: Option<ControlProofJob>,
    inflight: Option<JobTicket>,
}
impl ControlJobs {
    pub(crate) fn expire(&mut self) {
        let now = Instant::now();
        if self.preview.as_ref().is_some_and(|(_, end)| *end <= now) {
            self.preview = None;
        }
        if self
            .active
            .as_ref()
            .is_some_and(|a| a.expires <= now || !a.reachable.load(Ordering::Acquire))
        {
            self.active = None;
            self.queued = None;
        }
    }
    pub(crate) fn preview(&mut self, plan: ControlPlan) -> ControlPreview {
        self.expire();
        let preview = plan.preview.clone();
        self.preview = Some((plan, Instant::now() + CONTROL_LIFETIME));
        preview
    }
    pub(crate) fn prepared(
        &mut self,
        request: &ControlRequest,
        digest: &Id,
    ) -> Result<ControlPlan> {
        self.expire();
        self.preview
            .as_ref()
            .filter(|(p, _)| p.request == *request && p.preview.preview_digest == *digest)
            .map(|(p, _)| p.clone())
            .ok_or(WalletError::Request)
    }
    pub(crate) fn start(
        &mut self,
        plan: ControlPlan,
        secret: Zeroizing<FieldBytes>,
        token: Id,
    ) -> Result<ControlJobResponse> {
        self.expire();
        if token == [0; 32]
            || self.active.is_some()
            || self.queued.is_some()
            || self.inflight.is_some()
        {
            return Err(WalletError::Request);
        }
        let preview_digest = plan.preview.preview_digest;
        self.preview = None;
        self.active = Some(Active {
            token,
            plan: plan.clone(),
            expires: Instant::now() + CONTROL_LIFETIME,
            result: None,
            reachable: Arc::new(AtomicBool::new(true)),
        });
        self.queued = Some(ControlProofJob { plan, secret });
        Ok(ControlJobResponse {
            token,
            preview_digest,
            state: ControlJobState::Pending,
            attachment: vec![],
        })
    }
    pub(crate) fn take_work(&mut self) -> Option<(JobTicket, ControlProofJob)> {
        self.expire();
        let job = self.queued.take()?;
        let active = self.active.as_ref()?;
        let mut h = Sha256::new();
        h.update(b"CEC-OWNER-CONTROL-JOB-v1\0");
        h.update(active.token);
        let ticket = JobTicket {
            scope: TicketScope::Disclosure,
            id: h.finalize().into(),
            generation: 0,
        };
        self.inflight = Some(ticket);
        Some((ticket, job))
    }
    pub(crate) fn delivery_guard(&self, token: &Id) -> Option<Arc<AtomicBool>> {
        self.active
            .as_ref()
            .filter(|a| a.token == *token)
            .map(|a| a.reachable.clone())
    }
    pub(crate) fn owns(&self, ticket: JobTicket) -> bool {
        self.inflight == Some(ticket)
    }
    pub(crate) fn active_plan(&mut self) -> Option<ControlPlan> {
        self.expire();
        self.active.as_ref().map(|a| a.plan.clone())
    }
    pub(crate) fn complete(
        &mut self,
        ticket: JobTicket,
        result: Option<ControlProofOutput>,
    ) -> bool {
        self.expire();
        if !self.owns(ticket) {
            return false;
        }
        self.inflight = None;
        let valid = result.as_ref().is_some_and(|r| {
            Attachment::decode(&r.attachment).is_ok_and(|a| {
                self.active.as_ref().is_some_and(|active| {
                    a.mode() == active.plan.request.mode.proof_mode()
                        && a.statement_digest() == active.plan.preview.statement_digest
                        && a.profile_identity() == active.plan.preview.proof_profile
                })
            })
        });
        if valid {
            if let Some(active) = self.active.as_mut() {
                active.result = result;
            }
        } else {
            self.active = None;
        }
        true
    }
    pub(crate) fn collect_plan(&mut self, token: &Id) -> Result<Option<ControlPlan>> {
        self.expire();
        let active = self
            .active
            .as_ref()
            .filter(|a| a.token == *token)
            .ok_or(WalletError::Request)?;
        Ok(active.result.as_ref().map(|_| active.plan.clone()))
    }
    pub(crate) fn collect(&mut self, token: &Id) -> Result<ControlJobResponse> {
        self.expire();
        let active = self
            .active
            .as_mut()
            .filter(|a| a.token == *token)
            .ok_or(WalletError::Request)?;
        let preview_digest = active.plan.preview.preview_digest;
        if let Some(mut result) = active.result.take() {
            let response = ControlJobResponse {
                token: *token,
                preview_digest,
                state: ControlJobState::Ready,
                attachment: std::mem::take(&mut *result.attachment),
            };
            self.active = None;
            Ok(response)
        } else {
            Ok(ControlJobResponse {
                token: *token,
                preview_digest,
                state: ControlJobState::Pending,
                attachment: vec![],
            })
        }
    }
    pub(crate) fn cancel(&mut self, token: &Id) -> Result<ControlJobResponse> {
        self.expire();
        let active = self
            .active
            .as_ref()
            .filter(|a| a.token == *token)
            .ok_or(WalletError::Request)?;
        let preview_digest = active.plan.preview.preview_digest;
        self.active = None;
        self.queued = None;
        Ok(ControlJobResponse {
            token: *token,
            preview_digest,
            state: ControlJobState::Cancelled,
            attachment: vec![],
        })
    }
    pub(crate) fn clear(&mut self) {
        self.preview = None;
        self.active = None;
        self.queued = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pndr_disclosure::{self, DISCLOSED_FIELDS, DisclosureRole},
        pndr_owner_backend::{
            OwnerNetworkJob, OwnerNetworkResult, OwnerProofJob, OwnerProofResult, PndrOwnerBackend,
        },
        runtime_actor::{
            ActorError, Apply, Backend, DeferReason, Pool, RuntimeActor, WorkJob, WorkerResult,
        },
        runtime_client,
        runtime_ipc::{
            self, ResponseCode, ResponseStatus, RuntimeRequest, RuntimeResponse,
            TypedRuntimeCommand,
        },
    };
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    fn field(byte: u8) -> FieldBytes {
        FieldBytes::new([byte; 32]).unwrap()
    }
    fn secret() -> FieldBytes {
        field(0x1b)
    }
    fn request(mode: ControlMode, change: bool) -> ControlRequest {
        ControlRequest {
            selector: DisclosureSelector::Incoming {
                transaction_id: [9; 32],
                output_index: 0,
                include_change: change,
            },
            mode,
            challenge: [0x53; 32],
        }
    }
    /// Synthetic public selection/history input only: this test grants no
    /// AuthenticatedReceipt. It exercises the real owner job/IPC composition.
    fn plan(request: ControlRequest, foreign: bool) -> ControlPlan {
        let owner = cec_nam::note::owner(if foreign {
            field(0x27).field()
        } else {
            secret().field()
        })
        .unwrap();
        let record = SelectedOutputDisclosureV1 {
            context: cec_nam::operation::Context {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            },
            transaction: [9; 32],
            output_index: 0,
            opening: cec_nam::note::Opening {
                asset: [0x80; 32],
                amount: 17,
                owner: FieldBytes::from_field(owner),
                rho: field(0x19),
            },
        };
        let context = cec_core::wire::Context {
            network: [5; 32],
            config: [6; 32],
            profile: [7; 32],
        };
        let role = match &request.selector {
            DisclosureSelector::Outgoing { include_change, .. } => {
                if *include_change {
                    DisclosureRole::Change
                } else {
                    DisclosureRole::OutgoingRecipient
                }
            }
            DisclosureSelector::Incoming { include_change, .. } => {
                if *include_change {
                    DisclosureRole::Change
                } else {
                    DisclosureRole::IncomingOutput
                }
            }
        };
        let digest = pndr_disclosure::selection_digest(
            &request.selector,
            role,
            &record.encode().unwrap(),
            context,
            [8; 32],
            [11; 32],
        );
        let selection = DisclosurePreview {
            selector: request.selector.clone(),
            transaction_id: [9; 32],
            output_index: 0,
            role,
            asset_id: record.opening.asset,
            atomic_amount: "17".into(),
            commitment: record.opening.commitment().unwrap().bytes(),
            owner_field: record.opening.owner.bytes(),
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: [8; 32],
            disclosed_fields: DISCLOSED_FIELDS.iter().map(|s| s.to_string()).collect(),
            complete_opening_disclosed: true,
            preview_digest: digest,
        };
        let binding = ControlBinding {
            context,
            engine_genesis_sha256: [12; 32],
            committed_height: 1,
            transaction_index: 0,
            position: 4,
            cut_height: 1,
            cut_state_hash: [13; 32],
            anchor_height: 2,
            anchor_block_hash: [14; 32],
        };
        ControlPlan::new(request, selection, record, binding).unwrap()
    }
    #[derive(Clone, PartialEq, Eq)]
    struct FinancialSentinels {
        reservations: Vec<Id>,
        policy_generation: u64,
        pending_intent: Vec<u8>,
        outbox: Vec<Vec<u8>>,
        recovery_protection: Vec<u8>,
    }
    struct Harness {
        jobs: ControlJobs,
        financial: Arc<Mutex<FinancialSentinels>>,
        original: FinancialSentinels,
        durable_calls: Arc<AtomicUsize>,
        applied: Arc<AtomicUsize>,
        gate: Arc<(Mutex<bool>, Condvar)>,
        started: Arc<AtomicUsize>,
    }
    struct HarnessProof {
        job: OwnerProofJob,
        gate: Arc<(Mutex<bool>, Condvar)>,
        started: Arc<AtomicUsize>,
    }
    impl Harness {
        fn invariant(&self) {
            assert!(*self.financial.lock().unwrap() == self.original);
        }
        fn command(&mut self, command: TypedRuntimeCommand) -> Result<RuntimeResponse> {
            self.invariant();
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            match command {
                TypedRuntimeCommand::ControlPreview { request } => {
                    let foreign = matches!(
                        &request.selector,
                        DisclosureSelector::Outgoing {
                            include_change: false,
                            ..
                        }
                    );
                    let plan = plan(request, foreign);
                    let _secret = plan.authorize(secret())?;
                    response.control_preview = Some(self.jobs.preview(plan));
                }
                TypedRuntimeCommand::ControlStart {
                    request,
                    preview_digest,
                    token,
                } => {
                    let plan = self.jobs.prepared(&request, &preview_digest)?;
                    let secret = plan.authorize(secret())?;
                    response.control_job = Some(self.jobs.start(plan, secret, token)?);
                    response.private_control_delivery = self.jobs.delivery_guard(&token);
                }
                TypedRuntimeCommand::ControlCollect { token } => {
                    response.private_control_delivery = self.jobs.delivery_guard(&token);
                    response.control_job = Some(self.jobs.collect(&token)?);
                }
                TypedRuntimeCommand::ControlCancel { token } => {
                    response.control_job = Some(self.jobs.cancel(&token)?);
                }
                TypedRuntimeCommand::Status => {}
                _ => return Err(WalletError::Request),
            }
            self.invariant();
            Ok(response)
        }
    }
    impl Backend for Harness {
        type ProofJob = HarnessProof;
        type ProofResult = OwnerProofResult;
        type NetworkJob = OwnerNetworkJob;
        type NetworkResult = OwnerNetworkResult;
        fn execute(
            &mut self,
            request: RuntimeRequest,
        ) -> std::result::Result<RuntimeResponse, ActorError> {
            Ok(self
                .command(request.command)
                .unwrap_or_else(|_| RuntimeResponse::refused(ResponseCode::RuntimeRefused)))
        }
        fn select_work(
            &mut self,
            pool: Pool,
        ) -> std::result::Result<Option<WorkJob<Self::ProofJob, Self::NetworkJob>>, ActorError>
        {
            self.invariant();
            Ok(if pool == Pool::Proof {
                self.jobs.take_work().map(|(ticket, job)| WorkJob::Proof {
                    ticket,
                    job: HarnessProof {
                        job: OwnerProofJob::Control(job),
                        gate: self.gate.clone(),
                        started: self.started.clone(),
                    },
                })
            } else {
                None
            })
        }
        fn prove(job: Self::ProofJob) -> std::result::Result<Self::ProofResult, WorkerError> {
            job.started.fetch_add(1, Ordering::SeqCst);
            let (lock, cv) = &*job.gate;
            let (guard, wait) = cv
                .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(20), |open| !*open)
                .unwrap();
            if wait.timed_out() || !*guard {
                return Err(WorkerError::Failed);
            }
            drop(guard);
            // Production OwnerProofJob dispatcher, no alternative proof path.
            PndrOwnerBackend::prove(job.job)
        }
        fn network(_: Self::NetworkJob) -> std::result::Result<Self::NetworkResult, WorkerError> {
            Err(WorkerError::Failed)
        }
        fn apply_result(
            &mut self,
            ticket: JobTicket,
            result: WorkerResult<Self::ProofResult, Self::NetworkResult>,
        ) -> std::result::Result<Apply, ActorError> {
            self.invariant();
            assert!(ticket.scope == TicketScope::Disclosure);
            let output = match result {
                WorkerResult::Proof(Ok(OwnerProofResult::Control(output))) => Some(output),
                _ => None,
            };
            self.jobs.complete(ticket, output);
            self.applied.fetch_add(1, Ordering::SeqCst);
            self.invariant();
            Ok(Apply::Applied)
        }
        fn defer(
            &mut self,
            ticket: JobTicket,
            _: DeferReason,
        ) -> std::result::Result<(), ActorError> {
            if ticket.scope == TicketScope::Disclosure {
                self.jobs.complete(ticket, None);
            } else {
                self.durable_calls.fetch_add(1, Ordering::SeqCst);
            }
            self.invariant();
            Ok(())
        }
        fn undelivered_private(&mut self, command: &TypedRuntimeCommand) {
            if let Some(TypedRuntimeCommand::ControlCancel { token }) =
                command.private_control_cancellation()
            {
                let _ = self.jobs.cancel(&token);
            }
        }
        fn cancel_all_durable(&mut self, _: DeferReason) -> std::result::Result<(), ActorError> {
            self.jobs.clear();
            self.invariant();
            Ok(())
        }
    }
    fn wait_until(check: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !check() {
            assert!(Instant::now() < end, "CONTROL_TEST_DEADLINE");
            thread::sleep(Duration::from_millis(5));
        }
    }
    #[test]
    fn control_owner_worker_private_ipc_and_financial_isolation() {
        let root = std::env::temp_dir().join(format!("cec-view-control-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.join("owner.sock");
        let selected_nf = plan(request(ControlMode::ControlOnly, false), false)
            .record
            .opening
            .nullifier(secret().field())
            .unwrap()
            .bytes();
        let original = FinancialSentinels {
            reservations: vec![selected_nf],
            policy_generation: 73,
            pending_intent: vec![1, 2, 3],
            outbox: vec![vec![4, 5, 6]],
            recovery_protection: vec![7, 8, 9],
        };
        let financial = Arc::new(Mutex::new(original.clone()));
        let durable_calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let started = Arc::new(AtomicUsize::new(0));
        let applied = Arc::new(AtomicUsize::new(0));
        let actor = RuntimeActor::start(
            &socket,
            Harness {
                jobs: ControlJobs::default(),
                financial: financial.clone(),
                original: original.clone(),
                durable_calls: durable_calls.clone(),
                gate: gate.clone(),
                started: started.clone(),
                applied: applied.clone(),
            },
        )
        .unwrap();
        let req = request(ControlMode::ControlOnly, false);
        let preview = runtime_client::control_preview(&socket, req.clone()).unwrap();
        assert!(!preview.permanent_spend_link_disclosed);
        let nf_preview = plan(request(ControlMode::Nullifier, false), false).preview;
        assert_ne!(preview.preview_digest, nf_preview.preview_digest);
        let raw = serde_json::to_vec(&RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::ControlStart {
                request: req.clone(),
                preview_digest: preview.preview_digest,
                token: [0x21; 32],
            },
        })
        .unwrap();
        assert!(!raw.windows(32).any(|w| w == secret().bytes()));
        let state = root.join("client");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let client = runtime_client::RuntimeClient::open(&socket, &state).unwrap();
        let client_before = fs::read(state.join("context.json")).unwrap();
        assert!(
            client
                .retain(TypedRuntimeCommand::ControlPreview {
                    request: req.clone()
                })
                .is_err()
        );
        assert!(
            client
                .retain(TypedRuntimeCommand::ControlStart {
                    request: req.clone(),
                    preview_digest: preview.preview_digest,
                    token: [0x21; 32]
                })
                .is_err()
        );
        let wrong = runtime_ipc::call(
            &socket,
            TypedRuntimeCommand::ControlStart {
                request: request(ControlMode::Nullifier, false),
                preview_digest: preview.preview_digest,
                token: [0x21; 32],
            },
        )
        .unwrap();
        assert!(wrong.status == ResponseStatus::Refused);
        let destination = root.join("control.bin");
        let thread_socket = socket.clone();
        let thread_destination = destination.clone();
        let thread_req = req.clone();
        let generate = thread::spawn(move || {
            runtime_client::control_generate(
                &thread_socket,
                thread_req,
                preview.preview_digest,
                &thread_destination,
            )
        });
        wait_until(|| started.load(Ordering::SeqCst) == 1);
        let before = Instant::now();
        let status = runtime_ipc::call(&socket, TypedRuntimeCommand::Status).unwrap();
        assert!(
            status.status == ResponseStatus::Observed && before.elapsed() < Duration::from_secs(2)
        );
        assert!(status.control_job.is_none() && status.control_preview.is_none());
        assert!(
            runtime_ipc::call(
                &socket,
                TypedRuntimeCommand::ControlCollect { token: [0x22; 32] }
            )
            .unwrap()
            .status
                == ResponseStatus::Refused
        );
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        generate.join().unwrap().unwrap();
        let bytes = fs::read(&destination).unwrap();
        let attachment = Attachment::decode(&bytes).unwrap();
        let expected = plan(req.clone(), false);
        control::verify(
            &expected.record,
            &expected.binding,
            Mode::ControlOnly,
            req.challenge,
            &attachment,
        )
        .unwrap();
        assert!(attachment.nullifier().is_none());
        assert!(!bytes.windows(32).any(|w| w == secret().bytes()));
        let actual_nf = expected
            .record
            .opening
            .nullifier(secret().field())
            .unwrap()
            .bytes();
        assert!(!bytes.windows(32).any(|w| w == actual_nf));
        let unrelated = plan(expected.request.clone(), true)
            .record
            .opening
            .encode()
            .unwrap();
        let response_capture = serde_json::to_vec(&ControlJobResponse {
            token: [0x44; 32],
            preview_digest: expected.preview.preview_digest,
            state: ControlJobState::Ready,
            attachment: bytes.clone(),
        })
        .unwrap();
        let preview_capture = serde_json::to_vec(&expected.preview).unwrap();
        let status_capture = serde_json::to_vec(&status).unwrap();
        for forbidden in [
            secret().bytes().to_vec(),
            actual_nf.to_vec(),
            unrelated.to_vec(),
        ] {
            let hex = hex::encode(&forbidden).into_bytes();
            let json = serde_json::to_vec(&forbidden).unwrap();
            for capture in [
                &raw,
                &response_capture,
                &preview_capture,
                &status_capture,
                &bytes,
            ] {
                for form in [&forbidden, &hex, &json] {
                    assert!(
                        !capture.windows(form.len()).any(|window| window == form),
                        "CONTROL_PRIVATE_CAPTURE"
                    );
                }
            }
        }

        assert_eq!(fs::metadata(&destination).unwrap().mode() & 0o777, 0o600);
        assert!(runtime_client::PrivateControlOutput::write(&destination, &bytes).is_err());
        let link = root.join("symlink.bin");
        std::os::unix::fs::symlink(&destination, &link).unwrap();
        assert!(runtime_client::PrivateControlOutput::write(&link, &bytes).is_err());
        // Payer knows this foreign opening, but role is not owner knowledge.
        let mut foreign = req.clone();
        foreign.selector = DisclosureSelector::Outgoing {
            workflow_id: [1; 16],
            output_index: 0,
            include_change: false,
        };
        assert!(runtime_client::control_preview(&socket, foreign).is_err());
        let mut change = req.clone();
        change.selector = DisclosureSelector::Outgoing {
            workflow_id: [1; 16],
            output_index: 0,
            include_change: true,
        };
        assert!(runtime_client::control_preview(&socket, change).is_ok());
        // Explicit NF mode reaches the same actual proof worker/private path.
        let nf_req = request(ControlMode::Nullifier, false);
        let nf_preview = runtime_client::control_preview(&socket, nf_req.clone()).unwrap();
        assert!(nf_preview.disclosure_notice.contains("indefinitely"));
        runtime_client::control_generate(
            &socket,
            nf_req.clone(),
            nf_preview.preview_digest,
            &root.join("nullifier.bin"),
        )
        .unwrap();
        let nf = Attachment::decode(&fs::read(root.join("nullifier.bin")).unwrap()).unwrap();
        assert!(nf.nullifier().unwrap().bytes() == actual_nf);
        let nf_plan = plan(nf_req.clone(), false);
        control::verify(
            &nf_plan.record,
            &nf_plan.binding,
            Mode::Nullifier,
            nf_req.challenge,
            &nf,
        )
        .unwrap();
        // Cancel while the production job is held; a late real proof completion
        // cannot be collected, cached, persisted or applied as financial work.
        *gate.0.lock().unwrap() = false;
        let cancel_preview = runtime_client::control_preview(&socket, req.clone()).unwrap();
        let token = [0x31; 32];
        assert!(
            runtime_ipc::call(
                &socket,
                TypedRuntimeCommand::ControlStart {
                    request: req.clone(),
                    preview_digest: cancel_preview.preview_digest,
                    token
                }
            )
            .unwrap()
            .status
                == ResponseStatus::Observed
        );
        wait_until(|| started.load(Ordering::SeqCst) == 3);
        let cancel =
            runtime_ipc::call(&socket, TypedRuntimeCommand::ControlCancel { token }).unwrap();
        assert!(cancel.control_job.unwrap().state == ControlJobState::Cancelled);
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        wait_until(|| applied.load(Ordering::SeqCst) == 3);
        assert!(
            runtime_ipc::call(&socket, TypedRuntimeCommand::ControlCollect { token })
                .unwrap()
                .status
                == ResponseStatus::Refused
        );
        let report = actor.shutdown().unwrap();
        assert!(report.result.is_ok());
        assert_eq!(report.stats.proof_jobs_dispatched, 3);
        assert_eq!(report.stats.network_jobs_dispatched, 0);
        assert_eq!(durable_calls.load(Ordering::SeqCst), 0);
        assert!(*financial.lock().unwrap() == original);
        assert_eq!(fs::read_dir(&state).unwrap().count(), 1);
        assert!(fs::read(state.join("context.json")).unwrap() == client_before);
        fs::remove_dir_all(&root).unwrap();
        eprintln!(
            "S04_OWNER_BOUNDARY real_proofs=3 responsive=true financial_sentinels=nonempty unchanged=true cancelled_late_result=discarded"
        );
    }
    #[test]
    fn control_jobs_bounds_expiry_and_strict_requests() {
        let req = request(ControlMode::ControlOnly, false);
        let p = plan(req.clone(), false);
        let mut jobs = ControlJobs::default();
        let preview = jobs.preview(p.clone());
        let secret = p.authorize(secret()).unwrap();
        jobs.start(p.clone(), secret, [0x41; 32]).unwrap();
        assert!(
            jobs.start(
                p.clone(),
                p.authorize(super::tests::secret()).unwrap(),
                [0x42; 32]
            )
            .is_err()
        );
        let (ticket, _job) = jobs.take_work().unwrap();
        assert!(ticket.scope == TicketScope::Disclosure);
        // A byte-identical durable id/generation still cannot alias this scope.
        assert!(!jobs.owns(JobTicket {
            scope: TicketScope::Durable,
            id: ticket.id,
            generation: ticket.generation
        }));
        jobs.active.as_mut().unwrap().expires = Instant::now();
        assert!(jobs.collect(&[0x41; 32]).is_err());
        assert!(jobs.complete(ticket, None));
        jobs.preview(p.clone());
        jobs.start(
            p.clone(),
            p.authorize(super::tests::secret()).unwrap(),
            [0x43; 32],
        )
        .unwrap();
        let guard = jobs.delivery_guard(&[0x43; 32]).unwrap();
        let (ticket, _job) = jobs.take_work().unwrap();
        // Same nonserialized delivery observer used by serve_connection; even
        // with no cancellation queue at all it revokes collection immediately.
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.private_control_delivery = Some(guard);
        runtime_ipc::mark_private_control_undelivered(&response.private_control_delivery);
        assert!(jobs.collect(&[0x43; 32]).is_err());
        assert!(jobs.complete(ticket, None));
        assert!(jobs.collect(&[0x43; 32]).is_err());

        let raw = serde_json::to_vec(&RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::ControlPreview { request: req },
        })
        .unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        value["command"]["request"]["secret"] = serde_json::json!([1, 2, 3]);
        assert!(runtime_ipc::decode_request(&serde_json::to_vec(&value).unwrap()).is_err());
        value = serde_json::from_slice(&raw).unwrap();
        value["command"]["request"]["mode"] = serde_json::json!("unknown");
        assert!(runtime_ipc::decode_request(&serde_json::to_vec(&value).unwrap()).is_err());
        let export = crate::pndr_disclosure::selection_digest(
            &p.request.selector,
            p.preview.selection.role,
            &p.record.encode().unwrap(),
            p.binding.context,
            [8; 32],
            [11; 32],
        );
        assert_ne!(preview.preview_digest, export);

        let response = ControlJobResponse {
            token: [0x51; 32],
            preview_digest: preview.preview_digest,
            state: ControlJobState::Pending,
            attachment: vec![],
        };
        assert!(response.valid_for(&[0x51; 32]));
        assert!(!response.valid_for(&[0x52; 32]));
        let mut encoded = serde_json::to_value(&response).unwrap();
        encoded["attachment"] = serde_json::json!(vec![0u8; control::MAX_ATTACHMENT_BYTES + 1]);
        assert!(serde_json::from_value::<ControlJobResponse>(encoded).is_err());
        let mut encoded = serde_json::to_value(&response).unwrap();
        encoded["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ControlJobResponse>(encoded).is_err());
    }
}
