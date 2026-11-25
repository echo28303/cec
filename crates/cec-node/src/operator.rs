//! Optional test-only owner for one prepared isolated node. The ordinary node
//! remains the authority for native readiness, writer admission and barriers.
#[path = "operator_process.rs"]
mod process;
#[path = "operator_selection.rs"]
mod selection;

pub use selection::{NetworkContext, Roles, Selection};

use crate::anchor_sync::control::{Client, Context, Outcome, Reply};
use cec_api::{Code, Request, Result};
use cec_core::{Id, dpos_s01_candidate as profile};
use process::{Actor, NativeCut, SigningAnchor, WriterCut};
use rustix::process::Signal;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const API_TIMEOUT: Duration = Duration::from_secs(2);
const API_RESPONSE_MAX: usize = 2 * 1024 * 1024;
const START_LIMIT: Duration = Duration::from_secs(180);
const DRAIN_LIMIT: Duration = Duration::from_secs(45);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Enable,
    Start,
    Stop,
    Resume,
    Remove,
}
impl Action {
    fn key(self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Resume => "resume",
            Self::Remove => "remove",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Available,
    Enabled,
    Synchronizing,
    Running,
    Draining,
    Stopped,
    Removed,
    Unknown,
}
impl Phase {
    fn code(self) -> u8 {
        self as u8
    }
}

/// A separately selected installation owned by the local test installer.
pub struct SignerSelection(Selection);

impl SignerSelection {
    pub fn read(root: &Path, expected_manifest_sha: Id) -> Result<Self> {
        Selection::read_signer(root, expected_manifest_sha).map(Self)
    }

    pub fn read_operator(root: &Path, expected_manifest_sha: Id) -> Result<Self> {
        Selection::read_operator(root, expected_manifest_sha).map(Self)
    }

    pub fn context(&self) -> NetworkContext {
        self.0.context()
    }

    pub fn disjoint_from(&self, path: &Path) -> Result<bool> {
        self.0.disjoint_from(path)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerState {
    NotEnrolled,
    Stopped,
    Enabled,
    Starting,
    SigningReady,
    Unknown,
    Guarded,
}

#[derive(Debug, Serialize)]
pub struct SignerObservation {
    pub source: &'static str,
    pub public_key_hex: String,
    pub height: u64,
    pub round: u32,
    pub step: u8,
    pub journal_sequence: u64,
    pub journal_tip_sha256: String,
    pub committed_height: u64,
    pub block_id_hash: String,
    pub app_hash: String,
    pub owner_generation: u64,
    pub control_epoch: u64,
    pub incarnation: String,
    pub sampled_unix_ms: u64,
    pub fresh_for_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct SignerStatus {
    pub state: SignerState,
    pub network: Option<NetworkContext>,
    pub enrolled_profile_hex: Option<String>,
    pub public_key_hex: Option<String>,
    pub current: Option<SignerObservation>,
    pub last_stop: Option<StopReceipt>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Preflight {
    pub context: NetworkContext,
    pub roles: Roles,
    pub manifest_sha256: Id,
    pub authorization_sha256: String,
    pub native_genesis_sha256: String,
    pub native_config_sha256: Id,
    pub source_commit: String,
    pub os: &'static str,
    pub architecture: &'static str,
    pub block_interval_ms: u64,
    pub epoch_blocks: u64,
    pub minimum_available_bytes: u64,
    pub minimum_available_inodes: u64,
    pub resources: Resources,
    pub native_preflight_passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_public_key_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Health {
    pub sampled_unix_ms: Option<u64>,
    pub consensus_ready: bool,
    pub ready: bool,
    pub native_state: String,
    pub native_progress_state: Option<String>,
    pub sync_state: String,
    pub signer_state: String,
    pub financial_ready: Option<bool>,
    pub financial_signing_halted: bool,
    pub writer_height: u64,
    pub writer_state_hash_hex: String,
    pub writer_durable_sequence: u64,
    pub native_height: Option<u64>,
    pub native_block_hash_hex: Option<String>,
    pub native_app_hash_hex: Option<String>,
    pub native_control_epoch: Option<u64>,
    pub private_signing_height: Option<u64>,
    pub complete_native_epochs: Option<u64>,
    pub incarnation: String,
    pub generation: u64,
    pub lifecycle_epoch: u64,
    pub service_lifecycle: String,
    pub observation_age_ms: Option<u64>,
    pub fresh_for_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Resources {
    pub sampled_unix_ms: Option<u64>,
    pub process_source: &'static str,
    pub cpu_clock_ticks_per_second: u64,
    pub allocated_scope: &'static str,
    pub filesystem_scope: &'static str,
    pub node: Option<ProcessResources>,
    pub guard: Option<ProcessResources>,
    pub allocated_bytes: Option<u64>,
    pub allocated_inodes: Option<u64>,
    pub filesystem_available_bytes: Option<u64>,
    pub filesystem_free_bytes: Option<u64>,
    pub filesystem_available_inodes: Option<u64>,
    pub filesystem_free_inodes: Option<u64>,
    pub cec_logical_frame_bytes_sent: Option<u64>,
    pub cec_logical_frame_bytes_received: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessResources {
    pub resident_bytes: Option<u64>,
    pub user_cpu_clock_ticks: Option<u64>,
    pub system_cpu_clock_ticks: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StopReceipt {
    pub drain_durable_sequence: u64,
    pub final_durable_sequence: u64,
    pub private_height: u64,
    pub private_journal_sequence: u64,
    pub private_journal_sha256: Id,
    pub financial_drained: bool,
    pub native_exited: bool,
    pub application_joined: bool,
    pub endpoints_closed: bool,
    pub locks_released: bool,
    pub financial_duties_clear: bool,
}

/// The exact process and committed/private cuts reviewed for a local Stop.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CriticalStopCut {
    pub signer_public_key: Id,
    pub owner_generation: u64,
    pub control_epoch: u64,
    pub incarnation: String,
    pub committed_height: u64,
    pub block_hash: Id,
    pub app_hash: Id,
    pub private_height: u64,
    pub private_round: u32,
    pub private_step: u8,
    pub journal_sequence: u64,
    pub journal_tip: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<CriticalStopWriterCut>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CriticalStopWriterCut {
    pub height: u64,
    pub state: Id,
    pub durable_sequence: u64,
    pub incarnation: String,
    pub lifecycle_epoch: u64,
}

/// The verified finalized writer cut and the independently signed successor
/// that authenticates it. Both refer to the selected engine genesis.
#[derive(Clone, Copy)]
pub struct MetadataNodeCut {
    pub height: u64,
    pub block: Id,
    pub state: Id,
    pub anchor_height: u64,
    pub anchor_block: Id,
    pub anchor_state: Id,
    pub anchor_registry_unchanged: bool,
    pub engine_genesis: Id,
}

#[derive(Clone, Debug, Serialize)]
pub struct Observation {
    pub phase: Phase,
    pub health: Option<Health>,
    pub last_verified_health: Option<Health>,
    pub node_actor_running: Option<bool>,
    pub guard_actor_running: Option<bool>,
    pub resources: Resources,
    pub last_stop: Option<StopReceipt>,
    pub failure: Option<Code>,
    pub minimum_available_bytes: u64,
    pub minimum_available_inodes: u64,
}

struct Stopped {
    native: NativeCut,
    writer: WriterCut,
    receipt: StopReceipt,
}

/// A managed instance is deliberately confined to one test permit and one
/// native handle lifetime. A dropped or failed owner does not silently adopt
/// its children, recreate custody or make restart authority from a marker.
pub struct OperatorNode {
    selection: Selection,
    phase: Phase,
    instance_nonce: Option<[u8; 32]>,
    generation: u64,
    native_preflight_passed: bool,
    node: Option<Actor>,
    guard: Option<Actor>,
    stopped: Option<Stopped>,
    last_health: Option<Health>,
    signer_anchor: Option<SigningAnchor>,
    failure: Option<Code>,
}

impl OperatorNode {
    pub fn new(selection: Selection) -> Self {
        let mut nonce = [0_u8; 32];
        Self {
            selection,
            phase: Phase::Available,
            instance_nonce: getrandom::fill(&mut nonce).ok().map(|()| nonce),
            generation: 0,
            native_preflight_passed: false,
            node: None,
            guard: None,
            stopped: None,
            last_health: None,
            signer_anchor: None,
            failure: None,
        }
    }

    pub fn new_signer(selection: SignerSelection) -> Self {
        Self::new(selection.0)
    }

    pub fn setup_signer_binding(&self) -> Result<Id> {
        if self.selection.signer_public_key().is_none() {
            return Err(Code::WrongProfile);
        }
        self.action_binding(Action::Enable)
    }

    pub fn preflight(&self) -> Result<Preflight> {
        self.selection.check()?;
        Ok(self.preflight_facts())
    }

    fn preflight_facts(&self) -> Preflight {
        let s = &self.selection;
        Preflight {
            context: s.context(),
            roles: s.roles.clone(),
            manifest_sha256: s.digest,
            authorization_sha256: s.authorization_sha256.clone(),
            native_genesis_sha256: s.config.engine_genesis_sha256_hex.clone(),
            native_config_sha256: s.native_config_sha256,
            source_commit: s.source_commit.clone(),
            os: std::env::consts::OS,
            architecture: std::env::consts::ARCH,
            block_interval_ms: profile::BLOCK_INTERVAL_MS,
            epoch_blocks: profile::EPOCH_BLOCKS,
            minimum_available_bytes: s.minimum_available_bytes,
            minimum_available_inodes: s.minimum_available_inodes,
            resources: self.resources(None),
            native_preflight_passed: self.native_preflight_passed,
            signer_public_key_hex: s.signer_public_key().map(hex::encode),
        }
    }

    /// Deliberate Enable review is the sole passive-file exception. The exact
    /// native --preflight reads trust material and authenticates configuration
    /// before an approval is even requested. It starts no service or writer.
    pub fn preflight_for(&mut self, action: Action) -> Result<Preflight> {
        self.action_binding(action)?;
        if action == Action::Enable && !self.native_preflight_passed {
            self.require_capacity()?;
            process::native_preflight(&self.selection)?;
            self.native_preflight_passed = true;
        }
        Ok(self.preflight_facts())
    }

    pub fn action_binding(&self, action: Action) -> Result<Id> {
        let permitted = matches!(
            (action, self.phase),
            (Action::Enable, Phase::Available)
                | (Action::Start, Phase::Enabled)
                | (Action::Stop, Phase::Running)
                | (Action::Resume | Action::Remove, Phase::Stopped)
        );
        if !permitted {
            return Err(if self.phase == Phase::Unknown {
                Code::RecoveryGuarded
            } else {
                Code::LocalAuthRequired
            });
        }
        if action != Action::Stop {
            self.selection.check()?;
        }
        match action {
            Action::Enable | Action::Start => {
                self.selection.check_initial_signer()?;
                process::unused(&self.selection)?;
            }
            Action::Resume | Action::Remove => process::verify_used(&self.selection)?,
            Action::Stop => {}
        }
        if action == Action::Remove {
            self.selection.check_cache()?;
            self.check_disposable_duties()?;
        }
        let nonce = self.instance_nonce.ok_or(Code::Unavailable)?;
        Ok(cec_nam::digest(
            b"CEC/S10/local-node-owner-action/v1",
            &[
                &self.selection.digest,
                &nonce,
                &[self.phase.code()],
                &self.generation.to_le_bytes(),
                action.key().as_bytes(),
            ],
        ))
    }

    pub fn apply_cancellable(
        &mut self,
        action: Action,
        expected_binding: Id,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        if self.action_binding(action)? != expected_binding {
            return Err(Code::LocalAuthRequired);
        }
        self.advance_generation()?;
        if action != Action::Stop {
            require_current(&cancelled)?;
        }
        let result = match action {
            Action::Enable => self.enable(),
            Action::Start => self.start(false, &cancelled),
            Action::Resume => self.start(true, &cancelled),
            Action::Stop => self.stop(),
            Action::Remove => self.remove(&cancelled),
        };
        self.failure = result.as_ref().err().copied();
        result
    }

    /// An explicit wallet Lock/Close joins an already-owned service. Unknown
    /// retains the original owners and requires authenticated reconciliation.
    pub fn stop_for_lock(&mut self) -> Result<()> {
        match self.phase {
            Phase::Running => {
                self.advance_generation()?;
                let result = self.stop();
                self.failure = result.as_ref().err().copied();
                result
            }
            Phase::Available | Phase::Enabled | Phase::Stopped | Phase::Removed => Ok(()),
            Phase::Unknown | Phase::Synchronizing | Phase::Draining => Err(Code::RecoveryGuarded),
        }
    }

    pub fn observe(&mut self) -> Observation {
        self.observe_with_resources(true)
    }

    /// The read-only health panel needs process and free-space observations,
    /// not a recursive allocation census of the selected database.
    pub fn observe_health(&mut self) -> Observation {
        self.observe_with_resources(false)
    }

    pub fn enrolled_signer_key(&self) -> Option<Id> {
        self.selection.signer_public_key()
    }

    fn observe_with_resources(&mut self, include_allocation: bool) -> Observation {
        let mut health = None;
        let mut metrics = None;
        let mut failure = self.failure;
        if self.phase == Phase::Running {
            if !self.actors_alive() {
                self.phase = Phase::Unknown;
                self.failure = Some(Code::RecoveryGuarded);
                failure = self.failure;
            } else {
                match self.read_health() {
                    Ok(current) => {
                        health = Some(current);
                        metrics = self.read_metrics().ok();
                    }
                    Err(code) => failure = Some(code),
                }
            }
        }
        let node_actor_running = self.node.as_mut().and_then(Actor::running);
        let guard_actor_running = self.guard.as_mut().and_then(Actor::running);
        if self.phase == Phase::Running {
            if node_actor_running == Some(true) && guard_actor_running == Some(true) {
                if let Some(current) = health.as_ref().filter(|current| current.consensus_ready) {
                    self.last_health = Some(current.clone());
                }
            } else {
                self.phase = Phase::Unknown;
                self.failure = Some(Code::RecoveryGuarded);
                failure = self.failure;
                health = None;
                metrics = None;
            }
        }
        Observation {
            phase: self.phase,
            health,
            last_verified_health: self.last_health.clone(),
            node_actor_running,
            guard_actor_running,
            resources: self.resources_with_allocation(metrics.as_ref(), include_allocation),
            last_stop: self.stopped.as_ref().map(|s| s.receipt.clone()),
            failure,
            minimum_available_bytes: self.selection.minimum_available_bytes,
            minimum_available_inodes: self.selection.minimum_available_inodes,
        }
    }

    pub fn signer_owner_generation(&self) -> u64 {
        self.generation
    }

    pub fn s12_operator(&self) -> bool {
        self.selection.is_s12()
    }

    /// Match an independently verified signed cut to this owned writer.
    pub fn metadata_route(&mut self, cut: MetadataNodeCut) -> Result<Id> {
        if !self.s12_operator() || self.phase != Phase::Running || !self.actors_alive() {
            return Err(Code::LocalAuthRequired);
        }
        self.selection.check()?;
        if cec_api::id(&self.selection.config.engine_genesis_sha256_hex)? != cut.engine_genesis
            || cut.height.checked_add(1) != Some(cut.anchor_height)
        {
            return Err(Code::WrongNetwork);
        }
        if !cut.anchor_registry_unchanged {
            return Err(Code::NotReady);
        }
        let health = self.read_health()?;
        let live_state = cec_api::id(&health.writer_state_hash_hex)?;
        let live_block = health
            .native_block_hash_hex
            .as_deref()
            .map(cec_api::id)
            .transpose()?;
        let at_finalized = health.writer_height == cut.height
            && live_block == Some(cut.block)
            && live_state == cut.state;
        // The signed F+1 header authenticates F. The verifier also derives the
        // F+1 application result and checks the registry reviewed at F.
        let at_successor = health.writer_height == cut.anchor_height
            && live_block == Some(cut.anchor_block)
            && live_state == cut.anchor_state;
        if !health.consensus_ready
            || !health.ready
            || health.financial_ready != Some(true)
            || health.financial_signing_halted
            || !(at_finalized || at_successor)
        {
            return Err(Code::NotReady);
        }
        Ok(cec_nam::digest(
            b"CEC/S12/local-metadata-route/v1",
            &[
                &self.selection.digest,
                &self.instance_nonce.ok_or(Code::Unavailable)?,
                &self.generation.to_le_bytes(),
                health.incarnation.as_bytes(),
                &health.lifecycle_epoch.to_le_bytes(),
            ],
        ))
    }

    /// This adapter can submit only a zero-fee Metadata control through the
    /// ordinary node API. The writer owns monetary evaluation and admission.
    pub fn submit_metadata(
        &mut self,
        bytes: &[u8],
        cut: MetadataNodeCut,
        route: Id,
        approval_end: Instant,
        cancelled: impl Fn() -> bool + Sync,
    ) -> Result<bool> {
        use cec_nam::dpos::admin::{ControlAction, ControlRequest};
        use cec_nam::operation::{AdmissionPolicy, Candidate, Kind};

        let candidate = Candidate::decode(bytes).map_err(|_| Code::Malformed)?;
        let Kind::DposAdmin { statement } = &candidate.body.kind else {
            return Err(Code::Malformed);
        };
        let request = ControlRequest::decode(statement).map_err(|_| Code::Malformed)?;
        let context = self.selection.context();
        // ControlRequest names the permit-pinned NAM artifact. The selected
        // wallet and signed ledger cut separately name the ledger genesis.
        if !matches!(request.action, ControlAction::Metadata { .. })
            || candidate.body.fee != 0
            || candidate.body.admission != AdmissionPolicy::NoExpiration
            || request.context.network != context.network
            || request.context.configuration != context.configuration
            || request.context.profile != context.profile
            || request.context.genesis != self.selection.genesis_artifact
        {
            return Err(Code::WrongProfile);
        }
        let transaction = candidate.identity().map_err(|_| Code::Malformed)?;
        let address = self.selection.config.api_address;
        let deadline = approval_end.min(Instant::now() + Duration::from_secs(8));
        let response = std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    cec_api::http::post_blocking_guarded_local_until(
                        address,
                        &Request::SubmitPayment {
                            payment_b64: cec_api::encode(bytes),
                        },
                        API_RESPONSE_MAX,
                        API_TIMEOUT,
                        deadline,
                        || {
                            if cancelled() || self.metadata_route(cut)? != route || cancelled() {
                                return Err(Code::LocalAuthRequired);
                            }
                            Ok(())
                        },
                    )
                })
                .join()
                .map_err(|_| Code::Unavailable)?
        })?
        .into_result()?;
        Ok(response["status"] == "PENDING_UNKNOWN"
            && response["tx_id_hex"]
                .as_str()
                .map(cec_api::id)
                .transpose()?
                == Some(transaction))
    }

    pub fn installation_digest(&self) -> Id {
        self.selection.digest
    }

    pub fn critical_stop_cut(&mut self) -> Result<CriticalStopCut> {
        if !self.s12_operator() || self.phase != Phase::Running {
            return Err(Code::LocalAuthRequired);
        }
        let current = self.current_signer()?;
        let health = self.read_health()?;
        let app_hash = cec_api::id(&current.app_hash)?;
        let writer_state = cec_api::id(&health.writer_state_hash_hex)?;
        // GetHealth captures the writer head and durable sequence together.
        // Stop joins that actual owned writer to the direct guard sample, even
        // when the writer is not ready to admit new financial work.
        if health.writer_height != current.committed_height
            || writer_state != app_hash
            || !self.actors_alive()
        {
            return Err(Code::RecoveryGuarded);
        }
        Ok(CriticalStopCut {
            signer_public_key: cec_api::id(&current.public_key_hex)?,
            owner_generation: current.owner_generation,
            control_epoch: current.control_epoch,
            incarnation: current.incarnation,
            committed_height: current.committed_height,
            block_hash: cec_api::id(&current.block_id_hash)?,
            app_hash,
            private_height: current.height,
            private_round: current.round,
            private_step: current.step,
            journal_sequence: current.journal_sequence,
            journal_tip: cec_api::id(&current.journal_tip_sha256)?,
            writer: Some(CriticalStopWriterCut {
                height: health.writer_height,
                state: writer_state,
                durable_sequence: health.writer_durable_sequence,
                incarnation: health.incarnation,
                lifecycle_epoch: health.lifecycle_epoch,
            }),
        })
    }

    pub fn stop_receipt(&self) -> Result<StopReceipt> {
        if self.phase != Phase::Stopped {
            return Err(Code::RecoveryGuarded);
        }
        self.stopped
            .as_ref()
            .map(|stopped| stopped.receipt.clone())
            .ok_or(Code::RecoveryGuarded)
    }

    /// The host could not retain this Stop's exact outcome. Keep the
    /// original stopped state and prohibit normal Resume.
    pub fn guard_unrecorded_stop(&mut self) {
        self.phase = Phase::Unknown;
        self.failure = Some(Code::RecoveryGuarded);
    }

    /// Sample the live owned guard. The public node API and historical stop
    /// receipts cannot turn an absent current observation into readiness.
    pub fn observe_signer(&mut self) -> SignerStatus {
        let (state, current) = match self.phase {
            Phase::Available | Phase::Stopped => (SignerState::Stopped, None),
            Phase::Enabled => (SignerState::Enabled, None),
            Phase::Synchronizing | Phase::Draining => (SignerState::Starting, None),
            Phase::Unknown | Phase::Removed => (SignerState::Unknown, None),
            Phase::Running => match self.current_signer() {
                Ok(current) => (SignerState::SigningReady, Some(current)),
                Err(Code::RecoveryGuarded | Code::WrongNetwork | Code::LocalAuthRequired) => {
                    (SignerState::Guarded, None)
                }
                Err(_) => (SignerState::Unknown, None),
            },
        };
        let public_key = self.selection.signer_public_key();
        SignerStatus {
            state,
            network: public_key.map(|_| self.selection.context()),
            enrolled_profile_hex: public_key.map(|_| hex::encode(profile::profile())),
            public_key_hex: public_key.map(hex::encode),
            current,
            last_stop: self.stopped.as_ref().map(|s| s.receipt.clone()),
        }
    }

    fn current_signer(&mut self) -> Result<SignerObservation> {
        if !self.actors_alive() {
            return Err(Code::Unavailable);
        }
        let selection = &self.selection;
        let public_key = hex::encode(selection.signer_public_key().ok_or(Code::WrongProfile)?);
        selection.check()?;
        let guard_pid = self.guard.as_ref().ok_or(Code::Unavailable)?.pid();
        selection.check_guard_image(guard_pid)?;
        let context = Context {
            run_id: selection.config.anchor_sync.run_id.clone(),
            cec_config_hash: selection.config.config_hash_hex.clone(),
            genesis_sha256: selection.config.engine_genesis_sha256_hex.clone(),
            node_id: selection.config.engine_node_id.clone(),
        };
        // The host interface is synchronous. Keep its bounded local exchange
        // independent of any Tokio runtime that the host itself uses.
        let reply = std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| Code::Unavailable)?;
                    let client = Client::open(
                        &selection.config.anchor_sync.guard_directory,
                        context,
                        Arc::new(tokio::sync::Semaphore::new(1)),
                    )?;
                    runtime.block_on(client.signer_status(guard_pid, API_TIMEOUT))
                })
                .join()
                .map_err(|_| Code::Unavailable)?
        })?;
        selection.check_guard_image(guard_pid)?;
        selection.check()?;
        if !self.actors_alive() {
            return Err(Code::Unavailable);
        }
        let observation = signer_observation(reply, public_key, self.generation)?;
        if let Some(stopped) = &self.stopped
            && (observation.height < stopped.native.private_height
                || observation.journal_sequence < stopped.native.journal_sequence)
        {
            return Err(Code::RecoveryGuarded);
        }
        let anchor = SigningAnchor {
            sequence: observation.journal_sequence,
            tip: cec_api::id(&observation.journal_tip_sha256)?,
            hrs: (observation.height, observation.round, observation.step),
        };
        if let Some(prior) = &self.signer_anchor
            && (anchor.sequence < prior.sequence
                || anchor.hrs < prior.hrs
                || (anchor.sequence == prior.sequence && anchor.tip != prior.tip))
        {
            return Err(Code::RecoveryGuarded);
        }
        self.signer_anchor = Some(anchor);
        Ok(observation)
    }

    fn advance_generation(&mut self) -> Result<()> {
        self.generation = self.generation.checked_add(1).ok_or(Code::SafetyHalt)?;
        Ok(())
    }

    fn enable(&mut self) -> Result<()> {
        if !self.native_preflight_passed {
            return Err(Code::NotReady);
        }
        self.require_capacity()?;
        process::endpoints_closed(&self.selection)?;
        let _native_locks = process::native_locks(&self.selection, false)?;
        let _writer_locks = process::writer_locks(&self.selection)?;
        self.phase = Phase::Enabled;
        Ok(())
    }

    fn start(&mut self, resume: bool, cancelled: &impl Fn() -> bool) -> Result<()> {
        self.require_capacity()?;
        process::endpoints_closed(&self.selection)?;
        {
            let _native_locks = process::native_locks(&self.selection, resume)?;
            let _writer_locks = process::writer_locks(&self.selection)?;
            if resume {
                let stopped = self.stopped.as_ref().ok_or(Code::RecoveryGuarded)?;
                stopped.native.check()?;
                stopped.writer.check()?;
            } else {
                require_current(cancelled)?;
                process::mark_used(&self.selection)?;
            }
        }
        let old_incarnation = self.last_health.as_ref().map(|h| h.incarnation.clone());
        let old_height = self.last_health.as_ref().map(|h| h.writer_height);
        self.phase = Phase::Synchronizing;
        let result = self.launch(old_incarnation.as_deref(), old_height, cancelled);
        if result.is_err() {
            // Failed startup never authorizes restart. If native startup
            // published ownership, try to close the same actors in order.
            let _ = self.close_failed_start();
        }
        self.phase = if result.is_ok() {
            Phase::Running
        } else {
            Phase::Unknown
        };
        result
    }

    fn launch(
        &mut self,
        old_incarnation: Option<&str>,
        old_height: Option<u64>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        let deadline = Instant::now() + START_LIMIT;
        require_current(cancelled)?;
        self.selection.check()?;
        self.node = Some(Actor::node(&self.selection, self.generation)?);
        process::wait_for_abci(
            self.node.as_mut().ok_or(Code::RecoveryGuarded)?,
            &self.selection,
            deadline,
            cancelled,
        )?;
        require_current(cancelled)?;
        self.selection.check()?;
        self.guard = Some(Actor::guard(&self.selection, self.generation)?);
        let mut published = false;
        loop {
            require_current(cancelled)?;
            if !self.actors_alive() {
                return Err(Code::RecoveryGuarded);
            }
            if !published {
                published = process::startup_published(
                    self.node.as_ref().ok_or(Code::RecoveryGuarded)?,
                    &self.selection,
                )?;
                if !published {
                    process::wait_ready_poll(deadline)?;
                    continue;
                }
            }
            match self.read_health() {
                Ok(health) if health.consensus_ready => {
                    if old_incarnation == Some(health.incarnation.as_str())
                        || old_height.is_some_and(|previous| health.writer_height < previous)
                    {
                        return Err(Code::RecoveryGuarded);
                    }
                    if self.selection.signer_public_key().is_some() {
                        match self.current_signer() {
                            Ok(_) => {}
                            Err(Code::Unavailable | Code::NotReady) => {
                                process::wait_ready_poll(deadline)?;
                                continue;
                            }
                            Err(code) => return Err(code),
                        }
                    }
                    match self.read_metrics() {
                        Ok(_) if self.actors_alive() => {
                            require_current(cancelled)?;
                            self.last_health = Some(health);
                            return Ok(());
                        }
                        Ok(_) => return Err(Code::RecoveryGuarded),
                        Err(Code::Unavailable | Code::NotReady) => {}
                        Err(code) => return Err(code),
                    }
                }
                Ok(_) | Err(Code::Unavailable | Code::NotReady) => {}
                Err(code) => return Err(code),
            }
            process::wait_ready_poll(deadline)?;
        }
    }

    fn close_failed_start(&mut self) -> Result<()> {
        let Some(node) = self.node.as_mut() else {
            return Ok(());
        };
        if node.alive() {
            node.wait_event(
                "event",
                "S10_SIGNAL_HANDLERS_ARMED",
                Instant::now() + Duration::from_secs(5),
            )?;
            if let Some(guard) = self.guard.as_mut() {
                node.signal(Signal::USR1)?;
                if let Some(row) = node.drain_started(Instant::now() + DRAIN_LIMIT)? {
                    financial_barrier(&row)?;
                }
                stop_failed_guard(guard)?;
            }
            node.signal(Signal::TERM)?;
        }
        node.wait_group_exit(Instant::now() + DRAIN_LIMIT)?;
        if let Some(guard) = self.guard.as_mut() {
            // A failed app may already be gone. This is cleanup evidence
            // only, never a successful ordered Stop or Resume authority.
            stop_failed_guard(guard)?;
        }
        self.node = None;
        self.guard = None;
        Ok(())
    }

    fn actors_alive(&mut self) -> bool {
        self.node.as_mut().is_some_and(Actor::alive)
            && self.guard.as_mut().is_some_and(Actor::alive)
    }

    fn stop(&mut self) -> Result<()> {
        self.phase = Phase::Draining;
        let result = self.drain();
        self.phase = if result.is_ok() {
            Phase::Stopped
        } else {
            Phase::Unknown
        };
        result
    }

    fn drain(&mut self) -> Result<()> {
        let s = &self.selection;
        let node = self.node.as_mut().ok_or(Code::RecoveryGuarded)?;
        let guard = self.guard.as_mut().ok_or(Code::RecoveryGuarded)?;
        let drain_durable_sequence = financial_drain(node)?;

        guard.signal(Signal::TERM)?;
        guard.wait_exit(Instant::now() + DRAIN_LIMIT)?;
        if !node.alive() {
            return Err(Code::RecoveryGuarded);
        }
        s.check_directory_identities()?;
        let _native_locks = process::native_locks(s, true)?;
        let native = NativeCut::read(s, self.signer_anchor.as_ref())?;

        node.signal(Signal::TERM)?;
        node.wait_exit(Instant::now() + DRAIN_LIMIT)?;
        let stopped = node
            .event("event", "APPLICATION_STOPPED")?
            .ok_or(Code::RecoveryGuarded)?;
        let final_durable_sequence = barrier_sequence(&stopped)?;
        if stopped["abci_joined"].as_bool() != Some(true)
            || stopped["application_signing_barrier"].as_bool() != Some(true)
            || final_durable_sequence < drain_durable_sequence
        {
            return Err(Code::RecoveryGuarded);
        }
        let _writer_locks = process::writer_locks(s)?;
        s.check_directory_identities()?;
        native.check()?;
        let writer = WriterCut::read(s)?;
        process::endpoints_closed(s)?;
        self.stopped = Some(Stopped {
            writer,
            receipt: StopReceipt {
                drain_durable_sequence,
                final_durable_sequence,
                private_height: native.private_height,
                private_journal_sequence: native.journal_sequence,
                private_journal_sha256: native.journal_sha256,
                financial_drained: true,
                native_exited: true,
                application_joined: true,
                endpoints_closed: true,
                locks_released: true,
                financial_duties_clear: stopped["reserve_count"].as_u64() == Some(0)
                    && stopped["pending_payments"].as_u64() == Some(0)
                    && stopped["signing_halted"].as_bool() == Some(false),
            },
            native,
        });
        self.node = None;
        self.guard = None;
        Ok(())
    }

    fn check_disposable_duties(&self) -> Result<()> {
        if !self
            .stopped
            .as_ref()
            .is_some_and(|stopped| stopped.receipt.financial_duties_clear)
        {
            return Err(Code::RecoveryGuarded);
        }
        process::addresses_closed(&self.selection.fixture_rpc)
    }

    fn remove(&mut self, cancelled: &impl Fn() -> bool) -> Result<()> {
        let s = &self.selection;
        let stopped = self.stopped.as_ref().ok_or(Code::RecoveryGuarded)?;
        process::endpoints_closed(s)?;
        let _native_locks = process::native_locks(s, true)?;
        let _writer_locks = process::writer_locks(s)?;
        stopped.native.check()?;
        stopped.writer.check()?;
        self.check_disposable_duties()?;
        require_current(cancelled)?;
        s.remove_cache_file()?;
        self.phase = Phase::Removed;
        Ok(())
    }

    fn require_capacity(&self) -> Result<()> {
        let s = &self.selection;
        let disk = rustix::fs::statvfs(&s.config.database).map_err(|_| Code::StorageFailure)?;
        if disk
            .f_bavail
            .checked_mul(disk.f_frsize)
            .ok_or(Code::StorageFailure)?
            < s.minimum_available_bytes
            || disk.f_favail < s.minimum_available_inodes
        {
            return Err(Code::CapacityExhausted);
        }
        Ok(())
    }

    fn read_health(&self) -> Result<Health> {
        let s = &self.selection;
        let data = self.query(Request::GetHealth, None)?;
        let service = &data["operator_service"];
        let native = &service["native"];
        let native_height = height(&native["guard"]["committed_height"]);
        let native_id = |field| {
            native["guard"][field]
                .as_str()
                .filter(|hex| cec_api::id(hex).is_ok())
                .map(str::to_owned)
        };
        let age = service["observation_age_ms"].as_u64();
        let freshness = service["fresh_for_ms"].as_u64().ok_or(Code::Malformed)?;
        let lifecycle = string_field(&service["lifecycle"]["state"])?;
        let native_state = string_field(&native["state"])?;
        let sync_state = string_field(&service["sync"]["state"])?;
        let incarnation = string_field(&service["incarnation_id"])?;
        let lifecycle_epoch = service["lifecycle_epoch"].as_u64().ok_or(Code::Malformed)?;
        let writer_height = data["height"].as_u64().ok_or(Code::Malformed)?;
        let writer_state_hash_hex = string_field(&data["state_hash_hex"])?;
        cec_api::id(&writer_state_hash_hex)?;
        if service["schema"] != "cec-operator-service-v1"
            || native["source"] != "native-rpc-abci-writer-and-owner-control"
            || data["readiness_source"] != "native-engine"
            || data["version_hashes"]["node_binary_sha256"] != s.node_digest()
            || data["config_hash_hex"] != hex::encode(s.context().configuration)
            || data["profile_id_hex"] != hex::encode(s.context().profile)
            || service["sync"]["application_writer_height"] != writer_height
            || incarnation.len() != 32
            || !incarnation.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Code::WrongNetwork);
        }
        // While the tracked actor is running, keep the identity authenticated
        // at startup. The service's monitor generation may advance normally.
        if self.phase == Phase::Running
            && self.last_health.as_ref().is_none_or(|started| {
                started.incarnation != incarnation || started.lifecycle_epoch != lifecycle_epoch
            })
        {
            return Err(Code::RecoveryGuarded);
        }
        Ok(Health {
            sampled_unix_ms: unix_ms(),
            consensus_ready: data["consensus_ready"].as_bool() == Some(true)
                && native["consensus_available"].as_bool() == Some(true)
                && service["lifecycle"]["admission_closed"].as_bool() == Some(false)
                && lifecycle == "SERVING"
                && native_state == "VERIFIED_SYNCHRONIZED"
                && sync_state == "CONSISTENT"
                && age.is_some_and(|age| age <= freshness)
                && native_height == Some(writer_height)
                && writer_height > 0,
            ready: data["ready"].as_bool().ok_or(Code::Malformed)?,
            native_state,
            native_progress_state: native["progress"]["state"].as_str().map(str::to_owned),
            sync_state,
            signer_state: string_field(&service["signer"]["state"])?,
            financial_ready: service["financial"]["ready"].as_bool(),
            financial_signing_halted: service["signer"]["financial_signing_halted"]
                .as_bool()
                .ok_or(Code::Malformed)?,
            writer_height,
            writer_state_hash_hex,
            writer_durable_sequence: data["durable_sequence"].as_u64().ok_or(Code::Malformed)?,
            native_height,
            native_block_hash_hex: native_id("block_id_hash"),
            native_app_hash_hex: native_id("app_hash"),
            native_control_epoch: height(&native["guard"]["control_epoch"]),
            private_signing_height: height(&service["signer"]["native_private_signing_floor"]),
            complete_native_epochs: native_height.map(|height| height / profile::EPOCH_BLOCKS),
            incarnation,
            generation: service["generation"].as_u64().ok_or(Code::Malformed)?,
            lifecycle_epoch,
            service_lifecycle: lifecycle,
            observation_age_ms: age,
            fresh_for_ms: freshness,
        })
    }

    fn read_metrics(&self) -> Result<Value> {
        let s = &self.selection;
        let bytes = crate::runtime::private(&s.config.metrics_token, 64)?;
        let token = std::str::from_utf8(&bytes).map_err(|_| Code::Malformed)?;
        cec_api::id(token)?;
        let value = self.query(Request::GetMetrics, Some(&format!("Bearer {token}")))?;
        let context = &value["storage"]["context"];
        if context["network_id_hex"] != hex::encode(s.context().network)
            || context["config_hash_hex"] != hex::encode(s.context().configuration)
            || context["profile_id_hex"] != hex::encode(s.context().profile)
            || context["native_engine_node_id"] != s.config.engine_node_id
            || context["run_id"] != s.config.anchor_sync.run_id
        {
            return Err(Code::WrongNetwork);
        }
        Ok(value)
    }

    fn query(&self, request: Request, authorization: Option<&str>) -> Result<Value> {
        let address = self.selection.config.api_address;
        let body = serde_json::to_vec(&request).map_err(|_| Code::Malformed)?;
        let query = move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| Code::Unavailable)?;
            let bytes = runtime.block_on(cec_api::http::post_raw(
                address,
                "/v0",
                body,
                API_RESPONSE_MAX,
                API_TIMEOUT,
                authorization,
            ))?;
            serde_json::from_slice::<cec_api::Response>(&bytes)
                .map_err(|_| Code::Malformed)?
                .into_result()
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|scope| scope.spawn(query).join().map_err(|_| Code::Unavailable)?)
        } else {
            query()
        }
    }

    fn resources(&self, metrics: Option<&Value>) -> Resources {
        self.resources_with_allocation(metrics, true)
    }

    fn resources_with_allocation(
        &self,
        metrics: Option<&Value>,
        include_allocation: bool,
    ) -> Resources {
        let s = &self.selection;
        let disk = rustix::fs::statvfs(&s.config.database).ok();
        let (allocated_bytes, allocated_inodes) = include_allocation
            .then(|| allocation(&s.slot))
            .flatten()
            .map_or((None, None), |(bytes, inodes)| (Some(bytes), Some(inodes)));
        Resources {
            sampled_unix_ms: unix_ms(),
            process_source: "Linux /proc VmRSS in bytes and cumulative user/system CPU clock ticks",
            cpu_clock_ticks_per_second: rustix::param::clock_ticks_per_second(),
            allocated_scope: "allocated filesystem blocks and distinct inodes under the selected node role",
            filesystem_scope: "filesystem containing the selected database, including other workloads",
            node: self.process_resources(self.node.as_ref()),
            guard: self.process_resources(self.guard.as_ref()),
            allocated_bytes,
            allocated_inodes,
            filesystem_available_bytes: disk
                .as_ref()
                .and_then(|d| d.f_bavail.checked_mul(d.f_frsize)),
            filesystem_free_bytes: disk
                .as_ref()
                .and_then(|d| d.f_bfree.checked_mul(d.f_frsize)),
            filesystem_available_inodes: disk.as_ref().map(|d| d.f_favail),
            filesystem_free_inodes: disk.as_ref().map(|d| d.f_ffree),
            cec_logical_frame_bytes_sent: metrics
                .and_then(|v| v["transport"]["logical_frame_bytes_sent"].as_u64()),
            cec_logical_frame_bytes_received: metrics
                .and_then(|v| v["transport"]["logical_frame_bytes_received"].as_u64()),
        }
    }

    fn process_resources(&self, actor: Option<&Actor>) -> Option<ProcessResources> {
        (self.phase == Phase::Running).then_some(())?;
        process_resources(actor?.pid())
    }
}

fn barrier_sequence(event: &Value) -> Result<u64> {
    if event["native_signing_barrier"].as_bool() != Some(false)
        || event["active_workers"].as_u64() != Some(0)
        || event["active_collectors"].as_u64() != Some(0)
    {
        return Err(Code::RecoveryGuarded);
    }
    event["durable_sequence"]
        .as_u64()
        .ok_or(Code::RecoveryGuarded)
}

fn signer_observation(
    reply: Reply,
    public_key_hex: String,
    owner_generation: u64,
) -> Result<SignerObservation> {
    if reply.outcome == Outcome::Refused && reply.code != "DEADLINE" {
        return Err(Code::RecoveryGuarded);
    }
    if reply.outcome != Outcome::Status || reply.block_sync || reply.transition_pending {
        return Err(Code::NotReady);
    }
    let history = reply.signing_history.ok_or(Code::NotReady)?;
    if history.public_key_hex != public_key_hex {
        return Err(Code::WrongNetwork);
    }
    let committed_height: u64 = reply.native_height.parse().map_err(|_| Code::Malformed)?;
    let height = history.height.parse().map_err(|_| Code::Malformed)?;
    if height == 0
        || committed_height == 0
        || reply.block_id_hash.len() != 64
        || reply.app_hash.len() != 64
    {
        return Err(Code::NotReady);
    }
    if height > committed_height.saturating_add(1) {
        return Err(Code::RecoveryGuarded);
    }
    Ok(SignerObservation {
        source: "owned-native-guard",
        public_key_hex,
        height,
        round: history.round,
        step: history.step,
        journal_sequence: history
            .journal_sequence
            .parse()
            .map_err(|_| Code::Malformed)?,
        journal_tip_sha256: history.journal_tip_sha256,
        committed_height,
        block_id_hash: reply.block_id_hash,
        app_hash: reply.app_hash,
        owner_generation,
        control_epoch: reply.control_epoch.parse().map_err(|_| Code::Malformed)?,
        incarnation: reply.session_nonce,
        sampled_unix_ms: unix_ms().ok_or(Code::Unavailable)?,
        fresh_for_ms: API_TIMEOUT.as_millis() as u64,
    })
}

fn financial_drain(node: &mut Actor) -> Result<u64> {
    node.signal(Signal::USR1)?;
    let drained = node.wait_event(
        "event",
        "FINANCIAL_DRAIN_BARRIER",
        Instant::now() + DRAIN_LIMIT,
    )?;
    financial_barrier(&drained)
}

fn stop_failed_guard(guard: &mut Actor) -> Result<()> {
    if guard.alive() {
        guard.signal(Signal::TERM)?;
    }
    guard.wait_group_exit(Instant::now() + DRAIN_LIMIT)?;
    Ok(())
}

fn financial_barrier(drained: &Value) -> Result<u64> {
    let sequence = barrier_sequence(drained)?;
    if drained["abci_available"].as_bool() != Some(true)
        || drained["api_available"].as_bool() != Some(false)
        || drained["financial_signing_barrier"].as_bool() != Some(false)
    {
        return Err(Code::RecoveryGuarded);
    }
    Ok(sequence)
}

fn require_current(cancelled: &impl Fn() -> bool) -> Result<()> {
    if cancelled() {
        Err(Code::LocalAuthRequired)
    } else {
        Ok(())
    }
}

fn unix_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

fn height(field: &Value) -> Option<u64> {
    field.as_u64().or_else(|| field.as_str()?.parse().ok())
}

fn string_field(field: &Value) -> Result<String> {
    let s = field
        .as_str()
        .filter(|s| s.len() <= 64)
        .ok_or(Code::Malformed)?;
    Ok(s.to_owned())
}

fn process_resources(pid: u32) -> Option<ProcessResources> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok();
    if status.is_none() && stat.is_none() {
        return None;
    }
    let resident_bytes = status.as_deref().and_then(|status| {
        let mut fields = status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))?
            .split_whitespace();
        let kib: u64 = fields.next()?.parse().ok()?;
        (fields.next()? == "kB")
            .then(|| kib.checked_mul(1024))
            .flatten()
    });
    let mut cpu = stat
        .as_deref()
        .and_then(|s| s.rsplit_once(") "))
        .map(|(_, fields)| fields.split_whitespace().skip(11));
    let mut cpu_value = || cpu.as_mut()?.next()?.parse().ok();
    Some(ProcessResources {
        resident_bytes,
        user_cpu_clock_ticks: cpu_value(),
        system_cpu_clock_ticks: cpu_value(),
    })
}

fn allocation(root: &Path) -> Option<(u64, u64)> {
    const MAX_ENTRIES: usize = 8192;
    let device = fs::symlink_metadata(root).ok()?.dev();
    let mut pending = vec![root.to_path_buf()];
    let mut seen = std::collections::BTreeSet::new();
    let mut blocks = 0_u64;
    while let Some(path) = pending.pop() {
        let m = fs::symlink_metadata(&path).ok()?;
        if m.dev() != device {
            return None;
        }
        if seen.insert(m.ino()) {
            blocks = blocks.checked_add(m.blocks())?;
        }
        if m.is_dir() {
            for entry in fs::read_dir(path).ok()? {
                pending.push(entry.ok()?.path());
                if pending.len() + seen.len() > MAX_ENTRIES {
                    return None;
                }
            }
        }
    }
    Some((blocks.checked_mul(512)?, seen.len().try_into().ok()?))
}
