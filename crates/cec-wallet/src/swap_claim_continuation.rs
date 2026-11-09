//! Independently selected exact original S05 Claim or S06 r2 Fund release.
//! Ordinary protected Continue stays guarded. No Begin, proof or replacement path.
use super::*;
use crate::pndr_owner_runtime::{OwnerRuntimeConfig, PinnedFile, ReleaseSettings};
use cec_swap_core::nam_terms::{NativeContext, Role};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

const COMMAND: &str = "08f3f999ac683faf46af2490cac9571e";
const NATIVE: &str = "60d070d29e153b1a30e9aa0bf75ad8cd0bd68c23e9fb0088f8c78f46fe6ffea1";
const TRADE: &str = "b1f9797b9f359baeceb78689293634e02e96d4720889f217b3f236261b54badf";
const SCHEMA: &str = "cec-swaps-s05-original-protected-claim-continuation-v1";
const FUND_SCHEMA: &str = "cec-swaps-s06-original-protected-fund-continuation-v1";
const FUND_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S06/r2";
const FUND_COMMAND: &str = "de259c8421f1ea41feddafe090b15b10";
const FUND_NATIVE: &str = "718285151cf028810dd183d3a902c6e6b16eb19473c45f4e13b106aa15c792e4";
const FUND_TRADE: &str = "4e3f995c08caa0f9d3bec4cf0a37aaf0c3fb55a5f0c165218f826373f65fd861";
const FUND_APPROVAL: &str = "a77aecc3b863a8aca1ccb08b3d87d5c578a2d2c6afdf2e445f17b7d7ef046db9";
const FUND_CLAIMANT: &str = "2e79690d4395d904d41252c92e3647a8fb260f815473851ccacab4c4d3c0dc2e";
const FUND_PHASE_DEADLINE: u64 = 485497690678974;
const FUND_CONTROLLER_DEADLINE: u64 = 492176680851346;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    S05Claim,
    S06Fund,
}
impl Scope {
    fn schema(self) -> &'static str {
        match self {
            Self::S05Claim => SCHEMA,
            Self::S06Fund => FUND_SCHEMA,
        }
    }
    fn root(self) -> &'static Path {
        Path::new(match self {
            Self::S05Claim => cec_core::pndr_swaps_s05_binding::RUN_ROOT,
            Self::S06Fund => FUND_ROOT,
        })
    }
    fn owner(self) -> &'static str {
        match self {
            Self::S05Claim => "w/q",
            Self::S06Fund => "w/r",
        }
    }
    fn command(self) -> &'static str {
        match self {
            Self::S05Claim => COMMAND,
            Self::S06Fund => FUND_COMMAND,
        }
    }
    fn native(self) -> &'static str {
        match self {
            Self::S05Claim => NATIVE,
            Self::S06Fund => FUND_NATIVE,
        }
    }
    fn trade(self) -> &'static str {
        match self {
            Self::S05Claim => TRADE,
            Self::S06Fund => FUND_TRADE,
        }
    }
    fn branch(self) -> u64 {
        match self {
            Self::S05Claim => 2,
            Self::S06Fund => 1,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::S05Claim => "claim",
            Self::S06Fund => "fund",
        }
    }
    fn pin_name(self) -> &'static str {
        match self {
            Self::S05Claim => "swap-claim-continuation.json",
            Self::S06Fund => "swap-fund-continuation.json",
        }
    }
    fn marker(self) -> &'static str {
        match self {
            Self::S05Claim => "swap-claim-continuation.used",
            Self::S06Fund => "swap-fund-continuation.used",
        }
    }
    fn capture(self) -> &'static str {
        match self {
            Self::S05Claim => "s05-command-native-claim",
            Self::S06Fund => "s06-command-native-fund",
        }
    }
    fn query_schema(self) -> &'static str {
        match self {
            Self::S05Claim => "cec-swaps-s05-original-claim-query-v1",
            Self::S06Fund => "cec-swaps-s06-original-fund-query-v1",
        }
    }
    fn query_actor(self) -> &'static str {
        match self {
            Self::S05Claim => "s05-native-claim-original-query-attempt-1-actor.json",
            Self::S06Fund => "s06-native-fund-original-query-attempt-1-actor.json",
        }
    }
    fn exact_original(self, command: &TypedRuntimeCommand) -> bool {
        match (self, command) {
            (
                Self::S05Claim,
                TypedRuntimeCommand::Swap {
                    operation:
                        crate::swap_owner::Command::ProtectiveClaim {
                            command_id,
                            trade_id_hex,
                            fee: 1,
                        },
                },
            ) => command_id == COMMAND && trade_id_hex == TRADE,
            (
                Self::S06Fund,
                TypedRuntimeCommand::Swap {
                    operation:
                        crate::swap_owner::Command::Fund {
                            command_id,
                            approval_id_hex,
                            claimant_root_hex,
                            fee: 1,
                        },
                },
            ) => {
                command_id == FUND_COMMAND
                    && approval_id_hex == FUND_APPROVAL
                    && claimant_root_hex == FUND_CLAIMANT
            }
            _ => false,
        }
    }
    fn allows(self, command: &TypedRuntimeCommand) -> bool {
        match command {
            TypedRuntimeCommand::Status => true,
            TypedRuntimeCommand::Stop | TypedRuntimeCommand::Pause => self == Self::S05Claim,
            TypedRuntimeCommand::CommandStatus { command_id }
            | TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Continue { command_id },
            } => command_id == self.command(),
            _ => false,
        }
    }
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    index: usize,
    purpose: String,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: String,
    root: PathBuf,
    owner_hex: String,
    native_context: NativeContext,
    command_id: String,
    native_command_hex: String,
    trade_id_hex: String,
    transaction_id_hex: String,
    candidate_sha256_hex: String,
    proof_sha256_hex: String,
    frames: Vec<Frame>,
    parent_deadline_monotonic_ns: u64,
    original_request: PinnedFile,
    original_receipt: PinnedFile,
    financial_capture: PinnedFile,
    query_result: PinnedFile,
    query_actor: PinnedFile,
    failed_process: PinnedFile,
    failed_wait: PinnedFile,
    failed_ready_parent: PinnedFile,
    failed_readiness: PinnedFile,
    controller_parent: Option<PinnedFile>,
    failed_cleanup: Option<PinnedFile>,
}
pub(crate) struct OriginalContinuation {
    scope: Scope,
    selected: Selection,
    pin: PinnedFile,
    deadline: Instant,
    used: bool,
}
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn json(pin: &PinnedFile) -> Result<serde_json::Value> {
    serde_json::from_slice(
        &pin.private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?,
    )
    .map_err(|_| WalletError::Artifact)
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn monotonic_ns() -> Result<u64> {
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    require(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } == 0
            && time.tv_sec >= 0
            && time.tv_nsec >= 0,
    )?;
    u64::try_from((time.tv_sec as u128) * 1_000_000_000 + time.tv_nsec as u128)
        .map_err(|_| WalletError::Arithmetic)
}
fn original_deadline(end: u64, now: u64, instant: Instant) -> Result<Instant> {
    let remaining = end
        .checked_sub(now)
        .filter(|n| *n > 0)
        .ok_or(WalletError::RecoveryGuarded)?;
    instant
        .checked_add(Duration::from_nanos(remaining))
        .ok_or(WalletError::Limit)
}
fn consume_marker(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| WalletError::PersistenceUncertain)?;
    std::fs::File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|parent| parent.sync_all())
        .map_err(|_| WalletError::PersistenceUncertain)
}
/// Keep the original IPC object as borrowed JSON bytes: its lossless tagged
/// decoder intentionally cannot deserialize through serde_json::Value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginalRequest<'a> {
    schema: &'a str,
    local_request_id: &'a str,
    #[serde(rename = "socket_path_sha256_hex")]
    _socket_path_sha256_hex: &'a str,
    request_sha256_hex: &'a str,
    #[serde(borrow)]
    request: &'a serde_json::value::RawValue,
}
/// The first read-only query never started its actor. Bind that failed read
/// separately from the selected successful retry; it grants no financial use.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FundQueryFailure {
    config: PinnedFile,
    process: PinnedFile,
    wait: PinnedFile,
    started: PinnedFile,
    stderr: PinnedFile,
    native_stop: PinnedFile,
    cleanup: PinnedFile,
}
impl FundQueryFailure {
    fn check(&self, root: &Path) -> Result<()> {
        for (pin, path) in [
            (
                &self.config,
                root.join("s06-native-fund-original-query-config.json"),
            ),
            (
                &self.process,
                root.join("captures/s06-query-original-fund/process.json"),
            ),
            (
                &self.wait,
                root.join("captures/s06-query-original-fund/wait.json"),
            ),
            (
                &self.started,
                root.join("results/native-fund-original-query-started.json"),
            ),
            (
                &self.stderr,
                root.join("captures/s06-query-original-fund/stderr"),
            ),
            (
                &self.native_stop,
                root.join("captures/s06-native-stop-03/lifecycle.json"),
            ),
            (&self.cleanup, root.join("cleanup-1794191181159196281.json")),
        ] {
            require(pin.path == path)?;
        }
        require(
            matches!(std::fs::symlink_metadata(root.join("s06-native-fund-original-query-actor.json")),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        )?;
        let bytes = self
            .config
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        let config: OwnerRuntimeConfig =
            serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        require(
            config.schema == crate::pndr_owner_runtime::SCHEMA
                && config.owner_root == root
                && config.wallet_directory == root.join("w/r/wallet")
                && config.keyring_directory == root.join("w/r/keyring")
                && config.socket == root.join("owner-2.sock")
                && config.swap_claim_continuation.is_none()
                && config.swap_fund_continuation.is_none()
                && local_release(&config.release),
        )?;
        let process = json(&self.process)?;
        let wait = json(&self.wait)?;
        let started = json(&self.started)?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| WalletError::Io)?;
        require(
            process["capture"] == "s06-query-original-fund"
                && process["boot_id"] == boot.trim()
                && wait["actual_exit"] == 101
                && wait["timed_out"] == false
                && started["schema"] == "cec-swaps-s06-original-fund-query-started-v1"
                && started["command_id"] == FUND_COMMAND
                && started["owner"] == 2
                && started["controller_deadline_monotonic_ns"] == FUND_CONTROLLER_DEADLINE
                && started["original_phase_deadline_monotonic_ns"] == FUND_PHASE_DEADLINE,
        )?;
        let stderr = self
            .stderr
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        require(
            stderr
                .windows(b"SWAPS_S06_PHASE_FAIL class=ACTOR_START".len())
                .any(|v| v == b"SWAPS_S06_PHASE_FAIL class=ACTOR_START"),
        )?;
        let stop = json(&self.native_stop)?;
        let cleanup = json(&self.cleanup)?;
        require(
            stop["success"] == true
                && stop["same_validated_run"] == true
                && stop["operation"] == "stop"
                && stop["result"]["status"] == "STOPPED"
                && stop["result"]["history_preserved"] == true
                && cleanup["scope"] == "continuation-original-fund-query-startup-correction"
                && cleanup["success"] == false
                && cleanup["native_stop_complete"] == true
                && cleanup["original_parent_deadline_ns"] == FUND_CONTROLLER_DEADLINE
                && cleanup["owned_children"].as_array().is_some_and(|rows| {
                    rows.iter().any(|r| {
                        r["label"] == "s06-query-original-fund"
                            && r["actual_exit"] == 101
                            && r["actual_signal"].is_null()
                    })
                }),
        )
    }
}
impl Selection {
    fn evidence(&self, scope: Scope) -> Result<()> {
        let root = scope.root();
        let owner = root.join(scope.owner());
        require(
            self.schema == scope.schema()
                && self.root == root
                && self.command_id == scope.command()
                && self.native_command_hex == scope.native()
                && self.trade_id_hex == scope.trade()
                && self.frames.len() > 0
                && self.frames.len() <= 8,
        )?;
        for value in [
            &self.owner_hex,
            &self.transaction_id_hex,
            &self.candidate_sha256_hex,
            &self.proof_sha256_hex,
        ] {
            full_id(value)?;
        }
        for (pin, expected) in [
            (
                &self.original_request,
                owner
                    .join("client")
                    .join(format!("{}.request.json", scope.command())),
            ),
            (
                &self.original_receipt,
                owner
                    .join("client")
                    .join(format!("{}.receipt.json", scope.command())),
            ),
            (
                &self.financial_capture,
                root.join(format!(
                    "results/native-{}-original-query-financial.json",
                    scope.name()
                )),
            ),
            (
                &self.query_result,
                root.join(format!(
                    "results/native-{}-original-query.json",
                    scope.name()
                )),
            ),
            // Attempt zero stopped at IPC bind and produced no actor report.
            // Bind only this selected successful retry; never relabel failure.
            (&self.query_actor, root.join(scope.query_actor())),
            (
                &self.failed_process,
                root.join(format!("captures/{}/process.json", scope.capture())),
            ),
            (
                &self.failed_wait,
                root.join(format!("captures/{}/wait.json", scope.capture())),
            ),
            (
                &self.failed_ready_parent,
                root.join(format!(
                    "captures/{}/native-ready-parent.json",
                    scope.capture()
                )),
            ),
            (
                &self.failed_readiness,
                root.join("captures/fee-assemble/stderr"),
            ),
        ] {
            require(pin.path == expected)?;
        }
        let request_bytes = self
            .original_request
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        let request: OriginalRequest<'_> =
            serde_json::from_slice(&request_bytes).map_err(|_| WalletError::Artifact)?;
        let typed = crate::runtime_ipc::decode_request(request.request.get().as_bytes())
            .map_err(|_| WalletError::Artifact)?;
        require(
            request.schema == "cec-wallet-runtime-client-request-v1"
                && request.local_request_id == scope.command()
                && typed.schema == crate::runtime_ipc::SCHEMA
                && scope.exact_original(&typed.command),
        )?;
        let request_hash = digest(&serde_json::to_vec(&typed).map_err(|_| WalletError::Artifact)?);
        require(request.request_sha256_hex == request_hash)?;
        if scope == Scope::S06Fund {
            require(
                request_hash == "f0238e1f070b0c6833f23e6eab2ca0dc6de7d2cd40b9f23521b382071ea4bcdc",
            )?;
        }
        let receipt = json(&self.original_receipt)?;
        require(
            receipt["schema"] == "cec-wallet-runtime-client-receipt-v1"
                && receipt["local_request_id"] == scope.command()
                && receipt["request_sha256_hex"] == request_hash
                && receipt["phase"] == "reply_observed"
                && receipt["response"]["status"] == "accepted"
                && receipt["response"]["command_id"] == scope.command(),
        )?;
        let query = json(&self.query_result)?;
        require(
            query["schema"] == scope.query_schema()
                && query["local_request_id"] == scope.command()
                && query["request_sha256"] == request_hash
                && query["response"]["status"] == "observed"
                && query["response"]["command_id"] == scope.command()
                && query["response"]["contact_payment"]["operation"]["transaction_id_hex"]
                    == self.transaction_id_hex
                && query["response"]["contact_payment"]["operation"]["financial"]
                    == "outcome_uncertain",
        )?;
        if scope == Scope::S06Fund {
            require(query["attempt"] == 1)?;
            let prior: FundQueryFailure =
                serde_json::from_value(query["prior_query_failure"].clone())
                    .map_err(|_| WalletError::Artifact)?;
            prior.check(root)?;
        }
        let actor = json(&self.query_actor)?;
        require(
            actor["outcome"] == "stopped"
                && actor["terminal_error"].is_null()
                && actor["proof_jobs_started"] == 0
                && actor["network_jobs_started"] == 0
                && actor["worker_failures"] == 0,
        )?;
        let financial = json(&self.financial_capture)?;
        let frames: Vec<Frame> = serde_json::from_value(financial["frames"].clone())
            .map_err(|_| WalletError::Artifact)?;
        require(
            financial["command_id"] == scope.command()
                && financial["native_command"] == scope.native()
                && financial["trade_id"] == scope.trade()
                && financial["branch"] == scope.branch()
                && financial["fee"] == 1
                && financial["transaction"] == self.transaction_id_hex
                && financial["candidate_sha256"] == self.candidate_sha256_hex
                && financial["proof_sha256"] == self.proof_sha256_hex
                && frames == self.frames
                && financial["proof_dispatched"] == true
                && financial["possibly_exposed"] == (scope == Scope::S05Claim),
        )?;
        let failed = json(&self.failed_wait)?;
        require(
            failed["actual_exit"] == -15
                && failed["timed_out"] == false
                && failed["native_ready_handoff"] == true,
        )?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| WalletError::Io)?;
        let process = json(&self.failed_process)?;
        let parent = json(&self.failed_ready_parent)?;
        require(
            process["capture"] == scope.capture()
                && process["boot_id"] == boot.trim()
                && parent["schema"] == "cec-nam-native-ready-parent-v1"
                && parent["capture"] == scope.capture()
                && parent["boot_id"] == boot.trim()
                && parent["deadline_monotonic_ns"] == self.parent_deadline_monotonic_ns,
        )?;
        let failed_readiness = self
            .failed_readiness
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        if scope == Scope::S05Claim {
            require(self.controller_parent.is_none() && self.failed_cleanup.is_none())?;
            require(
                failed_readiness
                    .windows(b"P5_PRIVATE_SCOPE".len())
                    .any(|w| w == b"P5_PRIVATE_SCOPE"),
            )
        } else {
            // This actor was controller-stopped before Gate G. Retain the
            // successful assembler's empty stderr and the original failed run;
            // neither this fact nor a missing inclusion grants release authority.
            require(
                failed_readiness.is_empty()
                    && self.parent_deadline_monotonic_ns == FUND_PHASE_DEADLINE,
            )?;
            let controller = self
                .controller_parent
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            let cleanup = self
                .failed_cleanup
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            require(
                controller.path == root.join("controller-parent.json")
                    && cleanup.path == root.join("cleanup-1794189699895057303.json"),
            )?;
            let controller = json(controller)?;
            let cleanup = json(cleanup)?;
            require(
                controller["schema"] == "cec-swaps-s06-parent-v1"
                    && controller["boot_id"] == boot.trim()
                    && controller["deadline_monotonic_ns"] == FUND_CONTROLLER_DEADLINE
                    && controller["budget_seconds"] == 14400
                    && controller["cleanup_reserve_seconds"] == 480
                    && cleanup["scope"] == "s06-pair"
                    && cleanup["success"] == false
                    && cleanup["original_parent_deadline_ns"] == FUND_CONTROLLER_DEADLINE
                    && cleanup["native_stop_complete"] == true
                    && cleanup["owned_children"].as_array().is_some_and(|rows| {
                        rows.iter()
                            .any(|r| r["label"] == scope.capture() && r["actual_signal"] == 15)
                    }),
            )
        }
    }
}
fn local_release(selected: &ReleaseSettings) -> bool {
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        matches!(selected, ReleaseSettings::Local { .. })
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    {
        let _ = selected;
        false
    }
}
fn require_retained_stage(
    has_outbox: bool,
    proof_dispatched: bool,
    initially_protected: bool,
    complete_frames: bool,
) -> Result<()> {
    require(has_outbox && proof_dispatched && initially_protected && complete_frames)
}
#[cfg(test)]
fn exact_original(command: &TypedRuntimeCommand) -> bool {
    Scope::S05Claim.exact_original(command)
}
fn selected_pin<'a>(
    claim: Option<&'a PinnedFile>,
    fund: Option<&'a PinnedFile>,
) -> Result<Option<(Scope, &'a PinnedFile)>> {
    match (claim, fund) {
        (None, None) => Ok(None),
        (Some(pin), None) => Ok(Some((Scope::S05Claim, pin))),
        (None, Some(pin)) => Ok(Some((Scope::S06Fund, pin))),
        (Some(_), Some(_)) => Err(WalletError::RecoveryGuarded),
    }
}
fn exact_admission(
    scope: Scope,
    root: &Path,
    wallet: &Path,
    keyring: &Path,
    pin: &Path,
    local: bool,
) -> Result<()> {
    let owner = scope.root().join(scope.owner());
    require(
        cfg!(feature = "pndr-local-network-candidate")
            && root == scope.root()
            && wallet == owner.join("wallet")
            && keyring == owner.join("keyring")
            && local
            && pin == owner.join(scope.pin_name()),
    )
}
impl OriginalContinuation {
    pub(crate) fn load(config: &OwnerRuntimeConfig) -> Result<Option<Self>> {
        let Some((scope, pin)) = selected_pin(
            config.swap_claim_continuation.as_ref(),
            config.swap_fund_continuation.as_ref(),
        )?
        else {
            return Ok(None);
        };
        exact_admission(
            scope,
            &config.owner_root,
            &config.wallet_directory,
            &config.keyring_directory,
            &pin.path,
            local_release(&config.release),
        )?;
        let selected: Selection = serde_json::from_slice(
            &pin.private_bytes(32768)
                .map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        selected.evidence(scope)?;
        let sampled_instant = Instant::now();
        let deadline = original_deadline(
            selected.parent_deadline_monotonic_ns,
            monotonic_ns()?,
            sampled_instant,
        )?;
        Ok(Some(Self {
            scope,
            selected,
            pin: pin.clone(),
            deadline,
            used: false,
        }))
    }
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }
    pub(crate) fn allows(&self, command: &TypedRuntimeCommand) -> bool {
        self.scope.allows(command)
    }
    pub(crate) fn consume(
        &mut self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        trusted_now: u64,
    ) -> Result<()> {
        require(
            !self.used
                && Instant::now() < self.deadline
                && monotonic_ns()? < self.selected.parent_deadline_monotonic_ns,
        )?;
        self.selected.evidence(self.scope)?;
        // Re-read the immutable selection before consuming its one use.
        self.pin
            .private_bytes(32768)
            .map_err(|_| WalletError::Artifact)?;
        let actual = crate::swap_owner::native_context(view)?;
        require(
            (match self.scope {
                Scope::S05Claim => view.network_descriptor().swaps_s05_local(),
                Scope::S06Fund => view.network_descriptor().swaps_s06_local(),
            }) && actual == self.selected.native_context
                && wallet.nam_owner()?.bytes() == full_id(&self.selected.owner_hex)?
                && hex::encode(operation.command) == self.scope.command()
                && hex::encode(operation.native_command) == self.scope.native(),
        )?;
        let approval = operation.swap().ok_or(WalletError::Request)?;
        require(
            approval.branch as u64 == self.scope.branch()
                && approval.fee == 1
                && hex::encode(approval.trade) == self.scope.trade(),
        )?;
        let trade = wallet.store.swap_trade(&approval.trade)?;
        let (approved, _) = trade.restore(&actual, wallet.nam_owner()?.bytes())?;
        match self.scope {
            Scope::S05Claim => require(
                trade.role == Role::ExternalContributor
                    && approved.intent().claim_owner.bytes() == trade.owner,
            )?,
            Scope::S06Fund => {
                require(
                    trade.role == Role::NativeContributor
                        && approved.intent().refund_owner.bytes() == trade.owner,
                )?;
                approved
                    .check_new_funding(approved.intent(), trusted_now)
                    .map_err(|_| WalletError::RecoveryGuarded)?;
            }
        }
        require_retained_stage(
            wallet
                .store
                .pndr_outbox(&operation.native_command)?
                .is_some(),
            wallet.pndr_owner_proof_dispatched(operation.native_command)?,
            wallet
                .store
                .pndr_workflow_initial_protection(&operation.native_command)?,
            wallet
                .store
                .pndr_frames(&operation.native_command)?
                .is_some(),
        )?;
        let outbox = wallet
            .store
            .pndr_outbox(&operation.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
            .map_err(|_| WalletError::Artifact)?;
        require(
            outbox.command == operation.native_command
                && hex::encode(outbox.tx) == self.selected.transaction_id_hex
                && candidate.identity().map_err(|_| WalletError::Artifact)? == outbox.tx
                && digest(&outbox.bytes) == self.selected.candidate_sha256_hex
                && digest(&candidate.proof) == self.selected.proof_sha256_hex
                && matches!(wallet.store.intent_state(&operation.native_command)?, Some(crate::wallet_store::IntentState::Proved{tx}) if tx==outbox.tx)
                && view
                    .applied(&outbox.tx)
                    .map_err(|_| WalletError::History)?
                    .is_none(),
        )?;
        let request = wallet
            .store
            .pndr_send_request(&operation.native_command)?
            .ok_or(WalletError::Artifact)?;
        let plan = request.swap.as_ref().ok_or(WalletError::Artifact)?;
        let intent = wallet.store.intent_data(&operation.native_command)?;
        wallet.store.check_swap_reservation(&intent, plan)?;
        plan.check_candidate(&trade, &intent, &candidate)?;
        let financial = json(&self.selected.financial_capture)?;
        require(
            financial["inputs"]
                == serde_json::to_value(intent.inputs.iter().map(hex::encode).collect::<Vec<_>>())
                    .map_err(|_| WalletError::Artifact)?,
        )?;
        for nf in &intent.inputs {
            require(
                view.spend(nf).map_err(|_| WalletError::History)?.is_none()
                    && wallet
                        .store
                        .lock_data(nf)?
                        .is_some_and(|lock| lock.original == outbox.tx),
            )?;
        }
        require(
            view.spend(&trade.consumption)
                .map_err(|_| WalletError::History)?
                .is_none(),
        )?;
        let mut frames = Vec::new();
        for index in 0..outbox.outputs.len() {
            for (purpose, name) in [
                (Purpose::Delivery, "delivery"),
                (Purpose::Recovery, "recovery"),
            ] {
                if let Some(frame) =
                    wallet
                        .store
                        .pndr_frame(&operation.native_command, index, purpose)?
                {
                    frames.push(Frame {
                        index,
                        purpose: name.into(),
                        sha256: digest(&frame),
                    });
                }
            }
        }
        require(frames == self.selected.frames && !frames.is_empty())?;
        wallet.store.check_native_writable()?;
        wallet.store.check_joint_selection(view.selection_hash())?;
        require(
            Instant::now() < self.deadline
                && monotonic_ns()? < self.selected.parent_deadline_monotonic_ns,
        )?;
        let marker = self
            .selected
            .root
            .join(self.scope.owner())
            .join(self.scope.marker());
        consume_marker(&marker, self.pin.sha256_hex.as_bytes())?;
        self.used = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "explicit retained config-only check; no wallet, services, queue or marker consumption"]
    fn retained_original_claim_config_loads_without_wallet_or_consumption() {
        let path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S05_CLAIM_CONFIG_TEST")
                .expect("explicit private config path"),
        );
        let root = Path::new(cec_core::pndr_swaps_s05_binding::RUN_ROOT);
        assert_eq!(path, root.join("s05-native-claim-continue-config.json"));
        let raw = crate::secret_store::read_private(&path, 262144).expect("private config bytes");
        let config: OwnerRuntimeConfig =
            serde_json::from_slice(&raw).expect("original runtime config codec");
        let marker = root.join("w/q/swap-claim-continuation.used");
        assert!(std::fs::symlink_metadata(&marker).is_err());
        let selected = OriginalContinuation::load(&config)
            .expect("retained exact continuation evidence")
            .expect("explicit selection");
        assert_eq!(
            selected.selected.parent_deadline_monotonic_ns,
            474342269359297
        );
        assert!(selected.deadline() > Instant::now());
        assert!(!selected.used);
        assert!(std::fs::symlink_metadata(&marker).is_err());
        config
            .swap_claim_continuation
            .as_ref()
            .unwrap()
            .private_bytes(32768)
            .expect("selection bytes remain immutable");
    }
    #[test]
    fn original_claim_record_uses_lossless_ipc_bytes() {
        let command = TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::ProtectiveClaim {
                command_id: COMMAND.into(),
                trade_id_hex: TRADE.into(),
                fee: 1,
            },
        };
        let request = RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command,
        };
        let bytes = serde_json::to_vec(&request).unwrap();
        let record = serde_json::json!({"schema":"cec-wallet-runtime-client-request-v1", "local_request_id":COMMAND,
            "socket_path_sha256_hex":"11".repeat(32),"request_sha256_hex":digest(&bytes),"request":request});
        let record_bytes = serde_json::to_vec(&record).unwrap();
        let decoded: OriginalRequest<'_> = serde_json::from_slice(&record_bytes).unwrap();
        let typed = crate::runtime_ipc::decode_request(decoded.request.get().as_bytes()).unwrap();
        assert!(exact_original(&typed.command));
        assert_eq!(
            decoded.request_sha256_hex,
            digest(&serde_json::to_vec(&typed).unwrap())
        );
    }
    #[test]
    fn original_claim_selection_rejects_other_commands_and_expired_parent() {
        let exact = TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::ProtectiveClaim {
                command_id: COMMAND.into(),
                trade_id_hex: TRADE.into(),
                fee: 1,
            },
        };
        assert!(exact_original(&exact));
        for operation in [
            crate::swap_owner::Command::ProtectiveClaim {
                command_id: "11".repeat(16),
                trade_id_hex: TRADE.into(),
                fee: 1,
            },
            crate::swap_owner::Command::ProtectiveClaim {
                command_id: COMMAND.into(),
                trade_id_hex: "22".repeat(32),
                fee: 1,
            },
            crate::swap_owner::Command::ProtectiveClaim {
                command_id: COMMAND.into(),
                trade_id_hex: TRADE.into(),
                fee: 2,
            },
            crate::swap_owner::Command::Refund {
                command_id: COMMAND.into(),
                trade_id_hex: TRADE.into(),
                fee: 1,
            },
        ] {
            assert!(!exact_original(&TypedRuntimeCommand::Swap { operation }));
        }
        let now = Instant::now();
        assert_eq!(
            original_deadline(200, 100, now).unwrap(),
            now + Duration::from_nanos(100)
        );
        assert!(original_deadline(200, 200, now).is_err());
        assert!(original_deadline(200, 201, now).is_err());
    }
    #[test]
    fn original_claim_selection_refuses_missing_outbox_or_unprotected_stage() {
        assert!(require_retained_stage(true, true, true, true).is_ok());
        assert!(require_retained_stage(false, true, true, true).is_err());
        assert!(require_retained_stage(true, true, false, true).is_err());
        assert!(require_retained_stage(true, false, true, true).is_err());
        assert!(require_retained_stage(false, false, false, false).is_err());
        assert!(require_retained_stage(true, true, true, false).is_err());
    }
    #[test]
    fn original_claim_selection_consumes_one_use_without_overwrite() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!(
            "cec-s05-claim-use-{}-{}",
            std::process::id(),
            monotonic_ns().unwrap()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let marker = path.join("used");
        consume_marker(&marker, b"first").unwrap();
        assert!(consume_marker(&marker, b"second").is_err());
        assert_eq!(std::fs::read(&marker).unwrap(), b"first");
        let empty = path.join("empty-stderr");
        consume_marker(&empty, b"").unwrap();
        let pin = PinnedFile {
            path: empty,
            sha256_hex: digest(b""),
        };
        assert!(pin.private_bytes(0).unwrap().is_empty());
        std::fs::remove_dir_all(&path).unwrap();
    }
    #[test]
    fn original_fund_scope_codec_and_command_allowlist_are_exact() {
        let operation = crate::swap_owner::Command::Fund {
            command_id: FUND_COMMAND.into(),
            approval_id_hex: FUND_APPROVAL.into(),
            claimant_root_hex: FUND_CLAIMANT.into(),
            fee: 1,
        };
        let request = RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::Swap { operation },
        };
        let bytes = serde_json::to_vec(&request).unwrap();
        let record = serde_json::json!({"schema":"cec-wallet-runtime-client-request-v1","local_request_id":FUND_COMMAND,"socket_path_sha256_hex":"11".repeat(32),"request_sha256_hex":digest(&bytes),"request":request});
        let raw = serde_json::to_vec(&record).unwrap();
        let original: OriginalRequest<'_> = serde_json::from_slice(&raw).unwrap();
        let typed = crate::runtime_ipc::decode_request(original.request.get().as_bytes()).unwrap();
        assert!(Scope::S06Fund.exact_original(&typed.command));
        assert!(!Scope::S05Claim.exact_original(&typed.command));
        assert_eq!(
            original.request_sha256_hex,
            digest(&serde_json::to_vec(&typed).unwrap())
        );
        assert!(!Scope::S06Fund.allows(&typed.command)); // original Fund cannot be redelivered.
        assert!(Scope::S06Fund.allows(&TypedRuntimeCommand::Status));
        assert!(Scope::S06Fund.allows(&TypedRuntimeCommand::CommandStatus {
            command_id: FUND_COMMAND.into()
        }));
        assert!(Scope::S06Fund.allows(&TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Continue {
                command_id: FUND_COMMAND.into()
            }
        }));
        for command in [
            TypedRuntimeCommand::Pause,
            TypedRuntimeCommand::Resume,
            TypedRuntimeCommand::CommandStatus {
                command_id: COMMAND.into(),
            },
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Continue {
                    command_id: COMMAND.into(),
                },
            },
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Refund {
                    command_id: FUND_COMMAND.into(),
                    trade_id_hex: FUND_TRADE.into(),
                    fee: 1,
                },
            },
        ] {
            assert!(!Scope::S06Fund.allows(&command));
        }
        for (command, approval, claimant, fee) in [
            (COMMAND, FUND_APPROVAL, FUND_CLAIMANT, 1),
            (FUND_COMMAND, TRADE, FUND_CLAIMANT, 1),
            (FUND_COMMAND, FUND_APPROVAL, TRADE, 1),
            (FUND_COMMAND, FUND_APPROVAL, FUND_CLAIMANT, 2),
        ] {
            assert!(!Scope::S06Fund.exact_original(&TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Fund {
                    command_id: command.into(),
                    approval_id_hex: approval.into(),
                    claimant_root_hex: claimant.into(),
                    fee
                }
            }));
        }
    }
    #[test]
    fn original_fund_admission_refuses_s05_owner_root_pin_and_dual_selection() {
        let scope = Scope::S06Fund;
        let root = scope.root();
        let owner = root.join(scope.owner());
        let wallet = owner.join("wallet");
        let keyring = owner.join("keyring");
        let path = owner.join(scope.pin_name());
        assert_eq!(
            exact_admission(scope, root, &wallet, &keyring, &path, true).is_ok(),
            cfg!(feature = "pndr-local-network-candidate")
        );
        assert!(
            exact_admission(
                scope,
                Scope::S05Claim.root(),
                &wallet,
                &keyring,
                &path,
                true
            )
            .is_err()
        );
        assert!(
            exact_admission(scope, root, &root.join("w/q/wallet"), &keyring, &path, true).is_err()
        );
        assert!(
            exact_admission(scope, root, &wallet, &root.join("w/q/keyring"), &path, true).is_err()
        );
        assert!(
            exact_admission(
                scope,
                root,
                &wallet,
                &keyring,
                &owner.join("swap-claim-continuation.json"),
                true
            )
            .is_err()
        );
        assert!(exact_admission(scope, root, &wallet, &keyring, &path, false).is_err());
        let pin = PinnedFile {
            path,
            sha256_hex: "11".repeat(32),
        };
        assert!(selected_pin(Some(&pin), Some(&pin)).is_err());
        assert!(selected_pin(None, None).unwrap().is_none());
        assert_eq!(
            selected_pin(None, Some(&pin)).unwrap().unwrap().0,
            Scope::S06Fund
        );
        assert_ne!(Scope::S05Claim.marker(), Scope::S06Fund.marker());
    }
    #[test]
    #[ignore = "explicit S06 retained config-only check; no wallet, services, jobs or marker consumption"]
    fn retained_original_fund_config_loads_without_wallet_or_consumption() {
        let path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S06_FUND_CONFIG_TEST")
                .expect("explicit exact private continuation config"),
        );
        let root = Scope::S06Fund.root();
        assert_eq!(
            path,
            root.join("s06-native-fund-continuation-preflight-config.json")
        );
        let marker = root.join("w/r/swap-fund-continuation.used");
        let absent = || matches!(std::fs::symlink_metadata(&marker),Err(e) if e.kind()==std::io::ErrorKind::NotFound);
        assert!(absent());
        let raw = crate::secret_store::read_private(&path, 262144).expect("private config");
        let config: OwnerRuntimeConfig =
            serde_json::from_slice(&raw).expect("actual owner config codec");
        assert!(config.swap_claim_continuation.is_none());
        assert!(config.swap_fund_continuation.is_some());
        let selected = OriginalContinuation::load(&config)
            .expect("exact evidence and config")
            .expect("explicit S06 selection");
        assert_eq!(selected.scope, Scope::S06Fund);
        assert_eq!(
            selected.selected.parent_deadline_monotonic_ns,
            FUND_PHASE_DEADLINE
        );
        assert!(selected.deadline() > Instant::now());
        assert!(!selected.used);
        assert!(absent());
    }
}
