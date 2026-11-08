//! One owner-selected S05 original protected Claim release. Ordinary Continue
//! keeps refusing protected unresolved swaps. This has no proof/replacement path.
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
}
pub(crate) struct ClaimContinuation {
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
impl Selection {
    fn evidence(&self) -> Result<()> {
        let root = Path::new(cec_core::pndr_swaps_s05_binding::RUN_ROOT);
        let owner = root.join("w/q");
        require(
            self.schema == SCHEMA
                && self.root == root
                && self.command_id == COMMAND
                && self.native_command_hex == NATIVE
                && self.trade_id_hex == TRADE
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
                owner.join("client").join(format!("{COMMAND}.request.json")),
            ),
            (
                &self.original_receipt,
                owner.join("client").join(format!("{COMMAND}.receipt.json")),
            ),
            (
                &self.financial_capture,
                root.join("results/native-claim-original-query-financial.json"),
            ),
            (
                &self.query_result,
                root.join("results/native-claim-original-query.json"),
            ),
            // Attempt zero stopped at IPC bind and produced no actor report.
            // Bind only this selected successful retry; never relabel failure.
            (
                &self.query_actor,
                root.join("s05-native-claim-original-query-attempt-1-actor.json"),
            ),
            (
                &self.failed_process,
                root.join("captures/s05-command-native-claim/process.json"),
            ),
            (
                &self.failed_wait,
                root.join("captures/s05-command-native-claim/wait.json"),
            ),
            (
                &self.failed_ready_parent,
                root.join("captures/s05-command-native-claim/native-ready-parent.json"),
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
                && request.local_request_id == COMMAND
                && typed.schema == crate::runtime_ipc::SCHEMA
                && exact_original(&typed.command),
        )?;
        let request_hash = digest(&serde_json::to_vec(&typed).map_err(|_| WalletError::Artifact)?);
        require(request.request_sha256_hex == request_hash)?;
        let receipt = json(&self.original_receipt)?;
        require(
            receipt["schema"] == "cec-wallet-runtime-client-receipt-v1"
                && receipt["local_request_id"] == COMMAND
                && receipt["request_sha256_hex"] == request_hash
                && receipt["phase"] == "reply_observed"
                && receipt["response"]["status"] == "accepted"
                && receipt["response"]["command_id"] == COMMAND,
        )?;
        let query = json(&self.query_result)?;
        require(
            query["schema"] == "cec-swaps-s05-original-claim-query-v1"
                && query["local_request_id"] == COMMAND
                && query["request_sha256"] == request_hash
                && query["response"]["status"] == "observed"
                && query["response"]["command_id"] == COMMAND
                && query["response"]["contact_payment"]["operation"]["transaction_id_hex"]
                    == self.transaction_id_hex
                && query["response"]["contact_payment"]["operation"]["financial"]
                    == "outcome_uncertain",
        )?;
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
            financial["command_id"] == COMMAND
                && financial["native_command"] == NATIVE
                && financial["trade_id"] == TRADE
                && financial["branch"] == 2
                && financial["fee"] == 1
                && financial["transaction"] == self.transaction_id_hex
                && financial["candidate_sha256"] == self.candidate_sha256_hex
                && financial["proof_sha256"] == self.proof_sha256_hex
                && frames == self.frames
                && financial["proof_dispatched"] == true
                && financial["possibly_exposed"] == true,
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
            process["capture"] == "s05-command-native-claim"
                && process["boot_id"] == boot.trim()
                && parent["schema"] == "cec-nam-native-ready-parent-v1"
                && parent["capture"] == "s05-command-native-claim"
                && parent["boot_id"] == boot.trim()
                && parent["deadline_monotonic_ns"] == self.parent_deadline_monotonic_ns,
        )?;
        let failed_readiness = self
            .failed_readiness
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        require(
            failed_readiness
                .windows(b"P5_PRIVATE_SCOPE".len())
                .any(|w| w == b"P5_PRIVATE_SCOPE"),
        )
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
) -> Result<()> {
    require(has_outbox && proof_dispatched && initially_protected)
}
fn exact_original(command: &TypedRuntimeCommand) -> bool {
    matches!(command, TypedRuntimeCommand::Swap {operation: crate::swap_owner::Command::ProtectiveClaim {command_id,trade_id_hex,fee:1}} if command_id == COMMAND && trade_id_hex == TRADE)
}
impl ClaimContinuation {
    pub(crate) fn load(config: &OwnerRuntimeConfig) -> Result<Option<Self>> {
        let Some(pin) = &config.swap_claim_continuation else {
            return Ok(None);
        };
        let root = Path::new(cec_core::pndr_swaps_s05_binding::RUN_ROOT);
        require(
            cfg!(feature = "pndr-local-network-candidate")
                && config.owner_root == root
                && config.wallet_directory == root.join("w/q/wallet")
                && config.keyring_directory == root.join("w/q/keyring")
                && local_release(&config.release)
                && pin.path == root.join("w/q/swap-claim-continuation.json"),
        )?;
        let selected: Selection = serde_json::from_slice(
            &pin.private_bytes(32768)
                .map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        selected.evidence()?;
        let sampled_instant = Instant::now();
        let deadline = original_deadline(
            selected.parent_deadline_monotonic_ns,
            monotonic_ns()?,
            sampled_instant,
        )?;
        Ok(Some(Self {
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
        match command {
            TypedRuntimeCommand::Status
            | TypedRuntimeCommand::Stop
            | TypedRuntimeCommand::Pause => true,
            TypedRuntimeCommand::CommandStatus { command_id } => command_id == COMMAND,
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Continue { command_id },
            } => command_id == COMMAND,
            _ => false,
        }
    }
    pub(crate) fn consume(
        &mut self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
    ) -> Result<()> {
        require(
            !self.used
                && Instant::now() < self.deadline
                && monotonic_ns()? < self.selected.parent_deadline_monotonic_ns,
        )?;
        self.selected.evidence()?;
        // Re-read the immutable selection before consuming its one use.
        self.pin
            .private_bytes(32768)
            .map_err(|_| WalletError::Artifact)?;
        let actual = crate::swap_owner::native_context(view)?;
        require(
            view.network_descriptor().swaps_s05_local()
                && actual == self.selected.native_context
                && wallet.nam_owner()?.bytes() == full_id(&self.selected.owner_hex)?
                && hex::encode(operation.command) == COMMAND
                && hex::encode(operation.native_command) == NATIVE,
        )?;
        let approval = operation.swap().ok_or(WalletError::Request)?;
        require(approval.branch == 2 && approval.fee == 1 && hex::encode(approval.trade) == TRADE)?;
        let trade = wallet.store.swap_trade(&approval.trade)?;
        let (approved, _) = trade.restore(&actual, wallet.nam_owner()?.bytes())?;
        require(
            trade.role == Role::ExternalContributor
                && approved.intent().claim_owner.bytes() == trade.owner,
        )?;
        require_retained_stage(
            wallet
                .store
                .pndr_outbox(&operation.native_command)?
                .is_some(),
            wallet.pndr_owner_proof_dispatched(operation.native_command)?,
            wallet
                .store
                .pndr_workflow_initial_protection(&operation.native_command)?,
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
        let marker = self.selected.root.join("w/q/swap-claim-continuation.used");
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
        let selected = ClaimContinuation::load(&config)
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
        assert!(require_retained_stage(true, true, true).is_ok());
        assert!(require_retained_stage(false, true, true).is_err());
        assert!(require_retained_stage(true, true, false).is_err());
        assert!(require_retained_stage(true, false, true).is_err());
        assert!(require_retained_stage(false, false, false).is_err());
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
        std::fs::remove_dir_all(&path).unwrap();
    }
}
