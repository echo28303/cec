//! Original Joint actors for the injected local public qualification. Configs,
//! migration and selected private heads are settled before original admission;
//! every later prefix is downloaded and replayed by those same actors.
#![cfg(all(test, feature = "local-fault-tests"))]
use super::{
    Result, public_composed,
    public_composed_native::{NativeHandle, NativeRolePaths, OwnedNativeHttp},
};
use cec_swap_core::{
    Secret,
    public_store::SharedRoleBudget,
    terms::{Role, SignedAgreement},
};
use cec_wallet::{
    runtime_daemon::{RuntimeEnvironment, RuntimeHandle, RuntimeOpenOptions},
    runtime_ipc::{self, ResponseCode, ResponseStatus, RuntimeResponse, TypedRuntimeCommand},
    swap_actor_client::{ActorCecWallet, ActorPublicAuthority, QualificationNativeClock},
};
use std::{
    cell::RefCell,
    fs,
    io::Write,
    os::unix::fs::{FileTypeExt, OpenOptionsExt},
    path::PathBuf,
    time::{Duration, Instant},
};

thread_local! { static SELECTED_CLOCK: RefCell<Option<QualificationNativeClock>> = const { RefCell::new(None) }; }
/// Adapter observation sample of the SAME raw timeline and five-second upper
/// uncertainty as the native backend. Policy's additional five-second allowance
/// remains unchanged; signed native checkpoint times are never rewritten.
pub(super) fn clock() -> u64 {
    SELECTED_CLOCK.with(|clock| {
        clock
            .borrow()
            .as_ref()
            .and_then(|clock| clock.common_upper(5).ok())
            .unwrap_or(0)
    })
}
fn durable_setup_config(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("JOINT_CONFIG_PARENT_REQUIRED")?;
    let temporary = parent.join(format!(
        ".joint-config-{}",
        hex::encode(Secret::generate()?.hashlock())
    ));
    let mut measurement =
        cec_swap_core::store::retention_measurement::PathMutation::begin(&[&temporary, path])?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    measurement.checkpoint()?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        measurement.checkpoint()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        measurement.checkpoint()?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        measurement.checkpoint()?;
    }
    result
}

struct OriginalJoint {
    role: Role,
    paths: NativeRolePaths,
    socket: PathBuf,
    admitted_config: Vec<u8>,
    runtime: Option<RuntimeHandle>,
    authority: Option<ActorPublicAuthority>,
}
pub(super) struct JointControlError {
    stage: &'static str,
    role: Role,
    status: Option<ResponseStatus>,
    code: Option<ResponseCode>,
    frontier: Option<(u64, u64, bool)>,
}
impl std::fmt::Debug for JointControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}
impl std::fmt::Display for JointControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = serde_json::to_string(&self.status).map_err(|_| std::fmt::Error)?;
        let code = serde_json::to_string(&self.code).map_err(|_| std::fmt::Error)?;
        write!(
            f,
            "{} role={:?} status={} code={} frontier={:?}",
            self.stage, self.role, status, code, self.frontier
        )
    }
}
impl std::error::Error for JointControlError {}
fn control_error(
    stage: &'static str,
    role: Role,
    response: Option<&RuntimeResponse>,
) -> Box<dyn std::error::Error> {
    Box::new(JointControlError {
        stage,
        role,
        status: response.map(|r| r.status),
        code: response.and_then(|r| r.error_code),
        frontier: response.and_then(|r| {
            r.payload
                .as_ref()
                .map(|p| (p.verified_height, p.private_scan_height, p.paused))
        }),
    })
}
impl Drop for OriginalJoint {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            let _ = runtime.shutdown();
        }
    }
}
pub(super) struct JointRoles {
    originals: Vec<OriginalJoint>,
    clock: QualificationNativeClock,
    service: OwnedNativeHttp,
    ipc_directory: PathBuf,
    control_busy_retries: RefCell<[[u64; 2]; 2]>,
}
/// Fixed, actor-authored telemetry only; no private request or payload bytes.
#[derive(Debug)]
pub(super) struct JointFinancialRefusal {
    stage: String,
    class: String,
}
impl std::fmt::Display for JointFinancialRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "JOINT_FINANCIAL_POLICY_REFUSED: {}: {}",
            self.stage, self.class
        )
    }
}
impl std::error::Error for JointFinancialRefusal {}
impl JointRoles {
    /// Caller has released BOTH legacy wallets after producing the genuine
    /// branches. This function never creates, resets or replaces role history.
    pub(super) fn start(chain: &NativeHandle, raw_seconds: u64) -> Result<Self> {
        let service = OwnedNativeHttp::start(chain)?;
        let clock = QualificationNativeClock::new(raw_seconds, service.address())?;
        let ipc_directory = std::env::temp_dir().join(format!(
            "cec-joint-{}-{}",
            std::process::id(),
            &hex::encode(Secret::generate()?.hashlock())[..16]
        ));
        public_composed::private_directory(&ipc_directory)?;
        let mut owner = Self {
            originals: Vec::new(),
            clock,
            service,
            ipc_directory,
            control_busy_retries: RefCell::new([[0; 2]; 2]),
        };
        let height = chain.borrow().visible_height;
        for (index, role) in [Role::CecContributor, Role::ExternalContributor]
            .into_iter()
            .enumerate()
        {
            let paths = chain.borrow().role(role).clone();
            let mut config: serde_json::Value = serde_json::from_slice(&fs::read(&paths.config)?)?;
            config["api_address"] = serde_json::json!(owner.service.address().to_string());
            durable_setup_config(&paths.config, &serde_json::to_vec(&config)?)?;
            let admitted_config = fs::read(&paths.config)?;
            let socket = owner.ipc_directory.join(format!("{index}.sock"));
            let runtime = RuntimeEnvironment::load(&paths.config)?.start(
                &paths.config,
                &socket,
                RuntimeOpenOptions {
                    migrate_legacy: true,
                    offline_height: Some(height),
                },
            )?;
            owner.originals.push(OriginalJoint {
                role: if index == 0 {
                    Role::CecContributor
                } else {
                    Role::ExternalContributor
                },
                paths,
                socket,
                admitted_config,
                runtime: Some(runtime),
                authority: None,
            });
            let original = owner.originals.last().ok_or("JOINT_ORIGINAL_REQUIRED")?;
            let pause = runtime_ipc::call(&original.socket, TypedRuntimeCommand::Pause)?;
            if pause.status != ResponseStatus::Accepted {
                return Err("JOINT_STARTUP_PAUSE_REFUSED".into());
            }
            if !Self::check_status(original, height, true)? {
                return Err("JOINT_STARTUP_NOT_SETTLED".into());
            }
        }
        SELECTED_CLOCK.with(|selected| *selected.borrow_mut() = Some(owner.clock.clone()));
        Ok(owner)
    }
    pub(super) fn attach_role(
        &mut self,
        quote: &SignedAgreement,
        role: Role,
        lock: &[u8],
        salt: &Secret,
        budget: SharedRoleBudget,
    ) -> Result<ActorCecWallet> {
        let original = &mut self.originals[if role == Role::CecContributor { 0 } else { 1 }];
        if original.authority.is_some() {
            return Err("JOINT_ROLE_ALREADY_ATTACHED".into());
        }
        if fs::read(&original.paths.config)? != original.admitted_config {
            return Err("JOINT_ORIGINAL_CONFIG_CHANGED".into());
        }
        let authority = ActorPublicAuthority::register_with_qualification_clock(
            original.paths.storage(),
            quote.terms.clone(),
            role,
            budget,
            self.clock.clone(),
        )?;
        let actor = ActorCecWallet::new(
            original.socket.clone(),
            quote.clone(),
            lock.to_vec(),
            Secret::from_bytes(*salt.as_bytes()),
            role,
        )?
        .with_public_authority(authority.clone())?;
        original.authority = Some(authority);
        Ok(actor)
    }
    pub(super) fn advance_to(&self, raw_seconds: u64) -> Result<()> {
        self.clock.advance_to(raw_seconds)?;
        Ok(())
    }
    /// Atomic service counter only; this accessor dispatches no IPC or work.
    pub(super) fn financial_requests(&self) -> u64 {
        self.service.financial_requests()
    }
    pub(super) fn first_refusals(&self, role: Role) -> Result<Vec<(String, String, u64)>> {
        let original = &self.originals[if role == Role::CecContributor { 0 } else { 1 }];
        Ok(original
            .authority
            .as_ref()
            .ok_or("JOINT_ROLE_NOT_ATTACHED")?
            .qualification_first_refusals())
    }
    /// Same original map entry and guard; no new loan, census or IPC dispatch.
    pub(super) fn check_retained_native_loan(
        &self,
        role: Role,
        kind: u8,
        key: cec_swap_core::Hash,
    ) -> Result<serde_json::Value> {
        let original = &self.originals[if role == Role::CecContributor { 0 } else { 1 }];
        let authority = original
            .authority
            .as_ref()
            .ok_or("JOINT_ROLE_NOT_ATTACHED")?;
        let (agreement, class, retained_entries, check) =
            authority.qualification_check_retained_native_loan(kind, key)?;
        Ok(serde_json::json!({
            "kind":kind,"key_digest":hex::encode(key),"agreement_digest":hex::encode(agreement),
            "write_class":class,"retained_entries":retained_entries,
            "check_result":check.err().map(|error|error.to_string()),
            "current_common_upper":self.clock.common_upper(5)?,
            "current_engine_safety":self.clock.engine_safety_now(5)?,
            "absolute_expiry":"UNKNOWN_NOT_EXPOSED","original_issued_age":"UNKNOWN_NOT_EXPOSED",
            "scope":"existing original native loan check; no mint, renewal, census or HTTP"
        }))
    }
    /// Replay the same prepared authorization through the real actor command
    /// gate. The original entry must exist; no authority is installed here.
    pub(super) fn replay_authorize_funding(
        &self,
        role: Role,
        quote: &SignedAgreement,
        lock: &[u8],
        salt: &Secret,
        effect: &cec_swap_core::adapter::PreparedEffect,
        intent: cec_swap_core::Hash,
        funding_valid_until: u64,
    ) -> Result<serde_json::Value> {
        let original = &self.originals[if role == Role::CecContributor { 0 } else { 1 }];
        let authority = original
            .authority
            .as_ref()
            .ok_or("JOINT_ROLE_NOT_ATTACHED")?;
        let digest = quote.verify()?;
        let (retained_agreement, _, _, _) =
            authority.qualification_check_retained_native_loan(1, effect.payload_digest)?;
        if retained_agreement != digest
            || effect.agreement_digest != digest
            || effect.action != cec_swap_core::adapter::Action::FundCec
            || role != Role::CecContributor
        {
            return Err("JOINT_ORIGINAL_PREPARED_BINDING_REQUIRED".into());
        }
        let response = runtime_ipc::call(
            &original.socket,
            TypedRuntimeCommand::SwapNative {
                operation: runtime_ipc::SwapNativeCommand::AuthorizeFunding {
                    context: runtime_ipc::NativeSwapContext {
                        agreement: quote.terms.clone(),
                        quote: quote.clone(),
                        role,
                        lock_b64: cec_api::encode(lock),
                        salt_b64: cec_api::encode(salt.as_bytes()),
                    },
                    effect: effect.clone(),
                    intent,
                    funding_valid_until,
                },
            },
        )?;
        Ok(serde_json::json!({
            "status":response.status,"error_code":response.error_code,
            "native_response_present":response.swap_native.is_some(),
            "actor_diagnostics":authority.qualification_diagnostics(),
            "actual_native_financial_http_requests":self.financial_requests(),
            "scope":"real IPC replay of original prepared effect; no authority installation"
        }))
    }
    pub(super) fn upper_now(&self) -> Result<u64> {
        Ok(self.clock.common_upper(5)?)
    }
    pub(super) fn socket(&self, role: Role) -> &std::path::Path {
        &self.originals[if role == Role::CecContributor { 0 } else { 1 }].socket
    }
    pub(super) fn set_paused(&self, role: Role, paused: bool) -> Result<()> {
        self.set_paused_until(role, paused, Instant::now() + Duration::from_secs(180))
    }
    fn set_paused_until(&self, role: Role, paused: bool, deadline: Instant) -> Result<()> {
        let stage = if paused {
            "JOINT_ORIGINAL_PAUSE"
        } else {
            "JOINT_ORIGINAL_RESUME"
        };
        loop {
            if Instant::now() >= deadline {
                return Err(control_error("JOINT_ORIGINAL_CONTROL_DEADLINE", role, None));
            }
            let response = runtime_ipc::call(
                self.socket(role),
                if paused {
                    TypedRuntimeCommand::Pause
                } else {
                    TypedRuntimeCommand::Resume
                },
            )
            .map_err(|_| control_error(stage, role, None))?;
            if Instant::now() >= deadline {
                return Err(control_error(
                    "JOINT_ORIGINAL_CONTROL_DEADLINE",
                    role,
                    Some(&response),
                ));
            }
            if response.status == ResponseStatus::Deferred
                && response.error_code == Some(ResponseCode::TransportBusy)
            {
                let mut counts = self.control_busy_retries.borrow_mut();
                let count = &mut counts[if role == Role::CecContributor { 0 } else { 1 }]
                    [usize::from(paused)];
                *count = count.checked_add(1).ok_or(cec_swap_core::Error::Limit)?;
                drop(counts);
                std::thread::sleep(
                    Duration::from_millis(20)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
                continue;
            }
            if !matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Observed
            ) {
                return Err(control_error(stage, role, Some(&response)));
            }
            return Ok(());
        }
    }
    /// Await actual signed node inclusion and both original private scans while
    /// the selected monetary job retains the unchanged qualification clock.
    pub(super) fn await_native_height(
        &self,
        chain: &NativeHandle,
        target: u64,
        role: Role,
        before_dispatch: &[(String, String, u64)],
    ) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            // Retain the earliest real policy refusal from this dispatch. Do
            // not wait for later expired-loan retries to obscure its cause.
            if let Some((stage, class, _)) = self
                .first_refusals(role)?
                .into_iter()
                .filter(|entry| {
                    entry.1 == cec_swap_core::Error::Limit.to_string()
                        && !before_dispatch.contains(entry)
                })
                .min_by_key(|entry| entry.2)
            {
                return Err(Box::new(JointFinancialRefusal { stage, class }));
            }
            let height = chain.borrow().visible_height;
            if height > target {
                return Err("JOINT_FINANCIAL_FRONTIER_UNEXPECTED".into());
            }
            if height == target {
                break;
            }
            if Instant::now() >= deadline {
                return Err("JOINT_FINANCIAL_INCLUSION_DEADLINE".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // Pause prevents new monetary selections. Sync itself remains genuine
        // bounded work and is available while paused.
        for role in [Role::CecContributor, Role::ExternalContributor] {
            self.set_paused_until(role, true, deadline)?;
        }
        self.sync_until(target, deadline)?;
        Ok(())
    }
    pub(super) fn stop(&mut self) -> Result<()> {
        for original in &mut self.originals {
            if let Some(runtime) = original.runtime.take() {
                runtime.shutdown()?;
            }
        }
        Ok(())
    }
    pub(super) fn require_stopped(&self) -> Result<()> {
        if self
            .originals
            .iter()
            .any(|original| original.runtime.is_some())
        {
            return Err("JOINT_ORIGINAL_WRITERS_STILL_RUNNING".into());
        }
        Ok(())
    }
    /// Caller has dropped both original role consumers after independently
    /// retaining their latest durable heads. Ephemeral loans are discarded,
    /// never reconstructed from an ETH restart or renewed under a new epoch.
    pub(super) fn release_authorities(&mut self) -> Result<()> {
        if self
            .originals
            .iter()
            .any(|original| original.runtime.is_some())
        {
            return Err("JOINT_RESTART_REQUIRES_STOPPED_ORIGINALS".into());
        }
        for original in &mut self.originals {
            original.authority.take();
        }
        Ok(())
    }
    /// A fresh authority after an original-store reopen must not reconstruct
    /// the funding loans from durable effect or ETH signing history.
    pub(super) fn require_no_reconstructed_native_loan(
        &self,
        role: Role,
        intent: cec_swap_core::Hash,
        payload: cec_swap_core::Hash,
    ) -> Result<()> {
        let original = &self.originals[if role == Role::CecContributor { 0 } else { 1 }];
        let authority = original
            .authority
            .as_ref()
            .ok_or("JOINT_ROLE_NOT_ATTACHED")?;
        for (kind, key) in [(0, intent), (1, payload)] {
            match authority.qualification_check_retained_native_loan(kind, key) {
                Err(cec_swap_core::Error::Intent) => (),
                _ => return Err("JOINT_RESTART_NATIVE_LOAN_RECONSTRUCTED".into()),
            }
        }
        Ok(())
    }
    /// Reopen the same protected WalletV2, history, keyring and configuration.
    /// The service and opaque clock are retained from original admission.
    pub(super) fn restart_paused(
        &mut self,
        target: u64,
        protected_heads: [cec_swap_core::Hash; 2],
    ) -> Result<()> {
        if self
            .originals
            .iter()
            .any(|original| original.runtime.is_some() || original.authority.is_some())
        {
            return Err("JOINT_RESTART_REQUIRES_RELEASED_OWNERS".into());
        }
        let original_upper = self.upper_now()?;
        for (original, expected_head) in self.originals.iter_mut().zip(protected_heads) {
            if fs::read(&original.paths.config)? != original.admitted_config {
                return Err("JOINT_ORIGINAL_CONFIG_CHANGED".into());
            }
            if super::digest(&fs::read(original.paths.keyring.join("current-head"))?)
                != expected_head
            {
                return Err("JOINT_RESTART_PROTECTED_HEAD_CHANGED".into());
            }
            original.runtime = Some(RuntimeEnvironment::load(&original.paths.config)?.start(
                &original.paths.config,
                &original.socket,
                RuntimeOpenOptions {
                    migrate_legacy: false,
                    offline_height: None,
                },
            )?);
            let pause = runtime_ipc::call(&original.socket, TypedRuntimeCommand::Pause)?;
            if !matches!(
                pause.status,
                ResponseStatus::Accepted | ResponseStatus::Observed
            ) {
                return Err("JOINT_RESTART_PAUSE_REFUSED".into());
            }
            if !Self::check_status(original, target, true)? {
                return Err("JOINT_RESTART_PROTECTED_READINESS_REQUIRED".into());
            }
        }
        if self.upper_now()? != original_upper {
            return Err("JOINT_RESTART_CLOCK_CHANGED".into());
        }
        Ok(())
    }
    fn check_status(original: &OriginalJoint, target: u64, require_paused: bool) -> Result<bool> {
        let response = runtime_ipc::call(&original.socket, TypedRuntimeCommand::Status)
            .map_err(|_| control_error("JOINT_ORIGINAL_STATUS_IPC", original.role, None))?;
        let status = response.payload.as_ref().ok_or_else(|| {
            control_error(
                "JOINT_ORIGINAL_STATUS_REQUIRED",
                original.role,
                Some(&response),
            )
        })?;
        if status.verified_height > target || status.private_scan_height > target {
            return Err(control_error(
                "JOINT_ORIGINAL_FRONTIER_AHEAD",
                original.role,
                Some(&response),
            ));
        }
        if require_paused && !status.paused {
            return Err(control_error(
                "JOINT_ORIGINAL_NOT_PAUSED",
                original.role,
                Some(&response),
            ));
        }
        Ok(status.verified_height == target && status.private_scan_height == target)
    }
    /// Real bounded Sync, including HTTP, maintained observer/common replay and
    /// original WalletV2 commits. An ACK alone never establishes readiness.
    pub(super) fn sync(&self, target: u64) -> Result<()> {
        self.sync_until(target, Instant::now() + Duration::from_secs(180))
    }
    fn sync_until(&self, target: u64, deadline: Instant) -> Result<()> {
        for original in &self.originals {
            if Instant::now() >= deadline {
                return Err(control_error(
                    "JOINT_ORIGINAL_SYNC_DEADLINE",
                    original.role,
                    None,
                ));
            }
            if fs::read(&original.paths.config)? != original.admitted_config {
                return Err("JOINT_ORIGINAL_CONFIG_CHANGED".into());
            }
            let response = runtime_ipc::call(&original.socket, TypedRuntimeCommand::Sync)
                .map_err(|_| control_error("JOINT_ORIGINAL_SYNC_IPC", original.role, None))?;
            if Instant::now() >= deadline {
                return Err(control_error(
                    "JOINT_ORIGINAL_SYNC_DEADLINE",
                    original.role,
                    Some(&response),
                ));
            }
            if !matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Deferred
            ) {
                return Err(control_error(
                    "JOINT_ORIGINAL_SYNC_REFUSED",
                    original.role,
                    Some(&response),
                ));
            }
            loop {
                if Instant::now() >= deadline {
                    return Err(control_error(
                        "JOINT_ORIGINAL_SYNC_DEADLINE",
                        original.role,
                        None,
                    ));
                }
                if Self::check_status(original, target, true)? {
                    if Instant::now() >= deadline {
                        return Err(control_error(
                            "JOINT_ORIGINAL_SYNC_DEADLINE",
                            original.role,
                            None,
                        ));
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        Ok(())
    }
    pub(super) fn measurement(&self) -> Result<serde_json::Value> {
        let statuses = self.originals.iter().map(|original| {
            let response = runtime_ipc::call(&original.socket, TypedRuntimeCommand::Status)?;
            let status = response.payload.ok_or("JOINT_ORIGINAL_STATUS_REQUIRED")?;
            Ok(serde_json::json!({"verified_height":status.verified_height,"private_scan_height":status.private_scan_height,"generation":status.generation,"paused":status.paused,"actor_diagnostics":original.authority.as_ref().map(|authority| authority.qualification_diagnostics()).unwrap_or_default(),"actor_first_refusals":original.authority.as_ref().map(|authority| authority.qualification_first_refusals()).unwrap_or_default()}))
        }).collect::<Result<Vec<_>>>()?;
        let mut ipc_sockets = 0u64;
        let mut ipc_regular_files = 0u64;
        for entry in fs::read_dir(&self.ipc_directory)? {
            let kind = entry?.file_type()?;
            if kind.is_socket() {
                ipc_sockets += 1;
            } else if kind.is_file() {
                ipc_regular_files += 1;
            } else {
                return Err("JOINT_IPC_UNEXPECTED_INODE".into());
            }
        }
        Ok(
            serde_json::json!({"ephemeral_ipc_census":{"directories":1,"sockets":ipc_sockets,"regular_files":ipc_regular_files,"scope":"owned temporary Unix IPC directory outside retained regular role-file census; sockets reported separately, no global path exclusion"},"original_joint_roles":statuses,"owned_http_requests":self.service.requests(),"actual_native_financial_http_requests":self.service.financial_requests(),"control_transport_busy_retries":{"role_a_resume":self.control_busy_retries.borrow()[0][0],"role_a_pause":self.control_busy_retries.borrow()[0][1],"role_b_resume":self.control_busy_retries.borrow()[1][0],"role_b_pause":self.control_busy_retries.borrow()[1][1],"policy":"only exact Deferred/TransportBusy; original native inclusion absolute deadline also covers both Pause and Sync readiness; no unknown-response or financial retry"},"common_upper":clock(),"scope":"genuine original Joint actors and IPC with explicitly injected monotonic raw timeline; real Instant expiry/deadlines; no real-wall48h claim"}),
        )
    }
}
impl Drop for JointRoles {
    fn drop(&mut self) {
        self.originals.clear();
        SELECTED_CLOCK.with(|selected| *selected.borrow_mut() = None);
        let _ = fs::remove_dir(&self.ipc_directory);
    }
}
