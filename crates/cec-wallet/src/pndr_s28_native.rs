//! Bounded current-owner adapter. The supervisor supplies only source pins,
//! fresh setup, actual signed history and private fixture expectations. Neither
//! this adapter nor its supervisor manufactures financial verifier evidence.
use crate::{
    pndr_api::{self as api, Command, Response},
    pndr_envelope::{DeliveryGrant, PinnedWorker},
    pndr_owner_runtime::{OwnerRuntimeConfig, OwnerRuntimeHandle, PinnedFile, ServiceSettings},
    pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices},
    pndr_s17_fixture::{
        Check, Fixture, Receiver, need, new_dir, private_dir, read_private, write_private_new,
    },
    pndr_s18_local_network::{Adapter, public_inspection},
    pndr_send_protection as protection,
    runtime_client::RuntimeClient,
    runtime_ipc::ResponseStatus,
    wallet_store::{
        CurrentState, WalletStore,
        pndr_recovery::{self, PinnedArchiveWorker},
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context as JointContext, OpenedJointHead},
};
use cec_crypto::{
    FullViewingKey, Scope, SpendingKey,
    pndr_contacts::ContactIssuer,
    pndr_nd1::{Context, Purpose},
};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-03";
fn check<T>(result: Result<T, impl Sized>, class: &'static str) -> Check<T> {
    result.map_err(|_| class)
}
fn save(path: &Path, value: &impl serde::Serialize) -> Check {
    let raw = Zeroizing::new(check(serde_json::to_vec(value), "S28_PRIVATE_ENCODING")?);
    write_private_new(path, &raw)
}
fn publish_handoff(path: &Path, value: &impl serde::Serialize) -> Check {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let parent = path.parent().ok_or("S28_HANDOFF_PARENT")?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("S28_HANDOFF_NAME")?;
    let pending = parent.join(format!("{name}.pending"));
    save(&pending, value)?;
    let from = check(
        CString::new(pending.as_os_str().as_bytes()),
        "S28_HANDOFF_PATH",
    )?;
    let to = check(
        CString::new(path.as_os_str().as_bytes()),
        "S28_HANDOFF_PATH",
    )?;
    need(
        unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } == 0,
        "S28_HANDOFF_ATOMIC_PUBLICATION",
    )?;
    check(
        std::fs::File::open(parent).and_then(|file| file.sync_all()),
        "S28_HANDOFF_DIRECTORY_SYNC",
    )
}

/// Fresh checks only; this never records initial protection, provenance or
/// escape. The normal retained backend repeats these release guards.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RetainedAdmissionStage {
    FreshFullWorkflow,
    SignedPendingAlreadyProtected,
}
impl RetainedAdmissionStage {
    fn label(self) -> &'static str {
        match self {
            Self::FreshFullWorkflow => "FRESH_FULL_WORKFLOW",
            Self::SignedPendingAlreadyProtected => "SIGNED_PENDING_ALREADY_PROTECTED",
        }
    }
}
fn retained_admission_stage(value: Option<&str>) -> Check<RetainedAdmissionStage> {
    match value {
        None | Some("FRESH_FULL_WORKFLOW") => Ok(RetainedAdmissionStage::FreshFullWorkflow),
        Some("SIGNED_PENDING_ALREADY_PROTECTED") => {
            Ok(RetainedAdmissionStage::SignedPendingAlreadyProtected)
        }
        _ => Err("S28_RETAINED_ADMISSION_STAGE"),
    }
}
fn retained_admission_from_environment() -> Check<RetainedAdmissionStage> {
    match std::env::var("CEC_PNDR_S28_RETAINED_ADMISSION_STAGE") {
        Ok(value) => retained_admission_stage(Some(&value)),
        Err(std::env::VarError::NotPresent) => retained_admission_stage(None),
        Err(_) => Err("S28_RETAINED_ADMISSION_STAGE"),
    }
}
fn retained_preconfirm_protection(
    services: &PndrOwnerServices,
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    before_run: impl FnOnce(&crate::pndr_owner_services::WorkflowCapacityPreflight, bool) -> Check,
) -> Check<crate::pndr_owner_services::WorkflowCapacityPreflight> {
    let admission = check(
        (match retained_admission_from_environment()? {
            RetainedAdmissionStage::FreshFullWorkflow => services.preflight_full_workflow(
                wallet,
                operation.native_command,
                services.send_publication_bound(),
            ),
            RetainedAdmissionStage::SignedPendingAlreadyProtected => {
                services.preflight_retained_pending_protected(wallet, view, operation)
            }
        })
        .inspect_err(|error| {
            // WalletError is a closed unit enum. Never log request/capability
            // bytes or arbitrary transport diagnostics here.
            eprintln!("S28_SIGNED_PRECALL stage=FUNDING_CAPACITY class={error}");
        }),
        "S28_SIGNED_PRECALL_FUNDING_CAPACITY",
    )?;
    need(
        admission.service_credit_authorization_verified
            && admission
                .service_prepaid
                .iter()
                .zip(admission.service_charge_upper)
                .all(|(prepaid, charge)| *prepaid > 0 && charge <= *prepaid),
        "S28_SIGNED_PRECALL_FUNDING_BINDING",
    )?;
    retained_current_protection(services, wallet, view, operation, |initial| {
        before_run(&admission, initial)
    })?;
    Ok(admission)
}

/// Current writer/publication, exact retained candidate exposure/lock state,
/// actual funded upload and fresh provider challenge. This is NOT a prospective
/// whole-workflow capacity admission. The normal retained backend repeats all
/// release guards after this detached result is checked against its snapshot.
fn retained_current_protection(
    services: &PndrOwnerServices,
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    before_run: impl FnOnce(bool) -> Check,
) -> Check {
    let _authority = check(
        services.operation_authority(wallet, view),
        "S28_SIGNED_PRECALL_CURRENT_AUTHORITY",
    )?;
    let selected = view.selection_hash();
    let (_, protection, initial) = check(
        services.prepare_retained_protection(wallet, view, operation),
        "S28_SIGNED_PRECALL_RETAINED_STAGE",
    )?;
    before_run(initial)?;
    let protected = check(protection.run(), "S28_SIGNED_PRECALL_CURRENT_PROTECTION")?;
    check(
        services.check_protection_result(wallet, &protected),
        "S28_SIGNED_PRECALL_PROTECTION_BINDING",
    )?;
    check(
        wallet.store.check_joint_selection(selected),
        "S28_SIGNED_PRECALL_SELECTION_UNCHANGED",
    )?;
    Ok(())
}
fn pin(path: &Path, maximum: usize) -> Check<PinnedFile> {
    Ok(PinnedFile {
        path: path.to_owned(),
        sha256_hex: hex::encode(Sha256::digest(read_private(path, maximum)?.as_slice())),
    })
}
fn hash(value: &str) -> Check<[u8; 32]> {
    check(check(hex::decode(value), "S28_HEX")?.try_into(), "S28_HEX")
}
fn native_handoff_binding(signal: &Value, ready_sha256: &str, material: &Value) -> Check {
    need(
        signal["schema"] == "cec-pndr-s28-native-handoff-v1"
            && signal["ready_sha256"] == ready_sha256
            && signal["transaction"] == material["transaction"]
            && signal["native_bytes_sha256"] == material["native_bytes_sha256"]
            && signal["release_authority"] == "NONE",
        "S28_SIGNED_NATIVE_HANDOFF_BINDING",
    )
}
fn native_handoff_mode(signal: &Value, ready_sha256: &str, material: &Value) -> Check<bool> {
    native_handoff_binding(signal, ready_sha256, material)?;
    match signal["mode"].as_str() {
        Some("READY") => Ok(true),
        Some("OBSERVE_INCLUSION") => Ok(false),
        _ => Err("S28_SIGNED_NATIVE_HANDOFF_MODE"),
    }
}

fn native_ready_gate_enabled() -> Check<bool> {
    match std::env::var("CEC_PNDR_S28_NATIVE_READY_GATE") {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "1" => Ok(true),
        _ => Err("S28_NATIVE_READY_GATE_ENVIRONMENT"),
    }
}

fn private_preparation_handoff(
    signal: &Value,
    ready_sha256: &str,
    material: &Value,
    deferred_native_start: bool,
) -> Check<bool> {
    if signal["mode"] == "PREPARE_OFFLINE" {
        need(
            deferred_native_start,
            "S28_PRIVATE_PREPARATION_REQUIRES_TCP_GATE",
        )?;
        native_handoff_binding(signal, ready_sha256, material)?;
        need(
            signal["stopped_capture_sha256"]
                .as_str()
                .is_some_and(|v| hash(v).is_ok()),
            "S28_PRIVATE_PREPARATION_REQUIRES_STOPPED_OBSERVATION",
        )?;
        return Ok(true);
    }
    let proceed = native_handoff_mode(signal, ready_sha256, material)?;
    need(
        !deferred_native_start || !proceed,
        "S28_DEFERRED_START_REQUIRES_PRIVATE_PREPARATION",
    )?;
    Ok(proceed)
}

/// A lifecycle wait after the real initial release guard, before any TCP
/// connection. The signal never replaces current financial or write guards.
fn native_transport_ready_hook(
    root: PathBuf,
    label: String,
    deadline: Instant,
) -> Check<crate::pndr_owner_runtime::NativeReadyHook> {
    need(
        root == Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-04"),
        "S28_NATIVE_READY_GATE_ROOT",
    )?;
    let precall_path = root.join(format!("{label}-precall-ready.json"));
    let precall_bytes = read_private(&precall_path, 65536)?;
    let precall: Value = check(
        serde_json::from_slice(&precall_bytes),
        "S28_NATIVE_READY_PRECALL",
    )?;
    let precall_sha256 = hex::encode(Sha256::digest(precall_bytes.as_slice()));
    need(
        precall["label"] == label && precall["confirm_calls"] == 0,
        "S28_NATIVE_READY_PRECALL_BINDING",
    )?;
    Ok(Arc::new(move || {
        let result = (|| -> Check {
            need(Instant::now() < deadline, "S28_NATIVE_READY_PARENT_EXPIRED")?;
            need(
                hex::encode(Sha256::digest(
                    read_private(&precall_path, 65536)?.as_slice(),
                )) == precall_sha256,
                "S28_NATIVE_READY_PRECALL_CHANGED",
            )?;
            let ready_path = root.join(format!("{label}-transport-ready.json"));
            publish_handoff(
                &ready_path,
                &json!({
                "schema":"cec-pndr-s28-transport-ready-v1", "label":label,
                "precall_ready_sha256":precall_sha256,
                "transaction":precall["transaction"],"native_bytes_sha256":precall["native_bytes_sha256"],
                "phase":"AFTER_INITIAL_RELEASE_GUARD_BEFORE_TCP_CONNECT",
                "initial_release_guard_completed":true,"tcp_connect_started":false,
                "release_authority":"NONE"}),
            )?;
            let ready_sha256 =
                hex::encode(Sha256::digest(read_private(&ready_path, 65536)?.as_slice()));
            let signal_path = root.join(format!("{label}-transport-handoff.json"));
            loop {
                need(Instant::now() < deadline, "S28_NATIVE_READY_PARENT_EXPIRED")?;
                match std::fs::symlink_metadata(&signal_path) {
                    Ok(_) => {
                        let signal: Value = check(
                            serde_json::from_slice(&read_private(&signal_path, 65536)?),
                            "S28_NATIVE_READY_SIGNAL",
                        )?;
                        if native_handoff_mode(&signal, &ready_sha256, &precall)? {
                            return Ok(());
                        }
                        save(
                            &root.join(format!("{label}-no-tcp.json")),
                            &json!({
                            "schema":"cec-pndr-s28-native-observe-before-tcp-v1",
                            "transaction":precall["transaction"],"native_bytes_sha256":precall["native_bytes_sha256"],
                            "mode":"OBSERVE_INCLUSION","tcp_connect_started":false,
                            "confirm_calls":1,"release_authority":"NONE"}),
                        )?;
                        return Err("S28_NATIVE_READY_OBSERVED_INCLUSION_NO_TCP");
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        std::thread::sleep(Duration::from_millis(25))
                    }
                    Err(_) => return Err("S28_NATIVE_READY_SIGNAL_FILE"),
                }
            }
        })();
        result.map_err(|stage| {
            eprintln!("S28_NATIVE_READY_GATE stage={stage}");
            cec_api::Code::Unavailable
        })
    }))
}
// PNDR's per-delivery importer proves the exact owned output against the
// selected verified view. It does not advance the Legacy full-private-scan
// cursor exposed by the generic received_spendability API. These predicates
// synchronize this adapter; the reopened-wallet checks below prove eligibility.
fn pndr_target_status(status: &crate::runtime_ipc::StatusPayload, target: u64) -> bool {
    target > 0
        && status.verified_height == target
        && status.requested_target_height == Some(target)
        && !status.seed_only_guard
        && !status.contradiction_guard
}
fn completed_discovery(response: &crate::runtime_ipc::RuntimeResponse) -> bool {
    response.status == ResponseStatus::Observed
        && response.error_code.is_none()
        && response.contact_payment.as_ref().is_some_and(|payload| {
            matches!(payload, Response::Discovery { .. })
                && payload.valid_for(&Command::Discover {
                    limit: api::MAX_ACTIVITY,
                })
        })
}

/// Admission/uncertainty only. Success here permits observing the SAME command;
/// it is never inclusion, a payment proof, or permission to deliver it again.
fn confirmation_observation(
    response: &crate::runtime_ipc::RuntimeResponse,
    command: &str,
) -> Check {
    use crate::runtime_ipc::ResponseCode;
    need(
        response.payload.is_none()
            && response
                .command_id
                .as_deref()
                .is_none_or(|seen| seen == command),
        "S28_CONFIRM_RESPONSE_CONTRADICTION",
    )?;
    match response.status {
        ResponseStatus::Accepted | ResponseStatus::Observed => {
            need(response.error_code.is_none(), "S28_CONFIRM_RESPONSE_ERROR")?;
            need(
                response.contact_payment.as_ref().is_none_or(|payload| {
                    matches!(payload, Response::Operation { operation }
                    if operation.valid() && operation.command_id.as_deref() == Some(command))
                }),
                "S28_CONFIRM_RESPONSE_CONTRADICTION",
            )
        }
        ResponseStatus::Unknown => need(
            response.contact_payment.is_none()
                && matches!(
                    response.error_code,
                    None | Some(ResponseCode::QueryCommand | ResponseCode::TransportFailure)
                ),
            "S28_CONFIRM_RESPONSE_ERROR",
        ),
        ResponseStatus::Deferred => need(
            response.contact_payment.is_none()
                && matches!(
                    response.error_code,
                    None | Some(ResponseCode::TransportBusy)
                ),
            "S28_CONFIRM_RESPONSE_ERROR",
        ),
        ResponseStatus::Refused | ResponseStatus::Stopped => Err("S28_CONFIRM_REPLY"),
    }
}

/// Query uncertainty does not hide an already authenticated retained locator.
/// This validates scheduling only; RPC status still cannot prove inclusion.
fn signed_query_observation(
    response: &crate::runtime_ipc::RuntimeResponse,
    command: &str,
    expected_transaction: &str,
) -> Check {
    confirmation_observation(response, command)?;
    need(
        response.status != ResponseStatus::Accepted
            && response
                .transaction_id_hex
                .as_deref()
                .is_none_or(|tx| tx == expected_transaction),
        "S28_SIGNED_QUERY_CONTRADICTION",
    )?;
    if response.status == ResponseStatus::Observed {
        let Some(Response::Operation { operation }) = &response.contact_payment else {
            return Err("S28_SIGNED_QUERY_CONTRADICTION");
        };
        need(
            operation.transaction_id_hex.as_deref() == Some(expected_transaction),
            "S28_SIGNED_QUERY_TRANSACTION_CHANGED",
        )?;
        need(
            operation.freshness != api::Freshness::Guarded
                && operation.protection != api::ProtectionState::NeedsAttention,
            "S28_SIGNED_RESUME_PROTECTION_REFUSED",
        )?;
    }
    Ok(())
}

fn poll_response(response: &crate::runtime_ipc::RuntimeResponse) -> Check<bool> {
    use crate::runtime_ipc::ResponseCode;
    if response.status != ResponseStatus::Observed {
        need(
            response.payload.is_none() && response.contact_payment.is_none(),
            "S28_OBSERVE_RESPONSE_CONTRADICTION",
        )?;
    }
    match response.status {
        ResponseStatus::Observed | ResponseStatus::Accepted => {
            need(response.error_code.is_none(), "S28_OBSERVE_RESPONSE_ERROR")?;
            Ok(response.status == ResponseStatus::Observed)
        }
        ResponseStatus::Unknown => {
            need(
                matches!(
                    response.error_code,
                    None | Some(ResponseCode::QueryCommand | ResponseCode::TransportFailure)
                ),
                "S28_OBSERVE_RESPONSE_ERROR",
            )?;
            Ok(false)
        }
        ResponseStatus::Deferred => {
            need(
                matches!(
                    response.error_code,
                    None | Some(ResponseCode::TransportBusy)
                ),
                "S28_OBSERVE_RESPONSE_ERROR",
            )?;
            Ok(false)
        }
        ResponseStatus::Refused | ResponseStatus::Stopped => Err("S28_OBSERVE_RESPONSE_REFUSED"),
    }
}
fn discovery_observation(response: &crate::runtime_ipc::RuntimeResponse) -> Check<bool> {
    let observed = poll_response(response)?;
    if observed {
        need(
            completed_discovery(response) && response.payload.is_none(),
            "S28_DISCOVERY_RESPONSE_CONTRADICTION",
        )?;
        Ok(true)
    } else {
        need(
            response.contact_payment.is_none() && response.payload.is_none(),
            "S28_DISCOVERY_RESPONSE_CONTRADICTION",
        )?;
        Ok(false)
    }
}

#[derive(Default)]
struct ObservationDiagnostics {
    calls: u64,
    statuses: [u64; 6],
    client_errors: u64,
    elapsed_ms: u128,
    maximum_ms: u128,
    last: String,
}
impl ObservationDiagnostics {
    fn record(
        &mut self,
        lane: &'static str,
        result: &crate::runtime_client::Result<crate::runtime_ipc::RuntimeResponse>,
        elapsed: Duration,
    ) {
        self.calls += 1;
        let elapsed_ms = elapsed.as_millis();
        self.elapsed_ms += elapsed_ms;
        self.maximum_ms = self.maximum_ms.max(elapsed_ms);
        // Serialize ONLY closed enums, never a response or its private fields.
        let class = match result {
            Ok(response) => {
                self.statuses[match response.status {
                    ResponseStatus::Accepted => 0,
                    ResponseStatus::Observed => 1,
                    ResponseStatus::Deferred => 2,
                    ResponseStatus::Unknown => 3,
                    ResponseStatus::Refused => 4,
                    ResponseStatus::Stopped => 5,
                }] += 1;
                let payload = match &response.contact_payment {
                    Some(Response::Discovery { .. }) => "discovery",
                    Some(_) => "other_contact",
                    None if response.payload.is_some() => "status",
                    None => "none",
                };
                format!(
                    "status={} error={} payload={payload}",
                    serde_json::to_string(&response.status).unwrap_or_else(|_| "ENUM_ERROR".into()),
                    serde_json::to_string(&response.error_code)
                        .unwrap_or_else(|_| "ENUM_ERROR".into())
                )
            }
            Err(error) => {
                self.client_errors += 1;
                format!("status=CLIENT_ERROR error={error} payload=none")
            }
        };
        if self.last != class {
            eprintln!(
                "S28_OBSERVE_CALL lane={lane} {class} elapsed_ms={elapsed_ms} calls={}",
                self.calls
            );
            self.last = class;
        }
    }
    fn summary(&self, lane: &'static str) {
        eprintln!(
            "S28_OBSERVE_SUMMARY lane={lane} calls={} accepted={} observed={} deferred={} unknown={} refused={} stopped={} client_errors={} elapsed_ms={} maximum_ms={} last=[{}]",
            self.calls,
            self.statuses[0],
            self.statuses[1],
            self.statuses[2],
            self.statuses[3],
            self.statuses[4],
            self.statuses[5],
            self.client_errors,
            self.elapsed_ms,
            self.maximum_ms,
            self.last
        );
    }
}

fn transient_observation_error(error: crate::runtime_client::ClientError) -> Check {
    use crate::runtime_client::ClientError;
    match error {
        ClientError::UnknownQueryOriginal | ClientError::Deferred | ClientError::Busy => Ok(()),
        _ => Err("S28_OBSERVE_CLIENT_ERROR"),
    }
}

fn continuation_index(value: Option<&str>) -> Check<u32> {
    let Some(value) = value else {
        return Ok(1);
    };
    need(
        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "S28_CONTINUATION_INDEX",
    )?;
    let index = value.parse::<u32>().map_err(|_| "S28_CONTINUATION_INDEX")?;
    need(index > 0, "S28_CONTINUATION_INDEX")?;
    Ok(index)
}

fn exact_retained_confirmation(
    client: &RuntimeClient,
    command: &str,
    quote: &api::Quote,
) -> Check<(
    crate::runtime_client::RetainedCommand,
    crate::runtime_ipc::TypedRuntimeCommand,
)> {
    let loaded = check(client.load(command), "S28_SIGNED_RESUME_CLIENT_LOAD")?;
    let retained = check(
        client.retain_contact_confirmation(command.into(), quote.clone()),
        "S28_SIGNED_RESUME_IDENTICAL_CONFIRM",
    )?;
    need(
        loaded.local_request_id() == retained.local_request_id()
            && loaded.request_sha256_hex() == retained.request_sha256_hex()
            && retained.command_id() == Some(command),
        "S28_SIGNED_RESUME_CLIENT_BINDING",
    )?;
    let request = crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
        operation: Command::Confirm {
            command_id: command.into(),
            quote: quote.clone(),
        },
    };
    let bytes = check(
        serde_json::to_vec(&crate::runtime_ipc::RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: request.clone(),
        }),
        "S28_SIGNED_RESUME_REQUEST_ENCODING",
    )?;
    need(
        hex::encode(Sha256::digest(&bytes)) == retained.request_sha256_hex(),
        "S28_SIGNED_RESUME_REQUEST_BYTES_CHANGED",
    )?;
    Ok((retained, request))
}

fn caller_observation_seconds(value: Option<&str>) -> Check<Option<u64>> {
    let Some(value) = value else {
        return Ok(None);
    };
    need(
        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        "S28_CALLER_OBSERVATION_BUDGET",
    )?;
    let seconds = value
        .parse::<u64>()
        .map_err(|_| "S28_CALLER_OBSERVATION_BUDGET")?;
    need(
        (1..=1800).contains(&seconds),
        "S28_CALLER_OBSERVATION_BUDGET",
    )?;
    Ok(Some(seconds))
}
fn caller_observation_remaining(budget: Duration, elapsed: Duration) -> Check<Duration> {
    budget
        .checked_sub(elapsed)
        .filter(|remaining| !remaining.is_zero())
        .ok_or("S28_CALLER_OBSERVATION_BUDGET_EXHAUSTED")
}

fn private_control_prefix(path: &Path, maximum: usize) -> Check<Vec<u8>> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let mut file = check(
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "S28_PRIVATE_RECOVERY_PREFIX_OPEN",
    )?;
    let metadata = check(file.metadata(), "S28_PRIVATE_RECOVERY_METADATA")?;
    need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && matches!(metadata.mode() & 0o7777, 0o600 | 0o400)
            && metadata.nlink() == 1
            && metadata.len() >= 32
            && metadata.len() <= maximum as u64,
        "S28_PRIVATE_RECOVERY_PREFIX_BOUND",
    )?;
    let mut prefix = vec![0; 32];
    check(
        file.read_exact(&mut prefix),
        "S28_PRIVATE_RECOVERY_PREFIX_READ",
    )?;
    Ok(prefix)
}

fn signed_frame_identities(
    frames: &[crate::wallet_store::pndr_send_store::DeliveryFrames],
) -> Check<Value> {
    need(frames.len() == 2, "S28_SIGNED_FRAME_PAIR_COUNT")?;
    let mut identities = Vec::with_capacity(4);
    for (output, delivery) in frames.iter().enumerate() {
        for (purpose, name, bytes) in [
            (Purpose::Note, "note", &delivery.note),
            (Purpose::LaterReference, "reference", &delivery.reference),
        ] {
            need(
                check(
                    cec_crypto::pndr_nd1::parse_frame(bytes, purpose),
                    "S28_SIGNED_FRAME_PARSE",
                )?
                .policy
                    == cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2,
                "S28_SIGNED_FRAME_POLICY",
            )?;
            identities.push(json!({"output":output,"purpose":name,"length":bytes.len(),"sha256":hex::encode(Sha256::digest(bytes))}));
        }
    }
    Ok(json!(identities))
}

/// Compare immutable pending DATA under the existing current lease. Historical
/// selection reads remain DATA: they cannot restore a writer or native view.
fn require_unapplied_signed_candidate(
    view: &mut VerifiedIncremental,
    transaction: [u8; 32],
) -> Check {
    need(
        check(view.applied(&transaction), "S28_SIGNED_NATIVE_VIEW")?.is_none(),
        "S28_SIGNED_ALREADY_INCLUDED_COMPLETION_ONLY",
    )
}

fn signed_selection_transition(
    store: &mut WalletStore,
    command: [u8; 32],
    baseline: &Value,
) -> Check<Value> {
    signed_selection_transition_with_locks(store, command, baseline, true)
}
fn signed_selection_transition_with_locks(
    store: &mut WalletStore,
    command: [u8; 32],
    baseline: &Value,
    retain_locks: bool,
) -> Check<Value> {
    let old_head = hash(
        baseline["selected_head"]
            .as_str()
            .ok_or("S28_SIGNED_BASELINE_HEAD")?,
    )?;
    let old_generation = baseline["private_generation"]
        .as_u64()
        .ok_or("S28_SIGNED_BASELINE_GENERATION")?;
    let current_head = check(store.joint_head(), "S28_SIGNED_CURRENT_HEAD")?
        .selection_hash()
        .map_err(|_| "S28_SIGNED_CURRENT_HEAD")?;
    let current_generation = store.generation();
    need(
        old_generation <= current_generation,
        "S28_SIGNED_SELECTION_REWIND",
    )?;
    let mut selection = current_head;
    let mut generation = current_generation;
    let mut transitions = 0usize;
    while selection != old_head {
        need(
            transitions < cec_core::pndr_publication::S28Local::MAX_PRIVATE_GENERATIONS
                && generation > old_generation,
            "S28_SIGNED_BASELINE_NOT_ANCESTOR",
        )?;
        let (_, private, _) = check(
            check(store.joint_head(), "S28_SIGNED_CURRENT_HEAD")?
                .retained_private_backup(selection),
            "S28_SIGNED_RETAINED_SELECTION",
        )?;
        need(
            private.generation == generation && private.source_selection_sha != selection,
            "S28_SIGNED_SELECTION_CHAIN",
        )?;
        selection = private.source_selection_sha;
        generation = generation
            .checked_sub(1)
            .ok_or("S28_SIGNED_SELECTION_CHAIN")?;
        transitions += 1;
    }
    need(
        generation == old_generation,
        "S28_SIGNED_BASELINE_GENERATION",
    )?;
    let head = check(store.joint_head(), "S28_SIGNED_CURRENT_HEAD")?;
    let context = head.expected_context().clone();
    let wallet = head
        .wallet_identity()
        .map_err(|_| "S28_SIGNED_CURRENT_WALLET")?;
    let frozen = check(
        store.resume_export(old_head, old_generation),
        "S28_SIGNED_BASELINE_EXPORT",
    )?;
    let original = frozen
        .retained_signed_projection_diagnosed(&context, wallet, command)
        .map_err(|(stage, error)| {
            eprintln!("S28_SIGNED_BASELINE stage={stage} class={error}");
            "S28_SIGNED_BASELINE_DATA"
        })?;
    let original: Value = check(
        serde_json::from_slice(&original),
        "S28_SIGNED_BASELINE_PROJECTION",
    )?;
    let original_pending = if retain_locks {
        json!([
            original[1],
            original[2],
            original[3],
            original[4],
            original[5]
        ])
    } else {
        json!([original[1], original[2], original[3], original[4]])
    };
    let current_pending: Value = if retain_locks {
        let bytes = check(
            pndr_recovery::retained_pending_projection(store, command),
            "S28_SIGNED_CURRENT_PROJECTION",
        )?;
        check(
            serde_json::from_slice(&bytes),
            "S28_SIGNED_CURRENT_PROJECTION",
        )?
    } else {
        // Called only after actual native inclusion verification. Retirement
        // may remove locks, while request/intent/outbox/frame DATA stays exact.
        json!([
            check(
                store.pndr_send_request(&command),
                "S28_SIGNED_CURRENT_REQUEST"
            )?
            .ok_or("S28_SIGNED_CURRENT_REQUEST")?,
            check(store.intent_data(&command), "S28_SIGNED_CURRENT_INTENT")?,
            check(store.pndr_outbox(&command), "S28_SIGNED_CURRENT_OUTBOX")?
                .ok_or("S28_SIGNED_CURRENT_OUTBOX")?,
            check(store.pndr_frames(&command), "S28_SIGNED_CURRENT_FRAMES")?
                .ok_or("S28_SIGNED_CURRENT_FRAMES")?
        ])
    };
    need(
        original_pending == current_pending,
        "S28_SIGNED_IMMUTABLE_MATERIAL_CHANGED",
    )?;
    let old_frames: Vec<crate::wallet_store::pndr_send_store::DeliveryFrames> = check(
        serde_json::from_value(original[4].clone()),
        "S28_SIGNED_BASELINE_FRAMES",
    )?;
    let old_outbox: crate::wallet_store::pndr_send_store::SignedOutboxData = check(
        serde_json::from_value(original[3].clone()),
        "S28_SIGNED_BASELINE_OUTBOX",
    )?;
    need(
        baseline["transaction"] == hex::encode(old_outbox.tx)
            && baseline["native_bytes_sha256"] == hex::encode(Sha256::digest(&old_outbox.bytes)),
        "S28_SIGNED_BASELINE_CANDIDATE",
    )?;
    let current_frames = check(store.pndr_frames(&command), "S28_SIGNED_CURRENT_FRAMES")?
        .ok_or("S28_SIGNED_CURRENT_FRAMES")?;
    let original_frames = signed_frame_identities(&old_frames)?;
    let current_frames = signed_frame_identities(&current_frames)?;
    need(
        original_frames == current_frames,
        "S28_SIGNED_FRAME_BYTES_CHANGED",
    )?;
    check(
        store.check_joint_selection(current_head),
        "S28_SIGNED_SELECTION_UNCHANGED",
    )?;
    Ok(
        json!({"schema":"cec-pndr-s28-signed-selection-transition-v1",
        "original_head":hex::encode(old_head),"original_generation":old_generation,
        "current_head":hex::encode(current_head),"current_generation":current_generation,
        "authenticated_transitions":transitions,"selected_ancestry_verified":true,
        "immutable_pending_projection_sha256":hex::encode(Sha256::digest(check(serde_json::to_vec(&original_pending), "S28_SIGNED_PROJECTION_DIGEST")?)),
        "original_frame_identities":original_frames,"current_frame_identities":current_frames,
        "immutable_material_unchanged":true,"lock_projection_preserved":retain_locks,"release_authority":"NONE"}),
    )
}

fn signed_resume_material_matches(original: &Value, current: &Value) -> bool {
    [original, current].iter().all(|value| {
        value["schema"] == "cec-pndr-s28-signed-reconciliation-v1"
            && value["status"] == "PASS"
            && value["signed_candidate_material_complete"] == true
            && value["native_bytes_verified"] == true
            && value["proof_dispatched"] == true
            && value["delivery_frames_complete"] == true
            && value["retained_frame_count"] == 4
            && value["local_verified_prefix_included"] == false
            && value["release_authority"] == "NONE"
    }) && [
        "transaction",
        "native_bytes_sha256",
        "workflow_command",
        "native_command",
        "quote_sha256",
        "delivery_frames",
        "exact_received_input",
        "original_client_request_sha256",
        "original_client_receipt_sha256",
    ]
    .iter()
    .all(|key| !original[*key].is_null() && original[*key] == current[*key])
        && current["selection_transition"]["schema"]
            == "cec-pndr-s28-signed-selection-transition-v1"
        && current["selection_transition"]["selected_ancestry_verified"] == true
        && current["selection_transition"]["immutable_material_unchanged"] == true
        && current["selection_transition"]["original_head"] == original["selected_head"]
        && current["selection_transition"]["original_generation"] == original["private_generation"]
        && current["selection_transition"]["current_head"] == current["selected_head"]
        && current["selection_transition"]["current_generation"] == current["private_generation"]
        && current["selection_transition"]["original_frame_identities"]
            == current["frame_identities"]
        && current["selection_transition"]["current_frame_identities"]
            == current["frame_identities"]
}
fn signed_resume_parent_gate(
    record: &Value,
    candidate: &Value,
    classification_sha256: &str,
) -> bool {
    record["schema"] == "cec-pndr-s28-native-effect-reconciliation-v1"
        && record["transaction"] == candidate["transaction"]
        && record["native_bytes_sha256"] == candidate["native_bytes_sha256"]
        && record["candidate_classification_sha256"].as_str() == Some(classification_sha256)
        && record["all_nine_signed_prefixes_verified"] == true
        && record["included_in_verified_common_prefix"] == false
        && record["bob_seen_in_any_consumed_block"] == false
        && record["release_authority"] == "NONE"
        && record["later_native_outcome"] == "UNKNOWN_OUTSIDE_VERIFIED_PREFIX"
}

struct Run {
    started: Instant,
    caller_observation_seconds: Option<u64>,
    root: PathBuf,
    input: Value,
    a: Adapter,
}
impl Run {
    fn load() -> Check<Self> {
        let started = Instant::now();
        let observation_value = std::env::var("CEC_PNDR_S28_CALLER_OBSERVATION_SECONDS")
            .map(Some)
            .or_else(|error| match error {
                std::env::VarError::NotPresent => Ok(None),
                _ => Err("S28_CALLER_OBSERVATION_BUDGET"),
            })?;
        let caller_observation_seconds = caller_observation_seconds(observation_value.as_deref())?;
        let root = std::env::var_os("CEC_PNDR_S28_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(ROOT));
        need(
            [
                ROOT,
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-04",
            ]
            .iter()
            .any(|allowed| root == Path::new(allowed)),
            "S28_SCOPE",
        )?;
        Self::load_scoped(root, started, caller_observation_seconds, false)
    }
    // S29 has its own exact namespace and four-member admission. Keep the
    // retained S28 constructor's nine-member gate and root list unchanged.
    fn load_scoped(
        root: PathBuf,
        started: Instant,
        caller_observation_seconds: Option<u64>,
        s29: bool,
    ) -> Check<Self> {
        private_dir(&root)?;
        need(
            root.canonicalize().map_err(|_| "S28_SCOPE")? == root,
            "S28_SCOPE",
        )?;
        let input: Value = check(
            serde_json::from_slice(&read_private(&root.join("runtime.json"), 65536)?),
            "S28_INPUT",
        )?;
        let s30 = [
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/run-01",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01",
        ]
        .iter()
        .any(|allowed| root == Path::new(allowed));
        need(
            input["schema"]
                == if s30 && s29 {
                    "cec-pndr-s30-runtime-v1"
                } else if s29 {
                    "cec-pndr-s29-runtime-v1"
                } else {
                    "cec-pndr-s28-runtime-v1"
                },
            "S28_INPUT",
        )?;
        need(
            input["capacity_identity_hex"]
                == hex::encode(cec_core::pndr_publication::S28Local::identity()),
            "S28_CAPACITY_IDENTITY",
        )?;
        let lab = root.join("lab");
        let manifest: Value = check(
            serde_json::from_slice(&read_private(&lab.join("manifest.json"), 4 * 1024 * 1024)?),
            "S28_LAB",
        )?;
        let helper = lab.join("bin/cec-engine-observer");
        let engine = lab.join("engine-genesis.json");
        let authorization = read_private(&lab.join("pndr-local-authorization.json"), 262144)?;
        let genesis = check(
            ApplicationGenesis::load_pndr_local_candidate(
                &helper,
                &engine,
                hash(
                    manifest["engine_genesis_sha256"]
                        .as_str()
                        .ok_or("S28_LAB")?,
                )?,
                hash(manifest["config_hash_hex"].as_str().ok_or("S28_LAB")?)?,
                cec_crypto::ProfileArtifacts::embedded(),
                &authorization,
            ),
            "S28_GENESIS",
        )?;
        need(
            (
                genesis.ledger().descriptor().members().len(),
                genesis.ledger().descriptor().roster().quorum(),
            ) == if s29 { (4, 3) } else { (9, 7) },
            "S28_NINE_MEMBER_AUTHORITY",
        )?;
        let role = |name: &str| -> Check<PinnedFile> {
            check(
                serde_json::from_value(input["roles"][name].clone()),
                "S28_ROLE",
            )
        };
        let envelope = role("envelope")?;
        let archive = role("archive")?;
        let a = Adapter {
            f: Fixture {
                source: lab.clone(),
                cases: root.join("w"),
                helper,
                genesis,
                worker: check(
                    PinnedWorker::pin(&envelope.path, hash(&envelope.sha256_hex)?),
                    "S28_ENVELOPE_PIN",
                )?,
            },
            lab,
            providers: root.clone(),
            blocks: root.join("history"),
            engine,
            archive: check(
                PinnedArchiveWorker::pin(&archive.path, hash(&archive.sha256_hex)?),
                "S28_ARCHIVE_PIN",
            )?,
            initial_height: 0,
            factors: None,
        };
        Ok(Self {
            started,
            caller_observation_seconds,
            root,
            input,
            a,
        })
    }
    fn observation_deadline(&self, legacy_seconds: u64) -> Check<Instant> {
        let budget = Duration::from_secs(self.caller_observation_seconds.unwrap_or(legacy_seconds));
        caller_observation_remaining(budget, self.started.elapsed())?;
        self.started
            .checked_add(budget)
            .ok_or("S28_CALLER_OBSERVATION_BUDGET")
    }
    fn role(&self, name: &str) -> Check<PinnedFile> {
        check(
            serde_json::from_value(self.input["roles"][name].clone()),
            "S28_ROLE",
        )
    }
    fn now(&self) -> Check<u64> {
        Ok(u64::from_be_bytes(
            read_private(&self.root.join("clock"), 8)?
                .as_slice()
                .try_into()
                .map_err(|_| "S28_CLOCK")?,
        ))
    }
    fn amount(&self, index: usize) -> Check<u64> {
        self.input["amounts"][index].as_u64().ok_or("S28_FIXTURE")
    }
    fn funded_until(&self) -> Check<u64> {
        let origin = u64::from_be_bytes(
            read_private(&self.root.join("funding-origin"), 8)?
                .as_slice()
                .try_into()
                .map_err(|_| "S28_FUNDING_ORIGIN")?,
        );
        origin
            .checked_add(cec_core::pndr_publication::S28Local::FUNDED_SECONDS)
            .ok_or("S28_FUNDING_HORIZON")
    }
    fn context(&self, role: u8, purpose: Purpose) -> Check<Context> {
        let c = self.a.f.genesis.ledger().context();
        check(
            Context::new(
                c.network,
                c.config,
                c.profile,
                self.a.f.genesis.ledger().genesis_hash(),
                purpose,
                role,
                1,
            ),
            "S28_DELIVERY_CONTEXT",
        )
    }
    fn enroll(&self) -> Check {
        self.a.enroll_selected(3, false)?;
        // The shared local enrollment creates only exercised roles. Both
        // otherwise-unused roles are enrolled here for complete owner setup.
        for (owner, role) in [(1, 1), (3, 2)] {
            let mut r = self.a.open(owner)?;
            let keyroot = r.root.join(format!("role-{role}"));
            new_dir(&keyroot)?;
            let mut seed = Zeroizing::new([0; 32]);
            OsRng.fill_bytes(seed.as_mut());
            let key = check(
                self.a.archive.protect_delivery_key(
                    &self.a.original(owner)?,
                    &self.a.backend(owner),
                    &self.context(role, Purpose::Note)?,
                    &self.context(role, Purpose::LaterReference)?,
                    &seed,
                    &keyroot,
                ),
                "S28_KEY_PROTECTION",
            )?;
            for (name, bytes) in [
                ("key.cipher", key.ciphertext()),
                ("delivery.public", key.delivery_public()),
                ("recovery.public", key.recovery_public()),
            ] {
                write_private_new(&keyroot.join(name), bytes)?;
            }
            for purpose in [Purpose::Note, Purpose::LaterReference] {
                check(
                    r.wallet.pndr_enroll_delivery(
                        &mut r.view,
                        &DeliveryGrant::new(*seed, self.context(role, purpose)?),
                    ),
                    "S28_KEY_ENROLLMENT",
                )?;
            }
        }
        save(
            &self.root.join("enrollment-result.json"),
            &json!({"owners":3,"current_joint":true,"genesis_funding_only_first_owner":true}),
        )
    }
    fn endpoint(&self, n: usize) -> PathBuf {
        self.root.join(["p", "q", "r"][n - 1])
    }
    fn card_path(&self, n: usize, role: u8) -> PathBuf {
        self.a.owner(n).join(format!("card-{role}"))
    }
    fn card(&self, n: usize, role: u8) -> Check<(String, Vec<u8>)> {
        let bytes = read_private(&self.card_path(n, role), 16384)?.to_vec();
        need(bytes.starts_with(b"PNDRS08B\x01"), "S28_CARD")?;
        Ok((hex::encode(&bytes[11..43]), bytes))
    }
    fn cards(&self) -> Check {
        for n in 1..=3 {
            let mut r = self.a.open(n)?;
            let seed = check(r.wallet.store.seed_copy(), "S28_CONTACT_SEED")?;
            let sk = check(
                SpendingKey::from_zip32_seed(seed.as_slice(), 1, zip32::AccountId::ZERO),
                "S28_CONTACT_OWNER",
            )?;
            for role in [1u8, 2] {
                let receive_endpoint = if role == 2 {
                    self.endpoint(n)
                } else {
                    self.endpoint(n.saturating_sub(1).max(1))
                };
                let (_, recipient, sender) = check(
                    protection::enrollment_context(&read_private(
                        &receive_endpoint.join("enrollment"),
                        16384,
                    )?),
                    "S28_CONTACT_ENROLLMENT",
                )?;
                let refs = if role == 2 { sender } else { recipient };
                let keyroot = r.root.join(format!("role-{role}"));
                let issuer = check(ContactIssuer::generate(), "S28_CONTACT_ISSUER")?;
                write_private_new(
                    &r.root.join(format!("issuer-{role}")),
                    issuer.export_owner_recovery().owner_recovery_bytes(),
                )?;
                let mut b = b"PNDRS08B\x01".to_vec();
                b.extend(1u16.to_be_bytes());
                b.extend(issuer.public_key().contact_exchange_bytes());
                b.extend(&self.a.original(n)?.0[..128]);
                b.extend(1u64.to_be_bytes());
                b.extend([0u8; 32]);
                b.extend(self.now()?.to_be_bytes());
                b.extend(self.funded_until()?.to_be_bytes());
                b.push(3);
                b.extend(
                    FullViewingKey::from(&sk)
                        .address_at(
                            0u32,
                            if role == 1 {
                                Scope::External
                            } else {
                                Scope::Internal
                            },
                        )
                        .to_raw_address_bytes(),
                );
                b.extend(1u64.to_be_bytes());
                b.extend(read_private(&keyroot.join("delivery.public"), 1216)?.as_slice());
                b.extend(1u64.to_be_bytes());
                b.extend(read_private(&keyroot.join("recovery.public"), 1216)?.as_slice());
                b.push(0);
                for suite in [0x647au16, 1, 3] {
                    b.extend(suite.to_be_bytes());
                }
                for value in [
                    refs.directory,
                    refs.arrangement,
                    refs.policy,
                    Sha256::digest(read_private(&keyroot.join("key.cipher"), 65536)?.as_slice())
                        .into(),
                ] {
                    b.extend(value);
                }
                b.push(1);
                need(
                    b.len() == cec_crypto::pndr_contacts::BUNDLE_BODY_LEN,
                    "S28_CONTACT_BODY",
                )?;
                b.extend(check(issuer.sign_bundle(&b), "S28_CONTACT_SIGNATURE")?);
                write_private_new(&self.card_path(n, role), &b)?;
            }
        }
        Ok(())
    }
    fn config(
        &self,
        n: usize,
        target: u64,
        published: bool,
        change_discovery: bool,
    ) -> Check<Value> {
        need(
            target <= cec_core::pndr_publication::S28Local::MAX_NATIVE_HEIGHT,
            "S28_FINITE_HISTORY_WINDOW",
        )?;
        let root = self.a.owner(n);
        let ep = self.endpoint(n);
        let c = self.a.f.genesis.ledger().context();
        let recipient = (n + 1).min(3);
        let history_origin = if change_discovery {
            ep.join("sender-original")
        } else {
            self.endpoint(n.saturating_sub(1).max(1))
                .join("recipient-original")
        };
        let discovery_key = root.join(format!(
            "role-{}/key.cipher",
            if change_discovery { 2 } else { 1 }
        ));
        let manifest: Value = check(
            serde_json::from_slice(&read_private(
                &self.a.lab.join("manifest.json"),
                4 * 1024 * 1024,
            )?),
            "S28_MANIFEST",
        )?;
        Ok(
            json!({"schema":"cec-pndr-owner-runtime-v1","owner_root":self.root,
            "wallet_directory":root.join("wallet"),"keyring_directory":root.join("keyring"),"socket":self.root.join(format!("o{n}.sock")),
            "open_mode":if published {"published"}else{"unpublished"},"expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.a.f.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":self.card(n,1)?.0,"own_change_root_hex":self.card(n,2)?.0,
            "engine_genesis":pin(&self.a.engine,32*1024*1024)?,"history_helper":self.role("helper")?,"history_blocks":self.a.blocks,
            "public_pages":root.join("public-pages"),"contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,
            "services":{"archive_codec":"s28_local_v1","current_local_plan":pin(&self.root.join("provider-setup-plan"),16384)?,
                "endpoint_root":ep,"enrollment":pin(&ep.join("enrollment"),16384)?,"writer_context":pin(&ep.join("writer-context"),40)?,"original":pin(&root.join("original"),160)?,
                "recovery_backend":pin(&self.a.backend(n),16384)?,"clock":self.root.join("clock"),
                "recipient_key_cipher":pin(&self.a.owner(recipient).join("role-1/key.cipher"),65536)?,"sender_key_cipher":pin(&root.join("role-2/key.cipher"),65536)?,
                "discovery_original":pin(&history_origin,16384)?,"discovery_key_cipher":pin(&discovery_key,65536)?,
                "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,"required_until":self.funded_until()?.checked_sub(1).ok_or("S28_FUNDING_HORIZON")?},
            "release":{"mode":"local","authorization":pin(&self.a.lab.join("pndr-local-authorization.json"),262144)?,
                "api_address":manifest["validators"][n-1]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"startup_timeout_seconds":180,"proof_timeout_seconds":180,"seal_timeout_ms":30000,"history_target":target}),
        )
    }
    fn services(&self, config: &Value) -> Check<PndrOwnerServices> {
        let s: ServiceSettings = check(
            serde_json::from_value(config["services"].clone()),
            "S28_SERVICE_CONFIG",
        )?;
        check(
            PndrOwnerServices::new(
                OwnerServiceConfig {
                    replacement_bootstrap: s.replacement_bootstrap.map(|p| p.path),
                    current_local_plan: s.current_local_plan,
                    archive_codec: s.archive_codec.into(),
                    owner_root: self.root.clone(),
                    original: s.original.path,
                    recovery_backend: s.recovery_backend.path,
                    endpoint_root: s.endpoint_root,
                    writer_context: s.writer_context.path,
                    clock: s.clock,
                    recipient_key_cipher: s.recipient_key_cipher.path,
                    sender_key_cipher: s.sender_key_cipher.path,
                    discovery_original: s.discovery_original.path,
                    discovery_key_cipher: s.discovery_key_cipher.path,
                    archive_worker: check(s.archive_worker.worker(), "S28_SERVICE_PIN")?,
                    archive_verifier: check(s.archive_verifier.worker(), "S28_SERVICE_PIN")?,
                    envelope_worker: check(s.envelope_worker.worker(), "S28_SERVICE_PIN")?,
                    provider_worker: check(s.provider_worker.worker(), "S28_SERVICE_PIN")?,
                    directory_floor: if s.current_discovery_worker.is_some() {
                        Some(
                            PathBuf::from(
                                config["keyring_directory"]
                                    .as_str()
                                    .ok_or("S28_SERVICE_KEYRING")?,
                            )
                            .join(crate::pndr_owner_replacement::DIRECTORY_FLOOR),
                        )
                    } else {
                        None
                    },
                    current_discovery_worker: s
                        .current_discovery_worker
                        .as_ref()
                        .map(|p| check(p.worker(), "S28_SERVICE_PIN"))
                        .transpose()?,
                    history_helper: check(self.role("helper")?.worker(), "S28_SERVICE_PIN")?,
                    engine_genesis: self.a.engine.clone(),
                    history_blocks: self.a.blocks.clone(),
                    public_pages: PathBuf::from(
                        config["public_pages"].as_str().ok_or("S28_SERVICE_PAGES")?,
                    ),
                    required_until: s.required_until,
                },
                Arc::new(check(
                    ApplicationGenesis::load_pndr_local_candidate(
                        &self.a.f.helper,
                        &self.a.engine,
                        self.a.f.genesis.engine_sha256(),
                        self.a.f.genesis.ledger().context().config,
                        cec_crypto::ProfileArtifacts::embedded(),
                        &read_private(&self.a.lab.join("pndr-local-authorization.json"), 262144)?,
                    ),
                    "S28_SERVICE_GENESIS",
                )?),
            ),
            "S28_SERVICES",
        )
    }
    fn actor<T>(
        &self,
        n: usize,
        config: Value,
        label: &str,
        action: impl FnOnce(&RuntimeClient, &OwnerRuntimeHandle) -> Check<T>,
    ) -> Check<T> {
        save(&self.root.join(format!("{label}-config.json")), &config)?;
        let config = check(
            serde_json::from_value::<OwnerRuntimeConfig>(config),
            "S28_ACTOR_CONFIG",
        )?;
        let started = if self.root == Path::new(pndr_s30_native::S30_ROOT)
            && matches!(label, "sender-1" | "sender-2")
        {
            let deadline = self.observation_deadline(1500)?;
            let (ready, response) =
                pndr_s30_native::actor_native_hooks(&self.root, label, deadline)?;
            // The maintained API retains config's startup180/proof180/HTTP30
            // caps; this adds the existing original phase end to native release.
            OwnerRuntimeHandle::start_until_with_native_ready(
                config,
                deadline,
                ready,
                Some(response),
            )
        } else if self.root == Path::new(pndr_s30_native::S30_ROOT) && label.starts_with("observe-")
        {
            OwnerRuntimeHandle::start_until(config, self.observation_deadline(6900)?)
        } else if label.starts_with("bob-resume-signed-") {
            let deadline = self.observation_deadline(300)?;
            if native_ready_gate_enabled()? {
                let hook =
                    native_transport_ready_hook(self.root.clone(), label.to_owned(), deadline)?;
                OwnerRuntimeHandle::start_until_with_native_ready(config, deadline, hook, None)
            } else {
                OwnerRuntimeHandle::start_until(config, deadline)
            }
        } else {
            OwnerRuntimeHandle::start(config)
        };
        let actor = check(
            started.inspect_err(|error| eprintln!("S28_ACTOR_START class={error}")),
            "S28_ACTOR_START",
        )?;
        let clients = self.root.join(format!("c{n}"));
        if !clients.exists() {
            new_dir(&clients)?;
        }
        let result = (|| {
            let client = check(
                RuntimeClient::open(&self.root.join(format!("o{n}.sock")), &clients),
                "S28_CLIENT",
            )?;
            action(&client, &actor)
        })();
        let report = check(actor.stop(), "S28_ACTOR_STOP");
        if let Ok(report) = &report {
            save(&self.root.join(format!("{label}-actor.json")), report)?;
        }
        report?;
        result
    }
    fn verify_contacts(&self) -> Check {
        for n in 1..=3 {
            let config = self.config(n, 0, false, n == 1)?;
            self.actor(n, config, &format!("contacts-{n}"), |client, _| {
                for (owner, role) in [(n, 1), (n, 2), ((n + 1).min(3), 1)] {
                    let (root_hex, bytes) = self.card(owner, role)?;
                    need(
                        matches!(
                            check(
                                client.contact_payment(Command::VerifyContact {
                                    root_hex,
                                    label: "local enrolled contact".into(),
                                    history_b64: vec![cec_api::encode(&bytes)]
                                }),
                                "S28_VERIFY_CONTACT"
                            )?,
                            Response::Contact { .. }
                        ),
                        "S28_CONTACT_RESPONSE",
                    )?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    fn bootstrap_receivers(&self) -> Check {
        for n in [2, 3] {
            let config = self.config(n, 0, false, false)?;
            let services = self.services(&config)?;
            let mut r = self.a.open(n)?;
            check(
                services.bootstrap(&mut r.wallet, &mut r.view),
                "S28_INITIAL_PROTECTED_SNAPSHOT",
            )?;
        }
        Ok(())
    }
    fn published(&self, n: usize, config: &Value) -> Check<Receiver> {
        let services = self.services(config)?;
        let root = self.a.owner(n);
        let authority = check(services.connect(), "S28_CONNECT")?;
        check(
            authority.check_retained_epoch(&root.join("keyring")),
            "S28_RETAINED_EPOCH",
        )?;
        let identity = read_private(&root.join("keyring/llwr-wallet-id"), 32)?
            .as_slice()
            .try_into()
            .map_err(|_| "S28_WALLET_ID")?;
        let c = self.a.f.genesis.ledger().context();
        let indexed = root.join("wallet/indexed-objects-v2");
        let head = check(
            OpenedJointHead::open_publication(
                &root.join("keyring"),
                &indexed.join("objects"),
                JointContext {
                    network: c.network,
                    config: c.config,
                    genesis: self.a.f.genesis.ledger().genesis_hash(),
                    profile: c.profile,
                },
                identity,
                authority,
            ),
            "S28_PUBLISHED_HEAD",
        )?;
        let store = check(
            WalletStore::open_joint(&indexed, head),
            "S28_PUBLISHED_WALLET",
        )?;
        let view = check(
            VerifiedIncremental::restore(
                &self.a.f.genesis,
                store.joint_head().map_err(|_| "S28_JOINT_HEAD")?,
                &root.join("public-pages"),
            ),
            "S28_PUBLISHED_VIEW",
        )?;
        Ok(Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root,
        })
    }
    fn send(&self, n: usize, target: u64, label: &str) -> Check {
        let config = self.config(n, target, n != 1, true)?;
        if n == 1 {
            let mut receiver = self.a.open(n)?;
            self.a.advance(&mut receiver, target)?;
        }
        let recipient = self.card(n + 1, 1)?.0;
        let amount = self.amount(n)?;
        self.actor(n, config.clone(), label, |client, actor| {
            let quote = match check(
                client.contact_payment(Command::Quote {
                    root_hex: recipient,
                    amount,
                    memo: "local current payment".into(),
                    request_id: None,
                }),
                "S28_QUOTE",
            )? {
                Response::Quote { quote } => quote,
                _ => return Err("S28_QUOTE_RESPONSE"),
            };
            need(
                quote.amount == amount && quote.fee == self.a.f.genesis.ledger().descriptor().fee(),
                "S28_QUOTE_ACCOUNTING",
            )?;
            let command = check(client.new_contact_command_id(), "S28_COMMAND")?;
            let retained = check(
                client.retain_contact_confirmation(command.clone(), quote),
                "S28_RETAIN_CONFIRM",
            )?;
            save(
                &self.root.join(format!("operation-{n}.json")),
                &json!({"command":command}),
            )?;
            let mut confirmation_diagnostics = ObservationDiagnostics::default();
            let call_start = Instant::now();
            // The sole initial dispatch durably records its uncertainty first.
            // Neither Unknown nor any later poll permits another deliver_once.
            let reply = client.deliver_once(&retained);
            confirmation_diagnostics.record("SEND_CONFIRM", &reply, call_start.elapsed());
            confirmation_observation(&check(reply, "S28_CONFIRM")?, &command)?;
            confirmation_diagnostics.summary("SEND_CONFIRM");
            self.wait_for_checkpoint(
                n,
                &config,
                client,
                actor,
                &retained,
                &command,
                self.observation_deadline(300)?,
                None,
            )
        })?;
        self.capture_checkpointed_sender(n, &config, None)
    }

    fn wait_for_checkpoint(
        &self,
        n: usize,
        config: &Value,
        client: &RuntimeClient,
        actor: &OwnerRuntimeHandle,
        retained: &crate::runtime_client::RetainedCommand,
        command: &str,
        end: Instant,
        known_transaction: Option<&str>,
    ) -> Check {
        let mut query_diagnostics = ObservationDiagnostics::default();
        // A previously authenticated locator remains useful across later
        // Unknown replies. It grants no inclusion or financial authority.
        let mut known_transaction = known_transaction.map(str::to_owned);
        let result = (|| -> Check {
            loop {
                need(!actor.is_finished(), "S28_SEND_ACTOR_TERMINAL")?;
                need(Instant::now() < end, "S28_SEND_DEADLINE")?;
                let call_start = Instant::now();
                let query = client.query_original(retained);
                query_diagnostics.record("SEND_QUERY", &query, call_start.elapsed());
                let transaction = match query {
                    Ok(response) => {
                        if let Some(expected) = known_transaction.as_deref() {
                            signed_query_observation(&response, command, expected)?;
                            Some(expected.to_owned())
                        } else {
                            // The ordinary fresh-send path still learns its
                            // locator only from a valid observed operation.
                            confirmation_observation(&response, command)?;
                            need(
                                response.status != ResponseStatus::Accepted,
                                "S28_SEND_QUERY_CONTRADICTION",
                            )?;
                            if response.status == ResponseStatus::Observed {
                                let Some(Response::Operation { operation }) =
                                    response.contact_payment
                                else {
                                    return Err("S28_SEND_QUERY_CONTRADICTION");
                                };
                                known_transaction = operation.transaction_id_hex;
                                known_transaction.clone()
                            } else {
                                None
                            }
                        }
                    }
                    Err(error) => {
                        transient_observation_error(error)?;
                        known_transaction.clone()
                    }
                };
                if let Some(tx) = transaction {
                    let address: std::net::SocketAddr = config["release"]["api_address"]
                        .as_str()
                        .ok_or("S28_LOCAL_ADDRESS")?
                        .parse()
                        .map_err(|_| "S28_LOCAL_ADDRESS")?;
                    if let Ok(response) = cec_api::http::post_blocking(
                        address,
                        &cec_api::Request::GetPaymentStatus {
                            tx_id_hex: tx.clone(),
                        },
                        65536,
                        Duration::from_secs(3),
                    ) {
                        if let Ok(data) = response.into_result() {
                            if data["status"] == "CHECKPOINTED" {
                                // A locator/status capture only. Subsequent
                                // native verification and all-nine replay are
                                // mandatory financial acceptance boundaries.
                                save(
                                    &self.root.join(format!("submitted-{n}.json")),
                                    &json!({"command":command,"transaction":tx,"status":data}),
                                )?;
                                return Ok(());
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })();
        query_diagnostics.summary("SEND_QUERY");
        result
    }

    fn capture_checkpointed_sender(
        &self,
        n: usize,
        config: &Value,
        expected: Option<&Value>,
    ) -> Check {
        let mut r = self.published(n, config)?;
        let operations = check(
            r.wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S28_WORKFLOW",
        )?;
        need(operations.len() == 1, "S28_ONE_OPERATION")?;
        let command = operations[0].native_command;
        if let Some(expected) = expected {
            let outbox = check(
                r.wallet.store.pndr_outbox(&command),
                "S28_SIGNED_RESUME_FINAL_OUTBOX",
            )?
            .ok_or("S28_SIGNED_RESUME_FINAL_OUTBOX")?;
            need(
                expected["native_command"] == hex::encode(command)
                    && expected["transaction"] == hex::encode(outbox.tx)
                    && expected["native_bytes_sha256"]
                        == hex::encode(Sha256::digest(&outbox.bytes)),
                "S28_SIGNED_RESUME_FINAL_MATERIAL_CHANGED",
            )?;
            let frames = check(
                r.wallet.store.pndr_frames(&command),
                "S28_SIGNED_RESUME_FINAL_FRAMES",
            )?
            .ok_or("S28_SIGNED_RESUME_FINAL_FRAMES")?;
            need(
                expected["frame_identities"] == signed_frame_identities(&frames)?,
                "S28_SIGNED_RESUME_FINAL_FRAME_BYTES_CHANGED",
            )?;
        }
        if n == 2
            && self.root
                == Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-04")
        {
            public_inspection::capture_retained_s28_sender(&self.a, &mut r, command)?;
        } else {
            public_inspection::capture_sender(&self.a, &mut r, n - 1, command)?;
        }
        let intent = check(r.wallet.store.intent_data(&command), "S28_INTENT")?;
        if n == 2 {
            let prior: Value = check(
                serde_json::from_slice(&read_private(&self.root.join("received-2.json"), 65536)?),
                "S28_PRIOR_RECEIPT",
            )?;
            let nf = hash(prior["nullifier"].as_str().ok_or("S28_PRIOR_NOTE")?)?;
            need(intent.inputs == vec![nf], "S28_GENUINE_RECEIVED_NOTE_INPUT")?;
        }
        Ok(())
    }
    /// Provider-only retained DATA inspection. The ordinary opener may replay
    /// one exact prepared private publication; no financial action is queued.
    fn reconcile_bob_signed(&self) -> Check {
        let index_value = std::env::var("CEC_PNDR_S28_CONTINUATION_INDEX")
            .map(Some)
            .or_else(|error| match error {
                std::env::VarError::NotPresent => Ok(None),
                _ => Err("S28_CONTINUATION_INDEX"),
            })?;
        let index = continuation_index(index_value.as_deref())?;
        let path = self
            .root
            .join(format!("bob-reconcile-signed-{index:02}.json"));
        let (report, result, _) = self.inspect_bob_signed();
        save(&path, &report)?;
        result
    }

    fn inspect_bob_signed(
        &self,
    ) -> (
        Value,
        Check,
        Option<crate::wallet_store::pndr_workflow_store::WorkflowOperation>,
    ) {
        self.inspect_bob_signed_against(None, 0)
    }

    fn inspect_bob_signed_against(
        &self,
        baseline: Option<&Value>,
        target: u64,
    ) -> (
        Value,
        Check,
        Option<crate::wallet_store::pndr_workflow_store::WorkflowOperation>,
    ) {
        let mut retained_operation = None;
        let mut report = json!({
            "schema":"cec-pndr-s28-signed-reconciliation-v1", "status":"FAIL",
            "scope":"PROVIDER_ONLY_EXACT_RETAINED_BOB_CLASSIFICATION",
            "published_opened":false, "signed_state_known":false,
            "financial_confirm_proof_seal_release_performed":false,
            "signed_candidate_material_complete":false, "release_authority":"NONE", "all_native_effects_reconciled":false,
        });
        let result = (|| -> Check {
            let config = self.config(2, target, true, true)?;
            let mut owner = self.published(2, &config)?;
            if baseline.is_some() {
                let before_head = owner.view.selection_hash();
                let before_height = owner.view.height();
                let index_value = std::env::var("CEC_PNDR_S28_CONTINUATION_INDEX")
                    .map(Some)
                    .or_else(|error| match error {
                        std::env::VarError::NotPresent => Ok(None),
                        _ => Err("S28_CONTINUATION_INDEX"),
                    })?;
                let label = format!(
                    "bob-resume-signed-{:02}",
                    continuation_index(index_value.as_deref())?
                );
                save(
                    &self
                        .root
                        .join(format!("{label}-precall-history-intent.json")),
                    &json!({
                    "schema":"cec-pndr-s28-precall-history-intent-v1", "previous_head":hex::encode(before_head),
                    "previous_verified_height":before_height,"requested_target":target,
                    "action":"ORDINARY_AUTHENTICATED_HISTORY_ADVANCE_ONLY","release_authority":"NONE"}),
                )?;
                check(
                    self.services(&config)?.advance_history(
                        &mut owner.wallet,
                        &mut owner.view,
                        target,
                        Instant::now() + Duration::from_secs(120),
                    ),
                    "S28_SIGNED_PRECALL_NATIVE_HISTORY",
                )?;
                need(
                    owner.view.height() == target,
                    "S28_SIGNED_PRECALL_NATIVE_TARGET",
                )?;
                report["authenticated_history_advance"] = json!({"previous_head":hex::encode(before_head),
                    "previous_verified_height":before_height,"current_head":hex::encode(owner.view.selection_hash()),
                    "current_verified_height":owner.view.height(),"parent_flag_used_as_replay_authority":false});
            }
            report["published_opened"] = json!(true);
            report["selected_head"] = json!(hex::encode(owner.view.selection_hash()));
            report["private_generation"] = json!(owner.wallet.store.generation());
            report["verified_height"] = json!(owner.view.height());
            let selected = owner.view.selection_hash();
            check(
                owner.wallet.store.check_joint_selection(selected),
                "S28_BOB_RECONCILE_SELECTION",
            )?;
            let original: Value = check(
                serde_json::from_slice(&read_private(&self.root.join("operation-2.json"), 65536)?),
                "S28_BOB_RECONCILE_COMMAND",
            )?;
            let operations = check(
                owner
                    .wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S28_BOB_RECONCILE_WORKFLOW",
            )?;
            report["workflow_count"] = json!(operations.len());
            need(operations.len() == 1, "S28_BOB_RECONCILE_UNIQUE_WORKFLOW")?;
            let operation = &operations[0];
            let command = hex::encode(operation.command);
            need(
                original["command"].as_str() == Some(command.as_str()),
                "S28_BOB_RECONCILE_EXACT_COMMAND",
            )?;
            let context = self.a.f.genesis.ledger().context();
            let mut command_hash = Sha256::new();
            command_hash.update(b"CEC-PNDR-S25-NATIVE-COMMAND\x01");
            command_hash.update(context.network);
            command_hash.update(self.a.f.genesis.ledger().genesis_hash());
            command_hash.update(hash(&self.card(2, 1)?.0)?);
            command_hash.update(operation.command);
            need(
                operation.native_command == <[u8; 32]>::from(command_hash.finalize()),
                "S28_BOB_RECONCILE_NATIVE_COMMAND",
            )?;
            need(
                operation.quote.amount == self.amount(2)?
                    && operation.quote.fee == self.a.f.genesis.ledger().descriptor().fee()
                    && operation.quote.root_hex == self.card(3, 1)?.0
                    && operation.quote.memo == "local current payment"
                    && operation.quote.request_id.is_none(),
                "S28_BOB_RECONCILE_EXACT_QUOTE",
            )?;
            report["workflow_command"] = json!(command);
            report["native_command"] = json!(hex::encode(operation.native_command));
            report["quote_sha256"] = json!(hex::encode(Sha256::digest(check(
                serde_json::to_vec(&operation.quote),
                "S28_BOB_RECONCILE_QUOTE"
            )?)));
            let dispatched = check(
                owner
                    .wallet
                    .pndr_owner_proof_dispatched(operation.native_command),
                "S28_BOB_RECONCILE_DISPATCH",
            )?;
            report["proof_dispatched"] = json!(dispatched);
            let outbox = check(
                owner.wallet.store.pndr_outbox(&operation.native_command),
                "S28_BOB_RECONCILE_OUTBOX",
            )?;
            report["outbox_present"] = json!(outbox.is_some());
            let intent_state = check(
                owner.wallet.store.intent_state(&operation.native_command),
                "S28_BOB_RECONCILE_INTENT_STATE",
            )?;
            report["intent_state"] = json!(match &intent_state {
                Some(crate::wallet_store::IntentState::Prepared) => "prepared",
                Some(crate::wallet_store::IntentState::Proved { .. }) => "proved",
                None => "missing",
            });
            // Inspect each individual frame: aggregate pndr_frames(None) alone
            // cannot distinguish a missing pair from a partially retained set.
            let mut frame_states = ["unread"; 4];
            for (index, (output, purpose)) in [
                (0, Purpose::Note),
                (0, Purpose::LaterReference),
                (1, Purpose::Note),
                (1, Purpose::LaterReference),
            ]
            .into_iter()
            .enumerate()
            {
                frame_states[index] =
                    match owner
                        .wallet
                        .store
                        .pndr_frame(&operation.native_command, output, purpose)
                    {
                        Ok(None) => "missing",
                        Ok(Some(bytes)) => {
                            if cec_crypto::pndr_nd1::parse_frame(&bytes, purpose)
                                .map_err(|_| "S28_BOB_RECONCILE_FRAME")?
                                .policy
                                == cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2
                            {
                                "padded_v2"
                            } else {
                                "other_policy"
                            }
                        }
                        Err(_) => "invalid",
                    };
                report["delivery_frames"] = json!(frame_states);
            }
            let complete_frames = frame_states.iter().all(|state| *state == "padded_v2");
            report["delivery_frames_complete"] = json!(complete_frames);
            if complete_frames {
                let frames = check(
                    owner.wallet.store.pndr_frames(&operation.native_command),
                    "S28_BOB_RECONCILE_FRAME_IDENTITIES",
                )?
                .ok_or("S28_BOB_RECONCILE_FRAME_IDENTITIES")?;
                report["frame_identities"] = signed_frame_identities(&frames)?;
            }
            report["classification"] = json!(if outbox.is_none() {
                "NO_SIGNED_OUTBOX"
            } else if complete_frames {
                "SIGNED_COMPLETE_CANDIDATE_UNVERIFIED"
            } else {
                "SIGNED_INCOMPLETE_DELIVERY_FRAMES"
            });
            report["retained_frame_count"] = json!(
                frame_states
                    .iter()
                    .filter(|state| **state == "padded_v2")
                    .count()
            );
            let outbox = outbox.ok_or("S28_BOB_RECONCILE_SIGNED_OUTBOX_MISSING")?;
            report["outbox_bytes_retained"] = json!(true);
            report["transaction"] = json!(hex::encode(outbox.tx));
            report["native_bytes_sha256"] = json!(hex::encode(Sha256::digest(&outbox.bytes)));
            need(
                dispatched
                    && outbox.command == operation.native_command
                    && matches!(intent_state, Some(crate::wallet_store::IntentState::Proved { tx }) if tx == outbox.tx),
                "S28_BOB_RECONCILE_SIGNED_BINDING",
            )?;
            let intent = check(
                owner.wallet.store.intent_data(&operation.native_command),
                "S28_BOB_RECONCILE_INTENT",
            )?;
            let received: Value = check(
                serde_json::from_slice(&read_private(&self.root.join("received-2.json"), 65536)?),
                "S28_BOB_RECONCILE_RECEIVED",
            )?;
            let nf = hash(
                received["nullifier"]
                    .as_str()
                    .ok_or("S28_BOB_RECONCILE_RECEIVED")?,
            )?;
            let alice: Value = check(
                serde_json::from_slice(&read_private(&self.root.join("submitted-1.json"), 65536)?),
                "S28_BOB_RECONCILE_ALICE",
            )?;
            let alice_tx = hash(
                alice["transaction"]
                    .as_str()
                    .ok_or("S28_BOB_RECONCILE_ALICE")?,
            )?;
            let note = check(
                owner.wallet.store.note_data(&nf),
                "S28_BOB_RECONCILE_SOURCE_NOTE",
            )?
            .ok_or("S28_BOB_RECONCILE_SOURCE_NOTE")?;
            need(
                intent.original.is_none()
                    && intent.inputs == vec![nf]
                    && intent.amount == operation.quote.amount
                    && note.origin == alice_tx
                    && !note.internal
                    && note.value == self.amount(1)?
                    && received["transaction"].as_str() == Some(hex::encode(alice_tx).as_str())
                    && check(
                        owner.view.applied(&alice_tx),
                        "S28_BOB_RECONCILE_SOURCE_INCLUDED",
                    )?
                    .is_some()
                    && check(
                        owner
                            .view
                            .commitment(note.position.ok_or("S28_BOB_RECONCILE_SOURCE_POSITION")?),
                        "S28_BOB_RECONCILE_SOURCE_COMMITMENT",
                    )? == note.commitment,
                "S28_BOB_RECONCILE_EXACT_RECEIVED_INPUT",
            )?;
            report["exact_received_input"] = json!(true);
            let parsed = check(
                cec_crypto::pndr_public::parse(&outbox.bytes),
                "S28_BOB_RECONCILE_NATIVE_PARSE",
            )?;
            need(
                check(
                    owner.view.accepted_root(&parsed.effects.anchor),
                    "S28_BOB_RECONCILE_ANCHOR",
                )?,
                "S28_BOB_RECONCILE_ANCHOR",
            )?;
            let payment_context = cec_crypto::PaymentContext {
                network_id: context.network,
                config_hash: context.config,
                profile_id: context.profile,
                fee: self.a.f.genesis.ledger().descriptor().fee(),
            };
            let checked = self
                .a
                .f
                .genesis
                .crypto()
                .verify_checked_payment(
                    &outbox.bytes,
                    &payment_context,
                    &owner.view.genesis_hash(),
                    &[parsed.effects.anchor],
                    owner.view.network_descriptor().payment_profile(),
                )
                .map_err(|_| "S28_BOB_RECONCILE_NATIVE_VERIFY")?;
            let native = check(
                owner.wallet.store.operation(&outbox.tx),
                "S28_BOB_RECONCILE_NATIVE_OPERATION",
            )?
            .ok_or("S28_BOB_RECONCILE_NATIVE_OPERATION")?;
            need(
                checked.kind() == cec_crypto::PaymentKind::Ordinary
                    && *checked.tx_id() == outbox.tx
                    && parsed.effects.id() == outbox.eid
                    && *checked.nullifiers() == native.candidate_scope
                    && native.owned_real_inputs == vec![nf]
                    && native.original.is_none()
                    && checked.nullifiers().contains(&nf),
                "S28_BOB_RECONCILE_NATIVE_BINDING",
            )?;
            report["native_bytes_verified"] = json!(true);
            report["signed_state_known"] = json!(true);
            let applied = check(owner.view.applied(&outbox.tx), "S28_BOB_RECONCILE_APPLIED")?;
            report["local_verified_prefix_included"] = json!(applied.is_some());
            let spent = check(owner.view.spend(&nf), "S28_BOB_RECONCILE_SPEND")?;
            let sealed = check(owner.view.sealed_by(&nf), "S28_BOB_RECONCILE_SEALED")?;
            let lock = check(owner.wallet.store.lock_data(&nf), "S28_BOB_RECONCILE_LOCK")?;
            let (_, all_locks) = check(
                owner.wallet.store.inspection_notes_and_locks(),
                "S28_BOB_RECONCILE_ALL_LOCKS",
            )?;
            report["owned_lock_count"] = json!(all_locks.len());
            report["received_input_unspent"] = json!(spent.is_none());
            report["received_input_unsealed"] = json!(sealed.is_none());
            let lock_ok = if applied.is_some() {
                lock.is_none()
                    && all_locks.is_empty()
                    && spent == Some(outbox.tx)
                    && check(
                        owner.wallet.store.state_data(&outbox.tx),
                        "S28_BOB_RECONCILE_CHECKPOINTED",
                    )?
                    .is_some_and(|state| state.state == CurrentState::Checkpointed)
            } else {
                spent.is_none()
                    && sealed.is_none()
                    && all_locks.len() == 1
                    && lock.is_some_and(|lock| {
                        lock.original == outbox.tx && lock.current_child.is_none()
                    })
            };
            report["signed_lock_disposition_valid"] = json!(lock_ok);
            // These are hashes of original client DATA only. No active client,
            // receipt reset, delivery, or re-confirmation happens in this phase.
            for (kind, suffix) in [("request", "request.json"), ("receipt", "receipt.json")] {
                let raw = read_private(
                    &self.root.join("c2").join(format!("{command}.{suffix}")),
                    128 * 1024,
                )?;
                report[format!("original_client_{kind}_sha256")] =
                    json!(hex::encode(Sha256::digest(&*raw)));
            }
            let now = check(
                self.services(&config)?.trusted_now(),
                "S28_BOB_RECONCILE_CLOCK",
            )?;
            report["quote_expired_at_reconciliation"] = json!(now >= operation.quote.valid_until);
            check(
                owner.wallet.store.check_joint_selection(selected),
                "S28_BOB_RECONCILE_SELECTION_UNCHANGED",
            )?;
            need(lock_ok, "S28_BOB_RECONCILE_LOCK_DISPOSITION")?;
            need(complete_frames, "S28_BOB_RECONCILE_PARTIAL_DELIVERY_FRAMES")?;
            if let Some(baseline) = baseline {
                require_unapplied_signed_candidate(&mut owner.view, outbox.tx)?;
                let transition = signed_selection_transition(
                    &mut owner.wallet.store,
                    operation.native_command,
                    baseline,
                )?;
                let mut exact = report.clone();
                exact["status"] = json!("PASS");
                exact["signed_candidate_material_complete"] = json!(true);
                exact["selection_transition"] = transition.clone();
                need(
                    signed_resume_material_matches(baseline, &exact),
                    "S28_SIGNED_PRECALL_MATERIAL_CHANGED",
                )?;
                report["selection_transition"] = transition;
                let services = self.services(&config)?;
                let admission_stage = retained_admission_from_environment()?;
                let index_value = std::env::var("CEC_PNDR_S28_CONTINUATION_INDEX")
                    .map(Some)
                    .or_else(|error| match error {
                        std::env::VarError::NotPresent => Ok(None),
                        _ => Err("S28_CONTINUATION_INDEX"),
                    })?;
                let label = format!(
                    "bob-resume-signed-{:02}",
                    continuation_index(index_value.as_deref())?
                );
                let admission = retained_preconfirm_protection(
                    &services,
                    &mut owner.wallet,
                    &mut owner.view,
                    operation,
                    |admission, initial| {
                        need(
                            admission.admitted_head == Some(selected)
                                && admission.admission_commitment.is_some(),
                            "S28_SIGNED_PRECALL_FUNDING_BINDING",
                        )?;
                        save(
                            &self
                                .root
                                .join(format!("{label}-precall-protection-intent.json")),
                            &json!({
                            "schema":"cec-pndr-s28-precall-protection-intent-v1", "selected_head":hex::encode(selected),
                            "native_command":hex::encode(operation.native_command),"transaction":hex::encode(outbox.tx),
                            "funding_workload_commitment":admission.admission_commitment.map(hex::encode),
                            "retained_admission_stage":admission_stage.label(),
                            "initial_protection_previously_recorded":initial,"financial_confirm_release_authority":"NONE",
                            "action":"EXACT_RETAINED_OBJECT_PROTECTION_AND_FRESH_CHALLENGE_ONLY"}),
                        )
                    },
                )?;
                report["precall_current_authority_protection_verified"] = json!(true);
                report["precall_admission_stage"] = json!(admission_stage.label());
                report["precall_funding_workload_commitment"] =
                    json!(admission.admission_commitment.map(hex::encode));
            }
            retained_operation = Some(operation.clone());
            report["status"] = json!("PASS");
            report["signed_candidate_material_complete"] = json!(true);
            report["classification"] = json!(if applied.is_some() {
                "LOCALLY_CHECKPOINTED_NO_RELEASE"
            } else {
                "SIGNED_COMPLETE_AWAITING_SEPARATE_NATIVE_EFFECT_RECONCILIATION"
            });
            Ok(())
        })();
        if let Err(stage) = result {
            report["failure_stage"] = json!(stage);
        }
        (report, result, retained_operation)
    }

    fn resume_bob_signed(&self, target: u64) -> Check {
        need(
            self.root
                == Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/run-04"),
            "S28_SIGNED_RESUME_ROOT",
        )?;
        need(
            matches!(std::fs::symlink_metadata(self.root.join("submitted-2.json")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S28_SIGNED_RESUME_SUBMITTED_ALREADY_EXISTS",
        )?;
        let index_value = std::env::var("CEC_PNDR_S28_CONTINUATION_INDEX")
            .map(Some)
            .or_else(|error| match error {
                std::env::VarError::NotPresent => Ok(None),
                _ => Err("S28_CONTINUATION_INDEX"),
            })?;
        let label = format!(
            "bob-resume-signed-{:02}",
            continuation_index(index_value.as_deref())?
        );
        let classification_bytes =
            read_private(&self.root.join("bob-reconcile-signed-01.json"), 65536)?;
        let classification_sha256 = hex::encode(Sha256::digest(&*classification_bytes));
        let original: Value = check(
            serde_json::from_slice(&classification_bytes),
            "S28_SIGNED_RESUME_CLASSIFICATION",
        )?;
        let prospective_effects = self
            .root
            .join("bob-native-effect-reconciliation-current.json");
        let effects_path = match std::fs::symlink_metadata(&prospective_effects) {
            Ok(_) => prospective_effects,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.root.join("bob-native-effect-reconciliation.json")
            }
            Err(_) => return Err("S28_SIGNED_RESUME_PARENT_GATE_METADATA"),
        };
        let effects_bytes = read_private(&effects_path, 65536)?;
        let effects_sha256 = hex::encode(Sha256::digest(&*effects_bytes));
        let effects: Value = check(
            serde_json::from_slice(&effects_bytes),
            "S28_SIGNED_RESUME_PARENT_GATE",
        )?;
        // A reviewed controller prerequisite describes only its verified prefix.
        // It is neither native non-inclusion nor permission to release bytes.
        need(
            signed_resume_parent_gate(&effects, &original, &classification_sha256),
            "S28_SIGNED_RESUME_PARENT_GATE",
        )?;
        let (current, inspected, operation) =
            self.inspect_bob_signed_against(Some(&original), target);
        save(&self.root.join(format!("{label}-material.json")), &current)?;
        inspected?;
        need(
            signed_resume_material_matches(&original, &current),
            "S28_SIGNED_RESUME_MATERIAL_CHANGED",
        )?;
        let operation = operation.ok_or("S28_SIGNED_RESUME_EXACT_OPERATION")?;
        let command = hex::encode(operation.command);
        let config = self.config(2, target, true, true)?;
        let request_path = self.root.join("c2").join(format!("{command}.request.json"));
        let receipt_path = self.root.join("c2").join(format!("{command}.receipt.json"));
        let original_request = hex::encode(Sha256::digest(
            read_private(&request_path, 128 * 1024)?.as_slice(),
        ));
        let original_receipt = hex::encode(Sha256::digest(
            read_private(&receipt_path, 128 * 1024)?.as_slice(),
        ));
        need(
            current["original_client_request_sha256"] == original_request
                && current["original_client_receipt_sha256"] == original_receipt,
            "S28_SIGNED_RESUME_ORIGINAL_CLIENT_DATA",
        )?;
        let deferred_native_start = native_ready_gate_enabled()?;
        match std::env::var("CEC_PNDR_S28_NATIVE_HANDOFF") {
            Err(std::env::VarError::NotPresent) if !deferred_native_start => (),
            Ok(value) if value == "1" => {
                // Check reconnect identity before advertising readiness. The
                // signal schedules work only; the backend rechecks authority.
                let client = check(
                    RuntimeClient::open(&self.root.join("o2.sock"), &self.root.join("c2")),
                    "S28_SIGNED_HANDOFF_CLIENT",
                )?;
                let _ = exact_retained_confirmation(&client, &command, &operation.quote)?;
                need(
                    hex::encode(Sha256::digest(
                        read_private(&request_path, 128 * 1024)?.as_slice(),
                    )) == original_request
                        && hex::encode(Sha256::digest(
                            read_private(&receipt_path, 128 * 1024)?.as_slice(),
                        )) == original_receipt,
                    "S28_SIGNED_HANDOFF_CLIENT_CHANGED",
                )?;
                let ready_path = self.root.join(format!("{label}-precall-ready.json"));
                let ready = json!({"schema":"cec-pndr-s28-precall-ready-v1", "label":label,
                    "retained_admission_stage":current["precall_admission_stage"],
                    "transaction":current["transaction"],"native_bytes_sha256":current["native_bytes_sha256"],
                    "material_sha256":hex::encode(Sha256::digest(read_private(&self.root.join(format!("{label}-material.json")),65536)?.as_slice())),
                    "original_client_request_sha256":original_request,"original_client_receipt_sha256":original_receipt,
                    "verified_target":target,"confirm_calls":0,"release_authority":"NONE"});
                publish_handoff(&ready_path, &ready)?;
                let ready_sha256 =
                    hex::encode(Sha256::digest(read_private(&ready_path, 65536)?.as_slice()));
                let signal_path = self.root.join(format!("{label}-native-handoff.json"));
                let end = self.observation_deadline(300)?;
                let proceed = loop {
                    need(Instant::now() < end, "S28_SIGNED_NATIVE_HANDOFF_DEADLINE")?;
                    match std::fs::symlink_metadata(&signal_path) {
                        Ok(_) => {
                            let signal: Value = check(
                                serde_json::from_slice(&read_private(&signal_path, 65536)?),
                                "S28_SIGNED_NATIVE_HANDOFF_ENCODING",
                            )?;
                            break private_preparation_handoff(
                                &signal,
                                &ready_sha256,
                                &current,
                                deferred_native_start,
                            )?;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            std::thread::sleep(Duration::from_millis(25))
                        }
                        Err(_) => return Err("S28_SIGNED_NATIVE_HANDOFF_FILE"),
                    }
                };
                if !proceed {
                    return save(
                        &self.root.join(format!("{label}-no-confirm.json")),
                        &json!({
                        "schema":"cec-pndr-s28-native-handoff-observe-v1","transaction":current["transaction"],
                        "native_bytes_sha256":current["native_bytes_sha256"],"confirm_calls":0,
                        "financial_actor_started":false,"next":"AUTHENTICATED_INCLUSION_RECONCILIATION",
                        "release_authority":"NONE"}),
                    );
                }
            }
            _ => return Err("S28_SIGNED_NATIVE_HANDOFF_ENVIRONMENT"),
        }
        let action = self.actor(2, config.clone(), &label, |client, actor| {
            // load must succeed BEFORE retain: missing client reconnect DATA
            // must never silently become a newly created retained request.
            let (retained, exact_confirm) = exact_retained_confirmation(client, &command, &operation.quote)?;
            need(check(client.request_file(&retained), "S28_SIGNED_RESUME_REQUEST_PATH")? == request_path
                && check(client.receipt_file(&retained), "S28_SIGNED_RESUME_RECEIPT_PATH")? == receipt_path,
                "S28_SIGNED_RESUME_CLIENT_BINDING")?;
            need(hex::encode(Sha256::digest(read_private(&request_path, 128 * 1024)?.as_slice())) == original_request
                && hex::encode(Sha256::digest(read_private(&receipt_path, 128 * 1024)?.as_slice())) == original_receipt,
                "S28_SIGNED_RESUME_CLIENT_DATA_CHANGED")?;
            let observation_end = self.observation_deadline(300)?;
            // Append-only operator intent precedes the ONE explicitly reviewed
            // same-Confirm call. The ordinary deliver_once receipt is untouched.
            save(&self.root.join(format!("{label}-intent.json")), &json!({
                "schema":"cec-pndr-s28-signed-operator-resume-intent-v1",
                "scope":"ONE_EXACT_RETAINED_CONFIRM_NO_PROOF_OR_SEAL",
                "retained_admission_stage":current["precall_admission_stage"],
                "command":command, "native_command":hex::encode(operation.native_command),
                "transaction":current["transaction"], "native_bytes_sha256":current["native_bytes_sha256"],
                "classification_sha256":classification_sha256, "parent_effects_sha256":effects_sha256,
                "request_sha256":retained.request_sha256_hex(), "original_client_request_sha256":original_request,
                "original_client_receipt_sha256":original_receipt, "confirm_calls_authorized":1,
                "proof_jobs_required":0, "retained_padded_frames":4, "release_authority":"NONE",
            }))?;
            let mut diagnostics = ObservationDiagnostics::default();
            let call_start = Instant::now();
            let reply = crate::runtime_ipc::call(&self.root.join("o2.sock"), exact_confirm)
                .map_err(|_| crate::runtime_client::ClientError::UnknownQueryOriginal);
            diagnostics.record("SIGNED_OPERATOR_CONFIRM", &reply, call_start.elapsed());
            diagnostics.summary("SIGNED_OPERATOR_CONFIRM");
            let reply = match reply {
                Ok(reply) => reply,
                Err(error) => {
                    transient_observation_error(error)?;
                    let mut reply = crate::runtime_ipc::RuntimeResponse::new(ResponseStatus::Unknown);
                    reply.error_code = Some(crate::runtime_ipc::ResponseCode::QueryCommand);
                    reply.command_id = Some(command.clone());
                    reply
                }
            };
            save(&self.root.join(format!("{label}-reply.json")), &json!({
                "schema":"cec-pndr-s28-signed-operator-resume-reply-v1",
                "status":reply.status, "error_code":reply.error_code,
                "confirm_calls":1, "original_receipt_replaced":false,
            }))?;
            confirmation_observation(&reply, &command)?;
            self.wait_for_checkpoint(2, &config, client, actor, &retained, &command,
                observation_end, Some(current["transaction"].as_str().ok_or("S28_SIGNED_RESUME_EXACT_TRANSACTION")?))
        });
        // Preserve the original DATA even when the actual resumed action fails.
        need(
            hex::encode(Sha256::digest(
                read_private(&request_path, 128 * 1024)?.as_slice(),
            )) == original_request
                && hex::encode(Sha256::digest(
                    read_private(&receipt_path, 128 * 1024)?.as_slice(),
                )) == original_receipt,
            "S28_SIGNED_RESUME_ORIGINAL_RECEIPT_CHANGED",
        )?;
        // Startup can fail before an actor report exists. Preserve the actual
        // failure after checking original client DATA, instead of masking it
        // with a read of an output the actor never produced.
        action?;
        let actor: Value = check(
            serde_json::from_slice(&read_private(
                &self.root.join(format!("{label}-actor.json")),
                65536,
            )?),
            "S28_SIGNED_RESUME_ACTOR_REPORT",
        )?;
        need(
            actor["proof_jobs_started"].as_u64() == Some(0)
                && actor["terminal_error"].is_null()
                && actor["worker_failures"].as_u64() == Some(0),
            "S28_SIGNED_RESUME_ZERO_PROOF_AND_HEALTH",
        )?;
        self.capture_checkpointed_sender(2, &config, Some(&current))
    }

    fn resume_alice_finish(&self, target: u64) -> Check {
        use cec_core::pndr_publication::S28Local;
        // This selector changes only new resume evidence names, never authority,
        // keys, transaction identity, runtime settings or completion budgets.
        let index_value = std::env::var("CEC_PNDR_S28_CONTINUATION_INDEX")
            .map(Some)
            .or_else(|error| match error {
                std::env::VarError::NotPresent => Ok(None),
                _ => Err("S28_CONTINUATION_INDEX"),
            })?;
        let index = continuation_index(index_value.as_deref())?;
        let label = if index == 1 {
            "alice-resume-finish".to_owned()
        } else {
            format!("alice-resume-finish-{index:02}")
        };
        let admission_name = if index == 1 {
            "alice-resume-completion-admission.json".to_owned()
        } else {
            format!("alice-resume-completion-admission-{index:02}.json")
        };
        let config = self.config(1, target, true, true)?;
        {
            // Open the retained publication before admitting any additional
            // work. This branch cannot create or dispatch a financial attempt.
            let mut owner = self.published(1, &config)?;
            let submitted: Value = check(
                serde_json::from_slice(&read_private(&self.root.join("submitted-1.json"), 65536)?),
                "S28_RESUME_SUBMITTED",
            )?;
            let tx = hash(
                submitted["transaction"]
                    .as_str()
                    .ok_or("S28_RESUME_SUBMITTED")?,
            )?;
            let operations = check(
                owner
                    .wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S28_RESUME_WORKFLOW",
            )?;
            need(operations.len() == 1, "S28_RESUME_EXACT_WORKFLOW")?;
            let operation = &operations[0];
            need(
                Some(hex::encode(operation.command).as_str()) == submitted["command"].as_str(),
                "S28_RESUME_EXACT_WORKFLOW",
            )?;
            let outbox = check(
                owner.wallet.store.pndr_outbox(&operation.native_command),
                "S28_RESUME_OUTBOX",
            )?
            .ok_or("S28_RESUME_OUTBOX")?;
            need(
                outbox.command == operation.native_command
                    && outbox.tx == tx
                    && check(owner.view.applied(&tx), "S28_RESUME_APPLIED")?.is_some()
                    && check(
                        owner.wallet.store.state_data(&tx),
                        "S28_RESUME_CHECKPOINTED",
                    )?
                    .is_some_and(|state| state.state == CurrentState::Checkpointed),
                "S28_RESUME_EXACT_CHECKPOINTED_OUTBOX",
            )?;
            let selected = owner.view.selection_hash();
            check(
                owner.wallet.store.check_joint_selection(selected),
                "S28_RESUME_SELECTION",
            )?;
            let services = self.services(&config)?;
            let admission = services
                .preflight_retained_completion(
                    &mut owner.wallet,
                    &mut owner.view,
                    operation.native_command,
                    S28Local::MAX_SEND_PUBLICATIONS,
                )
                .map_err(|error| {
                    eprintln!("S28_RESUME_COMPLETION_ADMISSION class={error}");
                    "S28_RESUME_COMPLETION_ADMISSION"
                })?;
            need(
                admission.service_credit_authorization_verified
                    && admission.admitted_head == Some(selected)
                    && admission.admission_commitment.is_some()
                    && admission
                        .native_publications_observed
                        .checked_add(S28Local::MAX_SEND_PUBLICATIONS)
                        == Some(admission.native_publications_planned)
                    && admission.native_publications_planned <= S28Local::MAX_PUBLICATIONS
                    && admission
                        .service_prepaid
                        .iter()
                        .zip(admission.service_charge_upper)
                        .all(|(prepaid, charge)| *prepaid > 0 && charge <= *prepaid),
                "S28_RESUME_COMPLETION_CREDIT_AND_CAPACITY",
            )?;
            check(
                owner.wallet.store.check_joint_selection(selected),
                "S28_RESUME_SELECTION_UNCHANGED",
            )?;
            save(
                &self.root.join(admission_name),
                &json!({
                    "schema":"cec-pndr-s28-retained-completion-admission-v1",
                    "scope":"EXACT_CHECKPOINTED_ALICE_REMAINING_COMPLETION",
                    "admission_contract":"RETAINED_COMPLETION_CAP_V3_MODE_1",
                    "selected_head_verified":true, "checkpointed_outbox_verified":true,
                    "service_credit_authorization_verified":true,
                    "observed_publications":admission.native_publications_observed,
                    "remaining_publications_reserved":S28Local::MAX_SEND_PUBLICATIONS,
                    "planned_publications":admission.native_publications_planned,
                    "profile_max_publications":S28Local::MAX_PUBLICATIONS,
                    "admission_commitment":admission.admission_commitment.map(hex::encode),
                    "prepaid":admission.service_prepaid, "charge_upper":admission.service_charge_upper,
                    "sender_members_upper":admission.sender_members_upper,
                    "sender_sets_upper":admission.sender_sets_upper,
                    "sender_bytes_upper":admission.sender_bytes_upper,
                    "completion_reserve":admission.completion_reserve,
                }),
            )?;
        }
        self.observe(1, target, true, &label)
    }

    fn effect_descriptor(&self, leg: usize) -> Check<Value> {
        need((1..=2).contains(&leg), "S28_EFFECT_LEG")?;
        let submitted = self.root.join(format!("submitted-{leg}.json"));
        let mut descriptor: Value = match std::fs::symlink_metadata(&submitted) {
            Ok(_) => check(
                serde_json::from_slice(&read_private(&submitted, 65536)?),
                "S28_EFFECT_DESCRIPTOR",
            )?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && leg == 2 => {
                let value: Value = check(
                    serde_json::from_slice(&read_private(
                        &self.root.join("bob-inclusion-reconciled.json"),
                        65536,
                    )?),
                    "S28_EFFECT_RECONCILED_DESCRIPTOR",
                )?;
                need(
                    value["schema"] == "cec-pndr-s28-verified-inclusion-descriptor-v1"
                        && value["release_authority"] == "NONE"
                        && value["inclusion_height"].as_u64().is_some_and(|height| {
                            height > 0
                                && value["verified_through"]
                                    .as_u64()
                                    .is_some_and(|through| through >= height)
                        })
                        && value["sources"]
                            .as_array()
                            .is_some_and(|sources| sources.len() == 9),
                    "S28_EFFECT_RECONCILED_BINDING",
                )?;
                value
            }
            Err(_) => return Err("S28_EFFECT_DESCRIPTOR"),
        };
        let command = descriptor["command"].as_str().ok_or("S28_EFFECT_COMMAND")?;
        need(api::hex_id(command, 32), "S28_EFFECT_COMMAND")?;
        hash(
            descriptor["transaction"]
                .as_str()
                .ok_or("S28_EFFECT_TRANSACTION")?,
        )?;
        if leg == 2 {
            let original: Value = check(
                serde_json::from_slice(&read_private(
                    &self.root.join("bob-reconcile-signed-01.json"),
                    65536,
                )?),
                "S28_EFFECT_CANDIDATE",
            )?;
            need(
                descriptor["transaction"] == original["transaction"]
                    && descriptor["command"] == original["workflow_command"],
                "S28_EFFECT_EXACT_RETAINED_BOB",
            )?;
            if descriptor["schema"] == "cec-pndr-s28-verified-inclusion-descriptor-v1" {
                need(
                    descriptor["native_bytes_sha256"] == original["native_bytes_sha256"]
                        && descriptor["native_command"] == original["native_command"],
                    "S28_EFFECT_EXACT_RETAINED_BOB",
                )?;
            }
            descriptor["native_bytes_sha256"] = original["native_bytes_sha256"].clone();
            descriptor["native_command"] = original["native_command"].clone();
        }
        Ok(descriptor)
    }

    fn bind_bob_included(&self, target: u64) -> Check {
        let descriptor = self.effect_descriptor(2)?;
        need(
            descriptor["schema"] == "cec-pndr-s28-verified-inclusion-descriptor-v1",
            "S28_INCLUDED_RECONCILED_SOURCE",
        )?;
        let tx = hash(
            descriptor["transaction"]
                .as_str()
                .ok_or("S28_EFFECT_TRANSACTION")?,
        )?;
        let config = self.config(2, target, true, true)?;
        let mut owner = self.published(2, &config)?;
        let operations = check(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S28_INCLUDED_WORKFLOW",
        )?;
        need(
            operations.len() == 1
                && descriptor["command"] == hex::encode(operations[0].command)
                && descriptor["native_command"] == hex::encode(operations[0].native_command),
            "S28_INCLUDED_EXACT_WORKFLOW",
        )?;
        let command = operations[0].native_command;
        check(
            self.services(&config)?.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                target,
                Instant::now() + Duration::from_secs(120),
            ),
            "S28_INCLUDED_ADVANCE_HISTORY",
        )?;
        let outbox = check(
            owner.wallet.store.pndr_outbox(&command),
            "S28_INCLUDED_OUTBOX",
        )?
        .ok_or("S28_INCLUDED_OUTBOX")?;
        need(
            outbox.tx == tx
                && descriptor["native_bytes_sha256"] == hex::encode(Sha256::digest(&outbox.bytes))
                && owner.view.height() == target,
            "S28_INCLUDED_EXACT_CANDIDATE",
        )?;
        let applied = check(owner.view.applied(&tx), "S28_INCLUDED_APPLIED")?
            .ok_or("S28_INCLUDED_APPLIED")?;
        need(
            descriptor["inclusion_height"].as_u64() == Some(applied.0),
            "S28_INCLUDED_HEIGHT",
        )?;
        drop(check(
            owner.wallet.pndr_inspect_inclusion(
                &mut owner.view,
                &self.a.f.genesis.crypto(),
                command,
            ),
            "S28_INCLUDED_NATIVE_INCLUSION",
        )?);
        let baseline: Value = check(
            serde_json::from_slice(&read_private(
                &self.root.join("bob-reconcile-signed-01.json"),
                65536,
            )?),
            "S28_INCLUDED_ORIGINAL_DIAGNOSTIC",
        )?;
        let transition = signed_selection_transition_with_locks(
            &mut owner.wallet.store,
            command,
            &baseline,
            false,
        )?;
        save(
            &self.root.join("bob-included-selection-binding.json"),
            &transition,
        )?;
        let frames = check(
            owner.wallet.store.pndr_frames(&command),
            "S28_INCLUDED_FRAMES",
        )?
        .ok_or("S28_INCLUDED_FRAMES")?;
        let frame_identities = signed_frame_identities(&frames)?;
        drop(owner);
        self.capture_checkpointed_sender(2, &config, Some(&json!({"transaction":hex::encode(tx),
            "native_command":hex::encode(command),"native_bytes_sha256":descriptor["native_bytes_sha256"],
            "frame_identities":frame_identities})))?;
        save(
            &self.root.join("bob-included-control-binding.json"),
            &json!({
            "schema":"cec-pndr-s28-included-private-control-binding-v1", "status":"PASS",
            "effect_source":"bob-inclusion-reconciled.json", "verified_height":target,
            "actual_inclusion_height":applied.0,"actual_inclusion_index":applied.1,
            "native_inclusion_verified":true,"private_sender_controls_captured":true,
            "new_confirm_proof_seal_release":false,"submission_reply_reconstructed":false}),
        )
    }

    fn observe(&self, n: usize, target: u64, change: bool, label: &str) -> Check {
        let config = self.config(n, target, true, change)?;
        let parent = self.effect_descriptor(if change { n } else { n - 1 })?;
        let expected_tx = parent["transaction"]
            .as_str()
            .ok_or("S28_EFFECT_ID")?
            .to_owned();
        self.actor(n, config.clone(), label, |client, actor| {
            let mut status_diagnostics = ObservationDiagnostics::default();
            let mut discovery_diagnostics = ObservationDiagnostics::default();
            let call_start = Instant::now();
            let admission = client.discover_contact_payments(api::MAX_ACTIVITY);
            discovery_diagnostics.record("DISCOVERY", &admission, call_start.elapsed());
            let mut discovery_completed = discovery_observation(&check(admission, "S28_DISCOVERY_ADMISSION")?)?;
            let end = self.observation_deadline(180)?;
            let mut last_verified = 0;
            let mut last_private_scan = 0;
            let mut target_verified = false;
            let result = (|| -> Check {
                loop {
                    if actor.is_finished() || Instant::now() >= end {
                        eprintln!(
                            "S28_OBSERVE_WAIT target={target} verified={last_verified} legacy_private_scan={last_private_scan} target_verified={target_verified} discovery_completed={discovery_completed}"
                        );
                        return Err("S28_IMPORT_DEADLINE");
                    }
                    if !target_verified {
                        let call_start = Instant::now();
                        let response = client.status();
                        status_diagnostics.record("STATUS", &response, call_start.elapsed());
                        match response {
                            Ok(response) => {
                                need(response.status != ResponseStatus::Accepted, "S28_OBSERVE_STATUS_CONTRADICTION")?;
                                if poll_response(&response)? {
                                    let status = response.payload.ok_or("S28_OBSERVE_STATUS_PAYLOAD")?;
                                    need(status.valid() && response.contact_payment.is_none()
                                        && status.requested_target_height == Some(target)
                                        && !status.seed_only_guard && !status.contradiction_guard
                                        && status.verified_height <= target, "S28_OBSERVE_STATUS_CONTRADICTION")?;
                                    last_verified = status.verified_height;
                                    last_private_scan = status.private_scan_height;
                                    target_verified = pndr_target_status(&status, target);
                                }
                            }
                            Err(error) => transient_observation_error(error)?,
                        }
                    }
                    if target_verified {
                        // Latch the genuine target. Intervening Status commands
                        // would invalidate a late Discovery reply's exact key.
                        // The reply is synchronization DATA only; the direct
                        // published-wallet checks below remain mandatory.
                        if !discovery_completed {
                            let call_start = Instant::now();
                            let response = client.discover_contact_payments(api::MAX_ACTIVITY);
                            discovery_diagnostics.record("DISCOVERY", &response, call_start.elapsed());
                            match response {
                                Ok(response) => discovery_completed = discovery_observation(&response)?,
                                Err(error) => transient_observation_error(error)?,
                            }
                        }
                        if discovery_completed { return Ok(()); }
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            })();
            status_diagnostics.summary("STATUS");
            discovery_diagnostics.summary("DISCOVERY");
            result
        })?;
        let mut r = self.published(n, &config)?;
        let expected_id = hash(&expected_tx)?;
        need(r.view.height() == target, "S28_PNDR_SELECTED_TARGET")?;
        let inclusion = check(r.view.applied(&expected_id), "S28_PNDR_TARGET_INCLUSION")?
            .ok_or("S28_PNDR_TARGET_INCLUSION")?;
        let (notes, locks) = check(r.wallet.store.inspection_notes_and_locks(), "S28_NOTES")?;
        if !change {
            let tx = expected_id;
            let owned = notes
                .iter()
                .filter(|note| note.origin == tx && !note.internal)
                .collect::<Vec<_>>();
            need(
                owned.len() == 1 && owned[0].value == self.amount(n - 1)? && locks.is_empty(),
                "S28_RECIPIENT_OWNED_NOTE",
            )?;
            check(
                r.wallet.pndr_eligible(&mut r.view, owned[0].nullifier),
                "S28_RECIPIENT_WITNESS",
            )?;
            save(
                &self.root.join(format!("received-{n}.json")),
                &json!({"nullifier":hex::encode(owned[0].nullifier),"commitment":hex::encode(owned[0].commitment),"transaction":hex::encode(tx),"witness_eligible":true,"height":r.view.height()}),
            )?;
        } else {
            let operations = check(
                r.wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S28_TERMINAL_WORKFLOW",
            )?;
            need(operations.len() == 1, "S28_TERMINAL_EXACT_WORKFLOW")?;
            let operation = &operations[0];
            need(
                parent["command"].as_str() == Some(hex::encode(operation.command).as_str()),
                "S28_TERMINAL_EXACT_WORKFLOW",
            )?;
            let outbox = check(
                r.wallet.store.pndr_outbox(&operation.native_command),
                "S28_TERMINAL_OUTBOX",
            )?
            .ok_or("S28_TERMINAL_OUTBOX")?;
            need(
                outbox.command == operation.native_command
                    && outbox.tx == expected_id
                    && (n != 2
                        || parent["native_bytes_sha256"]
                            == hex::encode(Sha256::digest(&outbox.bytes)))
                    && check(
                        r.wallet.store.state_data(&expected_id),
                        "S28_TERMINAL_CHECKPOINTED",
                    )?
                    .is_some_and(|state| state.state == CurrentState::Checkpointed)
                    && check(
                        r.wallet
                            .store
                            .pndr_workflow_initial_protection(&operation.native_command),
                        "S28_TERMINAL_INITIAL_PROTECTION",
                    )?,
                "S28_TERMINAL_EXACT_CHECKPOINTED_PROTECTED",
            )?;
            // Use the same genuine native verifier as outgoing activity,
            // outside the IPC server's fixed 800ms actor-response window.
            // This proves inclusion; it does not qualify UI query latency.
            drop(
                r.wallet
                    .pndr_inspect_inclusion(
                        &mut r.view,
                        &self.a.f.genesis.crypto(),
                        operation.native_command,
                    )
                    .map_err(|error| {
                        eprintln!("S28_PNDR_OBSERVE stage=TERMINAL_NATIVE_INCLUSION class={error}");
                        "S28_TERMINAL_NATIVE_INCLUSION"
                    })?,
            );
            need(locks.is_empty(), "S28_TERMINAL_LOCKS")?;
            let tx = hash(&expected_tx)?;
            let change_notes = notes
                .iter()
                .filter(|note| note.origin == tx && note.internal)
                .collect::<Vec<_>>();
            let expected = self
                .amount(n - 1)?
                .checked_sub(self.amount(n)?)
                .and_then(|value| value.checked_sub(self.a.f.genesis.ledger().descriptor().fee()))
                .ok_or("S28_CHANGE_EXPECTATION")?;
            need(
                change_notes.len() == 1 && change_notes[0].value == expected && expected > 0,
                "S28_POSITIVE_EXACT_CHANGE",
            )?;
            check(
                r.wallet
                    .pndr_eligible(&mut r.view, change_notes[0].nullifier),
                "S28_CHANGE_WITNESS",
            )?;
        }
        save(
            &self.root.join(format!("{label}-pndr-target.json")),
            &json!({
                "schema":"cec-pndr-s28-target-observation-v1", "status":"PASS",
                "target_height":target, "verified_height":r.view.height(),
                "transaction":expected_tx, "included_height":inclusion.0,
                "included_index":inclusion.1, "sender_change":change,
                "exact_owned_note_and_value":true, "ordinary_pndr_eligibility":true,
                "legacy_global_private_scan_claimed":false,
                "synchronous_ui_query_qualified":false,
                "exact_checkpointed_outbox_and_initial_protection":change,
                "direct_sender_native_inclusion_verified":change,
            }),
        )?;
        Ok(())
    }
    fn accounting(&self, target: u64) -> Check {
        let first = self.effect_descriptor(1)?;
        let second = self.effect_descriptor(2)?;
        let txs = [
            hash(first["transaction"].as_str().ok_or("S28_EFFECT_ID")?)?,
            hash(second["transaction"].as_str().ok_or("S28_EFFECT_ID")?)?,
        ];
        need(txs[0] != txs[1], "S28_DISTINCT_EFFECTS")?;
        let fee = self.a.f.genesis.ledger().descriptor().fee();
        let mut total = 0u64;
        let mut owned_inputs = Vec::new();
        let mut rows = Vec::new();
        for n in 1..=3 {
            let config = self.config(n, target, true, n < 3)?;
            let mut r = self.published(n, &config)?;
            let services = self.services(&config)?;
            check(
                services.advance_history(
                    &mut r.wallet,
                    &mut r.view,
                    target,
                    Instant::now() + Duration::from_secs(120),
                ),
                "S28_FINAL_AUTHENTIC_HISTORY",
            )?;
            need(r.view.payment_count() == 2, "S28_EXACT_TWO_EFFECTS")?;
            let (notes, locks) = check(
                r.wallet.store.inspection_notes_and_locks(),
                "S28_FINAL_NOTES",
            )?;
            need(locks.is_empty(), "S28_FINAL_NO_LOCKS")?;
            let (status, _, _) = check(r.wallet.runtime_status(), "S28_FINAL_RUNTIME_STATE")?;
            need(
                status.active_ordinary == 0 && status.active_recovery == 0,
                "S28_FINAL_NO_PENDING_OPERATION",
            )?;
            let mut available = 0u64;
            let mut eligible = 0usize;
            for note in &notes {
                if check(r.view.spend(&note.nullifier), "S28_FINAL_SPENT_MARKER")?.is_none() {
                    check(
                        r.wallet.pndr_eligible(&mut r.view, note.nullifier),
                        "S28_FINAL_WITNESS",
                    )?;
                    available = available
                        .checked_add(note.value)
                        .ok_or("S28_FINAL_OVERFLOW")?;
                    eligible += 1;
                }
            }
            let expected = if n < 3 {
                self.amount(n - 1)?
                    .checked_sub(self.amount(n)?)
                    .and_then(|v| v.checked_sub(fee))
                    .ok_or("S28_FINAL_EXPECTATION")?
            } else {
                self.amount(2)?
            };
            need(
                available == expected && eligible == 1 && available > 0,
                "S28_FINAL_OWNERSHIP_AND_CHANGE",
            )?;
            total = total.checked_add(available).ok_or("S28_FINAL_OVERFLOW")?;
            let ops = check(
                r.wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S28_FINAL_OPERATIONS",
            )?;
            need(ops.len() == usize::from(n < 3), "S28_FINAL_OPERATION_COUNT")?;
            if n < 3 {
                let op = &ops[0];
                let intent = check(
                    r.wallet.store.intent_data(&op.native_command),
                    "S28_FINAL_INTENT",
                )?;
                need(intent.inputs.len() == 1, "S28_ONE_REAL_INPUT")?;
                owned_inputs.extend(intent.inputs.clone());
                need(
                    check(r.view.spend(&intent.inputs[0]), "S28_FINAL_REAL_SPEND")?
                        == Some(txs[n - 1]),
                    "S28_FINAL_REAL_INPUT_EFFECT",
                )?;
                let outbox = check(
                    r.wallet.store.pndr_outbox(&op.native_command),
                    "S28_FINAL_OUTBOX",
                )?
                .ok_or("S28_FINAL_OUTBOX")?;
                need(
                    outbox.tx == txs[n - 1]
                        && (n != 2
                            || second["native_bytes_sha256"]
                                == hex::encode(Sha256::digest(&outbox.bytes))),
                    "S28_FINAL_EXACT_OUTBOX",
                )?;
                need(
                    check(r.wallet.store.state_data(&txs[n - 1]), "S28_FINAL_STATE")?
                        .is_some_and(|s| s.state == CurrentState::Checkpointed),
                    "S28_FINAL_TERMINAL",
                )?;
            }
            rows.push(json!({"owner":n,"available":available,"eligible_notes":eligible,"locks":locks.len(),"operations":ops.len(),"height":r.view.height()}));
        }
        need(
            owned_inputs.len() == 2
                && owned_inputs[0] != owned_inputs[1]
                && total.checked_add(fee * 2) == Some(self.amount(0)?),
            "S28_CONSERVATION",
        )?;
        // Only the assertions above establish current accounting. A retained
        // report is accepted afterward solely when it describes that exact
        // revalidated result; its bytes are never replaced.
        let path = self.root.join("private-accounting.json");
        let current = json!({"height":target,"rows":rows,"issued":self.amount(0)?,"fees":fee*2,"available":total,"ordinary_effects":2,"real_inputs":2,"received_note_linkage":true,"terminal_change_eligible":true});
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => save(&path, &current),
            Ok(metadata) => {
                use std::os::unix::fs::MetadataExt;
                need(
                    metadata.is_file() && metadata.nlink() == 1,
                    "S28_FINAL_RETAINED_REPORT_METADATA",
                )?;
                let retained: Value = check(
                    serde_json::from_slice(&read_private(&path, 65536)?),
                    "S28_FINAL_RETAINED_REPORT_ENCODING",
                )?;
                need(retained == current, "S28_FINAL_RETAINED_REPORT_CHANGED")
            }
            Err(_) => Err("S28_FINAL_RETAINED_REPORT_METADATA"),
        }
    }
    fn retained_audit(&self) -> Check {
        let mut r = self.a.open(1)?;
        let operations = check(
            r.wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S28_RETAINED_WORKFLOW",
        )?;
        need(operations.len() == 1, "S28_RETAINED_EXACT_OPERATION")?;
        let command = operations[0].native_command;
        let outbox = check(r.wallet.store.pndr_outbox(&command), "S28_RETAINED_OUTBOX")?
            .ok_or("S28_RETAINED_OUTBOX")?;
        let candidate: [u8; 32] = Sha256::digest(&outbox.bytes).into();
        let frames = check(r.wallet.store.pndr_frames(&command), "S28_RETAINED_FRAMES")?;
        let inputs = check(r.wallet.store.intent_data(&command), "S28_RETAINED_INTENT")?.inputs;
        let (_, locks) = check(
            r.wallet.store.inspection_notes_and_locks(),
            "S28_RETAINED_LOCKS",
        )?;
        let published =
            check(r.wallet.store.joint_head(), "S28_RETAINED_HEAD")?.requires_publication_archive();
        need(
            !published
                && frames.as_ref().is_some_and(|f| f.len() == 2)
                && inputs.len() == 1
                && locks.len() == 1,
            "S28_RETAINED_PRE_BOOTSTRAP_STATE",
        )?;
        let before_head = check(r.wallet.store.joint_head(), "S28_RETAINED_HEAD")?
            .selection_hash()
            .map_err(|_| "S28_RETAINED_HEAD")?;
        let before_locks = Zeroizing::new(check(
            serde_json::to_vec(&locks),
            "S28_RETAINED_LOCK_ENCODING",
        )?);
        let before_intent = Zeroizing::new(check(
            serde_json::to_vec(&check(
                r.wallet.store.intent_data(&command),
                "S28_RETAINED_INTENT",
            )?),
            "S28_RETAINED_INTENT_ENCODING",
        )?);
        let before_operations = Zeroizing::new(check(
            serde_json::to_vec(&operations),
            "S28_RETAINED_WORKFLOW_ENCODING",
        )?);
        // New diagnostic controls from the retained signed rows. This does not
        // release, retry, reseal or replace the original operation.
        public_inspection::capture_sender(&self.a, &mut r, 0, command)?;
        let work = self.root.join("retained-state-audit-02");
        new_dir(&work)?;
        let archive = work.join("native.archive");
        let descriptor = check(
            pndr_recovery::export_joint(&mut r.wallet.store, &self.a.original(1)?, &archive),
            "S28_RETAINED_FULL_EXPORT",
        )?;
        write_private_new(
            &work.join("descriptor"),
            &check(descriptor.encode(), "S28_RETAINED_DESCRIPTOR")?,
        )?;
        let proof_dispatched = check(
            r.wallet.pndr_owner_proof_dispatched(command),
            "S28_RETAINED_PROOF_IDENTITY",
        )?;
        need(
            check(
                r.wallet.store.pndr_outbox(&command),
                "S28_RETAINED_UNCHANGED_OUTBOX",
            )?
            .is_some_and(|o| <[u8; 32]>::from(Sha256::digest(&o.bytes)) == candidate),
            "S28_RETAINED_UNCHANGED_OUTBOX",
        )?;
        let (_, after_locks) = check(
            r.wallet.store.inspection_notes_and_locks(),
            "S28_RETAINED_LOCKS",
        )?;
        need(
            check(r.wallet.store.pndr_frames(&command), "S28_RETAINED_FRAMES")? == frames
                && check(
                    serde_json::to_vec(&after_locks),
                    "S28_RETAINED_LOCK_ENCODING",
                )? == *before_locks
                && check(
                    serde_json::to_vec(&check(
                        r.wallet.store.intent_data(&command),
                        "S28_RETAINED_INTENT",
                    )?),
                    "S28_RETAINED_INTENT_ENCODING",
                )? == *before_intent
                && check(
                    serde_json::to_vec(&check(
                        r.wallet
                            .store
                            .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                        "S28_RETAINED_WORKFLOW",
                    )?),
                    "S28_RETAINED_WORKFLOW_ENCODING",
                )? == *before_operations
                && check(r.wallet.store.joint_head(), "S28_RETAINED_HEAD")?
                    .selection_hash()
                    .map_err(|_| "S28_RETAINED_HEAD")?
                    == before_head,
            "S28_RETAINED_UNCHANGED_STATE",
        )?;
        save(
            &self.root.join("retained-audit.json"),
            &json!({"signed_candidate_retained":true,"sealed_output_pairs":2,"sealed_frames":4,"input_locks":1,"proof_dispatched":proof_dispatched,"publication_enrolled":published,"archive_bytes":std::fs::metadata(&archive).map_err(|_|"S28_RETAINED_ARCHIVE")?.len(),"candidate_sha256_private":hex::encode(candidate),"selected_j5_plaintext_limit":1367352,"selected_snapshot_sealed_limit":851968,"candidate_frames_locks_intent_workflow_and_head_unchanged":true,"diagnostic_only_no_financial_retry":true}),
        )
    }
    fn privacy(&self, senders: usize, new_work: bool) -> Check {
        let selection = if new_work {
            "new-work-public-artifacts.json"
        } else {
            "public-artifacts.json"
        };
        let manifest: Value = check(
            serde_json::from_slice(&read_private(&self.root.join(selection), 128 * 1024)?),
            "S28_PUBLIC_SET",
        )?;
        let entries = manifest["artifacts"].as_array().ok_or("S28_PUBLIC_SET")?;
        need(
            !entries.is_empty() && entries.len() <= 640,
            "S28_PUBLIC_SET_BOUND",
        )?;
        let mut controls = Vec::new();
        for path in (1..=3)
            .map(|n| self.a.owner(n).join("privacy-enrollment.json"))
            .chain((0..senders).map(|h| self.a.f.cases.join(format!("privacy-send-{h}.json"))))
        {
            let corpus: Value = check(
                serde_json::from_slice(&read_private(&path, 512 * 1024)?),
                "S28_PRIVATE_CORPUS",
            )?;
            for value in corpus["values"].as_array().ok_or("S28_PRIVATE_CORPUS")? {
                let bytes: Vec<u8> =
                    check(serde_json::from_value(value.clone()), "S28_PRIVATE_CORPUS")?;
                need(
                    (8..=8192).contains(&bytes.len()),
                    "S28_PRIVATE_CORPUS_BOUND",
                )?;
                controls.push(bytes);
            }
        }
        // Include current root material for the two enrollment-only extra keys,
        // all contact issuer recovery and actual protected snapshot capsules.
        for n in 1..=3 {
            for role in [1, 2] {
                controls.push(
                    read_private(&self.a.owner(n).join(format!("issuer-{role}")), 32)?.to_vec(),
                );
                for name in ["delivery.public", "recovery.public", "key.cipher"] {
                    controls.push(
                        read_private(&self.a.owner(n).join(format!("role-{role}/{name}")), 65536)?
                            .to_vec(),
                    );
                }
            }
        }
        for n in 0..9 {
            let node = self.a.lab.join(format!("validators/v{n:03}"));
            for name in [
                "identity/cec-signing-key.bin",
                "transport-key.bin",
                "metrics-token",
            ] {
                controls.push(read_private(&node.join(name), 4096)?.to_vec());
            }
            for name in ["priv_validator_key.json", "node_key.json"] {
                let raw: Value = check(
                    serde_json::from_slice(&read_private(
                        &node.join("comet-home/config").join(name),
                        4096,
                    )?),
                    "S28_PRIVATE_NATIVE_KEY",
                )?;
                controls.push(check(
                    cec_api::decode(
                        raw["priv_key"]["value"]
                            .as_str()
                            .ok_or("S28_PRIVATE_NATIVE_KEY")?,
                        128,
                    ),
                    "S28_PRIVATE_NATIVE_KEY",
                )?);
            }
        }
        for endpoint in ["p", "q", "r"] {
            for serial in 1..=cec_core::pndr_publication::S28Local::MAX_PUBLICATIONS {
                for name in ["capsule", "control"] {
                    let path = self
                        .root
                        .join(endpoint)
                        .join(format!("send/native-{serial}/{name}"));
                    if path
                        .try_exists()
                        .map_err(|_| "S28_PRIVATE_RECOVERY_METADATA")?
                    {
                        controls.push(private_control_prefix(
                            &path,
                            cec_core::pndr_publication::Capacity::S28LocalV1.max_object(),
                        )?);
                    }
                }
            }
        }
        need(
            controls.len() <= 256 + 3 * cec_core::pndr_publication::S28Local::MAX_PUBLICATIONS * 2,
            "S28_CORPUS_COUNT",
        )?;
        let mut total = 0u64;
        for entry in entries {
            let relative = entry["path"].as_str().ok_or("S28_PUBLIC_SET")?;
            let path = Path::new(relative);
            need(
                !path.is_absolute()
                    && path
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                "S28_PUBLIC_PATH",
            )?;
            let raw = read_private(&self.root.join(path), 32 * 1024 * 1024)?;
            total += raw.len() as u64;
            need(total <= 128 * 1024 * 1024, "S28_PUBLIC_TOTAL_BOUND")?;
            need(
                hex::encode(Sha256::digest(raw.as_slice()))
                    == entry["sha256"].as_str().ok_or("S28_PUBLIC_PIN")?,
                "S28_PUBLIC_PIN",
            )?;
            public_inspection::scan_bytes(&raw, &controls)?;
            if entry["kind"] == "json" {
                let value: Value = check(serde_json::from_slice(&raw), "S28_PUBLIC_JSON")?;
                public_inspection::scan_json(&value, &controls)?;
            }
        }
        save(
            &self.root.join(if new_work {
                "new-work-privacy-result.json"
            } else {
                "privacy-result.json"
            }),
            &json!({"status":"PASS","selected_artifacts":entries.len(),"bytes_scanned":total,"private_controls":controls.len(),"recipient_change_recovery_checked":true,"base_genesis_prescribed_ciphertext_allowed":true}),
        )
    }
}

#[test]
fn pndr_observation_requires_verified_target_and_completed_discovery() {
    use crate::runtime_ipc::{RuntimeResponse, StatusPayload, SyncPhase};
    assert_eq!(continuation_index(None).unwrap(), 1);
    assert_eq!(continuation_index(Some("2")).unwrap(), 2);
    assert_eq!(continuation_index(Some("4294967295")).unwrap(), u32::MAX);
    for value in ["", "0", "-1", "two", "4294967296", "../2"] {
        assert!(continuation_index(Some(value)).is_err());
    }

    let mut status = StatusPayload {
        generation: 1,
        verified_height: 7,
        private_scan_height: 0,
        pending_commands: 0,
        active_recovery_roots: 0,
        policy_enabled: false,
        paused: false,
        sync_phase: SyncPhase::Cached,
        seed_only_guard: false,
        contradiction_guard: false,
        requested_target_height: Some(7),
        untrusted_target_height: Some(99),
    };
    // A PNDR per-delivery import need not claim a Legacy global private scan.
    assert!(pndr_target_status(&status, 7));
    status.verified_height = 6;
    assert!(!pndr_target_status(&status, 7));
    status.verified_height = 7;
    status.requested_target_height = Some(6);
    assert!(!pndr_target_status(&status, 7));
    status.requested_target_height = None;
    assert!(!pndr_target_status(&status, 7));
    status.requested_target_height = Some(7);
    status.seed_only_guard = true;
    assert!(!pndr_target_status(&status, 7));
    status.seed_only_guard = false;
    status.contradiction_guard = true;
    assert!(!pndr_target_status(&status, 7));
    let mut discovery = RuntimeResponse::new(ResponseStatus::Accepted);
    assert!(!completed_discovery(&discovery));
    discovery.contact_payment = Some(Response::Discovery {
        new_requests: 0,
        new_payments: 1,
    });
    assert!(!completed_discovery(&discovery));
    discovery.status = ResponseStatus::Observed;
    assert!(completed_discovery(&discovery));
    discovery.contact_payment = None;
    assert!(!completed_discovery(&discovery));
    assert!(discovery_observation(&discovery).is_err());
    discovery.contact_payment = Some(Response::Discovery {
        new_requests: 0,
        new_payments: 1,
    });
    assert!(discovery_observation(&discovery).unwrap());
    discovery.status = ResponseStatus::Accepted;
    assert!(discovery_observation(&discovery).is_err());
    discovery.contact_payment = None;
    assert!(!discovery_observation(&discovery).unwrap());
    discovery.status = ResponseStatus::Unknown;
    discovery.error_code = Some(crate::runtime_ipc::ResponseCode::QueryCommand);
    assert!(!discovery_observation(&discovery).unwrap());
    discovery.error_code = Some(crate::runtime_ipc::ResponseCode::AuthorityGuarded);
    assert!(discovery_observation(&discovery).is_err());
    discovery.status = ResponseStatus::Refused;
    assert!(discovery_observation(&discovery).is_err());
}

#[test]
fn uncertain_confirmation_allows_only_same_command_observation() {
    use crate::runtime_ipc::{ResponseCode, RuntimeResponse};
    let command = "11".repeat(16);
    let mut response = RuntimeResponse::new(ResponseStatus::Unknown);
    response.command_id = Some(command.clone());
    response.error_code = Some(ResponseCode::QueryCommand);
    assert!(confirmation_observation(&response, &command).is_ok());
    // An uncertain first response contains no financial or discovery evidence.
    assert!(response.contact_payment.is_none());
    assert!(response.transaction_id_hex.is_none());
    assert!(!completed_discovery(&response));
    assert!(confirmation_observation(&response, &"22".repeat(16)).is_err());
    for status in [ResponseStatus::Accepted, ResponseStatus::Observed] {
        response.status = status;
        response.error_code = None;
        assert!(confirmation_observation(&response, &command).is_ok());
        assert!(response.transaction_id_hex.is_none());
    }
    response.status = ResponseStatus::Deferred;
    response.error_code = Some(ResponseCode::TransportBusy);
    assert!(confirmation_observation(&response, &command).is_ok());
    response.error_code = Some(ResponseCode::AuthorityGuarded);
    assert!(confirmation_observation(&response, &command).is_err());
    response.status = ResponseStatus::Unknown;
    assert!(confirmation_observation(&response, &command).is_err());
    response.error_code = None;
    response.contact_payment = Some(Response::Discovery {
        new_requests: 0,
        new_payments: 1,
    });
    assert!(confirmation_observation(&response, &command).is_err());
    response.contact_payment = None;
    let exact_tx = "44".repeat(32);
    response.status = ResponseStatus::Unknown;
    assert!(signed_query_observation(&response, &command, &exact_tx).is_ok());
    response.status = ResponseStatus::Deferred;
    response.error_code = Some(ResponseCode::TransportBusy);
    assert!(signed_query_observation(&response, &command, &exact_tx).is_ok());
    response.transaction_id_hex = Some("55".repeat(32));
    assert!(signed_query_observation(&response, &command, &exact_tx).is_err());
    response.transaction_id_hex = None;
    response.status = ResponseStatus::Observed;
    response.error_code = None;
    let item = api::ActivityItem {
        activity_id: format!("outgoing:{command}"),
        direction: api::ActivityDirection::Outgoing,
        command_id: Some(command.clone()),
        sender_identity: api::SenderIdentity::Unverified,
        transaction_id_hex: Some(exact_tx.clone()),
        root_hex: "33".repeat(32),
        amount: 5,
        request_id: None,
        financial: api::FinancialState::OutcomeUncertain,
        delivery: api::DeliveryState::Protected,
        protection: api::ProtectionState::Protected,
        initial_protection: api::InitialProtection::Established,
        display: api::DisplayState::CheckingPayment,
        freshness: api::Freshness::Cached,
        verified_height: 4,
    };
    response.contact_payment = Some(Response::Operation {
        operation: item.clone(),
    });
    assert!(signed_query_observation(&response, &command, &exact_tx).is_ok());
    for changed in ["55".repeat(32), String::new()] {
        let mut invalid = item.clone();
        invalid.transaction_id_hex = if changed.is_empty() {
            None
        } else {
            Some(changed)
        };
        response.contact_payment = Some(Response::Operation { operation: invalid });
        assert!(signed_query_observation(&response, &command, &exact_tx).is_err());
    }
    for (freshness, protection) in [
        (api::Freshness::Guarded, api::ProtectionState::Protected),
        (api::Freshness::Cached, api::ProtectionState::NeedsAttention),
    ] {
        let mut guarded = item.clone();
        guarded.freshness = freshness;
        guarded.protection = protection;
        response.contact_payment = Some(Response::Operation { operation: guarded });
        assert!(signed_query_observation(&response, &command, &exact_tx).is_err());
    }
    response.contact_payment = Some(Response::Operation { operation: item });
    assert!(signed_query_observation(&response, &"22".repeat(16), &exact_tx).is_err());
    response.contact_payment = None;
    for status in [ResponseStatus::Refused, ResponseStatus::Stopped] {
        response.status = status;
        assert!(confirmation_observation(&response, &command).is_err());
    }
}

#[test]
fn caller_observation_budget_debits_load_elapsed_and_refuses_expansion() {
    assert_eq!(caller_observation_seconds(None).unwrap(), None);
    assert_eq!(caller_observation_seconds(Some("1")).unwrap(), Some(1));
    assert_eq!(
        caller_observation_seconds(Some("1800")).unwrap(),
        Some(1800)
    );
    for value in ["", "0", "1801", "-1", "1.5", "18446744073709551616"] {
        assert!(caller_observation_seconds(Some(value)).is_err());
    }
    assert_eq!(
        caller_observation_remaining(Duration::from_secs(100), Duration::from_secs(40)).unwrap(),
        Duration::from_secs(60)
    );
    assert!(
        caller_observation_remaining(Duration::from_secs(100), Duration::from_secs(100)).is_err()
    );
    assert!(
        caller_observation_remaining(Duration::from_secs(100), Duration::from_secs(101)).is_err()
    );
    assert_eq!(
        caller_observation_remaining(Duration::from_secs(1800), Duration::from_secs(1799)).unwrap(),
        Duration::from_secs(1)
    );
}

#[test]
fn handoff_publication_preserves_complete_private_no_replace_bytes() {
    use std::os::unix::fs::MetadataExt;
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let directory = std::env::temp_dir().join(format!("cec-s28-handoff-{}", hex::encode(nonce)));
    new_dir(&directory).unwrap();
    let path = directory.join("handoff.json");
    let value = json!({"status":"COMPLETE","binding":"original"});
    publish_handoff(&path, &value).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&read_private(&path, 65536).unwrap()).unwrap(),
        value
    );
    let metadata = path.metadata().unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    assert!(publish_handoff(&path, &json!({"binding":"replacement"})).is_err());
    assert_eq!(
        serde_json::from_slice::<Value>(&read_private(&path, 65536).unwrap()).unwrap(),
        value
    );
    assert!(directory.join("handoff.json.pending").is_file());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn signed_resume_binds_material_and_preserves_unknown_native_outcome() {
    assert_eq!(
        retained_admission_stage(None),
        Ok(RetainedAdmissionStage::FreshFullWorkflow)
    );
    assert_eq!(
        retained_admission_stage(Some("FRESH_FULL_WORKFLOW")),
        Ok(RetainedAdmissionStage::FreshFullWorkflow)
    );
    assert_eq!(
        retained_admission_stage(Some("SIGNED_PENDING_ALREADY_PROTECTED")),
        Ok(RetainedAdmissionStage::SignedPendingAlreadyProtected)
    );
    for invalid in [
        "",
        "CHECKPOINTED",
        "SIGNED_PENDING_ALREADY_PROTECTED ",
        "signed_pending_already_protected",
    ] {
        assert!(retained_admission_stage(Some(invalid)).is_err());
    }
    // Structural prerequisite regression only, never a financial-verifier token.
    let candidate = json!({
        "schema":"cec-pndr-s28-signed-reconciliation-v1", "status":"PASS",
        "signed_candidate_material_complete":true, "native_bytes_verified":true,
        "proof_dispatched":true, "delivery_frames_complete":true, "retained_frame_count":4,
        "local_verified_prefix_included":false, "release_authority":"NONE",
        "transaction":"tx", "native_bytes_sha256":"native", "workflow_command":"workflow",
        "native_command":"command", "quote_sha256":"quote", "selected_head":"head", "private_generation":32,
        "delivery_frames":["padded_v2","padded_v2","padded_v2","padded_v2"], "exact_received_input":true,
        "original_client_request_sha256":"request", "original_client_receipt_sha256":"receipt",
    });
    let mut current = candidate.clone();
    current["selected_head"] = json!("successor");
    current["private_generation"] = json!(33);
    current["frame_identities"] = json!(["note0", "reference0", "note1", "reference1"]);
    current["selection_transition"] = json!({"schema":"cec-pndr-s28-signed-selection-transition-v1",
        "selected_ancestry_verified":true,"immutable_material_unchanged":true,
        "original_head":"head","original_generation":32,"current_head":"successor","current_generation":33,
        "original_frame_identities":current["frame_identities"],"current_frame_identities":current["frame_identities"]});
    assert!(signed_resume_material_matches(&candidate, &current));
    let mut handoff = json!({"schema":"cec-pndr-s28-native-handoff-v1","ready_sha256":"ready",
        "transaction":candidate["transaction"],"native_bytes_sha256":candidate["native_bytes_sha256"],
        "mode":"READY","release_authority":"NONE"});
    assert_eq!(native_handoff_mode(&handoff, "ready", &candidate), Ok(true));
    handoff["mode"] = json!("OBSERVE_INCLUSION");
    assert_eq!(
        native_handoff_mode(&handoff, "ready", &candidate),
        Ok(false)
    );
    assert!(native_handoff_mode(&handoff, "other", &candidate).is_err());
    let mut preparation = handoff.clone();
    preparation["mode"] = json!("PREPARE_OFFLINE");
    preparation["stopped_capture_sha256"] = json!("11".repeat(32));
    assert_eq!(
        private_preparation_handoff(&preparation, "ready", &candidate, true),
        Ok(true)
    );
    assert!(private_preparation_handoff(&preparation, "ready", &candidate, false).is_err());
    preparation["stopped_capture_sha256"] = Value::Null;
    assert!(private_preparation_handoff(&preparation, "ready", &candidate, true).is_err());
    preparation["mode"] = json!("READY");
    assert!(private_preparation_handoff(&preparation, "ready", &candidate, true).is_err());
    assert_eq!(
        private_preparation_handoff(&handoff, "ready", &candidate, true),
        Ok(false)
    );
    handoff["transaction"] = json!("changed");
    assert!(native_handoff_mode(&handoff, "ready", &candidate).is_err());

    for key in [
        "native_bytes_sha256",
        "workflow_command",
        "native_command",
        "quote_sha256",
        "selected_head",
        "original_client_request_sha256",
        "original_client_receipt_sha256",
    ] {
        let mut changed = current.clone();
        changed[key] = json!("different");
        assert!(!signed_resume_material_matches(&candidate, &changed));
    }
    for (key, value) in [
        ("proof_dispatched", json!(false)),
        ("delivery_frames_complete", json!(false)),
        ("retained_frame_count", json!(3)),
        ("local_verified_prefix_included", json!(true)),
    ] {
        let mut changed = current.clone();
        changed[key] = value;
        assert!(!signed_resume_material_matches(&candidate, &changed));
    }
    let mut parent = json!({
        "schema":"cec-pndr-s28-native-effect-reconciliation-v1", "transaction":"tx",
        "native_bytes_sha256":"native", "candidate_classification_sha256":"classification",
        "all_nine_signed_prefixes_verified":true, "included_in_verified_common_prefix":false,
        "bob_seen_in_any_consumed_block":false,
        "release_authority":"NONE", "later_native_outcome":"UNKNOWN_OUTSIDE_VERIFIED_PREFIX",
    });
    assert!(signed_resume_parent_gate(
        &parent,
        &candidate,
        "classification"
    ));
    assert!(!signed_resume_parent_gate(&parent, &candidate, "different"));
    parent["bob_seen_in_any_consumed_block"] = json!(true);
    assert!(!signed_resume_parent_gate(
        &parent,
        &candidate,
        "classification"
    ));
    parent["bob_seen_in_any_consumed_block"] = json!(false);
    parent["included_in_verified_common_prefix"] = json!(true);
    assert!(!signed_resume_parent_gate(
        &parent,
        &candidate,
        "classification"
    ));
    parent["included_in_verified_common_prefix"] = json!(false);
    parent["release_authority"] = json!("PERMITTED");
    assert!(!signed_resume_parent_gate(
        &parent,
        &candidate,
        "classification"
    ));
    parent["release_authority"] = json!("NONE");
    parent["later_native_outcome"] = json!("ABSENT");
    assert!(!signed_resume_parent_gate(
        &parent,
        &candidate,
        "classification"
    ));
}

fn reentry_fixture_role(name: &str) -> Check<crate::pndr_owner_services::WorkerPin> {
    let path = std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or("S28_REENTRY_FIXTURE_ROLE")?;
    let sha256 =
        hash(&std::env::var(format!("{name}_SHA256")).map_err(|_| "S28_REENTRY_FIXTURE_ROLE")?)?;
    Ok(crate::pndr_owner_services::WorkerPin { path, sha256 })
}

/// Test-local supervisor for the one approved S18 namespace. It does not
/// initialize a native ledger or launch validators.
struct SignedReentryFixtureProvider {
    _executable: std::fs::File,
    child: std::process::Child,
}
impl SignedReentryFixtureProvider {
    fn start(
        plan: &Path,
        root: &Path,
        capture: &Path,
        pin: &crate::pndr_owner_services::WorkerPin,
    ) -> Check<Self> {
        use std::{
            io::{Read, Write},
            os::{
                fd::AsRawFd,
                unix::{
                    fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
                    process::CommandExt,
                },
            },
            process::{Command, Stdio},
        };
        let mut executable = check(
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&pin.path),
            "S28_REENTRY_PROVIDER_PIN",
        )?;
        let metadata = check(executable.metadata(), "S28_REENTRY_PROVIDER_PIN")?;
        need(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o222 == 0
                && metadata.mode() & 0o111 != 0
                && metadata.len() > 0
                && metadata.len() <= 2 * 1024 * 1024 * 1024,
            "S28_REENTRY_PROVIDER_PIN",
        )?;
        let mut digest = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            let n = check(executable.read(&mut buffer), "S28_REENTRY_PROVIDER_PIN")?;
            if n == 0 {
                break;
            }
            digest.update(&buffer[..n]);
        }
        need(
            <[u8; 32]>::from(digest.finalize()) == pin.sha256,
            "S28_REENTRY_PROVIDER_PIN",
        )?;
        new_dir(capture)?;
        let log = |name: &str| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(capture.join(name))
                .map_err(|_| "S28_REENTRY_PROVIDER_LOG")
        };
        let fd = executable.as_raw_fd();
        let mut command = Command::new(format!("/proc/self/fd/{fd}"));
        command
            .arg(plan)
            .env_clear()
            .env("RAYON_NUM_THREADS", "1")
            .env("GOMAXPROCS", "2")
            .stdin(Stdio::null())
            .stdout(log("stdout")?)
            .stderr(log("stderr")?);
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0
                    || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0
                    || libc::fcntl(fd, libc::F_SETFD, 0) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                libc::umask(0o077);
                Ok(())
            });
        }
        let child = check(command.spawn(), "S28_REENTRY_PROVIDER_START")?;
        let mut owned = Self {
            _executable: executable,
            child,
        };
        let end = Instant::now() + Duration::from_secs(60);
        let socket = root.join("hop-0/c.sock");
        let mut last_wait = "";
        loop {
            need(
                check(owned.child.try_wait(), "S28_REENTRY_PROVIDER_WAIT")?.is_none()
                    && Instant::now() < end,
                "S28_REENTRY_PROVIDER_READINESS",
            )?;
            let metadata = match std::fs::symlink_metadata(&socket) {
                Ok(metadata) => {
                    need(
                        metadata.file_type().is_socket()
                            && metadata.uid() == unsafe { libc::geteuid() }
                            && metadata.mode() & 0o7777 == 0o600
                            && metadata.nlink() == 1,
                        "S28_REENTRY_PROVIDER_SOCKET_METADATA",
                    )?;
                    Some(metadata)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return Err("S28_REENTRY_PROVIDER_SOCKET_METADATA"),
            };
            if metadata.is_some() {
                if let Ok(mut stream) = cec_abci::pndr_transport::connect_owner_nonblocking(&socket)
                {
                    let mut peer = libc::ucred {
                        pid: 0,
                        uid: 0,
                        gid: 0,
                    };
                    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
                    let status = unsafe {
                        libc::getsockopt(
                            stream.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_PEERCRED,
                            (&mut peer as *mut libc::ucred).cast(),
                            &mut size,
                        )
                    };
                    need(
                        status == 0
                            && size as usize == std::mem::size_of::<libc::ucred>()
                            && peer.pid > 0
                            && peer.pid as u32 == owned.child.id()
                            && peer.uid == unsafe { libc::geteuid() },
                        "S28_REENTRY_PROVIDER_LIVE_OWNER",
                    )?;
                    // A bare EOF is a malformed request to this coordinator.
                    // Complete one existing read-only inventory exchange on
                    // this SAME authenticated connection instead.
                    let remaining = || {
                        end.checked_duration_since(Instant::now())
                            .filter(|duration| !duration.is_zero())
                            .ok_or("S28_REENTRY_PROVIDER_READINESS")
                    };
                    check(
                        stream.set_write_timeout(Some(remaining()?)),
                        "S28_REENTRY_PROVIDER_PROBE_IO",
                    )?;
                    let mut request = b"PNDR-NATIVE-COORD-v1\n".to_vec();
                    request.push(24);
                    request.extend(0u64.to_be_bytes());
                    check(stream.write_all(&request), "S28_REENTRY_PROVIDER_PROBE_IO")?;
                    check(
                        stream.shutdown(std::net::Shutdown::Write),
                        "S28_REENTRY_PROVIDER_PROBE_IO",
                    )?;
                    check(
                        stream.set_read_timeout(Some(remaining()?)),
                        "S28_REENTRY_PROVIDER_PROBE_IO",
                    )?;
                    let mut magic = [0u8; b"PNDR-NATIVE-COORD-RESULT-v1\n".len()];
                    let mut result = [0u8; 10];
                    check(
                        stream
                            .read_exact(&mut magic)
                            .and_then(|_| stream.read_exact(&mut result)),
                        "S28_REENTRY_PROVIDER_PROBE_IO",
                    )?;
                    let capacity = cec_core::pndr_publication::Capacity::S18LabV1;
                    let length = u64::from_be_bytes(
                        result[1..9]
                            .try_into()
                            .map_err(|_| "S28_REENTRY_PROVIDER_PROBE_FRAME")?,
                    );
                    let maximum = 1 + capacity.max_members() * (5 + capacity.max_object());
                    need(
                        &magic == b"PNDR-NATIVE-COORD-RESULT-v1\n"
                            && result[0] == 0
                            && length >= 1
                            && length <= maximum as u64
                            && usize::from(result[9]) <= capacity.max_members(),
                        "S28_REENTRY_PROVIDER_PROBE_FRAME",
                    )?;
                    let mut body_remaining = length - 1;
                    let mut scratch = [0u8; 4096];
                    for _ in 0..result[9] {
                        need(body_remaining >= 5, "S28_REENTRY_PROVIDER_PROBE_FRAME")?;
                        let mut header = [0u8; 5];
                        check(
                            stream.set_read_timeout(Some(remaining()?)),
                            "S28_REENTRY_PROVIDER_PROBE_IO",
                        )?;
                        check(
                            stream.read_exact(&mut header),
                            "S28_REENTRY_PROVIDER_PROBE_IO",
                        )?;
                        body_remaining -= 5;
                        let bytes = u32::from_be_bytes(
                            header[1..]
                                .try_into()
                                .map_err(|_| "S28_REENTRY_PROVIDER_PROBE_FRAME")?,
                        ) as usize;
                        need(
                            header[0] <= 2
                                && bytes > 0
                                && bytes <= capacity.max_object()
                                && bytes as u64 <= body_remaining,
                            "S28_REENTRY_PROVIDER_PROBE_FRAME",
                        )?;
                        body_remaining -= bytes as u64;
                        let mut unread = bytes;
                        while unread > 0 {
                            let take = unread.min(scratch.len());
                            check(
                                stream.set_read_timeout(Some(remaining()?)),
                                "S28_REENTRY_PROVIDER_PROBE_IO",
                            )?;
                            check(
                                stream.read_exact(&mut scratch[..take]),
                                "S28_REENTRY_PROVIDER_PROBE_IO",
                            )?;
                            unread -= take;
                        }
                    }
                    need(body_remaining == 0, "S28_REENTRY_PROVIDER_PROBE_FRAME")?;
                    check(
                        stream.set_read_timeout(Some(remaining()?)),
                        "S28_REENTRY_PROVIDER_PROBE_IO",
                    )?;
                    let mut extra = [0u8; 1];
                    need(
                        check(stream.read(&mut extra), "S28_REENTRY_PROVIDER_PROBE_IO")? == 0
                            && check(owned.child.try_wait(), "S28_REENTRY_PROVIDER_WAIT")?
                                .is_none(),
                        "S28_REENTRY_PROVIDER_READINESS",
                    )?;
                    return Ok(owned);
                }
            }
            let wait = if metadata.is_some() {
                "WAIT_CONNECT"
            } else {
                "WAIT_SOCKET"
            };
            if wait != last_wait {
                eprintln!("S28_REENTRY_PROVIDER_READINESS class={wait}");
                last_wait = wait;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}
impl Drop for SignedReentryFixtureProvider {
    fn drop(&mut self) {
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGTERM);
        }
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(25)),
                _ => {
                    unsafe {
                        libc::kill(-(self.child.id() as i32), libc::SIGKILL);
                    }
                    let _ = self.child.wait();
                    break;
                }
            }
        }
    }
}

static REENTRY_PROOF_CONSTRUCTIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static REENTRY_SEAL_CONSTRUCTIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
/// Delegate genuine protection/release; refuse any accidental fresh monetary
/// proof or frame-seal work BEFORE construction on this retained-only branch.
struct CountedSignedReentry {
    backend: crate::pndr_owner_backend::PndrOwnerBackend,
    command: String,
    quote: api::Quote,
}
impl crate::runtime_actor::Backend for CountedSignedReentry {
    type ProofJob =
        <crate::pndr_owner_backend::PndrOwnerBackend as crate::runtime_actor::Backend>::ProofJob;
    type NetworkJob =
        <crate::pndr_owner_backend::PndrOwnerBackend as crate::runtime_actor::Backend>::NetworkJob;
    type ProofResult =
        <crate::pndr_owner_backend::PndrOwnerBackend as crate::runtime_actor::Backend>::ProofResult;
    type NetworkResult = <crate::pndr_owner_backend::PndrOwnerBackend as crate::runtime_actor::Backend>::NetworkResult;
    fn execute(
        &mut self,
        request: crate::runtime_ipc::RuntimeRequest,
    ) -> Result<crate::runtime_ipc::RuntimeResponse, crate::runtime_actor::ActorError> {
        use crate::runtime_ipc::{ResponseCode, RuntimeResponse, TypedRuntimeCommand};
        let exact = match &request.command {
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Confirm { command_id, quote },
            } => command_id == &self.command && quote == &self.quote,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Query { command_id },
            } => command_id == &self.command,
            _ => false,
        };
        if !exact {
            return Ok(RuntimeResponse::refused(ResponseCode::InvalidFrame));
        }
        self.backend.execute(request)
    }
    fn retain_late_observations(&self) -> bool {
        self.backend.retain_late_observations()
    }
    fn select_work(
        &mut self,
        pool: crate::runtime_actor::Pool,
    ) -> Result<
        Option<crate::runtime_actor::WorkJob<Self::ProofJob, Self::NetworkJob>>,
        crate::runtime_actor::ActorError,
    > {
        self.backend.select_work(pool)
    }
    fn prove(_job: Self::ProofJob) -> Result<Self::ProofResult, crate::runtime_actor::WorkerError> {
        REENTRY_PROOF_CONSTRUCTIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(crate::runtime_actor::WorkerError::Failed)
    }
    fn network(
        job: Self::NetworkJob,
    ) -> Result<Self::NetworkResult, crate::runtime_actor::WorkerError> {
        if matches!(
            &job,
            crate::pndr_owner_backend::OwnerNetworkJob::Seal { .. }
        ) {
            REENTRY_SEAL_CONSTRUCTIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Err(crate::runtime_actor::WorkerError::Failed);
        }
        if !matches!(
            &job,
            crate::pndr_owner_backend::OwnerNetworkJob::Protection(_)
        ) {
            return Err(crate::runtime_actor::WorkerError::Failed);
        }
        crate::pndr_owner_backend::PndrOwnerBackend::network(job)
    }
    fn apply_result(
        &mut self,
        ticket: crate::runtime_actor::JobTicket,
        result: crate::runtime_actor::WorkerResult<Self::ProofResult, Self::NetworkResult>,
    ) -> Result<crate::runtime_actor::Apply, crate::runtime_actor::ActorError> {
        self.backend.apply_result(ticket, result)
    }
    fn defer(
        &mut self,
        ticket: crate::runtime_actor::JobTicket,
        reason: crate::runtime_actor::DeferReason,
    ) -> Result<(), crate::runtime_actor::ActorError> {
        self.backend.defer(ticket, reason)
    }
    fn cancel_all_durable(
        &mut self,
        reason: crate::runtime_actor::DeferReason,
    ) -> Result<(), crate::runtime_actor::ActorError> {
        self.backend.cancel_all_durable(reason)
    }
}

#[test]
#[ignore = "one published S18 fixture namespace and genuine finalize-next suffix; no validators or native initialization"]
fn genuine_signed_reentry_keeps_candidate_and_refuses_included_or_changed_material() {
    use crate::{
        pndr_contact_runtime::ContactRuntime,
        pndr_owner_backend::{PndrOwnerBackend, PndrOwnerBackendConfig, ReleaseTarget},
        pndr_s17_fixture::EnrollmentRefs,
        pndr_send_contact::PinnedContactWorker,
        runtime_actor::{Backend, RuntimeActor},
        wallet_v2::pndr_send::PndrBegin,
    };
    let result = (|| -> Check {
        let f = crate::pndr_current_state_tests::load()?;
        let scope = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local/CEC-PNDR/S27b")
            .canonicalize()
            .map_err(|_| "S28_REENTRY_FIXTURE_SCOPE")?;
        need(
            f.source == scope.join("s28-signed-reentry-01/source") && f.cases.starts_with(&scope),
            "S28_REENTRY_FIXTURE_SCOPE",
        )?;
        for name in [
            "offline-hop-0-candidate.bin",
            "offline-hop-0-manifest.json",
            "offline-hop-0-blocks",
        ] {
            need(
                matches!(std::fs::symlink_metadata(f.source.join(name)), Err(error)
                if error.kind() == std::io::ErrorKind::NotFound),
                "S28_REENTRY_FRESH_SUFFIX_DESTINATION",
            )?;
        }
        let mut owner = f.fresh_sender("signed-reentry-owner")?;
        let provider_root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02/reentry-01",
        );
        let provider_parent = provider_root.parent().ok_or("S28_REENTRY_PROVIDER_SCOPE")?;
        private_dir(provider_parent)?;
        need(
            provider_parent.canonicalize().ok().as_deref() == Some(provider_parent),
            "S28_REENTRY_PROVIDER_SCOPE",
        )?;
        new_dir(provider_root)?;
        let archive_pin = reentry_fixture_role("CEC_PNDR_S17_ARCHIVE_WORKER")?;
        let archive = check(
            PinnedArchiveWorker::pin(&archive_pin.path, archive_pin.sha256),
            "S28_REENTRY_ARCHIVE_PIN",
        )?;
        let mut peer = f.fresh("signed-reentry-recipient", 2, 3)?;
        let mut third = f.fresh("unused-third-original", 0, 3)?;
        // These two fixture-only delivery keys belong to SETUP. The bound
        // base's imported input and its genuine history remain unchanged.
        let mut sender_seed = Zeroizing::new([0u8; 32]);
        let mut recipient_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(sender_seed.as_mut());
        OsRng.fill_bytes(recipient_seed.as_mut());
        let sender_recovery = f.recovery_enrollment(
            &mut owner,
            2,
            &archive,
            sender_seed.as_slice(),
            &provider_root.join("sender-recovery"),
        )?;
        let recipient_recovery = f.recovery_enrollment(
            &mut peer,
            1,
            &archive,
            recipient_seed.as_slice(),
            &provider_root.join("recipient-recovery"),
        )?;
        for (purpose, generation) in [(Purpose::Note, 1), (Purpose::LaterReference, 1)] {
            let c = f.genesis.ledger().context();
            let context = check(
                Context::new(
                    c.network,
                    c.config,
                    c.profile,
                    f.genesis.ledger().genesis_hash(),
                    purpose,
                    2,
                    generation,
                ),
                "S28_REENTRY_KEY_CONTEXT",
            )?;
            check(
                owner.wallet.pndr_enroll_delivery(
                    &mut owner.view,
                    &DeliveryGrant::new(
                        sender_seed
                            .as_slice()
                            .try_into()
                            .map_err(|_| "S28_REENTRY_DELIVERY_SEED")?,
                        context,
                    ),
                ),
                "S28_REENTRY_SENDER_KEY_ENROLL",
            )?;
        }
        let originals = [
            sender_recovery.original.0,
            recipient_recovery.original.0,
            check(
                pndr_recovery::joint_enrollment(&mut third.wallet.store),
                "S28_REENTRY_THIRD_ORIGINAL",
            )?
            .0,
        ];
        let original_paths = [
            provider_root.join("owner-1-original"),
            provider_root.join("owner-2-original"),
            provider_root.join("owner-3-original"),
        ];
        for (path, bytes) in original_paths.iter().zip(originals) {
            write_private_new(path, &bytes)?;
        }
        drop((peer, third));
        let clock = provider_root.join("clock");
        write_private_new(&clock, &100u64.to_be_bytes())?;
        let mut plan = b"PNDRS18D\x02".to_vec();
        plan.push(1);
        for path in [
            provider_root,
            &original_paths[0],
            &original_paths[1],
            &original_paths[2],
            &clock,
            &sender_recovery.backend,
            &recipient_recovery.backend,
            &archive_pin.path,
        ] {
            let bytes = path.to_str().ok_or("S28_REENTRY_PROVIDER_PLAN")?.as_bytes();
            need(bytes.len() <= 1000, "S28_REENTRY_PROVIDER_PLAN")?;
            plan.extend((bytes.len() as u32).to_be_bytes());
            plan.extend(bytes);
        }
        plan.extend(archive_pin.sha256);
        let plan_path = provider_root.join("provider-plan");
        write_private_new(&plan_path, &plan)?;
        let provider_pin = reentry_fixture_role("CEC_PNDR_S17_PROVIDER_WORKER")?;
        let provider = SignedReentryFixtureProvider::start(
            &plan_path,
            provider_root,
            &f.cases.join("provider-capture"),
            &provider_pin,
        )?;
        let endpoint_root = provider_root.join("hop-0");
        let enrollment = read_private(&endpoint_root.join("enrollment"), 16384)?;
        let (pair, recipient_refs, sender_refs) = check(
            protection::enrollment_context(&enrollment),
            "S28_REENTRY_PROVIDER_ENROLLMENT",
        )?;
        need(
            pair.capacity == cec_core::pndr_publication::Capacity::S18LabV1,
            "S28_REENTRY_PROVIDER_EXPLICIT_PROFILE",
        )?;
        let refs =
            |recovery: &crate::pndr_s17_fixture::RecoveryEnrollment,
             reference: protection::EnrolledContactReferences| EnrollmentRefs {
                recovery_key: recovery.public_key,
                directory: reference.directory,
                arrangement: reference.arrangement,
                policy: reference.policy,
                locator: recovery.protected_key.digest(),
            };
        let recipient = f.original_policy(
            2,
            1,
            recipient_recovery.protected_key.delivery_public(),
            &refs(&recipient_recovery, recipient_refs),
            &f.cases.join("recipient-policy"),
            100,
            900,
        )?;
        let sender = f.original_policy(
            1,
            2,
            sender_recovery.protected_key.delivery_public(),
            &refs(&sender_recovery, sender_refs),
            &f.cases.join("sender-policy"),
            100,
            900,
        )?;
        let recipient_cipher = provider_root.join("recipient-key.cipher");
        let sender_cipher = provider_root.join("sender-key.cipher");
        write_private_new(
            &recipient_cipher,
            recipient_recovery.protected_key.ciphertext(),
        )?;
        write_private_new(&sender_cipher, sender_recovery.protected_key.ciphertext())?;
        let contact_pin = reentry_fixture_role("CEC_PNDR_S17_CONTACT_WORKER")?;
        let own_issuer = check(
            ContactIssuer::generate(),
            "S28_REENTRY_SETUP_CONTACT_ISSUER",
        )?;
        let runtime = ContactRuntime {
            own_root: own_issuer.public_key().contact_exchange_bytes(),
            change_root: sender.root(),
            context: cec_crypto::pndr_contacts::RequestContext {
                network: f.genesis.ledger().context().network,
                config: f.genesis.ledger().context().config,
                profile: f.genesis.ledger().context().profile,
                genesis: f.genesis.ledger().genesis_hash(),
            },
            worker: check(
                PinnedContactWorker::pin(&contact_pin.path, contact_pin.sha256),
                "S28_REENTRY_CONTACT_PIN",
            )?,
        };
        for policy in [&recipient, &sender] {
            check(
                runtime.verify_contact(
                    &mut owner.wallet,
                    &hex::encode(policy.root()),
                    "fixture contact",
                    &[cec_api::encode(policy.signed_bundle())],
                    100,
                ),
                "S28_REENTRY_CONTACT",
            )?;
        }
        check(
            owner.wallet.refresh_view(&mut owner.view),
            "S28_REENTRY_VIEW",
        )?;
        let quote = check(
            runtime.quote(
                &mut owner.wallet,
                &owner.view,
                &hex::encode(recipient.root()),
                500,
                "isolated signed reentry fixture",
                None,
                100,
            ),
            "S28_REENTRY_QUOTE",
        )?;
        let local_command = "42".repeat(16);
        let (operation, fresh) = check(
            runtime.confirm(&mut owner.wallet, &owner.view, &local_command, &quote, 100),
            "S28_REENTRY_INITIAL_CONFIRM",
        )?;
        need(fresh, "S28_REENTRY_FRESH_SETUP_ONLY")?;
        check(
            owner.wallet.refresh_view(&mut owner.view),
            "S28_REENTRY_VIEW",
        )?;
        let mut proof = match check(
            runtime.begin_confirmed(&mut owner.wallet, &mut owner.view, &operation, 100),
            "S28_REENTRY_SETUP_RESERVATION",
        )? {
            PndrBegin::Proof(proof) => proof,
            PndrBegin::Retained => return Err("S28_REENTRY_FRESH_SETUP_ONLY"),
        };
        check(
            owner.wallet.refresh_view(&mut owner.view),
            "S28_REENTRY_VIEW",
        )?;
        check(
            owner.wallet.pndr_prepare_current_proof(
                &mut owner.view,
                &mut proof,
                100,
                Instant::now() + Duration::from_secs(180),
            ),
            "S28_REENTRY_SETUP_PROOF_GUARD",
        )?;
        check(
            owner
                .wallet
                .pndr_mark_owner_proof_dispatch(operation.command, operation.native_command),
            "S28_REENTRY_SETUP_DISPATCH",
        )?;
        check(
            owner.wallet.refresh_view(&mut owner.view),
            "S28_REENTRY_VIEW",
        )?;
        // Exactly one genuine monetary proof/signature belongs to SETUP.
        let signed = check(
            owner
                .wallet
                .pndr_prove_current(&mut owner.view, &f.genesis.crypto(), proof, 100),
            "S28_REENTRY_SETUP_PROOF",
        )?;
        check(
            owner
                .wallet
                .pndr_commit_signed(&mut owner.view, &f.genesis.crypto(), signed),
            "S28_REENTRY_SETUP_SIGNED_COMMIT",
        )?;
        check(
            owner.wallet.refresh_view(&mut owner.view),
            "S28_REENTRY_VIEW",
        )?;
        let seal_pin = reentry_fixture_role("CEC_PNDR_S17_SEAL_WORKER")?;
        let sealer = Arc::new(check(
            crate::pndr_seal::PinnedSealWorker::pin(&seal_pin.path, seal_pin.sha256),
            "S28_REENTRY_SEAL_PIN",
        )?);
        check(
            owner.wallet.pndr_seal_outbox_with_policy(
                &mut owner.view,
                operation.native_command,
                &sealer,
                Duration::from_secs(30),
                100,
                cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2,
            ),
            "S28_REENTRY_SETUP_FOUR_FRAMES",
        )?;
        let outbox = check(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "S28_REENTRY_OUTBOX",
        )?
        .ok_or("S28_REENTRY_OUTBOX")?;
        let frames = check(
            owner.wallet.store.pndr_frames(&operation.native_command),
            "S28_REENTRY_FRAMES",
        )?
        .ok_or("S28_REENTRY_FRAMES")?;
        let frame_ids = signed_frame_identities(&frames)?;
        let baseline = json!({"selected_head":hex::encode(owner.view.selection_hash()), "private_generation":owner.wallet.store.generation(),
            "transaction":hex::encode(outbox.tx),"native_bytes_sha256":hex::encode(Sha256::digest(&outbox.bytes))});
        require_unapplied_signed_candidate(&mut owner.view, outbox.tx)?;
        // A real authenticated contact-label selection may advance the head
        // while every pending monetary/frame/lock byte remains unchanged.
        check(
            runtime.verify_contact(
                &mut owner.wallet,
                &hex::encode(recipient.root()),
                "updated fixture label",
                &[cec_api::encode(recipient.signed_bundle())],
                100,
            ),
            "S28_REENTRY_AUTHENTICATED_TRANSITION",
        )?;
        check(
            owner.wallet.refresh_view(&mut owner.view),
            "S28_REENTRY_VIEW",
        )?;
        let transition = signed_selection_transition(
            &mut owner.wallet.store,
            operation.native_command,
            &baseline,
        )?;
        need(
            transition["authenticated_transitions"]
                .as_u64()
                .is_some_and(|n| n > 0),
            "S28_REENTRY_REAL_TRANSITION",
        )?;
        let before = check(
            pndr_recovery::retained_pending_projection(
                &mut owner.wallet.store,
                operation.native_command,
            ),
            "S28_REENTRY_PENDING_BEFORE",
        )?;
        let mut changed = frames[0].note.clone();
        *changed.last_mut().ok_or("S28_REENTRY_FRAME")? ^= 1;
        need(
            owner
                .wallet
                .store
                .pndr_retain_frame(operation.native_command, 0, Purpose::Note, &changed)
                .is_err(),
            "S28_REENTRY_CHANGED_FRAME_REFUSED",
        )?;
        let client_root = f.cases.join("client");
        new_dir(&client_root)?;
        let socket = f.cases.join("absent-owner.sock");
        let client = check(
            RuntimeClient::open(&socket, &client_root),
            "S28_REENTRY_CLIENT",
        )?;
        let retained = check(
            client.retain_contact_confirmation(local_command.clone(), quote.clone()),
            "S28_REENTRY_RETAIN",
        )?;
        let first = check(
            client.deliver_once(&retained),
            "S28_REENTRY_SETUP_UNKNOWN_RECEIPT",
        )?;
        need(
            first.status == ResponseStatus::Unknown,
            "S28_REENTRY_SETUP_UNKNOWN_RECEIPT",
        )?;
        let receipt_path = check(client.receipt_file(&retained), "S28_REENTRY_RECEIPT")?;
        let receipt_before = read_private(&receipt_path, 128 * 1024)?;
        let mut changed_quote = quote.clone();
        changed_quote.amount += 1;
        need(
            exact_retained_confirmation(&client, &local_command, &changed_quote).is_err(),
            "S28_REENTRY_CHANGED_CONFIRM_REFUSED",
        )?;
        let (retained_again, exact) = exact_retained_confirmation(&client, &local_command, &quote)?;
        need(
            retained_again.request_sha256_hex() == retained.request_sha256_hex(),
            "S28_REENTRY_REQUEST_IDENTICAL",
        )?;
        let original_path = original_paths[0].clone();
        let helper_pin = reentry_fixture_role("CEC_PNDR_S17_HISTORY_HELPER")?;
        need(helper_pin.path == f.helper, "S28_REENTRY_HELPER_PIN")?;
        let service_engine = f.source.join("engine-genesis.json");
        let service_genesis = check(
            ApplicationGenesis::load_pndr_evaluation(
                &f.helper,
                &service_engine,
                Sha256::digest(read_private(&service_engine, 32 * 1024 * 1024)?.as_slice()).into(),
                f.genesis.ledger().context().config,
                cec_crypto::ProfileArtifacts::embedded(),
            ),
            "S28_REENTRY_EXISTING_GENESIS",
        )?;
        let services = Arc::new(check(
            PndrOwnerServices::new(
                OwnerServiceConfig {
                    replacement_bootstrap: None,
                    archive_codec: cec_abci::pndr_transport::ArchiveCodec::J3,
                    owner_root: provider_root.into(),
                    original: original_path,
                    recovery_backend: sender_recovery.backend.clone(),
                    endpoint_root: endpoint_root.clone(),
                    writer_context: endpoint_root.join("writer-context"),
                    clock,
                    recipient_key_cipher: recipient_cipher,
                    sender_key_cipher: sender_cipher.clone(),
                    discovery_original: endpoint_root.join("sender-original"),
                    discovery_key_cipher: sender_cipher,
                    archive_worker: reentry_fixture_role("CEC_PNDR_S17_ARCHIVE_WORKER")?,
                    archive_verifier: reentry_fixture_role("CEC_PNDR_S17_ARCHIVE_VERIFIER")?,
                    envelope_worker: reentry_fixture_role("CEC_PNDR_S17_ENVELOPE_WORKER")?,
                    provider_worker: reentry_fixture_role("CEC_PNDR_S17_PROVIDER_WORKER")?,
                    current_discovery_worker: None,
                    directory_floor: None,
                    history_helper: helper_pin,
                    engine_genesis: f.source.join("engine-genesis.json"),
                    history_blocks: f.source.join("offline-hop-0-blocks"),
                    public_pages: owner.root.join("public-pages"),
                    required_until: 180,
                    current_local_plan: None,
                },
                Arc::new(service_genesis),
            ),
            "S28_REENTRY_SERVICES_DATA_PINS",
        )?);
        retained_current_protection(
            &services,
            &mut owner.wallet,
            &mut owner.view,
            &operation,
            |initial| {
                need(!initial, "S28_REENTRY_EXPLICIT_S18_BOOTSTRAP_SCOPE")?;
                save(
                    &f.cases.join("precall-protection-intent.json"),
                    &json!({"scope":"S18_COMPONENT_NORMAL_RETAINED_CURRENT_PROTECTION",
                    "full_workflow_projection":"NOT_APPLICABLE",
                    "s28_capacity_admission_qualified":false,
                    "initial_protection_previously_recorded":initial,
                    "financial_confirm_release_authority":"NONE"}),
                )
            },
        )?;
        let owner_root = owner.root.clone();
        let release_path = f.cases.join("exact-retained-release.bin");
        let backend = check(
            PndrOwnerBackend::new(
                owner.wallet,
                owner.view,
                runtime,
                services.clone(),
                PndrOwnerBackendConfig {
                    crypto: f.genesis.crypto(),
                    seal_worker: sealer,
                    seal_timeout: Duration::from_secs(30),
                    proof_timeout: Duration::from_secs(180),
                    release: ReleaseTarget::Offline {
                        path: release_path.clone(),
                    },
                    history_target: None,
                    observation_deadline: None,
                    requests: None,
                },
            ),
            "S28_REENTRY_BACKEND",
        )?;
        REENTRY_PROOF_CONSTRUCTIONS.store(0, std::sync::atomic::Ordering::SeqCst);
        REENTRY_SEAL_CONSTRUCTIONS.store(0, std::sync::atomic::Ordering::SeqCst);
        let actor = check(
            RuntimeActor::start(
                &socket,
                CountedSignedReentry {
                    backend,
                    command: local_command.clone(),
                    quote: quote.clone(),
                },
            ),
            "S28_REENTRY_REAL_ACTOR",
        )?;
        save(
            &f.cases.join("operator-resume-intent.json"),
            &json!({"scope":"ONE_SAME_RETAINED_CONFIRM",
            "request_sha256":retained.request_sha256_hex(),"new_proof_or_seal_authority":false}),
        )?;
        let reply = check(
            crate::runtime_ipc::call(&socket, exact),
            "S28_REENTRY_REAL_CONFIRM_IPC",
        )?;
        confirmation_observation(&reply, &local_command)?;
        let release_end = Instant::now() + Duration::from_secs(300);
        while !release_path.exists() {
            need(
                !actor.is_finished() && Instant::now() < release_end,
                "S28_REENTRY_REAL_PROTECTED_RELEASE",
            )?;
            std::thread::sleep(Duration::from_millis(50));
        }
        let report = check(actor.shutdown(), "S28_REENTRY_REAL_ACTOR_STOP")?;
        need(
            report.result.is_ok()
                && report.stats.proof_jobs_started == 0
                && report.stats.worker_failures == 0
                && report.stats.network_jobs_started > 0
                && REENTRY_PROOF_CONSTRUCTIONS.load(std::sync::atomic::Ordering::SeqCst) == 0
                && REENTRY_SEAL_CONSTRUCTIONS.load(std::sync::atomic::Ordering::SeqCst) == 0,
            "S28_REENTRY_ZERO_ADDITIONAL_PROOF_SEAL",
        )?;
        need(
            read_private(&release_path, 65536)?.as_slice() == outbox.bytes.as_slice(),
            "S28_REENTRY_EXACT_RELEASE_BYTES",
        )?;
        let authority = check(services.connect(), "S28_REENTRY_PUBLISHED_AUTHORITY")?;
        check(
            authority.check_retained_epoch(&owner_root.join("keyring")),
            "S28_REENTRY_PUBLISHED_EPOCH",
        )?;
        let identity = read_private(&owner_root.join("keyring/llwr-wallet-id"), 32)?
            .as_slice()
            .try_into()
            .map_err(|_| "S28_REENTRY_WALLET_ID")?;
        let c = f.genesis.ledger().context();
        let indexed = owner_root.join("wallet/indexed-objects-v2");
        let head = check(
            OpenedJointHead::open_publication(
                &owner_root.join("keyring"),
                &indexed.join("objects"),
                JointContext {
                    network: c.network,
                    config: c.config,
                    profile: c.profile,
                    genesis: f.genesis.ledger().genesis_hash(),
                },
                identity,
                authority,
            ),
            "S28_REENTRY_PUBLISHED_REOPEN",
        )?;
        let store = check(
            WalletStore::open_joint(&indexed, head),
            "S28_REENTRY_PUBLISHED_STORE",
        )?;
        let view = check(
            VerifiedIncremental::restore(
                &f.genesis,
                check(store.joint_head(), "S28_REENTRY_PUBLISHED_HEAD")?,
                &owner_root.join("public-pages"),
            ),
            "S28_REENTRY_PUBLISHED_VIEW",
        )?;
        let mut owner = Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root: owner_root,
        };
        need(
            check(
                pndr_recovery::retained_pending_projection(
                    &mut owner.wallet.store,
                    operation.native_command,
                ),
                "S28_REENTRY_PENDING_AFTER",
            )?
            .as_slice()
                == before.as_slice(),
            "S28_REENTRY_PENDING_BYTES_UNCHANGED",
        )?;
        need(
            read_private(&receipt_path, 128 * 1024)?.as_slice() == receipt_before.as_slice(),
            "S28_REENTRY_RECEIPT_UNCHANGED",
        )?;
        need(
            signed_frame_identities(
                &check(
                    owner.wallet.store.pndr_frames(&operation.native_command),
                    "S28_REENTRY_FRAMES",
                )?
                .ok_or("S28_REENTRY_FRAMES")?,
            )? == frame_ids,
            "S28_REENTRY_FRAME_BYTES_UNCHANGED",
        )?;
        // Reuse the existing one-candidate terminal signer handoff. No validator
        // or native financial network is started by this test.
        write_private_new(&f.source.join("offline-hop-0-candidate.bin"), &outbox.bytes)?;
        save(
            &f.cases.join("signed-reentry-ready.json"),
            &json!({"scope":"GENUINE_PUBLISHED_S18_RETAINED_PROTECTED_RELEASE",
            "setup_native_proof_calls":1,"setup_frame_seal_calls":4,"reentry_proof_work_constructed":0,
            "reentry_seal_work_constructed":0,"provider_release_qualification":"PASS_S18_FIXTURE_SCOPE",
            "full_workflow_projection":"NOT_APPLICABLE","s28_capacity_admission_qualified":false,
            "actual_funded_provider_protection_and_challenge_verified":true,
            "new_financial_network_initializations":0,"awaiting_existing_finalize_next_hop":0}),
        )?;
        let end = Instant::now() + Duration::from_secs(600);
        let manifest = f.source.join("offline-hop-0-manifest.json");
        while !manifest.exists() {
            need(Instant::now() < end, "S28_REENTRY_SUFFIX_DEADLINE")?;
            std::thread::sleep(Duration::from_millis(50));
        }
        check(
            services.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                6,
                Instant::now() + Duration::from_secs(120),
            ),
            "S28_REENTRY_GENUINE_INCLUDED_SUFFIX",
        )?;
        need(
            check(owner.view.applied(&outbox.tx), "S28_REENTRY_INCLUDED_VIEW")?.is_some(),
            "S28_REENTRY_INCLUDED_VIEW",
        )?;
        drop(check(
            owner.wallet.pndr_inspect_inclusion(
                &mut owner.view,
                &f.genesis.crypto(),
                operation.native_command,
            ),
            "S28_REENTRY_INCLUDED_NATIVE_VERIFY",
        )?);
        need(
            require_unapplied_signed_candidate(&mut owner.view, outbox.tx).is_err(),
            "S28_REENTRY_INCLUDED_REFUSED",
        )?;
        need(
            signed_frame_identities(
                &check(
                    owner.wallet.store.pndr_frames(&operation.native_command),
                    "S28_REENTRY_FRAMES",
                )?
                .ok_or("S28_REENTRY_FRAMES")?,
            )? == frame_ids,
            "S28_REENTRY_INCLUDED_FRAME_BYTES_UNCHANGED",
        )?;
        drop(owner);
        drop(services);
        drop(provider);
        save(
            &f.cases.join("signed-reentry-result.json"),
            &json!({"status":"PASS","scope":"GENUINE_PUBLISHED_S18_REENTRY_AND_INCLUDED_REFUSAL",
            "setup_native_proof_calls":1,"setup_frame_seal_calls":4,"reentry_proof_work_constructed":0,"reentry_seal_work_constructed":0,
            "actual_included_native_verifier":true,"actual_changed_frame_and_confirmation_refused":true,
            "authenticated_head_transition_preserved_candidate":true,"original_client_receipt_unchanged":true,
            "provider_current_protection_qualification":"PASS_S18_FIXTURE_SCOPE",
            "full_workflow_projection":"NOT_APPLICABLE","s28_capacity_admission_qualified":false,
            "actual_funded_provider_protection_and_challenge_verified":true,"new_financial_network_initializations":0}),
        )
    })();
    if let Err(stage) = result {
        eprintln!("S28_SIGNED_REENTRY_FIXTURE FAIL {stage}");
    }
    assert!(result.is_ok(), "S28_SIGNED_REENTRY_FIXTURE_FAILED");
}

#[test]
#[ignore = "exact retained CASE05 candidate, same fixture providers and genuine finalize-next suffix only; no new proof or seal"]
fn retained_case05_signed_reentry_releases_exact_candidate_and_refuses_included_or_changed_material()
 {
    let result = case05_reentry_check(false);
    if let Err(stage) = result {
        eprintln!("S28_RETAINED_SIGNED_REENTRY_FIXTURE FAIL {stage}");
    }
    assert!(result.is_ok(), "S28_RETAINED_SIGNED_REENTRY_FIXTURE_FAILED");
}

#[test]
#[ignore = "read-only actual included CASE05 kind2 ancestor of current kind1; no upload/Confirm/proof/seal/history advance"]
fn retained_case05_history_ancestor_binding_and_included_refusal() {
    let result = case05_reentry_check(true);
    if let Err(stage) = result {
        eprintln!("S28_HISTORY_BINDING_FIXTURE FAIL {stage}");
    }
    assert!(result.is_ok(), "S28_HISTORY_BINDING_FIXTURE_FAILED");
}

fn case05_reentry_check(binding_only: bool) -> Check {
    use crate::{
        pndr_contact_runtime::ContactRuntime,
        pndr_owner_backend::{PndrOwnerBackend, PndrOwnerBackendConfig, ReleaseTarget},
        pndr_send_contact::PinnedContactWorker,
        runtime_actor::{Backend, RuntimeActor},
        wallet_store::IntentState,
    };
    (|| -> Check {
        let f = crate::pndr_current_state_tests::load_existing_s28_signed_reentry()?;
        let index_value = std::env::var("CEC_PNDR_S28_CONTINUATION_INDEX")
            .map(Some)
            .or_else(|error| match error {
                std::env::VarError::NotPresent => Ok(None),
                _ => Err("S28_CONTINUATION_INDEX"),
            })?;
        let index = continuation_index(index_value.as_deref())?;
        let check_prefix = if binding_only {
            "history-binding"
        } else {
            "retained"
        };
        let provider_root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02/reentry-01",
        );
        let socket = provider_root.join(format!("rt{index:02}.sock"));
        let mut control = socket.as_os_str().to_os_string();
        control.push(".control");
        need(
            socket.as_os_str().len() <= 100 && control.len() <= 100,
            "S28_REENTRY_RETAINED_ACTOR_SOCKET_BOUND",
        )?;
        private_dir(provider_root)?;
        if !binding_only {
            for name in [
                "offline-hop-0-candidate.bin",
                "offline-hop-0-manifest.json",
                "offline-hop-0-blocks",
            ] {
                need(
                    matches!(std::fs::symlink_metadata(f.source.join(name)), Err(error)
                if error.kind() == std::io::ErrorKind::NotFound),
                    "S28_REENTRY_RETAINED_NO_SUFFIX_REPLAY",
                )?;
            }
            need(
                matches!(std::fs::symlink_metadata(f.cases.join("exact-retained-release.bin")), Err(error)
            if error.kind() == std::io::ErrorKind::NotFound),
                "S28_REENTRY_RETAINED_NO_RELEASE_REPLAY",
            )?;
        }
        let owner_root = f.cases.join("signed-reentry-owner");
        private_dir(&owner_root)?;
        let retained_plan = provider_root.join("provider-plan");
        let mut resume_plan = b"PNDRS18D\x02".to_vec();
        resume_plan.push(4);
        let rawpath = retained_plan
            .to_str()
            .ok_or("S28_REENTRY_RETAINED_PLAN")?
            .as_bytes();
        resume_plan.extend((rawpath.len() as u32).to_be_bytes());
        resume_plan.extend(rawpath);
        let resume_path =
            provider_root.join(format!("{check_prefix}-provider-resume-plan-{index:02}"));
        match std::fs::symlink_metadata(&resume_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                write_private_new(&resume_path, &resume_plan)?
            }
            Ok(metadata) => {
                use std::os::unix::fs::MetadataExt;
                need(
                    metadata.is_file()
                        && metadata.nlink() == 1
                        && read_private(&resume_path, 8192)?.as_slice() == resume_plan.as_slice(),
                    "S28_REENTRY_RETAINED_PLAN_CHANGED",
                )?;
            }
            Err(_) => return Err("S28_REENTRY_RETAINED_PLAN_METADATA"),
        }
        let provider_pin = reentry_fixture_role("CEC_PNDR_S17_PROVIDER_WORKER")?;
        let provider = SignedReentryFixtureProvider::start(
            &resume_path,
            provider_root,
            &f.cases
                .join(format!("{check_prefix}-provider-capture-{index:02}")),
            &provider_pin,
        )?;
        let endpoint_root = provider_root.join("hop-0");
        let helper_pin = reentry_fixture_role("CEC_PNDR_S17_HISTORY_HELPER")?;
        need(helper_pin.path == f.helper, "S28_REENTRY_HELPER_PIN")?;
        let service_engine = f.source.join("engine-genesis.json");
        let service_genesis = check(
            ApplicationGenesis::load_pndr_evaluation(
                &f.helper,
                &service_engine,
                Sha256::digest(read_private(&service_engine, 32 * 1024 * 1024)?.as_slice()).into(),
                f.genesis.ledger().context().config,
                cec_crypto::ProfileArtifacts::embedded(),
            ),
            "S28_REENTRY_EXISTING_GENESIS",
        )?;
        let services = Arc::new(check(
            PndrOwnerServices::new(
                OwnerServiceConfig {
                    replacement_bootstrap: None,
                    archive_codec: cec_abci::pndr_transport::ArchiveCodec::J3,
                    owner_root: provider_root.into(),
                    original: provider_root.join("owner-1-original"),
                    recovery_backend: provider_root
                        .join("sender-recovery/original-recovery-backend"),
                    endpoint_root: endpoint_root.clone(),
                    writer_context: endpoint_root.join("writer-context"),
                    clock: provider_root.join("clock"),
                    recipient_key_cipher: provider_root.join("recipient-key.cipher"),
                    sender_key_cipher: provider_root.join("sender-key.cipher"),
                    discovery_original: endpoint_root.join("sender-original"),
                    discovery_key_cipher: provider_root.join("sender-key.cipher"),
                    archive_worker: reentry_fixture_role("CEC_PNDR_S17_ARCHIVE_WORKER")?,
                    archive_verifier: reentry_fixture_role("CEC_PNDR_S17_ARCHIVE_VERIFIER")?,
                    envelope_worker: reentry_fixture_role("CEC_PNDR_S17_ENVELOPE_WORKER")?,
                    provider_worker: reentry_fixture_role("CEC_PNDR_S17_PROVIDER_WORKER")?,
                    current_discovery_worker: None,
                    directory_floor: None,
                    history_helper: helper_pin,
                    engine_genesis: f.source.join("engine-genesis.json"),
                    history_blocks: f.source.join("offline-hop-0-blocks"),
                    public_pages: owner_root.join("public-pages"),
                    required_until: 180,
                    current_local_plan: None,
                },
                Arc::new(service_genesis),
            ),
            "S28_REENTRY_SERVICES_DATA_PINS",
        )?);

        let authority = check(services.connect(), "S28_REENTRY_RETAINED_AUTHORITY")?;
        let keyring = owner_root.join("keyring");
        check(
            authority.check_retained_epoch(&keyring),
            "S28_REENTRY_RETAINED_EPOCH",
        )?;
        let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?
            .as_slice()
            .try_into()
            .map_err(|_| "S28_REENTRY_RETAINED_WALLET_ID")?;
        let context = f.genesis.ledger().context();
        let indexed = owner_root.join("wallet/indexed-objects-v2");
        let head = check(
            OpenedJointHead::open_initial_publication(
                &keyring,
                &indexed.join("objects"),
                JointContext {
                    network: context.network,
                    config: context.config,
                    profile: context.profile,
                    genesis: f.genesis.ledger().genesis_hash(),
                },
                identity,
                authority,
            ),
            "S28_REENTRY_RETAINED_PUBLISHED_REOPEN",
        )?;
        need(
            head.requires_publication_archive(),
            "S28_REENTRY_RETAINED_PUBLISHED_WRITER",
        )?;
        check(head.check_writable(), "S28_REENTRY_RETAINED_CURRENT_WRITER")?;
        let store = check(
            WalletStore::open_joint(&indexed, head),
            "S28_REENTRY_RETAINED_PUBLISHED_STORE",
        )?;
        let view = check(
            VerifiedIncremental::restore(
                &f.genesis,
                check(store.joint_head(), "S28_REENTRY_RETAINED_PUBLISHED_HEAD")?,
                &owner_root.join("public-pages"),
            ),
            "S28_REENTRY_RETAINED_PUBLISHED_VIEW",
        )?;
        let mut owner = Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root: owner_root,
        };
        let operations = check(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S28_REENTRY_RETAINED_WORKFLOW",
        )?;
        need(
            operations.len() == 1,
            "S28_REENTRY_RETAINED_UNIQUE_WORKFLOW",
        )?;
        let operation = operations[0].clone();
        let quote = operation.quote.clone();
        let local_command = hex::encode(operation.command);
        need(
            local_command == "42".repeat(16)
                && quote.amount == 500
                && quote.fee == f.genesis.ledger().descriptor().fee()
                && quote.memo == "isolated signed reentry fixture"
                && quote.request_id.is_none(),
            "S28_REENTRY_RETAINED_EXACT_QUOTE",
        )?;
        if binding_only {
            return case05_history_binding_check(&f, &services, &mut owner, &operation, index);
        }
        let sender_root: [u8; 32] =
            read_private(&f.cases.join("sender-policy/independent-root.bin"), 32)?
                .as_slice()
                .try_into()
                .map_err(|_| "S28_REENTRY_RETAINED_CHANGE_ROOT")?;
        let recipient_root =
            read_private(&f.cases.join("recipient-policy/independent-root.bin"), 32)?;
        need(
            quote.root_hex == hex::encode(recipient_root.as_slice()),
            "S28_REENTRY_RETAINED_RECIPIENT",
        )?;
        let contact_pin = reentry_fixture_role("CEC_PNDR_S17_CONTACT_WORKER")?;
        let context = f.genesis.ledger().context();
        // The interrupted test did not persist its unused original own_root.
        // This actual retained contact is explicitly a NEW transient routing
        // context, not a reconstruction of the predecessor application root.
        // The backend below accepts only the stored command and exact quote.
        let runtime = ContactRuntime {
            own_root: sender_root,
            change_root: sender_root,
            context: cec_crypto::pndr_contacts::RequestContext {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: f.genesis.ledger().genesis_hash(),
            },
            worker: check(
                PinnedContactWorker::pin(&contact_pin.path, contact_pin.sha256),
                "S28_REENTRY_CONTACT_PIN",
            )?,
        };
        let outbox = check(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "S28_REENTRY_RETAINED_OUTBOX",
        )?
        .ok_or("S28_REENTRY_RETAINED_OUTBOX")?;
        need(
            outbox.command == operation.native_command
                && check(
                    owner
                        .wallet
                        .pndr_owner_proof_dispatched(operation.native_command),
                    "S28_REENTRY_RETAINED_DISPATCH",
                )?
                && matches!(check(owner.wallet.store.intent_state(&operation.native_command),
                "S28_REENTRY_RETAINED_INTENT")?, Some(IntentState::Proved { tx }) if tx == outbox.tx),
            "S28_REENTRY_RETAINED_SIGNED_OPERATION",
        )?;
        require_unapplied_signed_candidate(&mut owner.view, outbox.tx)?;
        check(
            owner.wallet.store.audit_pndr_send(),
            "S28_REENTRY_RETAINED_AUDIT",
        )?;
        let expected_nf = f.expected_nf(0, 0, 1)?;
        let intent = check(
            owner.wallet.store.intent_data(&operation.native_command),
            "S28_REENTRY_RETAINED_INPUT",
        )?;
        let (_, locks) = check(
            owner.wallet.store.inspection_notes_and_locks(),
            "S28_REENTRY_RETAINED_LOCKS",
        )?;
        need(
            intent.original.is_none()
                && intent.inputs == vec![expected_nf]
                && locks.len() == 1
                && check(
                    owner.wallet.store.lock_data(&expected_nf),
                    "S28_REENTRY_RETAINED_LOCK",
                )?
                .is_some_and(|lock| lock.original == outbox.tx && lock.current_child.is_none())
                && check(owner.view.spend(&expected_nf), "S28_REENTRY_RETAINED_SPEND")?.is_none()
                && check(
                    owner.view.sealed_by(&expected_nf),
                    "S28_REENTRY_RETAINED_SEALED",
                )?
                .is_none(),
            "S28_REENTRY_RETAINED_EXACT_LOCK_DISPOSITION",
        )?;
        let parsed = check(
            cec_crypto::pndr_public::parse(&outbox.bytes),
            "S28_REENTRY_RETAINED_NATIVE_PARSE",
        )?;
        need(
            check(
                owner.view.accepted_root(&parsed.effects.anchor),
                "S28_REENTRY_RETAINED_ANCHOR",
            )?,
            "S28_REENTRY_RETAINED_ANCHOR",
        )?;
        let checked = f
            .genesis
            .crypto()
            .verify_checked_payment(
                &outbox.bytes,
                &cec_crypto::PaymentContext {
                    network_id: context.network,
                    config_hash: context.config,
                    profile_id: context.profile,
                    fee: f.genesis.ledger().descriptor().fee(),
                },
                &owner.view.genesis_hash(),
                &[parsed.effects.anchor],
                owner.view.network_descriptor().payment_profile(),
            )
            .map_err(|_| "S28_REENTRY_RETAINED_NATIVE_VERIFY")?;
        let native = check(
            owner.wallet.store.operation(&outbox.tx),
            "S28_REENTRY_RETAINED_NATIVE_BINDING",
        )?
        .ok_or("S28_REENTRY_RETAINED_NATIVE_BINDING")?;
        need(
            checked.kind() == cec_crypto::PaymentKind::Ordinary
                && *checked.tx_id() == outbox.tx
                && parsed.effects.id() == outbox.eid
                && *checked.nullifiers() == native.candidate_scope
                && native.owned_real_inputs == vec![expected_nf]
                && native.original.is_none()
                && checked.nullifiers().contains(&expected_nf),
            "S28_REENTRY_RETAINED_NATIVE_BINDING",
        )?;
        let frames = check(
            owner.wallet.store.pndr_frames(&operation.native_command),
            "S28_REENTRY_RETAINED_FRAMES",
        )?
        .ok_or("S28_REENTRY_RETAINED_FRAMES")?;
        let frame_ids = signed_frame_identities(&frames)?;
        let before = check(
            pndr_recovery::retained_pending_projection(
                &mut owner.wallet.store,
                operation.native_command,
            ),
            "S28_REENTRY_RETAINED_PROJECTION",
        )?;
        let baseline = json!({"selected_head":hex::encode(owner.view.selection_hash()),
            "private_generation":owner.wallet.store.generation(),"transaction":hex::encode(outbox.tx),
            "native_bytes_sha256":hex::encode(Sha256::digest(&outbox.bytes))});
        let transition = signed_selection_transition(
            &mut owner.wallet.store,
            operation.native_command,
            &baseline,
        )?;
        let mut changed = frames[0].note.clone();
        *changed.last_mut().ok_or("S28_REENTRY_FRAME")? ^= 1;
        need(
            owner
                .wallet
                .store
                .pndr_retain_frame(operation.native_command, 0, Purpose::Note, &changed)
                .is_err(),
            "S28_REENTRY_CHANGED_FRAME_REFUSED",
        )?;
        // Open the original client context only to verify its unchanged DATA.
        // Its overlong absent socket is not the actual transient actor route.
        let original_socket = f.cases.join("absent-owner.sock");
        let client = check(
            RuntimeClient::open(&original_socket, &f.cases.join("client")),
            "S28_REENTRY_RETAINED_CLIENT",
        )?;
        let (retained, exact) = exact_retained_confirmation(&client, &local_command, &quote)?;
        let request_path = check(
            client.request_file(&retained),
            "S28_REENTRY_RETAINED_REQUEST",
        )?;
        let receipt_path = check(
            client.receipt_file(&retained),
            "S28_REENTRY_RETAINED_RECEIPT",
        )?;
        let request_before = read_private(&request_path, 128 * 1024)?;
        let receipt_before = read_private(&receipt_path, 128 * 1024)?;
        let mut changed_quote = quote.clone();
        changed_quote.amount += 1;
        need(
            exact_retained_confirmation(&client, &local_command, &changed_quote).is_err(),
            "S28_REENTRY_CHANGED_CONFIRM_REFUSED",
        )?;
        save(
            &f.cases
                .join(format!("retained-postfailure-baseline-{index:02}.json")),
            &json!({
            "schema":"cec-pndr-s28-fixture-retained-postfailure-baseline-v1",
            "observed_after_failed_preflight":true,"candidate":baseline,"frame_identities":frame_ids,
            "selection_transition":transition,"request_sha256":hex::encode(Sha256::digest(request_before.as_slice())),
            "receipt_sha256":hex::encode(Sha256::digest(receipt_before.as_slice())),
            "original_application_runtime_root_restored":false,"transient_runtime_root":hex::encode(sender_root),
            "routing_context_source":"ACTUAL_SAVED_SENDER_CONTACT_ROOT",
            "original_client_socket_sha256":hex::encode(Sha256::digest(original_socket.to_str().ok_or("S28_REENTRY_SOCKET")?.as_bytes())),
            "transient_actor_socket_sha256":hex::encode(Sha256::digest(socket.to_str().ok_or("S28_REENTRY_SOCKET")?.as_bytes())),
            "this_selector_setup_proof_calls":0,"this_selector_setup_seal_calls":0,"release_authority":"NONE"}),
        )?;
        let seal_pin = reentry_fixture_role("CEC_PNDR_S17_SEAL_WORKER")?;
        let sealer = Arc::new(check(
            crate::pndr_seal::PinnedSealWorker::pin(&seal_pin.path, seal_pin.sha256),
            "S28_REENTRY_SEAL_PIN",
        )?);
        retained_current_protection(
            &services,
            &mut owner.wallet,
            &mut owner.view,
            &operation,
            |initial| {
                need(!initial, "S28_REENTRY_EXPLICIT_S18_BOOTSTRAP_SCOPE")?;
                save(
                    &f.cases.join(format!(
                        "retained-precall-protection-intent-{index:02}.json"
                    )),
                    &json!({"scope":"S18_COMPONENT_NORMAL_RETAINED_CURRENT_PROTECTION",
                    "full_workflow_projection":"NOT_APPLICABLE",
                    "s28_capacity_admission_qualified":false,
                    "initial_protection_previously_recorded":initial,
                    "financial_confirm_release_authority":"NONE"}),
                )
            },
        )?;
        let owner_root = owner.root.clone();
        let release_path = f.cases.join("exact-retained-release.bin");
        let backend = check(
            PndrOwnerBackend::new(
                owner.wallet,
                owner.view,
                runtime,
                services.clone(),
                PndrOwnerBackendConfig {
                    crypto: f.genesis.crypto(),
                    seal_worker: sealer,
                    seal_timeout: Duration::from_secs(30),
                    proof_timeout: Duration::from_secs(180),
                    release: ReleaseTarget::Offline {
                        path: release_path.clone(),
                    },
                    history_target: None,
                    observation_deadline: None,
                    requests: None,
                },
            ),
            "S28_REENTRY_BACKEND",
        )?;
        REENTRY_PROOF_CONSTRUCTIONS.store(0, std::sync::atomic::Ordering::SeqCst);
        REENTRY_SEAL_CONSTRUCTIONS.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut guarded = CountedSignedReentry {
            backend,
            command: local_command.clone(),
            quote: quote.clone(),
        };
        let denied = check(
            guarded.execute(crate::runtime_ipc::RuntimeRequest {
                schema: crate::runtime_ipc::SCHEMA.into(),
                command: crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                    operation: Command::Confirm {
                        command_id: local_command.clone(),
                        quote: changed_quote,
                    },
                },
            }),
            "S28_REENTRY_WRAPPER_CHANGED_CONFIRM",
        )?;
        need(
            denied.status == ResponseStatus::Refused,
            "S28_REENTRY_WRAPPER_CHANGED_CONFIRM",
        )?;
        let actor = check(
            RuntimeActor::start(&socket, guarded),
            "S28_REENTRY_REAL_ACTOR",
        )?;
        save(
            &f.cases
                .join(format!("retained-operator-resume-intent-{index:02}.json")),
            &json!({"scope":"ONE_SAME_RETAINED_CONFIRM",
            "request_sha256":retained.request_sha256_hex(),"new_proof_or_seal_authority":false}),
        )?;
        let reply = check(
            crate::runtime_ipc::call(&socket, exact),
            "S28_REENTRY_REAL_CONFIRM_IPC",
        )?;
        confirmation_observation(&reply, &local_command)?;
        let release_end = Instant::now() + Duration::from_secs(300);
        while !release_path.exists() {
            need(
                !actor.is_finished() && Instant::now() < release_end,
                "S28_REENTRY_REAL_PROTECTED_RELEASE",
            )?;
            std::thread::sleep(Duration::from_millis(50));
        }
        let report = check(actor.shutdown(), "S28_REENTRY_REAL_ACTOR_STOP")?;
        need(
            report.result.is_ok()
                && report.stats.proof_jobs_started == 0
                && report.stats.worker_failures == 0
                && report.stats.network_jobs_started > 0
                && REENTRY_PROOF_CONSTRUCTIONS.load(std::sync::atomic::Ordering::SeqCst) == 0
                && REENTRY_SEAL_CONSTRUCTIONS.load(std::sync::atomic::Ordering::SeqCst) == 0,
            "S28_REENTRY_ZERO_ADDITIONAL_PROOF_SEAL",
        )?;
        need(
            read_private(&release_path, 65536)?.as_slice() == outbox.bytes.as_slice(),
            "S28_REENTRY_EXACT_RELEASE_BYTES",
        )?;
        let authority = check(services.connect(), "S28_REENTRY_PUBLISHED_AUTHORITY")?;
        check(
            authority.check_retained_epoch(&owner_root.join("keyring")),
            "S28_REENTRY_PUBLISHED_EPOCH",
        )?;
        let identity = read_private(&owner_root.join("keyring/llwr-wallet-id"), 32)?
            .as_slice()
            .try_into()
            .map_err(|_| "S28_REENTRY_WALLET_ID")?;
        let c = f.genesis.ledger().context();
        let indexed = owner_root.join("wallet/indexed-objects-v2");
        let head = check(
            OpenedJointHead::open_publication(
                &owner_root.join("keyring"),
                &indexed.join("objects"),
                JointContext {
                    network: c.network,
                    config: c.config,
                    profile: c.profile,
                    genesis: f.genesis.ledger().genesis_hash(),
                },
                identity,
                authority,
            ),
            "S28_REENTRY_PUBLISHED_REOPEN",
        )?;
        let store = check(
            WalletStore::open_joint(&indexed, head),
            "S28_REENTRY_PUBLISHED_STORE",
        )?;
        let view = check(
            VerifiedIncremental::restore(
                &f.genesis,
                check(store.joint_head(), "S28_REENTRY_PUBLISHED_HEAD")?,
                &owner_root.join("public-pages"),
            ),
            "S28_REENTRY_PUBLISHED_VIEW",
        )?;
        let mut owner = Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root: owner_root,
        };
        let successor = signed_selection_transition(
            &mut owner.wallet.store,
            operation.native_command,
            &baseline,
        )?;
        need(
            successor["authenticated_transitions"]
                .as_u64()
                .is_some_and(|count| count > 0),
            "S28_REENTRY_RETAINED_AUTHENTICATED_SUCCESSOR",
        )?;
        save(
            &f.cases
                .join(format!("retained-selection-transition-{index:02}.json")),
            &successor,
        )?;
        need(
            check(
                pndr_recovery::retained_pending_projection(
                    &mut owner.wallet.store,
                    operation.native_command,
                ),
                "S28_REENTRY_PENDING_AFTER",
            )?
            .as_slice()
                == before.as_slice(),
            "S28_REENTRY_PENDING_BYTES_UNCHANGED",
        )?;
        need(
            read_private(&receipt_path, 128 * 1024)?.as_slice() == receipt_before.as_slice()
                && read_private(&request_path, 128 * 1024)?.as_slice() == request_before.as_slice(),
            "S28_REENTRY_CLIENT_RECORDS_UNCHANGED",
        )?;
        need(
            signed_frame_identities(
                &check(
                    owner.wallet.store.pndr_frames(&operation.native_command),
                    "S28_REENTRY_FRAMES",
                )?
                .ok_or("S28_REENTRY_FRAMES")?,
            )? == frame_ids,
            "S28_REENTRY_FRAME_BYTES_UNCHANGED",
        )?;
        // Reuse the existing one-candidate terminal signer handoff. No validator
        // or native financial network is started by this test.
        write_private_new(&f.source.join("offline-hop-0-candidate.bin"), &outbox.bytes)?;
        save(
            &f.cases
                .join(format!("signed-reentry-retained-ready-{index:02}.json")),
            &json!({"scope":"RETAINED_CASE05_PUBLISHED_S18_PROTECTED_RELEASE",
            "setup_native_proof_calls_predecessor":1,"setup_frame_seal_calls_predecessor":4,"this_selector_setup_proof_calls":0,"this_selector_setup_seal_calls":0,"original_application_runtime_root_restored":false,"transient_fixture_routing_context":true,"reentry_proof_work_constructed":0,
            "reentry_seal_work_constructed":0,"provider_release_qualification":"PASS_S18_FIXTURE_SCOPE",
            "full_workflow_projection":"NOT_APPLICABLE","s28_capacity_admission_qualified":false,
            "actual_funded_provider_protection_and_challenge_verified":true,
            "new_financial_network_initializations":0,"awaiting_existing_finalize_next_hop":0}),
        )?;
        let end = Instant::now() + Duration::from_secs(600);
        let manifest = f.source.join("offline-hop-0-manifest.json");
        while !manifest.exists() {
            need(Instant::now() < end, "S28_REENTRY_SUFFIX_DEADLINE")?;
            std::thread::sleep(Duration::from_millis(50));
        }
        check(
            services.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                6,
                Instant::now() + Duration::from_secs(120),
            ),
            "S28_REENTRY_GENUINE_INCLUDED_SUFFIX",
        )?;
        need(
            check(owner.view.applied(&outbox.tx), "S28_REENTRY_INCLUDED_VIEW")?.is_some(),
            "S28_REENTRY_INCLUDED_VIEW",
        )?;
        drop(check(
            owner.wallet.pndr_inspect_inclusion(
                &mut owner.view,
                &f.genesis.crypto(),
                operation.native_command,
            ),
            "S28_REENTRY_INCLUDED_NATIVE_VERIFY",
        )?);
        need(
            require_unapplied_signed_candidate(&mut owner.view, outbox.tx).is_err(),
            "S28_REENTRY_INCLUDED_REFUSED",
        )?;
        need(
            signed_frame_identities(
                &check(
                    owner.wallet.store.pndr_frames(&operation.native_command),
                    "S28_REENTRY_FRAMES",
                )?
                .ok_or("S28_REENTRY_FRAMES")?,
            )? == frame_ids,
            "S28_REENTRY_INCLUDED_FRAME_BYTES_UNCHANGED",
        )?;
        need(
            read_private(&receipt_path, 128 * 1024)?.as_slice() == receipt_before.as_slice()
                && read_private(&request_path, 128 * 1024)?.as_slice() == request_before.as_slice(),
            "S28_REENTRY_INCLUDED_CLIENT_RECORDS_UNCHANGED",
        )?;
        drop(owner);
        drop(services);
        drop(provider);
        save(
            &f.cases
                .join(format!("signed-reentry-retained-result-{index:02}.json")),
            &json!({"status":"PASS","scope":"RETAINED_CASE05_PUBLISHED_S18_REENTRY_AND_INCLUDED_REFUSAL",
            "setup_native_proof_calls_predecessor":1,"setup_frame_seal_calls_predecessor":4,"this_selector_setup_proof_calls":0,"this_selector_setup_seal_calls":0,"original_application_runtime_root_restored":false,"transient_fixture_routing_context":true,"reentry_proof_work_constructed":0,"reentry_seal_work_constructed":0,
            "actual_included_native_verifier":true,"actual_changed_frame_and_confirmation_refused":true,
            "authenticated_head_transition_preserved_candidate":true,"original_client_receipt_unchanged":true,
            "provider_current_protection_qualification":"PASS_S18_FIXTURE_SCOPE",
            "full_workflow_projection":"NOT_APPLICABLE","s28_capacity_admission_qualified":false,
            "actual_funded_provider_protection_and_challenge_verified":true,"new_financial_network_initializations":0}),
        )
    })()
}

fn case05_history_binding_check(
    f: &Fixture,
    services: &PndrOwnerServices,
    owner: &mut Receiver,
    operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    index: u32,
) -> Check {
    let command = operation.native_command;
    let outbox = check(
        owner.wallet.store.pndr_outbox(&command),
        "S28_HISTORY_BINDING_OUTBOX",
    )?
    .ok_or("S28_HISTORY_BINDING_OUTBOX")?;
    need(
        outbox.command == command
            && check(
                owner.wallet.pndr_owner_proof_dispatched(command),
                "S28_HISTORY_BINDING_DISPATCH",
            )?
            && matches!(check(owner.wallet.store.intent_state(&command),"S28_HISTORY_BINDING_INTENT")?,
            Some(crate::wallet_store::IntentState::Proved { tx }) if tx == outbox.tx),
        "S28_HISTORY_BINDING_OTHERWISE_VALID_SIGNED_OPERATION",
    )?;
    let frames = check(
        owner.wallet.store.pndr_frames(&command),
        "S28_HISTORY_BINDING_FRAMES",
    )?
    .ok_or("S28_HISTORY_BINDING_FRAMES")?;
    let _ = signed_frame_identities(&frames)?;
    need(
        owner.view.height() == 6
            && check(
                owner.view.applied(&outbox.tx),
                "S28_HISTORY_BINDING_INCLUDED",
            )?
            .is_some()
            && check(
                owner.wallet.store.state_data(&outbox.tx),
                "S28_HISTORY_BINDING_CP",
            )?
            .is_some_and(|state| state.state == CurrentState::Checkpointed),
        "S28_HISTORY_BINDING_ACTUAL_INCLUDED_CP",
    )?;
    need(
        read_private(&f.source.join("offline-hop-0-candidate.bin"), 65536)?.as_slice()
            == outbox.bytes.as_slice(),
        "S28_HISTORY_BINDING_EXACT_OLD_CANDIDATE",
    )?;
    drop(check(
        owner
            .wallet
            .pndr_inspect_inclusion(&mut owner.view, &f.genesis.crypto(), command),
        "S28_HISTORY_BINDING_NATIVE_INCLUSION",
    )?);
    let local_command = hex::encode(operation.command);
    let client = check(
        RuntimeClient::open(&f.cases.join("absent-owner.sock"), &f.cases.join("client")),
        "S28_HISTORY_BINDING_CLIENT",
    )?;
    let retained = check(
        client.load(&local_command),
        "S28_HISTORY_BINDING_SAVED_REQUEST",
    )?;
    let expected = crate::runtime_ipc::RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
            operation: Command::Confirm {
                command_id: local_command,
                quote: operation.quote.clone(),
            },
        },
    };
    need(
        hex::encode(Sha256::digest(check(
            serde_json::to_vec(&expected),
            "S28_HISTORY_BINDING_ENCODING",
        )?)) == retained.request_sha256_hex(),
        "S28_HISTORY_BINDING_EXACT_SAVED_REQUEST",
    )?;
    let request_path = check(
        client.request_file(&retained),
        "S28_HISTORY_BINDING_REQUEST",
    )?;
    let receipt_path = check(
        client.receipt_file(&retained),
        "S28_HISTORY_BINDING_RECEIPT",
    )?;
    let request_before = read_private(&request_path, 128 * 1024)?;
    let receipt_before = read_private(&receipt_path, 128 * 1024)?;
    let snapshot = |wallet: &mut WalletV2| -> Check<Zeroizing<Vec<u8>>> {
        let store = &mut wallet.store;
        let (_, locks) = check(
            store.inspection_notes_and_locks(),
            "S28_HISTORY_BINDING_LOCKS",
        )?;
        let financial = check(
            store.financial_metadata_bytes(),
            "S28_HISTORY_BINDING_FINANCIAL",
        )?;
        Ok(Zeroizing::new(check(
            serde_json::to_vec(&(
                store.generation(),
                check(
                    store.pndr_workflow_operation(&operation.command),
                    "S28_HISTORY_BINDING_WORKFLOW",
                )?,
                check(
                    store.pndr_send_request(&command),
                    "S28_HISTORY_BINDING_REQUEST",
                )?,
                check(store.intent_data(&command), "S28_HISTORY_BINDING_INTENT")?,
                check(store.pndr_outbox(&command), "S28_HISTORY_BINDING_OUTBOX")?,
                check(store.pndr_frames(&command), "S28_HISTORY_BINDING_FRAMES")?,
                locks,
                check(
                    store.pndr_workflow_initial_protection(&command),
                    "S28_HISTORY_BINDING_INITIAL",
                )?,
                financial.as_slice(),
            )),
            "S28_HISTORY_BINDING_SNAPSHOT",
        )?))
    };
    let before = snapshot(&mut owner.wallet)?;
    let exposure_authority = check(services.connect(), "S28_HISTORY_ESCAPE_AUTHORITY")?;
    let decisions = check(
        exposure_authority.lookup_escapes(command, Sha256::digest(&outbox.bytes).into()),
        "S28_HISTORY_ESCAPE_LOOKUP",
    )?;
    need(
        !decisions.is_empty() && decisions.len() <= 16,
        "S28_HISTORY_ACTUAL_ESCAPE_REQUIRED",
    )?;
    for decision in &decisions {
        let pending = check(
            services.retained_escape_ancestor_projection(
                &mut owner.wallet,
                operation,
                &exposure_authority,
                decision.intent(),
            ),
            "S28_HISTORY_ESCAPE_AUTHENTIC_ANCESTOR",
        )?;
        need(!pending.is_empty(), "S28_HISTORY_ESCAPE_PENDING_DATA")?;
    }
    let intent = decisions[0].intent();
    for field in 0..7 {
        let mut changed = intent.clone();
        match field {
            0 => changed.pair[0] ^= 1,
            1 => changed.command[0] ^= 1,
            2 => changed.candidate[0] ^= 1,
            3 => changed.local_state[0] ^= 1,
            4 => changed.native_head[0] ^= 1,
            5 => changed.generation += 1,
            _ => changed.session[0] ^= 1,
        }
        need(
            services
                .retained_escape_ancestor_projection(
                    &mut owner.wallet,
                    operation,
                    &exposure_authority,
                    &changed,
                )
                .is_err(),
            "S28_HISTORY_ESCAPE_CHANGED_BINDING_REFUSED",
        )?;
    }
    let mut changed_operation = operation.clone();
    changed_operation.quote.amount += 1;
    need(
        services
            .retained_escape_ancestor_projection(
                &mut owner.wallet,
                &changed_operation,
                &exposure_authority,
                intent,
            )
            .is_err(),
        "S28_HISTORY_ESCAPE_CHANGED_OPERATION_REFUSED",
    )?;
    let binding = check(
        services.history_ancestor_binding_for_test(&mut owner.wallet, &owner.view),
        "S28_HISTORY_BINDING_AUTHENTIC_ANCESTOR",
    )?;
    // The shared observer verified these against the authenticated retained
    // native3 head/manifest/public metadata and its direct current4 lineage.
    let selected = binding.head;
    let private = binding.private_manifest;
    let public = binding.public_record;
    need(
        crate::pndr_owner_services::history_binding_matches(&binding, selected, private, public),
        "S28_HISTORY_BINDING_POSITIVE",
    )?;
    let canonical = |binding: &cec_core::pndr_publication::NativeBinding| -> [u8; 32] {
        let mut bytes = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        bytes.extend(binding.parent);
        bytes.extend(binding.private_manifest);
        bytes.extend(binding.public_record);
        bytes.push(2);
        Sha256::digest(bytes).into()
    };
    for field in 0..6 {
        let mut changed = binding.clone();
        match field {
            0 => changed.command_kind = 1,
            1 => changed.parent = [0; 32],
            2 => changed.head[0] ^= 1,
            3 => changed.private_manifest[0] ^= 1,
            4 => changed.public_record[0] ^= 1,
            _ => changed.command[0] ^= 1,
        }
        if field == 3 || field == 4 {
            changed.command = canonical(&changed);
        }
        need(
            !crate::pndr_owner_services::history_binding_matches(
                &changed, selected, private, public,
            ),
            "S28_HISTORY_BINDING_CHANGED_FIELD_REFUSED",
        )?;
    }
    need(
        matches!(
            services.prepare_retained_protection(&mut owner.wallet, &mut owner.view, operation),
            Err(crate::WalletError::RecoveryGuarded)
        ),
        "S28_HISTORY_BINDING_INCLUDED_PREPARE_REFUSED",
    )?;
    need(
        snapshot(&mut owner.wallet)?.as_slice() == before.as_slice()
            && read_private(&request_path, 128 * 1024)?.as_slice() == request_before.as_slice()
            && read_private(&receipt_path, 128 * 1024)?.as_slice() == receipt_before.as_slice(),
        "S28_HISTORY_BINDING_UNCHANGED",
    )?;
    save(
        &f.cases
            .join(format!("history-binding-result-{index:02}.json")),
        &json!({
        "schema":"cec-pndr-s28-history-binding-component-v1","status":"PASS",
        "actual_historical_signed_kind":binding.command_kind,"historical_native_serial":3,
        "actual_current_signed_kind":1,"historical_binding_is_authenticated_current_ancestor":true,"verified_height":6,
        "actual_historical_head_manifest_public_record_verified":true,"canonical_history_command_verified":true,
        "changed_field_refusals":6,"actual_native_inclusion_verified":true,
        "authenticated_historical_escape_decisions":decisions.len(),
        "historical_escape_state_and_pending_ancestor_verified":true,
        "changed_escape_binding_refusals":7,"changed_historical_workflow_refused":true,
        "current_pending_exposure_composition_qualified":false,
        "included_candidate_retained_prepare_refused":true,"financial_and_client_records_unchanged":true,
        "uploads":0,"confirm_calls":0,"new_monetary_proof_or_signature_constructions":0,"frame_seals":0,
        "new_publications":0,"full_unapplied_kind2_reentry_qualified":false,"release_authority":"NONE"}),
    )
}

#[test]
#[ignore = "authorized fresh S28 native nine-member context and pinned current providers required"]
fn native_lifecycle_phase() {
    std::panic::set_hook(Box::new(|_| eprintln!("S28_PHASE FAIL PANIC")));
    let result = (|| -> Check {
        let run = Run::load()?;
        let phase = std::env::var("CEC_PNDR_S28_PHASE").map_err(|_| "S28_PHASE")?;
        let target = std::env::var("CEC_PNDR_S28_HEIGHT")
            .unwrap_or_else(|_| "0".into())
            .parse::<u64>()
            .map_err(|_| "S28_HEIGHT")?;
        match phase.as_str() {
            "enroll" => run.enroll(),
            "cards" => run.cards(),
            "contacts" => run.verify_contacts(),
            "bootstrap" => run.bootstrap_receivers(),
            "alice-send" => run.send(1, target, "alice-send"),
            "bob-send" => run.send(2, target, "bob-send"),
            "bob-reconcile-signed" => run.reconcile_bob_signed(),
            "bob-resume-signed" => run.resume_bob_signed(target),
            "bob-bind-included" => run.bind_bob_included(target),
            "alice-finish" => run.observe(1, target, true, "alice-finish"),
            "alice-resume-finish" => run.resume_alice_finish(target),
            "bob-receive" => run.observe(2, target, false, "bob-receive"),
            "bob-finish" => run.observe(2, target, true, "bob-finish"),
            "carol-receive" => run.observe(3, target, false, "carol-receive"),
            "accounting" => run.accounting(target),
            "retained-audit" => run.retained_audit(),
            "privacy" => run.privacy(2, false),
            "privacy-setup" => run.privacy(0, false),
            "privacy-retained" => run.privacy(1, false),
            "privacy-new-work" => run.privacy(1, true),
            _ => Err("S28_PHASE"),
        }
    })();
    match result {
        Ok(()) => println!("S28_PHASE PASS"),
        Err(class) => eprintln!("S28_PHASE FAIL {class}"),
    };
    assert!(result.is_ok(), "S28_PHASE_FAILED");
}

#[cfg(feature = "local-fault-tests")]
#[path = "pndr_s29_native.rs"]
pub(crate) mod pndr_s29_native;

#[path = "pndr_s30_native.rs"]
pub(crate) mod pndr_s30_native;
