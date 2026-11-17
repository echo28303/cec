//! The recovered S18 resident uses destination-owned current custody. Shared
//! command dispatch retains the exact normal approval and original-ID rules.
use super::swaps_s09_resident::{Request, ResidentWallet};
use super::*;
use crate::{
    interactive_authority::{ActionPreview, Session, WireAuthorization},
    native_session_recovered_master::NativeRecoveredWallet,
    protected_master_recovery::ProtectedMasterRecovery,
    runtime_ipc::{RuntimeResponse, TypedRuntimeCommand},
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedOriginal {
    command_id_hex: String,
    original_label: String,
    review: String,
    request: String,
    accepted_result: String,
    observed_query: String,
    failed_query: String,
    local_request_id: String,
    command_request_sha256: String,
}
struct PausedOriginal {
    original: AcceptedOriginal,
    selection: crate::pndr_owner_runtime::PinnedFile,
    pending_read: Option<PendingOwnerRead>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingOwnerRead {
    owner: usize,
    sequence: u64,
    request: String,
    request_sha256: String,
}

fn pending_owner_read(selected: &Value) -> Check<Option<PendingOwnerRead>> {
    let Some(value) = selected.get("pending_owner_read") else {
        return Ok(None);
    };
    let pending: PendingOwnerRead = ck(
        serde_json::from_value(value.clone()),
        "S18_PENDING_READ_SELECTION_CODEC",
    )?;
    need(
        pending.owner == 1
            && pending.sequence == 73
            && pending.request == "resident-1/inbox/000073.json"
            && digest(&json!(pending.request_sha256))
            && selected["retained"][pending.request.as_str()] == pending.request_sha256,
        "S18_PENDING_READ_SELECTION_SCOPE",
    )?;
    Ok(Some(pending))
}

impl PendingOwnerRead {
    fn checked_request(&self, sequence: u64, raw: &[u8]) -> Check<Request> {
        need(
            sequence == self.sequence && hex::encode(Sha256::digest(raw)) == self.request_sha256,
            "S18_PENDING_READ_CURRENT_QUEUE_AND_PIN",
        )?;
        let value = ck(
            cec_core::cj::parse_unique(raw, 262144),
            "S18_PENDING_READ_JSON",
        )?;
        ck(
            cec_core::cj::exact_fields(
                &value,
                &["schema", "sequence", "label", "action", "original_label"],
            ),
            "S18_PENDING_READ_FIELDS",
        )?;
        let request: Request = ck(serde_json::from_value(value), "S18_PENDING_READ_CODEC")?;
        need(
            request.schema == "cec-swaps-s18-resident-request-v1"
                && request.sequence == 73
                && request.label == "primary-33-accepted-native-query-8"
                && request.action == "query"
                && request.original_label.as_deref() == Some("native-claim"),
            "S18_PENDING_READ_EXACT_ORIGINAL_QUERY",
        )?;
        Ok(request)
    }
}

fn save_resident_result(
    results: &Path,
    request: &Request,
    raw: &[u8],
    started: Instant,
    outcome: Check<Value>,
) -> Check {
    let response = match outcome {
        Ok(value) => json!({"ok":true,"result":value}),
        Err(class) => json!({"ok":false,"error_class":class}),
    };
    save(
        &results.join(format!("{:06}.json", request.sequence)),
        &json!({
            "schema":"cec-swaps-s18-resident-result-v1","owner":1,"sequence":request.sequence,
            "label":request.label,"request_sha256":hex::encode(Sha256::digest(raw)),
            "elapsed_ms":started.elapsed().as_millis(),"outcome":response,"recovered":true,
        }),
    )
}

#[test]
fn pending_original_read_accepts_only_the_pinned_unanswered_query() {
    let raw = br#"{"action":"query","label":"primary-33-accepted-native-query-8","original_label":"native-claim","schema":"cec-swaps-s18-resident-request-v1","sequence":73}"#;
    let selection = |raw: &[u8]| {
        let pin = hex::encode(Sha256::digest(raw));
        json!({"pending_owner_read":{"owner":1,"sequence":73,
            "request":"resident-1/inbox/000073.json","request_sha256":pin},
            "retained":{"resident-1/inbox/000073.json":pin}})
    };
    let selected = selection(raw);
    let pending = pending_owner_read(&selected).unwrap().unwrap();
    assert_eq!(pending.checked_request(73, raw).unwrap().action, "query");
    assert!(pending.checked_request(74, raw).is_err());
    assert!(pending.checked_request(73, b"changed").is_err());
    for (field, value) in [
        ("schema", json!("foreign")),
        ("sequence", json!(74)),
        ("label", json!("other-query")),
        ("action", json!("continue_swap")),
        ("original_label", json!("new-claim")),
        ("approve", json!(true)),
        ("operation", Value::Null),
    ] {
        let mut changed: Value = serde_json::from_slice(raw).unwrap();
        changed[field] = value;
        let changed = serde_json::to_vec(&changed).unwrap();
        let pending = pending_owner_read(&selection(&changed)).unwrap().unwrap();
        assert!(pending.checked_request(73, &changed).is_err(), "{field}");
    }
    for (field, value) in [
        ("owner", json!(0)),
        ("sequence", json!(74)),
        ("request", json!("resident-1/inbox/000074.json")),
        ("request_sha256", json!("00".repeat(32))),
        ("approve", json!(true)),
    ] {
        let mut changed = selected.clone();
        changed["pending_owner_read"][field] = value;
        assert!(pending_owner_read(&changed).is_err(), "{field}");
    }
    assert!(pending_owner_read(&json!({})).unwrap().is_none());
}
fn digest(value: &Value) -> bool {
    value.as_str().is_some_and(|v| {
        v.len() == 64
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn resume_acknowledged(response: &RuntimeResponse) -> bool {
    matches!(
        response.status,
        ResponseStatus::Accepted | ResponseStatus::Observed
    ) && response.error_code.is_none()
}
fn unpaused_status(response: &RuntimeResponse) -> bool {
    response.status == ResponseStatus::Observed
        && response.error_code.is_none()
        && response
            .payload
            .as_ref()
            .is_some_and(|payload| !payload.paused)
}

#[test]
fn resume_control_ack_requires_actual_unpaused_observation() {
    use crate::runtime_ipc::{ResponseCode, StatusPayload, SyncPhase};
    let mut control = RuntimeResponse::new(ResponseStatus::Accepted);
    assert!(resume_acknowledged(&control));
    control.status = ResponseStatus::Observed;
    assert!(resume_acknowledged(&control));
    for status in [
        ResponseStatus::Unknown,
        ResponseStatus::Refused,
        ResponseStatus::Deferred,
        ResponseStatus::Stopped,
    ] {
        control.status = status;
        assert!(!resume_acknowledged(&control));
    }
    control.status = ResponseStatus::Accepted;
    control.error_code = Some(ResponseCode::AuthorityGuarded);
    assert!(!resume_acknowledged(&control));
    let mut status = RuntimeResponse::new(ResponseStatus::Observed);
    assert!(!unpaused_status(&status));
    status.payload = Some(StatusPayload {
        generation: 1,
        verified_height: 1,
        private_scan_height: 1,
        pending_commands: 0,
        paused: false,
        sync_phase: SyncPhase::Cached,
        seed_only_guard: false,
        contradiction_guard: false,
        requested_target_height: None,
        untrusted_target_height: None,
    });
    assert!(unpaused_status(&status));
    status.payload.as_mut().unwrap().paused = true;
    assert!(!unpaused_status(&status));
    status.payload.as_mut().unwrap().paused = false;
    status.status = ResponseStatus::Accepted;
    assert!(!unpaused_status(&status));
    status.status = ResponseStatus::Observed;
    status.error_code = Some(ResponseCode::AuthorityGuarded);
    assert!(!unpaused_status(&status));
}
fn paused_original(run: &Run) -> Check<Option<PausedOriginal>> {
    let Some(flag) = std::env::var_os("CEC_SWAPS_S18_PAUSED_START") else {
        return Ok(None);
    };
    need(
        flag == "1"
            && run.root.as_os_str()
                == Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.root).as_os_str(),
        "S18_PAUSED_ORIGINAL_SCOPE",
    )?;
    let path = PathBuf::from(
        std::env::var_os("CEC_SWAPS_S18_OPERATION_SELECTION").ok_or("S18_PAUSED_SELECTION_PATH")?,
    );
    let pin = std::env::var("CEC_SWAPS_S18_OPERATION_SELECTION_SHA256")
        .map_err(|_| "S18_PAUSED_SELECTION_PIN")?;
    need(digest(&json!(pin)), "S18_PAUSED_SELECTION_PIN")?;
    let suffix = format!("-{}.json", &pin[..16]);
    let sequence = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("selection-"))
        .and_then(|name| name.strip_suffix(&suffix))
        .and_then(|name| name.parse::<u64>().ok())
        .filter(|sequence| *sequence >= 27)
        .ok_or("S18_PAUSED_SELECTION_SEQUENCE")?;
    need(
        path.as_os_str()
            == run
                .root
                .join(format!(
                    "live-continuations/selection-{sequence:04}-{}.json",
                    &pin[..16]
                ))
                .as_os_str(),
        "S18_PAUSED_SELECTION_PATH",
    )?;
    let raw = read(&path, 2 * 1024 * 1024)?;
    need(
        hex::encode(Sha256::digest(&raw)) == pin,
        "S18_PAUSED_SELECTION_SHA256",
    )?;
    let selected = ck(
        cec_core::cj::parse_unique(&raw, 2 * 1024 * 1024),
        "S18_PAUSED_SELECTION_JSON",
    )?;
    need(
        selected["sequence"] == sequence
            && selected["schema"] == "cec-swaps-s18-r3-funded-continuation-v1"
            && selected["root"] == json!(run.root)
            && selected["stage"] == "accepted-native-claim-uncertain-before-payout",
        "S18_PAUSED_SELECTION_CONTEXT",
    )?;
    let scheduling = crate::nam_payments_native::swaps_s18::operational_window(&run.root)?;
    need(
        selected["parent_sha256"] == scheduling.parent_sha256
            && selected["window_sha256"]
                == scheduling.parent["fresh_attempt_authority"]["window_sha256"],
        "S18_PAUSED_ORIGINAL_PARENT_WINDOW",
    )?;
    let used = ck(
        cec_core::cj::parse_unique(
            &read(
                &run.root.join(format!("live-uses/use-{sequence:04}.json")),
                65536,
            )?,
            65536,
        ),
        "S18_PAUSED_USE_JSON",
    )?;
    need(
        used["schema"] == "cec-swaps-s18-r3-funded-use-v1"
            && used["root"] == json!(run.root)
            && used["ordinal"] == sequence
            && used["selection"] == json!({"path":path,"sha256":pin})
            && used["parent_sha256"] == selected["parent_sha256"]
            && used["window_sha256"] == selected["window_sha256"]
            && digest(&selected["authorization_sha256"])
            && used["authorization_sha256"] == selected["authorization_sha256"]
            && selected["selected_monotonic_ns"]
                .as_u64()
                .is_some_and(|start| {
                    used["admitted_monotonic_ns"]
                        .as_u64()
                        .is_some_and(|admitted| {
                            admitted >= start
                                && admitted >= scheduling.start
                                && admitted < scheduling.work
                        })
                }),
        "S18_PAUSED_CONSUMED_SELECTION",
    )?;
    let original: AcceptedOriginal = ck(
        serde_json::from_value(selected["native_claim"].clone()),
        "S18_PAUSED_ACCEPTED_ORIGINAL",
    )?;
    need(
        original.command_id_hex == "8a5cbf94f599df1c70838bfba9640856"
            && original.local_request_id == original.command_id_hex
            && original.original_label == "native-claim"
            && original.review == "requests/native-claim-review.json"
            && original.request == "resident-1/inbox/000034.json"
            && original.accepted_result == "resident-1/results/000034.json"
            && original.observed_query == "resident-1/results/000035.json"
            && original.failed_query == "resident-1/results/000036.json"
            && digest(&json!(original.command_request_sha256)),
        "S18_PAUSED_EXACT_ACCEPTED_ORIGINAL",
    )?;
    for name in [
        &original.review,
        &original.request,
        &original.accepted_result,
        &original.observed_query,
        &original.failed_query,
    ] {
        need(
            digest(&selected["retained"][name.as_str()]),
            "S18_PAUSED_ORIGINAL_RECEIPT_PIN",
        )?;
    }
    Ok(Some(PausedOriginal {
        original,
        selection: crate::pndr_owner_runtime::PinnedFile {
            path,
            sha256_hex: pin,
        },
        pending_read: pending_owner_read(&selected)?,
    }))
}
impl PausedOriginal {
    fn query_observed(&self, value: &Value) -> Check<bool> {
        let response: RuntimeResponse = ck(
            serde_json::from_value(value["response"].clone()),
            "S18_PAUSED_QUERY_RESPONSE",
        )?;
        need(
            value["local_request_id"] == self.original.local_request_id
                && value["command_request_sha256"] == self.original.command_request_sha256
                && response.command_id.as_deref() == Some(self.original.command_id_hex.as_str()),
            "S18_PAUSED_OWNING_QUERY_REQUIRED",
        )?;
        match (response.status, response.error_code) {
            (ResponseStatus::Observed, None) => Ok(true),
            (ResponseStatus::Deferred, Some(crate::runtime_ipc::ResponseCode::TransportBusy)) => {
                Ok(false)
            }
            _ => Err("S18_PAUSED_OWNING_QUERY_REQUIRED".into()),
        }
    }
    fn original(
        &self,
        client: &RuntimeClient,
        requests: &Path,
    ) -> Check<crate::runtime_client::RetainedCommand> {
        let retained =
            super::swaps_s09_resident::original(client, requests, &self.original.original_label)?;
        need(
            retained.local_request_id() == self.original.local_request_id
                && retained.request_sha256_hex() == self.original.command_request_sha256
                && matches!(retained.command(), TypedRuntimeCommand::Swap { operation: crate::swap_owner::Command::ProtectiveClaim { command_id, .. } } if command_id == &self.original.command_id_hex),
            "S18_PAUSED_OWNING_ORIGINAL_MISMATCH",
        )?;
        Ok(retained)
    }
    fn request(&self, request: &Request, queried: bool, resumed: bool) -> Check {
        need(request.operation.is_none(), "S18_PAUSED_NO_NEW_SWAP_INTENT")?;
        match request.action.as_str() {
            "status" | "stop" => Ok(()),
            "query" => need(
                request.original_label.as_deref() == Some(self.original.original_label.as_str()),
                "S18_PAUSED_QUERY_EXACT_ORIGINAL",
            ),
            "resume" => need(
                queried
                    && !resumed
                    && request.approve == Some(true)
                    && request.original_label.as_deref()
                        == Some(self.original.original_label.as_str()),
                "S18_PAUSED_QUERY_BEFORE_RESUME",
            ),
            "continue_swap" => need(
                queried
                    && resumed
                    && request.approve == Some(true)
                    && request.original_label.as_deref()
                        == Some(self.original.original_label.as_str()),
                "S18_PAUSED_QUERY_BEFORE_ORIGINAL_CONTINUE",
            ),
            _ => Err("S18_PAUSED_ORIGINAL_ACTION_ONLY".into()),
        }
    }
}

#[test]
fn accepted_original_paused_controls_require_query_resume_and_fresh_approval() {
    let selected = PausedOriginal {
        original: AcceptedOriginal {
            command_id_hex: "8a5cbf94f599df1c70838bfba9640856".into(),
            original_label: "native-claim".into(),
            review: "requests/native-claim-review.json".into(),
            request: "resident-1/inbox/000034.json".into(),
            accepted_result: "resident-1/results/000034.json".into(),
            observed_query: "resident-1/results/000035.json".into(),
            failed_query: "resident-1/results/000036.json".into(),
            local_request_id: "8a5cbf94f599df1c70838bfba9640856".into(),
            command_request_sha256: "ab".repeat(32),
        },
        selection: crate::pndr_owner_runtime::PinnedFile {
            path: "selected-operation.json".into(),
            sha256_hex: "cd".repeat(32),
        },
        pending_read: None,
    };
    let request = |action: &str, original: Option<&str>, approve: Option<bool>| -> Request {
        serde_json::from_value(json!({"schema":"cec-swaps-s18-resident-request-v1",
            "sequence":37,"label":"original-query","action":action,
            "original_label":original,"approve":approve}))
        .unwrap()
    };
    for action in ["status", "stop"] {
        selected
            .request(&request(action, None, None), false, false)
            .unwrap();
    }
    selected
        .request(&request("query", Some("native-claim"), None), false, false)
        .unwrap();
    assert!(
        selected
            .request(
                &request("query", Some("replacement-claim"), None),
                false,
                false
            )
            .is_err()
    );
    let resume = request("resume", Some("native-claim"), Some(true));
    assert!(selected.request(&resume, false, false).is_err());
    let query = |status, error_code, command_id: Option<String>| {
        let mut response = RuntimeResponse::new(status);
        response.error_code = error_code;
        response.command_id = command_id;
        json!({"local_request_id":selected.original.local_request_id,
            "command_request_sha256":selected.original.command_request_sha256,
            "response":response})
    };
    let busy = query(
        ResponseStatus::Deferred,
        Some(crate::runtime_ipc::ResponseCode::TransportBusy),
        Some(selected.original.command_id_hex.clone()),
    );
    let queried = selected.query_observed(&busy).unwrap();
    assert!(!queried);
    assert!(selected.request(&resume, queried, false).is_err());
    for status in [
        ResponseStatus::Unknown,
        ResponseStatus::Refused,
        ResponseStatus::Accepted,
    ] {
        assert!(
            selected
                .query_observed(&query(
                    status,
                    Some(crate::runtime_ipc::ResponseCode::TransportBusy),
                    Some(selected.original.command_id_hex.clone())
                ))
                .is_err()
        );
    }
    for (field, value) in [
        ("local_request_id", json!("00".repeat(16))),
        ("command_request_sha256", json!("00".repeat(32))),
    ] {
        let mut foreign = busy.clone();
        foreign[field] = value;
        assert!(selected.query_observed(&foreign).is_err());
    }
    assert!(
        selected
            .query_observed(&query(
                ResponseStatus::Deferred,
                Some(crate::runtime_ipc::ResponseCode::TransportBusy),
                Some("00".repeat(16))
            ))
            .is_err()
    );
    assert!(
        selected
            .query_observed(&query(
                ResponseStatus::Deferred,
                None,
                Some(selected.original.command_id_hex.clone())
            ))
            .is_err()
    );
    let observed = query(
        ResponseStatus::Observed,
        None,
        Some(selected.original.command_id_hex.clone()),
    );
    let queried = selected.query_observed(&observed).unwrap();
    assert!(queried);
    selected.request(&resume, queried, false).unwrap();
    assert!(
        selected
            .query_observed(&query(
                ResponseStatus::Observed,
                Some(crate::runtime_ipc::ResponseCode::TransportBusy),
                Some(selected.original.command_id_hex.clone())
            ))
            .is_err()
    );
    selected.request(&resume, true, false).unwrap();
    assert!(selected.request(&resume, true, true).is_err());
    assert!(
        selected
            .request(&request("resume", Some("native-claim"), None), true, false)
            .is_err()
    );
    let continuation = request("continue_swap", Some("native-claim"), Some(true));
    assert!(selected.request(&continuation, true, false).is_err());
    selected.request(&continuation, true, true).unwrap();
    assert!(
        selected
            .request(
                &request("continue_swap", Some("native-claim"), Some(false)),
                true,
                true
            )
            .is_err()
    );
    for action in ["swap", "review", "sync", "discover", "transfer_confirm"] {
        assert!(
            selected
                .request(
                    &request(action, Some("native-claim"), Some(true)),
                    true,
                    true
                )
                .is_err()
        );
    }
}

struct RecoveredResident<'a> {
    wallet: &'a NativeRecoveredWallet,
    master: &'a ProtectedMasterRecovery,
    password: &'a [u8],
}
impl ResidentWallet for RecoveredResident<'_> {
    fn interaction_active(&self) -> bool {
        self.wallet.lifecycle_authority().active()
    }
    fn preview_command(
        &self,
        session: &Session,
        command: &TypedRuntimeCommand,
    ) -> crate::Result<ActionPreview> {
        self.wallet.preview_command(session, command)
    }
    fn approve(
        &self,
        session: &Session,
        preview: &ActionPreview,
    ) -> crate::Result<WireAuthorization> {
        self.wallet.approve(session, preview)
    }
    fn receipt(
        &self,
        run: &Run,
        n: usize,
        session: &Session,
        client: &RuntimeClient,
        request: &Request,
    ) -> Check<Value> {
        need(n == 1, "S18_RECOVERED_BOB_ONLY")?;
        super::swaps_s09_resident::recovered_receipt(
            run,
            self.wallet,
            self.master,
            self.password,
            session,
            client,
            request,
        )
    }
}

fn with_recovered(
    run: &Run,
    target: u64,
    history_target: Option<u64>,
    stop_label: &str,
    paused: Option<&PausedOriginal>,
    operation: impl FnOnce(&RecoveredResident<'_>, &Session, &RuntimeClient, Instant, Instant) -> Check,
) -> Check {
    need(
        run.swaps_s18_journey() && run.s18_restored_selected(),
        "S18_RECOVERED_RESIDENT_SCOPE",
    )?;
    let _source_denial = super::swaps_s18_recovery::source_denial(run)?;
    let phase_deadline = fees::phase_deadline()?;
    // The exact source-denied/private-PID handoff authenticates the original
    // controller pin, loss marker, boot and WORK cutoff before restored work.
    // Finite Sync/Discover uses the full recovered runtime too: the existing
    // observation-only mode refuses both commands. Require real readiness before
    // either runtime can inspect pending work or select a financial worker.
    let (deadline, ready) = native_ready_handoff()?.ok_or("S18_RECOVERED_NATIVE_READY_REQUIRED")?;
    need(
        deadline <= phase_deadline,
        "S18_RECOVERED_ORIGINAL_NATIVE_PARENT",
    )?;
    let _original_parent = cec_abci::pndr_transport::request_deadline_scope(deadline);
    let activated = super::swaps_s18_master::activate(run, target)?;
    let password = super::swaps_s18_master::password(run)?;
    let mut config = activated.config;
    config.history_target = history_target;
    need(
        config.swap_claim_continuation.is_none(),
        "S18_RECOVERED_NO_OTHER_CONTINUATION",
    )?;
    if let Some(selected) = paused {
        config.swap_claim_continuation = Some(selected.selection.clone());
    }
    let pause_first = paused.is_some();
    let socket = config.socket.clone();
    let opened = Instant::now();
    let (mut wallet, session) = ck(
        NativeRecoveredWallet::open(
            &activated.master,
            super::swaps_s18_master::credential(&password),
            activated.owner,
        ),
        "S18_DESTINATION_CURRENT_OWNER_AUTHENTICATION",
    )?;
    let action = ck(
        wallet.recovered_start_preview(
            &session,
            &config,
            run.genesis.clone(),
            pause_first,
            deadline,
        ),
        "S18_FRESH_RECOVERED_START_PREVIEW",
    )?;
    let approval = ck(
        wallet.approve_recovered_start(
            &activated.master,
            super::swaps_s18_master::credential(&password),
            &session,
            &action,
        ),
        "S18_EXPLICIT_RECOVERED_START_AUTHENTICATION",
    )?;
    ck(
        wallet.start_recovered_with_native_ready(
            &session,
            action,
            &approval,
            config,
            run.genesis.clone(),
            deadline,
            ready,
        ),
        "S18_CURRENT_RECOVERED_RESIDENT_START",
    )?;
    let result = (|| {
        let clients = run.s18_restored_owner().join("client");
        new_dir(&clients)?;
        let client = ck(
            wallet.client(&session, &socket, &clients),
            "S18_RECOVERED_MANAGED_CLIENT",
        )?;
        let host = RecoveredResident {
            wallet: &wallet,
            master: &activated.master,
            password: &password,
        };
        operation(&host, &session, &client, deadline, opened)
    })();
    let report =
        ck(wallet.lock(), "S18_RECOVERED_RESIDENT_LOCK")?.ok_or("S18_RECOVERED_STOP_REPORT")?;
    save(
        &run.root
            .join(format!("{}.json", run.unused_label(stop_label)?)),
        &report,
    )?;
    need(
        report.terminal_error.is_none() && report.unfinished_workers == 0,
        "S18_RECOVERED_RESIDENT_STOP_UNHEALTHY",
    )?;
    result
}

/// Finish the caller-selected authenticated cut through the current recovered
/// runtime before a snapshot cold-opens the durable destination head.
pub(super) fn observe(run: &Run, target: u64, label: &str) -> Check {
    need(
        std::env::var_os("CEC_SWAPS_S18_PAUSED_START").is_none(),
        "S18_PAUSED_QUERY_BEFORE_INTAKE",
    )?;
    need(
        target > 0 && super::swaps_s09_resident::valid_label(label),
        "S18_RECOVERED_INTAKE_TARGET_LABEL",
    )?;
    with_recovered(
        run,
        target,
        Some(target),
        &format!("{label}-stop"),
        None,
        |host, session, client, deadline, _| {
            Run::s09_authenticated_intake(host, session, client, 1, target, deadline)
        },
    )
}

pub(super) fn run(run: &Run, target: u64) -> Check {
    let paused = paused_original(run)?;
    let socket = ck(
        crate::protected_recovered_owner::recovered_socket(&run.s18_restored_owner()),
        "S18_RECOVERED_SOCKET_SCOPE",
    )?;
    with_recovered(
        run,
        target,
        None,
        "s18-recovered-bob-stop",
        paused.as_ref(),
        |host, session, client, deadline, opened| {
            let directory = run.root.join("resident-1");
            new_dir(&directory)?;
            let inbox = directory.join("inbox");
            new_dir(&inbox)?;
            let results = directory.join("results");
            new_dir(&results)?;
            let requests = directory.join("requests");
            new_dir(&requests)?;
            // Resolve the original through the normal current managed client;
            // the pinned selection is scheduling DATA, never financial authority.
            if let Some(selected) = &paused {
                let _ = selected.original(client, &requests)?;
            }
            let initial_status = if paused.is_some() {
                let status = ck(client.status(), "S18_PAUSED_INITIAL_STATUS")?;
                need(
                    status.status == ResponseStatus::Observed
                        && status
                            .payload
                            .as_ref()
                            .is_some_and(|payload| payload.paused),
                    "S18_PAUSED_START_MUST_BE_DURABLE",
                )?;
                Some(status)
            } else {
                None
            };
            let mut queried = false;
            let mut resumed = false;
            let mut sequence = 1u64;
            while results.join(format!("{sequence:06}.json")).exists() {
                sequence = sequence.checked_add(1).ok_or("S18_QUEUE_LIMIT")?;
            }
            if let Some(selected) = paused.as_ref()
                && let Some(pending) = selected.pending_read.as_ref()
            {
                // Complete only the independently selected old read. It never
                // supplies this actor's fresh observed-query control gate.
                let raw = read(&run.root.join(&pending.request), 262144)?;
                let request = pending.checked_request(sequence, &raw)?;
                selected.request(&request, false, false)?;
                let mut stop = false;
                let started = Instant::now();
                let outcome = run
                    .s09_resident_command(1, host, session, client, &requests, &request, &mut stop);
                need(!stop, "S18_PENDING_READ_CANNOT_STOP_OR_MUTATE")?;
                save_resident_result(&results, &request, &raw, started, outcome)?;
                sequence = sequence.checked_add(1).ok_or("S18_QUEUE_LIMIT")?;
            }
            if paused.is_some() {
                need(
                    !inbox.join(format!("{sequence:06}.json")).exists(),
                    "S18_PAUSED_NEXT_REQUEST_MUST_FOLLOW_READY",
                )?;
            }
            save(
                &directory.join(format!("ready-{sequence:06}.json")),
                &json!({
                    "schema":"cec-swaps-s18-resident-ready-v1","owner":1,"next_sequence":sequence,
                    "managed_one_use_authority":true,"socket":socket,"recovered":true,
                    "cold_open_seconds":opened.elapsed().as_secs_f64(),"start_approval_is_not_claim_approval":true,
                    "paused_start":paused.is_some(),
                    "paused":initial_status.as_ref().and_then(|status| status.payload.as_ref()).map(|payload| payload.paused),
                    "initial_status":initial_status,
                    "operation_selection_sha256":paused.as_ref().map(|selected| &selected.selection.sha256_hex),
                    "accepted_command_id_hex":paused.as_ref().map(|selected| &selected.original.command_id_hex),
                    "accepted_local_request_id":paused.as_ref().map(|selected| &selected.original.local_request_id),
                    "accepted_command_request_sha256":paused.as_ref().map(|selected| &selected.original.command_request_sha256),
                }),
            )?;
            loop {
                need(
                    Instant::now() < deadline,
                    "S18_RECOVERED_RESIDENT_ORIGINAL_PARENT",
                )?;
                let path = inbox.join(format!("{sequence:06}.json"));
                if !path.exists() {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                let raw = read(&path, 262144)?;
                let request: Request =
                    ck(serde_json::from_slice(&raw), "S18_RECOVERED_REQUEST_CODEC")?;
                need(
                    request.schema == "cec-swaps-s18-resident-request-v1"
                        && request.sequence == sequence
                        && super::swaps_s09_resident::valid_label(&request.label),
                    "S18_RECOVERED_REQUEST_SCOPE",
                )?;
                let mut stop = false;
                let started = Instant::now();
                // New ProtectiveClaim admission reaches the same shared normal
                // dispatch: absent/denied approval never retains or delivers it.
                let outcome: Check<Value> = (|| {
                    if let Some(selected) = &paused {
                        selected.request(&request, queried, resumed)?;
                        if request.action == "resume" {
                            let command = TypedRuntimeCommand::Resume;
                            let preview = ck(
                                host.preview_command(session, &command),
                                "S18_PAUSED_RESUME_PREVIEW",
                            )?;
                            let approval = ck(
                                host.approve(session, &preview),
                                "S18_PAUSED_RESUME_ONE_USE_APPROVAL",
                            )?;
                            let response = ck(
                                client.managed_call(command, Some(&approval)),
                                "S18_PAUSED_NORMAL_RESUME",
                            )?;
                            let evidence = run.swap_result_directory(1);
                            new_dir(&evidence)?;
                            let control_path =
                                evidence.join(format!("{}-resume-control.json", request.label));
                            save(&control_path, &response)?;
                            let until = deadline.min(Instant::now() + Duration::from_secs(30));
                            let mut ordinal = 0u64;
                            let (status, status_path) = loop {
                                need(Instant::now() < until, "S18_PAUSED_RESUMED_POLICY")?;
                                ordinal =
                                    ordinal.checked_add(1).ok_or("S18_RESUME_STATUS_LIMIT")?;
                                let status = ck(client.status(), "S18_PAUSED_RESUMED_STATUS")?;
                                let path = evidence.join(format!(
                                    "{}-resume-status-{ordinal:04}.json",
                                    request.label
                                ));
                                save(&path, &status)?;
                                // Preserve the real control reply even on refusal or
                                // uncertainty. A control ACK alone never opens Continue.
                                need(
                                    resume_acknowledged(&response),
                                    "S18_PAUSED_RESUME_CONTROL_REQUIRED",
                                )?;
                                if unpaused_status(&status) {
                                    break (status, path);
                                }
                                need(
                                    status.status == ResponseStatus::Observed
                                        && status.error_code.is_none()
                                        && status.payload.is_some()
                                        && Instant::now() < until,
                                    "S18_PAUSED_RESUMED_POLICY",
                                )?;
                                std::thread::sleep(Duration::from_secs(1));
                            };
                            resumed = true;
                            return Ok(
                                json!({"response":response,"status":status,"original_local_request_id":selected.original.local_request_id,
                                    "control_response_file":control_path.strip_prefix(&run.root).map_err(|_|"S18_RESUME_CONTROL_SCOPE")?,
                                    "status_response_file":status_path.strip_prefix(&run.root).map_err(|_|"S18_RESUME_STATUS_SCOPE")?}),
                            );
                        }
                    }
                    let value = run.s09_resident_command(
                        1, host, session, client, &requests, &request, &mut stop,
                    )?;
                    if let Some(selected) = &paused {
                        if request.action == "query" {
                            // The shared query has already saved the owning
                            // OperatorResult. Return real matching busy DATA,
                            // but only a fresh Observed reply opens controls.
                            queried = false;
                            queried = selected.query_observed(&value)?;
                        }
                    }
                    Ok(value)
                })();
                save_resident_result(&results, &request, &raw, started, outcome)?;
                if stop {
                    return Ok(());
                }
                sequence = sequence.checked_add(1).ok_or("S18_QUEUE_LIMIT")?;
            }
        },
    )
}
