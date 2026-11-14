//! Disposable transport/control fixtures. No wallet, provider or chain backend.
use super::*;
use crate::runtime_actor::{
    ActorError, Apply, Backend, DeferReason, JobTicket, Pool, RuntimeActor, WorkJob, WorkerError,
    WorkerResult,
};
use crate::runtime_ipc::{self, ResponseCode, RuntimeRequest, RuntimeResponse};
use std::{fs, os::unix::fs::PermissionsExt, sync::atomic::AtomicUsize};

struct ReplyBackend {
    trade: String,
    parent: Instant,
    delay: Duration,
    response: RuntimeResponse,
    executions: Arc<AtomicUsize>,
}
impl Backend for ReplyBackend {
    type ProofJob = ();
    type NetworkJob = ();
    type ProofResult = ();
    type NetworkResult = ();
    fn informational_abort_reply_parent(&self) -> Option<runtime_ipc::AbortReplyParent> {
        Some((self.trade.clone(), self.parent))
    }
    fn execute(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, ActorError> {
        assert!(
            matches!(request.command, TypedRuntimeCommand::Swap { operation: Swap::External {
            trade_id_hex, operation: crate::swap_owner::ExternalCommand::Abort
        }} if trade_id_hex == self.trade)
        );
        self.executions.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.delay);
        Ok(self.response.clone())
    }
    fn select_work(&mut self, _: Pool) -> Result<Option<WorkJob<(), ()>>, ActorError> {
        Ok(None)
    }
    fn prove(_: ()) -> Result<(), WorkerError> {
        panic!("NO_FINANCIAL_BACKEND")
    }
    fn network(_: ()) -> Result<(), WorkerError> {
        panic!("NO_FINANCIAL_BACKEND")
    }
    fn apply_result(&mut self, _: JobTicket, _: WorkerResult<(), ()>) -> Result<Apply, ActorError> {
        panic!("NO_WORKER_RESULT")
    }
    fn defer(&mut self, _: JobTicket, _: DeferReason) -> Result<(), ActorError> {
        Ok(())
    }
    fn cancel_all_durable(&mut self, _: DeferReason) -> Result<(), ActorError> {
        Ok(())
    }
}
fn response(trade: &str) -> RuntimeResponse {
    // Existing bitcoin_swap_command/Abort DTO shape. Values are component DATA,
    // never an invented original cryptographic or financial success.
    let mut reply = RuntimeResponse::new(ResponseStatus::Observed);
    reply.swap = Some(json!({"trade_id_hex":trade,"backend":"bitcoin",
        "abort_observation":{"decision":"native_resolved","financial_effects":false,
            "external":{"state":"Claimed"},"native_funding_transaction_id_hex":"11".repeat(32),
            "native_escrow_commitment_hex":"22".repeat(32),"native_consumption_hex":"33".repeat(32),
            "native_consumed_by_transaction_id_hex":"44".repeat(32)},
        "attempt_ids_hex":[],"possibly_exposed":false,
        "accounting":[{"canonical_paid":0,"unresolved_reserved":0},
            {"canonical_paid":0,"unresolved_reserved":0},{"canonical_paid":0,"unresolved_reserved":0}]}));
    reply
}
fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
fn client(root: &Path) -> RuntimeClient {
    let state = root.join("restored/bob/owner/client");
    private_dir(&state);
    RuntimeClient::open(&root.join("owner-1.sock"), &state).unwrap()
}
fn request(root: &Path) -> (Request, String) {
    let raw = fs::read(root.join("requests/final-external-bob.json")).unwrap();
    let value: Request = serde_json::from_slice(&raw).unwrap();
    assert_eq!(value.schema, "cec-swaps-s08-command-v1");
    assert!(
        value.owner == 1
            && value.label == "final-external-bob"
            && !value.drop_native_ack
            && value.original_label.is_none()
    );
    assert!(matches!(
        value.operation,
        Swap::External {
            operation: crate::swap_owner::ExternalCommand::Abort,
            ..
        }
    ));
    (value, hex::encode(Sha256::digest(&raw)))
}
fn prepare(root: &Path) {
    let (request, request_hash) = request(root);
    let client = client(root);
    assert!(!root.join("owner-1.sock").exists());
    let retained = client.retain_swap(request.operation).unwrap();
    // Fixture setup only: no server exists, so there is no actor admission or
    // backend execution. This creates the real immutable attempted UNKNOWN.
    assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
    let pointer = root.join("requests/final-external-bob.retained");
    fs::write(&pointer, retained.local_request_id()).unwrap();
    fs::set_permissions(&pointer, fs::Permissions::from_mode(0o600)).unwrap();
    let unknown = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
    save(&root.join("reply-fixture-identity.json"), &json!({
        "local_request_id":retained.local_request_id(),"command_request_sha256":retained.request_sha256_hex(),
        "request_sha256":request_hash,"unknown_sha256":hex::encode(Sha256::digest(&unknown)),
        "setup_server_admissions":0,"setup_backend_executions":0
    })).unwrap();
}
fn execute(root: &Path, output: &Path, kind: &str) -> Value {
    let (request, request_hash) = request(root);
    let Swap::External {
        trade_id_hex: trade,
        ..
    } = request.operation
    else {
        unreachable!()
    };
    let client = client(root);
    let id = fs::read_to_string(root.join("requests/final-external-bob.retained")).unwrap();
    let retained = client.load(&id).unwrap();
    let unknown_path = client.receipt_file(&retained).unwrap();
    let unknown = fs::read(&unknown_path).unwrap();
    let request_path = client.request_file(&retained).unwrap();
    let immutable_request = fs::read(&request_path).unwrap();
    let parent = Instant::now()
        + if kind == "expiry" {
            Duration::from_millis(25)
        } else if kind == "save-expiry" {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(2)
        };
    let mut reply = response(&trade);
    match kind {
        "wrong-trade" => reply.swap.as_mut().unwrap()["trade_id_hex"] = json!("55".repeat(32)),
        "invalid-response" => reply.swap = Some(json!(["invalid"])),
        "refused" => reply = RuntimeResponse::refused(ResponseCode::ActorUnavailable),
        "oversize" => {
            reply.swap.as_mut().unwrap()["fixture_padding"] =
                json!("x".repeat(runtime_ipc::MAX_RESPONSE))
        }
        _ => (),
    }
    let expected = serde_json::to_value(&reply).unwrap();
    let executions = Arc::new(AtomicUsize::new(0));
    let actor = RuntimeActor::start(
        &root.join("owner-1.sock"),
        ReplyBackend {
            trade: trade.clone(),
            parent,
            delay: if kind == "fast" {
                Duration::ZERO
            } else {
                Duration::from_millis(100)
            },
            response: reply,
            executions: executions.clone(),
        },
    )
    .unwrap();
    let diagnostic = root.join("s08-abort-reply-diagnostic.json");
    if kind == "occupied-result" {
        save(output, &json!({"occupied":true})).unwrap();
    }
    if kind == "occupied-diagnostic" {
        save(&diagnostic, &json!({"occupied":true})).unwrap();
    }
    if kind == "persistence" {
        fs::set_permissions(output.parent().unwrap(), fs::Permissions::from_mode(0o500)).unwrap();
    }
    let started = Instant::now();
    let outcome = observe_and_save_current_abort_with_persistence(
        &client,
        &retained,
        &trade,
        &request_hash,
        output,
        parent,
        |path, value| {
            save(path, value)?;
            if kind == "persistence-after-save" {
                return Err("REPLY1_INJECTED_DIRECTORY_SYNC_AFTER_RENAME".into());
            }
            if kind == "save-expiry" {
                // Test-only compressed final deadline crossing. The production
                // path still checks the same parent after durable readback.
                std::thread::sleep(parent.saturating_duration_since(Instant::now()));
            }
            Ok(())
        },
    );
    let elapsed = started.elapsed();
    fs::set_permissions(output.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    let stopped = runtime_ipc::call(&root.join("owner-1.sock"), TypedRuntimeCommand::Stop).unwrap();
    assert!(stopped.status == ResponseStatus::Stopped);
    let terminal = actor.join().unwrap();
    assert!(terminal.result.is_ok());
    assert_eq!(terminal.stats.proof_jobs_started, 0);
    assert_eq!(terminal.stats.network_jobs_started, 0);
    assert_eq!(terminal.stats.unfinished_workers, 0);
    assert_eq!(fs::read(&unknown_path).unwrap(), unknown);
    assert_eq!(fs::read(&request_path).unwrap(), immutable_request);
    assert!(!root.join("owner-1.sock").exists());
    let count = executions.load(Ordering::SeqCst);
    let result = output
        .is_file()
        .then(|| serde_json::from_slice::<Value>(&fs::read(output).unwrap()).unwrap());
    if matches!(kind, "fast" | "delayed") {
        outcome.as_ref().unwrap();
        assert_eq!(count, 1);
        assert_eq!(result.as_ref().unwrap()["response"], expected);
        let bytes = fs::read(output).unwrap();
        // A repeated call cannot perform another observation after a result or
        // diagnostic exists. Collection below is a separate read of these bytes.
        assert!(
            observe_and_save_current_abort(
                &client,
                &retained,
                &trade,
                &request_hash,
                output,
                parent
            )
            .unwrap_err()
            .contains("OCCUPIED")
        );
        assert_eq!(fs::read(output).unwrap(), bytes);
    } else if matches!(kind, "refused" | "oversize") {
        outcome.as_ref().unwrap();
        assert_eq!(result.as_ref().unwrap()["response"]["status"], "refused");
    } else {
        assert!(outcome.is_err());
    }
    assert_eq!(count, if kind.starts_with("occupied-") { 0 } else { 1 });
    json!({"local_request_id":id,"command_request_sha256":retained.request_sha256_hex(),
        "request_admissions":terminal.stats.normal_commands,"backend_executions":count,
        "authenticated_stop":true,"terminal_ok":true,"fixture_case":kind,
        "elapsed_seconds":elapsed.as_secs_f64(),"backend_delay_ms":if kind=="fast" {0}else{100},
        "simulated_old_server_wait_ms":40,"production_old_server_wait_seconds":180,
        "source_unknown_unchanged":true,"source_request_unchanged":true,
        "unknown_sha256":hex::encode(Sha256::digest(&unknown)),
        "result_status":result.as_ref().map(|v|v["response"]["status"].clone()),
        "outcome_error":outcome.err(),"targets":0,"scheduler_handshakes":0,
        "financial_backend":"ABSENT_STRUCTURAL_NONEXECUTION","new_original_execution":false})
}
pub(super) fn connected_fixture() {
    let root = PathBuf::from(std::env::var("CEC_SWAPS_REPLY1_ROOT").unwrap());
    assert!(
        root.parent() == Some(Path::new("/tmp"))
            && root
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("cec-reply1-")
    );
    assert_eq!(root.canonicalize().unwrap(), root);
    let output = PathBuf::from(std::env::var("CEC_SWAPS_REPLY1_OUTPUT").unwrap());
    assert_eq!(output, root.join("results/final-external-bob.json"));
    match std::env::var("CEC_SWAPS_REPLY1_PHASE").unwrap().as_str() {
        "prepare" => prepare(&root),
        phase @ ("execute" | "execute-persistence-failure" | "execute-save-expiry") => {
            let kind = match phase {
                "execute-persistence-failure" => "persistence-after-save",
                "execute-save-expiry" => "save-expiry",
                _ => "delayed",
            };
            let value = execute(&root, &output, kind);
            save(&root.join("reply-fixture.json"), &value).unwrap();
            // Capture.call must observe the real failed phase, even though its
            // sampled Observed bytes and healthy terminal remain available.
            assert!(value["outcome_error"].is_null(), "REPLY1_PHASE_FAILED");
        }
        _ => panic!("REPLY1_EXACT_FIXTURE_PHASE"),
    }
}
#[test]
fn reply1_shared_harness_success_and_refusals() {
    let mut measurements = vec![];
    for kind in [
        "fast",
        "delayed",
        "expiry",
        "wrong-trade",
        "invalid-response",
        "refused",
        "oversize",
        "occupied-result",
        "occupied-diagnostic",
        "persistence",
        "persistence-after-save",
        "save-expiry",
    ] {
        let root = std::env::temp_dir().join(format!(
            "cec-reply1-{}-{}",
            std::process::id(),
            hex::encode(rand_core::OsRng.next_u64().to_le_bytes())
        ));
        private_dir(&root);
        private_dir(&root.join("requests"));
        private_dir(&root.join("results"));
        save(&root.join("requests/final-external-bob.json"),&json!({"schema":"cec-swaps-s08-command-v1","label":"final-external-bob","owner":1,"operation":{"op":"external","trade_id_hex":"33".repeat(32),"operation":{"operation":"abort"}},"drop_native_ack":false})).unwrap();
        prepare(&root);
        measurements.push(execute(
            &root,
            &root.join("results/final-external-bob.json"),
            kind,
        ));
        fs::remove_dir_all(root).unwrap();
    }
    eprintln!("S08_REPLY1_HARNESS evidence={}", json!(measurements));
}
