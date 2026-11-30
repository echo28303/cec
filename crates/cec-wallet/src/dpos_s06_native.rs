//! Fresh S06 phases over the maintained owner actor and authenticated history.
//! No mocked finality, rewritten wallet state, or independent payment relation.
use super::*;
use crate::{dpos_owner::Command as Staking, runtime_ipc::TypedRuntimeCommand};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    label: String,
    owner: usize,
    operation: Staking,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerSession {
    schema: String,
    label: String,
    owner: usize,
    prepare_request_sha256: String,
}

const CONFIRMATION_LABEL: &str = "restored-realize-move";
const CONFIRMATION_ACTOR: &str = "s06-restored-realize-move-confirmed";
const CONFIRMATION_BINDINGS: [&str; 12] = [
    "requests/restored-realize-move-session.json",
    "results/restored-realize-move-session.json",
    "s06-restored-realize-move-session-actor.json",
    "results/restored-realize-move-session-finished.json",
    "requests/restored-realize-move-prepare.json",
    "results/restored-realize-move-prepare.json",
    "requests/restored-realize-move-prove.json",
    "results/restored-realize-move-prove.json",
    "requests/restored-realize-move-submit.json",
    "results/restored-realize-move-submit.json",
    "requests/restored-realize-move-confirmed.json",
    "requests/restored-realize-move-confirmed.retained",
];

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ConfirmationContinuation {
    schema: String,
    root: String,
    label: String,
    owner: usize,
    plan: String,
    transaction: String,
    candidate_sha256: String,
    deadline_ns: u64,
    original_deadline_ns: u64,
    actor_label: String,
    bindings: std::collections::BTreeMap<String, String>,
}

struct ConfirmationOriginal {
    session: OwnerSession,
    admission: Value,
    prepared: Value,
}

fn confirmation_original(
    permit: &ConfirmationContinuation,
    root: &Path,
    deadline_ns: u64,
    records: &[Vec<u8>],
) -> Check<ConfirmationOriginal> {
    need(
        permit.schema == "cec-dpos-s06-confirmation-continuation-v1"
            && Some(permit.root.as_str()) == root.to_str()
            && permit.label == CONFIRMATION_LABEL
            && permit.owner == 1
            && permit.actor_label == CONFIRMATION_ACTOR
            && permit.deadline_ns == deadline_ns
            && deadline_ns > 0
            && permit.original_deadline_ns > 0
            && permit.bindings.len() == CONFIRMATION_BINDINGS.len()
            && records.len() == CONFIRMATION_BINDINGS.len(),
        "S06_CONFIRMATION_CONTINUATION_SCOPE",
    )?;
    for value in [&permit.plan, &permit.transaction, &permit.candidate_sha256] {
        need(hex::encode(hash(value)?) == *value, "S06_CONFIRMATION_ID")?;
    }
    for (name, raw) in CONFIRMATION_BINDINGS.iter().zip(records) {
        need(
            permit.bindings.get(*name) == Some(&hex::encode(Sha256::digest(raw))),
            "S06_CONFIRMATION_ORIGINAL_BYTES",
        )?;
    }
    let value = |index: usize| -> Check<Value> {
        ck(
            serde_json::from_slice(&records[index]),
            "S06_CONFIRMATION_RECORD",
        )
    };
    let session: OwnerSession = ck(serde_json::from_slice(&records[0]), "S06_SESSION_INPUT")?;
    need(
        session.schema == "cec-dpos-s06-owner-session-v1"
            && session.label == permit.label
            && session.owner == permit.owner
            && Some(&session.prepare_request_sha256)
                == permit.bindings.get(CONFIRMATION_BINDINGS[4]),
        "S06_CONFIRMATION_ORIGINAL_SESSION",
    )?;
    let admission = value(1)?;
    let identity = &admission["identity"];
    let old_report = root.join(CONFIRMATION_BINDINGS[2]);
    need(
        identity["schema"] == "cec-dpos-s06-owner-session-admission-v1"
            && identity["root"] == json!(root)
            && identity["label"] == permit.label
            && identity["owner"] == permit.owner
            && identity["session_input_sha256"] == permit.bindings[CONFIRMATION_BINDINGS[0]]
            && identity["original_deadline_monotonic_ns"]
                == permit.original_deadline_ns.to_string()
            && admission["actor_report"] == json!(old_report)
            && admission["owner_pid"]
                .as_u64()
                .is_some_and(|pid| pid > 1 && u32::try_from(pid).is_ok())
            && admission["owner_start"].as_str().is_some_and(|start| {
                !start.is_empty() && start.bytes().all(|b| b.is_ascii_digit())
            }),
        "S06_CONFIRMATION_ORIGINAL_ADMISSION",
    )?;
    for field in [
        "executable_sha256",
        "runtime_sha256",
        "native_manifest_sha256",
        "network",
        "config",
        "genesis",
    ] {
        hash(
            identity[field]
                .as_str()
                .ok_or("S06_CONFIRMATION_ORIGINAL_ADMISSION")?,
        )?;
    }
    let failed = value(2)?;
    need(
        failed["schema"] == "cec-pndr-owner-runtime-v3"
            && failed["outcome"] == "failed"
            && failed["terminal_error"] == "backend"
            && failed["terminal_stage"] == "execute_after_refresh"
            && failed["terminal_wallet_error"] == "history"
            && failed["worker_failures"] == 0,
        "S06_CONFIRMATION_ORIGINAL_FAILURE",
    )?;
    let finished = value(3)?;
    need(
        finished["schema"] == "cec-dpos-s06-owner-session-finished-v1"
            && finished["label"] == permit.label
            && finished["owner"] == permit.owner
            && finished["actor_report"] == json!(old_report)
            && finished["healthy"] == false
            && finished["candidate_exported"] == false
            && finished["operation_complete"] == false,
        "S06_CONFIRMATION_ORIGINAL_FAILURE",
    )?;
    for (index, suffix) in [
        (4, "prepare"),
        (6, "prove"),
        (8, "submit"),
        (10, "confirmed"),
    ] {
        let request: Request = ck(
            serde_json::from_slice(&records[index]),
            "S06_CONFIRMATION_REQUEST",
        )?;
        need(
            request.schema == "cec-dpos-s06-command-v1"
                && request.label == format!("{}-{suffix}", permit.label),
            "S06_CONFIRMATION_REQUEST",
        )?;
        session_command_kind(&session, &request, Some(&permit.plan))?;
        let exact = match (suffix, &request.operation) {
            ("prepare", Staking::RealizeMove { .. }) => true,
            ("prove", Staking::Prove { plan })
            | ("submit", Staking::Submit { plan })
            | ("confirmed", Staking::Confirm { plan }) => plan == &permit.plan,
            _ => false,
        };
        need(exact, "S06_CONFIRMATION_ONLY_ORIGINAL_CONFIRM")?;
    }
    need(
        records[11].len() == 32
            && records[11]
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)),
        "S06_CONFIRMATION_ORIGINAL_RETAINED_ID",
    )?;
    let prepared = value(5)?;
    let proved = value(7)?;
    let submitted = value(9)?;
    let prepare = session_staking_response(&prepared, true)?;
    let proof = session_plan_row(&proved["status"], &permit.plan)?;
    let submit = session_plan_row(&submitted["status"], &permit.plan)?;
    need(
        prepare["plan"] == permit.plan
            && proof["tx"] == permit.transaction
            && submit["tx"] == permit.transaction
            && proof["proof_started"] == true
            && submit["proof_started"] == true
            && submission_ready(submit, &permit.plan)?
            && submit["submission_reply"]["candidate_sha256"] == permit.candidate_sha256
            && proof["action"] == json!(cec_nam::dpos::Action::RealizeMove as u8)
            && submit["action"] == proof["action"]
            && prepare["action"] == proof["action"]
            && prepare["outputs"] == proof["outputs"]
            && submit["outputs"] == proof["outputs"],
        "S06_CONFIRMATION_ORIGINAL_CANDIDATE",
    )?;
    for record in [&proved, &submitted] {
        session_reply_binds_plan(record, &permit.plan, &permit.transaction)?;
    }
    Ok(ConfirmationOriginal {
        session,
        admission,
        prepared,
    })
}

fn confirmation_healthy_report(report: &Value) -> Check {
    need(
        report["schema"] == "cec-pndr-owner-runtime-v3"
            && report["outcome"] == "stopped"
            && ["terminal_error", "terminal_stage", "terminal_wallet_error"]
                .iter()
                .all(|key| report.get(*key) == Some(&Value::Null))
            && report["proof_jobs_started"] == 0
            && report["network_jobs_started"] == 0
            && report["worker_failures"] == 0,
        "S06_CONFIRMATION_HEALTHY_STOP_REQUIRED",
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransferPhase {
    Prepare,
    Complete,
    ObserveOriginal,
    ExportCompleted,
}

fn session_process_start(pid: u32) -> Check<String> {
    let stat = ck(
        std::fs::read_to_string(format!("/proc/{pid}/stat")),
        "S06_SESSION_PROCESS",
    )?;
    stat.rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_owned)
        .ok_or_else(|| "S06_SESSION_PROCESS".into())
}

fn session_socket(path: &Path) -> Check<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let metadata = ck(std::fs::symlink_metadata(path), "S06_SESSION_SOCKET")?;
    need(
        metadata.file_type().is_socket()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o777 == 0o600,
        "S06_SESSION_SOCKET",
    )?;
    Ok((metadata.dev(), metadata.ino()))
}

fn session_live(descriptor: &Value, socket: &Path) -> bool {
    let Some(pid) = descriptor["owner_pid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
    else {
        return false;
    };
    pid > 1
        && session_process_start(pid).is_ok_and(|start| descriptor["owner_start"] == start)
        && session_socket(socket).is_ok_and(|(dev, ino)| {
            descriptor["socket_dev"] == dev && descriptor["socket_ino"] == ino
        })
}

fn session_command_kind(session: &OwnerSession, request: &Request, plan: Option<&str>) -> Check {
    need(request.owner == session.owner, "S06_SESSION_OWNER")?;
    let allowed = if request.label == format!("{}-prepare", session.label) {
        request.operation.prepares_plan()
    } else {
        let matches_plan = |candidate: &str| Some(candidate) == plan;
        match &request.operation {
            Staking::Prove { plan } => {
                request.label == format!("{}-prove", session.label) && matches_plan(plan)
            }
            Staking::Submit { plan } => {
                request.label == format!("{}-submit", session.label) && matches_plan(plan)
            }
            Staking::Confirm { plan } => {
                request.label == format!("{}-confirmed", session.label) && matches_plan(plan)
            }
            _ => false,
        }
    };
    need(allowed, "S06_SESSION_ONE_ORIGINAL_PLAN")
}

fn session_fresh_name(label: &str, name: &str, requests: bool) -> bool {
    !name.starts_with(&format!("{label}-"))
        || requests
            && (name == format!("{label}-prepare.json") || name == format!("{label}-session.json"))
}

#[test]
fn resident_session_admits_only_one_plan_and_fresh_original_namespace() {
    let session = OwnerSession {
        schema: "cec-dpos-s06-owner-session-v1".into(),
        label: "one-close".into(),
        owner: 1,
        prepare_request_sha256: "11".repeat(32),
    };
    let plan = "22".repeat(32);
    let mut request = Request {
        schema: "cec-dpos-s06-command-v1".into(),
        label: "one-close-prepare".into(),
        owner: 1,
        operation: Staking::RealizeEntry {
            fee: 1,
            claim: "33".repeat(32),
            admission: crate::WalletAdmissionPolicy::NoExpiration,
        },
    };
    assert!(session_command_kind(&session, &request, None).is_ok());
    for (suffix, operation) in [
        ("prove", Staking::Prove { plan: plan.clone() }),
        ("submit", Staking::Submit { plan: plan.clone() }),
        ("confirmed", Staking::Confirm { plan: plan.clone() }),
    ] {
        request.label = format!("one-close-{suffix}");
        request.operation = operation;
        assert!(session_command_kind(&session, &request, Some(&plan)).is_ok());
        assert!(session_command_kind(&session, &request, None).is_err());
        assert!(session_command_kind(&session, &request, Some(&"44".repeat(32))).is_err());
        request.owner = 0;
        assert!(session_command_kind(&session, &request, Some(&plan)).is_err());
        request.owner = 1;
    }
    request.operation = Staking::Status;
    assert!(session_command_kind(&session, &request, Some(&plan)).is_err());
    for name in ["one-close-prepare.json", "one-close-session.json"] {
        assert!(session_fresh_name(&session.label, name, true));
        assert!(!session_fresh_name(&session.label, name, false));
    }
    for name in [
        "one-close-prepare.retained",
        "one-close-prove.json",
        "one-close-submit.json",
        "one-close-prove-candidate.json",
        "one-close-unknown.json",
    ] {
        assert!(!session_fresh_name(&session.label, name, true));
        assert!(!session_fresh_name(&session.label, name, false));
    }
    assert!(session_fresh_name(
        &session.label,
        "unrelated-result.json",
        false
    ));
}

struct ConfirmedCandidate {
    transaction: Id,
    candidate_sha256: Id,
}

fn session_staking_response(record: &Value, observed_only: bool) -> Check<&Value> {
    let response: crate::runtime_ipc::RuntimeResponse = ck(
        serde_json::from_value(record["response"].clone()),
        "S06_EXPORT_RUNTIME_RESPONSE",
    )?;
    need(
        response.schema == crate::runtime_ipc::SCHEMA
            && (matches!(response.status, ResponseStatus::Observed)
                || !observed_only && matches!(response.status, ResponseStatus::Accepted)),
        "S06_EXPORT_RUNTIME_STATUS",
    )?;
    need(
        response.error_code.is_none()
            && response.command_id.is_none()
            && response.payload.is_none()
            && response.received_spendability.is_none()
            && response.contact_payment.is_none()
            && response.staking.is_some(),
        "S06_EXPORT_RUNTIME_RESPONSE",
    )?;
    Ok(&record["response"]["staking"])
}

fn session_plan_row<'a>(status: &'a Value, plan: &str) -> Check<&'a Value> {
    // Export uses immutable plan/candidate bindings after full Confirm. A cached
    // informational DTO carries those bindings, never current spend authority.
    // Normalize only a copy for the existing closed-shape validator.
    let mut shape = status.clone();
    if shape["freshness"] == "cached" {
        shape["freshness"] = json!("current");
    }
    need(
        crate::dpos_owner::current_status_observation(&shape),
        "S06_EXPORT_STATUS",
    )?;
    let mut rows = status["plans"]
        .as_array()
        .ok_or("S06_EXPORT_STATUS")?
        .iter()
        .filter(|row| row["plan"].as_str() == Some(plan));
    let row = rows.next().ok_or("S06_EXPORT_PLAN")?;
    need(rows.next().is_none(), "S06_EXPORT_PLAN")?;
    Ok(row)
}

fn session_reply_binds_plan(record: &Value, plan: &str, tx: &str) -> Check {
    let reply = session_staking_response(record, false)?;
    if reply.get("schema").is_some() {
        // An original queued reply may have been lost. query_original returns
        // a closed, read-only Status observation, possibly before proof ends.
        session_staking_response(record, true)?;
        let row = session_plan_row(reply, plan)?;
        need(
            row["tx"].is_null() || row["tx"].as_str() == Some(tx),
            "S06_EXPORT_TRANSACTION",
        )
    } else {
        need(reply["plan"].as_str() == Some(plan), "S06_EXPORT_PLAN")?;
        if let Some(value) = reply.get("transaction") {
            need(value.as_str() == Some(tx), "S06_EXPORT_TRANSACTION")?;
        }
        Ok(())
    }
}

fn confirmed_candidate_lineage(
    prepared: &Value,
    proved: &Value,
    submitted: &Value,
    confirmed: &Value,
) -> Check<ConfirmedCandidate> {
    let prepare = session_staking_response(prepared, false)?;
    let plan = prepare["plan"].as_str().ok_or("S06_EXPORT_PLAN")?;
    hash(plan)?;
    let proof = session_plan_row(&proved["status"], plan)?;
    let submit = session_plan_row(&submitted["status"], plan)?;
    let tx = proof["tx"].as_str().ok_or("S06_EXPORT_TRANSACTION")?;
    let transaction = hash(tx)?;
    need(
        submit["tx"].as_str() == Some(tx)
            && proof["proof_started"] == true
            && submit["proof_started"] == true
            && submission_ready(submit, plan)?,
        "S06_EXPORT_TRANSACTION",
    )?;
    for record in [proved, submitted] {
        session_reply_binds_plan(record, plan, tx)?;
    }
    let bound_reply = &submit["submission_reply"];
    need(
        bound_reply["plan"].as_str() == Some(plan)
            && bound_reply["transaction"].as_str() == Some(tx)
            && bound_reply["submission"]["tx_id_hex"].as_str() == Some(tx),
        "S06_EXPORT_SUBMISSION",
    )?;
    let candidate_sha256 = hash(
        bound_reply["candidate_sha256"]
            .as_str()
            .ok_or("S06_EXPORT_SUBMISSION")?,
    )?;
    let confirmation = session_staking_response(confirmed, true)?;
    // Reuse the maintained completed-observation shape check for both actual
    // Confirm's eight fields and its eleven-field read-only observation. Adding
    // the DTO envelope here validates shape only; it creates no confirmation.
    let mut observation = confirmation.clone();
    if let Some(fields) = observation.as_object_mut() {
        let normal = [
            "plan",
            "transaction",
            "height",
            "action",
            "outputs",
            "payout_atoms",
            "payout_nullifier",
            "reserve_result",
        ];
        if fields.len() == normal.len() && normal.iter().all(|name| fields.contains_key(*name)) {
            fields.insert(
                "schema".into(),
                json!("cec-dpos-confirmation-observation-v1"),
            );
            fields.insert("freshness".into(), json!("current"));
            fields.insert("completed".into(), json!(true));
        }
    }
    need(
        crate::dpos_owner::confirmation_observation(&observation, plan, false)
            && observation["completed"] == true
            && observation["transaction"].as_str() == Some(tx),
        "S06_EXPORT_FULL_CONFIRM_REQUIRED",
    )?;
    need(
        proof["action"] == observation["action"]
            && submit["action"] == observation["action"]
            && proof["outputs"] == submit["outputs"]
            && proof["outputs"].as_array().map(|rows| rows.len() as u64)
                == observation["outputs"].as_u64(),
        "S06_EXPORT_CONFIRM_TERMS",
    )?;
    for field in ["action", "payout_atoms"] {
        if let Some(value) = prepare.get(field) {
            need(
                value.as_u64().is_some() && value == &observation[field],
                "S06_EXPORT_CONFIRM_TERMS",
            )?;
        }
    }
    if let Some(outputs) = prepare.get("outputs") {
        need(outputs == &proof["outputs"], "S06_EXPORT_CONFIRM_TERMS")?;
    }
    Ok(ConfirmedCandidate {
        transaction,
        candidate_sha256,
    })
}

fn public_candidate(
    artifact: &Value,
    transaction: Id,
    context: &cec_nam::operation::Context,
) -> Check<cec_nam::operation::Candidate> {
    need(
        artifact.as_object().is_some_and(|fields| {
            fields.len() == 3
                && ["tx_id_hex", "kind", "artifact_b64"]
                    .iter()
                    .all(|name| fields.contains_key(*name))
        }) && artifact["tx_id_hex"] == hex::encode(transaction)
            && artifact["kind"] == json!(cec_api::ArtifactKind::Payment),
        "S06_EXPORT_PUBLIC_ARTIFACT",
    )?;
    let encoded = artifact["artifact_b64"]
        .as_str()
        .ok_or("S06_EXPORT_PUBLIC_ARTIFACT")?;
    let raw = ck(
        cec_api::decode(encoded, cec_nam::operation::MAX_CANDIDATE),
        "S06_EXPORT_PUBLIC_ENCODING",
    )?;
    let candidate = ck(
        cec_nam::operation::Candidate::decode(&raw),
        "S06_EXPORT_PUBLIC_CANDIDATE",
    )?;
    need(
        ck(candidate.encode(), "S06_EXPORT_PUBLIC_CANDIDATE")? == raw
            && cec_api::encode(&raw) == encoded
            && ck(candidate.identity(), "S06_EXPORT_PUBLIC_CANDIDATE")? == transaction
            && candidate.body.context == *context,
        "S06_EXPORT_PUBLIC_BINDING",
    )?;
    Ok(candidate)
}

fn confirmed_public_candidate(
    artifact: &Value,
    expected: &ConfirmedCandidate,
    context: &cec_nam::operation::Context,
) -> Check<Value> {
    let candidate = public_candidate(artifact, expected.transaction, context)?;
    need(
        matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::DposClaim { .. }
        ) && <Id>::from(Sha256::digest(ck(
            candidate.encode(),
            "S06_EXPORT_PUBLIC_CANDIDATE",
        )?)) == expected.candidate_sha256,
        "S06_EXPORT_PUBLIC_BINDING",
    )?;
    Ok(
        json!({"transaction":hex::encode(expected.transaction),"candidate_b64":artifact["artifact_b64"],
        "candidate_sha256":hex::encode(expected.candidate_sha256)}),
    )
}

fn completed_transfer_inputs(
    artifact: &Value,
    transaction: Id,
    fee: u64,
    required: Option<&str>,
    context: &cec_nam::operation::Context,
) -> Check<Value> {
    let candidate = public_candidate(artifact, transaction, context)?;
    need(
        matches!(candidate.body.kind, cec_nam::operation::Kind::Transfer)
            && candidate.body.fee == fee,
        "S06_EXPORT_TRANSFER_KIND_FEE",
    )?;
    // The ordinary owner candidate checks bind these to sorted intent.inputs.
    // This exports public DATA only. Signed history and paired intakes still
    // establish inclusion, spending and recipient/change eligibility.
    let inputs: Vec<_> = candidate
        .body
        .nullifiers
        .iter()
        .map(|id| hex::encode(id.bytes()))
        .collect();
    need(
        !inputs.is_empty() && required.is_none_or(|wanted| inputs == [wanted]),
        "S06_EXACT_REDEEMED_NOTE_SPENT",
    )?;
    Ok(json!({"inputs":inputs,"required_input":required}))
}

#[cfg(test)]
mod confirmed_public_export_tests {
    use super::*;
    use cec_nam::{
        dpos::{self, Action, Class, Exposure, Metadata, Units},
        genesis_partition::Role,
        note::FieldBytes,
        operation::{Body, Candidate, Context, Kind},
    };

    fn field(value: u8) -> FieldBytes {
        let mut bytes = [0; 32];
        bytes[0] = value;
        FieldBytes::new(bytes).unwrap()
    }
    // Canonical decoder DATA, with opaque test proof bytes. This fixture makes
    // no monetary proof, signature, native inclusion or authorization claim.
    fn wire() -> Candidate {
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let metadata = Metadata {
            pool: [1; 32],
            role: Role::Delegation,
            class: Class::Active,
            units: Units::new(6).unwrap().into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![
                Exposure::new([10; 32], Units::new(12).unwrap()),
                Exposure::new([11; 32], Units::new(18).unwrap()),
            ],
        };
        let statement = dpos::Statement {
            nam_context: context.identity(),
            native_root: field(12),
            binding: [5; 32],
            profile: [6; 32],
            checkpoint: [7; 32],
            action: Action::RequestExit,
            reserve_selection: None,
            target_atoms: None,
            move_destination: None,
            entitlement: [0; 32],
            commission_selection: None,
            genesis_owner: field(0),
            root: field(8),
            nullifiers: vec![field(9)],
            inputs: vec![metadata.clone()],
            outputs: vec![(field(10), metadata.clone()), (field(11), metadata)],
            payout_atoms: 0,
            payout_commitment: None,
        };
        Candidate {
            body: Body {
                context,
                root: field(12),
                nullifiers: statement.nullifiers.clone(),
                outputs: vec![],
                fee: 0,
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                kind: Kind::DposClaim {
                    statement: statement.encode().unwrap(),
                },
            },
            proof: vec![1; 16],
            signature: None,
        }
    }
    fn artifact(candidate: &Candidate) -> Value {
        json!({"tx_id_hex":hex::encode(candidate.identity().unwrap()),"kind":cec_api::ArtifactKind::Payment,
            "artifact_b64":cec_api::encode(&candidate.encode().unwrap())})
    }
    fn response(staking: Value, status: ResponseStatus) -> Value {
        let mut response = crate::runtime_ipc::RuntimeResponse::new(status);
        response.staking = Some(staking);
        json!({"response":response})
    }
    fn records(candidate: &Candidate) -> [Value; 4] {
        let plan = "21".repeat(32);
        let tx = hex::encode(candidate.identity().unwrap());
        let outputs = json!([
            hex::encode(field(10).bytes()),
            hex::encode(field(11).bytes())
        ]);
        let action = Action::RequestExit as u8;
        let prepared = response(
            json!({"plan":plan,"action":action,"outputs":outputs,"payout_atoms":0}),
            ResponseStatus::Observed,
        );
        let row = json!({"submission_reply":null,"plan":plan,"tx":tx,"confirmed":null,"proof_started":true,
            "action":action,"source":"00".repeat(32),"inputs":[],"nullifiers":[],"outputs":outputs});
        let status = json!({"schema":"cec-dpos-owner-status-v1","freshness":"current","height":9,
            "claims":[],"plans":[row],"reserve_results":[]});
        let mut proved = response(
            json!({"plan":plan,"proof":"QUEUED"}),
            ResponseStatus::Accepted,
        );
        proved["status"] = status.clone();
        let mut submitted = response(
            json!({"plan":plan,"submission":"QUEUED"}),
            ResponseStatus::Accepted,
        );
        submitted["status"] = status;
        submitted["status"]["plans"][0]["submission_reply"] = json!({"plan":plan,"transaction":tx,
            "candidate_sha256":hex::encode(Sha256::digest(candidate.encode().unwrap())),
            "submission":{"status":"PENDING_UNKNOWN","tx_id_hex":tx}});
        let confirmed = response(
            json!({"plan":plan,"transaction":tx,"height":10,"action":action,"outputs":2,
            "payout_atoms":0,"payout_nullifier":null,"reserve_result":null}),
            ResponseStatus::Observed,
        );
        [prepared, proved, submitted, confirmed]
    }
    fn confirmation_fixture() -> (ConfirmationContinuation, PathBuf, Vec<Vec<u8>>) {
        // Closed record/decoder DATA only; no actor, wallet or native proof.
        let root = PathBuf::from("/disposable-s06-confirmation-data");
        let plan = "21".repeat(32);
        let mut stages = records(&wire());
        stages[0]["response"]["staking"]["action"] = json!(Action::RealizeMove as u8);
        for index in [1, 2] {
            stages[index]["status"]["plans"][0]["action"] = json!(Action::RealizeMove as u8);
        }
        let transaction = stages[1]["status"]["plans"][0]["tx"].clone();
        let candidate =
            stages[2]["status"]["plans"][0]["submission_reply"]["candidate_sha256"].clone();
        let mut raw = vec![Vec::new(); 12];
        for (index, suffix, operation) in [
            (
                4,
                "prepare",
                Staking::RealizeMove {
                    fee: 1,
                    claim: "31".repeat(32),
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                },
            ),
            (6, "prove", Staking::Prove { plan: plan.clone() }),
            (8, "submit", Staking::Submit { plan: plan.clone() }),
            (10, "confirmed", Staking::Confirm { plan: plan.clone() }),
        ] {
            raw[index] = serde_json::to_vec(&json!({"schema":"cec-dpos-s06-command-v1",
                "label":format!("{CONFIRMATION_LABEL}-{suffix}"),"owner":1,"operation":operation}))
            .unwrap();
        }
        raw[0] = serde_json::to_vec(&json!({"schema":"cec-dpos-s06-owner-session-v1",
            "label":CONFIRMATION_LABEL,"owner":1,"prepare_request_sha256":hex::encode(Sha256::digest(&raw[4]))})).unwrap();
        let report = root.join(CONFIRMATION_BINDINGS[2]);
        raw[1] = serde_json::to_vec(&json!({"identity":{
            "schema":"cec-dpos-s06-owner-session-admission-v1","root":root,
            "label":CONFIRMATION_LABEL,"owner":1,"session_input_sha256":hex::encode(Sha256::digest(&raw[0])),
            "original_deadline_monotonic_ns":"100","executable_sha256":"41".repeat(32),
            "runtime_sha256":"42".repeat(32),"native_manifest_sha256":"43".repeat(32),
            "network":"44".repeat(32),"config":"45".repeat(32),"genesis":"46".repeat(32)},
            "actor_report":report,"owner_pid":42,"owner_start":"73"})).unwrap();
        raw[2] = serde_json::to_vec(
            &json!({"schema":"cec-pndr-owner-runtime-v3","outcome":"failed",
            "terminal_error":"backend","terminal_stage":"execute_after_refresh",
            "terminal_wallet_error":"history","worker_failures":0}),
        )
        .unwrap();
        raw[3] = serde_json::to_vec(&json!({"schema":"cec-dpos-s06-owner-session-finished-v1",
            "label":CONFIRMATION_LABEL,"owner":1,"actor_report":report,
            "healthy":false,"candidate_exported":false,"operation_complete":false}))
        .unwrap();
        for (index, value) in [(5, &stages[0]), (7, &stages[1]), (9, &stages[2])] {
            raw[index] = serde_json::to_vec(value).unwrap();
        }
        raw[11] = "51".repeat(16).into_bytes();
        let bindings: std::collections::BTreeMap<_, _> = CONFIRMATION_BINDINGS
            .iter()
            .zip(&raw)
            .map(|(name, bytes)| (name.to_string(), hex::encode(Sha256::digest(bytes))))
            .collect();
        let permit = serde_json::from_value(json!({
            "schema":"cec-dpos-s06-confirmation-continuation-v1","root":root,
            "label":CONFIRMATION_LABEL,"owner":1,"plan":plan,"transaction":transaction,
            "candidate_sha256":candidate,"deadline_ns":200,"original_deadline_ns":100,
            "actor_label":CONFIRMATION_ACTOR,"bindings":bindings
        }))
        .unwrap();
        (permit, root, raw)
    }

    #[test]
    fn confirmation_continuation_binds_every_original_file_and_fixed_scope() {
        let (permit, root, raw) = confirmation_fixture();
        assert!(confirmation_original(&permit, &root, 200, &raw).is_ok());
        for index in 0..raw.len() {
            let mut changed = raw.clone();
            changed[index].push(b' ');
            assert!(
                confirmation_original(&permit, &root, 200, &changed).is_err(),
                "unbound file {index}"
            );
        }
        for (field, value) in [
            ("schema", json!("other")),
            ("root", json!("/other")),
            ("label", json!("other")),
            ("owner", json!(0)),
            ("plan", json!("61".repeat(32))),
            ("transaction", json!("62".repeat(32))),
            ("candidate_sha256", json!("63".repeat(32))),
            ("deadline_ns", json!(201)),
            ("original_deadline_ns", json!(99)),
            ("actor_label", json!("another-actor")),
        ] {
            let mut changed = serde_json::to_value(&permit).unwrap();
            changed[field] = value;
            let changed = serde_json::from_value(changed).unwrap();
            assert!(
                confirmation_original(&changed, &root, 200, &raw).is_err(),
                "crossed {field}"
            );
        }
        let mut changed = serde_json::to_value(&permit).unwrap();
        changed["bindings"]["extra"] = json!("71".repeat(32));
        assert!(
            confirmation_original(&serde_json::from_value(changed).unwrap(), &root, 200, &raw)
                .is_err()
        );
        let mut changed = serde_json::to_value(&permit).unwrap();
        changed["unexpected"] = json!(true);
        assert!(serde_json::from_value::<ConfirmationContinuation>(changed).is_err());
    }

    #[test]
    fn confirmation_continuation_refuses_crossed_command_candidate_and_failure_records() {
        for (index, pointer, value) in [
            (10, "/operation/op", json!("submit")),
            (10, "/operation/plan", json!("81".repeat(32))),
            (10, "/owner", json!(0)),
            (
                9,
                "/status/plans/0/submission_reply/candidate_sha256",
                json!("82".repeat(32)),
            ),
            (
                9,
                "/status/plans/0/submission_reply/transaction",
                json!("83".repeat(32)),
            ),
            (7, "/status/plans/0/tx", json!("84".repeat(32))),
            (1, "/identity/original_deadline_monotonic_ns", json!("101")),
            (1, "/actor_report", json!("/another-report")),
            (2, "/outcome", json!("stopped")),
            (2, "/terminal_stage", json!("another_failure")),
            (3, "/healthy", json!(true)),
            (3, "/operation_complete", json!(true)),
        ] {
            let (mut permit, root, mut raw) = confirmation_fixture();
            let mut record: Value = serde_json::from_slice(&raw[index]).unwrap();
            *record.pointer_mut(pointer).unwrap() = value;
            raw[index] = serde_json::to_vec(&record).unwrap();
            permit.bindings.insert(
                CONFIRMATION_BINDINGS[index].into(),
                hex::encode(Sha256::digest(&raw[index])),
            );
            assert!(
                confirmation_original(&permit, &root, 200, &raw).is_err(),
                "crossed {index}:{pointer}"
            );
        }
    }

    #[test]
    fn confirmation_continuation_requires_healthy_stopped_owner_without_jobs() {
        let report = json!({"schema":"cec-pndr-owner-runtime-v3","outcome":"stopped",
            "terminal_error":null,"terminal_stage":null,"terminal_wallet_error":null,
            "proof_jobs_started":0,"network_jobs_started":0,"worker_failures":0});
        assert!(confirmation_healthy_report(&report).is_ok());
        for (field, value) in [
            ("outcome", json!("failed")),
            ("terminal_error", json!("backend")),
            ("terminal_stage", json!("execute_after_refresh")),
            ("terminal_wallet_error", json!("history")),
            ("proof_jobs_started", json!(1)),
            ("network_jobs_started", json!(1)),
            ("worker_failures", json!(1)),
        ] {
            let mut changed = report.clone();
            changed[field] = value;
            assert!(
                confirmation_healthy_report(&changed).is_err(),
                "unhealthy {field}"
            );
            changed.as_object_mut().unwrap().remove(field);
            assert!(
                confirmation_healthy_report(&changed).is_err(),
                "missing {field}"
            );
        }
    }
    #[test]
    fn completed_transfer_exports_only_the_exact_public_input_set() {
        let mut candidate = wire();
        candidate.body.kind = Kind::Transfer;
        candidate.body.outputs = vec![field(10)];
        candidate.body.fee = 1;
        let tx = candidate.identity().unwrap();
        let original = artifact(&candidate);
        let required = hex::encode(candidate.body.nullifiers[0].bytes());
        let export = |value: &Value, transaction, fee, required| {
            completed_transfer_inputs(value, transaction, fee, required, &candidate.body.context)
        };
        assert_eq!(
            export(&original, tx, 1, Some(required.as_str())).unwrap(),
            json!({"inputs":[required],"required_input":required})
        );
        assert!(export(&original, tx, 1, None).is_ok());
        assert!(export(&original, [99; 32], 1, None).is_err());
        assert!(export(&original, tx, 2, None).is_err());
        let wrong_input = "99".repeat(32);
        assert!(export(&original, tx, 1, Some(&wrong_input)).is_err());
        let mut wrong_context = candidate.body.context.clone();
        wrong_context.genesis[0] ^= 1;
        assert!(completed_transfer_inputs(&original, tx, 1, None, &wrong_context).is_err());
        let staking = wire();
        assert!(export(&artifact(&staking), staking.identity().unwrap(), 0, None).is_err());
        let mut extra = original.clone();
        extra["unknown"] = json!(true);
        assert!(export(&extra, tx, 1, None).is_err());
        let mut crossed = candidate.clone();
        crossed.proof[0] ^= 1;
        let mut crossed_artifact = artifact(&crossed);
        crossed_artifact["tx_id_hex"] = original["tx_id_hex"].clone();
        assert!(export(&crossed_artifact, tx, 1, None).is_err());
        let mut multiple = candidate.clone();
        multiple.body.nullifiers.push(field(13));
        let multiple_tx = multiple.identity().unwrap();
        assert!(export(&artifact(&multiple), multiple_tx, 1, None).is_ok());
        assert!(
            export(
                &artifact(&multiple),
                multiple_tx,
                1,
                Some(required.as_str())
            )
            .is_err()
        );
    }

    #[test]
    fn full_confirm_lineage_accepts_only_exact_completed_records() {
        let candidate = wire();
        let original = records(&candidate);
        let check =
            |rows: &[Value; 4]| confirmed_candidate_lineage(&rows[0], &rows[1], &rows[2], &rows[3]);
        let expected = check(&original).unwrap();
        assert!(
            confirmed_public_candidate(&artifact(&candidate), &expected, &candidate.body.context)
                .is_ok()
        );
        let mut completed = original.clone();
        let confirmation = &mut completed[3]["response"]["staking"];
        confirmation["schema"] = json!("cec-dpos-confirmation-observation-v1");
        confirmation["freshness"] = json!("current");
        confirmation["completed"] = json!(true);
        assert!(check(&completed).is_ok());
        completed[1]["status"]["freshness"] = json!("cached");
        completed[2]["status"]["freshness"] = json!("cached");
        completed[3]["response"]["staking"]["freshness"] = json!("cached");
        assert!(check(&completed).is_ok());
        assert_eq!(completed[1]["status"]["freshness"], "cached");
        for invalid in ["unknown", "expired"] {
            let mut wrong = completed.clone();
            wrong[1]["status"]["freshness"] = json!(invalid);
            assert!(check(&wrong).is_err());
        }
        let mut wrong = completed.clone();
        wrong[1]["status"]["unexpected"] = json!(true);
        assert!(check(&wrong).is_err());
        completed[3]["response"]["staking"]["completed"] = json!(false);
        assert!(check(&completed).is_err());
        for (row, path, value) in [
            (3, "/response/status", json!("unknown")),
            (3, "/response/status", json!("refused")),
            (3, "/response/staking/height", json!(0)),
            (3, "/response/staking/transaction", json!("31".repeat(32))),
            (3, "/response/staking/plan", json!("32".repeat(32))),
            (3, "/response/staking/outputs", json!(1)),
            (3, "/response/staking/payout_atoms", json!(1)),
            (2, "/status/plans/0/tx", json!("33".repeat(32))),
            (
                2,
                "/status/plans/0/submission_reply/transaction",
                json!("34".repeat(32)),
            ),
            (
                2,
                "/status/plans/0/submission_reply/submission/tx_id_hex",
                json!("35".repeat(32)),
            ),
            (
                2,
                "/status/plans/0/submission_reply/submission/status",
                json!("UNKNOWN"),
            ),
            (1, "/status/plans/0/plan", json!("36".repeat(32))),
        ] {
            let mut changed = original.clone();
            *changed[row].pointer_mut(path).unwrap() = value;
            assert!(
                check(&changed).is_err(),
                "crossed or incomplete record {path}"
            );
        }
        let mut incomplete = original;
        incomplete[3]["response"]["staking"]
            .as_object_mut()
            .unwrap()
            .remove("payout_nullifier");
        assert!(check(&incomplete).is_err());
    }
    #[test]
    fn completed_lineage_accepts_early_observed_original_status_only_when_bound() {
        let mut records = records(&wire());
        let mut proof_status = records[1]["status"].clone();
        proof_status["plans"][0]["tx"] = Value::Null;
        proof_status["plans"][0]["proof_started"] = json!(false);
        records[1]["response"] =
            response(proof_status, ResponseStatus::Observed)["response"].clone();
        let mut submit_status = records[2]["status"].clone();
        submit_status["plans"][0]["submission_reply"] = Value::Null;
        records[2]["response"] =
            response(submit_status, ResponseStatus::Observed)["response"].clone();
        let check =
            |rows: &[Value; 4]| confirmed_candidate_lineage(&rows[0], &rows[1], &rows[2], &rows[3]);
        assert!(check(&records).is_ok());
        for row in [1, 2] {
            for (path, value) in [
                ("/response/staking/plans/0/plan", json!("41".repeat(32))),
                ("/response/staking/plans/0/tx", json!("42".repeat(32))),
                ("/response/status", json!("accepted")),
                ("/response/staking/schema", json!("untyped-status")),
            ] {
                let mut crossed = records.clone();
                *crossed[row].pointer_mut(path).unwrap() = value;
                assert!(check(&crossed).is_err(), "crossed status {row} {path}");
            }
        }
        records[3]["response"]["staking"]["height"] = json!(0);
        assert!(check(&records).is_err());
    }
    #[test]
    fn completed_lineage_uses_actual_status_after_original_query_was_busy() {
        use crate::runtime_ipc::{ResponseCode, RuntimeResponse};
        let mut rows = records(&wire());
        let mut busy = RuntimeResponse::new(ResponseStatus::Deferred);
        busy.error_code = Some(ResponseCode::TransportBusy);
        for index in [1, 2] {
            let mut actual = RuntimeResponse::new(ResponseStatus::Observed);
            actual.staking = Some(rows[index]["status"].clone());
            assert!(staking_job_record(&busy, &actual, false).is_err());
            let mut unknown = actual.clone();
            unknown.status = ResponseStatus::Unknown;
            assert!(staking_job_record(&busy, &unknown, true).is_err());
            rows[index] = staking_job_record(&busy, &actual, true).unwrap();
            assert_eq!(
                rows[index]["response"],
                serde_json::to_value(actual).unwrap()
            );
        }
        assert!(confirmed_candidate_lineage(&rows[0], &rows[1], &rows[2], &rows[3]).is_ok());
        rows[3]["response"]["status"] = json!("unknown");
        assert!(confirmed_candidate_lineage(&rows[0], &rows[1], &rows[2], &rows[3]).is_err());
    }

    #[test]
    #[ignore = "retained completed session records required; no wallet or service access"]
    fn retained_completed_session_lineage() {
        let path = PathBuf::from(std::env::var_os("CEC_DPOS_S06_RETAINED_SESSION").unwrap());
        let session: OwnerSession = serde_json::from_slice(&read(&path, 16384).unwrap()).unwrap();
        let root = path.parent().unwrap().parent().unwrap();
        assert!(cec_core::pndr_dpos_s06_binding::is_fixture_root(root));
        assert_eq!(
            path,
            root.join("requests")
                .join(format!("{}-session.json", session.label))
        );
        let records = ["prepare", "prove", "submit", "confirmed"].map(|suffix| {
            serde_json::from_slice::<Value>(
                &read(
                    &root
                        .join("results")
                        .join(format!("{}-{suffix}.json", session.label)),
                    65536,
                )
                .unwrap(),
            )
            .unwrap()
        });
        assert!(
            confirmed_candidate_lineage(&records[0], &records[1], &records[2], &records[3]).is_ok()
        );
    }
    #[test]
    fn public_wire_export_refuses_wrong_bindings_kinds_and_encodings() {
        let candidate = wire();
        let rows = records(&candidate);
        let expected = confirmed_candidate_lineage(&rows[0], &rows[1], &rows[2], &rows[3]).unwrap();
        let original = artifact(&candidate);
        let mut context = candidate.body.context.clone();
        context.genesis[0] ^= 1;
        assert!(confirmed_public_candidate(&original, &expected, &context).is_err());
        for wrong in [
            ConfirmedCandidate {
                transaction: [99; 32],
                candidate_sha256: expected.candidate_sha256,
            },
            ConfirmedCandidate {
                transaction: expected.transaction,
                candidate_sha256: [99; 32],
            },
        ] {
            assert!(
                confirmed_public_candidate(&original, &wrong, &candidate.body.context).is_err()
            );
        }
        let mut changed_proof = candidate.clone();
        changed_proof.proof[0] ^= 1;
        let mut crossed_wire = artifact(&changed_proof);
        crossed_wire["tx_id_hex"] = original["tx_id_hex"].clone();
        let crossed_expected = ConfirmedCandidate {
            transaction: expected.transaction,
            candidate_sha256: Sha256::digest(changed_proof.encode().unwrap()).into(),
        };
        assert!(
            confirmed_public_candidate(&crossed_wire, &crossed_expected, &candidate.body.context)
                .is_err()
        );
        let mut transfer = candidate.clone();
        transfer.body.kind = Kind::Transfer;
        transfer.body.outputs = vec![field(10)];
        let transfer_expected = ConfirmedCandidate {
            transaction: transfer.identity().unwrap(),
            candidate_sha256: Sha256::digest(transfer.encode().unwrap()).into(),
        };
        assert!(
            confirmed_public_candidate(
                &artifact(&transfer),
                &transfer_expected,
                &transfer.body.context
            )
            .is_err()
        );
        let mut trailing = candidate.encode().unwrap();
        trailing.push(0);
        for encoded in [
            cec_api::encode(&trailing),
            cec_api::encode(&vec![0; cec_nam::operation::MAX_CANDIDATE + 1]),
            format!("{}\n", original["artifact_b64"].as_str().unwrap()),
            "%%%".into(),
        ] {
            let mut malformed = original.clone();
            malformed["artifact_b64"] = json!(encoded);
            assert!(
                confirmed_public_candidate(&malformed, &expected, &candidate.body.context).is_err()
            );
        }
        let mut wrong_kind = original;
        wrong_kind["kind"] = json!("receipt");
        assert!(
            confirmed_public_candidate(&wrong_kind, &expected, &candidate.body.context).is_err()
        );
    }
}

fn s06_ready() -> Check<(Instant, NativeReadyHook)> {
    let phase = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .map_err(|_| "S06_ORIGINAL_PARENT")?
        .parse::<u128>()
        .map_err(|_| "S06_ORIGINAL_PARENT")?;
    let ready = std::env::var("CEC_NAM_NATIVE_READY_DEADLINE_NS")
        .map_err(|_| "S06_ORIGINAL_PARENT")?
        .parse::<u128>()
        .map_err(|_| "S06_ORIGINAL_PARENT")?;
    need(ready <= phase, "S06_ORIGINAL_PARENT")?;
    native_ready_handoff()?.ok_or_else(|| "S06_NATIVE_READY_REQUIRED".into())
}

fn submission_ready(row: &Value, plan: &str) -> Check<bool> {
    let reply = &row["submission_reply"];
    if reply.is_null() {
        return Ok(false);
    }
    let tx = row["tx"].as_str().ok_or("S06_SUBMISSION_IDENTITY")?;
    hash(tx)?;
    hash(
        reply["candidate_sha256"]
            .as_str()
            .ok_or("S06_SUBMISSION_IDENTITY")?,
    )?;
    need(
        reply["plan"].as_str() == Some(plan) && reply["transaction"].as_str() == Some(tx),
        "S06_SUBMISSION_IDENTITY",
    )?;
    match reply["submission"]["status"].as_str() {
        Some("PENDING_UNKNOWN" | "CHECKPOINTED") => {
            need(
                reply["submission"]["tx_id_hex"].as_str() == Some(tx),
                "S06_SUBMISSION_IDENTITY",
            )?;
            Ok(true)
        }
        Some("DEFERRED" | "UNKNOWN") => Err("S06_SUBMISSION_DEFERRED_QUERY_ORIGINAL".into()),
        _ => Err("S06_SUBMISSION_IDENTITY".into()),
    }
}

fn staking_query_busy(
    response: &crate::runtime_ipc::RuntimeResponse,
    queried_original: bool,
    waiting_for_job: bool,
) -> bool {
    queried_original
        && waiting_for_job
        && response.schema == crate::runtime_ipc::SCHEMA
        && response.status == ResponseStatus::Deferred
        && response.error_code == Some(crate::runtime_ipc::ResponseCode::TransportBusy)
        && response.command_id.is_none()
        && response.payload.is_none()
        && response.staking.is_none()
        && response.contact_payment.is_none()
        && response.received_spendability.is_none()
}

fn staking_job_record(
    initial: &crate::runtime_ipc::RuntimeResponse,
    observed: &crate::runtime_ipc::RuntimeResponse,
    queried_original: bool,
) -> Check<Value> {
    need(
        observed.status == ResponseStatus::Observed && observed.error_code.is_none(),
        "S06_JOB_OBSERVED_RESULT_REQUIRED",
    )?;
    let response = if staking_query_busy(initial, queried_original, true) {
        // Keep the later actual Status as the observation used by existing
        // export lineage checks. The original attempted receipt stays intact;
        // its earlier busy response is never relabelled as an admission ACK.
        observed
    } else {
        need(
            matches!(
                initial.status,
                ResponseStatus::Accepted | ResponseStatus::Observed
            ),
            "S06_JOB_ORIGINAL_RESPONSE_REQUIRED",
        )?;
        initial
    };
    Ok(json!({"response":response,"status":observed.staking}))
}

#[test]
fn staking_query_busy_only_allows_observing_the_original_waiting_job() {
    use crate::runtime_ipc::{ResponseCode, RuntimeResponse};
    let mut busy = RuntimeResponse::new(ResponseStatus::Deferred);
    busy.error_code = Some(ResponseCode::TransportBusy);
    assert!(staking_query_busy(&busy, true, true));
    assert!(!staking_query_busy(&busy, false, true));
    assert!(!staking_query_busy(&busy, true, false));
    for status in [
        ResponseStatus::Refused,
        ResponseStatus::Unknown,
        ResponseStatus::Observed,
    ] {
        let mut changed = busy.clone();
        changed.status = status;
        assert!(!staking_query_busy(&changed, true, true));
    }
    let mut changed = busy.clone();
    changed.error_code = Some(ResponseCode::AuthorityGuarded);
    assert!(!staking_query_busy(&changed, true, true));
    busy.staking = Some(json!({"plans": []}));
    assert!(!staking_query_busy(&busy, true, true));
}

#[test]
fn s06_submission_observation_requires_bound_native_progress_and_refuses_errors() {
    let plan = "11".repeat(32);
    let tx = "22".repeat(32);
    let mut row = json!({"tx":tx,"submission_reply":null});
    assert!(!submission_ready(&row, &plan).unwrap());
    row["submission_reply"] = json!({"plan":plan,"transaction":tx,"candidate_sha256":"33".repeat(32),
        "submission":{"status":"PENDING_UNKNOWN","tx_id_hex":tx}});
    assert!(submission_ready(&row, &plan).unwrap());
    for status in ["DEFERRED", "UNKNOWN", "INVENTED_SUCCESS"] {
        row["submission_reply"]["submission"]["status"] = json!(status);
        assert!(submission_ready(&row, &plan).is_err());
    }
    row["submission_reply"]["submission"]["status"] = json!("CHECKPOINTED");
    row["submission_reply"]["transaction"] = json!("44".repeat(32));
    assert!(submission_ready(&row, &plan).is_err());
}

pub(super) fn identity(root: &Path) -> Check {
    need(
        cec_core::pndr_dpos_s06_binding::is_fixture_root(root),
        "S06_IDENTITY_ROOT",
    )?;
    save(
        &root.join("identity-input.json"),
        &json!({"schema":"cec-dpos-s06-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run(
            "identity",
            &root.join("identity-input.json"),
            &root.join("identities.json"),
        ),
        "S06_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}

// Retired correction authority remains historical evidence only. Check presence
// before every phase, including identity, transfer and recovery; empty or
// non-Unicode values must refuse just like populated selectors.
const RETIRED_SELECTORS: [&str; 5] = [
    "CEC_DPOS_S06_ADOPT_REFUSAL_CORRECTION",
    "CEC_DPOS_S06_RECONCILE_PREPARATION",
    "CEC_DPOS_S06_CONTINUE_ORIGINAL_SUBMIT",
    "CEC_DPOS_S06_READINESS_CORRECTION_ID",
    "CEC_DPOS_S06_READINESS_CORRECTION_SHA256",
];

fn retired_selectors_absent(present: [bool; 5]) -> Check {
    need(
        !present[0] && !present[1],
        "S06_RETIRED_PREPARATION_CORRECTION",
    )?;
    need(
        !present[2..].iter().any(|value| *value),
        "S06_RETIRED_SUBMISSION_CORRECTION",
    )
}

// Query only the exact attempted approval. This helper cannot schedule a
// continuation, create an approval, or use a node reply as financial authority.
fn query_original_transfer(
    client: &RuntimeClient,
    retained: &crate::runtime_client::RetainedCommand,
    legs: &[api::PaymentLeg],
    fee: u64,
    deadline: Instant,
    alive: impl Fn() -> bool,
) -> Check<api::ActivityItem> {
    let original = ck(
        client.validate_original_contact_attempt(retained),
        "S06_TRANSFER_ORIGINAL_ATTEMPT",
    )?;
    need(
        matches!(&original, Command::Confirm { quote, .. }
            if quote.payments() == legs && quote.fee == fee),
        "S06_TRANSFER_ORIGINAL_TERMS",
    )?;
    loop {
        need(
            alive() && Instant::now() < deadline,
            "S06_TRANSFER_QUERY_PARENT",
        )?;
        let reply = client.query_original(retained);
        need(
            alive() && Instant::now() < deadline,
            "S06_TRANSFER_QUERY_PARENT",
        )?;
        match reply {
            Err(ClientError::UnknownQueryOriginal) => (),
            Err(_) => return Err("S06_TRANSFER_QUERY_ORIGINAL".into()),
            Ok(reply)
                if matches!(
                    reply.status,
                    ResponseStatus::Unknown | ResponseStatus::Deferred
                ) =>
            {
                ()
            }
            Ok(reply) => {
                need(
                    reply.status == ResponseStatus::Observed,
                    "S06_TRANSFER_QUERY_OBSERVATION",
                )?;
                let payload = reply
                    .contact_payment
                    .ok_or("S06_TRANSFER_QUERY_OPERATION")?;
                need(
                    payload.valid_for(&original),
                    "S06_TRANSFER_WHOLE_ORIGINAL_OPERATION",
                )?;
                let Response::Operation { operation } = payload else {
                    return Err("S06_TRANSFER_QUERY_OPERATION".into());
                };
                return Ok(operation);
            }
        }
        std::thread::sleep(
            Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

// Observe an already attempted ordinary payment before scheduling its original
// continuation. Lost replies remain query-only. The caller still owns all
// post-actor candidate/input checks and paired intakes.
fn observe_completed_transfer(
    client: &RuntimeClient,
    retained: &crate::runtime_client::RetainedCommand,
    legs: &[api::PaymentLeg],
    fee: u64,
    deadline: Instant,
    alive: impl Fn() -> bool,
    mut checkpointed: impl FnMut(&str) -> bool,
) -> Check<Option<String>> {
    loop {
        let operation = query_original_transfer(client, retained, legs, fee, deadline, &alive)?;
        match operation.financial {
            api::FinancialState::IntentRetained
            | api::FinancialState::Preparing
            | api::FinancialState::OutcomeUncertain => return Ok(None),
            api::FinancialState::VerifiedFinal => {
                need(
                    operation.initial_protection == api::InitialProtection::Established,
                    "S06_TRANSFER_INITIAL_PROTECTION",
                )?;
                let tx = operation
                    .transaction_id_hex
                    .ok_or("S06_TRANSFER_FINAL_TRANSACTION")?;
                let observed = checkpointed(&tx);
                need(
                    alive() && Instant::now() < deadline,
                    "S06_TRANSFER_QUERY_PARENT",
                )?;
                if observed {
                    return Ok(Some(tx));
                }
                // Missing node observation cannot authorize another Continue.
            }
            _ => return Err("S06_TRANSFER_QUERY_FINANCIAL_STATE".into()),
        }
        std::thread::sleep(
            Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

#[test]
fn transfer_query_first_keeps_exact_attempt_and_never_continues_unknown_observation() {
    use crate::runtime_ipc::{ResponseCode, RuntimeResponse, UnixServer};
    use std::os::unix::fs::DirBuilderExt;

    let directory = std::env::temp_dir().join(format!(
        "cec-s06-query-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    let state = directory.join("client");
    for path in [&directory, &state] {
        std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let socket = directory.join("ipc");
    let client = RuntimeClient::open(&socket, &state).unwrap();
    let id = "ab".repeat(16);
    let legs = vec![api::PaymentLeg {
        root_hex: "22".repeat(32),
        asset_hex: hex::encode(cec_nam::note::NATIVE),
        amount: 98,
    }];
    let quote = api::Quote {
        admission: None,
        legs: vec![api::QuoteLeg {
            payment: legs[0].clone(),
            bundle_id_hex: "33".repeat(32),
            policy_commitment_hex: "44".repeat(32),
            bundle_generation: 1,
        }],
        reviewed_changes: None,
        sender_bundle_id_hex: "33".repeat(32),
        sender_policy_commitment_hex: "44".repeat(32),
        sender_bundle_generation: 1,
        quote_id: "11".repeat(32),
        network_hex: "55".repeat(32),
        config_hex: "66".repeat(32),
        profile_hex: "77".repeat(32),
        genesis_hex: "88".repeat(32),
        fee: 1,
        memo: "retained ordinary payment".into(),
        request_id: None,
        valid_until: 1,
        service_allowance: api::ServiceAllowance::Covered,
    };
    let retained = client
        .retain_contact_confirmation(id.clone(), quote)
        .unwrap();
    assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
    let request_path = client.request_file(&retained).unwrap();
    let receipt_path = client.receipt_file(&retained).unwrap();
    let request_before = std::fs::read(&request_path).unwrap();
    let receipt_before = std::fs::read(&receipt_path).unwrap();
    let mut changed: Value = serde_json::from_slice(&receipt_before).unwrap();
    changed["request_sha256_hex"] = json!("ff".repeat(32));
    std::fs::write(&receipt_path, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert_eq!(
        observe_completed_transfer(
            &client,
            &retained,
            &legs,
            1,
            Instant::now(),
            || false,
            |_| panic!("lookup after bad receipt")
        ),
        Err("S06_TRANSFER_ORIGINAL_ATTEMPT".into())
    );
    std::fs::write(&receipt_path, &receipt_before).unwrap();

    // Typed transport DATA tests caller routing and retained bytes. It does not
    // claim to generate a monetary proof or native finality; the genuine owner
    // Query remains responsible for those checks before returning these fields.
    for case in [
        "complete",
        "incomplete",
        "unprotected",
        "wrong-fee",
        "reserve",
        "request",
        "no-checkpoint",
        "expired",
        "late-incomplete",
        "late-final",
        "actor-ended",
        "late-checkpoint",
        "observe-incomplete",
        "observe-final",
        "observe-unknown",
        "observe-expired",
        "observe-unprotected",
        "observe-wrong-fee",
    ] {
        let financial = if matches!(
            case,
            "incomplete" | "late-incomplete" | "observe-incomplete"
        ) {
            api::FinancialState::OutcomeUncertain
        } else {
            api::FinancialState::VerifiedFinal
        };
        let initial = if matches!(case, "unprotected" | "observe-unprotected") {
            api::InitialProtection::NotEstablished
        } else {
            api::InitialProtection::Established
        };
        let tx = "cd".repeat(32);
        let operation = api::ActivityItem {
            original_request_sha256_hex: None,
            activity_id: format!("outgoing:{id}"),
            direction: api::ActivityDirection::Outgoing,
            command_id: Some(id.clone()),
            sender_identity: api::SenderIdentity::Unverified,
            transaction_id_hex: Some(tx.clone()),
            legs: legs.clone(),
            supply: None,
            contribution: None,
            reserve_only: case == "reserve",
            fee: Some(if matches!(case, "wrong-fee" | "observe-wrong-fee") {
                2
            } else {
                1
            }),
            request_id: (case == "request").then(|| "ef".repeat(32)),
            financial,
            delivery: api::DeliveryState::Protected,
            protection: api::ProtectionState::Protected,
            initial_protection: initial,
            display: api::project_display(financial, initial),
            freshness: api::Freshness::Cached,
            verified_height: 13,
        };
        assert!(operation.valid());
        let mut observed = RuntimeResponse::new(ResponseStatus::Observed);
        observed.command_id = Some(id.clone());
        observed.contact_payment = Some(Response::Operation { operation });
        let replies = if case == "complete" {
            let mut unknown = RuntimeResponse::new(ResponseStatus::Unknown);
            unknown.command_id = Some(id.clone());
            let mut deferred = RuntimeResponse::new(ResponseStatus::Deferred);
            deferred.command_id = Some(id.clone());
            deferred.error_code = Some(ResponseCode::TransportBusy);
            vec![
                None,
                Some(unknown),
                Some(deferred),
                Some(observed.clone()),
                Some(observed),
            ]
        } else if case == "observe-unknown" {
            let mut unknown = RuntimeResponse::new(ResponseStatus::Unknown);
            unknown.command_id = Some(id.clone());
            vec![None, Some(unknown), Some(observed)]
        } else if matches!(case, "expired" | "observe-expired") {
            vec![]
        } else {
            vec![Some(observed)]
        };
        let (channels, inbox) = crate::runtime_ipc::bounded_actor_channels();
        let server = UnixServer::bind(&socket, channels).unwrap();
        let expected_id = id.clone();
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let actor_alive = alive.clone();
        let deadline = Instant::now()
            + match case {
                "expired" | "observe-expired" => Duration::ZERO,
                "late-incomplete" | "late-final" | "late-checkpoint" => Duration::from_secs(1),
                _ => Duration::from_secs(5),
            };
        let actor = std::thread::spawn(move || {
            for reply in replies {
                let message = inbox.normal.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(
                    matches!(&message.command, TypedRuntimeCommand::ContactPayment {
                    operation: Command::Query { command_id }
                } if command_id == &expected_id)
                );
                if matches!(case, "late-incomplete" | "late-final") {
                    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                }
                if case == "actor-ended" {
                    actor_alive.store(false, std::sync::atomic::Ordering::Release);
                }
                if let Some(reply) = reply {
                    message.reply.send(reply).unwrap();
                }
            }
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(200))
                    .is_err()
            );
        });
        let mut lookups = 0;
        let result = if case.starts_with("observe-") {
            // No native lookup or financial command follows any returned state,
            // including OutcomeUncertain and unprotected private finality DATA.
            query_original_transfer(&client, &retained, &legs, 1, deadline, || {
                alive.load(std::sync::atomic::Ordering::Acquire)
            })
            .map(|operation| {
                assert!(operation.financial == financial);
                assert!(operation.initial_protection == initial);
                operation.transaction_id_hex
            })
        } else {
            observe_completed_transfer(
                &client,
                &retained,
                &legs,
                1,
                deadline,
                || alive.load(std::sync::atomic::Ordering::Acquire),
                |observed| {
                    assert_eq!(observed, tx);
                    lookups += 1;
                    if case == "late-checkpoint" {
                        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                        true
                    } else {
                        if case == "no-checkpoint" {
                            alive.store(false, std::sync::atomic::Ordering::Release);
                        }
                        case == "complete" && lookups == 2
                    }
                },
            )
        };
        match case {
            "complete" => {
                assert_eq!(result, Ok(Some(tx)));
                assert_eq!(lookups, 2);
            }
            "incomplete" => {
                assert_eq!(result, Ok(None));
                assert_eq!(lookups, 0);
            }
            "observe-incomplete" | "observe-final" | "observe-unknown" | "observe-unprotected" => {
                assert_eq!(result, Ok(Some(tx)));
                assert_eq!(lookups, 0);
            }
            "late-incomplete" | "late-final" | "actor-ended" => {
                assert_eq!(result, Err("S06_TRANSFER_QUERY_PARENT".into()));
                assert_eq!(lookups, 0);
            }
            "late-checkpoint" | "no-checkpoint" => {
                assert_eq!(result, Err("S06_TRANSFER_QUERY_PARENT".into()));
                assert_eq!(lookups, 1);
            }
            _ => assert!(result.is_err(), "{case}"),
        }
        actor.join().unwrap();
        drop(server);
        assert_eq!(std::fs::read(&request_path).unwrap(), request_before);
        assert_eq!(std::fs::read(&receipt_path).unwrap(), receipt_before);
    }
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn retired_selectors_refuse_every_nonempty_presence_mask() {
    for mask in 0u8..32 {
        let present = std::array::from_fn(|index| mask & (1 << index) != 0);
        assert_eq!(
            retired_selectors_absent(present).is_ok(),
            mask == 0,
            "presence mask {mask}"
        );
    }
}

// Only a definitive original history refusal can appoint this one child. The
// original request/receipt remain intact, and an attempted child is query-only
// after reopen, including when its dispatch outcome is unknown.
fn continue_refused_preparation(
    client: &crate::runtime_client::RuntimeClient,
    original: &crate::runtime_client::RetainedCommand,
    link: &Path,
    expected_absence: &Value,
) -> Check<crate::runtime_ipc::RuntimeResponse> {
    let operation = ck(
        client
            .validate_original_staking_deposit_history_refusal(original)
            .or_else(|_| client.validate_original_staking_adopt_history_refusal(original)),
        "S06_ORIGINAL_PREPARATION_HISTORY_REFUSAL",
    )?;
    let continuation_schema = match &operation {
        Staking::Deposit { .. } => "cec-dpos-s06-deposit-history-continuation-v1",
        Staking::Adopt { .. } => "cec-dpos-s06-adopt-history-continuation-v1",
        _ => return Err("S06_ORIGINAL_PREPARATION_KIND".into()),
    };
    let expected_child = TypedRuntimeCommand::Staking { operation };
    let observed = ck(client.query_original(original), "S06_DEPOSIT_LOOKUP")?;
    if matches!(observed.status, ResponseStatus::Observed)
        && observed
            .staking
            .as_ref()
            .is_some_and(|row| row["retained"] == true && row["plan"].is_string())
    {
        return Ok(observed);
    }
    need(
        matches!(observed.status, ResponseStatus::Observed)
            && observed.error_code.is_none()
            && observed.staking.as_ref() == Some(expected_absence),
        "S06_DEPOSIT_AUDITED_ABSENCE_REQUIRED",
    )?;
    let receipt = ck(client.receipt_file(original), "S06_ORIGINAL_RECEIPT_PATH")?;
    let receipt_hash = hex::encode(Sha256::digest(read(&receipt, 1024 * 1024)?));
    let child = if link.exists() {
        let saved: Value = ck(
            serde_json::from_slice(&read(link, 16384)?),
            "S06_DEPOSIT_CONTINUATION_LINK",
        )?;
        need(
            saved["schema"] == continuation_schema
                && saved["original_request_sha256"] == original.request_sha256_hex()
                && saved["original_receipt_sha256"] == receipt_hash,
            "S06_DEPOSIT_CONTINUATION_ORIGINAL_CHANGED",
        )?;
        let child = ck(
            client.load(
                saved["child_local_request_id"]
                    .as_str()
                    .ok_or("S06_CHILD_ID")?,
            ),
            "S06_DEPOSIT_CONTINUATION_CHILD",
        )?;
        need(
            Some(child.request_sha256_hex()) == saved["child_request_sha256"].as_str(),
            "S06_DEPOSIT_CONTINUATION_CHILD_CHANGED",
        )?;
        child
    } else {
        let child = ck(
            client.retain(expected_child.clone()),
            "S06_DEPOSIT_CONTINUATION_RETAIN",
        )?;
        save(
            link,
            &json!({
                "schema":continuation_schema,
                "original_request_sha256":original.request_sha256_hex(),
                "original_receipt_sha256":receipt_hash,
                "child_local_request_id":child.local_request_id(),
                "child_request_sha256":child.request_sha256_hex(),
            }),
        )?;
        child
    };
    let child_record: Value = ck(
        serde_json::from_slice(&read(
            &ck(client.request_file(&child), "S06_CHILD_REQUEST_PATH")?,
            1024 * 1024,
        )?),
        "S06_CHILD_REQUEST_RECORD",
    )?;
    need(
        child_record["request"]["command"]
            == ck(serde_json::to_value(expected_child), "S06_CHILD_COMMAND")?,
        "S06_DEPOSIT_CHILD_EXACT_ORIGINAL_TERMS",
    )?;
    // deliver_once itself creates its durable attempted marker before IPC. A
    // missing reply cannot authorize a second child or another preparation.
    let receipt = ck(client.receipt_file(&child), "S06_CHILD_RECEIPT_PATH")?;
    let response = match std::fs::symlink_metadata(receipt) {
        Ok(_) => ck(client.query_original(&child), "S06_DEPOSIT_CHILD_QUERY"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            ck(client.deliver_once(&child), "S06_DEPOSIT_CHILD_ONCE")
        }
        Err(_) => Err("S06_DEPOSIT_CHILD_RECEIPT_UNAVAILABLE".into()),
    }?;
    need(
        !matches!(response.status, ResponseStatus::Observed)
            || response
                .staking
                .as_ref()
                .is_some_and(|row| row["plan"].is_string()),
        "S06_DEPOSIT_CHILD_UNRESOLVED_QUERY_ONLY",
    )?;
    Ok(response)
}

#[test]
fn refused_deposit_continuation_reuses_plan_and_never_redispatches_unknown_child() {
    use crate::runtime_client::RuntimeClient;
    use crate::runtime_ipc::{ResponseCode, RuntimeResponse, UnixServer};
    use std::os::unix::fs::DirBuilderExt;

    for (adopt, already_reserved) in [(false, true), (false, false), (true, true), (true, false)] {
        let directory = std::env::temp_dir().join(format!(
            "cec-s06-child-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let state = directory.join("client");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&state)
            .unwrap();
        let socket = directory.join("ipc");
        let client = RuntimeClient::open(&socket, &state).unwrap();
        let operation = if adopt {
            Staking::Adopt {
                fee: 1,
                entitlement: "51".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            }
        } else {
            Staking::Deposit {
                fee: 1,
                pool: "11".repeat(32),
                role: crate::dpos_owner::DepositRole::Delegation,
                principal_atoms: 20,
                source: "41".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            }
        };
        let original = client
            .retain(TypedRuntimeCommand::Staking {
                operation: operation.clone(),
            })
            .unwrap();
        assert!(matches!(
            client.deliver_once(&original).unwrap().status,
            ResponseStatus::Unknown
        ));
        let receipt_path = client.receipt_file(&original).unwrap();
        let mut receipt: Value =
            serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
        receipt["phase"] = json!("reply_observed");
        receipt["response"] =
            serde_json::to_value(RuntimeResponse::refused(ResponseCode::HistoryNotReady)).unwrap();
        std::fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
        let original_receipt = std::fs::read(&receipt_path).unwrap();
        let original_request = std::fs::read(client.request_file(&original).unwrap()).unwrap();
        let absent = json!({"schema":if adopt {"cec-dpos-retained-adopt-v1"} else {"cec-dpos-retained-deposit-v1"},"audited":true,"retained":false});
        let plan = json!({"retained":true,"plan":"aa".repeat(32)});
        let responses = if already_reserved {
            vec![Some(plan)]
        } else {
            vec![
                Some(absent.clone()),
                None,
                Some(absent.clone()),
                Some(absent.clone()),
            ]
        };
        let (channels, inbox) = crate::runtime_ipc::bounded_actor_channels();
        let server = UnixServer::bind(&socket, channels).unwrap();
        let actor = std::thread::spawn(move || {
            for (index, staking) in responses.into_iter().enumerate() {
                let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(
                    matches!(
                        &message.command,
                        TypedRuntimeCommand::Staking {
                            operation: Staking::Deposit { .. } | Staking::Adopt { .. }
                        }
                    ) == (!already_reserved && index == 1)
                );
                if !already_reserved && index == 1 {
                    assert_eq!(
                        serde_json::to_value(&message.command).unwrap(),
                        serde_json::to_value(TypedRuntimeCommand::Staking {
                            operation: operation.clone()
                        })
                        .unwrap()
                    );
                } else {
                    assert!(matches!(
                        &message.command,
                        TypedRuntimeCommand::Staking {
                            operation: Staking::LookupDeposit { .. } | Staking::LookupAdopt { .. }
                        }
                    ));
                }
                let mut response = RuntimeResponse::new(if staking.is_some() {
                    ResponseStatus::Observed
                } else {
                    ResponseStatus::Unknown
                });
                response.staking = staking;
                message.reply.send(response).unwrap();
            }
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        let link = directory.join("one-child.json");
        let response = continue_refused_preparation(&client, &original, &link, &absent).unwrap();
        if already_reserved {
            assert_eq!(response.staking.unwrap()["plan"], "aa".repeat(32));
            assert!(!link.exists());
        } else {
            assert!(matches!(response.status, ResponseStatus::Unknown));
            let child_before = std::fs::read(&link).unwrap();
            drop(client);
            let reopened = RuntimeClient::open(&socket, &state).unwrap();
            let original = reopened.load(original.local_request_id()).unwrap();
            assert!(continue_refused_preparation(&reopened, &original, &link, &absent).is_err());
            assert_eq!(std::fs::read(&link).unwrap(), child_before);
        }
        actor.join().unwrap();
        drop(server);
        assert_eq!(std::fs::read(&receipt_path).unwrap(), original_receipt);
        assert_eq!(
            std::fs::read(state.join(format!("{}.request.json", original.local_request_id())))
                .unwrap(),
            original_request
        );
        assert_eq!(
            std::fs::read_dir(&state)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|row| row.file_name().to_string_lossy().ends_with(".request.json"))
                .count(),
            if already_reserved { 1 } else { 2 }
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
}

impl Run {
    fn s06_session_input(&self) -> Check<(OwnerSession, Value)> {
        let path =
            PathBuf::from(std::env::var_os("CEC_DPOS_S06_SESSION").ok_or("S06_SESSION_INPUT")?);
        let raw = read(&path, 16384)?;
        let session: OwnerSession = ck(serde_json::from_slice(&raw), "S06_SESSION_INPUT")?;
        need(
            session.schema == "cec-dpos-s06-owner-session-v1"
                && session.owner == 1
                && self.restored_bob_selected()
                && !session.label.is_empty()
                && session.label.len() <= 64
                && session
                    .label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && path
                    == self
                        .root
                        .join("requests")
                        .join(format!("{}-session.json", session.label)),
            "S06_SESSION_SCOPE",
        )?;
        need(
            read(&self.root.join("restored/bob/restore-complete"), 64)?
                == b"CEC-S26-RESTORED-REOPENED\n",
            "S06_SESSION_RESTORED_REOPENED",
        )?;
        hash(&session.prepare_request_sha256)?;
        let prepare = self
            .root
            .join("requests")
            .join(format!("{}-prepare.json", session.label));
        let prepare_raw = read(&prepare, 16384)?;
        need(
            hex::encode(Sha256::digest(&prepare_raw)) == session.prepare_request_sha256,
            "S06_SESSION_PREPARE_BYTES",
        )?;
        let request: Request = ck(serde_json::from_slice(&prepare_raw), "S06_SESSION_PREPARE")?;
        session_command_kind(&session, &request, None)?;
        need(
            request.schema == "cec-dpos-s06-command-v1",
            "S06_SESSION_PREPARE",
        )?;
        let executable = ck(std::env::current_exe(), "S06_SESSION_EXECUTABLE")?;
        let identity = json!({"schema":"cec-dpos-s06-owner-session-admission-v1", "root":self.root,
            "owner":session.owner,"label":session.label,"session_input_sha256":hex::encode(Sha256::digest(&raw)),
            "runtime_sha256":pin(&self.root.join("runtime.json"))?.sha256_hex,
            "native_manifest_sha256":pin(&self.native.join("manifest.json"))?.sha256_hex,
            "executable_sha256":pin(&executable)?.sha256_hex,
            "original_deadline_monotonic_ns":std::env::var("CEC_NAM_PHASE_DEADLINE_NS").map_err(|_| "S06_SESSION_PARENT")?,
            "network":hex::encode(self.genesis.ledger().context().network),
            "config":hex::encode(self.genesis.ledger().context().config),
            "genesis":hex::encode(self.genesis.ledger().genesis_hash())});
        Ok((session, identity))
    }

    fn s06_session_attach(&self) -> Check<(OwnerSession, Value)> {
        need(
            std::env::var_os("CEC_NAM_NATIVE_READY_FD").is_none()
                && std::env::var_os("CEC_NAM_NATIVE_READY_DEADLINE_NS").is_none(),
            "S06_SESSION_CLIENT_NO_READY_CHANNEL",
        )?;
        let (session, identity) = self.s06_session_input()?;
        let descriptor: Value = ck(
            serde_json::from_slice(&read(
                &self
                    .root
                    .join("results")
                    .join(format!("{}-session.json", session.label)),
                16384,
            )?),
            "S06_SESSION_ADMISSION",
        )?;
        need(
            descriptor["identity"] == identity
                && session_live(&descriptor, &self.root.join("owner-1.sock")),
            "S06_SESSION_ADMISSION",
        )?;
        need(
            !self
                .root
                .join("results")
                .join(format!("{}-session-finished.json", session.label))
                .exists(),
            "S06_SESSION_TERMINAL",
        )?;
        Ok((session, descriptor))
    }

    fn s06_owner_session(&self, target: u64) -> Check {
        let (session, identity) = self.s06_session_input()?;
        let ready_path = self
            .root
            .join("results")
            .join(format!("{}-session.json", session.label));
        let finished = self
            .root
            .join("results")
            .join(format!("{}-session-finished.json", session.label));
        need(
            !ready_path.exists() && !finished.exists(),
            "S06_SESSION_FRESH_OWNER_ONLY",
        )?;
        for (directory, requests) in [("requests", true), ("results", false)] {
            for entry in ck(
                std::fs::read_dir(self.root.join(directory)),
                "S06_SESSION_NAMESPACE",
            )? {
                let entry = ck(entry, "S06_SESSION_NAMESPACE")?;
                let name = entry.file_name();
                let name = name.to_str().ok_or("S06_SESSION_NAMESPACE")?;
                need(
                    session_fresh_name(&session.label, name, requests),
                    "S06_SESSION_FRESH_LABELS_ONLY",
                )?;
            }
        }
        let (end, ready) = s06_ready()?;
        let deadline = end.min(fees::phase_deadline()?);
        let actor_label = format!("s06-{}-session", session.label);
        need(
            !self
                .root
                .join(format!("{actor_label}-config.json"))
                .exists()
                && !self.root.join(format!("{actor_label}-actor.json")).exists(),
            "S06_SESSION_FRESH_OWNER_ONLY",
        )?;
        let result = self.actor_until(session.owner, target, false, &actor_label, Some(deadline), Some(ready), |_, actor| {
            let socket = self.root.join("owner-1.sock");
            let (dev, ino) = session_socket(&socket)?;
            save(&ready_path, &json!({"identity":identity,"owner_pid":std::process::id(),
                "owner_start":session_process_start(std::process::id())?,"socket_dev":dev,"socket_ino":ino,
                "actor_report":self.root.join(format!("{actor_label}-actor.json"))}))?;
            while !actor.is_finished() {
                need(Instant::now() < deadline, "S06_SESSION_PARENT")?;
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(())
        });
        // actor_until has stopped/joined the only wallet owner before export.
        let report_path = self.root.join(format!("{actor_label}-actor.json"));
        let report: Value = ck(
            serde_json::from_slice(&read(&report_path, 65536)?),
            "S06_SESSION_REPORT",
        )?;
        let healthy = result.is_ok() && report["terminal_error"].is_null();
        let proved = self
            .root
            .join("results")
            .join(format!("{}-prove.json", session.label));
        let exported = if healthy && proved.exists() {
            let prepared: Value = ck(
                serde_json::from_slice(&read(
                    &self
                        .root
                        .join("results")
                        .join(format!("{}-prepare.json", session.label)),
                    65536,
                )?),
                "S06_SESSION_PLAN",
            )?;
            let confirmed = self
                .root
                .join("results")
                .join(format!("{}-confirmed.json", session.label));
            if confirmed.exists() {
                self.s06_export_confirmed_public_candidate(
                    &session, &prepared, &proved, &confirmed, deadline,
                )?;
            } else {
                self.s06_export_candidate(
                    session.owner,
                    target,
                    &format!("{}-prove", session.label),
                    prepared["response"]["staking"]["plan"]
                        .as_str()
                        .ok_or("S06_SESSION_PLAN")?,
                    Some(deadline),
                )?;
            }
            true
        } else {
            false
        };
        save(
            &finished,
            &json!({"schema":"cec-dpos-s06-owner-session-finished-v1","label":session.label,
            "owner":session.owner,"actor_report":report_path,"healthy":healthy,"candidate_exported":exported,
            "operation_complete":healthy && exported && self.root.join("results").join(format!("{}-confirmed.json", session.label)).exists()}),
        )?;
        result?;
        need(healthy, "S06_SESSION_OWNER_FAILED")
    }

    fn s06_owner_session_stop(&self) -> Check {
        let (session, _) = self.s06_session_attach()?;
        let client = ck(
            RuntimeClient::open(
                &self.root.join("owner-1.sock"),
                &self.owner(1).join("owner/client"),
            ),
            "S06_SESSION_CLIENT",
        )?;
        let retained_path = self
            .root
            .join("requests")
            .join(format!("{}-session-stop.retained", session.label));
        need(
            !retained_path.exists(),
            "S06_SESSION_STOP_ALREADY_ATTEMPTED",
        )?;
        let stop = ck(client.stop(), "S06_SESSION_STOP_RETAIN")?;
        ck(
            setup::write_new(&retained_path, stop.local_request_id().as_bytes()),
            "S06_SESSION_STOP_RETAIN",
        )?;
        let response = ck(client.deliver_once(&stop), "S06_SESSION_STOP_ONCE")?;
        need(
            matches!(response.status, ResponseStatus::Stopped),
            "S06_SESSION_STOP_UNCERTAIN",
        )
    }

    fn s06_owner_session_confirmation(&self, target: u64) -> Check {
        let permit_path = self
            .root
            .join("results/restored-realize-move-confirmation-continuation.json");
        need(
            std::env::var_os("CEC_DPOS_S06_CONFIRMATION_CONTINUATION")
                .is_some_and(|path| PathBuf::from(path) == permit_path)
                && std::env::var_os("CEC_DPOS_S06_SESSION").is_none()
                && std::env::var_os("CEC_NAM_NATIVE_READY_FD").is_none()
                && std::env::var_os("CEC_NAM_NATIVE_READY_DEADLINE_NS").is_none()
                && self.restored_bob_selected()
                && read(&self.root.join("restored/bob/restore-complete"), 64)?
                    == b"CEC-S26-RESTORED-REOPENED\n",
            "S06_CONFIRMATION_CONTINUATION_SCOPE",
        )?;
        let raw = read(&permit_path, 16384)?;
        let permit: ConfirmationContinuation =
            ck(serde_json::from_slice(&raw), "S06_CONFIRMATION_PERMIT")?;
        let deadline_ns: u64 = ck(
            ck(
                std::env::var("CEC_NAM_PHASE_DEADLINE_NS"),
                "S06_CONFIRMATION_PARENT",
            )?
            .parse(),
            "S06_CONFIRMATION_PARENT",
        )?;
        let deadline = fees::phase_deadline()?;
        let records = CONFIRMATION_BINDINGS
            .iter()
            .map(|name| read(&self.root.join(name), 65536))
            .collect::<Check<Vec<_>>>()?;
        let original = confirmation_original(&permit, &self.root, deadline_ns, &records)?;
        let identity = &original.admission["identity"];
        need(
            identity["runtime_sha256"] == pin(&self.root.join("runtime.json"))?.sha256_hex
                && identity["native_manifest_sha256"]
                    == pin(&self.native.join("manifest.json"))?.sha256_hex
                && identity["network"] == hex::encode(self.genesis.ledger().context().network)
                && identity["config"] == hex::encode(self.genesis.ledger().context().config)
                && identity["genesis"] == hex::encode(self.genesis.ledger().genesis_hash()),
            "S06_CONFIRMATION_ORIGINAL_CONTEXT",
        )?;
        let pid = original.admission["owner_pid"]
            .as_u64()
            .ok_or("S06_CONFIRMATION_OLD_OWNER")? as u32;
        if ck(
            Path::new(&format!("/proc/{pid}/stat")).try_exists(),
            "S06_CONFIRMATION_OLD_OWNER",
        )? {
            need(
                original.admission["owner_start"] != session_process_start(pid)?,
                "S06_CONFIRMATION_OLD_OWNER_LIVE",
            )?;
        }
        let request = self.root.join(CONFIRMATION_BINDINGS[10]);
        need(
            std::env::var_os("CEC_DPOS_S06_REQUEST")
                .is_none_or(|selected| PathBuf::from(selected) == request),
            "S06_CONFIRMATION_ONLY_ORIGINAL_CONFIRM",
        )?;
        let confirmed_path = self
            .root
            .join("results/restored-realize-move-confirmed.json");
        let candidate_path = self
            .root
            .join("results/restored-realize-move-prove-candidate.json");
        let finished_path = self
            .root
            .join("results/restored-realize-move-confirmation-continuation-finished.json");
        let actor_report = format!("{CONFIRMATION_ACTOR}-actor.json");
        need(
            self.unused_label(CONFIRMATION_ACTOR)? == CONFIRMATION_ACTOR
                && !confirmed_path.exists()
                && !candidate_path.exists()
                && !finished_path.exists(),
            "S06_CONFIRMATION_FRESH_CONTINUATION_ONLY",
        )?;
        // Client DATA only. Bind the retained ID to the exact typed Confirm
        // before s06_command can reach its existing continuation branch.
        let socket = self.root.join("owner-1.sock");
        let clients = self.owner(1).join("owner/client");
        need(
            read(&clients.join("context.json"), 4096)?
                == ck(
                    RuntimeClient::encoded_query_context(&socket, &clients),
                    "S06_CONFIRMATION_CLIENT_CONTEXT",
                )?,
            "S06_CONFIRMATION_CLIENT_CONTEXT",
        )?;
        let client = ck(
            RuntimeClient::open(&socket, &clients),
            "S06_CONFIRMATION_CLIENT",
        )?;
        let local = ck(
            std::str::from_utf8(&records[11]),
            "S06_CONFIRMATION_ORIGINAL_RETAINED_ID",
        )?;
        let retained = ck(client.load(local), "S06_CONFIRMATION_ORIGINAL_RETAINED_ID")?;
        let exact = crate::runtime_ipc::RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::Staking {
                operation: Staking::Confirm {
                    plan: permit.plan.clone(),
                },
            },
        };
        need(
            retained.request_sha256_hex()
                == hex::encode(Sha256::digest(ck(
                    serde_json::to_vec(&exact),
                    "S06_CONFIRMATION_REQUEST",
                )?)),
            "S06_CONFIRMATION_ONLY_ORIGINAL_CONFIRM",
        )?;
        let sdk_paths = [
            ck(
                client.request_file(&retained),
                "S06_CONFIRMATION_ORIGINAL_REQUEST",
            )?,
            ck(
                client.receipt_file(&retained),
                "S06_CONFIRMATION_ORIGINAL_RECEIPT",
            )?,
        ];
        let sdk_bytes = sdk_paths
            .iter()
            .map(|path| read(path, 65536))
            .collect::<Check<Vec<_>>>()?;
        drop(client);
        let continuation_sha256 = hex::encode(Sha256::digest(&raw));
        need(Instant::now() < deadline, "S06_CONFIRMATION_PARENT")?;
        ck(
            setup::write_new(
                &self
                    .root
                    .join("results/restored-realize-move-confirmation-continuation-started.json"),
                &ck(
                    serde_json::to_vec(&json!({
                        "schema":"cec-dpos-s06-confirmation-continuation-started-v1",
                        "label":permit.label,"owner":permit.owner,"plan":permit.plan,
                        "transaction":permit.transaction,"continuation_sha256":continuation_sha256,
                        "actor_label":CONFIRMATION_ACTOR,"deadline_ns":deadline_ns
                    })),
                    "S06_CONFIRMATION_START",
                )?,
            ),
            "S06_CONFIRMATION_ALREADY_ATTEMPTED",
        )?;
        let _request = TestEnvironment::set("CEC_DPOS_S06_REQUEST", &request);
        let action = self.s06_command(target);
        // Preserve the failed session and original SDK receipt even if this
        // attempt is uncertain. Only the separate new witness can report success.
        need(
            read(&permit_path, 16384)? == raw,
            "S06_CONFIRMATION_PERMIT_CHANGED",
        )?;
        for (name, before) in CONFIRMATION_BINDINGS.iter().zip(&records) {
            need(
                read(&self.root.join(name), 65536)? == *before,
                "S06_CONFIRMATION_ORIGINAL_BYTES",
            )?;
        }
        for (path, before) in sdk_paths.iter().zip(&sdk_bytes) {
            need(
                read(path, 65536)? == *before,
                "S06_CONFIRMATION_ORIGINAL_RECEIPT",
            )?;
        }
        action?;
        need(Instant::now() < deadline, "S06_CONFIRMATION_PARENT")?;
        let report_raw = read(&self.root.join(&actor_report), 65536)?;
        let report: Value = ck(
            serde_json::from_slice(&report_raw),
            "S06_CONFIRMATION_REPORT",
        )?;
        confirmation_healthy_report(&report)?;
        let confirmed_raw = read(&confirmed_path, 65536)?;
        let confirmed: Value = ck(
            serde_json::from_slice(&confirmed_raw),
            "S06_CONFIRMATION_RESULT",
        )?;
        let expected = confirmed_candidate_lineage(
            &original.prepared,
            &ck(
                serde_json::from_slice(&records[7]),
                "S06_CONFIRMATION_PROOF",
            )?,
            &ck(
                serde_json::from_slice(&records[9]),
                "S06_CONFIRMATION_SUBMISSION",
            )?,
            &confirmed,
        )?;
        need(
            expected.transaction == hash(&permit.transaction)?
                && expected.candidate_sha256 == hash(&permit.candidate_sha256)?,
            "S06_CONFIRMATION_ORIGINAL_CANDIDATE",
        )?;
        self.s06_export_confirmed_public_candidate(
            &original.session,
            &original.prepared,
            &self.root.join(CONFIRMATION_BINDINGS[7]),
            &confirmed_path,
            deadline,
        )?;
        need(Instant::now() < deadline, "S06_CONFIRMATION_PARENT")?;
        save(
            &finished_path,
            &json!({
                "schema":"cec-dpos-s06-confirmation-continuation-finished-v1",
                "label":permit.label,"owner":permit.owner,"plan":permit.plan,
                "transaction":permit.transaction,"height":confirmed["response"]["staking"]["height"],
                "continuation_sha256":continuation_sha256,"actor_report":actor_report,
                "actor_report_sha256":hex::encode(Sha256::digest(&report_raw)),
                "confirmed_sha256":hex::encode(Sha256::digest(&confirmed_raw)),
                "candidate_export_sha256":pin(&candidate_path)?.sha256_hex,"operation_complete":true
            }),
        )
    }

    // Observation-only continuation after a healthy joined owner and full
    // private Confirm. It cannot start an actor or issue a financial command.
    fn s06_owner_session_export(&self) -> Check {
        let (session, mut identity) = self.s06_session_input()?;
        let result = |path: &Path| -> Check<Value> {
            ck(
                serde_json::from_slice(&read(path, 65536)?),
                "S06_EXPORT_RESULT",
            )
        };
        let admission_path = self
            .root
            .join("results")
            .join(format!("{}-session.json", session.label));
        let admission = result(&admission_path)?;
        let runtime = result(&self.root.join("runtime.json"))?;
        let original_executable = &admission["identity"]["executable_sha256"];
        need(
            original_executable == &identity["executable_sha256"]
                || original_executable == &runtime["roles"]["wallet_test"]["sha256_hex"],
            "S06_EXPORT_ORIGINAL_OWNER_EXECUTABLE",
        )?;
        identity["executable_sha256"] = original_executable.clone();
        need(
            admission["identity"] == identity,
            "S06_EXPORT_ORIGINAL_ADMISSION",
        )?;
        let pid = admission["owner_pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 1)
            .ok_or("S06_EXPORT_OWNER_IDENTITY")?;
        let start = admission["owner_start"]
            .as_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .ok_or("S06_EXPORT_OWNER_IDENTITY")?;
        if ck(
            Path::new(&format!("/proc/{pid}/stat")).try_exists(),
            "S06_EXPORT_OWNER_IDENTITY",
        )? {
            need(
                session_process_start(pid)? != start,
                "S06_EXPORT_OWNER_STILL_LIVE",
            )?;
        }
        let report_path = self
            .root
            .join(format!("s06-{}-session-actor.json", session.label));
        need(
            admission["actor_report"] == json!(report_path),
            "S06_EXPORT_ORIGINAL_REPORT",
        )?;
        let report = result(&report_path)?;
        need(
            report["schema"] == "cec-pndr-owner-runtime-v3"
                && report["outcome"] == "stopped"
                && ["terminal_error", "terminal_stage", "terminal_wallet_error"]
                    .iter()
                    .all(|k| report.get(*k) == Some(&Value::Null))
                && report["worker_failures"] == 0
                && self
                    .root
                    .join("requests")
                    .join(format!("{}-session-stop.retained", session.label))
                    .is_file(),
            "S06_EXPORT_HEALTHY_JOIN_REQUIRED",
        )?;
        let finished = self
            .root
            .join("results")
            .join(format!("{}-session-finished.json", session.label));
        need(!finished.exists(), "S06_EXPORT_COMPLETION_ALREADY_RETAINED")?;
        let prepared = result(
            &self
                .root
                .join("results")
                .join(format!("{}-prepare.json", session.label)),
        )?;
        self.s06_export_confirmed_public_candidate(
            &session,
            &prepared,
            &self
                .root
                .join("results")
                .join(format!("{}-prove.json", session.label)),
            &self
                .root
                .join("results")
                .join(format!("{}-confirmed.json", session.label)),
            fees::phase_deadline()?,
        )?;
        save(
            &finished,
            &json!({"schema":"cec-dpos-s06-owner-session-finished-v1",
            "label":session.label,"owner":session.owner,"actor_report":report_path,
            "healthy":true,"candidate_exported":true,"operation_complete":true,
            "export_reconciled":true,"original_admission_sha256":hex::encode(Sha256::digest(read(&admission_path,16384)?))}),
        )
    }

    fn s06_export_confirmed_public_candidate(
        &self,
        session: &OwnerSession,
        prepared: &Value,
        proved: &Path,
        confirmed: &Path,
        deadline: Instant,
    ) -> Check {
        let result = |path: &Path| -> Check<Value> {
            ck(
                serde_json::from_slice(&read(path, 65536)?),
                "S06_EXPORT_RESULT",
            )
        };
        let submitted = self
            .root
            .join("results")
            .join(format!("{}-submit.json", session.label));
        let expected = confirmed_candidate_lineage(
            prepared,
            &result(proved)?,
            &result(&submitted)?,
            &result(confirmed)?,
        )?;
        let artifact = self.s06_public_artifact(session.owner, expected.transaction, deadline)?;
        let export = confirmed_public_candidate(
            &artifact,
            &expected,
            self.genesis.ledger().descriptor().nam_context(),
        )?;
        // Full Confirm selected this branch. Missing or invalid public DATA
        // fails closed; it never initiates another private reopen or submission.
        let path = self
            .root
            .join("results")
            .join(format!("{}-prove-candidate.json", session.label));
        if path.exists() {
            need(
                result(&path)? == export,
                "S06_EXPORT_RETAINED_CANDIDATE_CHANGED",
            )
        } else {
            save(&path, &export)
        }
    }

    fn s06_public_artifact(
        &self,
        owner: usize,
        transaction: Id,
        deadline: Instant,
    ) -> Check<Value> {
        let address = ck(
            self.manifest["validators"][owner]["api_address"]
                .as_str()
                .ok_or("S06_EXPORT_PUBLIC_API")?
                .parse(),
            "S06_EXPORT_PUBLIC_API",
        )?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("S06_EXPORT_PARENT")?;
        let timeout = (remaining / 2).min(Duration::from_secs(3));
        need(!timeout.is_zero(), "S06_EXPORT_PARENT")?;
        let response = ck(
            cec_api::http::post_blocking_guarded_local_until(
                address,
                &cec_api::Request::GetArtifact {
                    tx_id_hex: hex::encode(transaction),
                    kind: cec_api::ArtifactKind::Payment,
                },
                128 * 1024,
                timeout,
                deadline,
                || Ok(()),
            ),
            "S06_EXPORT_PUBLIC_REQUEST",
        )?;
        ck(response.into_result(), "S06_EXPORT_PUBLIC_REPLY")
    }

    fn s06_export_candidate(
        &self,
        owner: usize,
        target: u64,
        label: &str,
        plan: &str,
        parent: Option<Instant>,
    ) -> Check {
        let mut owner = self.published_until(owner, &self.config(owner, target, false)?, parent)?;
        let row = ck(
            owner.wallet.store.dpos_candidate(&hash(plan)?),
            "S06_CANDIDATE_RETAINED",
        )?
        .ok_or("S06_CANDIDATE_RETAINED")?;
        let bytes = ck(
            cec_api::decode(&row.bytes, cec_nam::operation::MAX_CANDIDATE),
            "S06_CANDIDATE_BYTES",
        )?;
        save(
            &self
                .root
                .join("results")
                .join(format!("{label}-candidate.json")),
            &json!({"transaction":hex::encode(row.id),
            "candidate_b64":cec_api::encode(&bytes),"candidate_sha256":hex::encode(Sha256::digest(&bytes))}),
        )
    }

    fn s06_fee_advice_readonly(&self, target: u64) -> Check {
        let deadline = fees::phase_deadline()?;
        let _scope = cec_abci::pndr_transport::request_deadline_scope(deadline);
        need(
            self.s06_journey()
                && !self.root.join("operator-offline.json").exists()
                && !self.root.join("original-owner-offline.json").exists(),
            "S06_ADVICE_ORIGINAL_OWNER_SCOPE",
        )?;
        let mut owner = self.published(0, &self.config(0, target, false)?)?;
        let selected = owner.view.height();
        let estimate = ck(
            crate::fee_estimator::estimate_current(
                &mut owner.view,
                &self.genesis,
                &[],
                crate::fee_estimator::MAX_AGE_SECONDS,
                true,
                Some(deadline),
            ),
            "S06_READONLY_FEE_ADVICE",
        )?;
        save(
            &self
                .root
                .join("results")
                .join(format!("fee-advice-readonly-{target}.json")),
            &json!({"status":"PASS","selected_height":selected,"estimate":estimate,
                "scope":"read-only fee history, checkpoint corroboration and protected selection; no financial preparation, reservation, proof, submission, restore or FENCE"}),
        )
    }

    fn s06_command(&self, target: u64) -> Check {
        let path = PathBuf::from(std::env::var_os("CEC_DPOS_S06_REQUEST").ok_or("S06_REQUEST")?);
        let request: Request = ck(
            serde_json::from_slice(&read(&path, 16384)?),
            "S06_REQUEST_CODEC",
        )?;
        need(
            request.schema == "cec-dpos-s06-command-v1"
                && request.owner < 3
                && !request.label.is_empty()
                && request.label.len() <= 80
                && request
                    .label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && path
                    == self
                        .root
                        .join("requests")
                        .join(format!("{}.json", request.label)),
            "S06_REQUEST_SCOPE",
        )?;
        need(
            request.owner != 0 || !self.root.join("operator-offline.json").exists(),
            "S06_RETIRED_OPERATOR_WALLET_UNAVAILABLE",
        )?;
        let session = if std::env::var_os("CEC_DPOS_S06_SESSION").is_some() {
            let (session, descriptor) = self.s06_session_attach()?;
            let prepared_path = self
                .root
                .join("results")
                .join(format!("{}-prepare.json", session.label));
            let prepared: Option<Value> = if prepared_path.exists() {
                Some(ck(
                    serde_json::from_slice(&read(&prepared_path, 65536)?),
                    "S06_SESSION_PLAN",
                )?)
            } else {
                None
            };
            let plan = prepared
                .as_ref()
                .and_then(|row| row["response"]["staking"]["plan"].as_str());
            session_command_kind(&session, &request, plan)?;
            if matches!(
                &request.operation,
                Staking::Submit { .. } | Staking::Confirm { .. }
            ) {
                need(
                    self.root
                        .join("results")
                        .join(format!("{}-prove.json", session.label))
                        .exists(),
                    "S06_SESSION_PROOF_REQUIRED",
                )?;
            }
            if matches!(&request.operation, Staking::Confirm { .. }) {
                need(
                    self.root
                        .join("results")
                        .join(format!("{}-submit.json", session.label))
                        .exists(),
                    "S06_SESSION_SUBMISSION_REQUIRED",
                )?;
            }
            Some(descriptor)
        } else {
            None
        };
        if matches!(&request.operation, Staking::Deposit { .. }) {
            need(
                self.root.join("recovery-kit-check.json").is_file(),
                "S06_ORIGINAL_KIT_BEFORE_DEPOSIT",
            )?;
        }
        let output = self
            .root
            .join("results")
            .join(format!("{}.json", request.label));
        if output.exists() {
            return Ok(());
        }
        let retained_path = self
            .root
            .join("requests")
            .join(format!("{}.retained", request.label));
        let wait = match &request.operation {
            Staking::Prove { plan } => Some((plan.clone(), true)),
            Staking::Submit { plan } => Some((plan.clone(), false)),
            _ => None,
        };
        let phase_deadline = fees::phase_deadline()?;
        let (deadline, ready) =
            if session.is_none() && matches!(&request.operation, Staking::Submit { .. }) {
                let (end, ready) = s06_ready()?;
                (end.min(phase_deadline), Some(ready))
            } else {
                (phase_deadline, None)
            };
        let original_confirmation = matches!(&request.operation, Staking::Confirm { .. });
        let preparation_absence = if matches!(
            &request.operation,
            Staking::Deposit { .. } | Staking::Adopt { .. }
        ) {
            let descriptor = self.genesis.ledger().descriptor();
            let permit = descriptor
                .local_pndr_authorization()
                .ok_or("S06_ORIGINAL_PERMIT")?;
            let binding = ck(
                cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"]),
                "S06_ORIGINAL_BINDING",
            )?;
            let owner_root = self.root.join("w").join(NAMES[request.owner]);
            let owner = binding
                .owners
                .iter()
                .find(|owner| owner.owner_root == owner_root)
                .ok_or("S06_ORIGINAL_OWNER")?;
            let mut absent = json!({"audited":true,"retained":false,
                "owner":hex::encode(owner.owner_key),
                "binding":hex::encode(self.genesis.ledger().staking().ok_or("S06_STAKING")?.binding()),
                "profile":hex::encode(cec_nam::dpos::Artifacts::profile()),
                "nam_context":hex::encode(descriptor.nam_context().identity()),
                "policy":hex::encode(descriptor.nam_context().policy)});
            let fields = match &request.operation {
                Staking::Deposit {
                    fee,
                    pool,
                    role,
                    principal_atoms,
                    source,
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                } => json!({"schema":"cec-dpos-retained-deposit-v1","source":source,"pool":pool,
                        "role":role,"principal_atoms":principal_atoms,"fee":fee}),
                Staking::Adopt {
                    fee,
                    entitlement,
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                } => {
                    json!({"schema":"cec-dpos-retained-adopt-v1","entitlement":entitlement,"fee":fee})
                }
                _ => return Err("S06_PREPARATION_KIND".into()),
            };
            absent
                .as_object_mut()
                .ok_or("S06_PREPARATION_BINDING")?
                .extend(fields.as_object().ok_or("S06_PREPARATION_TERMS")?.clone());
            Some(absent)
        } else {
            None
        };
        let prepares_plan = request.operation.prepares_plan();
        let execute = |client: &RuntimeClient, owner_live: &dyn Fn() -> bool| -> Check {
            need(
                owner_live() && Instant::now() < deadline,
                "S06_RETAINED_COMMAND_PARENT",
            )?;
            let was_retained = retained_path.exists();
            let original = if was_retained {
                let local =
                    String::from_utf8(read(&retained_path, 32)?).map_err(|_| "S06_RETAINED_ID")?;
                Some(ck(client.load(&local), "S06_RETAINED")?)
            } else {
                None
            };
            let history_refused = original.as_ref().is_some_and(|retained| {
                client
                    .validate_original_staking_deposit_history_refusal(retained)
                    .or_else(|_| client.validate_original_staking_adopt_history_refusal(retained))
                    .is_ok_and(|operation| {
                        serde_json::to_value(operation).ok()
                            == serde_json::to_value(&request.operation).ok()
                    })
            });
            let needs_sync = match &request.operation {
                Staking::Confirm { .. } => true,
                Staking::Status
                | Staking::LookupDeposit { .. }
                | Staking::LookupAdopt { .. }
                | Staking::LookupConfirmation { .. }
                | Staking::Prove { .. }
                | Staking::Check { .. }
                | Staking::Submit { .. }
                | Staking::Sync { .. } => false,
                _ => !was_retained || history_refused,
            };
            // Fresh preparation and Confirm consume newer native state.
            // Retained queries/proofs/candidates use their selected verified
            // view; their existing protection and node-admission checks remain.
            // Explicit Sync owns its requested target without another Sync.
            if needs_sync {
                let mut observed = ck(client.status(), "S06_OWNER_VIEW")?;
                while matches!(observed.status, ResponseStatus::Unknown) {
                    need(
                        owner_live() && Instant::now() < deadline,
                        "S06_HISTORY_PARENT",
                    )?;
                    observed = ck(client.status(), "S06_OWNER_VIEW")?;
                }
                need(
                    Instant::now() < deadline
                        && matches!(observed.status, ResponseStatus::Observed),
                    "S06_OWNER_VIEW_REQUIRED",
                )?;
                let verified = observed
                    .payload
                    .as_ref()
                    .ok_or("S06_OWNER_VIEW_REQUIRED")?
                    .verified_height;
                if verified < target {
                    let sync = ck(
                        client.retain(TypedRuntimeCommand::Staking {
                            operation: Staking::Sync { height: target },
                        }),
                        "S06_SYNC_RETAIN",
                    )?;
                    let mut synced = ck(client.deliver_once(&sync), "S06_SYNC_ONCE")?;
                    while matches!(synced.status, ResponseStatus::Unknown) {
                        need(
                            owner_live() && Instant::now() < deadline,
                            "S06_HISTORY_PARENT",
                        )?;
                        // Observe this one synchronization; never queue another
                        // Sync or financial request because a reply was lost.
                        synced = ck(client.query_original(&sync), "S06_SYNC_QUERY_ORIGINAL")?;
                    }
                    need(
                        Instant::now() < deadline
                            && matches!(synced.status, ResponseStatus::Observed)
                            && synced
                                .staking
                                .as_ref()
                                .and_then(|s| s["height"].as_u64())
                                .is_some_and(|height| height >= target),
                        "S06_AUTHENTICATED_OWNER_HISTORY_REQUIRED",
                    )?;
                }
            }
            let retained = if let Some(original) = original {
                original
            } else {
                let retained = ck(
                    client.retain(TypedRuntimeCommand::Staking {
                        operation: request.operation,
                    }),
                    "S06_RETAIN",
                )?;
                ck(
                    setup::write_new(&retained_path, retained.local_request_id().as_bytes()),
                    "S06_RETAIN_ID",
                )?;
                retained
            };
            let mut queried_original = was_retained && !history_refused && !original_confirmation;
            let mut response = if history_refused {
                continue_refused_preparation(
                    client,
                    &retained,
                    &self
                        .root
                        .join("requests")
                        .join(format!("{}.history-continuation.json", request.label)),
                    preparation_absence
                        .as_ref()
                        .ok_or("S06_PREPARATION_TERMS_REQUIRED")?,
                )?
            } else if was_retained && original_confirmation {
                ck(
                    client.continue_original_staking_confirmation(&retained, || {
                        owner_live() && Instant::now() < deadline
                    }),
                    "S06_CONTINUE_ORIGINAL_CONFIRMATION",
                )?
            } else if was_retained {
                ck(client.query_original(&retained), "S06_QUERY_ORIGINAL")?
            } else {
                ck(client.deliver_once(&retained), "S06_DELIVER_ONCE")?
            };
            while matches!(response.status, ResponseStatus::Unknown) {
                need(
                    owner_live() && Instant::now() < deadline,
                    "S06_RETAINED_COMMAND_PARENT",
                )?;
                // Queries stay read-only. Only the named original Confirm
                // continuation can finish idempotent private effects here;
                // a lost prepare never authorizes another randomized plan.
                response = if original_confirmation {
                    ck(
                        client.continue_original_staking_confirmation(&retained, || {
                            owner_live() && Instant::now() < deadline
                        }),
                        "S06_CONTINUE_ORIGINAL_CONFIRMATION",
                    )?
                } else {
                    queried_original = true;
                    ck(client.query_original(&retained), "S06_QUERY_ORIGINAL")?
                };
            }
            need(Instant::now() < deadline, "S06_RETAINED_COMMAND_PARENT")?;
            need(
                !matches!(
                    response.status,
                    ResponseStatus::Refused | ResponseStatus::Deferred
                ) || staking_query_busy(&response, queried_original, wait.is_some()),
                "S06_COMMAND_UNCERTAIN_QUERY_RETAINED",
            )?;
            need(
                !prepares_plan
                    || response
                        .staking
                        .as_ref()
                        .is_some_and(|row| row["plan"].is_string()),
                "S06_PREPARATION_UNRESOLVED_QUERY_ONLY",
            )?;
            if let Some((plan, proving)) = &wait {
                loop {
                    need(
                        owner_live() && Instant::now() < deadline,
                        "S06_RETAINED_JOB_PARENT",
                    )?;
                    // Keep the original financial request, but do not create
                    // another durable action/receipt for each read-only poll.
                    let status = match client.staking_status() {
                        Ok(status) => status,
                        Err(ClientError::UnknownQueryOriginal) => {
                            std::thread::sleep(
                                Duration::from_secs(1)
                                    .min(deadline.saturating_duration_since(Instant::now())),
                            );
                            continue;
                        }
                        Err(_) => return Err("S06_JOB_STATUS".into()),
                    };
                    need(
                        owner_live() && Instant::now() < deadline,
                        "S06_RETAINED_JOB_PARENT",
                    )?;
                    let row = if matches!(status.status, ResponseStatus::Observed) {
                        status
                            .staking
                            .as_ref()
                            .and_then(|s| s["plans"].as_array())
                            .and_then(|rows| {
                                rows.iter()
                                    .find(|r| r["plan"].as_str() == Some(plan.as_str()))
                            })
                    } else {
                        None
                    };
                    let ready = match row {
                        Some(row) if *proving => row["tx"].is_string(),
                        Some(row) => match submission_ready(row, plan) {
                            Ok(ready) => ready,
                            Err(error) => {
                                let stamp = ck(
                                    std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH),
                                    "S06_CAPTURE_CLOCK",
                                )?
                                .as_nanos();
                                save(
                                    &self
                                        .root
                                        .join("results")
                                        .join(format!("{}-deferred-{stamp}.json", request.label,)),
                                    &json!({"response":response,"status":status.staking}),
                                )?;
                                return Err(error);
                            }
                        },
                        None => false,
                    };
                    if ready {
                        save(
                            &output,
                            &staking_job_record(&response, &status, queried_original)?,
                        )?;
                        return Ok(());
                    }
                    std::thread::sleep(
                        Duration::from_secs(1)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
            }
            save(&output, &json!({"response":response}))
        };
        if let Some(descriptor) = &session {
            let client = ck(
                RuntimeClient::open(
                    &self.root.join(format!("owner-{}.sock", request.owner)),
                    &self.owner(request.owner).join("owner/client"),
                ),
                "S06_SESSION_CLIENT",
            )?;
            execute(&client, &|| {
                session_live(descriptor, &self.root.join("owner-1.sock"))
            })?;
        } else {
            self.actor_until(
                request.owner,
                target,
                false,
                &self.unused_label(&format!("s06-{}", request.label))?,
                Some(deadline),
                ready,
                |client, actor| execute(client, &|| !actor.is_finished()),
            )?;
        }
        if session.is_none() {
            if let Some((plan, true)) = wait {
                self.s06_export_candidate(
                    request.owner,
                    target,
                    &request.label,
                    &plan,
                    Some(deadline),
                )?;
            }
        }
        Ok(())
    }
    fn s06_export_completed_transfer(
        &self,
        label: &str,
        sender: usize,
        legs: &[api::PaymentLeg],
        fee: u64,
        required: Option<&str>,
        deadline: Instant,
    ) -> Check {
        let approval = self
            .root
            .join("requests")
            .join(format!("{label}-approval.json"));
        let saved: Value = ck(
            serde_json::from_slice(&read(&approval, 16384)?),
            "S06_TRANSFER_APPROVAL",
        )?;
        need(
            saved.as_object().is_some_and(|v| v.len() == 3),
            "S06_TRANSFER_APPROVAL",
        )?;
        let clients = self
            .owner(sender)
            .join(if self.restored_bob_selected() && sender == 1 {
                "owner/client"
            } else {
                "client"
            });
        // Open only the existing client DATA, without creating context or
        // starting a wallet actor. The validator performs no IPC or delivery.
        let socket = self.root.join(format!("owner-{sender}.sock"));
        need(
            read(&clients.join("context.json"), 4096)?
                == ck(
                    RuntimeClient::encoded_query_context(&socket, &clients),
                    "S06_EXPORT_CLIENT_CONTEXT",
                )?,
            "S06_EXPORT_CLIENT_CONTEXT",
        )?;
        let client = ck(RuntimeClient::open(&socket, &clients), "S06_EXPORT_CLIENT")?;
        let retained = ck(
            client.load(
                saved["local_request_id"]
                    .as_str()
                    .ok_or("S06_TRANSFER_RETAINED")?,
            ),
            "S06_TRANSFER_LOAD",
        )?;
        need(
            retained.command_id() == saved["command"].as_str()
                && Some(retained.request_sha256_hex()) == saved["request_sha256"].as_str(),
            "S06_TRANSFER_EXACT_RETAINED_APPROVAL",
        )?;
        let Command::Confirm { command_id, quote } = ck(
            client.validate_original_contact_attempt(&retained),
            "S06_EXPORT_ORIGINAL_ATTEMPT",
        )?
        else {
            return Err("S06_EXPORT_ORIGINAL_CONFIRM".into());
        };
        need(
            Some(command_id.as_str()) == retained.command_id()
                && quote.payments() == legs
                && quote.fee == fee,
            "S06_TRANSFER_RETAINED_TERMS",
        )?;
        let result: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("results").join(format!("{label}.json")),
                16384,
            )?),
            "S06_EXPORT_TRANSFER_RESULT",
        )?;
        need(
            result.as_object().is_some_and(|v| v.len() == 4)
                && result["approval"] == json!(approval)
                && result["amount"] == legs[0].amount
                && result["fee"] == fee,
            "S06_EXPORT_TRANSFER_RESULT",
        )?;
        let transaction = hash(
            result["transaction"]
                .as_str()
                .ok_or("S06_EXPORT_TRANSFER_RESULT")?,
        )?;
        let artifact = self.s06_public_artifact(sender, transaction, deadline)?;
        let export = completed_transfer_inputs(
            &artifact,
            transaction,
            fee,
            required,
            self.genesis.ledger().descriptor().nam_context(),
        )?;
        let prepared = self
            .root
            .join("results")
            .join(format!("{label}-prepared.json"));
        if prepared.exists() {
            let expected: Value = ck(
                serde_json::from_slice(&read(&prepared, 1024 * 1024)?),
                "S06_PREPARED_CANDIDATE",
            )?;
            let raw = ck(
                cec_api::decode(
                    artifact["artifact_b64"]
                        .as_str()
                        .ok_or("S06_EXPORT_PUBLIC_ARTIFACT")?,
                    cec_nam::operation::MAX_CANDIDATE,
                ),
                "S06_EXPORT_PUBLIC_ENCODING",
            )?;
            need(
                expected["schema"] == "cec-dpos-s06-prepared-ordinary-v1"
                    && expected["dispatch"] == "WITHHELD_BEFORE_TCP"
                    && expected["transaction"] == result["transaction"]
                    && expected["command"] == saved["command"]
                    && expected["request_sha256"] == saved["request_sha256"]
                    && expected["amount"] == result["amount"]
                    && expected["fee"] == fee
                    && expected["original_approval"] == json!(approval)
                    && expected["candidate_sha256"] == hex::encode(Sha256::digest(&raw))
                    && expected["candidate_b64"] == artifact["artifact_b64"],
                "S06_TRANSFER_EXACT_PREPARED_CANDIDATE",
            )?;
        }
        save(
            &self
                .root
                .join("results")
                .join(format!("{label}-inputs.json")),
            &export,
        )
    }

    fn s06_transfer(&self, target: u64, phase: TransferPhase) -> Check {
        let prepare_only = phase == TransferPhase::Prepare;
        let path = PathBuf::from(std::env::var_os("CEC_DPOS_S06_REQUEST").ok_or("S06_REQUEST")?);
        let input: Value = ck(
            serde_json::from_slice(&read(&path, 16384)?),
            "S06_TRANSFER_CODEC",
        )?;
        let label = input["label"].as_str().ok_or("S06_TRANSFER_LABEL")?;
        let sender = input["owner"].as_u64().ok_or("S06_TRANSFER_OWNER")? as usize;
        let recipient = input["recipient"]
            .as_u64()
            .ok_or("S06_TRANSFER_RECIPIENT")? as usize;
        need(
            input.as_object().is_some_and(|v| v.len() == 7)
                && input["schema"] == "cec-dpos-s06-transfer-v1"
                && (input["required_input"].is_null()
                    || input["required_input"]
                        .as_str()
                        .is_some_and(|s| hash(s).is_ok()))
                && sender < 3
                && recipient < 3
                && sender != recipient
                && label.len() <= 80
                && !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && path == self.root.join("requests").join(format!("{label}.json")),
            "S06_TRANSFER_SCOPE",
        )?;
        need(
            (sender != 0 || !self.root.join("operator-offline.json").exists())
                && (sender != 1 || !self.root.join("q-financial-offline.json").exists()),
            "S06_RETIRED_OPERATOR_WALLET_UNAVAILABLE",
        )?;
        let fee = input["fee"].as_u64().ok_or("S06_TRANSFER_FEE")?;
        let amount = input["amount"]
            .as_u64()
            .filter(|a| *a > 0)
            .ok_or("S06_TRANSFER_AMOUNT")?;
        if cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS
            .iter()
            .any(|root| self.root == Path::new(root))
        {
            let expected = match label {
                "incoming1" => (0, 1, 5, true),
                "incoming2" => (0, 1, 7, true),
                "later-spend" => (1, 0, 35, false),
                _ => return Err("W03_S05_THREE_PAYMENT_SCOPE".into()),
            };
            need(
                (
                    sender,
                    recipient,
                    amount,
                    input.get("additional_asset_hex").is_some(),
                ) == expected
                    && fee == 1
                    && input["required_input"].is_null()
                    && !prepare_only,
                "W03_S05_EXACT_PAYMENT_TERMS",
            )?;
        }
        let output = self.root.join("results").join(format!("{label}.json"));
        let approval = self
            .root
            .join("requests")
            .join(format!("{label}-approval.json"));
        let legs = vec![api::PaymentLeg {
            root_hex: self.card(recipient, false)?.0,
            asset_hex: hex::encode(cec_nam::note::NATIVE),
            amount,
        }];
        // S03 selects one ordinary multi-asset payment through the same real
        // quote/outbox/protection/submission path; existing S06 requests retain
        // their single native leg and closed schema.
        let legs = if let Some(extra) = input.get("additional_asset_hex") {
            need(
                cec_core::pndr_dpos_s06_binding::VIEW_ROOTS
                    .iter()
                    .chain(cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS.iter())
                    .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS.iter())
                    .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS.iter())
                    .any(|root| self.root == Path::new(root)),
                "VIEW_MULTI_ASSET_SCOPE",
            )?;
            let asset = extra.as_str().ok_or("VIEW_MULTI_ASSET_ID")?;
            need(hash(asset)? == [1; 32], "VIEW_ADMITTED_ASSET")?;
            let mut legs = legs;
            legs.push(api::PaymentLeg {
                root_hex: self.card(recipient, false)?.0,
                asset_hex: asset.to_owned(),
                amount,
            });
            legs
        } else {
            legs
        };
        let phase_deadline = fees::phase_deadline()?;
        if phase == TransferPhase::ExportCompleted
            || (phase == TransferPhase::Complete && output.exists())
        {
            // A retained checkpoint observation is never a reason to reenter
            // Prepare/Continue. Missing or invalid export DATA fails closed.
            return self.s06_export_completed_transfer(
                label,
                sender,
                &legs,
                fee,
                input["required_input"].as_str(),
                phase_deadline,
            );
        }
        if phase == TransferPhase::ObserveOriginal {
            // A separate observation never enters the expired financial gate
            // or any Prepare/Continue/Confirm command path. Ordinary published
            // reopening may reconcile a retained publication; its authority,
            // recovery guards and original locks remain unchanged.
            let saved: Value = ck(
                serde_json::from_slice(&read(&approval, 16384)?),
                "S06_TRANSFER_APPROVAL",
            )?;
            let actor_label = self.unused_label(&format!("s06-{label}-original-query"))?;
            let began = Instant::now();
            eprintln!("S06_ORIGINAL_QUERY stage=OWNER_OPEN begin");
            let deny_write: NativeReadyHook = Arc::new(|| Err(cec_api::Code::RecoveryGuarded));
            let observation = self.actor_until(sender, target, true, &actor_label,
                Some(phase_deadline), Some(deny_write), |client, actor| {
                    let open_ms = began.elapsed().as_millis();
                    eprintln!("S06_ORIGINAL_QUERY stage=OWNER_OPEN done elapsed_ms={open_ms}");
                    let retained = ck(client.load(saved["local_request_id"].as_str().ok_or("S06_TRANSFER_RETAINED")?), "S06_TRANSFER_LOAD")?;
                    need(retained.command_id() == saved["command"].as_str()
                        && Some(retained.request_sha256_hex()) == saved["request_sha256"].as_str(),
                        "S06_TRANSFER_EXACT_RETAINED_APPROVAL")?;
                    let query_started = Instant::now();
                    eprintln!("S06_ORIGINAL_QUERY stage=QUERY begin");
                    let queried = query_original_transfer(client, &retained, &legs, fee,
                        phase_deadline, || !actor.is_finished());
                    eprintln!("S06_ORIGINAL_QUERY stage=QUERY end elapsed_ms={} observed={}",
                        query_started.elapsed().as_millis(), queried.is_ok());
                    let operation = queried?;
                    Ok(json!({"schema":"cec-dpos-s06-original-query-v1", "label":label,
                        "request_sha256":saved["request_sha256"], "operation":operation,
                        "owner_open_ms":open_ms, "query_ms":query_started.elapsed().as_millis(),
                        "scope":"Ordinary published reopen and original query only; opening may reconcile an existing publication. No new financial command, native inclusion, paired intake or whole-journey claim"}))
                })?;
            let report: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("{actor_label}-actor.json")),
                    16384,
                )?),
                "S06_QUERY_ACTOR_REPORT",
            )?;
            need(
                report["schema"] == "cec-pndr-owner-runtime-v3"
                    && report["outcome"] == "stopped"
                    && report["proof_jobs_started"] == 0
                    && report["network_jobs_started"] == 0
                    && report["worker_failures"] == 0
                    && report["terminal_error"].is_null(),
                "S06_QUERY_NO_FINANCIAL_JOBS",
            )?;
            return save(
                &self
                    .root
                    .join("results")
                    .join(format!("{actor_label}.json")),
                &observation,
            );
        }
        let prepared = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (deadline, ready): (_, NativeReadyHook) = if prepare_only {
            need(
                !approval.exists() && !output.exists(),
                "S06_PREPARE_FRESH_APPROVAL_REQUIRED",
            )?;
            let prepared = prepared.clone();
            (
                phase_deadline,
                Arc::new(move || {
                    // Normal proof, protection and initial authorization have completed.
                    // Refuse here, before the first TCP connection. Durable intent,
                    // candidate and conservative exposure remain for exact continuation.
                    prepared.store(true, std::sync::atomic::Ordering::Release);
                    Err(cec_api::Code::Unavailable)
                }),
            )
        } else {
            let (end, ready) = s06_ready()?;
            (end.min(phase_deadline), ready)
        };
        let prepared_path = self
            .root
            .join("results")
            .join(format!("{label}-prepared.json"));
        let expected_candidate: Option<Value> = if !prepare_only && prepared_path.exists() {
            Some(ck(
                serde_json::from_slice(&read(&prepared_path, 1024 * 1024)?),
                "S06_PREPARED_CANDIDATE",
            )?)
        } else {
            None
        };
        if let Some(expected) = &expected_candidate {
            let saved: Value = ck(
                serde_json::from_slice(&read(&approval, 16384)?),
                "S06_TRANSFER_APPROVAL",
            )?;
            let command: [u8; 16] = ck(
                hex::decode(saved["command"].as_str().ok_or("S06_TRANSFER_ID")?),
                "S06_TRANSFER_ID",
            )?
            .try_into()
            .map_err(|_| "S06_TRANSFER_ID")?;
            let mut owner =
                self.published_until(sender, &self.config(sender, target, true)?, Some(deadline))?;
            let operation = ck(
                owner.wallet.store.pndr_workflow_operation(&command),
                "S06_TRANSFER_OPERATION",
            )?
            .ok_or("S06_TRANSFER_OPERATION")?;
            let outbox = ck(
                owner.wallet.store.pndr_outbox(&operation.native_command),
                "S06_TRANSFER_OUTBOX",
            )?
            .ok_or("S06_TRANSFER_OUTBOX")?;
            need(
                expected["schema"] == "cec-dpos-s06-prepared-ordinary-v1"
                    && expected["dispatch"] == "WITHHELD_BEFORE_TCP"
                    && expected["amount"] == amount
                    && expected["fee"] == fee
                    && expected["command"] == saved["command"]
                    && expected["request_sha256"] == saved["request_sha256"]
                    && expected["transaction"] == hex::encode(outbox.tx)
                    && expected["candidate_sha256"] == hex::encode(Sha256::digest(&outbox.bytes))
                    && expected["candidate_b64"] == cec_api::encode(&outbox.bytes)
                    && operation.delivery().payments() == legs
                    && operation.delivery().fee == fee,
                "S06_TRANSFER_EXACT_PREPARED_CANDIDATE",
            )?;
        }
        self.actor_until(sender, target, true, &self.unused_label(&format!("s06-{label}"))?, Some(deadline), Some(ready), |client, actor| {
            let (command_id, retained) = if approval.exists() {
                let saved: Value = ck(serde_json::from_slice(&read(&approval, 16384)?), "S06_TRANSFER_APPROVAL")?;
                let retained = ck(client.load(saved["local_request_id"].as_str().ok_or("S06_TRANSFER_RETAINED")?), "S06_TRANSFER_LOAD")?;
                let command_id = saved["command"].as_str().ok_or("S06_TRANSFER_ID")?.to_owned();
                need(retained.command_id() == Some(command_id.as_str())
                    && Some(retained.request_sha256_hex()) == saved["request_sha256"].as_str(), "S06_TRANSFER_EXACT_RETAINED_APPROVAL")?;
                (command_id, retained)
            } else {
                let command = Command::Quote { legs:legs.clone(),fee,memo:"S06 exact native owner value".into(),request_id:None };
                let quote_started = Instant::now();
                let mut observations = 0u32;
                let response = loop {
                    need(!actor.is_finished() && Instant::now() < deadline, "S06_TRANSFER_QUOTE_PARENT")?;
                    observations += 1;
                    match client.contact_payment(command.clone()) {
                        Ok(response) => {
                            eprintln!("S06_TRANSFER_QUOTE status=observed observations={observations} elapsed_ms={}", quote_started.elapsed().as_millis());
                            break response;
                        }
                        Err(ClientError::UnknownQueryOriginal) => {
                            // Quote is informational. Observe these exact terms
                            // through the resident actor's existing late-result
                            // cache; no approval or financial command exists yet.
                            // Confirm still checks current policy and expiry.
                            eprintln!("S06_TRANSFER_QUOTE status=unknown observations={observations} elapsed_ms={}", quote_started.elapsed().as_millis());
                            std::thread::sleep(Duration::from_millis(200));
                        }
                        Err(error) => {
                            // Closed client classes only, never private payloads.
                            eprintln!("S06_TRANSFER_QUOTE status=error class={error} observations={observations} elapsed_ms={}", quote_started.elapsed().as_millis());
                            return Err("S06_TRANSFER_QUOTE".into());
                        }
                    }
                };
                need(response.valid_for(&command), "S06_TRANSFER_WHOLE_QUOTE")?;
                let Response::Quote {quote} = response else { return Err("S06_TRANSFER_QUOTE_RESPONSE".into()); };
                let id = ck(client.new_contact_command_id(), "S06_TRANSFER_ID")?;
                let retained = ck(client.retain_contact_confirmation(id.clone(), quote), "S06_TRANSFER_RETAIN")?;
                save(&approval,&json!({"command":id,"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex()}))?;
                (id, retained)
            };
            // An existing attempted approval resumes its exact retained outbox;
            // it never quotes, confirms, or creates a replacement candidate.
            let receipt = ck(client.receipt_file(&retained), "S06_TRANSFER_RECEIPT")?;
            let admission = match std::fs::symlink_metadata(receipt) {
                Ok(_) => {
                    let address = ck(self.manifest["validators"][sender]["api_address"].as_str().ok_or("S06_TRANSFER_API")?.parse(), "S06_TRANSFER_API")?;
                    let observed = observe_completed_transfer(client, &retained, &legs, fee, deadline,
                        || !actor.is_finished(), |tx| {
                            cec_api::http::post_blocking(address, &cec_api::Request::GetPaymentStatus {tx_id_hex:tx.into()}, 65536,
                                Duration::from_secs(3).min(deadline.saturating_duration_since(Instant::now())))
                                .is_ok_and(|reply| reply.into_result().is_ok_and(|value| value["status"] == "CHECKPOINTED"))
                        })?;
                    if let Some(tx) = observed {
                        save(&output, &json!({"transaction":tx,"approval":approval,"amount":amount,"fee":fee}))?;
                        return Ok(());
                    }
                    need(!actor.is_finished() && Instant::now() < deadline, "S06_TRANSFER_QUERY_PARENT")?;
                    client.continue_original_contact_payment(&retained)
                },
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    // Persist the attempted marker before admitting this original approval.
                    client.deliver_once(&retained)
                },
                Err(_) => return Err("S06_TRANSFER_RECEIPT_OBSERVATION".into()),
            };
            match admission {
                Ok(reply) => need(matches!(reply.status, ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Deferred | ResponseStatus::Unknown), "S06_TRANSFER_ORIGINAL_ADMISSION")?,
                Err(ClientError::UnknownQueryOriginal | ClientError::Deferred | ClientError::RuntimeRefused) => (),
                Err(_) => return Err("S06_TRANSFER_ORIGINAL_ADMISSION".into()),
            }
            loop {
                if prepare_only && prepared.load(std::sync::atomic::Ordering::Acquire) {
                    return Ok(());
                }
                need(!actor.is_finished() && Instant::now() < deadline, "S06_TRANSFER_PARENT")?;
                if prepare_only {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                let response = match client.query_original(&retained) {
                    Ok(response) => response,
                    Err(ClientError::UnknownQueryOriginal | ClientError::Deferred) => {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    Err(_) => return Err("S06_TRANSFER_QUERY_ORIGINAL".into()),
                };
                if let Some(Response::Operation {operation}) = response.contact_payment {
                    need(operation.command_id.as_deref() == Some(command_id.as_str())
                        && operation.legs == legs && operation.fee == Some(fee), "S06_TRANSFER_WHOLE_ORIGINAL_OPERATION")?;
                    if let Some(tx) = operation.transaction_id_hex {
                        // The outbox has an ID before protection and dispatch.
                        // Keep its actor alive until this exact candidate is
                        // checkpointed; signed history/intake still follow.
                        let address = ck(self.manifest["validators"][sender]["api_address"].as_str().ok_or("S06_TRANSFER_API")?.parse(), "S06_TRANSFER_API")?;
                        if cec_api::http::post_blocking(address, &cec_api::Request::GetPaymentStatus {tx_id_hex:tx.clone()}, 65536, Duration::from_secs(3))
                            .is_ok_and(|reply| reply.into_result().is_ok_and(|value| value["status"] == "CHECKPOINTED")) {
                            save(&output, &json!({"transaction":tx,"approval":approval,"amount":amount,"fee":fee}))?;
                            return Ok(());
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })?;
        if !prepare_only {
            return self.s06_export_completed_transfer(
                label,
                sender,
                &legs,
                fee,
                input["required_input"].as_str(),
                phase_deadline,
            );
        }
        let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
        let saved: Value = ck(
            serde_json::from_slice(&read(&approval, 16384)?),
            "S06_TRANSFER_APPROVAL",
        )?;
        let command: [u8; 16] = ck(
            hex::decode(saved["command"].as_str().ok_or("S06_TRANSFER_ID")?),
            "S06_TRANSFER_ID",
        )?
        .try_into()
        .map_err(|_| "S06_TRANSFER_ID")?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "S06_TRANSFER_OPERATION",
        )?
        .ok_or("S06_TRANSFER_OPERATION")?;
        need(
            operation.delivery().payments() == legs && operation.delivery().fee == fee,
            "S06_TRANSFER_RETAINED_TERMS",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "S06_TRANSFER_OUTBOX",
        )?
        .ok_or("S06_TRANSFER_OUTBOX")?;
        save(
            &prepared_path,
            &json!({
                "schema":"cec-dpos-s06-prepared-ordinary-v1",
                "command":saved["command"],"request_sha256":saved["request_sha256"],
                "transaction":hex::encode(outbox.tx),
                "candidate_sha256":hex::encode(Sha256::digest(&outbox.bytes)),
                "candidate_b64":cec_api::encode(&outbox.bytes),
                "amount":amount,"fee":fee,"dispatch":"WITHHELD_BEFORE_TCP",
                "authority":"normal proof, protection and fresh initial authorization",
                "original_approval":approval,
            }),
        )
    }

    fn s06_snapshot(&self, target: u64, label: &str, owner: usize) -> Check {
        let snapshot_label = format!("s06-{label}-owner-{owner}");
        self.observe_actor(owner, target, &snapshot_label)?;
        // Discovery's actor has stopped and joined. Both fixed-target snapshots
        // now share one published owner; view queries still check the current
        // protected selection and attached publication authority.
        let final_reopen = label == "final" && owner == 1;
        need(
            !final_reopen || self.restored_bob_selected(),
            "S06_FINAL_RESTORED_OWNER",
        )?;
        let config = self.config(owner, target, false)?;
        let opened_at = Instant::now();
        let opened = self.published(owner, &config);
        if final_reopen {
            eprintln!(
                "DPOS_FINAL_SNAPSHOT_COST stage=PUBLISHED_OPEN elapsed_ms={} ok={}",
                opened_at.elapsed().as_millis(),
                opened.is_ok(),
            );
        }
        let mut state = opened?;
        let recovery_reopen = if final_reopen {
            let checked_at = Instant::now();
            let checked = self.s06_recovery_checks_with_owner(target, true, &config, &mut state);
            eprintln!(
                "DPOS_FINAL_SNAPSHOT_COST stage=RECOVERY_CHECKS elapsed_ms={} ok={}",
                checked_at.elapsed().as_millis(),
                checked.is_ok(),
            );
            let path = checked?;
            Some(json!({
                "path":ck(path.strip_prefix(&self.root), "S06_RECOVERY_WITNESS_PATH")?,
                "sha256":pin(&path)?.sha256_hex,
            }))
        } else {
            None
        };
        self.snapshot_with_owner(owner, target, &snapshot_label, &mut state)?;
        let staking = ck(state.view.staking(), "S06_STAKING_HISTORY")?.ok_or("S06_STAKING")?;
        let pools = staking.pool_ids().into_iter().map(|id| {
            let pool = ck(staking.pool_for(id), "S06_POOL")?;
            let d = ck(staking.diagnostics_for(id), "S06_ACCOUNTING")?;
            let initial = self.genesis.ledger().descriptor().nam_genesis().partition().pools().iter()
                .find(|p| p.registration.pool == id).ok_or("S06_INITIAL_POOL")?;
            let initial_assets = (initial.self_bond + initial.delegation) * u128::from(cec_nam::dpos::Q);
            let stock = u128::from(pool.backing.get()) + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get()) + u128::from(d.unbonded.get()) + d.paid_native;
            let flow = initial_assets + d.funded_rewards + d.funded_deposits + d.transfer_in - d.transfer_out;
            need(stock == flow, "S06_ALL_POOL_STOCK_EQUALS_WIDE_FLOW")?;
            Ok(json!({"initial_assets":initial_assets.to_string(),"current_stock":(stock-d.paid_native).to_string(),"current_flow":(flow-d.paid_native).to_string(),
                "stock_plus_paid":stock.to_string(),"lifetime_flow":flow.to_string(),
                "funded_rewards":d.funded_rewards.to_string(),"commission_reserve":d.commission_reserve.get(),
                "held":d.held_reserve.get(),"unbonded":d.unbonded.get(),"pool":hex::encode(id),"backing":pool.backing.get(),"supply":pool.supply.get(),
                "operator":d.operator_units.get(),"delegation":d.delegator_units.get(),
                "pending":d.pending_principal.get(),"funded_deposits":d.funded_deposits.to_string(),
                "effective_deposits":d.effective_deposits.to_string(),"transfer_in":d.transfer_in.to_string(),
                "transfer_out":d.transfer_out.to_string(),"paid_native":d.paid_native.to_string()}))
        }).collect::<Check<Vec<_>>>()?;
        let entries = staking
            .entry_records()
            .map(|(source, r)| {
                json!({"source":hex::encode(source),"accepted_height":r.accepted_height,
                "effective_height":r.effective_height,"realized_height":r.realized_height,
                "principal":r.pending.units.get(),"pool":hex::encode(r.pending.pool),
                "result":r.result.as_ref().map(|result|json!({"height":result.effective_height,
                    "seconds":result.effective_seconds,"quote":result.quote.as_ref().map(|q|json!({
                        "backing":q.backing.get(),"supply":q.supply.get(),"shares":q.units.get(),
                        "cost":q.cost.get(),"residual":q.residual.get()}))}))})
            })
            .collect::<Vec<_>>();
        let claims = ck(state.wallet.store.dpos_claims(), "S06_PRIVATE_CLAIMS")?.into_iter().map(|row| {
            let claim = ck(row.opening(), "S06_CLAIM_OPENING")?;
            Ok(json!({"claim":hex::encode(ck(claim.commitment(row.binding,row.profile),"S06_CLAIM_COMMITMENT")?.bytes()),
                "class":claim.metadata.class as u8,"units":claim.metadata.units.get(),"maturity_seconds":claim.metadata.maturity_seconds.to_string(),
                "pool":hex::encode(claim.metadata.pool)}))
        }).collect::<Check<Vec<_>>>()?;
        let mut exits = Vec::new();
        let mut moves = Vec::new();
        for row in ck(state.wallet.store.dpos_claims(), "S06_MOVE_CLAIMS")? {
            let claim = ck(row.opening(), "S06_MOVE_OPENING")?;
            if claim.metadata.class == cec_nam::dpos::Class::Reserved {
                if let Some(result) = staking.result(claim.metadata.reservation) {
                    exits.push(json!({"request":hex::encode(result.request),"statement":hex::encode(result.statement),
                        "identity":hex::encode(ck(result.identity(), "S06_EXIT_ID")?),"block":hex::encode(result.block),
                        "effective_height":result.effective_height,"effective_seconds":result.effective_seconds,"effective_nanos":result.effective_nanos,
                        "maturity_seconds":result.metadata.maturity_seconds.to_string(),"units":result.metadata.units.get()}));
                }
            }
            if claim.metadata.class == cec_nam::dpos::Class::MoveReserved {
                if let Some(result) = staking.move_result(claim.metadata.reservation) {
                    let activation = ck(
                        staking.move_activation(result.request),
                        "S06_MOVE_ACTIVATION",
                    )?;
                    moves.push(json!({"identity":hex::encode(ck(result.identity(), "S06_MOVE_ID")?),
                        "body_identity":hex::encode(ck(result.body_identity(), "S06_MOVE_BODY_ID")?),
                        "settled_height":result.settled_height,"power_vector":hex::encode(result.vector),
                        "effective_height":result.effective_height,"effective_seconds":activation.as_ref().map(|a|a.effective_seconds),
                        "effective_nanos":activation.as_ref().map(|a|a.effective_nanos),
                        "effective_block":activation.as_ref().map(|a|hex::encode(a.block)),
                        "liability_deadline":activation.as_ref().map(|a|a.liability_deadline),
                        "maturity_seconds":activation.as_ref().map(|a|a.maturity_seconds.to_string()),"destination":hex::encode(result.destination),
                        "quote":result.quote.as_ref().map(|q|json!({"destination_backing":q.destination_backing.get(),
                            "destination_supply":q.destination_supply.get(),"destination_units":q.destination_units.get(),
                            "cost":q.cost.get(),"residual":q.residual.get()}))}));
                }
            }
        }
        let partition = self.genesis.ledger().descriptor().nam_genesis().partition();
        let entitlements = partition.entitlements().iter().map(|e| json!({"identity":hex::encode(e.identity),
            "owner":hex::encode(e.owner.bytes()),"pool":hex::encode(e.pool),"role":e.role as u8,"amount":e.amount})).collect::<Vec<_>>();
        let mut epoch_funding = Vec::new();
        let epoch = staking.config().epoch_blocks();
        for snapshot in (epoch..=staking.height()).step_by(epoch as usize) {
            for h in snapshot..=std::cmp::min(snapshot + 2, staking.height()) {
                let funded = ck(staking.funding_record(h), "S06_EPOCH_FUNDING")?;
                epoch_funding.push(json!({"height":h,"reward_atoms":funded.reward_atoms,"fee_atoms":funded.fee_atoms,
                    "authority":hex::encode(funded.authority),"allocations":funded.allocations.iter().map(|(pool,a)|
                        json!({"pool":hex::encode(pool),"reward_atoms":a.allocation_atoms,"quote_backing":a.quote_backing.get(),
                            "quote_supply":a.quote_supply.get(),"commission":a.commission.get(),"minted":a.minted.get(),"cost":a.cost.get()})).collect::<Vec<_>>()}));
            }
        }
        // One final aggregate over ALL authenticated committed operations,
        // rather than a sum of this wallet's private note representations.
        let whole_system = if label == "final" && owner == 1 {
            let count = state.view.payment_count();
            need(count <= 128, "S06_COMPLETE_OPERATION_ACCOUNTING_BOUND")?;
            let descriptor = self.genesis.ledger().descriptor();
            let verifier = ck(
                cec_nam::proof::Verifier::new(
                    descriptor.nam_context().clone(),
                    descriptor.nam_artifacts(),
                ),
                "S06_ACCOUNTING_VERIFIER",
            )?;
            let mut principal = 0u128;
            let mut payouts = 0u128;
            let mut fees = 0u128;
            let mut ids = std::collections::BTreeSet::new();
            for index in 0..count {
                let row = ck(state.view.payment(index), "S06_COMMITTED_OPERATION")?;
                let checked = ck(
                    verifier.verify(&row.payment),
                    "S06_GENUINE_COMMITTED_MONEY_PROOF",
                )?;
                need(
                    checked.identity() == row.tx
                        && ids.insert(row.tx)
                        && ck(state.view.applied(&row.tx), "S06_COMMITTED_POSITION")?
                            == Some((row.height, row.index)),
                    "S06_ALL_EXACT_COMMITTED_OPERATIONS",
                )?;
                fees += u128::from(checked.body().fee);
                if let Some(claim) = checked.dpos_claim() {
                    principal += u128::from(ck(
                        claim.statement().principal_atoms(),
                        "S06_PRINCIPAL_EFFECT",
                    )?);
                    payouts += u128::from(claim.statement().payout_atoms);
                } else {
                    need(
                        !matches!(
                            &checked.body().kind,
                            cec_nam::operation::Kind::NativeReward { .. }
                        ),
                        "S06_SUBSIDY_IS_BONDED_ONCE",
                    )?;
                }
            }
            let totals = partition.totals();
            let liquid_atoms = totals
                .liquid
                .checked_sub(principal)
                .and_then(|n| n.checked_sub(fees))
                .and_then(|n| n.checked_add(payouts))
                .ok_or("S06_CURRENT_LIQUID_ACCOUNTING")?;
            let mut current_pool_quanta = 0u128;
            for id in staking.pool_ids() {
                let d = ck(staking.diagnostics_for(id), "S06_CURRENT_POOL")?;
                current_pool_quanta += u128::from(d.backing.get())
                    + u128::from(d.commission_reserve.get())
                    + u128::from(d.held_reserve.get())
                    + u128::from(d.unbonded.get());
            }
            let registry = ck(state.view.nam_registry(), "S06_CURRENT_ISSUANCE")?;
            let native = registry.native();
            let current_quanta =
                current_pool_quanta + (liquid_atoms + totals.locked) * u128::from(cec_nam::dpos::Q);
            let issued_quanta = (native.genesis_issued + native.future_issued - native.burned)
                * u128::from(cec_nam::dpos::Q);
            let fee_holding = ck(state.view.collected_fees(), "S06_CURRENT_FEE_HOLDING")?;
            need(
                fee_holding == 0
                    && fees == staking.funded_fee_atoms()
                    && current_quanta == issued_quanta,
                "S06_WHOLE_SYSTEM_CURRENT_STOCK_AND_ISSUANCE",
            )?;
            Some(
                json!({"authenticated_operations":count,"exact_unique_transactions":ids.len(),
                "current_pool_quanta":current_pool_quanta.to_string(),"proof_derived_current_liquid_atoms":liquid_atoms.to_string(),
                "unchanged_locked_atoms":totals.locked.to_string(),"current_fee_holding_atoms":fee_holding.to_string(),
                "historical_principal_atoms":principal.to_string(),"historical_payout_atoms":payouts.to_string(),
                "historical_fee_atoms":fees.to_string(),"current_total_quanta":current_quanta.to_string(),"issued_quanta":issued_quanta.to_string()}),
            )
        } else {
            None
        };
        let funding = ck(
            staking.funding_record(staking.height()),
            "S06_BLOCK_FUNDING",
        )?;
        let power = staking
            .current()
            .iter()
            .map(|p| json!({"pool":hex::encode(p.pool),"key":hex::encode(p.consensus),"power":p.power}))
            .collect::<Vec<_>>();
        save(
            &self
                .root
                .join("results")
                .join(format!("snapshot-{label}-{owner}.json")),
            &json!({"height":staking.height(),"seconds":staking.seconds(),"power":power,"pools":pools,"recovery_reopen":recovery_reopen,
                "entries":entries,"moves":moves,"exits":exits,"entitlements":entitlements,"claims":claims,"epoch_funding":epoch_funding,"whole_system":whole_system,"funded_subsidy_atoms":staking.funded_subsidy_atoms().to_string(),
                "funded_fee_atoms":staking.funded_fee_atoms().to_string(),"latest_reward_atoms":funding.reward_atoms}),
        )
    }
}

#[test]
#[ignore = "exact fresh S06 controller, original services and signed native history required"]
pub(super) fn native_s06_phase() {
    let result = (|| -> Check {
        retired_selectors_absent(RETIRED_SELECTORS.map(|name| std::env::var_os(name).is_some()))?;
        let root = PathBuf::from(std::env::var_os("CEC_DPOS_S06_ROOT").ok_or("S06_ROOT")?);
        need(
            cec_core::pndr_dpos_s06_binding::is_fixture_root(&root),
            "S06_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_DPOS_S06_PHASE").map_err(|_| "S06_PHASE")?;
        need(
            std::env::var_os("CEC_DPOS_S06_CONFIRMATION_CONTINUATION").is_none()
                || phase == "owner-session-confirmation",
            "S06_CONFIRMATION_CONTINUATION_PHASE",
        )?;
        need(
            std::env::var_os("CEC_DPOS_S06_SESSION").is_none()
                || matches!(
                    phase.as_str(),
                    "owner-session" | "owner-session-stop" | "owner-session-export" | "command"
                ),
            "S06_SESSION_PHASE",
        )?;
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(run.s06_journey(), "S06_ADMITTED_PROFILE")?;
        let height = std::env::var("CEC_DPOS_S06_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S06_HEIGHT")?;
        if phase.starts_with("recovery-") {
            return run.recovery_phase(&phase, height);
        }
        match phase.as_str() {
            "create" => run.create(),
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            "w03-profile" => run.w03_profile(),
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            "w03-s05-export" => run.w03_s05_export(),
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            "w03-s05-controls" => run.w03_s05_controls(height),
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            "w03-s05-accounting" => run.w03_s05_accounting(height),
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            "w03-accounting" => run.w03_accounting(height),
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            "w03-reconcile" => run.w03_reconcile(),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "view-export" => run.view_s03_export(height),
            "view-s07-profile" => run.view_s07_profile(),
            "view-s07-export" => run.view_s07_export(height),
            "view-s07-spend-check" => run.view_s07_spend_check(height),
            "view-profile" => run.view_s03_profile(),
            "command" => run.s06_command(height),
            "owner-session" => run.s06_owner_session(height),
            "owner-session-stop" => run.s06_owner_session_stop(),
            "owner-session-export" => run.s06_owner_session_export(),
            "owner-session-confirmation" => run.s06_owner_session_confirmation(height),
            "fee-advice-readonly" => run.s06_fee_advice_readonly(height),
            "transfer" => run.s06_transfer(height, TransferPhase::Complete),
            "transfer-prepare" => run.s06_transfer(height, TransferPhase::Prepare),
            "transfer-observe-original" => run.s06_transfer(height, TransferPhase::ObserveOriginal),
            "transfer-export-completed" => run.s06_transfer(height, TransferPhase::ExportCompleted),
            "snapshot" => {
                let label = std::env::var("CEC_DPOS_S06_LABEL").map_err(|_| "S06_LABEL")?;
                need(
                    !label.is_empty()
                        && label.len() <= 80
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                    "S06_LABEL_SCOPE",
                )?;
                let selected = match std::env::var("CEC_DPOS_S06_SNAPSHOT_OWNERS") {
                    Ok(selected) => selected,
                    Err(std::env::VarError::NotPresent) => "1".to_owned(),
                    Err(_) => return Err("S06_SNAPSHOT_OWNERS".into()),
                };
                need(selected.len() <= 5, "S06_SNAPSHOT_OWNERS")?;
                let mut owners = Vec::with_capacity(3);
                for selected in selected.split(',') {
                    let owner = match selected {
                        "0" => 0,
                        "1" => 1,
                        "2" => 2,
                        _ => return Err("S06_SNAPSHOT_OWNERS".into()),
                    };
                    need(!owners.contains(&owner), "S06_SNAPSHOT_OWNERS")?;
                    owners.push(owner);
                }
                need(
                    !owners.contains(&0) || !run.root.join("operator-offline.json").exists(),
                    "S06_RETIRED_OPERATOR_WALLET_UNAVAILABLE",
                )?;
                need(
                    !owners.contains(&1) || !run.root.join("q-financial-offline.json").exists(),
                    "W03_S05_Q_OFFLINE_NO_INTAKE",
                )?;
                for owner in owners {
                    run.s06_snapshot(height, &label, owner)?;
                }
                Ok(())
            }
            _ => Err("S06_UNKNOWN_PHASE".into()),
        }
    })();
    if let Err(error) = &result {
        eprintln!("DPOS_S06_PHASE_FAIL class={error}");
    }
    assert!(result.is_ok(), "DPOS_S06_PHASE_FAILED");
    println!("DPOS_S06_PHASE_PASS");
}
