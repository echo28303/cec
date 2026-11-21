//! Selected S04 ordinary, independently funded SubmitPayment workloads.
use super::*;
use cec_nam::operation::{Kind, MAX_INPUTS, MAX_OUTPUTS};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};

const W2_NOTE_END: usize = 16;
const W4_NOTE_END: usize = 32;
const W2_QUEUED: u64 = 12;
const W2_ACTIVE: u64 = 1;
const W2_RUN: &str = "s04-capacity-run.json";

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    index: usize,
    tx_id_hex: String,
    candidate_bytes: usize,
    candidate_work: String,
    candidate_sha256: String,
    input_count: usize,
    output_count: usize,
}

struct Payment {
    raw: Vec<u8>,
    prepared: Prepared,
}

impl Payment {
    fn open(custody: &Path, index: usize) -> Self {
        let raw = read(&prepared_path(custody, index, "candidate"), MAX_CANDIDATE);
        let prepared: Prepared =
            serde_json::from_slice(&read(&prepared_path(custody, index, "json"), 4096)).unwrap();
        assert_eq!(prepared.index, index);
        assert_eq!(prepared.candidate_sha256, hash(&raw));
        assert_eq!(prepared.candidate_bytes, raw.len());
        let decoded = Candidate::decode(&raw).unwrap();
        assert_eq!(prepared.tx_id_hex, hex::encode(decoded.identity().unwrap()));
        assert_eq!(prepared.input_count, decoded.body.nullifiers.len());
        assert_eq!(prepared.output_count, decoded.body.outputs.len());
        assert!(decoded.body.kind == Kind::Transfer);
        assert_eq!(decoded.body.fee, 0);
        Self { raw, prepared }
    }

    fn respond(&self, request: &Request, deadline: Instant, operation: NodeRequest) -> Value {
        let began = unix_ns();
        let start = Instant::now();
        let (reply, observation) =
            request.node(operation, deadline.min(start + Duration::from_secs(30)));
        let ended = unix_ns();
        let mut result = serde_json::to_value(&self.prepared).unwrap();
        result["began_unix_ns"] = json!(began);
        result["ended_unix_ns"] = json!(ended);
        result["observation"] = json!(observation);
        result["ok"] = json!(reply.is_ok());
        match reply {
            Ok(reply) => {
                assert_eq!(reply["tx_id_hex"], self.prepared.tx_id_hex);
                result["code"] = Value::Null;
                result["status"] = reply["status"].clone();
                result["checkpoint_height"] = reply["checkpoint_height"].clone();
                result["operator_failure"] = reply["last_error"].clone();
                result["receipt_retained"] = json!(reply["receipt_b64"].is_string());
            }
            Err(code) => {
                result["code"] = json!(code);
            }
        }
        result
    }

    fn status(&self, request: &Request, deadline: Instant) -> Value {
        self.respond(
            request,
            deadline,
            NodeRequest::GetPaymentStatus {
                tx_id_hex: self.prepared.tx_id_hex.clone(),
            },
        )
    }

    fn submit(&self, request: &Request, deadline: Instant) -> Value {
        self.respond(
            request,
            deadline,
            NodeRequest::SubmitPayment {
                payment_b64: cec_api::encode(&self.raw),
            },
        )
    }
}

fn unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn prepared_path(custody: &Path, index: usize, extension: &str) -> PathBuf {
    custody.join(format!("fee-load-{index}.{extension}"))
}

fn w2_indices() -> impl Iterator<Item = usize> {
    std::iter::once(0).chain(MAX_INPUTS..W2_NOTE_END)
}

fn prepare(
    request: &Request,
    custody: &Path,
    deadline: Instant,
    indices: impl Iterator<Item = usize>,
) -> Value {
    assert_eq!((MAX_INPUTS, MAX_OUTPUTS), (3, 7));
    let begin = Instant::now();
    let (genesis, profile) = request.load_genesis(deadline);
    let genesis_ms = begin.elapsed().as_millis();
    let descriptor = genesis.ledger().descriptor();
    let commitments = descriptor.nam_genesis().commitments();
    let tree = NoteTree::new(commitments).unwrap();
    let begin = Instant::now();
    let prover = Prover::new(profile.artifacts()).unwrap();
    let prover_setup_ms = begin.elapsed().as_millis();
    let seed = Zeroizing::new(read(&custody.join("load.seed"), 32));
    let secret = nam_spending_secret(seed.as_slice().try_into().unwrap()).unwrap();
    let owner = FieldBytes::from_field(note::owner(secret.field()).unwrap());
    let mut all_inputs = BTreeSet::new();
    let mut candidates = Vec::new();
    for index in indices {
        assert!(Instant::now() < deadline, "S04 proving deadline");
        let begin = Instant::now();
        let (input_count, output_count) = if index == 0 {
            (MAX_INPUTS, MAX_OUTPUTS)
        } else {
            (1, 1)
        };
        let openings: Vec<_> = (index..index + input_count)
            .map(|funding_index| {
                let file = request
                    .root
                    .join(format!("fee-load-{funding_index}.opening"));
                let opening = Opening::decode(&read(&file, 4096)).unwrap();
                assert!(
                    opening.asset == NATIVE && opening.amount == 1000 && opening.owner == owner
                );
                opening
            })
            .collect();
        let expected_inputs: BTreeSet<_> = openings
            .iter()
            .map(|opening| opening.nullifier(secret.field()).unwrap().bytes())
            .collect();
        assert_eq!(expected_inputs.len(), input_count);
        assert!(
            expected_inputs
                .iter()
                .all(|value| all_inputs.insert(*value))
        );
        let path = prepared_path(custody, index, "candidate");
        let (raw, reused) = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let total = openings.iter().map(|opening| opening.amount).sum::<u64>();
                let per_output = total / output_count as u64;
                let remainder = total % output_count as u64;
                let outputs: Vec<_> = (0..output_count)
                    .map(|i| {
                        Opening::new(
                            NATIVE,
                            per_output + if i == 0 { remainder } else { 0 },
                            owner,
                        )
                        .unwrap()
                    })
                    .collect();
                let inputs = openings
                    .into_iter()
                    .map(|opening| {
                        let commitment = opening.commitment().unwrap();
                        let position = commitments
                            .iter()
                            .position(|&value| value == commitment)
                            .unwrap();
                        SpendWitness::new(
                            opening,
                            secret.field(),
                            tree.membership(position.try_into().unwrap()).unwrap(),
                        )
                        .unwrap()
                    })
                    .collect();
                let raw = prover
                    .build_with_admission(
                        descriptor.nam_context(),
                        TransferKind::Payment,
                        inputs,
                        &outputs,
                        0,
                        AdmissionPolicy::NoExpiration,
                    )
                    .unwrap();
                retain(&path, &raw);
                (raw, false)
            }
            Ok(_) => (read(&path, MAX_CANDIDATE), true),
            Err(error) => panic!("S04 load candidate metadata: {error}"),
        };
        let decoded = Candidate::decode(&raw).unwrap();
        assert!(decoded.encode().unwrap() == raw);
        assert!(
            &decoded.body.context == descriptor.nam_context()
                && decoded.body.kind == Kind::Transfer
        );
        assert_eq!(
            (decoded.body.fee, decoded.body.admission),
            (0, AdmissionPolicy::NoExpiration)
        );
        assert_eq!(decoded.body.outputs.len(), output_count);
        assert!(
            decoded
                .body
                .nullifiers
                .iter()
                .map(|value| value.bytes())
                .collect::<BTreeSet<_>>()
                == expected_inputs
        );
        let policy = descriptor.resource_policy();
        let usage = cec_nam::fees::candidate_resources(&decoded).unwrap();
        policy.check_capacity(usage).unwrap();
        let prepared = Prepared {
            index,
            tx_id_hex: hex::encode(decoded.identity().unwrap()),
            candidate_bytes: raw.len(),
            candidate_work: policy.work(usage).unwrap().to_string(),
            candidate_sha256: hash(&raw),
            input_count,
            output_count,
        };
        retain(
            &prepared_path(custody, index, "json"),
            &serde_json::to_vec(&prepared).unwrap(),
        );
        let mut result = serde_json::to_value(prepared).unwrap();
        result["candidate_ms"] = json!(begin.elapsed().as_millis());
        result["reused"] = json!(reused);
        candidates.push(result);
    }
    let policy = descriptor.resource_policy();
    json!({
        "candidates": candidates, "genesis_ms": genesis_ms, "prover_setup_ms": prover_setup_ms,
        "selected": {
            "max_transaction_bytes": descriptor.limits().max_transaction_bytes,
            "max_frame_bytes": descriptor.limits().max_frame_bytes,
            "max_checkpoint_public_bytes": policy.max_public_bytes,
            "max_checkpoint_work": policy.max_work.to_string(),
        },
    })
}

fn health(request: &Request, deadline: Instant) -> Value {
    let (reply, _) = request.node(
        NodeRequest::GetHealth,
        deadline.min(Instant::now() + Duration::from_secs(5)),
    );
    match reply {
        Ok(reply) => json!({
            "ready":reply["ready"], "height":reply["height"], "durable_sequence":reply["durable_sequence"],
            "installed_root_hex":reply["financial"]["installed_root_hex"],
            "admission":reply["ordinary_admission"], "payment_backlog":reply["payment_backlog"],
            "completed_handovers":reply["financial"]["completed_handovers"],
        }),
        Err(code) => json!({"code":code}),
    }
}

fn operator_authorization(request: &Request) -> Zeroizing<String> {
    let default_home = request.root.join("v0");
    let home = request
        .engine_genesis
        .as_deref()
        .map(|genesis| genesis.ancestors().nth(3).unwrap())
        .unwrap_or(&default_home);
    assert!(home.starts_with(&request.root) && home.canonicalize().unwrap() == home);
    let config: Value = serde_json::from_slice(&read(&home.join("node.json"), 64 * 1024)).unwrap();
    assert_eq!(config["schema"], "cec-node-config-v1");
    assert_eq!(config["api_address"], request.api().to_string());
    let token_file = home.join("metrics.token");
    assert_eq!(
        config["metrics_token"].as_str().map(Path::new),
        Some(token_file.as_path())
    );
    assert_eq!(token_file.canonicalize().unwrap(), token_file);
    let token = Zeroizing::new(read(&token_file, 64));
    Zeroizing::new(format!("Bearer {}", std::str::from_utf8(&token).unwrap()))
}

fn authenticated_node(
    request: &Request,
    authorization: &str,
    operation: NodeRequest,
    deadline: Instant,
) -> (cec_api::Result<Value>, &'static str) {
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(5));
    if remaining.is_zero() {
        return (Err(Code::Unavailable), "TRANSPORT_UNKNOWN");
    }
    let response = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(cec_api::http::post_raw(
            request.api(),
            "/v0",
            serde_json::to_vec(&operation).unwrap(),
            RESPONSE_LIMIT,
            remaining,
            Some(authorization),
        ))
        .and_then(|raw| {
            serde_json::from_slice::<cec_api::Response>(&raw).map_err(|_| Code::Malformed)
        });
    match response {
        Ok(reply) => (reply.into_result(), "NATIVE_REPLY"),
        Err(code) => (Err(code), "TRANSPORT_UNKNOWN"),
    }
}

fn metrics(request: &Request, authorization: &str, deadline: Instant) -> Option<Value> {
    authenticated_node(request, authorization, NodeRequest::GetMetrics, deadline)
        .0
        .ok()
}

fn refusal_disposition(
    request: &Request,
    authorization: &str,
    payment: &Payment,
    deadline: Instant,
) -> Value {
    let status = payment.status(request, deadline);
    // CandidateStatus checks the writer-owned facts and restrictions even
    // when there is no current signing intent to emit a Publish vote.
    let (writer, writer_observation) = authenticated_node(
        request,
        authorization,
        NodeRequest::DposP5Control {
            action: cec_api::dpos_p5::Action::CandidateStatus {
                tx_id_hex: payment.prepared.tx_id_hex.clone(),
            },
        },
        deadline,
    );
    let (writer, writer_code) = match writer {
        Ok(value) => (value, None),
        Err(code) => (Value::Null, Some(code)),
    };
    let artifacts: Vec<_> = [
        cec_api::ArtifactKind::Payment,
        cec_api::ArtifactKind::ReservationCertificate,
        cec_api::ArtifactKind::Receipt,
    ]
    .into_iter()
    .map(|kind| {
        let (reply, observation) = request.node(
            NodeRequest::GetArtifact {
                tx_id_hex: payment.prepared.tx_id_hex.clone(),
                kind,
            },
            deadline.min(Instant::now() + Duration::from_secs(5)),
        );
        json!({"kind":kind, "code":reply.err(), "observation":observation})
    })
    .collect();
    let absent = status["observation"] == "NATIVE_REPLY"
        && status["status"] == "UNKNOWN"
        && status["operator_failure"].is_null()
        && status["checkpoint_height"].is_null()
        && status["receipt_retained"] == false
        && writer_observation == "NATIVE_REPLY"
        && writer["tx_id_hex"] == payment.prepared.tx_id_hex
        && writer["historical_duty"] == false
        && writer["payment_known"] == false
        && writer["fact_known"] == false
        && writer["restriction_count"] == 0
        && artifacts
            .iter()
            .all(|row| row["code"] == "NOT_FOUND" && row["observation"] == "NATIVE_REPLY");
    json!({
        "status":status,
        "writer":{"observation":writer_observation,"code":writer_code,"data":writer},
        "artifacts":artifacts,
        "no_local_obligation_observed":absent,
    })
}

fn run(request: &Request, custody: &Path, deadline: Instant) -> Value {
    let payments: Vec<_> = w2_indices()
        .map(|index| Payment::open(custody, index))
        .collect();
    let authorization_pin = request.authorization.as_ref().unwrap();
    let manifest: Value =
        serde_json::from_slice(&pinned(authorization_pin, &request.root, 64 * 1024)).unwrap();
    assert_eq!(manifest["schema_version"], s02::AUTHORIZATION_SCHEMA);
    let engine_genesis = request.engine_genesis.as_ref().unwrap();
    let engine_config = engine_genesis.with_file_name("config.toml");
    let selected = manifest["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| {
            node["engine_config_path"].as_str().map(Path::new) == Some(engine_config.as_path())
        })
        .unwrap();
    assert_eq!(selected["api_address"], request.api().to_string());
    let authorization = operator_authorization(request);
    let mut selected_before = health(request, deadline);
    while (selected_before["ready"] != true) && Instant::now() + Duration::from_secs(1) < deadline {
        std::thread::sleep(Duration::from_millis(250));
        selected_before = health(request, deadline);
    }
    assert_eq!(selected_before["ready"], true);
    let initial = metrics(request, &authorization, deadline).unwrap();
    let admission = &initial["ordinary_admission"];
    assert_eq!(admission["queued_limit"]["count"], W2_QUEUED);
    assert_eq!(admission["active_limit"]["count"], W2_ACTIVE);
    assert_eq!(admission["queued"]["count"], 0);
    assert_eq!(admission["active"]["count"], 0);
    assert_eq!(payments.len() as u64, W2_QUEUED + W2_ACTIVE + 1);
    let capacity_before = admission["capacity_refusals"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let mut sequence = initial["diagnostics"]["last_sequence"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    secret_store::write_new_sync(
        &custody.join("s04-capacity-run.started"),
        b"ordinary SubmitPayment\n",
    )
    .expect("W2 starts one bounded campaign in this custody");
    let mut submissions = Vec::new();
    let mut accepted = Vec::new();
    let mut uncertain = Vec::new();
    let mut capacity_refusal = Value::Null;
    let mut over_limit_disposition = Value::Null;
    let mut next_payment = 0;
    while next_payment < payments.len() && Instant::now() < deadline && submissions.len() < 256 {
        let payment = &payments[next_payment];
        let mut row = payment.submit(request, deadline);
        let mut retry_permit = false;
        if row["code"] == "BUSY"
            && row["observation"] == "NATIVE_REPLY"
            && let Some(snapshot) = metrics(request, &authorization, deadline)
        {
            let observed = &snapshot["ordinary_admission"];
            let refusals = observed["capacity_refusals"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap();
            let refusal = &observed["last_capacity_refusal"];
            if refusals > capacity_before && refusal["tx_id_hex"] == payment.prepared.tx_id_hex {
                row["source"] = refusal["source"].clone();
                capacity_refusal = refusal.clone();
                capacity_refusal["index"] = json!(payment.prepared.index);
                capacity_refusal["queued_limit"] = observed["queued_limit"].clone();
                capacity_refusal["active_limit"] = observed["active_limit"].clone();
            } else if let Some(event) =
                snapshot["diagnostics"]["events"]
                    .as_array()
                    .and_then(|events| {
                        events.iter().rev().find(|event| {
                            event["tx_id_hex"] == payment.prepared.tx_id_hex
                                && event["stage"] == "ADMISSION"
                                && event["code"] == "BUSY"
                                && event["sequence"]
                                    .as_str()
                                    .and_then(|s| s.parse::<u64>().ok())
                                    .is_some_and(|s| s > sequence)
                        })
                    })
            {
                row["source"] = event["origin"].clone();
                retry_permit = matches!(
                    event["origin"].as_str(),
                    Some("VERIFICATION_PERMIT" | "STORAGE_READ_PERMIT")
                );
            }
            sequence = snapshot["diagnostics"]["last_sequence"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
        }
        if row["status"] == "PENDING_UNKNOWN" && row["observation"] == "NATIVE_REPLY" {
            accepted.push(row.clone());
            next_payment += 1;
        } else if row["code"] == "NOT_READY" && row["observation"] == "NATIVE_REPLY" {
            // Readiness refusal happens before an original can enter the registry.
            std::thread::sleep(Duration::from_millis(250));
        } else if retry_permit {
            std::thread::sleep(Duration::from_millis(20));
        } else {
            if row["observation"] != "NATIVE_REPLY" || row["ok"] == true {
                uncertain.push(row.clone());
            }
            submissions.push(row);
            if !capacity_refusal.is_null() {
                over_limit_disposition =
                    refusal_disposition(request, &authorization, payment, deadline);
            }
            break;
        }
        submissions.push(row);
    }
    let bytes = |row: &Value| row["candidate_bytes"].as_u64().unwrap();
    let work = |row: &Value| {
        row["candidate_work"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
    };
    let accepted_bytes = accepted.iter().map(bytes).sum::<u64>();
    let accepted_work = accepted.iter().map(work).sum::<u128>();
    let counter_work = |row: &Value| {
        row["work"]
            .as_str()
            .and_then(|value| value.parse::<u128>().ok())
    };
    let charge_matches = !capacity_refusal.is_null() && {
        let queued = &capacity_refusal["queued"];
        let active = &capacity_refusal["active"];
        let attempted = &capacity_refusal["attempted_queue"];
        let probe = submissions.last().unwrap();
        let queued_bytes = queued["bytes"].as_u64().unwrap();
        let queued_work = counter_work(queued).unwrap();
        queued_bytes + active["bytes"].as_u64().unwrap() == accepted_bytes
            && queued_work + counter_work(active).unwrap() == accepted_work
            && attempted["bytes"].as_u64() == Some(queued_bytes + bytes(probe))
            && counter_work(attempted) == Some(queued_work + work(probe))
    };
    let accepted_at_limit = charge_matches
        && capacity_refusal["queued"]["count"] == W2_QUEUED
        && capacity_refusal["active"]["count"] == W2_ACTIVE
        && capacity_refusal["attempted_queue"]["count"] == W2_QUEUED + 1
        && capacity_refusal["binding"] == json!({"count":true,"bytes":false,"work":false})
        && accepted.len() as u64 == W2_QUEUED + W2_ACTIVE;
    let result = json!({
        "pass":accepted_at_limit && over_limit_disposition["no_local_obligation_observed"] == true,
        "endpoint":"SubmitPayment", "selected_before":selected_before,
        "submissions":submissions, "accepted":accepted, "uncertain":uncertain,
        "accepted_candidate_bytes":accepted_bytes, "accepted_candidate_work":accepted_work.to_string(),
        "capacity_refusal":capacity_refusal, "over_limit_disposition":over_limit_disposition,
        "selected_after":health(request, deadline),
    });
    retain(&custody.join(W2_RUN), &serde_json::to_vec(&result).unwrap());
    result
}

fn drain(request: &Request, custody: &Path, deadline: Instant) -> Value {
    let campaign: Value =
        serde_json::from_slice(&read(&custody.join(W2_RUN), RESPONSE_LIMIT)).unwrap();
    let accepted = campaign["accepted"].as_array().unwrap();
    let uncertain = campaign["uncertain"].as_array().unwrap();
    let payments: Vec<_> = accepted
        .iter()
        .map(|row| (row, true))
        .chain(uncertain.iter().map(|row| (row, false)))
        .map(|(row, may_retry)| {
            (
                Payment::open(custody, row["index"].as_u64().unwrap().try_into().unwrap()),
                may_retry,
            )
        })
        .collect();
    let mut latest = BTreeMap::new();
    let mut retries = Vec::new();
    let mut last_retry = BTreeMap::new();
    while Instant::now() + Duration::from_secs(5) < deadline {
        let health = health(request, deadline);
        let height = health["height"].as_u64();
        for (payment, may_retry) in &payments {
            let index = payment.prepared.index;
            if latest
                .get(&index)
                .is_some_and(|row: &Value| row["status"] == "CHECKPOINTED")
            {
                continue;
            }
            let row = payment.status(request, deadline);
            if *may_retry
                && health["ready"] == true
                && height.is_some()
                && !matches!(last_retry.get(&index).copied(), Some(u64::MAX))
                && last_retry.get(&index).copied() != height
                && row["observation"] == "NATIVE_REPLY"
                && row["receipt_retained"] == false
                && matches!(
                    row["operator_failure"].as_str(),
                    Some("BUSY" | "NOT_READY" | "CAPACITY_EXHAUSTED" | "UNAVAILABLE")
                )
            {
                let retry = payment.submit(request, deadline);
                // If its reply was lost, later lookup is allowed but another
                // effect request is not retried in this drain.
                last_retry.insert(
                    index,
                    if retry["observation"] == "NATIVE_REPLY" {
                        height.unwrap()
                    } else {
                        u64::MAX
                    },
                );
                retries.push(retry);
            }
            latest.insert(index, row);
        }
        if payments.iter().all(|(p, _)| {
            latest
                .get(&p.prepared.index)
                .is_some_and(|row| row["status"] == "CHECKPOINTED")
        }) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let statuses: Vec<_> = latest.into_values().collect();
    let included: Vec<_> = statuses
        .iter()
        .filter(|row| row["status"] == "CHECKPOINTED")
        .map(|row| {
            json!({
                "transaction":row["tx_id_hex"], "height":row["checkpoint_height"],
                "candidate_bytes":row["candidate_bytes"], "candidate_work":row["candidate_work"],
            })
        })
        .collect();
    let unresolved: Vec<_> = payments
        .iter()
        .filter(|(p, _)| {
            !statuses.iter().any(|row| {
                row["tx_id_hex"] == p.prepared.tx_id_hex && row["status"] == "CHECKPOINTED"
            })
        })
        .map(|(p, _)| &p.prepared.tx_id_hex)
        .collect();
    let over_limit_disposition = campaign["capacity_refusal"]["index"].as_u64().map(|index| {
        let authorization = operator_authorization(request);
        refusal_disposition(
            request,
            &authorization,
            &Payment::open(custody, index.try_into().unwrap()),
            deadline,
        )
    });
    let refused_stayed_absent = over_limit_disposition
        .as_ref()
        .is_none_or(|row| row["no_local_obligation_observed"] == true);
    let selected_after = health(request, deadline);
    json!({
        "pass": unresolved.is_empty() && !accepted.is_empty() && refused_stayed_absent
            && selected_after["admission"]["queued"]["count"] == 0 && selected_after["admission"]["active"]["count"] == 0,
        "statuses":statuses, "included":included, "unresolved":unresolved, "retries":retries,
        "over_limit_disposition":over_limit_disposition, "selected_after":selected_after,
    })
}

pub(super) fn assert_probe_unspent(custody: &Path, ledger: &cec_ledger::Ledger) -> Option<String> {
    let path = custody.join(W2_RUN);
    if !path.exists() {
        return None;
    }
    let campaign: Value = serde_json::from_slice(&read(&path, RESPONSE_LIMIT)).unwrap();
    let index = campaign["capacity_refusal"]["index"].as_u64()?;
    let payment = Payment::open(custody, index.try_into().unwrap());
    assert_eq!(
        campaign["capacity_refusal"]["tx_id_hex"],
        payment.prepared.tx_id_hex
    );
    let candidate = Candidate::decode(&payment.raw).unwrap();
    assert!(
        ledger
            .applied_checked(&candidate.identity().unwrap())
            .unwrap()
            .is_none()
    );
    assert!(
        candidate
            .body
            .nullifiers
            .iter()
            .all(|input| ledger.spend_checked(&input.bytes()).unwrap().is_none())
    );
    assert!(
        candidate
            .body
            .outputs
            .iter()
            .all(|output| !ledger.commitment_exists_checked(&output.bytes()).unwrap())
    );
    Some(payment.prepared.tx_id_hex)
}

#[test]
#[ignore = "requires selected, independently funded S04 live loopback custody"]
fn phase() {
    let path = PathBuf::from(std::env::var_os("CEC_DPOS_S02_FEE_REQUEST").unwrap());
    let mut envelope: BTreeMap<String, Value> =
        serde_json::from_slice(&read(&path, 64 * 1024)).unwrap();
    let start = envelope
        .remove("load_start")
        .map(|value| value.as_u64().unwrap() as usize);
    let count = envelope
        .remove("load_count")
        .map(|value| value.as_u64().unwrap() as usize);
    let request: Request = serde_json::from_value(json!(envelope)).unwrap();
    assert!(s02::checked_run_root(&request.root));
    assert!(path.starts_with(&request.root) && path.canonicalize().unwrap() == path);
    let root = fs::symlink_metadata(&request.root).unwrap();
    assert!(
        root.is_dir() && root.uid() == unsafe { libc::geteuid() } && root.mode() & 0o7777 == 0o700
    );
    let custody = request.root.join("fee-custody");
    let timeout = request.timeout_seconds.unwrap_or(240);
    assert!((1..=600).contains(&timeout));
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let range = || {
        let start = start.unwrap();
        let count = count.unwrap();
        let end = start.checked_add(count).unwrap();
        assert!(start >= W2_NOTE_END && end <= W4_NOTE_END && count > 0);
        start..end
    };
    let mut result = match request.phase.as_str() {
        "s04-capacity-prepare" => prepare(&request, &custody, deadline, w2_indices()),
        "s04-capacity-run" => run(&request, &custody, deadline),
        "s04-capacity-drain" => drain(&request, &custody, deadline),
        "s04-load-prepare" => prepare(&request, &custody, deadline, range()),
        "s04-load-submit" => {
            let payments: Vec<_> = range()
                .map(|index| Payment::open(&custody, index))
                .collect();
            let submissions: Vec<_> = payments
                .iter()
                .map(|payment| payment.submit(&request, deadline))
                .collect();
            json!({"submissions":submissions})
        }
        "s04-load-status" => {
            let statuses: Vec<_> = range()
                .map(|index| Payment::open(&custody, index).status(&request, deadline))
                .collect();
            json!({"statuses":statuses})
        }
        _ => panic!("unsupported S04 ordinary admission phase"),
    };
    result["phase"] = json!(request.phase);
    println!("S04_CAPACITY_RESULT {result}");
}
