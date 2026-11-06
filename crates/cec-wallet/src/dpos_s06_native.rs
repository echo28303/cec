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

fn readiness_correction(root: &Path, request: &Request) -> Check<Option<(String, Value)>> {
    let Some(correction) = std::env::var("CEC_DPOS_S06_READINESS_CORRECTION_ID").ok() else {
        return Ok(None);
    };
    hash(&correction)?;
    need(
        root == Path::new(cec_core::pndr_dpos_s06_binding::RUN_ROOT)
            && request.owner == 0
            && request.label == "alice-topup-submit"
            && matches!(request.operation, Staking::Submit { .. }),
        "S06_EXACT_READINESS_CORRECTION",
    )?;
    let path = root.join("alice-topup-readiness-correction.json");
    let raw = read(&path, 16384)?;
    need(
        std::env::var("CEC_DPOS_S06_READINESS_CORRECTION_SHA256").ok()
            == Some(hex::encode(Sha256::digest(&raw))),
        "S06_READINESS_CORRECTION_BYTES",
    )?;
    let witness: Value = ck(serde_json::from_slice(&raw), "S06_READINESS_CORRECTION")?;
    let Staking::Submit { plan } = &request.operation else {
        unreachable!()
    };
    need(
        witness["schema"] == "cec-dpos-s06-observed-readiness-correction-v1"
            && witness["root"].as_str() == root.to_str()
            && witness["plan"].as_str() == Some(plan.as_str())
            && witness["native_refusal"] == "NOT_READY"
            && witness["native_stage"] == "ADMISSION"
            && witness["native_origin"] == "READINESS_FLAG"
            && witness["native_node"] == 1
            && witness["native_sequence"] == 48
            && std::env::var("CEC_NAM_PHASE_DEADLINE_NS").ok()
                == witness["original_deadline_monotonic_ns"]
                    .as_u64()
                    .map(|v| v.to_string()),
        "S06_READINESS_ORIGINAL_INVOCATION",
    )?;
    let local = String::from_utf8(read(
        &root.join("requests/alice-topup-submit.retained"),
        32,
    )?)
    .map_err(|_| "S06_READINESS_ORIGINAL_ID")?;
    need(
        local.len() == 32
            && local
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "S06_READINESS_ORIGINAL_ID",
    )?;
    for (path, field) in [
        (root.join("runtime.json"), "original_runtime_sha256"),
        (root.join("native/manifest.json"), "native_manifest_sha256"),
        (
            root.join("requests/alice-topup-submit.json"),
            "original_request_sha256",
        ),
        (
            root.join("requests/alice-topup-submit.retained"),
            "original_retained_id_sha256",
        ),
        (
            root.join(format!("w/p/client/{local}.request.json")),
            "original_client_request_sha256",
        ),
        (
            root.join(format!("w/p/client/{local}.receipt.json")),
            "original_client_receipt_sha256",
        ),
        (
            root.join("results/alice-topup-prove-candidate.json"),
            "candidate_file_sha256",
        ),
        (
            root.parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .and_then(Path::parent)
                .ok_or("S06_READINESS_ROOT")?
                .join("dpos-s06-finish-session/primary04-topup-admission-diagnostics01.json"),
            "diagnostics_sha256",
        ),
    ] {
        need(
            witness[field].as_str() == Some(pin(&path)?.sha256_hex.as_str()),
            "S06_READINESS_RETAINED_BYTES",
        )?;
    }
    let candidate: Value = ck(
        serde_json::from_slice(&read(
            &root.join("results/alice-topup-prove-candidate.json"),
            1024 * 1024,
        )?),
        "S06_READINESS_CANDIDATE",
    )?;
    need(
        candidate["transaction"] == witness["transaction"]
            && candidate["candidate_sha256"] == witness["candidate_sha256"],
        "S06_READINESS_CANDIDATE",
    )?;
    let selection: Value = ck(
        serde_json::from_slice(&read(
            &root.join(format!("owner-selection-{correction}.json")),
            16384,
        )?),
        "S06_READINESS_OWNER_SELECTION",
    )?;
    need(
        selection["owner_build_id"].as_str() == Some(correction.as_str())
            && selection["original_runtime_sha256"] == witness["original_runtime_sha256"]
            && selection["native_manifest_sha256"] == witness["native_manifest_sha256"],
        "S06_READINESS_OWNER_SELECTION",
    )?;
    Ok(Some((correction, witness)))
}

fn identity(root: &Path) -> Check {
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

// The run-02 diagnosis is retained in Git and private evidence only. Presence
// of either old selector refuses before identities or actors on a fresh fixture.
fn retired_preparation_selectors_absent(adopt: bool, reconciliation: bool) -> Check {
    need(
        !adopt && !reconciliation,
        "S06_RETIRED_PREPARATION_CORRECTION",
    )
}

#[test]
fn retired_preparation_selectors_never_authorize_a_fresh_run() {
    assert!(retired_preparation_selectors_absent(false, false).is_ok());
    for (adopt, reconciliation) in [(true, false), (false, true), (true, true)] {
        assert!(retired_preparation_selectors_absent(adopt, reconciliation).is_err());
    }
}

// Local scheduling only: observe the authenticated target's signed follow-on,
// retain 100 blocks before the next snapshot, and avoid its H/H+1/E transition.
// Native readiness, selected capacity admission and exact retained continuation still apply.
fn fresh_payout_transfer_epoch_runway(target: u64) -> bool {
    if target == 0 {
        return false;
    }
    let Some(observed) = target.checked_add(1) else {
        return false;
    };
    let Some(through) = observed.checked_add(100) else {
        return false;
    };
    let maximum = cec_ledger::staking::MAX_BLOCKS as u64;
    if observed >= maximum || through > maximum {
        return false;
    }
    let epoch = cec_ledger::staking::EPOCH;
    let offset = observed % epoch;
    (observed < epoch || offset >= 3) && epoch - offset >= 100
}

#[test]
fn fresh_payout_transfer_epoch_runway_keeps_snapshot_transition_and_horizon() {
    let snapshot = 8 * cec_ledger::staking::EPOCH;
    // Inputs below are observed heights; the authenticated target is one less.
    for (observed, allowed) in [
        (snapshot - 100, true),
        (snapshot - 99, false),
        (snapshot, false),
        (snapshot + 1, false),
        (snapshot + 2, false),
        (snapshot + 3, true),
        (snapshot + cec_ledger::staking::EPOCH - 100, true),
        (snapshot + cec_ledger::staking::EPOCH - 99, false),
    ] {
        assert_eq!(fresh_payout_transfer_epoch_runway(observed - 1), allowed);
    }
    let maximum = cec_ledger::staking::MAX_BLOCKS as u64;
    let last_follow_on = maximum / cec_ledger::staking::EPOCH * cec_ledger::staking::EPOCH + 3;
    for target in [
        0,
        last_follow_on - 1,
        maximum - 1,
        maximum,
        u64::MAX - 1,
        u64::MAX,
    ] {
        assert!(!fresh_payout_transfer_epoch_runway(target));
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
            }
        } else {
            Staking::Deposit {
                fee: 1,
                pool: "11".repeat(32),
                role: crate::dpos_owner::DepositRole::Delegation,
                principal_atoms: 20,
                source: "41".repeat(32),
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
        let continued_submit = std::env::var("CEC_DPOS_S06_CONTINUE_ORIGINAL_SUBMIT").ok();
        let readiness = readiness_correction(&self.root, &request)?;
        need(
            continued_submit.is_none() || readiness.is_none(),
            "S06_ONE_SUBMIT_CORRECTION",
        )?;
        if let Some(correction) = &continued_submit {
            hash(correction)?;
            need(
                self.root == Path::new(cec_core::pndr_dpos_s06_binding::RUN_ROOT)
                    && request.owner == 1
                    && request.label == "bob-move-submit"
                    && matches!(&request.operation, Staking::Submit { .. }),
                "S06_EXACT_ORIGINAL_MOVE_CONTINUATION",
            )?;
        }
        if matches!(&request.operation, Staking::Deposit { .. }) {
            need(
                self.root.join("recovery-kit-check.json").is_file(),
                "S06_ORIGINAL_KIT_BEFORE_DEPOSIT",
            )?;
        }
        let output = self
            .root
            .join("results")
            .join(if let Some(correction) = &continued_submit {
                format!("{}-continuation-{correction}.json", request.label)
            } else {
                format!("{}.json", request.label)
            });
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
        let deadline = fees::phase_deadline()?;
        let original_confirmation = matches!(&request.operation, Staking::Confirm { .. });
        let submitted_plan = match &request.operation {
            Staking::Submit { plan } => Some(plan.clone()),
            _ => None,
        };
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
                } => json!({"schema":"cec-dpos-retained-deposit-v1","source":source,"pool":pool,
                        "role":role,"principal_atoms":principal_atoms,"fee":fee}),
                Staking::Adopt { fee, entitlement } => {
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
        self.actor_until(
            request.owner,
            target,
            false,
            &self.unused_label(&format!("s06-{}", request.label))?,
            Some(deadline),
            None,
            |client, actor| {
                need(
                    !actor.is_finished() && Instant::now() < deadline,
                    "S06_RETAINED_COMMAND_PARENT",
                )?;
                let was_retained = retained_path.exists();
                need(
                    continued_submit.is_none() || was_retained,
                    "S06_ORIGINAL_SUBMIT_ALREADY_RETAINED",
                )?;
                let original = if was_retained {
                    let local = String::from_utf8(read(&retained_path, 32)?)
                        .map_err(|_| "S06_RETAINED_ID")?;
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
                            !actor.is_finished() && Instant::now() < deadline,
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
                                !actor.is_finished() && Instant::now() < deadline,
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
                if let Some(correction) = &continued_submit {
                    need(was_retained, "S06_ORIGINAL_SUBMIT_ALREADY_RETAINED")?;
                    let candidate: Value = ck(
                        serde_json::from_slice(&read(
                            &self.root.join("results/bob-move-prove-candidate.json"),
                            1024 * 1024,
                        )?),
                        "S06_ORIGINAL_MOVE_CANDIDATE",
                    )?;
                    let tx = candidate["transaction"].as_str().ok_or("S06_ORIGINAL_MOVE_TX")?;
                    let candidate_hash = candidate["candidate_sha256"].as_str()
                        .ok_or("S06_ORIGINAL_MOVE_CANDIDATE_HASH")?;
                    hash(tx)?;
                    hash(candidate_hash)?;
                    let response = ck(
                        client.continue_original_staking_submission(
                            &retained, correction,
                            submitted_plan.as_deref().ok_or("S06_ORIGINAL_MOVE_PLAN")?,
                            tx, candidate_hash,
                        ),
                        "S06_CONTINUE_ORIGINAL_SUBMISSION",
                    )?;
                    need(
                        !matches!(response.status, ResponseStatus::Refused | ResponseStatus::Deferred),
                        "S06_CONTINUED_SUBMISSION_NOT_RELEASED",
                    )?;
                    // The old submission reply already exists. Waiting for it
                    // would stop this actor before its continued worker runs.
                    // These unsigned node observations only keep the original
                    // invocation alive; signed replay and Confirm below still
                    // establish inclusion and private effects independently.
                    let end = deadline.min(Instant::now() + Duration::from_secs(240));
                    loop {
                        need(
                            !actor.is_finished() && Instant::now() < end,
                            "S06_ORIGINAL_MOVE_CONTINUATION_INCLUSION_UNCERTAIN",
                        )?;
                        let mut heights = Vec::new();
                        for node in [1, 2, 3] {
                            let address = ck(
                                self.manifest["validators"][node]["api_address"]
                                    .as_str().ok_or("S06_MOVE_API")?.parse(),
                                "S06_MOVE_API",
                            )?;
                            if let Ok(reply) = cec_api::http::post_blocking(
                                address,
                                &cec_api::Request::GetPaymentStatus { tx_id_hex: tx.into() },
                                65536,
                                Duration::from_secs(2).min(end.saturating_duration_since(Instant::now())),
                            ) {
                                if let Ok(value) = reply.into_result() {
                                    if value["status"] == "CHECKPOINTED" {
                                        if let Some(height) = value["checkpoint_height"].as_u64() {
                                            heights.push(height);
                                        }
                                    }
                                }
                            }
                        }
                        if heights.len() == 3 && heights.iter().all(|height| *height == heights[0]) {
                            save(&output, &json!({"response":response,
                                "transaction":tx,"observed_checkpoint_height":heights[0],
                                "scope":"progress only; signed history and original Confirm still required"}))?;
                            return Ok(());
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
                let mut response = if let Some((correction, witness)) = &readiness {
                    need(was_retained, "S06_ORIGINAL_SUBMIT_ALREADY_RETAINED")?;
                    ck(client.continue_original_staking_readiness_correction(
                        &retained, correction,
                        submitted_plan.as_deref().ok_or("S06_READINESS_PLAN")?,
                        witness["transaction"].as_str().ok_or("S06_READINESS_TX")?,
                        witness["candidate_sha256"].as_str().ok_or("S06_READINESS_HASH")?,
                    ), "S06_CONTINUE_ORIGINAL_READINESS")?
                } else if history_refused {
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
                        client.continue_original_staking_confirmation(&retained),
                        "S06_CONTINUE_ORIGINAL_CONFIRMATION",
                    )?
                } else if was_retained {
                    ck(client.query_original(&retained), "S06_QUERY_ORIGINAL")?
                } else {
                    ck(client.deliver_once(&retained), "S06_DELIVER_ONCE")?
                };
                while matches!(response.status, ResponseStatus::Unknown) {
                    need(
                        !actor.is_finished() && Instant::now() < deadline,
                        "S06_RETAINED_COMMAND_PARENT",
                    )?;
                    // Queries stay read-only. Only the named original Confirm
                    // continuation can finish idempotent private effects here;
                    // a lost prepare never authorizes another randomized plan.
                    response = if original_confirmation {
                        ck(
                            client.continue_original_staking_confirmation(&retained),
                            "S06_CONTINUE_ORIGINAL_CONFIRMATION",
                        )?
                    } else {
                        ck(client.query_original(&retained), "S06_QUERY_ORIGINAL")?
                    };
                }
                need(Instant::now() < deadline, "S06_RETAINED_COMMAND_PARENT")?;
                need(
                    !matches!(
                        response.status,
                        ResponseStatus::Refused | ResponseStatus::Deferred
                    ),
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
                            !actor.is_finished() && Instant::now() < deadline,
                            "S06_RETAINED_JOB_PARENT",
                        )?;
                        let status = ck(
                            client.retain(TypedRuntimeCommand::Staking {
                                operation: Staking::Status,
                            }),
                            "S06_JOB_STATUS_RETAIN",
                        )?;
                        let status = ck(client.deliver_once(&status), "S06_JOB_STATUS")?;
                        let row = status
                            .staking
                            .as_ref()
                            .and_then(|s| s["plans"].as_array())
                            .and_then(|rows| {
                                rows.iter()
                                    .find(|r| r["plan"].as_str() == Some(plan.as_str()))
                            });
                        let ready = match row {
                            Some(row) if *proving => row["tx"].is_string(),
                            Some(row) => match submission_ready(row, plan) {
                                Ok(ready) => ready,
                                Err(error) => {
                                    let stamp = ck(
                                        std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH),
                                        "S06_CAPTURE_CLOCK",
                                    )?.as_nanos();
                                    save(
                                        &self.root.join("results").join(format!(
                                            "{}-deferred-{stamp}.json", request.label,
                                        )),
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
                                &json!({"response":response,"status":status.staking}),
                            )?;
                            return Ok(());
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
                save(&output, &json!({"response":response}))
            },
        )?;
        if let Some((plan, true)) = wait {
            let mut owner =
                self.published(request.owner, &self.config(request.owner, target, false)?)?;
            let row = ck(
                owner.wallet.store.dpos_candidate(&hash(&plan)?),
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
                    .join(format!("{}-candidate.json", request.label)),
                &json!({"transaction":hex::encode(row.id),"candidate_b64":cec_api::encode(&bytes),"candidate_sha256":hex::encode(Sha256::digest(&bytes))}),
            )?;
        }
        Ok(())
    }
    fn s06_transfer(&self, target: u64) -> Check {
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
            sender < 3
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
            sender != 0 || !self.root.join("operator-offline.json").exists(),
            "S06_RETIRED_OPERATOR_WALLET_UNAVAILABLE",
        )?;
        let fee = input["fee"].as_u64().ok_or("S06_TRANSFER_FEE")?;
        let amount = input["amount"]
            .as_u64()
            .filter(|a| *a > 0)
            .ok_or("S06_TRANSFER_AMOUNT")?;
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
        self.actor_until(sender, target, true, &self.unused_label(&format!("s06-{label}"))?, Some(fees::phase_deadline()?), None, |client, actor| {
            let fresh_runway = || need(
                !matches!(label, "retain-exact-redemption-fee" | "exact-redeemed-note-onward")
                    || fresh_payout_transfer_epoch_runway(target),
                "S06_FRESH_PAYOUT_TRANSFER_HEADROOM",
            );
            let (command_id, retained) = if approval.exists() {
                let saved: Value = ck(serde_json::from_slice(&read(&approval, 16384)?), "S06_TRANSFER_APPROVAL")?;
                let retained = ck(client.load(saved["local_request_id"].as_str().ok_or("S06_TRANSFER_RETAINED")?), "S06_TRANSFER_LOAD")?;
                let command_id = saved["command"].as_str().ok_or("S06_TRANSFER_ID")?.to_owned();
                need(retained.command_id() == Some(command_id.as_str())
                    && Some(retained.request_sha256_hex()) == saved["request_sha256"].as_str(), "S06_TRANSFER_EXACT_RETAINED_APPROVAL")?;
                (command_id, retained)
            } else {
                fresh_runway()?;
                let command = Command::Quote { legs:legs.clone(),fee,memo:"S06 exact native owner value".into(),request_id:None };
                let response = ck(client.contact_payment(command.clone()), "S06_TRANSFER_QUOTE")?;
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
                Ok(_) => client.continue_original_contact_payment(&retained),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    // An approval without the durable attempted marker is not
                    // an attempted payment. Only actual attempts may continue
                    // after the fresh-admission scheduling window closes.
                    fresh_runway()?;
                    client.deliver_once(&retained)
                },
                Err(_) => return Err("S06_TRANSFER_RECEIPT_OBSERVATION".into()),
            };
            match admission {
                Ok(reply) => need(matches!(reply.status, ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Deferred | ResponseStatus::Unknown), "S06_TRANSFER_ORIGINAL_ADMISSION")?,
                Err(ClientError::UnknownQueryOriginal | ClientError::Deferred | ClientError::RuntimeRefused) => (),
                Err(_) => return Err("S06_TRANSFER_ORIGINAL_ADMISSION".into()),
            }
            let deadline = fees::phase_deadline()?;
            loop {
                need(!actor.is_finished() && Instant::now() < deadline, "S06_TRANSFER_PARENT")?;
                let response = ck(client.query_original(&retained), "S06_TRANSFER_QUERY_ORIGINAL")?;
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
        let intent = ck(
            owner.wallet.store.intent_data(&operation.native_command),
            "S06_TRANSFER_INTENT",
        )?;
        let required = input["required_input"].as_str();
        need(
            required.is_none_or(|wanted| {
                intent.inputs.len() == 1 && hex::encode(intent.inputs[0]) == wanted
            }),
            "S06_EXACT_REDEEMED_NOTE_SPENT",
        )?;
        save(
            &self
                .root
                .join("results")
                .join(format!("{label}-inputs.json")),
            &json!({"inputs":intent.inputs.iter().map(hex::encode).collect::<Vec<_>>(),"required_input":required}),
        )
    }
    fn s06_snapshot(&self, target: u64, label: &str, owner: usize) -> Check {
        self.observe(owner, target, &format!("s06-{label}-owner-{owner}"))?;
        let mut state = self.published(owner, &self.config(owner, target, false)?)?;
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
                    moves.push(json!({"identity":hex::encode(ck(result.identity(), "S06_MOVE_ID")?),
                        "effective_height":result.effective_height,"effective_seconds":result.effective_seconds,
                        "maturity_seconds":result.maturity_seconds.to_string(),"destination":hex::encode(result.destination),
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
        for snapshot in (240..=staking.height()).step_by(240) {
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
            &json!({"height":staking.height(),"seconds":staking.seconds(),"power":power,"pools":pools,
                "entries":entries,"moves":moves,"exits":exits,"entitlements":entitlements,"claims":claims,"epoch_funding":epoch_funding,"whole_system":whole_system,"funded_subsidy_atoms":staking.funded_subsidy_atoms().to_string(),
                "funded_fee_atoms":staking.funded_fee_atoms().to_string(),"latest_reward_atoms":funding.reward_atoms}),
        )
    }
}

#[test]
#[ignore = "exact fresh S06 controller, original services and signed native history required"]
fn native_s06_phase() {
    let result = (|| -> Check {
        retired_preparation_selectors_absent(
            std::env::var_os("CEC_DPOS_S06_ADOPT_REFUSAL_CORRECTION").is_some(),
            std::env::var_os("CEC_DPOS_S06_RECONCILE_PREPARATION").is_some(),
        )?;
        let root = PathBuf::from(std::env::var_os("CEC_DPOS_S06_ROOT").ok_or("S06_ROOT")?);
        need(
            cec_core::pndr_dpos_s06_binding::is_fixture_root(&root),
            "S06_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_DPOS_S06_PHASE").map_err(|_| "S06_PHASE")?;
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
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "command" => run.s06_command(height),
            "fee-advice-readonly" => run.s06_fee_advice_readonly(height),
            "transfer" => run.s06_transfer(height),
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
