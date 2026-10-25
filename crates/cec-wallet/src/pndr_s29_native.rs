//! Two selected process cuts around one ordinary current-owner payment.
//! Setup, publication, history, intake and accounting use the maintained S28
//! machinery; only the four-member namespace and crash observations are new.
use super::*;
use crate::wallet_store::IntentState;

fn scoped_root() -> Check<PathBuf> {
    let root = PathBuf::from(std::env::var_os("CEC_PNDR_S29_ROOT").ok_or("S29_ROOT")?);
    need(
        [
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-01",
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S29/run-02",
        ]
        .iter()
        .any(|allowed| root == Path::new(allowed)),
        "S29_SCOPE",
    )?;
    private_dir(&root)?;
    need(
        root.canonicalize().map_err(|_| "S29_SCOPE")? == root,
        "S29_SCOPE",
    )?;
    Ok(root)
}
fn load() -> Check<Run> {
    Run::load_scoped(scoped_root()?, Instant::now(), Some(300), true)
}
fn read_json(path: &Path) -> Check<Value> {
    check(
        serde_json::from_slice(&read_private(path, 4 * 1024 * 1024)?),
        "S29_JSON",
    )
}
fn digest(value: &[u8]) -> String {
    hex::encode(Sha256::digest(value))
}
fn continuation_index(value: &str) -> Check<u64> {
    let index = value.parse::<u64>().map_err(|_| "S29_CONTINUATION_INDEX")?;
    need(
        (1..=9999).contains(&index) && index.to_string() == value,
        "S29_CONTINUATION_INDEX",
    )?;
    Ok(index)
}
fn continuation(root: &Path) -> Check<Option<(u64, PathBuf)>> {
    let value = match std::env::var("CEC_PNDR_S29_CONTINUATION_INDEX") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(_) => return Err("S29_CONTINUATION_INDEX"),
    };
    let index = continuation_index(&value)?;
    let path = root.join(format!("continuations/after-case-a-{index:02}"));
    private_dir(&path)?;
    need(
        path.canonicalize().map_err(|_| "S29_CONTINUATION_SCOPE")? == path,
        "S29_CONTINUATION_SCOPE",
    )?;
    Ok(Some((index, path)))
}
fn case_b_live_path(root: &Path) -> Check<PathBuf> {
    Ok(continuation(root)?
        .map(|(_, path)| path)
        .unwrap_or_else(|| root.to_owned())
        .join("live-b.json"))
}
fn immutable_snapshot(
    wallet: &mut WalletV2,
    view: &VerifiedIncremental,
    command: [u8; 32],
    root: &Path,
) -> Check<Value> {
    let operations = check(
        wallet
            .store
            .pndr_workflow_operations(None, api::MAX_ACTIVITY),
        "S29_WORKFLOW",
    )?;
    need(
        operations.len() == 1 && operations[0].native_command == command,
        "S29_EXACT_ONE_WORKFLOW",
    )?;
    let operation = &operations[0];
    let workflow_command = hex::encode(operation.command);
    let original = read_json(&root.join("operation-1.json"))?;
    need(original["command"] == workflow_command, "S29_EXACT_COMMAND")?;
    let request =
        check(wallet.store.pndr_send_request(&command), "S29_REQUEST")?.ok_or("S29_REQUEST")?;
    let intent = check(wallet.store.intent_data(&command), "S29_INTENT")?;
    let outbox = check(wallet.store.pndr_outbox(&command), "S29_OUTBOX")?.ok_or("S29_OUTBOX")?;
    let frames = check(wallet.store.pndr_frames(&command), "S29_FRAMES")?.ok_or("S29_FRAMES")?;
    need(
        outbox.command == command
            && intent.original.is_none()
            && intent.inputs.len() == 1
            && frames.len() == 2,
        "S29_ORDINARY_CANDIDATE",
    )?;
    need(
        check(
            wallet.pndr_owner_proof_dispatched(command),
            "S29_PROOF_HISTORY",
        )?,
        "S29_PROOF_HISTORY",
    )?;
    let immutable = json!([request, intent, outbox, frames]);
    let (_, locks) = check(wallet.store.inspection_notes_and_locks(), "S29_LOCKS")?;
    let initial = check(
        wallet.store.pndr_workflow_initial_protection(&command),
        "S29_INITIAL_PROTECTION",
    )?;
    let state = check(wallet.store.intent_state(&command), "S29_INTENT_STATE")?;
    let metadata = check(wallet.store.metadata(), "S29_METADATA")?;
    // These counters allocate money/signing intent. History/publication counters
    // may advance normally when the same candidate is reconciled or protected.
    let counters = json!({"next_receiver":metadata.next_receiver,"next_change":metadata.next_change,
        "intent_count":metadata.intent_count,"operation_count":metadata.operation_count,
        "active_ordinary":metadata.active_ordinary,"active_recovery":metadata.active_recovery});
    let client = check(
        RuntimeClient::open(&root.join("o1.sock"), &root.join("c1")),
        "S29_CLIENT",
    )?;
    let (retained, _) = exact_retained_confirmation(&client, &workflow_command, &operation.quote)?;
    let request_bytes = read_private(
        &check(client.request_file(&retained), "S29_REQUEST_PATH")?,
        128 * 1024,
    )?;
    let receipt_bytes = read_private(
        &check(client.receipt_file(&retained), "S29_RECEIPT_PATH")?,
        128 * 1024,
    )?;
    Ok(
        json!({"schema":"cec-pndr-s29-private-candidate-v1","workflow_command":workflow_command,
        "native_command":hex::encode(command),"transaction":hex::encode(outbox.tx),
        "native_bytes_sha256":digest(&outbox.bytes),"frame_identities":signed_frame_identities(&frames)?,
        "immutable":immutable,"immutable_sha256":digest(&check(serde_json::to_vec(&immutable), "S29_SNAPSHOT")?),
        "client_request_sha256":digest(&request_bytes),"client_receipt_sha256":digest(&receipt_bytes),
        "input_locks":locks,"financial_counters":counters,"initial_protection":initial,
        "intent_state":state,"proof_dispatched":true,"selected_head":hex::encode(view.selection_hash()),
        "private_generation":wallet.store.generation(),"verified_height":view.height()}),
    )
}

/// Called only in the test build, after the actual ordinary write guard passed.
/// The same wallet instance supplies private DATA, never a second live writer.
pub(crate) fn capture_live_release(
    wallet: &mut WalletV2,
    view: &VerifiedIncremental,
    command: [u8; 32],
    protected: &protection::CheckedProtection,
    escape: &[u8],
) -> Check {
    let Some(path) = std::env::var_os("CEC_PNDR_S29_LIVE_SNAPSHOT") else {
        return Ok(());
    };
    let root = scoped_root()?;
    let path = PathBuf::from(path);
    need(
        path == root.join("live-a.json") || path == case_b_live_path(&root)?,
        "S29_LIVE_SCOPE",
    )?;
    let mut current = immutable_snapshot(wallet, view, command, &root)?;
    need(
        current["initial_protection"] == true,
        "S29_LIVE_INITIAL_PROTECTION",
    )?;
    current["write_guard_passed"] = json!(true);
    current["escape_sha256"] = json!(digest(escape));
    current["protection_identity"] = json!(hex::encode(protected.identity()));
    current["protected_domains"] = json!(protected.pair().domains.len());
    current["protected_obligation_nodes"] = json!(protected.obligation().nodes.len());
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => save(&path, &current),
        Ok(_) => {
            let original = read_json(&path)?;
            same_candidate(&original, &current, true)
        }
        Err(_) => Err("S29_LIVE_METADATA"),
    }
}
fn same_candidate(original: &Value, current: &Value, conservative: bool) -> Check {
    for field in [
        "workflow_command",
        "native_command",
        "transaction",
        "native_bytes_sha256",
        "frame_identities",
        "immutable",
        "immutable_sha256",
        "client_request_sha256",
        "client_receipt_sha256",
    ] {
        need(
            !original[field].is_null() && original[field] == current[field],
            "S29_IMMUTABLE_MATERIAL_CHANGED",
        )?;
    }
    if conservative {
        need(
            original["input_locks"] == current["input_locks"]
                && original["financial_counters"] == current["financial_counters"],
            "S29_PREMATURE_UNLOCK_OR_COUNTER_CHANGE",
        )?;
    }
    need(
        current["initial_protection"] == true && current["proof_dispatched"] == true,
        "S29_RETAINED_PROTECTION_HISTORY",
    )
}
impl Run {
    fn s29_snapshot(&self, label: &str, target: u64) -> Check {
        let config = self.config(1, target, true, true)?;
        let mut owner = self.published(1, &config)?;
        let operations = check(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S29_WORKFLOW",
        )?;
        need(operations.len() == 1, "S29_ONE_WORKFLOW")?;
        let op = &operations[0];
        let command = op.native_command;
        let mut current = immutable_snapshot(&mut owner.wallet, &owner.view, command, &self.root)?;
        let live = read_json(&if label == "a" {
            self.root.join("live-a.json")
        } else {
            case_b_live_path(&self.root)?
        })?;
        same_candidate(&live, &current, true)?;
        need(
            matches!(
                check(
                    owner.wallet.store.intent_state(&command),
                    "S29_PENDING_INTENT"
                )?,
                Some(IntentState::Proved { .. })
            ),
            "S29_PENDING_INTENT",
        )?;
        let intent = check(
            owner.wallet.store.intent_data(&command),
            "S29_PENDING_INPUTS",
        )?;
        let (_, locks) = check(
            owner.wallet.store.inspection_notes_and_locks(),
            "S29_PENDING_LOCKS",
        )?;
        need(
            locks.len() == intent.inputs.len()
                && intent
                    .inputs
                    .iter()
                    .all(|input| locks.iter().any(|(nf, _)| nf == input)),
            "S29_PENDING_LOCKS",
        )?;
        retained_current_protection(
            &self.services(&config)?,
            &mut owner.wallet,
            &mut owner.view,
            op,
            |initial| need(initial, "S29_REOPEN_INITIAL_PROTECTION"),
        )?;
        let authority = check(self.services(&config)?.connect(), "S29_ESCAPE_AUTHORITY")?;
        let escapes = check(
            authority.lookup_escapes(
                command,
                hash(
                    current["native_bytes_sha256"]
                        .as_str()
                        .ok_or("S29_CANDIDATE_HASH")?,
                )?,
            ),
            "S29_ESCAPE_LOOKUP",
        )?;
        let escape_hashes: Vec<_> = escapes
            .iter()
            .map(|decision| digest(decision.bytes()))
            .collect();
        need(
            escape_hashes
                .iter()
                .any(|hash| live["escape_sha256"].as_str() == Some(hash)),
            "S29_DURABLE_ESCAPE",
        )?;
        current["escape_decisions_sha256"] = json!(escape_hashes);
        current["fresh_two_copy_protection_verified"] = json!(true);
        current["live_write_guard_escape_sha256"] = live["escape_sha256"].clone();
        if label == "b" {
            let first = read_json(&self.root.join("snapshot-a.json"))?;
            same_candidate(&first, &current, true)?;
            need(
                first["live_write_guard_escape_sha256"]
                    != current["live_write_guard_escape_sha256"],
                "S29_FRESH_ESCAPE_REQUIRED",
            )?;
        }
        save(&self.root.join(format!("snapshot-{label}.json")), &current)
    }
    fn s29_retained_preflight(&self, target: u64) -> Check {
        let (_, capture) = continuation(&self.root)?.ok_or("S29_CONTINUATION_REQUIRED")?;
        let original = read_json(&self.root.join("snapshot-a.json"))?;
        let config = self.config(1, target, true, true)?;
        let services = self.services(&config)?;
        let mut owner = self.published(1, &config)?;
        check(
            services.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                target,
                self.observation_deadline(120)?,
            ),
            "S29_PREFLIGHT_AUTHENTIC_HISTORY",
        )?;
        let command = hash(original["native_command"].as_str().ok_or("S29_COMMAND")?)?;
        let tx = hash(original["transaction"].as_str().ok_or("S29_TRANSACTION")?)?;
        // Authenticated inclusion makes this completion-only; it never permits
        // another confirm merely to reach the desired crash observation.
        require_unapplied_signed_candidate(&mut owner.view, tx)?;
        let current = immutable_snapshot(&mut owner.wallet, &owner.view, command, &self.root)?;
        same_candidate(&original, &current, true)?;
        let operations = check(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S29_PREFLIGHT_OPERATION",
        )?;
        need(operations.len() == 1, "S29_PREFLIGHT_OPERATION")?;
        let operation = &operations[0];
        let now = self.now()?;
        let funded_until = self.funded_until()?;
        // Quote expiry bounds initial confirmation/proof admission. This exact
        // durable outbox follows the retained path; original request horizons,
        // funded protection and fresh ESCAPE still govern actual release.
        need(
            now < funded_until.checked_sub(1).ok_or("S29_FUNDING_HORIZON")?,
            "S29_RETAINED_FUNDING_EXPIRED",
        )?;
        need(
            target < cec_core::pndr_publication::S28Local::MAX_NATIVE_HEIGHT,
            "S29_RETAINED_HEIGHT_EXHAUSTED",
        )?;
        let admission = check(
            services.preflight_retained_pending_protected(
                &mut owner.wallet,
                &mut owner.view,
                operation,
            ),
            "S29_RETAINED_FUNDING_CAPACITY",
        )?;
        need(
            admission.service_credit_authorization_verified
                && admission
                    .service_prepaid
                    .iter()
                    .zip(admission.service_charge_upper)
                    .all(|(prepaid, charge)| *prepaid > 0 && charge <= *prepaid),
            "S29_RETAINED_FUNDING_BINDING",
        )?;
        retained_current_protection(
            &services,
            &mut owner.wallet,
            &mut owner.view,
            operation,
            |initial| need(initial, "S29_RETAINED_INITIAL_PROTECTION"),
        )?;
        let checked = immutable_snapshot(&mut owner.wallet, &owner.view, command, &self.root)?;
        same_candidate(&original, &checked, true)?;
        save(
            &capture.join("retained-preflight.json"),
            &json!({
                "schema":"cec-pndr-s29-retained-preflight-v1", "candidate":checked,
                "authenticated_unapplied":true, "logical_now":now,
                "quote_valid_until":operation.quote.valid_until, "funded_until":funded_until,
                "quote_expired_at_reconciliation":now >= operation.quote.valid_until,
                "required_until":config["services"]["required_until"],
                "maximum_native_height":cec_core::pndr_publication::S28Local::MAX_NATIVE_HEIGHT,
                "verified_height":owner.view.height(), "fresh_two_copy_protection_verified":true,
                "service_credit_authorization_verified":admission.service_credit_authorization_verified,
                "service_prepaid":admission.service_prepaid, "service_charge_upper":admission.service_charge_upper,
                "native_publications_observed":admission.native_publications_observed,
                "native_publications_planned":admission.native_publications_planned,
                "proof_jobs_required":0,"resealing_required":false
            }),
        )
    }
    fn s29_resume(&self, target: u64) -> Check {
        let original = read_json(&self.root.join("snapshot-a.json"))?;
        let config = self.config(1, target, true, true)?;
        let operation = {
            let mut owner = self.published(1, &config)?;
            check(
                self.services(&config)?.advance_history(
                    &mut owner.wallet,
                    &mut owner.view,
                    target,
                    self.observation_deadline(120)?,
                ),
                "S29_RESUME_AUTHENTIC_HISTORY",
            )?;
            let command = hash(original["native_command"].as_str().ok_or("S29_COMMAND")?)?;
            let tx = hash(original["transaction"].as_str().ok_or("S29_TRANSACTION")?)?;
            require_unapplied_signed_candidate(&mut owner.view, tx)?;
            let current = immutable_snapshot(&mut owner.wallet, &owner.view, command, &self.root)?;
            same_candidate(&original, &current, true)?;
            let ops = check(
                owner
                    .wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S29_RESUME_OPERATION",
            )?;
            need(ops.len() == 1, "S29_RESUME_OPERATION")?;
            ops[0].clone()
        };
        let label = match continuation(&self.root)? {
            Some((index, _)) => format!("alice-resume-after-case-a-{index:02}"),
            None => "alice-resume".to_owned(),
        };
        self.actor(1, config.clone(), &label, |client, actor| {
            let command = hex::encode(operation.command);
            let (retained, confirm) =
                exact_retained_confirmation(client, &command, &operation.quote)?;
            save(
                &self.root.join(format!("{label}-intent.json")),
                &json!({"same_retained_confirmation":true,
                "workflow_command":command,"native_command":hex::encode(operation.native_command),
                "proof_jobs_required":0,"resealing_required":false,"confirm_calls_authorized":1}),
            )?;
            let reply = crate::runtime_ipc::call(&self.root.join("o1.sock"), confirm);
            if let Ok(reply) = reply {
                confirmation_observation(&reply, &command)?;
            }
            self.wait_for_checkpoint(
                1,
                &config,
                client,
                actor,
                &retained,
                &command,
                self.observation_deadline(300)?,
                original["transaction"].as_str(),
            )
        })
    }
    fn s29_observe_included(&self, target: u64) -> Check {
        let original = read_json(&self.root.join("snapshot-b.json"))?;
        let config = self.config(1, target, true, true)?;
        let mut owner = self.published(1, &config)?;
        check(
            self.services(&config)?.advance_history(
                &mut owner.wallet,
                &mut owner.view,
                target,
                self.observation_deadline(120)?,
            ),
            "S29_FINAL_AUTHENTIC_HISTORY",
        )?;
        let command = hash(original["native_command"].as_str().ok_or("S29_COMMAND")?)?;
        let tx = hash(original["transaction"].as_str().ok_or("S29_TRANSACTION")?)?;
        let included = check(owner.view.applied(&tx), "S29_NATIVE_INCLUSION")?
            .ok_or("S29_NATIVE_INCLUSION")?;
        drop(check(
            owner.wallet.pndr_inspect_inclusion(
                &mut owner.view,
                &self.a.f.genesis.crypto(),
                command,
            ),
            "S29_NATIVE_PROOF",
        )?);
        let current = immutable_snapshot(&mut owner.wallet, &owner.view, command, &self.root)?;
        same_candidate(&original, &current, false)?;
        need(
            check(owner.wallet.store.state_data(&tx), "S29_TERMINAL")?
                .is_some_and(|s| s.state == CurrentState::Checkpointed),
            "S29_TERMINAL",
        )?;
        save(
            &self.root.join("submitted-1.json"),
            &json!({"command":original["workflow_command"],
            "transaction":hex::encode(tx),"inclusion_height":included.0,"verified_through":target,
            "source":"AUTHENTICATED_CURRENT_HISTORY","resubmission_after_case_b":false}),
        )?;
        save(&self.root.join("observed-included.json"), &current)?;
        drop(owner);
        self.capture_checkpointed_sender(1, &config, Some(&original))
    }
    fn s29_accounting(&self, target: u64) -> Check {
        let original = read_json(&self.root.join("snapshot-b.json"))?;
        let baseline = read_json(&self.root.join("baseline.json"))?;
        let tx = hash(original["transaction"].as_str().ok_or("S29_TRANSACTION")?)?;
        let fee = self.a.f.genesis.ledger().descriptor().fee();
        let mut total = 0u64;
        let mut rows = Vec::new();
        for n in 1..=2 {
            let config = self.config(n, target, true, n == 1)?;
            let mut owner = self.published(n, &config)?;
            check(
                self.services(&config)?.advance_history(
                    &mut owner.wallet,
                    &mut owner.view,
                    target,
                    self.observation_deadline(120)?,
                ),
                "S29_ACCOUNTING_HISTORY",
            )?;
            need(
                owner.view.payment_count()
                    == baseline["ordinary_effects"]
                        .as_u64()
                        .ok_or("S29_BASELINE")?
                        + 1,
                "S29_EXACT_ONE_NEW_PAYMENT",
            )?;
            let included = check(owner.view.applied(&tx), "S29_ACCOUNTING_INCLUDED")?
                .ok_or("S29_ACCOUNTING_INCLUDED")?;
            let (notes, locks) = check(
                owner.wallet.store.inspection_notes_and_locks(),
                "S29_ACCOUNTING_NOTES",
            )?;
            need(locks.is_empty(), "S29_FINAL_LOCKS")?;
            let (status, _, _) = check(owner.wallet.runtime_status(), "S29_FINAL_RUNTIME")?;
            need(
                status.active_ordinary == 0 && status.active_recovery == 0,
                "S29_FINAL_PENDING",
            )?;
            let mut available = 0u64;
            let mut eligible = 0;
            for note in &notes {
                if check(owner.view.spend(&note.nullifier), "S29_FINAL_SPENT")?.is_none() {
                    check(
                        owner.wallet.pndr_eligible(&mut owner.view, note.nullifier),
                        "S29_FINAL_ELIGIBLE",
                    )?;
                    need(
                        note.origin == tx && note.internal == (n == 1),
                        "S29_EXACT_OUTPUT",
                    )?;
                    available = available
                        .checked_add(note.value)
                        .ok_or("S29_ACCOUNTING_OVERFLOW")?;
                    eligible += 1;
                }
            }
            let expected = if n == 1 {
                self.amount(0)?
                    .checked_sub(self.amount(1)?)
                    .and_then(|v| v.checked_sub(fee))
                    .ok_or("S29_CHANGE")?
            } else {
                self.amount(1)?
            };
            need(
                available == expected && eligible == 1,
                "S29_ACCOUNTING_VALUE",
            )?;
            let ops = check(
                owner
                    .wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S29_FINAL_OPERATIONS",
            )?;
            need(
                ops.len() == usize::from(n == 1),
                "S29_NO_REPLACEMENT_OPERATION",
            )?;
            if n == 1 {
                let intent = check(
                    owner.wallet.store.intent_data(&ops[0].native_command),
                    "S29_FINAL_INPUT",
                )?;
                need(
                    intent.inputs.len() == 1
                        && check(owner.view.spend(&intent.inputs[0]), "S29_FINAL_SPEND")?
                            == Some(tx),
                    "S29_ONE_INPUT_EFFECT",
                )?;
                let current = immutable_snapshot(
                    &mut owner.wallet,
                    &owner.view,
                    ops[0].native_command,
                    &self.root,
                )?;
                same_candidate(&original, &current, false)?;
            }
            total = total
                .checked_add(available)
                .ok_or("S29_ACCOUNTING_OVERFLOW")?;
            rows.push(json!({"owner":n,"available":available,"eligible":eligible,"locks":locks.len(),"inclusion_height":included.0,"height":owner.view.height()}));
        }
        need(
            total.checked_add(fee) == Some(self.amount(0)?),
            "S29_CONSERVATION",
        )?;
        save(
            &self.root.join("private-accounting.json"),
            &json!({"schema":"cec-pndr-s29-accounting-v1",
            "initial_issuance":self.amount(0)?,"initial_ordinary_effects":baseline["ordinary_effects"],
            "ordinary_effect_delta":1,"selected_input_effects":1,"prescribed_fee":fee,
            "available":total,"rows":rows,"same_candidate_after_two_process_cuts":true}),
        )
    }
    fn s29_final_obligations(&self, target: u64) -> Check {
        use crate::pndr_owner_services::ProtectionJob;

        let accounting = read_json(&self.root.join("private-accounting.json"))?;
        need(
            accounting["ordinary_effect_delta"] == 1
                && accounting["same_candidate_after_two_process_cuts"] == true,
            "S29_FINAL_ACCOUNTING_REQUIRED",
        )?;
        let original = read_json(&self.root.join("snapshot-b.json"))?;
        let command = hash(original["native_command"].as_str().ok_or("S29_COMMAND")?)?;
        let transaction = hash(original["transaction"].as_str().ok_or("S29_TRANSACTION")?)?;
        let required_until = self
            .funded_until()?
            .checked_sub(1)
            .ok_or("S29_FUNDING_HORIZON")?;
        let mut rows = Vec::new();
        for n in 1..=2 {
            let config = self.config(n, target, true, n == 1)?;
            let services = self.services(&config)?;
            let mut owner = self.published(n, &config)?;
            need(
                owner.view.height() == target
                    && check(owner.view.applied(&transaction), "S29_FINAL_INCLUDED")?.is_some(),
                "S29_FINAL_SELECTED_HISTORY",
            )?;
            let selected = owner.view.selection_hash();
            let generation = owner.wallet.store.generation();
            // Both owners retain their actual current private-publication
            // archive, including the recipient's authenticated import state.
            check(
                check(services.connect(), "S29_FINAL_AUTHORITY")?.verify_existing(selected),
                "S29_FINAL_CURRENT_ARCHIVE",
            )?;
            if n == 1 {
                let before =
                    immutable_snapshot(&mut owner.wallet, &owner.view, command, &self.root)?;
                same_candidate(&original, &before, false)?;
                // Reconstruct the existing complete graph, then challenge it
                // without executing the detached upload prepared by this API.
                let refresh = match check(
                    services.prepare_protection(&mut owner.wallet, command),
                    "S29_FINAL_PREPARE",
                )? {
                    ProtectionJob::Upload {
                        snapshot,
                        protected,
                        ..
                    }
                    | ProtectionJob::Refresh {
                        snapshot,
                        protected,
                    } => ProtectionJob::Refresh {
                        snapshot,
                        protected,
                    },
                    _ => return Err("S29_FINAL_REFRESH_ONLY"),
                };
                let result = check(refresh.run(), "S29_FINAL_OBLIGATED_CLOSURE")?;
                check(
                    services.check_protection_result(&mut owner.wallet, &result),
                    "S29_FINAL_PROTECTION_BINDING",
                )?;
                same_candidate(
                    &before,
                    &immutable_snapshot(&mut owner.wallet, &owner.view, command, &self.root)?,
                    true,
                )?;
            }
            check(
                owner.wallet.store.check_joint_selection(selected),
                "S29_FINAL_SELECTION_UNCHANGED",
            )?;
            need(
                owner.wallet.store.generation() == generation,
                "S29_FINAL_GENERATION_UNCHANGED",
            )?;
            rows.push(
                json!({"owner":n,"current_archive_verified":true,"selection_unchanged":true,
                "provider_domains":2}),
            );
        }
        save(
            &self.root.join("final-obligations.json"),
            &json!({
                "schema":"cec-pndr-s29-final-obligations-v1", "verified_height":target,
                "required_until":required_until,"logical_now":self.now()?,"rows":rows,
                "sender_full_obligated_closure_verified":true,"recipient_delivery_closure_verified":true,
                "provider_domains":2,"upload_performed":false,"financial_action_performed":false
            }),
        )
    }
    fn s29_initial_send(&self, target: u64) -> Check {
        let mut owner = self.a.open(1)?;
        let (notes, locks) = check(
            owner.wallet.store.inspection_notes_and_locks(),
            "S29_BASELINE_NOTES",
        )?;
        need(
            locks.is_empty() && notes.len() == 1 && notes[0].value == self.amount(0)?,
            "S29_GENESIS_ISSUANCE",
        )?;
        save(
            &self.root.join("baseline.json"),
            &json!({"ordinary_effects":owner.view.payment_count(),
            "genesis_issued":notes[0].value,"initial_input":hex::encode(notes[0].nullifier),
            "initial_input_spent":check(owner.view.spend(&notes[0].nullifier), "S29_INITIAL_SPENT")?,
            "prescribed_fee":self.a.f.genesis.ledger().descriptor().fee(),"verified_height":owner.view.height()}),
        )?;
        drop(owner);
        self.send(1, target, "alice-send")
    }
}

#[test]
#[ignore = "authorized fresh four-validator S29 state, pinned providers and owned crash supervisor required"]
fn native_recovery_phase() {
    std::panic::set_hook(Box::new(|_| eprintln!("S29_PHASE FAIL PANIC")));
    let result = (|| -> Check {
        let run = load()?;
        let target = std::env::var("CEC_PNDR_S29_HEIGHT")
            .unwrap_or_else(|_| "0".into())
            .parse::<u64>()
            .map_err(|_| "S29_HEIGHT")?;
        match std::env::var("CEC_PNDR_S29_PHASE")
            .map_err(|_| "S29_PHASE")?
            .as_str()
        {
            "enroll" => run.enroll(),
            "cards" => run.cards(),
            "contacts" => run.verify_contacts(),
            "bootstrap" => run.bootstrap_receivers(),
            "alice-send" => run.s29_initial_send(target),
            "snapshot-a" => run.s29_snapshot("a", target),
            "retained-preflight" => run.s29_retained_preflight(target),
            "alice-resume" => run.s29_resume(target),
            "snapshot-b" => run.s29_snapshot("b", target),
            "alice-observe" => run.s29_observe_included(target),
            "alice-finish" => run.observe(1, target, true, "alice-finish"),
            "bob-receive" => run.observe(2, target, false, "bob-receive"),
            "accounting" => run.s29_accounting(target),
            "final-obligations" => run.s29_final_obligations(target),
            _ => Err("S29_PHASE"),
        }
    })();
    match result {
        Ok(()) => println!("S29_PHASE PASS"),
        Err(class) => eprintln!("S29_PHASE FAIL {class}"),
    }
    assert!(result.is_ok(), "S29_PHASE_FAILED");
}

#[test]
fn crash_snapshot_comparison_keeps_candidate_and_conservative_locks() {
    let original = json!({"workflow_command":"command","native_command":"native", "transaction":"tx",
        "native_bytes_sha256":"candidate","frame_identities":["note","reference"],
        "immutable":["request","intent","candidate","frames"],"immutable_sha256":"immutable",
        "client_request_sha256":"request","client_receipt_sha256":"unknown",
        "input_locks":["reserved"],"financial_counters":{"active_ordinary":1},
        "initial_protection":true,"proof_dispatched":true});
    assert!(same_candidate(&original, &original, true).is_ok());
    let mut changed = original.clone();
    changed["input_locks"] = json!([]);
    assert!(same_candidate(&original, &changed, true).is_err());
    // A caller which already verified inclusion permits legitimate retirement.
    assert!(same_candidate(&original, &changed, false).is_ok());
    changed["native_bytes_sha256"] = json!("replacement");
    assert!(same_candidate(&original, &changed, false).is_err());
}

#[test]
fn continuation_labels_require_one_canonical_positive_index() {
    for value in ["", "0", "01", "+1", "-1", "1/../2", "10000"] {
        assert!(continuation_index(value).is_err(), "{value}");
    }
    assert_eq!(continuation_index("1"), Ok(1));
    assert_eq!(continuation_index("9999"), Ok(9999));
}
