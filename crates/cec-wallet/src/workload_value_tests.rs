//! Explicit offline W01 verification. No production feature or wallet mutation.
//! Monetary values, decrypted notes and journals never implement public output.
use super::*;

const JSON_MAX: usize = 4 * 1024 * 1024;
const ACTIONS: usize = 7;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    sample: String,
    sender: String,
    recipient: String,
    tx_id_hex: Option<String>,
    outcome: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedHistory {
    directory: PathBuf,
    height: u64,
    state_hash_hex: String,
    native_tip_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValuePlan {
    schema: String,
    verifier_binary_sha256: String,
    run_directory: PathBuf,
    run_id: String,
    run_manifest_sha256: String,
    profile_id_hex: String,
    config_hash_hex: String,
    export_directory: PathBuf,
    export_report_sha256: String,
    export_identity: Reference,
    workload: Reference,
    benchmark_name: String,
    history: SignedHistory,
    actions: Vec<Action>,
    output_file: PathBuf,
}

fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn shape(plan: &ValuePlan) -> ScanResult<()> {
    need(
        plan.schema == "cec-w01-private-values-plan-v1"
            && name(&plan.benchmark_name)
            && plan.run_id.len() == 32
            && plan
                .run_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && plan.actions.len() == ACTIONS
            && (1..=4096).contains(&plan.history.height),
        "W01_PLAN_SHAPE",
    )?;
    for value in [
        &plan.verifier_binary_sha256,
        &plan.run_manifest_sha256,
        &plan.profile_id_hex,
        &plan.config_hash_hex,
        &plan.export_report_sha256,
        &plan.history.state_hash_hex,
        &plan.history.native_tip_hex,
    ] {
        id(value)?;
    }
    need(
        id(&plan.profile_id_hex)? == cec_crypto::reference_profile_id(),
        "W01_PROFILE",
    )?;
    let mut names = BTreeSet::new();
    let mut txs = BTreeSet::new();
    for (index, action) in plan.actions.iter().enumerate() {
        need(
            action.sample == if index == 0 { "warmup" } else { "measured" }
                && name(&action.sender)
                && name(&action.recipient)
                && names.insert(&action.sender)
                && names.insert(&action.recipient)
                && outcome(&action.outcome),
            "W01_ACTION_SHAPE",
        )?;
        if let Some(tx) = &action.tx_id_hex {
            need(txs.insert(id(tx)?), "W01_REUSED_TRANSACTION")?;
        }
        need(
            action.outcome != "PASS" || action.tx_id_hex.is_some(),
            "W01_FALSE_PASS",
        )?;
    }
    need(plan.actions[0].outcome == "PASS", "W01_WARMUP_REQUIRED")
}
fn outcome(value: &str) -> bool {
    matches!(
        value,
        "PASS"
            | "LOCAL_REJECTED"
            | "NOT_DISPATCHED_BEFORE_DEADLINE"
            | "PREPARED_NOT_SUBMITTED"
            | "CLIENT_QUEUE_FULL"
            | "TIMED_OUT"
            | "POLL_LIMIT"
            | "INVALID_EVIDENCE"
            | "ACTION_FAILED"
            | "INTERRUPTED_UNKNOWN"
            | "FAILED"
    )
}
fn array<'a>(v: &'a Value, key: &str, max: usize) -> ScanResult<&'a [Value]> {
    let a = v[key].as_array().ok_or(Failure("W01_ARRAY"))?;
    need(a.len() <= max, "W01_ARRAY_LIMIT")?;
    Ok(a)
}
fn number(v: &Value) -> ScanResult<u64> {
    v.as_u64().ok_or(Failure("W01_INTEGER"))
}

// Hold both content and named inode identity. No mutable source is reopened
// without a bounded descriptor/named-path identity and hash readback.
fn identity(m: &fs::Metadata) -> (u64, u64, u32, u32, u64) {
    (m.dev(), m.ino(), m.uid(), m.mode(), m.nlink())
}
struct Held {
    path: PathBuf,
    digest: Id,
    identity: (u64, u64, u32, u32, u64),
    maximum: usize,
    private: bool,
}
fn snapshot(
    path: &Path,
    maximum: usize,
    owner: bool,
) -> ScanResult<(Zeroizing<Vec<u8>>, fs::Metadata)> {
    // Reject symlinks in ancestors too, including private request/history paths.
    within(Path::new("/"), path)?;
    if owner {
        private(path, false)?;
    }
    let mut f = check(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "W01_INPUT_IO",
    )?;
    let before = check(f.metadata(), "W01_INPUT_IO")?;
    need(
        before.is_file() && before.nlink() == 1 && before.len() <= maximum as u64,
        "W01_INPUT_BOUND",
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    check(
        (&mut f).take((maximum + 1) as u64).read_to_end(&mut raw),
        "W01_INPUT_IO",
    )?;
    let after = check(f.metadata(), "W01_INPUT_IO")?;
    let named = check(fs::symlink_metadata(path), "W01_INPUT_IO")?;
    need(
        raw.len() == before.len() as usize
            && identity(&before) == identity(&after)
            && identity(&before) == identity(&named)
            && (
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) == (
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            ),
        "W01_INPUT_CHANGED",
    )?;
    Ok((raw, before))
}
fn owner_path(root: &Path, path: &Path, directory: bool) -> ScanResult<()> {
    within(root, path)?;
    private(root, true)?;
    let mut cursor = root.to_path_buf();
    for part in check(path.strip_prefix(root), "W01_SCOPE")?.components() {
        cursor.push(part);
        private(&cursor, cursor != path || directory)?;
    }
    Ok(())
}
struct Guard {
    held: Vec<Held>,
    lock: File,
    lock_path: PathBuf,
    lock_identity: (u64, u64, u32, u32, u64),
    pids: BTreeSet<u64>,
    cgroup: Option<PathBuf>,
}
impl Guard {
    fn new(run: &Path) -> ScanResult<Self> {
        let path = run.join("operation.lock");
        owner_path(run, &path, false)?;
        let lock = check(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path),
            "W01_LEASE_IO",
        )?;
        let meta = check(lock.metadata(), "W01_LEASE_IO")?;
        need(
            meta.is_file() && meta.nlink() == 1 && meta.len() == 0,
            "W01_LEASE_SHAPE",
        )?;
        // SAFETY: flock operates only on this retained descriptor, without waiting.
        need(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0,
            "W01_ACTIVE_RUN",
        )?;
        let g = Self {
            held: Vec::new(),
            lock,
            lock_path: path,
            lock_identity: identity(&meta),
            pids: BTreeSet::new(),
            cgroup: None,
        };
        g.recheck()?;
        Ok(g)
    }
    fn hold(
        &mut self,
        path: &Path,
        maximum: usize,
        owner: bool,
        expected: Option<Id>,
    ) -> ScanResult<Zeroizing<Vec<u8>>> {
        let run = self.lock_path.parent().ok_or(Failure("W01_SCOPE"))?;
        if owner && path.starts_with(run) {
            owner_path(run, path, false)?;
        }
        let (raw, meta) = snapshot(path, maximum, owner)?;
        let digest: Id = Sha256::digest(raw.as_slice()).into();
        need(expected.is_none_or(|e| e == digest), "W01_HASH_MISMATCH")?;
        self.held.push(Held {
            path: path.to_owned(),
            digest,
            identity: identity(&meta),
            maximum,
            private: owner,
        });
        Ok(raw)
    }
    fn json(&mut self, path: &Path, owner: bool, expected: Option<Id>) -> ScanResult<Value> {
        check(
            serde_json::from_slice(&self.hold(path, JSON_MAX, owner, expected)?),
            "W01_JSON",
        )
    }
    fn pid(&mut self, value: &Value) -> ScanResult<()> {
        let pid = number(value)?;
        need((2..=i32::MAX as u64).contains(&pid), "W01_PID")?;
        self.pids.insert(pid);
        Ok(())
    }
    fn recheck(&self) -> ScanResult<()> {
        need(
            identity(&check(self.lock.metadata(), "W01_LEASE_IO")?) == self.lock_identity
                && identity(&check(
                    fs::symlink_metadata(&self.lock_path),
                    "W01_LEASE_IO",
                )?) == self.lock_identity,
            "W01_LEASE_CHANGED",
        )?;
        for held in &self.held {
            let run = self.lock_path.parent().ok_or(Failure("W01_SCOPE"))?;
            if held.private && held.path.starts_with(run) {
                owner_path(run, &held.path, false)?;
            }
            let (raw, meta) = snapshot(&held.path, held.maximum, held.private)?;
            need(
                identity(&meta) == held.identity
                    && Sha256::digest(raw.as_slice()).as_slice() == held.digest,
                "W01_INPUT_CHANGED",
            )?;
        }
        for pid in &self.pids {
            need(
                !check(
                    Path::new("/proc").join(pid.to_string()).try_exists(),
                    "W01_PID_IO",
                )?,
                "W01_PROCESS_ACTIVE",
            )?;
        }
        if let Some(path) = &self.cgroup {
            need(
                !check(path.try_exists(), "W01_CGROUP_IO")?,
                "W01_CGROUP_PRESENT",
            )?;
        }
        Ok(())
    }
}

fn context(v: &Value, plan: &ValuePlan, manifest_key: &str) -> ScanResult<()> {
    need(
        v["run_id"] == plan.run_id && v[manifest_key] == plan.run_manifest_sha256,
        "W01_RUN_CONTEXT",
    )
}
fn closed(
    guard: &mut Guard,
    plan: &ValuePlan,
    result: &Value,
    closeout: &Value,
    result_hash: &str,
) -> ScanResult<()> {
    context(result, plan, "manifest_sha256")?;
    need(
        result["schema"] == "cec-concurrent-supervisor-v1"
            && result["status"] == "PASS"
            && result["driver_exit_code"] == 0
            && result["cleanup_failure_codes"] == serde_json::json!([])
            && [
                "failure_code",
                "termination_signal",
                "cleanup_error",
                "evidence_error",
            ]
            .iter()
            .all(|k| result.get(k).is_none())
            && result["stopped"]["status"] == "STOPPED"
            && result["stopped"]["history_preserved"] == true
            && result["stopped"]["process_records"] == 8
            && result["namespace_lease_released"] == true
            && result["lifecycle_task_io"]["complete"] == true
            && closeout["schema"] == "cec-concurrent-closeout-v1"
            && closeout["status"] == "PASS"
            && closeout["run_id"] == plan.run_id
            && closeout["result_sha256"] == result_hash
            && closeout["supervisor_result_status"] == "PASS"
            && closeout["lifecycle_accounting_complete"] == true
            && closeout["resource_accounting_disposition"] == "MATCHING_LIFECYCLE_ACCOUNTING"
            && closeout["unit"]["populated"] == false
            && closeout["unit"]["properties"]["MainPID"] == "0"
            && matches!(
                closeout["unit"]["properties"]["ActiveState"].as_str(),
                Some("inactive" | "failed")
            ),
        "W01_CLOSED_COLLECTION_REQUIRED",
    )?;
    let unit = format!("cec-bench-concurrent-{}.service", plan.benchmark_name);
    let relative = format!(
        "/user.slice/user-{}.slice/user@{}.service/app.slice/{unit}",
        unsafe { libc::geteuid() },
        unsafe { libc::geteuid() }
    );
    need(
        result["resource_contract_before"]["unit"] == unit
            && result["resource_contract_before"]["relative_path"] == relative
            && closeout["unit"]["properties"]["Id"] == unit,
        "W01_CGROUP_IDENTITY",
    )?;
    guard.cgroup = Some(Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/')));
    let census = &result["namespace_census"];
    let rows = array(census, "identities", 1024)?;
    need(
        !rows.is_empty()
            && census["identities_absent"] == rows.len()
            && census["only_outer_and_wrapper_ancestors_live"] == true,
        "W01_CENSUS",
    )?;
    for row in rows {
        need(
            row["identity_absent"] == true
                && row["exit_code"].as_i64().is_some()
                && number(&row["start_ticks"])? > 0,
            "W01_TERMINAL_PROCESS",
        )?;
        guard.pid(&row["pid"])?;
    }
    for pid in array(census, "live_cgroup_pids", 32)? {
        guard.pid(pid)?;
    }
    for kind in ["direct_children", "adopted_children"] {
        for row in array(&result["lifecycle_task_io"], kind, 4096)? {
            need(
                row["terminal"] == "WAIT4_REAPED"
                    && row["exit_code"].as_i64().is_some()
                    && row["start_ticks"].as_u64().is_some(),
                "W01_TERMINAL_PROCESS",
            )?;
            guard.pid(&row["pid"])?;
        }
    }
    guard.recheck()
}

// Exact comparison uses already verified native notes; amount arithmetic is
// supplementary, never a substitute for trial decryption and commitments.
fn exact_note<'a>(
    notes: &'a BTreeMap<Id, OwnedNote>,
    tx: &Id,
    value: u64,
    viewing: &FullViewingKey,
    scope: Scope,
    address: Option<Address>,
) -> ScanResult<&'a OwnedNote> {
    let positive: Vec<_> = notes
        .values()
        .filter(|n| n.note.value().inner() > 0)
        .collect();
    need(positive.len() == 1, "W01_NOTE_COUNT")?;
    let note = positive[0];
    need(
        note.origin == *tx
            && note.note.value().inner() == value
            && viewing.scope_for_address(&note.note.recipient()) == Some(scope)
            && address.is_none_or(|a| a == note.note.recipient())
            && ExtractedNoteCommitment::from(note.note.commitment()).to_bytes() == note.commitment
            && note.note.nullifier(viewing).to_bytes() == note.nullifier,
        "W01_EXACT_NOTE",
    )?;
    Ok(note)
}
fn witness(note: &OwnedNote, ledger: &Ledger, spent_by: Option<&Id>) -> ScanResult<()> {
    let position = note.position.ok_or(Failure("W01_NOTE_POSITION"))?;
    let index = usize::try_from(position).map_err(|_| Failure("W01_NOTE_POSITION"))?;
    let commitment = ExtractedNoteCommitment::from(note.note.commitment());
    need(
        ledger.commitments().get(index) == Some(&note.commitment)
            && ledger.spends().get(&note.nullifier) == spent_by
            && check(ledger.tree().witness(position), "W01_WITNESS")?.root(commitment)
                == ledger.tree().root(),
        "W01_WITNESS",
    )
}
#[derive(Serialize)]
struct ActionResult {
    index: usize,
    sample: String,
    observed_outcome: String,
    tx_id_hex: Option<String>,
    included_in_final_history: bool,
    output_values_verified: bool,
    amounts_and_witnesses_verified: bool,
    timing_outcome_unchanged: bool,
    disposition: &'static str,
}
fn disposition(action: &Action, included: bool, prepared: bool) -> ScanResult<&'static str> {
    need(
        action.outcome != "PASS" || included,
        "W01_PASS_MISSING_INCLUSION",
    )?;
    Ok(if included {
        if action.outcome == "PASS" {
            "INCLUDED_VERIFIED"
        } else {
            "INCLUDED_LATER_OR_CENSORED_TIMING_UNCHANGED"
        }
    } else if prepared {
        "PREPARED_NOT_INCLUDED_VALUES_VERIFIED_NO_WITNESS_CLAIM"
    } else {
        "NOT_PREPARED_OUTPUT_VALUES_NOT_CHECKED"
    })
}

fn inventory(wallet: &Wallet, genesis: &Ledger) -> ScanResult<BTreeMap<Id, OwnedNote>> {
    let viewing = check(wallet.viewing_key(), "W01_VIEWING_KEY")?;
    let mut notes = BTreeMap::new();
    for (index, entry) in genesis.genesis_entries().iter().enumerate() {
        for scope in [Scope::External, Scope::Internal] {
            check(
                collect_notes(
                    &mut notes,
                    &viewing,
                    *entry.entry_id(),
                    entry.commitments(),
                    entry.trial_decrypt(&viewing.to_ivk(scope)),
                    Some(index as u64 * 2),
                ),
                "W01_GENESIS_NOTE",
            )?;
        }
    }
    Ok(notes)
}
fn verify_action(
    index: usize,
    action: &Action,
    sender: &Wallet,
    recipient: &Wallet,
    request: &PaymentRequest,
    genesis: &ApplicationGenesis,
    ledger: &Ledger,
) -> ScanResult<ActionResult> {
    for w in [sender, recipient] {
        check(w.check_history(ledger), "W01_WALLET_HISTORY")?;
        need(!w.disk.seed_only_guard, "W01_GUARDED_WALLET")?;
        check(w.store.check_current(), "W01_WALLET_CHANGED")?;
    }
    need(
        sender.disk.seed != recipient.disk.seed
            && request.amount == 40
            && request.network == ledger.context().network
            && ledger.payment_context().fee == 1,
        "W01_REQUEST",
    )?;
    let source = inventory(sender, genesis.ledger())?;
    let target = inventory(recipient, genesis.ledger())?;
    let initial: Vec<_> = source
        .values()
        .filter(|n| n.note.value().inner() > 0)
        .collect();
    need(
        initial.len() == 1
            && initial[0].note.value().inner() == 100
            && target.values().all(|n| n.note.value().inner() == 0)
            && recipient.disk.operations.is_empty()
            && sender.disk.operations.len() <= 1,
        "W01_INITIAL_INVENTORY",
    )?;
    let tx = action.tx_id_hex.as_deref().map(id).transpose()?;
    let operation = sender.disk.operations.first();
    // A command may have durably prepared before its trace learned the tx ID.
    // Bind any retained operation by exact request/input, but do not invent an
    // observed transaction ID or a timely success for that action.
    if let Some(known) = tx {
        need(
            operation.is_some_and(|o| o.tx == known),
            "W01_ACTION_JOURNAL",
        )?;
    }
    let actual_tx = operation.map(|o| o.tx);
    for wallet in [sender, recipient] {
        need(
            wallet.disk.receipts.iter().all(|r| Some(r.tx) == actual_tx),
            "W01_UNRELATED_RECEIPT",
        )?;
    }
    let included = actual_tx.is_some_and(|t| ledger.applied().contains_key(&t));
    let classification = disposition(action, included, operation.is_some())?;
    let viewing = check(sender.viewing_key(), "W01_VIEWING_KEY")?;
    let recipient_viewing = check(recipient.viewing_key(), "W01_VIEWING_KEY")?;
    need(
        recipient_viewing.scope_for_address(&request.receiver) == Some(Scope::External),
        "W01_RECIPIENT",
    )?;
    // No unrelated payment may create positive notes for either designated wallet.
    for entry in ledger.committed_payments() {
        if Some(*entry.payment().tx_id()) != actual_tx {
            for key in [&viewing, &recipient_viewing] {
                let mut other = BTreeMap::new();
                check(
                    collect_payment(
                        &mut other,
                        key,
                        entry.payment(),
                        Some(entry.first_position()),
                    ),
                    "W01_NOTE",
                )?;
                need(
                    other.values().all(|n| n.note.value().inner() == 0),
                    "W01_EXTRA_FUNDS",
                )?;
            }
        }
    }
    if let Some(operation) = operation {
        let payment = check(
            genesis.crypto().verify_payment(
                &operation.bytes,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            ),
            "W01_NATIVE_PAYMENT",
        )?;
        need(
            payment.tx_id() == &operation.tx
                && payment.fee() == 1
                && operation.inputs == vec![initial[0].nullifier]
                && payment.nullifiers().contains(&initial[0].nullifier),
            "W01_EXACT_INPUT",
        )?;
        witness(initial[0], genesis.ledger(), None)?;
        let committed = ledger
            .committed_payments()
            .iter()
            .find(|e| e.payment().tx_id() == &operation.tx);
        let position = committed.map(|e| e.first_position());
        need(
            committed.is_some() == included
                && committed.is_none_or(|e| e.payment().bytes() == operation.bytes),
            "W01_EXACT_HISTORY_PAYMENT",
        )?;
        let mut change = BTreeMap::new();
        let mut received = BTreeMap::new();
        check(
            collect_payment(&mut change, &viewing, &payment, position),
            "W01_CHANGE_DECRYPT",
        )?;
        check(
            collect_payment(&mut received, &recipient_viewing, &payment, position),
            "W01_RECIPIENT_DECRYPT",
        )?;
        let change = exact_note(&change, &operation.tx, 59, &viewing, Scope::Internal, None)?;
        let received = exact_note(
            &received,
            &operation.tx,
            40,
            &recipient_viewing,
            Scope::External,
            Some(request.receiver),
        )?;
        need(change.action != received.action, "W01_DISTINCT_OUTPUTS")?;
        if included {
            witness(initial[0], ledger, Some(&operation.tx))?;
            witness(change, ledger, None)?;
            witness(received, ledger, None)?;
        } else {
            need(
                ledger.spends().get(&initial[0].nullifier).is_none(),
                "W01_UNEXPECTED_INPUT_SPEND",
            )?;
        }
    } else {
        need(
            ledger.spends().get(&initial[0].nullifier).is_none(),
            "W01_UNEXPECTED_INPUT_SPEND",
        )?;
    }
    for w in [sender, recipient] {
        check(w.store.check_current(), "W01_WALLET_CHANGED")?;
    }
    Ok(ActionResult {
        index,
        sample: action.sample.clone(),
        observed_outcome: action.outcome.clone(),
        tx_id_hex: action.tx_id_hex.clone(),
        included_in_final_history: included,
        output_values_verified: operation.is_some(),
        amounts_and_witnesses_verified: included,
        timing_outcome_unchanged: true,
        disposition: classification,
    })
}

fn pinned(
    guard: &mut Guard,
    run: &Path,
    manifest: &Value,
    relative: &str,
    max: usize,
) -> ScanResult<Zeroizing<Vec<u8>>> {
    let path = run.join(relative);
    owner_path(run, &path, false)?;
    guard.hold(
        &path,
        max,
        true,
        Some(id(field(&manifest["immutable_files_sha256"], relative)?)?),
    )
}
fn held_json(guard: &mut Guard, path: &Path, hash: &Value) -> ScanResult<Value> {
    guard.json(
        path,
        true,
        Some(id(hash.as_str().ok_or(Failure("W01_REFERENCE"))?)?),
    )
}
fn action_context(action: &Action, row: &Value, index: usize, warmup: bool) -> ScanResult<()> {
    need(
        row["outcome"] == action.outcome
            && row["tx_id_hex"]
                == serde_json::to_value(&action.tx_id_hex).map_err(|_| Failure("W01_ENCODING"))?,
        "W01_ACTION_CONTEXT",
    )?;
    if warmup {
        // Setup uses reference::Observation at position zero, not the
        // measured reducer's indexed ActionRecord representation.
        need(
            index == 0 && row.get("index").is_none() && row["sample"] == "warmup",
            "W01_WARMUP_CONTEXT",
        )?;
    } else {
        need(index > 0 && row["index"] == index, "W01_ACTION_CONTEXT")?;
    }
    Ok(())
}
fn replay_context(
    plan: &ValuePlan,
    height: u64,
    state: Id,
    native: Id,
    profile: Id,
    config: Id,
) -> ScanResult<()> {
    need(
        height == plan.history.height
            && state == id(&plan.history.state_hash_hex)?
            && native == id(&plan.history.native_tip_hex)?
            && profile == id(&plan.profile_id_hex)?
            && config == id(&plan.config_hash_hex)?,
        "W01_SIGNED_HISTORY_CONTEXT",
    )
}

fn execute(plan_path: &Path, expected_plan: Id) -> ScanResult<()> {
    let (raw, _) = snapshot(plan_path, 64 * 1024, true)?;
    need(
        Sha256::digest(raw.as_slice()).as_slice() == expected_plan,
        "W01_PLAN_HASH",
    )?;
    let plan: ValuePlan = check(serde_json::from_slice(&raw), "W01_PLAN_ENCODING")?;
    shape(&plan)?;
    let root = check(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize(),
        "W01_ROOT",
    )?;
    let local = check(root.join(".local").canonicalize(), "W01_ROOT")?;
    owner_path(&local, &plan.run_directory, true)?;
    owner_path(&plan.run_directory, plan_path, false)?;
    let mut guard = Guard::new(&plan.run_directory)?;
    let image = check(std::env::current_exe(), "W01_EXECUTING_IMAGE")?;
    guard.hold(
        &image,
        1024 * 1024 * 1024,
        false,
        Some(id(&plan.verifier_binary_sha256)?),
    )?;
    guard.hold(plan_path, 64 * 1024, true, Some(expected_plan))?;
    let manifest = guard.json(
        &plan.run_directory.join("manifest.json"),
        true,
        Some(id(&plan.run_manifest_sha256)?),
    )?;
    let sentinel = guard.json(
        &plan.run_directory.join("RUN-SENTINEL.json"),
        true,
        Some(id(field(&manifest, "sentinel_sha256")?)?),
    )?;
    need(
        manifest["schema"] == "cec-lab-manifest-v0"
            && manifest["run_id"] == plan.run_id
            && manifest["profile_id_hex"] == plan.profile_id_hex
            && manifest["config_hash_hex"] == plan.config_hash_hex
            && matches!(manifest["mode"].as_str(), Some("cec" | "bft-control"))
            && sentinel["schema"] == "cec-lab-run-v0"
            && sentinel["run_id"] == plan.run_id
            && sentinel["canonical_path"].as_str() == plan.run_directory.to_str(),
        "W01_MANIFEST_CONTEXT",
    )?;
    let evidence_root = root
        .parent()
        .ok_or(Failure("W01_ROOT"))?
        .join("cec-support/evidence");
    let export_parent = evidence_root.join("lab").join(&plan.run_id);
    within(&export_parent, &plan.export_directory)?;
    let report = guard.json(
        &plan.export_directory.join("report.json"),
        false,
        Some(id(&plan.export_report_sha256)?),
    )?;
    need(
        report["run_id"] == plan.run_id
            && report["status"] == "PASS"
            && report["output"].as_str() == plan.export_directory.to_str(),
        "W01_EXPORT_CONTEXT",
    )?;
    let files = report["files_sha256"]
        .as_object()
        .ok_or(Failure("W01_EXPORT_ALLOWLIST"))?;
    need(
        !files.is_empty() && files.len() <= MAX_FILES,
        "W01_EXPORT_LIMIT",
    )?;
    let mut public_files = Vec::new();
    let mut total = 0u64;
    for (relative, digest) in files {
        need(
            Path::new(relative)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "W01_EXPORT_PATH",
        )?;
        let path = plan.export_directory.join(relative);
        within(&plan.export_directory, &path)?;
        let expected = id(digest.as_str().ok_or(Failure("W01_EXPORT_HASH"))?)?;
        let bytes = guard.hold(&path, MAX_FILE, false, Some(expected))?;
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or(Failure("W01_EXPORT_LIMIT"))?;
        need(total <= MAX_TOTAL, "W01_EXPORT_LIMIT")?;
        public_files.push((path, expected));
    }
    let expected_identity = plan
        .export_directory
        .join("benchmarks")
        .join(format!("concurrent-{}", plan.benchmark_name))
        .join("identity.json");
    need(
        plan.export_identity.path == expected_identity
            && public_files.iter().any(|(p, h)| {
                p == &expected_identity && id(&plan.export_identity.sha256).ok().as_ref() == Some(h)
            }),
        "W01_IDENTITY_ALLOWLIST",
    )?;
    let export = guard.json(
        &expected_identity,
        false,
        Some(id(&plan.export_identity.sha256)?),
    )?;
    need(
        export["schema"] == "cec-concurrent-experiment-identity-v2"
            && export["run_id"] == plan.run_id
            && export["mode"] == manifest["mode"]
            && export["profile_id_hex"] == plan.profile_id_hex
            && export["config_hash_hex"] == plan.config_hash_hex
            && export["engine_genesis_sha256"] == manifest["engine_genesis_sha256"]
            && matches!(
                export["kind"].as_str(),
                Some("real_wallet" | "consensus_only")
            ),
        "W01_EXPORT_IDENTITY",
    )?;
    let directory = plan
        .run_directory
        .join("evidence")
        .join(format!("concurrent-{}", plan.benchmark_name));
    owner_path(&plan.run_directory, &directory, true)?;
    let hashes = &export["input_sha256"];
    let result = held_json(
        &mut guard,
        &directory.join("result.json"),
        &hashes["supervisor_result"],
    )?;
    let closeout = held_json(
        &mut guard,
        &directory.join("closeout.json"),
        &hashes["closeout"],
    )?;
    closed(
        &mut guard,
        &plan,
        &result,
        &closeout,
        field(hashes, "supervisor_result")?,
    )?;
    need(
        result["mode"] == export["mode"]
            && result["kind"] == export["kind"]
            && result["workload_sha256"] == plan.workload.sha256
            && export["workload_sha256"] == plan.workload.sha256,
        "W01_WORKLOAD_BINDING",
    )?;
    let processes = held_json(
        &mut guard,
        &plan.run_directory.join("processes.json"),
        &hashes["process_history"],
    )?;
    context(&processes, &plan, "manifest_sha256")?;
    let process_rows = array(&processes, "processes", 8)?;
    need(process_rows.len() == 8, "W01_PROCESS_CENSUS")?;
    for row in process_rows {
        guard.pid(&row["pid"])?;
    }
    let trace = held_json(
        &mut guard,
        &directory.join("driver/trace.json"),
        &hashes["driver_trace"],
    )?;
    let setup = held_json(
        &mut guard,
        &directory.join("driver/setup/trace.json"),
        &hashes["setup_trace"],
    )?;
    for v in [&trace, &setup] {
        context(v, &plan, "run_manifest_sha256")?;
    }
    need(
        trace["schema"] == "cec-concurrent-load-trace-v2"
            && trace["state"] == "PASS"
            && setup["schema"] == "cec-concurrent-load-setup-v1"
            && setup["state"] == "PASS"
            && trace["mode"] == manifest["mode"]
            && setup["mode"] == manifest["mode"]
            && trace["kind"] == result["kind"]
            && setup["initial_empty_wallet_checks"] == serde_json::json!([0, 1, 2, 3, 4, 5, 6]),
        "W01_TRACE_CONTEXT",
    )?;
    let actions = array(&trace, "actions", 6)?;
    let warm = array(&setup, "actions", 7)?;
    need(
        actions.len() == 6 && warm.len() == 7,
        "W01_TRACE_POPULATION",
    )?;
    let start = number(&trace["arrival_start_ns"])?;
    need(
        start.checked_add(30_000_000_000) == trace["arrival_window_end_ns"].as_u64()
            && start.checked_add(150_000_000_000) == trace["global_drain_deadline_ns"].as_u64(),
        "W01_SCHEDULE",
    )?;
    for (i, a) in plan.actions.iter().enumerate() {
        let row = if i == 0 { &warm[0] } else { &actions[i - 1] };
        action_context(a, row, i, i == 0)?;
        if i > 0 {
            let scheduled = start
                .checked_add((i as u64 - 1) * 5_000_000_000)
                .ok_or(Failure("W01_SCHEDULE"))?;
            need(
                row["scheduled_ns"] == scheduled
                    && row["deadline_ns"] == scheduled + 120_000_000_000,
                "W01_SCHEDULE",
            )?;
        }
    }
    owner_path(&local, &plan.workload.path, false)?;
    let workload = guard.json(&plan.workload.path, true, Some(id(&plan.workload.sha256)?))?;
    need(
        workload["schema"] == "cec-concurrent-workload-v1"
            && workload["schedule"]
                == serde_json::json!({"arrival_interval_ms":5000,"drain_seconds":120}),
        "W01_WORKLOAD",
    )?;
    let workload_actions = array(&workload, "actions", 7)?;
    need(workload_actions.len() == 7, "W01_WORKLOAD")?;
    let reference = held_json(
        &mut guard,
        &directory.join("private/reference-plan.json"),
        &result["plans"]["reference_sha256"],
    )?;
    context(&reference, &plan, "run_manifest_sha256")?;
    need(
        reference["schema"] == "cec-wallet-end-to-end-plan-v1"
            && reference["run_directory"].as_str() == plan.run_directory.to_str(),
        "W01_REFERENCE_PLAN",
    )?;
    let reference_actions = array(&reference, "actions", 7)?;
    need(reference_actions.len() == 7, "W01_REFERENCE_PLAN")?;
    let mut sources = Vec::new();
    let mut requests = Vec::new();
    for (i, a) in plan.actions.iter().enumerate() {
        need(
            workload_actions[i]
                == serde_json::json!({"sample":a.sample,"sender":a.sender,
            "recipient":a.recipient,"amount":40,"depends_on":null}),
            "W01_ACTION_WORKLOAD",
        )?;
        let reference = &reference_actions[i];
        need(
            reference["sample"] == a.sample
                && reference["depends_on"].is_null()
                && reference["deadline_seconds"] == 120,
            "W01_ACTION_REFERENCE",
        )?;
        for (role, name) in [
            ("sender_config", &a.sender),
            ("recipient_config", &a.recipient),
        ] {
            let relative = format!("wallet-configs/{name}.json");
            let config_path = plan.run_directory.join(&relative);
            need(
                reference[role].as_str() == config_path.to_str(),
                "W01_ACTION_CONFIG",
            )?;
            let config: Value = check(
                serde_json::from_slice(&pinned(
                    &mut guard,
                    &plan.run_directory,
                    &manifest,
                    &relative,
                    JSON_MAX,
                )?),
                "W01_CONFIG",
            )?;
            let source = WalletSource {
                wallet_directory: plan.run_directory.join("wallets").join(name),
                keyring_directory: plan.run_directory.join("keyrings").join(name),
            };
            need(
                config["wallet_dir"].as_str() == source.wallet_directory.to_str()
                    && config["keyring_dir"].as_str() == source.keyring_directory.to_str(),
                "W01_WALLET_SCOPE",
            )?;
            for (dir, names) in [
                (&source.wallet_directory, &["wallet.age"][..]),
                (
                    &source.keyring_directory,
                    &["identity.txt", "current-head", "writer.lock"][..],
                ),
            ] {
                owner_path(&plan.run_directory, dir, true)?;
                let mut actual = BTreeSet::new();
                for entry in check(fs::read_dir(dir), "W01_WALLET_IO")? {
                    let entry = check(entry, "W01_WALLET_IO")?;
                    actual.insert(entry.file_name());
                }
                need(
                    actual == names.iter().map(std::ffi::OsString::from).collect(),
                    "W01_WALLET_FILES",
                )?;
                for name in names {
                    guard.hold(&dir.join(name), MAX_WALLET_CIPHER, true, None)?;
                }
            }
            sources.push(source);
        }
        let request_path = directory.join(format!("private/request-{i}.json"));
        need(
            reference["request_file"].as_str() == request_path.to_str(),
            "W01_REQUEST_PATH",
        )?;
        let request = guard.json(&request_path, true, None)?;
        need(
            request.as_object().is_some_and(|o| o.len() == 2) && request["amount"] == 40,
            "W01_REQUEST",
        )?;
        requests.push(request);
    }
    let generated: Value = check(
        serde_json::from_slice(&pinned(
            &mut guard,
            &plan.run_directory,
            &manifest,
            "generated-public.json",
            JSON_MAX,
        )?),
        "W01_GENERATED",
    )?;
    let roster = array(&generated, "wallet_names", 14)?;
    let expected_names: BTreeSet<_> = plan
        .actions
        .iter()
        .flat_map(|a| [&a.sender, &a.recipient])
        .cloned()
        .collect();
    need(
        roster.len() == 14
            && roster
                .iter()
                .map(|v| v.as_str().unwrap_or("").to_owned())
                .collect::<BTreeSet<_>>()
                == expected_names,
        "W01_WALLET_ROSTER",
    )?;
    let initial_plan: Value = check(
        serde_json::from_slice(&pinned(
            &mut guard,
            &plan.run_directory,
            &manifest,
            "normalized-plan.json",
            JSON_MAX,
        )?),
        "W01_INITIAL_PLAN",
    )?;
    need(
        initial_plan["mode"] == manifest["mode"] && initial_plan["fixed_fee_atomic"] == "1",
        "W01_INITIAL_PLAN",
    )?;
    let allocations = array(&initial_plan, "wallets", 14)?;
    need(allocations.len() == 14, "W01_INITIAL_PLAN")?;
    for a in &plan.actions {
        for (name, funded) in [(&a.sender, true), (&a.recipient, false)] {
            let matches: Vec<_> = allocations.iter().filter(|v| v["name"] == *name).collect();
            need(
                matches.len() == 1
                    && matches[0]["allocations_atomic"]
                        == if funded {
                            serde_json::json!(["100"])
                        } else {
                            serde_json::json!([])
                        },
                "W01_INITIAL_ALLOCATION",
            )?;
        }
    }
    // Inputs::genesis is the established native loader; hold every byte it reads
    // and the exact native helper before calling it. No privacy plan is parsed.
    for file in [
        "profile/crypto-profile.json",
        "profile/crypto-lock.json",
        "profile/verification-key.bin",
        "profile/Cargo.lock",
        "engine-genesis.json",
    ] {
        pinned(&mut guard, &plan.run_directory, &manifest, file, MAX_FILE)?;
    }
    let helper = plan.run_directory.join("bin/cec-engine-observer");
    owner_path(&plan.run_directory, &helper, false)?;
    guard.hold(
        &helper,
        MAX_FILE,
        true,
        Some(id(field(&manifest["binaries"]["helper"], "sha256")?)?),
    )?;
    within(&plan.export_directory, &plan.history.directory)?;
    for height in 1..=plan.history.height {
        for name in [
            format!("block-{height}.json"),
            format!("commit-{height}.json"),
        ] {
            need(
                public_files
                    .iter()
                    .any(|(p, _)| p == &plan.history.directory.join(&name)),
                "W01_HISTORY_ALLOWLIST",
            )?;
        }
    }
    let inputs = Inputs {
        plan: Plan {
            schema: "cec-wallet-privacy-scan-plan-v1".into(),
            run_directory: plan.run_directory.clone(),
            run_manifest_sha256: plan.run_manifest_sha256.clone(),
            export_directory: plan.export_directory.clone(),
            export_report_sha256: plan.export_report_sha256.clone(),
            wallets: Vec::new(),
            history: History::Signed {
                directory: plan.history.directory.clone(),
                height: plan.history.height,
            },
            output_file: plan.output_file.clone(),
        },
        run_id: plan.run_id.clone(),
        manifest,
        files: public_files,
        publication: None,
        namespace: None,
        collector_loss: None,
    };
    guard.recheck()?;
    let _silence = SilenceStderr::new()?;
    let genesis = inputs.genesis()?;
    let replay = check(
        VerifiedReplay::replay(
            &genesis,
            &helper,
            &plan.run_directory.join("engine-genesis.json"),
            &plan.history.directory,
            plan.history.height,
        ),
        "W01_NATIVE_REPLAY",
    )?;
    let ledger = replay.ledger();
    replay_context(
        &plan,
        ledger.height(),
        ledger.state_hash(),
        replay.native_tip(),
        ledger.context().profile,
        ledger.context().config,
    )?;
    let mut wallets = Vec::new();
    let mut wallet_networks = BTreeSet::new();
    for source in &sources {
        let wallet = check(
            Wallet::open(&source.wallet_directory, &source.keyring_directory),
            "W01_WALLET_OPEN",
        )?;
        // Compare in memory, never serialize seeds or their digests.
        need(
            wallets
                .iter()
                .all(|w: &Wallet| w.disk.seed != wallet.disk.seed),
            "W01_REUSED_SEED",
        )?;
        wallet_networks.insert(wallet.disk.network);
        wallets.push(wallet);
    }
    need(wallet_networks.len() == 1, "W01_WALLET_NETWORK")?;
    guard.recheck()?;
    let mut results = Vec::new();
    for (index, action) in plan.actions.iter().enumerate() {
        let request = check(
            PaymentRequest::from_address(
                field(&requests[index], "address")?,
                &ledger.context().network,
                40,
            ),
            "W01_REQUEST",
        )?;
        results.push(verify_action(
            index,
            action,
            &wallets[2 * index],
            &wallets[2 * index + 1],
            &request,
            &genesis,
            ledger,
        )?);
    }
    guard.recheck()?;
    for w in &wallets {
        check(w.store.check_current(), "W01_WALLET_CHANGED")?;
    }
    let output_root = evidence_root.join("p6-workload-values");
    need(
        check(output_root.canonicalize(), "W01_OUTPUT_PATH")? == output_root,
        "W01_OUTPUT_PATH",
    )?;
    private(&output_root, true)?;
    within(
        &output_root,
        plan.output_file
            .parent()
            .ok_or(Failure("W01_OUTPUT_PATH"))?,
    )
    .or_else(|e| {
        if plan.output_file.parent() == Some(output_root.as_path()) {
            Ok(())
        } else {
            Err(e)
        }
    })?;
    let parent = plan
        .output_file
        .parent()
        .ok_or(Failure("W01_OUTPUT_PATH"))?;
    private(parent, true)?;
    need(
        plan.output_file.is_absolute()
            && plan.output_file.file_name().is_some()
            && plan
                .output_file
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "W01_OUTPUT_PATH",
    )?;
    let mut result = serde_json::json!({"schema":"cec-w01-private-values-result-v1", "status":"PASS",
        "run_id":plan.run_id,"profile_id_hex":plan.profile_id_hex,"config_hash_hex":plan.config_hash_hex,
        "plan_sha256":hex::encode(expected_plan),"run_manifest_sha256":plan.run_manifest_sha256,
        "export_report_sha256":plan.export_report_sha256,"export_identity_sha256":plan.export_identity.sha256,
        "source_sha256":hex::encode(Sha256::digest(include_bytes!("workload_value_tests.rs"))),
        "privacy_helper_source_sha256":hex::encode(Sha256::digest(include_bytes!("privacy_scan_tests.rs"))),
        "verifier_binary_sha256":plan.verifier_binary_sha256,
        "verified_height":ledger.height(),"verified_state_hash_hex":hex::encode(ledger.state_hash()),
        "native_tip_hex":hex::encode(replay.native_tip()),"wallets_checked":wallets.len(),"actions":results,
        "wallet_histories_unchanged":true,"timing_outcomes_unchanged":true,
        "limits":["W01_one_genesis_input_two_positive_outputs_only","not_a_privacy_scan_or_A5_verdict",
        "postrun_inclusion_does_not_change_observation_cutoffs","unprepared_output_values_unavailable"]});
    let mut output = check(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&plan.output_file),
        "W01_OUTPUT_IO",
    )?;
    let write = |file: &mut File, value: &Value| -> ScanResult<()> {
        let raw = check(serde_json::to_vec_pretty(value), "W01_OUTPUT_ENCODING")?;
        need(raw.len() <= 64 * 1024, "W01_OUTPUT_LIMIT")?;
        check(
            file.write_all(&raw).and_then(|_| file.sync_all()),
            "W01_OUTPUT_IO",
        )
    };
    write(&mut output, &result)?;
    if let Err(error) = guard.recheck() {
        result["status"] = serde_json::json!("FAIL");
        result["wallet_histories_unchanged"] = serde_json::json!(false);
        check(
            output.set_len(0).and_then(|_| output.rewind()),
            "W01_OUTPUT_IO",
        )?;
        write(&mut output, &result)?;
        return Err(error);
    }
    check(
        File::open(parent).and_then(|f| f.sync_all()),
        "W01_OUTPUT_IO",
    )?;
    Ok(())
}

#[test]
#[ignore = "explicit owner-only W01 plan; signed replay and read-only retained wallets"]
fn actual_closed_w01_private_value_verification() {
    let result = (|| {
        let path = std::env::var_os("CEC_W01_VALUE_PLAN").ok_or(Failure("W01_PLAN_REQUIRED"))?;
        let hash = std::env::var("CEC_W01_VALUE_PLAN_SHA256")
            .map_err(|_| Failure("W01_PLAN_HASH_REQUIRED"))?;
        execute(Path::new(&path), id(&hash)?)
    })();
    if let Err(error) = result {
        panic!("{}", error.0);
    }
    println!("W01_PRIVATE_VALUES_VERIFIED");
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::{
        note::{NoteVersion, RandomSeed, Rho},
        value::NoteValue,
    };
    use std::os::unix::fs::PermissionsExt;

    fn public_plan() -> ValuePlan {
        ValuePlan {
            schema: "cec-w01-private-values-plan-v1".into(),
            verifier_binary_sha256: "a".repeat(64),
            run_directory: "/public/run".into(),
            run_id: "a".repeat(32),
            run_manifest_sha256: "b".repeat(64),
            profile_id_hex: hex::encode(cec_crypto::reference_profile_id()),
            config_hash_hex: "c".repeat(64),
            export_directory: "/public/export".into(),
            export_report_sha256: "d".repeat(64),
            export_identity: Reference {
                path: "/public/export/identity.json".into(),
                sha256: "e".repeat(64),
            },
            workload: Reference {
                path: "/public/workload.json".into(),
                sha256: "f".repeat(64),
            },
            benchmark_name: "w01-public-fixture".into(),
            history: SignedHistory {
                directory: "/public/export/history".into(),
                height: 4,
                state_hash_hex: "1".repeat(64),
                native_tip_hex: "2".repeat(64),
            },
            actions: (0..7)
                .map(|i| Action {
                    sample: if i == 0 { "warmup" } else { "measured" }.into(),
                    sender: format!("sender{i}"),
                    recipient: format!("recipient{i}"),
                    tx_id_hex: Some(hex::encode([i as u8; 32])),
                    outcome: "PASS".into(),
                })
                .collect(),
            output_file: "/public/result.json".into(),
        }
    }
    fn public_notes(value: u64, scope: Scope) -> (FullViewingKey, BTreeMap<Id, OwnedNote>) {
        // Deterministic artificial native notes only: no proof or private run.
        let key = SpendingKey::from_bytes([7; 32]).unwrap();
        let viewing = FullViewingKey::from(&key);
        let address = viewing.address_at(0u32, scope);
        let rho = Rho::from_bytes(&[0; 32]).unwrap();
        let seed = RandomSeed::from_bytes([9; 32], &rho).unwrap();
        let note = Note::from_parts(
            address,
            NoteValue::from_raw(value),
            rho,
            seed,
            NoteVersion::V3,
        )
        .unwrap();
        let commitment = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        let mut notes = BTreeMap::new();
        collect_notes(
            &mut notes,
            &viewing,
            [4; 32],
            &[commitment, [0; 32]],
            vec![ReceivedNote {
                action_index: 0,
                note,
                address,
                memo: [0; 512],
            }],
            Some(0),
        )
        .expect("PUBLIC_NOTE");
        (viewing, notes)
    }
    #[test]
    fn w01_exact_native_note_amount_scope_and_origin() {
        let (key, notes) = public_notes(59, Scope::Internal);
        assert!(exact_note(&notes, &[4; 32], 59, &key, Scope::Internal, None).is_ok());
        assert!(exact_note(&notes, &[4; 32], 58, &key, Scope::Internal, None).is_err());
        assert!(exact_note(&notes, &[3; 32], 59, &key, Scope::Internal, None).is_err());
        assert!(exact_note(&notes, &[4; 32], 59, &key, Scope::External, None).is_err());
        let (recipient, received) = public_notes(40, Scope::External);
        assert!(
            exact_note(
                &received,
                &[4; 32],
                40,
                &recipient,
                Scope::External,
                Some(recipient.address_at(0u32, Scope::External))
            )
            .is_ok()
        );
        assert!(
            exact_note(
                &received,
                &[4; 32],
                40,
                &recipient,
                Scope::External,
                Some(recipient.address_at(1u32, Scope::External))
            )
            .is_err()
        );
    }
    #[test]
    fn w01_rejects_corrupt_native_commitment_and_duplicate_positive_output() {
        let (key, mut notes) = public_notes(59, Scope::Internal);
        notes.values_mut().next().unwrap().commitment = [0; 32];
        assert!(exact_note(&notes, &[4; 32], 59, &key, Scope::Internal, None).is_err());
        let (_, mut notes) = public_notes(59, Scope::Internal);
        let (_, extra) = public_notes(58, Scope::Internal);
        notes.extend(extra);
        assert!(exact_note(&notes, &[4; 32], 59, &key, Scope::Internal, None).is_err());
    }
    #[test]
    fn w01_plan_requires_distinct_independent_current_profile() {
        let mut p = public_plan();
        assert!(shape(&p).is_ok());
        p.actions[1].sender = p.actions[0].sender.clone();
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.profile_id_hex = "0".repeat(64);
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.actions[3].sample = "warmup".into();
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.actions[3].tx_id_hex = p.actions[2].tx_id_hex.clone();
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.actions[0].outcome = "TIMED_OUT".into();
        assert!(shape(&p).is_err());
    }

    #[test]
    fn w01_versioned_plan_decoder_rejects_unknown_fields_and_missing_bindings() {
        let p = public_plan();
        let mut value = serde_json::json!({"schema":p.schema,"verifier_binary_sha256":p.verifier_binary_sha256,
            "run_directory":p.run_directory,"run_id":p.run_id,"run_manifest_sha256":p.run_manifest_sha256,
            "profile_id_hex":p.profile_id_hex,"config_hash_hex":p.config_hash_hex,"export_directory":p.export_directory,
            "export_report_sha256":p.export_report_sha256,"export_identity":{"path":p.export_identity.path,"sha256":p.export_identity.sha256},
            "workload":{"path":p.workload.path,"sha256":p.workload.sha256},"benchmark_name":p.benchmark_name,
            "history":{"directory":p.history.directory,"height":p.history.height,"state_hash_hex":p.history.state_hash_hex,
            "native_tip_hex":p.history.native_tip_hex},"output_file":p.output_file,"actions":p.actions.iter().map(|a|
                serde_json::json!({"sample":a.sample,"sender":a.sender,"recipient":a.recipient,"tx_id_hex":a.tx_id_hex,"outcome":a.outcome})).collect::<Vec<_>>()});
        let parsed: ValuePlan =
            serde_json::from_value(value.clone()).unwrap_or_else(|_| panic!("PUBLIC_PLAN"));
        assert!(shape(&parsed).is_ok());
        value["allow_failed_closeout"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ValuePlan>(value.clone()).is_err());
        value
            .as_object_mut()
            .unwrap()
            .remove("allow_failed_closeout");
        value["actions"][1]["depends_on"] = serde_json::json!(0);
        assert!(serde_json::from_value::<ValuePlan>(value.clone()).is_err());
        value["actions"][1]
            .as_object_mut()
            .unwrap()
            .remove("depends_on");
        value
            .as_object_mut()
            .unwrap()
            .remove("verifier_binary_sha256");
        assert!(serde_json::from_value::<ValuePlan>(value).is_err());
    }
    #[test]
    fn w01_censored_prepared_and_failed_actions_never_become_timing_pass() {
        let mut p = public_plan();
        for result in [
            "TIMED_OUT",
            "POLL_LIMIT",
            "ACTION_FAILED",
            "LOCAL_REJECTED",
            "PREPARED_NOT_SUBMITTED",
            "INTERRUPTED_UNKNOWN",
        ] {
            p.actions[1].outcome = result.into();
            assert!(shape(&p).is_ok());
            assert!(
                disposition(&p.actions[1], true, true)
                    .is_ok_and(|v| v == "INCLUDED_LATER_OR_CENSORED_TIMING_UNCHANGED")
            );
            assert!(
                disposition(&p.actions[1], false, true)
                    .is_ok_and(|v| v == "PREPARED_NOT_INCLUDED_VALUES_VERIFIED_NO_WITNESS_CLAIM")
            );
            assert!(
                disposition(&p.actions[1], false, false)
                    .is_ok_and(|v| v == "NOT_PREPARED_OUTPUT_VALUES_NOT_CHECKED")
            );
            assert_eq!(p.actions[1].outcome, result);
        }
        assert!(disposition(&p.actions[0], false, true).is_err());
    }
    #[test]
    fn w01_warmup_uses_setup_observation_position_without_fabricated_index() {
        // The genuine driver's serialized reference::Observation identifies
        // setup warmup by its array position and sample, and has no index.
        // Measured reducer rows have their distinct explicit index field.
        let p = public_plan();
        let row = serde_json::json!({
            "sample": "warmup", "outcome": "PASS", "tx_id_hex": p.actions[0].tx_id_hex
        });
        assert!(action_context(&p.actions[0], &row, 0, true).is_ok());
        assert!(action_context(&p.actions[0], &row, 1, true).is_err());
        assert!(action_context(&p.actions[0], &row, 0, false).is_err());
        for (field, value) in [
            ("sample", serde_json::json!("measured")),
            ("sample", serde_json::Value::Null),
            ("outcome", serde_json::json!("TIMED_OUT")),
            ("tx_id_hex", serde_json::json!("f".repeat(64))),
            ("tx_id_hex", serde_json::Value::Null),
            ("index", serde_json::json!(0)),
            ("index", serde_json::json!(1)),
        ] {
            let mut changed = row.clone();
            changed[field] = value;
            assert!(action_context(&p.actions[0], &changed, 0, true).is_err());
        }
        let measured = serde_json::json!({
            "index": 1, "outcome": "PASS", "tx_id_hex": p.actions[1].tx_id_hex
        });
        assert!(action_context(&p.actions[1], &measured, 1, false).is_ok());
        assert!(action_context(&p.actions[1], &measured, 2, false).is_err());
        let mut missing = measured.clone();
        missing.as_object_mut().unwrap().remove("index");
        assert!(action_context(&p.actions[1], &missing, 1, false).is_err());
    }

    #[test]
    fn w01_action_and_signed_history_context_are_exact() {
        let p = public_plan();
        let mut row =
            serde_json::json!({"index":1,"outcome":"PASS","tx_id_hex":p.actions[1].tx_id_hex});
        assert!(action_context(&p.actions[1], &row, 1, false).is_ok());
        row["tx_id_hex"] = serde_json::json!("f".repeat(64));
        assert!(action_context(&p.actions[1], &row, 1, false).is_err());
        let profile = cec_crypto::reference_profile_id();
        assert!(replay_context(&p, 4, [0x11; 32], [0x22; 32], profile, [0xcc; 32]).is_ok());
        for case in 0..5 {
            let mut args = (4, [0x11; 32], [0x22; 32], profile, [0xcc; 32]);
            match case {
                0 => args.0 = 3,
                1 => args.1 = [3; 32],
                2 => args.2 = [3; 32],
                3 => args.3 = [3; 32],
                _ => args.4 = [3; 32],
            }
            assert!(replay_context(&p, args.0, args.1, args.2, args.3, args.4).is_err());
        }
    }
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let mut nonce = [0u8; 16];
            OsRng.fill_bytes(&mut nonce);
            let path =
                std::env::temp_dir().join(format!("cec-w01-public-values-{}", hex::encode(nonce)));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            f.write_all(bytes).unwrap();
            path
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn w01_held_context_detects_mutation_symlinks_and_empty_lock_replacement() {
        let s = Scratch::new();
        s.file("operation.lock", b"");
        let path = s.file("input.json", b"{}");
        let mut g = Guard::new(&s.0).unwrap_or_else(|e| panic!("{}", e.0));
        assert!(g.hold(&path, 10, true, None).is_ok());
        assert!(g.recheck().is_ok());
        fs::write(&path, b"[]").unwrap();
        assert!(g.recheck().is_err());
        fs::write(&path, b"{}").unwrap();
        fs::rename(s.0.join("operation.lock"), s.0.join("old.lock")).unwrap();
        s.file("operation.lock", b"");
        assert!(g.recheck().is_err());
        let link = s.0.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(snapshot(&link, 10, true).is_err());
        let ancestor = s.0.join("alias");
        std::os::unix::fs::symlink(&s.0, &ancestor).unwrap();
        assert!(snapshot(&ancestor.join("input.json"), 10, true).is_err());
    }
    #[test]
    fn w01_live_pid_and_active_lease_are_rejected() {
        let s = Scratch::new();
        let path = s.file("operation.lock", b"");
        let mut g = Guard::new(&s.0).unwrap_or_else(|e| panic!("{}", e.0));
        g.pid(&serde_json::json!(std::process::id()))
            .unwrap_or_else(|e| panic!("{}", e.0));
        assert!(g.recheck().is_err());
        drop(g);
        let f = File::open(path).unwrap();
        assert_eq!(
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(Guard::new(&s.0).is_err());
    }

    #[test]
    fn w01_actual_public_verifier_image_fits_held_image_bound() {
        let path = std::env::current_exe().unwrap();
        let size = fs::metadata(&path).unwrap().len();
        assert!(size <= 1024 * 1024 * 1024);
        let (raw, _) =
            snapshot(&path, 1024 * 1024 * 1024, false).unwrap_or_else(|e| panic!("{}", e.0));
        assert_eq!(raw.len() as u64, size);
        if size > 256 * 1024 * 1024 {
            assert!(snapshot(&path, 256 * 1024 * 1024, false).is_err());
        }
    }

    #[test]
    fn w01_public_closed_collection_control_and_negatives() {
        let scratch = Scratch::new();
        scratch.file("operation.lock", b"");
        let plan = public_plan();
        let unit = format!("cec-bench-concurrent-{}.service", plan.benchmark_name);
        let uid = unsafe { libc::geteuid() };
        let result = serde_json::json!({"schema":"cec-concurrent-supervisor-v1","status":"PASS",
            "run_id":plan.run_id,"manifest_sha256":plan.run_manifest_sha256,"driver_exit_code":0,
            "cleanup_failure_codes":[],"stopped":{"status":"STOPPED","history_preserved":true,"process_records":8},
            "namespace_lease_released":true,"resource_contract_before":{"unit":unit,
            "relative_path":format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}")},
            "namespace_census":{"identities":[{"pid":2147483500u64,"start_ticks":1,"exit_code":0,"identity_absent":true}],
            "identities_absent":1,"only_outer_and_wrapper_ancestors_live":true,"live_cgroup_pids":[]},
            "lifecycle_task_io":{"complete":true,"direct_children":[{"pid":2147483500u64,"start_ticks":1,
            "terminal":"WAIT4_REAPED","exit_code":0}],"adopted_children":[]}});
        let closeout = serde_json::json!({"schema":"cec-concurrent-closeout-v1","status":"PASS",
            "run_id":plan.run_id,"result_sha256":"f".repeat(64),"supervisor_result_status":"PASS",
            "lifecycle_accounting_complete":true,"resource_accounting_disposition":"MATCHING_LIFECYCLE_ACCOUNTING",
            "unit":{"populated":false,"properties":{"Id":unit,"MainPID":"0","ActiveState":"inactive"}}});
        let mut guard = Guard::new(&scratch.0).unwrap_or_else(|e| panic!("{}", e.0));
        assert!(closed(&mut guard, &plan, &result, &closeout, &"f".repeat(64)).is_ok());
        for case in 0..7 {
            let mut r = result.clone();
            let mut c = closeout.clone();
            match case {
                0 => r["status"] = serde_json::json!("FAIL"),
                1 => r["failure_code"] = serde_json::json!("FAILED_NATIVE_RUN"),
                2 => r["namespace_lease_released"] = serde_json::json!(false),
                3 => {
                    r["namespace_census"]["identities"][0]["identity_absent"] =
                        serde_json::json!(false)
                }
                4 => c["result_sha256"] = serde_json::json!("e".repeat(64)),
                5 => {
                    r["lifecycle_task_io"]["direct_children"][0]["terminal"] =
                        serde_json::json!("RUNNING")
                }
                _ => c["unit"]["properties"]["MainPID"] = serde_json::json!("42"),
            }
            assert!(closed(&mut guard, &plan, &r, &c, &"f".repeat(64)).is_err());
        }
    }
}
