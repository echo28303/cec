//! Explicit offline W05 verification. No production feature or wallet mutation.
//! Monetary values, decrypted notes and journals never implement public output.
use super::*;

const JSON_MAX: usize = 32 * 1024 * 1024;
const ACTIONS: usize = 61;
const RUNS: usize = 8;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Reference {
    path: PathBuf,
    sha256: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Action {
    sample: String,
    sender: String,
    recipient: String,
    #[serde(deserialize_with = "required_option")]
    tx_id_hex: Option<String>,
    outcome: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedHistory {
    directory: PathBuf,
    height: u64,
    state_hash_hex: String,
    native_tip_hex: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RunArtifacts {
    wrapper_sha256: String,
    reference_sha256: String,
    trace_sha256: String,
    summary_sha256: String,
    setup_sha256: String,
    resources_sha256: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RunPlan {
    formal_order: u8,
    kind: String,
    mode: String,
    repetition: u8,
    run_directory: PathBuf,
    run_id: String,
    run_manifest_sha256: String,
    profile_id_hex: String,
    config_hash_hex: String,
    export_directory: PathBuf,
    export_report_sha256: String,
    export_identity: Reference,
    benchmark_name: String,
    artifacts: RunArtifacts,
    history: SignedHistory,
    actions: Vec<Action>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ValuePlan {
    schema: String,
    experiment: String,
    verifier_binary_sha256: String,
    current_build_descriptor: Reference,
    common_workload: Reference,
    runs: Vec<RunPlan>,
    output_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CargoProfileBinding {
    profile: String,
    locked: bool,
    source_sha256: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListingBinding {
    path: PathBuf,
    sha256: String,
    selector: String,
    arguments: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentArtifacts {
    concurrent: Reference,
    network: Reference,
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct TraceProvenance {
    executing_binary_sha256: String,
    embedded_source_sha256: BTreeMap<String, String>,
    compiler_and_features: String,
    concurrent_module_sha256: String,
    concurrent_records_sha256: String,
    concurrent_workers_sha256: String,
    concurrent_entry_sha256: String,
    concurrent_plan_schema_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildDescriptor {
    schema: String,
    source_commit: String,
    source_tree: String,
    profile_id_hex: String,
    verifier_binary: Reference,
    source_sha256: BTreeMap<String, String>,
    cargo_profile: CargoProfileBinding,
    features: Vec<String>,
    test_listing: ListingBinding,
    component_results: Vec<Reference>,
    current_artifacts: CurrentArtifacts,
    expected_trace_provenance: TraceProvenance,
    scope: String,
}

fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn git_id(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
fn shape(plan: &ValuePlan) -> ScanResult<()> {
    need(
        plan.schema == "cec-w05-private-values-plan-v1"
            && plan.experiment == "A5_W05_SUSTAINED_ADMISSION"
            && plan.runs.len() == RUNS,
        "W05_PLAN_SHAPE",
    )?;
    for value in [
        &plan.verifier_binary_sha256,
        &plan.current_build_descriptor.sha256,
        &plan.common_workload.sha256,
    ] {
        id(value)?;
    }
    need(
        plan.current_build_descriptor.path.is_absolute() && plan.common_workload.path.is_absolute(),
        "W05_REFERENCE_PATH",
    )?;
    let expected = [
        (1, "real_wallet", "cec", 1),
        (2, "real_wallet", "bft-control", 1),
        (3, "real_wallet", "bft-control", 2),
        (4, "real_wallet", "cec", 2),
        (5, "consensus_only", "bft-control", 1),
        (6, "consensus_only", "cec", 1),
        (7, "consensus_only", "cec", 2),
        (8, "consensus_only", "bft-control", 2),
    ];
    let mut run_ids = BTreeSet::new();
    let mut configs = BTreeSet::new();
    for (run, (order, kind, mode, repetition)) in plan.runs.iter().zip(expected) {
        need(
            (
                run.formal_order,
                run.kind.as_str(),
                run.mode.as_str(),
                run.repetition,
            ) == (order, kind, mode, repetition)
                && name(&run.benchmark_name)
                && run.run_directory.is_absolute()
                && run.export_directory.is_absolute()
                && run.export_identity.path.is_absolute()
                && run.run_id.len() == 32
                && run
                    .run_id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && run_ids.insert(&run.run_id)
                && configs.insert(&run.config_hash_hex)
                && run.actions.len() == ACTIONS
                && (1..=4096).contains(&run.history.height),
            "W05_RUN_SHAPE",
        )?;
        for value in [
            &run.run_manifest_sha256,
            &run.profile_id_hex,
            &run.config_hash_hex,
            &run.export_report_sha256,
            &run.export_identity.sha256,
            &run.artifacts.wrapper_sha256,
            &run.artifacts.reference_sha256,
            &run.artifacts.trace_sha256,
            &run.artifacts.summary_sha256,
            &run.artifacts.setup_sha256,
            &run.artifacts.resources_sha256,
            &run.history.state_hash_hex,
            &run.history.native_tip_hex,
        ] {
            id(value)?;
        }
        need(
            id(&run.profile_id_hex)? == cec_crypto::reference_profile_id(),
            "W05_PROFILE",
        )?;
        let mut txs = BTreeSet::new();
        for (index, action) in run.actions.iter().enumerate() {
            need(
                action.sample == if index == 0 { "warmup" } else { "measured" }
                    && action.sender == format!("s{index:02}")
                    && action.recipient == if index == 0 { "r00" } else { "r-measured" }
                    && outcome(&action.outcome),
                "W05_ACTION_SHAPE",
            )?;
            if let Some(tx) = &action.tx_id_hex {
                need(txs.insert(id(tx)?), "W05_REUSED_TRANSACTION")?;
            }
            need(
                action.outcome != "PASS" || action.tx_id_hex.is_some(),
                "W05_FALSE_PASS",
            )?;
        }
        need(
            run.actions[0].outcome == "PASS" && run.actions[0].tx_id_hex.is_some(),
            "W05_WARMUP_REQUIRED",
        )?;
    }
    need(
        run_ids.len() == RUNS && configs.len() == RUNS,
        "W05_DISTINCT_RUNS",
    )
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
fn required_option<'de, D, T>(d: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(d)
}

// serde_json::Value otherwise accepts duplicate object keys. All W05 inputs
// are evidence, so reject duplicates before typed or semantic decoding.
fn strict_json(raw: &[u8]) -> serde_json::Result<Value> {
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Unique;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("unique-key JSON")
                }
                fn visit_bool<E: serde::de::Error>(
                    self,
                    v: bool,
                ) -> std::result::Result<Unique, E> {
                    Ok(Unique(Value::Bool(v)))
                }
                fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| Unique(Value::Number(n)))
                        .ok_or_else(|| E::custom("W05_JSON_NUMBER"))
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_string<E: serde::de::Error>(
                    self,
                    v: String,
                ) -> std::result::Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Unique, A::Error> {
                    let mut values = Vec::new();
                    while let Some(value) = a.next_element::<Unique>()? {
                        values.push(value.0);
                    }
                    Ok(Unique(Value::Array(values)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Unique, A::Error> {
                    let mut values = serde_json::Map::new();
                    while let Some((key, value)) = a.next_entry::<String, Unique>()? {
                        if values.insert(key, value.0).is_some() {
                            return Err(serde::de::Error::custom("W05_DUPLICATE_JSON"));
                        }
                    }
                    Ok(Unique(Value::Object(values)))
                }
            }
            d.deserialize_any(Visitor)
        }
    }
    serde_json::from_slice::<Unique>(raw).map(|value| value.0)
}
fn array<'a>(v: &'a Value, key: &str, max: usize) -> ScanResult<&'a [Value]> {
    let a = v[key].as_array().ok_or(Failure("W05_ARRAY"))?;
    need(a.len() <= max, "W05_ARRAY_LIMIT")?;
    Ok(a)
}
fn number(v: &Value) -> ScanResult<u64> {
    v.as_u64().ok_or(Failure("W05_INTEGER"))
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
        "W05_INPUT_IO",
    )?;
    let before = check(f.metadata(), "W05_INPUT_IO")?;
    need(
        before.is_file() && before.nlink() == 1 && before.len() <= maximum as u64,
        "W05_INPUT_BOUND",
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    check(
        (&mut f).take((maximum + 1) as u64).read_to_end(&mut raw),
        "W05_INPUT_IO",
    )?;
    let after = check(f.metadata(), "W05_INPUT_IO")?;
    let named = check(fs::symlink_metadata(path), "W05_INPUT_IO")?;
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
        "W05_INPUT_CHANGED",
    )?;
    Ok((raw, before))
}
fn owner_path(root: &Path, path: &Path, directory: bool) -> ScanResult<()> {
    within(root, path)?;
    private(root, true)?;
    let mut cursor = root.to_path_buf();
    for part in check(path.strip_prefix(root), "W05_SCOPE")?.components() {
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
            "W05_LEASE_IO",
        )?;
        let meta = check(lock.metadata(), "W05_LEASE_IO")?;
        need(
            meta.is_file() && meta.nlink() == 1 && meta.len() == 0,
            "W05_LEASE_SHAPE",
        )?;
        // SAFETY: flock operates only on this retained descriptor, without waiting.
        need(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0,
            "W05_ACTIVE_RUN",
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
        let run = self.lock_path.parent().ok_or(Failure("W05_SCOPE"))?;
        if owner && path.starts_with(run) {
            owner_path(run, path, false)?;
        }
        let (raw, meta) = snapshot(path, maximum, owner)?;
        let digest: Id = Sha256::digest(raw.as_slice()).into();
        need(expected.is_none_or(|e| e == digest), "W05_HASH_MISMATCH")?;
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
            strict_json(&self.hold(path, JSON_MAX, owner, expected)?),
            "W05_JSON",
        )
    }
    fn pid(&mut self, value: &Value) -> ScanResult<()> {
        let pid = number(value)?;
        need((2..=i32::MAX as u64).contains(&pid), "W05_PID")?;
        self.pids.insert(pid);
        Ok(())
    }
    fn recheck(&self) -> ScanResult<()> {
        need(
            identity(&check(self.lock.metadata(), "W05_LEASE_IO")?) == self.lock_identity
                && identity(&check(
                    fs::symlink_metadata(&self.lock_path),
                    "W05_LEASE_IO",
                )?) == self.lock_identity,
            "W05_LEASE_CHANGED",
        )?;
        for held in &self.held {
            let run = self.lock_path.parent().ok_or(Failure("W05_SCOPE"))?;
            if held.private && held.path.starts_with(run) {
                owner_path(run, &held.path, false)?;
            }
            let (raw, meta) = snapshot(&held.path, held.maximum, held.private)?;
            need(
                identity(&meta) == held.identity
                    && Sha256::digest(raw.as_slice()).as_slice() == held.digest,
                "W05_INPUT_CHANGED",
            )?;
        }
        for pid in &self.pids {
            need(
                !check(
                    Path::new("/proc").join(pid.to_string()).try_exists(),
                    "W05_PID_IO",
                )?,
                "W05_PROCESS_ACTIVE",
            )?;
        }
        if let Some(path) = &self.cgroup {
            need(
                !check(path.try_exists(), "W05_CGROUP_IO")?,
                "W05_CGROUP_PRESENT",
            )?;
        }
        Ok(())
    }
}

fn context(v: &Value, plan: &RunPlan, manifest_key: &str) -> ScanResult<()> {
    need(
        v["run_id"] == plan.run_id && v[manifest_key] == plan.run_manifest_sha256,
        "W05_RUN_CONTEXT",
    )
}
fn closed(
    guard: &mut Guard,
    plan: &RunPlan,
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
        "W05_CLOSED_COLLECTION_REQUIRED",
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
        "W05_CGROUP_IDENTITY",
    )?;
    guard.cgroup = Some(Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/')));
    let census = &result["namespace_census"];
    let rows = array(census, "identities", 1024)?;
    need(
        !rows.is_empty()
            && census["identities_absent"] == rows.len()
            && census["only_outer_and_wrapper_ancestors_live"] == true,
        "W05_CENSUS",
    )?;
    for row in rows {
        need(
            row["identity_absent"] == true
                && row["exit_code"].as_i64().is_some()
                && number(&row["start_ticks"])? > 0,
            "W05_TERMINAL_PROCESS",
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
                "W05_TERMINAL_PROCESS",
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
    need(positive.len() == 1, "W05_NOTE_COUNT")?;
    let note = positive[0];
    need(
        note.origin == *tx
            && note.note.value().inner() == value
            && viewing.scope_for_address(&note.note.recipient()) == Some(scope)
            && address.is_none_or(|a| a == note.note.recipient())
            && ExtractedNoteCommitment::from(note.note.commitment()).to_bytes() == note.commitment
            && note.note.nullifier(viewing).to_bytes() == note.nullifier,
        "W05_EXACT_NOTE",
    )?;
    Ok(note)
}
fn witness(note: &OwnedNote, ledger: &Ledger, spent_by: Option<&Id>) -> ScanResult<()> {
    let position = note.position.ok_or(Failure("W05_NOTE_POSITION"))?;
    let index = usize::try_from(position).map_err(|_| Failure("W05_NOTE_POSITION"))?;
    let commitment = ExtractedNoteCommitment::from(note.note.commitment());
    need(
        ledger.commitments().get(index) == Some(&note.commitment)
            && ledger.spends().get(&note.nullifier) == spent_by
            && check(ledger.tree().witness(position), "W05_WITNESS")?.root(commitment)
                == ledger.tree().root(),
        "W05_WITNESS",
    )
}
#[derive(Serialize)]
struct ActionResult {
    index: usize,
    sample: String,
    observed_outcome: String,
    prepared: bool,
    included_in_final_history: bool,
    output_values_verified: bool,
    amounts_and_witnesses_verified: bool,
    timing_outcome_unchanged: bool,
    disposition: &'static str,
}
struct VerifiedAction {
    result: ActionResult,
    tx: Option<Id>,
    input: Option<Id>,
}
fn disposition(action: &Action, included: bool, prepared: bool) -> ScanResult<&'static str> {
    need(
        action.outcome != "PASS" || included,
        "W05_PASS_MISSING_INCLUSION",
    )?;
    if prepared {
        need(action.tx_id_hex.is_some(), "W05_PREPARED_TX_REQUIRED")?;
    } else {
        need(
            action.tx_id_hex.is_none()
                && matches!(
                    action.outcome.as_str(),
                    "CLIENT_QUEUE_FULL" | "NOT_DISPATCHED_BEFORE_DEADLINE" | "LOCAL_REJECTED"
                ),
            "W05_UNPREPARED_DISPOSITION",
        )?;
    }
    Ok(if included {
        if action.outcome == "PASS" {
            "INCLUDED_VERIFIED"
        } else {
            "INCLUDED_LATER_OR_CENSORED_TIMING_UNCHANGED"
        }
    } else if prepared {
        "PREPARED_NOT_INCLUDED_VALUES_VERIFIED_NO_WITNESS_CLAIM"
    } else {
        "NOT_PREPARED_ZERO_OPERATION_VERIFIED"
    })
}

fn operation_count(prepared: bool, count: usize) -> ScanResult<()> {
    need(
        count == usize::from(prepared),
        "W05_PREPARED_OPERATION_COUNT",
    )
}

fn inventory(wallet: &Wallet, genesis: &Ledger) -> ScanResult<BTreeMap<Id, OwnedNote>> {
    let viewing = check(wallet.viewing_key(), "W05_VIEWING_KEY")?;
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
                "W05_GENESIS_NOTE",
            )?;
        }
    }
    Ok(notes)
}
struct ActionVerification<'a> {
    sender: &'a Wallet,
    recipient: &'a Wallet,
    request: &'a PaymentRequest,
    genesis: &'a ApplicationGenesis,
    ledger: &'a Ledger,
}

fn verify_action(
    index: usize,
    action: &Action,
    prepared_row: Option<&Value>,
    prepared: bool,
    verification: ActionVerification<'_>,
) -> ScanResult<VerifiedAction> {
    let ActionVerification {
        sender,
        recipient,
        request,
        genesis,
        ledger,
    } = verification;
    for w in [sender, recipient] {
        check(w.check_history(ledger), "W05_WALLET_HISTORY")?;
        need(!w.disk.seed_only_guard, "W05_GUARDED_WALLET")?;
        check(w.store.check_current(), "W05_WALLET_CHANGED")?;
    }
    need(
        sender.disk.seed != recipient.disk.seed
            && request.amount == 40
            && request.network == ledger.context().network
            && ledger.payment_context().fee == 1,
        "W05_REQUEST",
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
        "W05_INITIAL_INVENTORY",
    )?;
    let tx = action.tx_id_hex.as_deref().map(id).transpose()?;
    let operation = sender.disk.operations.first();
    operation_count(prepared, sender.disk.operations.len())?;
    if let (Some(known), Some(operation)) = (tx, operation) {
        need(operation.tx == known, "W05_ACTION_JOURNAL")?;
        if let Some(row) = prepared_row {
            need(
                row["bytes"].as_u64() == Some(operation.bytes.len() as u64)
                    && row["sha256"] == hex::encode(Sha256::digest(&operation.bytes))
                    && number(&row["readback_complete_ns"])? > 0,
                "W05_ACTION_JOURNAL",
            )?;
        } else {
            need(index == 0, "W05_PREPARED_BINDING")?;
        }
    } else if prepared || prepared_row.is_some() {
        return Err(Failure("W05_PREPARED_BINDING"));
    }
    let actual_tx = operation.map(|o| o.tx);
    need(
        sender.disk.receipts.iter().all(|r| Some(r.tx) == actual_tx),
        "W05_UNRELATED_SENDER_RECEIPT",
    )?;
    let included = actual_tx.is_some_and(|t| ledger.applied().contains_key(&t));
    let classification = disposition(action, included, prepared)?;
    let viewing = check(sender.viewing_key(), "W05_VIEWING_KEY")?;
    let recipient_viewing = check(recipient.viewing_key(), "W05_VIEWING_KEY")?;
    need(
        recipient_viewing.scope_for_address(&request.receiver) == Some(Scope::External),
        "W05_RECIPIENT",
    )?;
    // No unrelated payment may create positive notes for this action's sender.
    // The shared recipient is checked once against the union of included outputs.
    for entry in ledger.committed_payments() {
        if Some(*entry.payment().tx_id()) != actual_tx {
            let mut other = BTreeMap::new();
            check(
                collect_payment(
                    &mut other,
                    &viewing,
                    entry.payment().legacy().expect("LEGACY_FIXTURE_REQUIRED"),
                    Some(entry.first_position()),
                ),
                "W05_NOTE",
            )?;
            need(
                other.values().all(|n| n.note.value().inner() == 0),
                "W05_EXTRA_FUNDS",
            )?;
        }
    }
    if let Some(operation) = operation {
        let retried = check(sender.retry(&operation.tx), "W05_RETRY")?;
        need(
            retried.tx_id() == &operation.tx
                && retried.bytes() == operation.bytes
                && operation.state != OperationState::Conflicted
                && (operation.state != OperationState::Checkpointed || included),
            "W05_OPERATION_STATE",
        )?;
        let payment = check(
            genesis.crypto().verify_payment(
                &operation.bytes,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            ),
            "W05_NATIVE_PAYMENT",
        )?;
        need(
            payment.tx_id() == &operation.tx
                && payment.fee() == 1
                && operation.inputs == vec![initial[0].nullifier]
                && payment.nullifiers().contains(&initial[0].nullifier),
            "W05_EXACT_INPUT",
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
            "W05_EXACT_HISTORY_PAYMENT",
        )?;
        let mut change = BTreeMap::new();
        let mut received = BTreeMap::new();
        check(
            collect_payment(&mut change, &viewing, &payment, position),
            "W05_CHANGE_DECRYPT",
        )?;
        check(
            collect_payment(&mut received, &recipient_viewing, &payment, position),
            "W05_RECIPIENT_DECRYPT",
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
        need(change.action != received.action, "W05_DISTINCT_OUTPUTS")?;
        if included {
            witness(initial[0], ledger, Some(&operation.tx))?;
            witness(change, ledger, None)?;
            witness(received, ledger, None)?;
        } else {
            need(
                ledger.spends().get(&initial[0].nullifier).is_none(),
                "W05_UNEXPECTED_INPUT_SPEND",
            )?;
        }
    } else {
        need(
            ledger.spends().get(&initial[0].nullifier).is_none(),
            "W05_UNEXPECTED_INPUT_SPEND",
        )?;
    }
    for receipt in &sender.disk.receipts {
        let payment = check(
            verify_receipt(&genesis.crypto(), ledger, &receipt.bytes),
            "W05_RECEIPT",
        )?;
        need(
            Some(*payment.tx_id()) == actual_tx && *payment.tx_id() == receipt.tx,
            "W05_RECEIPT_CONTEXT",
        )?;
    }
    terminal_inventory(
        sender,
        genesis.ledger(),
        ledger,
        if included { 59 } else { 100 },
    )?;
    for w in [sender, recipient] {
        check(w.store.check_current(), "W05_WALLET_CHANGED")?;
    }
    Ok(VerifiedAction {
        result: ActionResult {
            index,
            sample: action.sample.clone(),
            observed_outcome: action.outcome.clone(),
            prepared,
            included_in_final_history: included,
            output_values_verified: prepared,
            amounts_and_witnesses_verified: included,
            timing_outcome_unchanged: true,
            disposition: classification,
        },
        tx: actual_tx,
        input: operation.map(|_| initial[0].nullifier),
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
        Some(id(hash.as_str().ok_or(Failure("W05_REFERENCE"))?)?),
    )
}
fn action_context(action: &Action, row: &Value, index: usize, warmup: bool) -> ScanResult<()> {
    need(
        row["outcome"] == action.outcome
            && row["tx_id_hex"]
                == serde_json::to_value(&action.tx_id_hex).map_err(|_| Failure("W05_ENCODING"))?,
        "W05_ACTION_CONTEXT",
    )?;
    if warmup {
        // Setup uses reference::Observation at position zero, not the
        // measured reducer's indexed ActionRecord representation.
        need(
            index == 0 && row.get("index").is_none() && row["sample"] == "warmup",
            "W05_WARMUP_CONTEXT",
        )?;
    } else {
        need(
            index > 0
                && row["index"] == index
                && row.get("prepared").is_some()
                && row.get("tx_id_hex").is_some(),
            "W05_ACTION_CONTEXT",
        )?;
    }
    Ok(())
}
fn replay_context(
    plan: &RunPlan,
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
        "W05_SIGNED_HISTORY_CONTEXT",
    )
}

fn retained_context(
    plan: &RunPlan,
    export: &Value,
    result: &Value,
    trace: &Value,
    setup: &Value,
) -> ScanResult<()> {
    let replay = &result["verified_replay"];
    let verified = &replay["verified"];
    need(
        replay["status"] == "PASS"
            && replay["validators"] == 4
            && replay["height"] == plan.history.height
            && verified["status"] == "VERIFIED_SIGNED_FULL_REPLAY"
            && verified["height"] == plan.history.height
            && verified["state_hash_hex"] == plan.history.state_hash_hex
            && verified["native_tip_hex"] == plan.history.native_tip_hex,
        "W05_RETAINED_REPLAY",
    )?;
    let frozen = &result["freezes"];
    let expected = &export["expected_trace_provenance"];
    id(field(export, "driver_binary_sha256")?)?;
    need(
        expected.is_object()
            && expected["embedded_source_sha256"].is_object()
            && expected["executing_binary_sha256"] == export["driver_binary_sha256"]
            && expected["compiler_and_features"] == "recorded_by_external_locked_build_manifest"
            && frozen["driver_sha256"] == export["driver_binary_sha256"]
            && frozen["expected_trace_provenance"] == *expected
            && frozen["profile"].is_object()
            && frozen["profile"] == export["profile"]
            && trace["provenance"] == *expected
            && setup["provenance"]
                == serde_json::json!({
            "executing_binary_sha256":expected["executing_binary_sha256"],
            "embedded_source_sha256":expected["embedded_source_sha256"],
            "compiler_and_features":expected["compiler_and_features"]}),
        "W05_RETAINED_BUILD",
    )
}

fn schedule_context(plan: &RunPlan, trace: &Value, setup: &Value) -> ScanResult<()> {
    let actions = array(trace, "actions", ACTIONS - 1)?;
    let warm = array(setup, "actions", ACTIONS)?;
    need(
        actions.len() == ACTIONS - 1 && warm.len() == ACTIONS,
        "W05_TRACE_POPULATION",
    )?;
    let start = number(&trace["arrival_start_ns"])?;
    let global = start
        .checked_add(150_000_000_000)
        .ok_or(Failure("W05_SCHEDULE"))?;
    need(
        start.checked_add(30_000_000_000) == trace["arrival_window_end_ns"].as_u64()
            && Some(global) == trace["global_drain_deadline_ns"].as_u64(),
        "W05_SCHEDULE",
    )?;
    for (i, action) in plan.actions.iter().enumerate() {
        let row = if i == 0 { &warm[0] } else { &actions[i - 1] };
        action_context(action, row, i, i == 0)?;
        if i > 0 {
            let scheduled = start
                .checked_add((i as u64 - 1) * 500_000_000)
                .ok_or(Failure("W05_SCHEDULE"))?;
            let deadline = scheduled
                .checked_add(120_000_000_000)
                .ok_or(Failure("W05_SCHEDULE"))?
                .min(global);
            need(
                row["scheduled_ns"] == scheduled && row["deadline_ns"] == deadline,
                "W05_SCHEDULE",
            )?;
        }
    }
    Ok(())
}

fn wrapper_context(wrapper: &Value, reference: &Path, kind: &str) -> ScanResult<()> {
    need(
        *wrapper
            == serde_json::json!({"schema":"cec-concurrent-load-plan-v3",
        "reference_plan_file":reference,"kind":kind,"measured_actions":60,
        "arrival_interval_ms":500,"offered_interval_ms":30000,"drain_seconds":120,"artifact_poll_interval_ms":1000,
        "history_poll_interval_ms":1000,"observer_roles":2,"retry_rounds":2}),
        "W05_WRAPPER_PLAN",
    )
}

fn supply(issued: u128, burned: u128, applied: usize, included: usize) -> ScanResult<()> {
    need(
        issued == 6100 && included <= ACTIONS && burned == included as u128 && applied == included,
        "W05_SUPPLY",
    )
}

fn terminal_inventory(
    wallet: &Wallet,
    genesis: &Ledger,
    ledger: &Ledger,
    expected: u64,
) -> ScanResult<()> {
    let mut notes = inventory(wallet, genesis)?;
    let viewing = check(wallet.viewing_key(), "W05_VIEWING_KEY")?;
    for entry in ledger.committed_payments() {
        check(
            collect_payment(
                &mut notes,
                &viewing,
                entry.payment().legacy().expect("LEGACY_FIXTURE_REQUIRED"),
                Some(entry.first_position()),
            ),
            "W05_TERMINAL_DECRYPT",
        )?;
    }
    let unspent: Vec<_> = notes
        .values()
        .filter(|n| n.note.value().inner() > 0 && !ledger.spends().contains_key(&n.nullifier))
        .collect();
    need(
        unspent.len() == usize::from(expected > 0)
            && unspent
                .first()
                .is_none_or(|n| n.note.value().inner() == expected),
        "W05_TERMINAL_INVENTORY",
    )?;
    for note in unspent {
        witness(note, ledger, None)?;
    }
    Ok(())
}

#[derive(Serialize)]
struct RunResult {
    formal_order: u8,
    kind: String,
    mode: String,
    repetition: u8,
    run_id: String,
    prepared_count: usize,
    included_count: usize,
    value_verified_count: usize,
    supply_verified: bool,
    distinct_inputs_verified: bool,
    exact_outputs_verified: bool,
    signed_replay_verified: bool,
    histories_unchanged: bool,
    action_results_sha256: String,
}

fn exact_keys(value: &Value, wanted: &[&str], code: &'static str) -> ScanResult<()> {
    let object = value.as_object().ok_or(Failure(code))?;
    need(
        object.keys().map(String::as_str).collect::<BTreeSet<_>>()
            == wanted.iter().copied().collect(),
        code,
    )
}

fn index_set(value: &Value, key: &str) -> ScanResult<BTreeSet<usize>> {
    let rows = array(value, key, 60)?;
    let mut set = BTreeSet::new();
    let mut prior = 0usize;
    for row in rows {
        let index = usize::try_from(number(row)?).map_err(|_| Failure("W05_CENSUS_INDEX"))?;
        need(
            (1..=60).contains(&index) && index > prior && set.insert(index),
            "W05_CENSUS_INDEX",
        )?;
        prior = index;
    }
    Ok(set)
}

fn census_context(trace: &Value, summary: &Value) -> ScanResult<()> {
    let left = &trace["producer_recipient_census"];
    let right = &summary["producer_recipient_census"];
    let keys = [
        "assigned_indices",
        "scheduler_rejected",
        "issuer_terminal_without_task",
        "task_received_indices",
        "task_received_late_nonactivated",
        "activated_indices",
        "task_received_activated_terminal",
    ];
    exact_keys(left, &keys, "W05_CENSUS_FIELDS")?;
    need(left == right, "W05_CENSUS_SUMMARY")?;
    let assigned = index_set(left, "assigned_indices")?;
    let rejected = index_set(left, "scheduler_rejected")?;
    let issuer = index_set(left, "issuer_terminal_without_task")?;
    let late = index_set(left, "task_received_late_nonactivated")?;
    let terminal = index_set(left, "task_received_activated_terminal")?;
    let received = index_set(left, "task_received_indices")?;
    let activated = index_set(left, "activated_indices")?;
    let mut partition = rejected.clone();
    partition.extend(&issuer);
    partition.extend(&late);
    partition.extend(&terminal);
    let received_partition = late.union(&terminal).copied().collect::<BTreeSet<_>>();
    need(
        assigned == (1..=60).collect()
            && [&rejected, &issuer, &late, &terminal]
                .iter()
                .enumerate()
                .all(|(i, a)| {
                    [&rejected, &issuer, &late, &terminal]
                        .iter()
                        .enumerate()
                        .all(|(j, b)| i == j || a.is_disjoint(b))
                })
            && partition == assigned
            && received == received_partition
            && activated == terminal,
        "W05_CENSUS_PARTITION",
    )?;
    let actions = array(trace, "actions", 60)?;
    need(actions.len() == 60, "W05_CENSUS_ACTIONS")?;
    for (offset, row) in actions.iter().enumerate() {
        let index = offset + 1;
        need(
            row.get("prepared").is_some() && row.get("tx_id_hex").is_some(),
            "W05_CENSUS_NULLABLE_FIELDS",
        )?;
        let prepared = !row["prepared"].is_null();
        let tx = row["tx_id_hex"].as_str();
        need(
            if rejected.contains(&index) {
                !prepared && tx.is_none() && row["outcome"] == "CLIENT_QUEUE_FULL"
            } else if issuer.contains(&index) {
                if row["outcome"] == "PREPARED_NOT_SUBMITTED" {
                    prepared && tx.is_some()
                } else {
                    !prepared
                        && tx.is_none()
                        && matches!(
                            row["outcome"].as_str(),
                            Some("NOT_DISPATCHED_BEFORE_DEADLINE" | "LOCAL_REJECTED")
                        )
                }
            } else {
                (late.contains(&index) || terminal.contains(&index)) && prepared && tx.is_some()
            },
            "W05_CENSUS_PREPARED",
        )?;
    }
    Ok(())
}

fn evidence_reference(value: &Value, code: &'static str) -> ScanResult<Reference> {
    let reference: Reference = check(serde_json::from_value(value.clone()), code)?;
    need(
        reference.path.is_absolute() && id(&reference.sha256).is_ok(),
        code,
    )?;
    Ok(reference)
}

fn source_hash<'a>(sources: &'a Value, path: &str) -> ScanResult<&'a str> {
    id(field(sources, path)?)?;
    field(sources, path)
}

fn source_map(value: &Value) -> ScanResult<()> {
    let values = value.as_object().ok_or(Failure("W05_SOURCE_MAP"))?;
    need((1..=4096).contains(&values.len()), "W05_SOURCE_MAP")?;
    for (path, digest) in values {
        let path = Path::new(path);
        need(
            !path.is_absolute()
                && !path.as_os_str().is_empty()
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                && path != Path::new(".local")
                && !path.starts_with(".local"),
            "W05_SOURCE_MAP",
        )?;
        id(digest.as_str().ok_or(Failure("W05_SOURCE_MAP"))?)?;
    }
    Ok(())
}

fn expected_v3_provenance(concurrent: &Value) -> ScanResult<TraceProvenance> {
    let sources = &concurrent["source_sha256"];
    let embedded = [
        (
            "examples/end_to_end.rs",
            "crates/cec-wallet/examples/end_to_end.rs",
        ),
        ("Cargo.lock", "Cargo.lock"),
        ("Cargo.toml", "Cargo.toml"),
        ("cec-wallet/Cargo.toml", "crates/cec-wallet/Cargo.toml"),
        ("crypto-profile.json", "artifacts/crypto-profile.json"),
        ("crypto-lock.json", "artifacts/crypto-lock.json"),
        ("cec-wallet/src/lib.rs", "crates/cec-wallet/src/lib.rs"),
        ("cec-wallet/src/cli.rs", "crates/cec-wallet/src/cli.rs"),
        (
            "cec-wallet/src/timings.rs",
            "crates/cec-wallet/src/timings.rs",
        ),
        (
            "cec-wallet/src/secret_store.rs",
            "crates/cec-wallet/src/secret_store.rs",
        ),
        ("cec-crypto/src/lib.rs", "crates/cec-crypto/src/lib.rs"),
        (
            "cec-crypto/src/timings.rs",
            "crates/cec-crypto/src/timings.rs",
        ),
        ("cec-ledger/src/lib.rs", "crates/cec-ledger/src/lib.rs"),
        (
            "cec-core/src/certificate.rs",
            "crates/cec-core/src/certificate.rs",
        ),
        ("cec-abci/src/genesis.rs", "crates/cec-abci/src/genesis.rs"),
        (
            "cec-abci/src/observer.rs",
            "crates/cec-abci/src/observer.rs",
        ),
        ("cec-api/src/http.rs", "crates/cec-api/src/http.rs"),
    ]
    .into_iter()
    .map(|(name, path)| Ok((name.to_owned(), source_hash(sources, path)?.to_owned())))
    .collect::<ScanResult<BTreeMap<_, _>>>()?;
    Ok(TraceProvenance {
        executing_binary_sha256: source_hash(&concurrent["binaries"]["driver"], "sha256")?
            .to_owned(),
        embedded_source_sha256: embedded,
        compiler_and_features: "recorded_by_external_locked_build_manifest".to_owned(),
        concurrent_module_sha256: source_hash(
            sources,
            "crates/cec-wallet/examples/concurrent_driver/mod.rs",
        )?
        .to_owned(),
        concurrent_records_sha256: source_hash(
            sources,
            "crates/cec-wallet/examples/concurrent_driver/records.rs",
        )?
        .to_owned(),
        concurrent_workers_sha256: source_hash(
            sources,
            "crates/cec-wallet/examples/concurrent_driver/workers.rs",
        )?
        .to_owned(),
        concurrent_entry_sha256: source_hash(
            sources,
            "crates/cec-wallet/examples/concurrent_load.rs",
        )?
        .to_owned(),
        concurrent_plan_schema_sha256: source_hash(
            sources,
            "crates/cec-wallet/examples/concurrent_driver/plan-v3.schema.json",
        )?
        .to_owned(),
    })
}

fn qualification_graph(
    descriptor: &BuildDescriptor,
    concurrent: &Value,
    network: &Value,
    qualification: &Value,
    cargo: &Value,
    cache: &Value,
) -> ScanResult<()> {
    exact_keys(
        concurrent,
        &[
            "binaries",
            "build_resources",
            "cargo",
            "compiler",
            "evidence",
            "feature_scope",
            "fix_scope",
            "git_head",
            "original_source_copy_verified",
            "owned_processes",
            "private_scratch_remaining",
            "profile",
            "recorded_utc",
            "required_evidence_sha256",
            "results",
            "runtime_resource_review",
            "schema",
            "source_review_sha256",
            "source_sha256",
            "state",
            "supersedes_for_native_use",
        ],
        "W05_CONCURRENT_FREEZE",
    )?;
    exact_keys(
        network,
        &[
            "binaries",
            "build_evidence_sha256",
            "guard_candidate_sha256",
            "profile",
            "schema",
            "source_sha256",
            "state",
        ],
        "W05_NETWORK_FREEZE",
    )?;
    exact_keys(
        &concurrent["evidence"],
        &[
            "cache_provenance",
            "cargo_artifacts",
            "component_qualification",
            "qualification",
            "source_archive",
            "source_disposition",
        ],
        "W05_CONCURRENT_EVIDENCE",
    )?;
    exact_keys(
        &concurrent["compiler"],
        &[
            "applicability",
            "compiled_source_commit",
            "dependency_cache_source_commit",
            "operational_source_commit",
            "origin_binding_path",
            "origin_binding_sha256",
            "toolchain_selection",
        ],
        "W05_CONCURRENT_COMPILER",
    )?;
    exact_keys(
        qualification,
        &[
            "accepted_freeze",
            "cache_provenance",
            "checkout",
            "failures",
            "final_headroom",
            "ignored_tests_are_not_acceptance",
            "native_execution",
            "native_network",
            "schema",
            "source_commit",
            "source_tree",
            "stages",
            "status",
            "worktree_clean",
        ],
        "W05_QUALIFICATION",
    )?;
    exact_keys(
        cargo,
        &[
            "artifacts",
            "cache_origin",
            "cache_provenance",
            "cargo_json_compiler_artifact_count",
            "cargo_json_fresh_artifact_count",
            "cargo_json_nonfresh_artifact_count",
            "compiler",
            "environment",
            "executables",
            "release_log",
            "release_log_sha256",
            "release_record",
            "release_record_sha256",
            "schema",
            "scope",
            "selected_runtime_and_test_images",
            "source_commit",
            "source_tree",
            "target_root",
            "top_level_binaries",
        ],
        "W05_CARGO_CENSUS",
    )?;
    exact_keys(
        cache,
        &[
            "cache_origin_commit",
            "copy_command",
            "destination",
            "files",
            "limits",
            "logical_bytes",
            "private_run_directories_copied",
            "producer_sha256",
            "recorded_utc",
            "schema",
            "shared_cross_tree_inodes",
            "source",
            "source_commit",
            "status",
        ],
        "W05_CACHE_PROVENANCE",
    )?;
    need(
        concurrent["schema"] == "cec-concurrent-load-build-review-v2"
            && concurrent["state"] == "COMPONENT_PASS_NATIVE_NOT_RUN"
            && concurrent["git_head"] == descriptor.source_commit
            && concurrent["compiler"]["compiled_source_commit"] == descriptor.source_commit
            && concurrent["compiler"]["operational_source_commit"] == descriptor.source_commit
            && concurrent["cargo"]["locked"] == true
            && concurrent["cargo"]["offline"] == true
            && concurrent["feature_scope"]["all_features_requested"] == false
            && concurrent["feature_scope"]["workspace_all_targets"] == true
            && network["schema"] == "cec-concurrent-network-freeze-v2"
            && network["state"] == "REVIEWED_LOCAL_BUILD"
            && qualification["schema"] == "cec-ironwood-final-source-qualification-results-v2"
            && qualification["status"] == "PASS"
            && qualification["native_execution"] == "NOT_RUN"
            && qualification["native_network"] == "NOT_RUN"
            && qualification["worktree_clean"] == true
            && qualification["accepted_freeze"] == false
            && qualification["ignored_tests_are_not_acceptance"] == true
            && qualification["failures"] == serde_json::json!([])
            && qualification["source_commit"] == descriptor.source_commit
            && qualification["source_tree"] == descriptor.source_tree
            && cargo["schema"] == "cec-ironwood-final-cargo-artifacts-v2"
            && cargo["source_commit"] == descriptor.source_commit
            && cargo["source_tree"] == descriptor.source_tree
            && cargo["environment"]["locked"] == true
            && cargo["environment"]["offline"] == true
            && cargo["environment"]["default_features"] == true
            && cargo["environment"]["all_features"] == false,
        "W05_BUILD_SOURCE_GRAPH",
    )?;
    let required = concurrent["required_evidence_sha256"]
        .as_object()
        .ok_or(Failure("W05_QUALIFICATION_STAGES"))?;
    need(
        required.len() == descriptor.component_results.len()
            && network["build_evidence_sha256"] == concurrent["required_evidence_sha256"],
        "W05_QUALIFICATION_STAGES",
    )?;
    for reference in &descriptor.component_results {
        let path = reference
            .path
            .to_str()
            .ok_or(Failure("W05_QUALIFICATION_STAGES"))?;
        need(
            required.get(path).and_then(Value::as_str) == Some(reference.sha256.as_str()),
            "W05_QUALIFICATION_STAGES",
        )?;
    }
    source_map(&concurrent["source_sha256"])?;
    source_map(&network["source_sha256"])?;
    need(
        concurrent["source_sha256"] == network["source_sha256"],
        "W05_SOURCE_MAP_MISMATCH",
    )?;
    exact_keys(
        &concurrent["profile"],
        &[
            "Cargo.lock",
            "Cargo.toml",
            "artifacts/crypto-lock.json",
            "artifacts/crypto-profile.json",
            "artifacts/verification-key.bin",
            "crates/cec-wallet/Cargo.toml",
        ],
        "W05_CONCURRENT_PROFILE",
    )?;
    exact_keys(
        &network["profile"],
        &[
            "Cargo.lock",
            "artifacts/crypto-lock.json",
            "artifacts/crypto-profile.json",
            "artifacts/verification-key.bin",
        ],
        "W05_NETWORK_PROFILE",
    )?;
    for (path, expected) in &descriptor.source_sha256 {
        id(expected)?;
        need(
            source_hash(&concurrent["source_sha256"], path)? == expected,
            "W05_VERIFIER_SOURCE_MAP",
        )?;
    }
    for (path, expected) in &descriptor.cargo_profile.source_sha256 {
        id(expected)?;
        need(
            source_hash(&concurrent["profile"], path)? == expected
                && source_hash(&concurrent["source_sha256"], path)? == expected,
            "W05_PROFILE_MAP",
        )?;
    }
    for (path, expected) in network["profile"]
        .as_object()
        .ok_or(Failure("W05_NETWORK_PROFILE"))?
    {
        let expected = expected.as_str().ok_or(Failure("W05_NETWORK_PROFILE"))?;
        id(expected)?;
        need(
            source_hash(&concurrent["profile"], path)? == expected,
            "W05_NETWORK_PROFILE",
        )?;
    }
    need(
        expected_v3_provenance(concurrent)? == descriptor.expected_trace_provenance,
        "W05_TRACE_PROVENANCE",
    )?;
    exact_keys(
        &concurrent["binaries"],
        &["driver", "test_harness"],
        "W05_CONCURRENT_BINARIES",
    )?;
    for role in ["driver", "test_harness"] {
        exact_keys(
            &concurrent["binaries"][role],
            &["bytes", "path", "sha256"],
            "W05_CONCURRENT_BINARIES",
        )?;
        id(field(&concurrent["binaries"][role], "sha256")?)?;
        need(
            concurrent["binaries"][role]["bytes"]
                .as_u64()
                .is_some_and(|bytes| bytes > 0)
                && Path::new(field(&concurrent["binaries"][role], "path")?).is_absolute(),
            "W05_CONCURRENT_BINARIES",
        )?;
    }
    exact_keys(
        &network["binaries"],
        &[
            "driver",
            "engine",
            "engine_guard",
            "generator",
            "helper",
            "node",
            "wallet",
        ],
        "W05_NETWORK_BINARIES",
    )?;
    for item in network["binaries"]
        .as_object()
        .ok_or(Failure("W05_NETWORK_BINARIES"))?
        .values()
    {
        exact_keys(item, &["path", "sha256"], "W05_NETWORK_BINARIES")?;
        id(field(item, "sha256")?)?;
        need(
            Path::new(field(item, "path")?).is_absolute(),
            "W05_NETWORK_BINARIES",
        )?;
    }
    exact_keys(
        &cargo["selected_runtime_and_test_images"],
        &[
            "concurrent_load",
            "concurrent_load_tests",
            "end_to_end",
            "end_to_end_tests",
            "wallet_release_tests",
        ],
        "W05_CARGO_IMAGES",
    )?;
    let images = &cargo["selected_runtime_and_test_images"];
    for item in images
        .as_object()
        .ok_or(Failure("W05_CARGO_IMAGES"))?
        .values()
    {
        exact_keys(
            item,
            &[
                "bytes", "device", "inode", "mode", "nlink", "path", "sha256",
            ],
            "W05_CARGO_IMAGES",
        )?;
        id(field(item, "sha256")?)?;
    }
    exact_keys(
        &cargo["top_level_binaries"],
        &[
            "cec-abci-node",
            "cec-abci-probe",
            "cec-lab",
            "cec-node",
            "cec-wallet",
        ],
        "W05_CARGO_IMAGES",
    )?;
    for item in cargo["top_level_binaries"]
        .as_object()
        .ok_or(Failure("W05_CARGO_IMAGES"))?
        .values()
    {
        exact_keys(
            item,
            &[
                "bytes", "device", "inode", "mode", "nlink", "path", "sha256",
            ],
            "W05_CARGO_IMAGES",
        )?;
        id(field(item, "sha256")?)?;
    }
    need(
        images["concurrent_load"]["sha256"] == concurrent["binaries"]["driver"]["sha256"]
            && images["concurrent_load_tests"]["sha256"]
                == concurrent["binaries"]["test_harness"]["sha256"]
            && images["wallet_release_tests"]["sha256"] == descriptor.verifier_binary.sha256
            && cargo["top_level_binaries"]["cec-node"]["sha256"]
                == network["binaries"]["node"]["sha256"]
            && cargo["top_level_binaries"]["cec-wallet"]["sha256"]
                == network["binaries"]["wallet"]["sha256"]
            && cargo["top_level_binaries"]["cec-lab"]["sha256"]
                == network["binaries"]["generator"]["sha256"],
        "W05_CARGO_IMAGE_BINDING",
    )?;
    let stages = array(qualification, "stages", 7)?;
    let labels = [
        "workspace-format",
        "workspace-check",
        "workspace-clippy",
        "workspace-tests",
        "workspace-release",
        "driver-rust-tests",
        "wallet-release-tests",
    ];
    need(stages.len() == labels.len(), "W05_QUALIFICATION_STAGES")?;
    for ((stage, label), reference) in stages.iter().zip(labels).zip(&descriptor.component_results)
    {
        need(
            stage["stage"] == label
                && Path::new(field(stage, "record")?) == reference.path
                && stage["record_sha256"] == reference.sha256,
            "W05_QUALIFICATION_STAGES",
        )?;
        id(field(stage, "log_sha256")?)?;
    }
    let release = stages.get(4).ok_or(Failure("W05_QUALIFICATION_STAGES"))?;
    need(
        cargo["release_record"]["path"] == release["record"]
            && cargo["release_record"]["sha256"] == release["record_sha256"]
            && cargo["release_record_sha256"] == release["record_sha256"]
            && cargo["release_log"]["path"] == release["log"]
            && cargo["release_log"]["sha256"] == release["log_sha256"]
            && cargo["release_log_sha256"] == release["log_sha256"],
        "W05_CARGO_RELEASE_JOIN",
    )?;
    let cache_ref =
        evidence_reference(&concurrent["evidence"]["cache_provenance"], "W05_CACHE_REF")?;
    need(
        evidence_reference(&qualification["cache_provenance"], "W05_CACHE_REF")? == cache_ref
            && evidence_reference(&cargo["cache_provenance"], "W05_CACHE_REF")? == cache_ref
            && cache["schema"] == "cec-lab-relocation-cache-provenance-v1"
            && cache["status"] == "COPIED_CACHE_ONLY_NOT_A_BUILD_RESULT"
            && cache["source_commit"] == descriptor.source_commit
            && cache["shared_cross_tree_inodes"] == 0
            && cache["private_run_directories_copied"] == false
            && git_id(field(cache, "cache_origin_commit")?)
            && cargo["cache_origin"]["current_source_commit"] == descriptor.source_commit
            && cargo["cache_origin"]["source_commit"] == cache["cache_origin_commit"]
            && cargo["cache_origin"]["copy_status"] == "COPIED_CACHE_ONLY_NOT_A_BUILD_RESULT"
            && cargo["cache_origin"]["shared_cross_tree_inodes"] == 0
            && concurrent["compiler"]["dependency_cache_source_commit"]
                == cache["cache_origin_commit"],
        "W05_CACHE_SOURCE_DISTINCTION",
    )
}

fn build_context(
    guard: &mut Guard,
    root: &Path,
    plan: &ValuePlan,
    image: &Path,
    descriptor: &BuildDescriptor,
) -> ScanResult<()> {
    need(
        descriptor.schema == "cec-w05-private-verifier-build-v1"
            && git_id(&descriptor.source_commit)
            && git_id(&descriptor.source_tree)
            && id(&descriptor.profile_id_hex)? == cec_crypto::reference_profile_id()
            && descriptor.verifier_binary.path == image
            && descriptor.verifier_binary.sha256 == plan.verifier_binary_sha256
            && descriptor.current_artifacts.concurrent.path.is_absolute()
            && descriptor.current_artifacts.network.path.is_absolute()
            && descriptor.cargo_profile.profile == "release"
            && descriptor.cargo_profile.locked
            && descriptor.features.is_empty()
            && descriptor.test_listing.selector
                == "privacy_scan_tests::w05_workload_values::actual_w05_sustained_private_value_verification"
            && descriptor.test_listing.path.is_absolute()
            && descriptor.test_listing.arguments
                == ["--ignored", "--exact", "--nocapture", "--test-threads=1"]
            && descriptor.component_results.len() == 7
            && id(&descriptor.expected_trace_provenance.executing_binary_sha256).is_ok()
            && !descriptor
                .expected_trace_provenance
                .embedded_source_sha256
                .is_empty()
            && descriptor
                .expected_trace_provenance
                .embedded_source_sha256
                .values()
                .all(|value| id(value).is_ok())
            && [
                &descriptor
                    .expected_trace_provenance
                    .concurrent_module_sha256,
                &descriptor
                    .expected_trace_provenance
                    .concurrent_records_sha256,
                &descriptor
                    .expected_trace_provenance
                    .concurrent_workers_sha256,
                &descriptor.expected_trace_provenance.concurrent_entry_sha256,
                &descriptor
                    .expected_trace_provenance
                    .concurrent_plan_schema_sha256,
            ]
            .into_iter()
            .all(|value| id(value).is_ok())
            && descriptor.expected_trace_provenance.compiler_and_features
                == "recorded_by_external_locked_build_manifest"
            && descriptor.scope
                == "Current W05 ignored-test verifier build and public qualification only; no private run or A5 verdict.",
        "W05_BUILD_DESCRIPTOR",
    )?;
    let expected_sources = [
        "crates/cec-wallet/src/w05_workload_value_tests.rs",
        "crates/cec-wallet/src/privacy_scan_tests.rs",
    ];
    need(
        descriptor
            .source_sha256
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            == expected_sources.into_iter().collect(),
        "W05_BUILD_SOURCES",
    )?;
    for relative in expected_sources {
        let expected = id(descriptor
            .source_sha256
            .get(relative)
            .ok_or(Failure("W05_BUILD_SOURCES"))?)?;
        guard.hold(&root.join(relative), MAX_FILE, false, Some(expected))?;
    }
    let cargo_sources = [
        "Cargo.lock",
        "Cargo.toml",
        "artifacts/crypto-profile.json",
        "artifacts/crypto-lock.json",
        "artifacts/verification-key.bin",
    ];
    need(
        descriptor
            .cargo_profile
            .source_sha256
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            == cargo_sources.into_iter().collect(),
        "W05_CARGO_PROFILE_SOURCES",
    )?;
    for relative in cargo_sources {
        guard.hold(
            &root.join(relative),
            MAX_FILE,
            false,
            Some(id(descriptor
                .cargo_profile
                .source_sha256
                .get(relative)
                .ok_or(Failure("W05_CARGO_PROFILE_SOURCES"))?)?),
        )?;
    }
    guard.hold(
        &descriptor.test_listing.path,
        MAX_FILE,
        false,
        Some(id(&descriptor.test_listing.sha256)?),
    )?;
    let mut records = BTreeSet::new();
    for reference in &descriptor.component_results {
        need(
            reference.path.is_absolute() && records.insert(reference.path.clone()),
            "W05_COMPONENT_RESULT",
        )?;
        let record = guard.json(&reference.path, false, Some(id(&reference.sha256)?))?;
        need(
            record["state"] == "TERMINAL"
                && record["exit_code"] == 0
                && record["timed_out"] == false,
            "W05_COMPONENT_RESULT",
        )?;
        let log = reference.path.with_extension("log");
        guard.hold(
            &log,
            MAX_FILE,
            false,
            Some(id(field(&record, "log_sha256")?)?),
        )?;
    }
    let concurrent = guard.json(
        &descriptor.current_artifacts.concurrent.path,
        false,
        Some(id(&descriptor.current_artifacts.concurrent.sha256)?),
    )?;
    let network = guard.json(
        &descriptor.current_artifacts.network.path,
        false,
        Some(id(&descriptor.current_artifacts.network.sha256)?),
    )?;
    let qualification_ref = evidence_reference(
        &concurrent["evidence"]["qualification"],
        "W05_QUALIFICATION_REF",
    )?;
    let cargo_ref =
        evidence_reference(&concurrent["evidence"]["cargo_artifacts"], "W05_CARGO_REF")?;
    let cache_ref =
        evidence_reference(&concurrent["evidence"]["cache_provenance"], "W05_CACHE_REF")?;
    let qualification = guard.json(
        &qualification_ref.path,
        false,
        Some(id(&qualification_ref.sha256)?),
    )?;
    let cargo = guard.json(&cargo_ref.path, false, Some(id(&cargo_ref.sha256)?))?;
    let cache = guard.json(&cache_ref.path, false, Some(id(&cache_ref.sha256)?))?;
    qualification_graph(
        descriptor,
        &concurrent,
        &network,
        &qualification,
        &cargo,
        &cache,
    )
}

fn export_hashes(plan: &RunPlan, export: &Value, descriptor: &BuildDescriptor) -> ScanResult<()> {
    let hashes = export["input_sha256"]
        .as_object()
        .ok_or(Failure("W05_EXPORT_HASHES"))?;
    let keys = [
        "run_manifest",
        "supervisor_result",
        "closeout",
        "driver_freeze",
        "network_freeze",
        "private_reference_plan",
        "private_wrapper_plan",
        "generated_public",
        "process_history",
        "driver_process",
        "native_config/v000",
        "native_config/v001",
        "native_config/v002",
        "native_config/v003",
        "driver_trace",
        "driver_summary",
        "setup_trace",
        "resources",
        "journal/scheduler",
        "journal/issuer",
        "journal/history",
        "journal/recipient",
    ];
    need(
        hashes.keys().map(String::as_str).collect::<BTreeSet<_>>() == keys.into_iter().collect(),
        "W05_EXPORT_HASHES",
    )?;
    for value in hashes.values() {
        id(value.as_str().ok_or(Failure("W05_EXPORT_HASHES"))?)?;
    }
    need(
        hashes["run_manifest"] == plan.run_manifest_sha256
            && hashes["driver_freeze"] == descriptor.current_artifacts.concurrent.sha256
            && hashes["network_freeze"] == descriptor.current_artifacts.network.sha256
            && hashes["private_reference_plan"] == plan.artifacts.reference_sha256
            && hashes["private_wrapper_plan"] == plan.artifacts.wrapper_sha256
            && hashes["driver_trace"] == plan.artifacts.trace_sha256
            && hashes["driver_summary"] == plan.artifacts.summary_sha256
            && hashes["setup_trace"] == plan.artifacts.setup_sha256
            && hashes["resources"] == plan.artifacts.resources_sha256,
        "W05_EXPORT_PLAN_HASHES",
    )
}

fn shared_recipient_inventory(
    wallet: &Wallet,
    genesis: &ApplicationGenesis,
    ledger: &Ledger,
    expected: &BTreeSet<Id>,
) -> ScanResult<()> {
    check(wallet.check_history(ledger), "W05_RECIPIENT_HISTORY")?;
    check(wallet.store.check_current(), "W05_WALLET_CHANGED")?;
    need(wallet.disk.operations.is_empty(), "W05_RECIPIENT_OPERATION")?;
    let viewing = check(wallet.viewing_key(), "W05_VIEWING_KEY")?;
    let mut notes = inventory(wallet, genesis.ledger())?;
    for entry in ledger.committed_payments() {
        check(
            collect_payment(
                &mut notes,
                &viewing,
                entry.payment().legacy().expect("LEGACY_FIXTURE_REQUIRED"),
                Some(entry.first_position()),
            ),
            "W05_RECIPIENT_DECRYPT",
        )?;
    }
    let positive: Vec<_> = notes
        .values()
        .filter(|note| note.note.value().inner() > 0)
        .collect();
    need(positive.len() == expected.len(), "W05_RECIPIENT_INVENTORY")?;
    let mut origins = BTreeSet::new();
    for note in positive {
        need(
            expected.contains(&note.origin)
                && origins.insert(note.origin)
                && note.note.value().inner() == 40
                && viewing.scope_for_address(&note.note.recipient()) == Some(Scope::External)
                && !ledger.spends().contains_key(&note.nullifier)
                && ExtractedNoteCommitment::from(note.note.commitment()).to_bytes()
                    == note.commitment
                && note.note.nullifier(&viewing).to_bytes() == note.nullifier,
            "W05_RECIPIENT_INVENTORY",
        )?;
        witness(note, ledger, None)?;
    }
    need(origins == *expected, "W05_RECIPIENT_INVENTORY")?;
    for receipt in &wallet.disk.receipts {
        let payment = check(
            verify_receipt(&genesis.crypto(), ledger, &receipt.bytes),
            "W05_RECEIPT",
        )?;
        need(
            payment.tx_id() == &receipt.tx && expected.contains(&receipt.tx),
            "W05_UNRELATED_RECIPIENT_RECEIPT",
        )?;
    }
    Ok(())
}

struct RunVerification<'a> {
    campaign: &'a ValuePlan,
    plan_hash: Id,
    descriptor: &'a BuildDescriptor,
    root: &'a Path,
    local: &'a Path,
    evidence_root: &'a Path,
    image: &'a Path,
    plan_path: &'a Path,
}

fn verify_run(run: &RunPlan, verification: RunVerification<'_>) -> ScanResult<(RunResult, Guard)> {
    let RunVerification {
        campaign,
        plan_hash,
        descriptor,
        root,
        local,
        evidence_root,
        image,
        plan_path,
    } = verification;
    owner_path(local, &run.run_directory, true)?;
    let mut guard = Guard::new(&run.run_directory)?;
    guard.hold(
        image,
        1024 * 1024 * 1024,
        false,
        Some(id(&campaign.verifier_binary_sha256)?),
    )?;
    guard.hold(plan_path, JSON_MAX, true, Some(plan_hash))?;
    guard.hold(
        &campaign.current_build_descriptor.path,
        JSON_MAX,
        false,
        Some(id(&campaign.current_build_descriptor.sha256)?),
    )?;
    guard.hold(
        &campaign.common_workload.path,
        JSON_MAX,
        false,
        Some(id(&campaign.common_workload.sha256)?),
    )?;
    build_context(&mut guard, root, campaign, image, descriptor)?;

    let manifest = guard.json(
        &run.run_directory.join("manifest.json"),
        true,
        Some(id(&run.run_manifest_sha256)?),
    )?;
    let sentinel = guard.json(
        &run.run_directory.join("RUN-SENTINEL.json"),
        true,
        Some(id(field(&manifest, "sentinel_sha256")?)?),
    )?;
    need(
        manifest["schema"] == "cec-lab-manifest-v0"
            && manifest["run_id"] == run.run_id
            && manifest["profile_id_hex"] == run.profile_id_hex
            && manifest["config_hash_hex"] == run.config_hash_hex
            && manifest["mode"] == run.mode
            && sentinel["schema"] == "cec-lab-run-v0"
            && sentinel["run_id"] == run.run_id
            && sentinel["canonical_path"].as_str() == run.run_directory.to_str(),
        "W05_MANIFEST_CONTEXT",
    )?;

    let export_parent = evidence_root.join("lab").join(&run.run_id);
    within(&export_parent, &run.export_directory)?;
    let report = guard.json(
        &run.export_directory.join("report.json"),
        false,
        Some(id(&run.export_report_sha256)?),
    )?;
    need(
        report["run_id"] == run.run_id
            && report["status"] == "PASS"
            && report["output"].as_str() == run.export_directory.to_str(),
        "W05_EXPORT_CONTEXT",
    )?;
    let files = report["files_sha256"]
        .as_object()
        .ok_or(Failure("W05_EXPORT_ALLOWLIST"))?;
    need(
        !files.is_empty() && files.len() <= MAX_FILES,
        "W05_EXPORT_LIMIT",
    )?;
    let mut public_files = Vec::new();
    let mut total = 0u64;
    for (relative, digest) in files {
        need(
            Path::new(relative)
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
            "W05_EXPORT_PATH",
        )?;
        let path = run.export_directory.join(relative);
        within(&run.export_directory, &path)?;
        let expected = id(digest.as_str().ok_or(Failure("W05_EXPORT_HASH"))?)?;
        let bytes = guard.hold(&path, MAX_FILE, false, Some(expected))?;
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or(Failure("W05_EXPORT_LIMIT"))?;
        need(total <= MAX_TOTAL, "W05_EXPORT_LIMIT")?;
        public_files.push((path, expected));
    }
    let identity_path = run
        .export_directory
        .join("benchmarks")
        .join(format!("concurrent-{}", run.benchmark_name))
        .join("identity.json");
    need(
        run.export_identity.path == identity_path
            && public_files.iter().any(|(path, digest)| {
                path == &identity_path
                    && id(&run.export_identity.sha256).ok().as_ref() == Some(digest)
            }),
        "W05_IDENTITY_ALLOWLIST",
    )?;
    let export = guard.json(
        &identity_path,
        false,
        Some(id(&run.export_identity.sha256)?),
    )?;
    need(
        export["schema"] == "cec-concurrent-experiment-identity-v3"
            && export["run_id"] == run.run_id
            && export["mode"] == manifest["mode"]
            && export["profile_id_hex"] == run.profile_id_hex
            && export["config_hash_hex"] == run.config_hash_hex
            && export["engine_genesis_sha256"] == manifest["engine_genesis_sha256"]
            && export["kind"] == run.kind
            && export["workload_sha256"] == campaign.common_workload.sha256
            && export["profile_id_hex"] == descriptor.profile_id_hex
            && export["expected_trace_provenance"]
                == check(
                    serde_json::to_value(&descriptor.expected_trace_provenance),
                    "W05_BUILD_PROVENANCE",
                )?,
        "W05_EXPORT_IDENTITY",
    )?;
    export_hashes(run, &export, descriptor)?;
    let hashes = &export["input_sha256"];

    let directory = run
        .run_directory
        .join("evidence")
        .join(format!("concurrent-{}", run.benchmark_name));
    owner_path(&run.run_directory, &directory, true)?;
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
        run,
        &result,
        &closeout,
        field(hashes, "supervisor_result")?,
    )?;
    need(
        result["mode"] == export["mode"]
            && result["kind"] == export["kind"]
            && result["workload_sha256"] == campaign.common_workload.sha256
            && result["plans"]["wrapper_sha256"] == run.artifacts.wrapper_sha256
            && result["plans"]["reference_sha256"] == run.artifacts.reference_sha256,
        "W05_WORKLOAD_BINDING",
    )?;
    let processes = held_json(
        &mut guard,
        &run.run_directory.join("processes.json"),
        &hashes["process_history"],
    )?;
    context(&processes, run, "manifest_sha256")?;
    let process_rows = array(&processes, "processes", 8)?;
    need(process_rows.len() == 8, "W05_PROCESS_CENSUS")?;
    for row in process_rows {
        guard.pid(&row["pid"])?;
    }

    let trace = held_json(
        &mut guard,
        &directory.join("driver/trace.json"),
        &hashes["driver_trace"],
    )?;
    let summary = held_json(
        &mut guard,
        &directory.join("driver/summary.json"),
        &hashes["driver_summary"],
    )?;
    let setup = held_json(
        &mut guard,
        &directory.join("driver/setup/trace.json"),
        &hashes["setup_trace"],
    )?;
    let resources = held_json(
        &mut guard,
        &directory.join("resources.json"),
        &hashes["resources"],
    )?;
    for value in [&trace, &summary, &setup] {
        context(value, run, "run_manifest_sha256")?;
    }
    need(
        trace["schema"] == "cec-concurrent-load-trace-v3"
            && trace["state"] == "PASS"
            && summary["schema"] == "cec-concurrent-load-summary-v3"
            && setup["schema"] == "cec-concurrent-load-setup-v2"
            && setup["state"] == "PASS"
            && resources["schema"] == "cec-concurrent-resource-observations-v8"
            && resources["run_id"] == run.run_id
            && trace["mode"] == manifest["mode"]
            && setup["mode"] == manifest["mode"]
            && trace["kind"] == result["kind"]
            && setup["recipient_empty_checks"]
                == serde_json::json!([
                    {"phase":"before_warmup","representative_index":0},
                    {"phase":"before_warmup","representative_index":1},
                    {"phase":"after_warmup","representative_index":1}
                ])
            && resources["boot_id"] == trace["clock_bridge"]["boot_id"]
            && resources["time_namespace_inode"] == trace["clock_bridge"]["time_namespace_inode"],
        "W05_TRACE_CONTEXT",
    )?;
    retained_context(run, &export, &result, &trace, &setup)?;
    schedule_context(run, &trace, &setup)?;
    census_context(&trace, &summary)?;

    let workload = guard.json(
        &campaign.common_workload.path,
        false,
        Some(id(&campaign.common_workload.sha256)?),
    )?;
    exact_keys(
        &workload,
        &["schema", "actions", "schedule", "layout"],
        "W05_WORKLOAD_FIELDS",
    )?;
    need(
        workload["schema"] == "cec-sustained-admission-workload-v1"
            && workload["layout"] == "unique_senders_shared_measured_recipient-v1"
            && workload["schedule"]
                == serde_json::json!({"arrival_interval_ms":500,"offered_interval_ms":30000,"drain_seconds":120}),
        "W05_WORKLOAD",
    )?;
    let workload_actions = array(&workload, "actions", ACTIONS)?;
    need(workload_actions.len() == ACTIONS, "W05_WORKLOAD")?;
    let reference_path = directory.join("private/reference-plan.json");
    let wrapper = held_json(
        &mut guard,
        &directory.join("private/concurrent-plan.json"),
        &hashes["private_wrapper_plan"],
    )?;
    wrapper_context(&wrapper, &reference_path, &run.kind)?;
    need(
        trace["plan_sha256"] == run.artifacts.wrapper_sha256,
        "W05_TRACE_PLAN",
    )?;
    let reference = held_json(
        &mut guard,
        &reference_path,
        &hashes["private_reference_plan"],
    )?;
    context(&reference, run, "run_manifest_sha256")?;
    need(
        reference["schema"] == "cec-wallet-end-to-end-plan-v3"
            && reference["run_directory"].as_str() == run.run_directory.to_str()
            && reference["output_directory"].as_str() == directory.join("driver").to_str()
            && reference["poll_interval_ms"] == 1000
            && reference["max_polls_per_action"] == 120
            && reference["artifact_timeout_ms"] == 2000
            && reference["max_exact_retries"] == 2
            && reference["drain_seconds"] == 120,
        "W05_REFERENCE_PLAN",
    )?;
    let reference_actions = array(&reference, "actions", ACTIONS)?;
    need(reference_actions.len() == ACTIONS, "W05_REFERENCE_PLAN")?;

    let expected_names: BTreeSet<String> = (0..=60)
        .map(|index| format!("s{index:02}"))
        .chain(["r00".to_owned(), "r-measured".to_owned()])
        .collect();
    let mut sources = BTreeMap::new();
    for name in &expected_names {
        let relative = format!("wallet-configs/{name}.json");
        let config: Value = check(
            strict_json(&pinned(
                &mut guard,
                &run.run_directory,
                &manifest,
                &relative,
                JSON_MAX,
            )?),
            "W05_CONFIG",
        )?;
        let source = WalletSource {
            wallet_directory: run.run_directory.join("wallets").join(name),
            keyring_directory: run.run_directory.join("keyrings").join(name),
        };
        need(
            config["wallet_dir"].as_str() == source.wallet_directory.to_str()
                && config["keyring_dir"].as_str() == source.keyring_directory.to_str(),
            "W05_WALLET_SCOPE",
        )?;
        for (dir, names) in [
            (&source.wallet_directory, &["wallet.age"][..]),
            (
                &source.keyring_directory,
                &["identity.txt", "current-head", "writer.lock"][..],
            ),
        ] {
            owner_path(&run.run_directory, dir, true)?;
            let actual = check(fs::read_dir(dir), "W05_WALLET_IO")?
                .map(|entry| check(entry, "W05_WALLET_IO").map(|entry| entry.file_name()))
                .collect::<ScanResult<BTreeSet<_>>>()?;
            need(
                actual == names.iter().map(std::ffi::OsString::from).collect(),
                "W05_WALLET_FILES",
            )?;
            for file in names {
                guard.hold(&dir.join(file), MAX_WALLET_CIPHER, true, None)?;
            }
        }
        sources.insert(name.clone(), source);
    }

    let mut requests = Vec::new();
    for (index, action) in run.actions.iter().enumerate() {
        need(
            workload_actions[index]
                == serde_json::json!({"sample":action.sample,"sender":action.sender,
                    "recipient":action.recipient,"amount":40,"depends_on":null}),
            "W05_ACTION_WORKLOAD",
        )?;
        let row = &reference_actions[index];
        need(
            row["sample"] == action.sample
                && row["depends_on"].is_null()
                && row["deadline_seconds"] == 120
                && row["sender_config"].as_str()
                    == run
                        .run_directory
                        .join(format!("wallet-configs/{}.json", action.sender))
                        .to_str()
                && row["recipient_config"].as_str()
                    == run
                        .run_directory
                        .join(format!("wallet-configs/{}.json", action.recipient))
                        .to_str(),
            "W05_ACTION_REFERENCE",
        )?;
        let request_path = directory.join(format!("private/request-{index}.json"));
        need(
            row["request_file"].as_str() == request_path.to_str(),
            "W05_REQUEST_PATH",
        )?;
        let request = guard.json(&request_path, true, None)?;
        need(
            request.as_object().is_some_and(|object| object.len() == 2) && request["amount"] == 40,
            "W05_REQUEST",
        )?;
        requests.push(request);
    }

    let generated: Value = check(
        strict_json(&pinned(
            &mut guard,
            &run.run_directory,
            &manifest,
            "generated-public.json",
            JSON_MAX,
        )?),
        "W05_GENERATED",
    )?;
    need(
        hashes["generated_public"] == manifest["immutable_files_sha256"]["generated-public.json"],
        "W05_GENERATED_HASH",
    )?;
    let roster = array(&generated, "wallet_names", 63)?;
    need(
        roster.len() == 63
            && roster
                .iter()
                .map(|value| value.as_str().unwrap_or("").to_owned())
                .collect::<BTreeSet<_>>()
                == expected_names,
        "W05_WALLET_ROSTER",
    )?;
    let initial_plan: Value = check(
        strict_json(&pinned(
            &mut guard,
            &run.run_directory,
            &manifest,
            "normalized-plan.json",
            JSON_MAX,
        )?),
        "W05_INITIAL_PLAN",
    )?;
    need(
        initial_plan["mode"] == manifest["mode"] && initial_plan["fixed_fee_atomic"] == "1",
        "W05_INITIAL_PLAN",
    )?;
    let allocations = array(&initial_plan, "wallets", 63)?;
    need(allocations.len() == 63, "W05_INITIAL_PLAN")?;
    for name in &expected_names {
        let matches: Vec<_> = allocations
            .iter()
            .filter(|row| row["name"] == *name)
            .collect();
        let funded = name.starts_with('s');
        need(
            matches.len() == 1
                && matches[0]["allocations_atomic"]
                    == if funded {
                        serde_json::json!(["100"])
                    } else {
                        serde_json::json!([])
                    },
            "W05_INITIAL_ALLOCATION",
        )?;
    }

    for file in [
        "profile/crypto-profile.json",
        "profile/crypto-lock.json",
        "profile/verification-key.bin",
        "profile/Cargo.lock",
        "engine-genesis.json",
    ] {
        pinned(&mut guard, &run.run_directory, &manifest, file, MAX_FILE)?;
    }
    let helper = run.run_directory.join("bin/cec-engine-observer");
    owner_path(&run.run_directory, &helper, false)?;
    guard.hold(
        &helper,
        MAX_FILE,
        true,
        Some(id(field(&manifest["binaries"]["helper"], "sha256")?)?),
    )?;
    within(&run.export_directory, &run.history.directory)?;
    for height in 1..=run.history.height {
        for file in [
            format!("block-{height}.json"),
            format!("commit-{height}.json"),
        ] {
            need(
                public_files
                    .iter()
                    .any(|(path, _)| path == &run.history.directory.join(&file)),
                "W05_HISTORY_ALLOWLIST",
            )?;
        }
    }
    let inputs = Inputs {
        plan: Plan {
            schema: "cec-wallet-privacy-scan-plan-v1".into(),
            run_directory: run.run_directory.clone(),
            run_manifest_sha256: run.run_manifest_sha256.clone(),
            export_directory: run.export_directory.clone(),
            export_report_sha256: run.export_report_sha256.clone(),
            wallets: Vec::new(),
            history: History::Signed {
                directory: run.history.directory.clone(),
                height: run.history.height,
            },
            output_file: campaign.output_file.clone(),
        },
        run_id: run.run_id.clone(),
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
            &run.run_directory.join("engine-genesis.json"),
            &run.history.directory,
            run.history.height,
        ),
        "W05_NATIVE_REPLAY",
    )?;
    let ledger = replay.ledger();
    replay_context(
        run,
        ledger.height(),
        ledger.state_hash(),
        replay.native_tip(),
        ledger.context().profile,
        ledger.context().config,
    )?;

    let mut wallets = BTreeMap::new();
    let mut networks = BTreeSet::new();
    for (name, source) in &sources {
        let wallet = check(
            Wallet::open(&source.wallet_directory, &source.keyring_directory),
            "W05_WALLET_OPEN",
        )?;
        need(
            wallets
                .values()
                .all(|existing: &Wallet| existing.disk.seed != wallet.disk.seed),
            "W05_REUSED_SEED",
        )?;
        networks.insert(wallet.disk.network);
        wallets.insert(name.clone(), wallet);
    }
    need(
        wallets.len() == 63 && networks.len() == 1,
        "W05_WALLET_POPULATION",
    )?;
    guard.recheck()?;

    let measured = array(&trace, "actions", 60)?;
    let setup_actions = array(&setup, "actions", ACTIONS)?;
    let mut verified = Vec::new();
    for (index, action) in run.actions.iter().enumerate() {
        let request = check(
            PaymentRequest::from_address(
                field(&requests[index], "address")?,
                &ledger.context().network,
                40,
            ),
            "W05_REQUEST",
        )?;
        let row = if index == 0 {
            &setup_actions[0]
        } else {
            &measured[index - 1]
        };
        action_context(action, row, index, index == 0)?;
        let prepared_row = (index > 0 && !row["prepared"].is_null()).then_some(&row["prepared"]);
        let prepared = index == 0 || prepared_row.is_some();
        verified.push(verify_action(
            index,
            action,
            prepared_row,
            prepared,
            ActionVerification {
                sender: wallets
                    .get(&action.sender)
                    .ok_or(Failure("W05_WALLET_MAP"))?,
                recipient: wallets
                    .get(&action.recipient)
                    .ok_or(Failure("W05_WALLET_MAP"))?,
                request: &request,
                genesis: &genesis,
                ledger,
            },
        )?);
    }
    let actual_txs: BTreeSet<_> = verified.iter().filter_map(|row| row.tx).collect();
    let actual_inputs: BTreeSet<_> = verified.iter().filter_map(|row| row.input).collect();
    let prepared_count = verified.iter().filter(|row| row.result.prepared).count();
    need(
        actual_txs.len() == prepared_count
            && actual_inputs.len() == prepared_count
            && wallets
                .iter()
                .filter(|(name, _)| name.starts_with('s'))
                .filter_map(|(_, wallet)| {
                    wallet.disk.operations.first().map(|operation| operation.tx)
                })
                .collect::<BTreeSet<_>>()
                == actual_txs,
        "W05_DISTINCT_PREPARED",
    )?;
    let included: BTreeSet<_> = verified
        .iter()
        .filter(|row| row.result.included_in_final_history)
        .filter_map(|row| row.tx)
        .collect();
    need(
        ledger.applied().keys().copied().collect::<BTreeSet<_>>() == included,
        "W05_UNDECLARED_PAYMENT",
    )?;
    let warmup_expected = verified[0]
        .result
        .included_in_final_history
        .then_some(verified[0].tx.ok_or(Failure("W05_WARMUP_TX"))?)
        .into_iter()
        .collect();
    let measured_expected = verified
        .iter()
        .skip(1)
        .filter(|row| row.result.included_in_final_history)
        .map(|row| row.tx.ok_or(Failure("W05_MEASURED_TX")))
        .collect::<ScanResult<BTreeSet<_>>>()?;
    shared_recipient_inventory(
        wallets.get("r00").ok_or(Failure("W05_WALLET_MAP"))?,
        &genesis,
        ledger,
        &warmup_expected,
    )?;
    shared_recipient_inventory(
        wallets.get("r-measured").ok_or(Failure("W05_WALLET_MAP"))?,
        &genesis,
        ledger,
        &measured_expected,
    )?;
    let included_count = included.len();
    supply(
        ledger.issued(),
        ledger.burned(),
        ledger.applied().len(),
        included_count,
    )?;
    need(
        genesis.ledger().issued() == 6100 && genesis.ledger().burned() == 0,
        "W05_GENESIS_SUPPLY",
    )?;
    guard.recheck()?;
    for wallet in wallets.values() {
        check(wallet.store.check_current(), "W05_WALLET_CHANGED")?;
    }
    let results: Vec<_> = verified.into_iter().map(|row| row.result).collect();
    let action_results_sha256 = hex::encode(Sha256::digest(check(
        serde_json::to_vec(&results),
        "W05_RESULT_ENCODING",
    )?));
    Ok((
        RunResult {
            formal_order: run.formal_order,
            kind: run.kind.clone(),
            mode: run.mode.clone(),
            repetition: run.repetition,
            run_id: run.run_id.clone(),
            prepared_count,
            included_count,
            value_verified_count: results
                .iter()
                .filter(|row| row.output_values_verified)
                .count(),
            supply_verified: true,
            distinct_inputs_verified: true,
            exact_outputs_verified: true,
            signed_replay_verified: true,
            histories_unchanged: true,
            action_results_sha256,
        },
        guard,
    ))
}

fn write_result(path: &Path, value: &Value) -> ScanResult<()> {
    let mut output = check(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "W05_OUTPUT_IO",
    )?;
    let raw = check(serde_json::to_vec_pretty(value), "W05_OUTPUT_ENCODING")?;
    need(raw.len() <= 64 * 1024, "W05_OUTPUT_LIMIT")?;
    check(
        output
            .write_all(&raw)
            .and_then(|_| output.write_all(b"\n"))
            .and_then(|_| output.sync_all()),
        "W05_OUTPUT_IO",
    )?;
    check(
        File::open(path.parent().ok_or(Failure("W05_OUTPUT_PATH"))?)
            .and_then(|file| file.sync_all()),
        "W05_OUTPUT_IO",
    )
}

fn execute(plan_path: &Path, expected_plan: Id) -> ScanResult<()> {
    let (raw, _) = snapshot(plan_path, JSON_MAX, true)?;
    need(
        Sha256::digest(raw.as_slice()).as_slice() == expected_plan,
        "W05_PLAN_HASH",
    )?;
    let value = check(strict_json(&raw), "W05_PLAN_ENCODING")?;
    let plan: ValuePlan = check(serde_json::from_value(value), "W05_PLAN_ENCODING")?;
    shape(&plan)?;
    let root = repository_root(std::env::var_os("CEC_LAB_REPOSITORY"))?;
    let local = check(root.join(".local").canonicalize(), "W05_ROOT")?;
    let evidence_root = root
        .parent()
        .ok_or(Failure("W05_ROOT"))?
        .join("cec-support/evidence");
    let image = check(std::env::current_exe(), "W05_EXECUTING_IMAGE")?;
    let descriptor_raw = snapshot(&plan.current_build_descriptor.path, JSON_MAX, false)?.0;
    need(
        Sha256::digest(descriptor_raw.as_slice()).as_slice()
            == id(&plan.current_build_descriptor.sha256)?,
        "W05_BUILD_DESCRIPTOR_HASH",
    )?;
    let descriptor: BuildDescriptor = check(
        serde_json::from_value(check(strict_json(&descriptor_raw), "W05_BUILD_DESCRIPTOR")?),
        "W05_BUILD_DESCRIPTOR",
    )?;

    let output_root = evidence_root.join("a5-w05-private-values-20260920");
    need(
        check(output_root.canonicalize(), "W05_OUTPUT_PATH")? == output_root
            && plan.output_file.parent() == Some(output_root.as_path())
            && plan.output_file.is_absolute()
            && plan.output_file.file_name().is_some()
            && plan
                .output_file
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "W05_OUTPUT_PATH",
    )?;
    let output_meta = check(fs::symlink_metadata(&output_root), "W05_OUTPUT_PATH")?;
    need(
        output_meta.is_dir()
            && !output_meta.file_type().is_symlink()
            && output_meta.uid() == unsafe { libc::geteuid() }
            && output_meta.mode() & 0o002 == 0,
        "W05_OUTPUT_PATH",
    )?;

    let mut results = Vec::new();
    let mut guards = Vec::new();
    for run in &plan.runs {
        let (result, guard) = verify_run(
            run,
            RunVerification {
                campaign: &plan,
                plan_hash: expected_plan,
                descriptor: &descriptor,
                root: &root,
                local: &local,
                evidence_root: &evidence_root,
                image: &image,
                plan_path,
            },
        )?;
        results.push(result);
        guards.push(guard);
    }
    for guard in &guards {
        guard.recheck()?;
    }
    let result = serde_json::json!({
        "schema":"cec-w05-private-values-result-v1",
        "status":"PASS",
        "experiment":plan.experiment,
        "plan_sha256":hex::encode(expected_plan),
        "verifier_binary_sha256":plan.verifier_binary_sha256,
        "current_build_descriptor_sha256":plan.current_build_descriptor.sha256,
        "common_workload_sha256":plan.common_workload.sha256,
        "verifier_source_sha256":hex::encode(Sha256::digest(include_bytes!("w05_workload_value_tests.rs"))),
        "privacy_helper_source_sha256":hex::encode(Sha256::digest(include_bytes!("privacy_scan_tests.rs"))),
        "scope":"Private monetary and signed-history consistency for eight retained W05 outcomes; no claim that every payment, W05, or A5 passed.",
        "runs":results,
    });
    write_result(&plan.output_file, &result)?;
    for guard in &guards {
        if let Err(error) = guard.recheck() {
            let _ = fs::remove_file(&plan.output_file);
            return Err(error);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires eight stopped private W05 runs and explicit plan"]
fn actual_w05_sustained_private_value_verification() {
    let plan = std::env::var_os("CEC_W05_VALUE_PLAN")
        .map(PathBuf::from)
        .ok_or(Failure("W05_PLAN_REQUIRED"));
    let expected = std::env::var("CEC_W05_VALUE_PLAN_SHA256")
        .map_err(|_| Failure("W05_PLAN_HASH_REQUIRED"))
        .and_then(|value| id(&value));
    match plan.and_then(|path| expected.and_then(|hash| execute(&path, hash))) {
        Ok(()) => println!("W05_PRIVATE_VALUES_VERIFIED"),
        Err(error) => panic!("{}", error.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(index: usize, outcome: &str, tx: bool) -> Action {
        Action {
            sample: if index == 0 { "warmup" } else { "measured" }.into(),
            sender: format!("s{index:02}"),
            recipient: if index == 0 { "r00" } else { "r-measured" }.into(),
            tx_id_hex: tx.then(|| format!("{index:064x}")),
            outcome: outcome.into(),
        }
    }

    fn plan() -> ValuePlan {
        let hash = "a".repeat(64);
        let profile = hex::encode(cec_crypto::reference_profile_id());
        let order = [
            (1, "real_wallet", "cec", 1),
            (2, "real_wallet", "bft-control", 1),
            (3, "real_wallet", "bft-control", 2),
            (4, "real_wallet", "cec", 2),
            (5, "consensus_only", "bft-control", 1),
            (6, "consensus_only", "cec", 1),
            (7, "consensus_only", "cec", 2),
            (8, "consensus_only", "bft-control", 2),
        ];
        ValuePlan {
            schema: "cec-w05-private-values-plan-v1".into(),
            experiment: "A5_W05_SUSTAINED_ADMISSION".into(),
            verifier_binary_sha256: hash.clone(),
            current_build_descriptor: Reference {
                path: "/evidence/build.json".into(),
                sha256: hash.clone(),
            },
            common_workload: Reference {
                path: "/evidence/workload.json".into(),
                sha256: hash.clone(),
            },
            runs: order
                .into_iter()
                .map(|(formal_order, kind, mode, repetition)| RunPlan {
                    formal_order,
                    kind: kind.into(),
                    mode: mode.into(),
                    repetition,
                    run_directory: format!("/run/{formal_order}").into(),
                    run_id: format!("{formal_order:032x}"),
                    run_manifest_sha256: hash.clone(),
                    profile_id_hex: profile.clone(),
                    config_hash_hex: format!("{formal_order:064x}"),
                    export_directory: format!("/export/{formal_order}").into(),
                    export_report_sha256: hash.clone(),
                    export_identity: Reference {
                        path: format!("/export/{formal_order}/identity.json").into(),
                        sha256: hash.clone(),
                    },
                    benchmark_name: format!("w05-{formal_order}"),
                    artifacts: RunArtifacts {
                        wrapper_sha256: hash.clone(),
                        reference_sha256: hash.clone(),
                        trace_sha256: hash.clone(),
                        summary_sha256: hash.clone(),
                        setup_sha256: hash.clone(),
                        resources_sha256: hash.clone(),
                    },
                    history: SignedHistory {
                        directory: format!("/export/{formal_order}/history").into(),
                        height: 1,
                        state_hash_hex: hash.clone(),
                        native_tip_hex: hash.clone(),
                    },
                    actions: (0..ACTIONS)
                        .map(|index| action(index, "PASS", true))
                        .collect(),
                })
                .collect(),
            output_file: "/evidence/result.json".into(),
        }
    }

    #[test]
    fn w05_campaign_shape_fixes_order_roster_and_required_nullable_tx() {
        let mut value = plan();
        assert!(shape(&value).is_ok());
        value.runs[2].formal_order = 4;
        assert!(shape(&value).is_err());
        value = plan();
        value.runs[0].actions[1].recipient = "r01".into();
        assert!(shape(&value).is_err());

        let mut row = serde_json::to_value(action(1, "LOCAL_REJECTED", false)).unwrap();
        row.as_object_mut().unwrap().remove("tx_id_hex");
        assert!(serde_json::from_value::<Action>(row).is_err());
        let mut row = serde_json::to_value(action(1, "LOCAL_REJECTED", false)).unwrap();
        row["unexpected"] = Value::Bool(true);
        assert!(serde_json::from_value::<Action>(row).is_err());
    }

    #[test]
    fn w05_disposition_keeps_prepared_and_unprepared_claims_separate() {
        assert!(matches!(
            disposition(&action(1, "CLIENT_QUEUE_FULL", false), false, false),
            Ok("NOT_PREPARED_ZERO_OPERATION_VERIFIED")
        ));
        assert!(disposition(&action(1, "PASS", false), false, false).is_err());
        assert!(disposition(&action(1, "TIMED_OUT", false), false, false).is_err());
        assert!(disposition(&action(1, "LOCAL_REJECTED", true), false, false).is_err());
        assert!(disposition(&action(1, "PREPARED_NOT_SUBMITTED", true), false, true).is_ok());
        assert!(operation_count(false, 0).is_ok());
        assert!(operation_count(true, 1).is_ok());
        assert!(operation_count(false, 1).is_err());
        assert!(operation_count(true, 0).is_err());
    }

    #[test]
    fn w05_strict_json_rejects_nested_duplicate_keys() {
        assert!(strict_json(br#"{"a":{"b":1,"b":2}}"#).is_err());
        assert!(strict_json(br#"{"a":{"b":1}}"#).is_ok());
    }

    #[test]
    fn w05_census_accepts_owner_subset_and_rejects_overlap() {
        let assigned: Vec<_> = (1..=60).collect();
        let terminal: Vec<_> = (4..=60).collect();
        let census = serde_json::json!({
            "assigned_indices":assigned,
            "scheduler_rejected":[1],
            "issuer_terminal_without_task":[2],
            "task_received_indices":(3..=60).collect::<Vec<_>>(),
            "task_received_late_nonactivated":[3],
            "activated_indices":terminal,
            "task_received_activated_terminal":(4..=60).collect::<Vec<_>>()
        });
        let actions: Vec<_> = (1..=60)
            .map(|index| serde_json::json!({
                "prepared": if index >= 3 { serde_json::json!({}) } else { Value::Null },
                "tx_id_hex": if index >= 3 { Value::String(format!("{index:064x}")) } else { Value::Null },
                "outcome": if index == 1 { "CLIENT_QUEUE_FULL" } else if index == 2 { "LOCAL_REJECTED" } else { "PASS" }
            }))
            .collect();
        let trace = serde_json::json!({"producer_recipient_census":census,"actions":actions});
        let summary =
            serde_json::json!({"producer_recipient_census":trace["producer_recipient_census"]});
        assert!(census_context(&trace, &summary).is_ok());
        let mut bad = trace.clone();
        bad["producer_recipient_census"]["scheduler_rejected"] = serde_json::json!([1, 4]);
        let bad_summary =
            serde_json::json!({"producer_recipient_census":bad["producer_recipient_census"]});
        assert!(census_context(&bad, &bad_summary).is_err());
        for missing in ["prepared", "tx_id_hex"] {
            let mut bad = trace.clone();
            bad["actions"][2].as_object_mut().unwrap().remove(missing);
            assert!(census_context(&bad, &summary).is_err());
        }
    }

    #[test]
    fn w05_wrapper_and_supply_are_fixed() {
        let reference = Path::new("/private/reference-plan.json");
        let wrapper = serde_json::json!({
            "schema":"cec-concurrent-load-plan-v3",
            "reference_plan_file":reference,
            "kind":"real_wallet",
            "measured_actions":60,
            "arrival_interval_ms":500,
            "offered_interval_ms":30000,
            "drain_seconds":120,
            "artifact_poll_interval_ms":1000,
            "history_poll_interval_ms":1000,
            "observer_roles":2,
            "retry_rounds":2
        });
        assert!(wrapper_context(&wrapper, reference, "real_wallet").is_ok());
        assert!(supply(6100, 17, 17, 17).is_ok());
        assert!(supply(6100, 16, 17, 17).is_err());
    }

    #[test]
    fn w05_current_build_uses_dynamic_git_identity_and_exact_v3_provenance() {
        assert!(git_id("0123456789abcdef0123456789abcdef01234567"));
        assert!(!git_id("0123456789abcdef0123456789abcdef012345678"));
        assert!(!git_id("0123456789abcdef0123456789abcdef0123456G"));

        let hash = "a".repeat(64);
        let paths = [
            "crates/cec-wallet/examples/end_to_end.rs",
            "Cargo.lock",
            "Cargo.toml",
            "crates/cec-wallet/Cargo.toml",
            "artifacts/crypto-profile.json",
            "artifacts/crypto-lock.json",
            "crates/cec-wallet/src/lib.rs",
            "crates/cec-wallet/src/cli.rs",
            "crates/cec-wallet/src/timings.rs",
            "crates/cec-wallet/src/secret_store.rs",
            "crates/cec-crypto/src/lib.rs",
            "crates/cec-crypto/src/timings.rs",
            "crates/cec-ledger/src/lib.rs",
            "crates/cec-core/src/certificate.rs",
            "crates/cec-abci/src/genesis.rs",
            "crates/cec-abci/src/observer.rs",
            "crates/cec-api/src/http.rs",
            "crates/cec-wallet/examples/concurrent_driver/mod.rs",
            "crates/cec-wallet/examples/concurrent_driver/records.rs",
            "crates/cec-wallet/examples/concurrent_driver/workers.rs",
            "crates/cec-wallet/examples/concurrent_load.rs",
            "crates/cec-wallet/examples/concurrent_driver/plan-v3.schema.json",
        ];
        let sources: BTreeMap<_, _> = paths
            .into_iter()
            .map(|path| (path.to_owned(), hash.clone()))
            .collect();
        let concurrent = serde_json::json!({
            "source_sha256":sources,
            "binaries":{"driver":{"sha256":hash}}
        });
        let provenance = match expected_v3_provenance(&concurrent) {
            Ok(value) => value,
            Err(_) => panic!("valid synthetic v3 provenance"),
        };
        assert_eq!(provenance.embedded_source_sha256.len(), 17);
        assert_eq!(provenance.concurrent_records_sha256, "a".repeat(64));
        let mut encoded = serde_json::to_value(&provenance).unwrap();
        encoded
            .as_object_mut()
            .unwrap()
            .remove("concurrent_plan_schema_sha256");
        assert!(serde_json::from_value::<TraceProvenance>(encoded).is_err());
    }

    #[test]
    fn w05_public_result_has_no_private_action_rows() {
        let run = RunResult {
            formal_order: 1,
            kind: "real_wallet".into(),
            mode: "cec".into(),
            repetition: 1,
            run_id: "1".repeat(32),
            prepared_count: 10,
            included_count: 9,
            value_verified_count: 10,
            supply_verified: true,
            distinct_inputs_verified: true,
            exact_outputs_verified: true,
            signed_replay_verified: true,
            histories_unchanged: true,
            action_results_sha256: "2".repeat(64),
        };
        let text = serde_json::to_string(&run).unwrap();
        for forbidden in [
            "tx_id",
            "nullifier",
            "address",
            "receiver",
            "note",
            "witness",
            "allocation",
        ] {
            assert!(!text.contains(forbidden));
        }
    }
}
