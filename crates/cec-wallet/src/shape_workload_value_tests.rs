//! Explicit offline W03/W04 note-shape verification. No production feature or wallet mutation.
//! Monetary values, decrypted notes and journals never implement public output.
use super::*;

const JSON_MAX: usize = 16 * 1024 * 1024;
const ACTIONS: usize = 7;
const SOURCE_LABELS: [&str; 17] = [
    "examples/end_to_end.rs",
    "Cargo.lock",
    "Cargo.toml",
    "cec-wallet/Cargo.toml",
    "crypto-profile.json",
    "crypto-lock.json",
    "cec-wallet/src/lib.rs",
    "cec-wallet/src/cli.rs",
    "cec-wallet/src/timings.rs",
    "cec-wallet/src/secret_store.rs",
    "cec-crypto/src/lib.rs",
    "cec-crypto/src/timings.rs",
    "cec-ledger/src/lib.rs",
    "cec-core/src/certificate.rs",
    "cec-abci/src/genesis.rs",
    "cec-abci/src/observer.rs",
    "cec-api/src/http.rs",
];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Action {
    sample: String,
    sender: String,
    recipient: String,
    #[serde(deserialize_with = "required_option")]
    tx_id_hex: Option<String>,
    outcome: String,
    #[serde(deserialize_with = "required_option")]
    depends_on: Option<usize>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedHistory {
    directory: PathBuf,
    height: u64,
    state_hash_hex: String,
    native_tip_hex: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ValuePlan {
    schema: String,
    experiment: String,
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
    trace_sha256: String,
    drain_sha256: String,
    driver_plan_sha256: String,
    measured_driver_sha256: String,
    measured_source_sha256: BTreeMap<String, String>,
    driver_freeze: Reference,
    drain_validator_sha256: String,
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
        plan.schema == "cec-w03w04-shape-values-plan-v1"
            && plan.experiment == "W03_W04_NOTE_SHAPES"
            && name(&plan.benchmark_name)
            && plan.run_id.len() == 32
            && plan
                .run_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && plan.actions.len() == ACTIONS
            && (1..=4096).contains(&plan.history.height),
        "SHAPE_PLAN_SHAPE",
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
        "SHAPE_PROFILE",
    )?;
    for value in [
        &plan.workload.sha256,
        &plan.export_identity.sha256,
        &plan.trace_sha256,
        &plan.drain_sha256,
        &plan.driver_plan_sha256,
        &plan.measured_driver_sha256,
        &plan.driver_freeze.sha256,
        &plan.drain_validator_sha256,
    ] {
        id(value)?;
    }
    need(
        plan.measured_source_sha256
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            == SOURCE_LABELS.into_iter().collect(),
        "SHAPE_SOURCE_MAP",
    )?;
    for (p, h) in &plan.measured_source_sha256 {
        need(
            Path::new(p)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "SHAPE_SOURCE_PATH",
        )?;
        id(h)?;
    }
    let roles = roles(plan);
    need(
        roles.iter().all(|r| name(r)) && roles.iter().collect::<BTreeSet<_>>().len() == 8,
        "SHAPE_EIGHT_DISTINCT_ROLES",
    )?;
    for (i, (sender, recipient)) in [(0, 1), (2, 3), (2, 3), (3, 4), (4, 5), (4, 6), (4, 7)]
        .iter()
        .enumerate()
    {
        need(
            plan.actions[i].sender == *roles[*sender]
                && plan.actions[i].recipient == *roles[*recipient],
            "SHAPE_RECIPE_ROLES",
        )?;
    }
    let mut txs = BTreeSet::new();
    for (i, a) in plan.actions.iter().enumerate() {
        need(
            a.sample == if i == 0 { "warmup" } else { "measured" }
                && a.depends_on == predecessor(i)
                && outcome(&a.outcome),
            "SHAPE_ACTION_SHAPE",
        )?;
        if let Some(tx) = &a.tx_id_hex {
            need(txs.insert(id(tx)?), "SHAPE_REUSED_TRANSACTION")?;
        }
        need(
            a.outcome != "PASS" || a.tx_id_hex.is_some(),
            "SHAPE_FALSE_PASS",
        )?;
    }
    Ok(())
}
fn required_option<'de, D, T>(d: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(d)
}
fn roles(plan: &ValuePlan) -> [&String; 8] {
    [
        &plan.actions[0].sender,
        &plan.actions[0].recipient,
        &plan.actions[1].sender,
        &plan.actions[1].recipient,
        &plan.actions[3].recipient,
        &plan.actions[4].recipient,
        &plan.actions[5].recipient,
        &plan.actions[6].recipient,
    ]
}
fn predecessor(i: usize) -> Option<usize> {
    if i == 4 { Some(3) } else { None }
}
fn amount(i: usize) -> u64 {
    [2, 10, 6, 15, 4, 4, 4][i]
}
fn change(i: usize) -> u64 {
    [0, 0, 0, 0, 10, 5, 0][i]
}
fn allocations(i: usize) -> &'static [u64] {
    match i {
        0 => &[3],
        2 => &[5, 6, 7],
        _ => &[],
    }
}
fn outcome(v: &str) -> bool {
    matches!(
        v,
        "PASS"
            | "TIMED_OUT"
            | "POLL_LIMIT"
            | "LOCAL_REJECTED"
            | "DEPENDENCY_UNREACHED"
            | "INVALID_EVIDENCE"
            | "FAILED"
    )
}

fn array<'a>(v: &'a Value, key: &str, max: usize) -> ScanResult<&'a [Value]> {
    let a = v[key].as_array().ok_or(Failure("SHAPE_ARRAY"))?;
    need(a.len() <= max, "SHAPE_ARRAY_LIMIT")?;
    Ok(a)
}
fn number(v: &Value) -> ScanResult<u64> {
    v.as_u64().ok_or(Failure("SHAPE_INTEGER"))
}
// Every JSON layer rejects duplicate keys before typed or semantic decoding.
fn strict_json(raw: &[u8]) -> serde_json::Result<Value> {
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Unique;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("bounded unique JSON")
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
                        .ok_or_else(|| E::custom("SHAPE_JSON_NUMBER"))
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
                    let mut v = Vec::new();
                    while let Some(x) = a.next_element::<Unique>()? {
                        v.push(x.0);
                    }
                    Ok(Unique(Value::Array(v)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Unique, A::Error> {
                    let mut v = serde_json::Map::new();
                    while let Some((k, x)) = a.next_entry::<String, Unique>()? {
                        if v.insert(k, x.0).is_some() {
                            return Err(serde::de::Error::custom("SHAPE_DUPLICATE_JSON"));
                        }
                    }
                    Ok(Unique(Value::Object(v)))
                }
            }
            d.deserialize_any(Visitor)
        }
    }
    serde_json::from_slice::<Unique>(raw).map(|v| v.0)
}
fn build_context(plan: &ValuePlan, freeze: &Value) -> ScanResult<()> {
    need(
        freeze["schema"] == "cec-sequential-load-build-review-v1"
            && freeze["state"] == "COMPONENT_PASS_NATIVE_NOT_RUN"
            && freeze["binaries"]["driver"]["sha256"] == plan.measured_driver_sha256
            && freeze["source_sha256"]["scripts/cec-sequential-drain.py"]
                == plan.drain_validator_sha256
            && freeze["cargo"] == serde_json::json!({"locked":true,"offline":true})
            && freeze["owned_processes"] == serde_json::json!([])
            && freeze["original_source_copy_verified"] == true,
        "SHAPE_BUILD_IDENTITY",
    )?;
    for key in ["check", "clippy", "release_link"] {
        need(
            freeze["results"][key] == "PASS",
            "SHAPE_BUILD_QUALIFICATION",
        )?;
    }
    need(
        number(&freeze["results"]["pure_tests"]["passed"])? >= 55
            && freeze["results"]["pure_tests"]["failed"] == 0
            && freeze["results"]["pure_tests"]["ignored"] == 0,
        "SHAPE_BUILD_TESTS",
    )?;
    for (label, hash) in &plan.measured_source_sha256 {
        let path = match label.as_str() {
            "examples/end_to_end.rs" => "crates/cec-wallet/examples/end_to_end.rs".into(),
            "Cargo.lock" | "Cargo.toml" => label.clone(),
            "crypto-profile.json" | "crypto-lock.json" => format!("artifacts/{label}"),
            _ => format!("crates/{label}"),
        };
        need(
            freeze["source_sha256"][&path] == *hash,
            "SHAPE_BUILD_SOURCE",
        )?;
    }
    Ok(())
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
        "SHAPE_INPUT_IO",
    )?;
    let before = check(f.metadata(), "SHAPE_INPUT_IO")?;
    need(
        before.is_file() && before.nlink() == 1 && before.len() <= maximum as u64,
        "SHAPE_INPUT_BOUND",
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    check(
        (&mut f).take((maximum + 1) as u64).read_to_end(&mut raw),
        "SHAPE_INPUT_IO",
    )?;
    let after = check(f.metadata(), "SHAPE_INPUT_IO")?;
    let named = check(fs::symlink_metadata(path), "SHAPE_INPUT_IO")?;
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
        "SHAPE_INPUT_CHANGED",
    )?;
    Ok((raw, before))
}
fn owner_path(root: &Path, path: &Path, directory: bool) -> ScanResult<()> {
    within(root, path)?;
    private(root, true)?;
    let mut cursor = root.to_path_buf();
    for part in check(path.strip_prefix(root), "SHAPE_SCOPE")?.components() {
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
            "SHAPE_LEASE_IO",
        )?;
        let meta = check(lock.metadata(), "SHAPE_LEASE_IO")?;
        need(
            meta.is_file() && meta.nlink() == 1 && meta.len() == 0,
            "SHAPE_LEASE_SHAPE",
        )?;
        // SAFETY: flock operates only on this retained descriptor, without waiting.
        need(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0,
            "SHAPE_ACTIVE_RUN",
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
        let run = self.lock_path.parent().ok_or(Failure("SHAPE_SCOPE"))?;
        if owner && path.starts_with(run) {
            owner_path(run, path, false)?;
        }
        let (raw, meta) = snapshot(path, maximum, owner)?;
        let digest: Id = Sha256::digest(raw.as_slice()).into();
        need(expected.is_none_or(|e| e == digest), "SHAPE_HASH_MISMATCH")?;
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
            "SHAPE_JSON",
        )
    }
    fn pid(&mut self, value: &Value) -> ScanResult<()> {
        let pid = number(value)?;
        need((2..=i32::MAX as u64).contains(&pid), "SHAPE_PID")?;
        self.pids.insert(pid);
        Ok(())
    }
    fn recheck(&self) -> ScanResult<()> {
        need(
            identity(&check(self.lock.metadata(), "SHAPE_LEASE_IO")?) == self.lock_identity
                && identity(&check(
                    fs::symlink_metadata(&self.lock_path),
                    "SHAPE_LEASE_IO",
                )?) == self.lock_identity,
            "SHAPE_LEASE_CHANGED",
        )?;
        for held in &self.held {
            let run = self.lock_path.parent().ok_or(Failure("SHAPE_SCOPE"))?;
            if held.private && held.path.starts_with(run) {
                owner_path(run, &held.path, false)?;
            }
            let (raw, meta) = snapshot(&held.path, held.maximum, held.private)?;
            need(
                identity(&meta) == held.identity
                    && Sha256::digest(raw.as_slice()).as_slice() == held.digest,
                "SHAPE_INPUT_CHANGED",
            )?;
        }
        for pid in &self.pids {
            need(
                !check(
                    Path::new("/proc").join(pid.to_string()).try_exists(),
                    "SHAPE_PID_IO",
                )?,
                "SHAPE_PROCESS_ACTIVE",
            )?;
        }
        if let Some(path) = &self.cgroup {
            need(
                !check(path.try_exists(), "SHAPE_CGROUP_IO")?,
                "SHAPE_CGROUP_PRESENT",
            )?;
        }
        Ok(())
    }
}

fn context(v: &Value, plan: &ValuePlan, manifest_key: &str) -> ScanResult<()> {
    need(
        v["run_id"] == plan.run_id && v[manifest_key] == plan.run_manifest_sha256,
        "SHAPE_RUN_CONTEXT",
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
        result["schema"] == "cec-sequential-namespace-supervisor-v1"
            && result["status"] == "PASS"
            && result["driver_exit_code"] == result["driver"]["expected_driver_exit_code"]
            && matches!(result["driver_exit_code"].as_i64(), Some(0 | 1))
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
            && closeout["schema"] == "cec-sequential-closeout-v1"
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
        "SHAPE_CLOSED_COLLECTION_REQUIRED",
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
        "SHAPE_CGROUP_IDENTITY",
    )?;
    guard.cgroup = Some(Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/')));
    let census = &result["namespace_census"];
    let rows = array(census, "identities", 1024)?;
    need(
        !rows.is_empty()
            && census["identities_absent"] == rows.len()
            && census["only_outer_and_wrapper_ancestors_live"] == true,
        "SHAPE_CENSUS",
    )?;
    for row in rows {
        need(
            row["identity_absent"] == true
                && row["exit_code"].as_i64().is_some()
                && number(&row["start_ticks"])? > 0,
            "SHAPE_TERMINAL_PROCESS",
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
                "SHAPE_TERMINAL_PROCESS",
            )?;
            guard.pid(&row["pid"])?;
        }
    }
    guard.recheck()
}

fn witness(note: &OwnedNote, ledger: &Ledger, spent_by: Option<&Id>) -> ScanResult<()> {
    let position = note.position.ok_or(Failure("SHAPE_NOTE_POSITION"))?;
    let index = usize::try_from(position).map_err(|_| Failure("SHAPE_NOTE_POSITION"))?;
    let commitment = ExtractedNoteCommitment::from(note.note.commitment());
    need(
        ledger.commitments().get(index) == Some(&note.commitment)
            && ledger.spends().get(&note.nullifier) == spent_by
            && check(ledger.tree().witness(position), "SHAPE_WITNESS")?.root(commitment)
                == ledger.tree().root(),
        "SHAPE_WITNESS",
    )
}
fn inventory(wallet: &Wallet, genesis: &Ledger) -> ScanResult<BTreeMap<Id, OwnedNote>> {
    let viewing = check(wallet.viewing_key(), "SHAPE_VIEWING_KEY")?;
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
                "SHAPE_GENESIS_NOTE",
            )?;
        }
    }
    Ok(notes)
}
fn apply_transfer(
    balances: &mut [u128],
    sender: usize,
    recipient: usize,
    value: u64,
) -> ScanResult<()> {
    balances[sender] = balances[sender]
        .checked_sub(u128::from(value) + 1)
        .ok_or(Failure("SHAPE_BALANCE_ARITHMETIC"))?;
    balances[recipient] = balances[recipient]
        .checked_add(u128::from(value))
        .ok_or(Failure("SHAPE_BALANCE_ARITHMETIC"))?;
    Ok(())
}
fn submitted(row: &Value) -> ScanResult<bool> {
    Ok(!row["tx_id_hex"].is_null()
        && array(row, "commands", 512)?.iter().any(|c| {
            matches!(c["command"].as_str(), Some("send" | "retry"))
                && c["offsets_ns"]["submit_request_started"].as_u64().is_some()
        }))
}
fn evidence_context(
    plan: &ValuePlan,
    trace: &Value,
    drain: &Value,
    reference: &Value,
    result: &Value,
) -> ScanResult<()> {
    for v in [trace, drain, reference] {
        context(v, plan, "run_manifest_sha256")?;
    }
    need(
        trace["schema"] == "cec-wallet-end-to-end-trace-v1"
            && matches!(trace["state"].as_str(), Some("PASS" | "INCOMPLETE"))
            && drain["schema"] == "cec-wallet-end-to-end-drain-v1"
            && matches!(
                drain["state"].as_str(),
                Some("COLLECTION_COMPLETE" | "INCOMPLETE")
            )
            && trace["mode"] == result["mode"]
            && drain["mode"] == trace["mode"]
            && drain["provenance"] == trace["provenance"]
            && drain["original_trace_sha256"] == plan.trace_sha256
            && drain["original_plan_sha256"] == plan.driver_plan_sha256
            && drain["original_trace_state"] == trace["state"]
            && reference["schema"] == "cec-wallet-end-to-end-plan-v2"
            && reference["run_directory"].as_str() == plan.run_directory.to_str()
            && reference["drain_seconds"] == 30
            && reference["poll_interval_ms"] == 1000
            && reference["max_polls_per_action"] == 120
            && reference["artifact_timeout_ms"] == 2000
            && reference["max_exact_retries"] == 2
            && trace["initial_empty_wallet_checks"] == serde_json::json!([4])
            && result["driver"]["schema"] == "cec-sequential-driver-observation-v2"
            && result["driver"]["original_trace_state"] == trace["state"]
            && result["driver"]["drain"]["collection_state"] == drain["state"],
        "SHAPE_EVIDENCE_CONTEXT",
    )?;
    let pass = trace["state"] == "PASS" && drain["state"] == "COLLECTION_COMPLETE";
    need(
        result["driver"]["state"] == if pass { "PASS" } else { "INCOMPLETE" }
            && result["driver_exit_code"] == if pass { 0 } else { 1 },
        "SHAPE_EXIT_CONTEXT",
    )?;
    let rows = array(trace, "actions", ACTIONS)?;
    let drows = array(drain, "actions", ACTIONS)?;
    need(
        rows.len() == ACTIONS && drows.len() == ACTIONS,
        "SHAPE_ACTION_COUNT",
    )?;
    for (i, a) in plan.actions.iter().enumerate() {
        let row = &rows[i];
        let d = &drows[i];
        need(
            row["sample"] == a.sample
                && row["outcome"] == a.outcome
                && row["tx_id_hex"] == serde_json::json!(a.tx_id_hex)
                && row["depends_on"] == serde_json::json!(a.depends_on)
                && d["index"] == i
                && d["sample"] == a.sample
                && d["original_outcome"] == a.outcome
                && d["original_deadline_ns"] == row["deadline_ns"]
                && d["tx_id_hex"] == row["tx_id_hex"]
                && d["submitted"] == submitted(row)?
                && matches!(
                    d["disposition"].as_str(),
                    Some(
                        "NOT_SUBMITTED"
                            | "INVALID_ORIGINAL_EVIDENCE"
                            | "PENDING"
                            | "OBSERVATION_FAILED"
                            | "COMPLETE_BEFORE_DRAIN"
                            | "COMPLETE_DURING_DRAIN"
                    )
                ),
            "SHAPE_ACTION_CONTEXT",
        )?;
        let start = number(&row["started_ns"])?;
        need(
            start.checked_add(120_000_000_000) == row["deadline_ns"].as_u64()
                && row["finished_ns"].as_u64().is_some_and(|n| n >= start),
            "SHAPE_ORIGINAL_CLOCK",
        )?;
        if a.outcome == "DEPENDENCY_UNREACHED" {
            need(
                a.depends_on.is_some() && a.tx_id_hex.is_none() && !submitted(row)?,
                "SHAPE_UNREACHED",
            )?;
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct ActionResult {
    index: usize,
    sample: String,
    observed_outcome: String,
    tx_id_hex: Option<String>,
    prepared_transaction_id_hex: Option<String>,
    original_operation_state: Option<OperationState>,
    included_in_final_history: bool,
    output_values_verified: bool,
    shape: Option<crate::note_shapes::ShapeFacts>,
    disposition: &'static str,
    depends_on: Option<usize>,
    submitted_in_original_trace: bool,
    drain_disposition: String,
    timing_outcome_unchanged: bool,
}

fn expected_inputs(
    i: usize,
    txs: &[Option<Id>],
) -> ScanResult<Vec<crate::note_shapes::ExpectedInput>> {
    use crate::note_shapes::{ExpectedInput as E, InputOrigin as O};
    let prior = |j| {
        txs.get(j)
            .copied()
            .flatten()
            .ok_or(Failure("SHAPE_PREDECESSOR_TX"))
    };
    Ok(match i {
        0 => vec![E {
            value: 3,
            origin: O::Genesis,
        }],
        1 => vec![
            E {
                value: 5,
                origin: O::Genesis,
            },
            E {
                value: 6,
                origin: O::Genesis,
            },
        ],
        2 => vec![E {
            value: 7,
            origin: O::Genesis,
        }],
        3 => vec![
            E {
                value: 10,
                origin: O::Recipient(prior(1)?),
            },
            E {
                value: 6,
                origin: O::Recipient(prior(2)?),
            },
        ],
        4 => vec![E {
            value: 15,
            origin: O::Recipient(prior(3)?),
        }],
        5 => vec![E {
            value: 10,
            origin: O::Change(prior(4)?),
        }],
        6 => vec![E {
            value: 5,
            origin: O::Change(prior(5)?),
        }],
        _ => return Err(Failure("SHAPE_ACTION_INDEX")),
    })
}

fn match_origin_inputs(
    actual: &[crate::note_shapes::ExpectedInput],
    expected: &[crate::note_shapes::ExpectedInput],
) -> ScanResult<()> {
    need(
        !actual.is_empty() && actual.len() <= 2 && actual.len() == expected.len(),
        "SHAPE_INPUT_COUNT",
    )?;
    let mut used = BTreeSet::new();
    for input in actual {
        let j = expected
            .iter()
            .enumerate()
            .position(|(j, e)| !used.contains(&j) && input == e)
            .ok_or(Failure("SHAPE_INPUT_ORIGIN_VALUE"))?;
        used.insert(j);
    }
    Ok(())
}

fn check_facts(f: &crate::note_shapes::ShapeFacts, i: usize, cec: bool) -> ScanResult<()> {
    let inputs = [1, 2, 1, 2, 1, 1, 1][i];
    let changes = usize::from(change(i) > 0);
    need(
        f.real_input_notes == inputs
            && f.recipient_output_notes == 1
            && f.change_output_notes == changes
            && f.native_input_padding_slots == 2 - inputs
            && f.native_output_padding_slots == 1 - changes
            && f.prior_checkpoint_input_notes == if i < 3 { 0 } else { inputs }
            && f.exact_durable_payment_verified
            && f.native_payment_verified
            && f.recipient_and_change_commitments_verified
            && f.eligible_input_witnesses_verified
            && f.checkpoint_output_witnesses_verified
            && f.input_values_fee_and_change_verified
            && f.strictly_prior_checkpoint_dependencies_verified
            && f.native_checkpoint_verified
            && f.cec_receipt_verified == if cec { Some(true) } else { None },
        "SHAPE_ASSERTION_FACTS",
    )
}

/// Test-only memory hydration follows the production scan's native checks.
/// It calls neither scan/persist nor any receive/retry/address operation. The
/// original disk is restored before returning, and the backing store is rechecked.
fn hydrate(wallet: &mut Wallet, crypto: &NativeCrypto, ledger: &Ledger) -> ScanResult<()> {
    check(wallet.healthy(), "SHAPE_WALLET_UNCERTAIN")?;
    check(wallet.check_history(ledger), "SHAPE_WALLET_HISTORY")?;
    need(!wallet.disk.seed_only_guard, "SHAPE_GUARDED_WALLET")?;
    check(wallet.store.check_current(), "SHAPE_WALLET_CHANGED")?;
    let viewing = check(wallet.viewing_key(), "SHAPE_VIEWING_KEY")?;
    let mut notes = inventory(wallet, ledger)?;
    for entry in ledger.committed_payments() {
        check(
            collect_payment(
                &mut notes,
                &viewing,
                entry.payment(),
                Some(entry.first_position()),
            ),
            "SHAPE_FINAL_DECRYPT",
        )?;
    }
    for receipt in &wallet.disk.receipts {
        let payment = check(
            verify_receipt(crypto, ledger, &receipt.bytes),
            "SHAPE_NATIVE_CACHED_RECEIPT",
        )?;
        need(payment.tx_id() == &receipt.tx, "SHAPE_RECEIPT_TX")?;
        if !ledger.applied().contains_key(&receipt.tx) {
            check(
                collect_payment(&mut notes, &viewing, &payment, None),
                "SHAPE_PENDING_DECRYPT",
            )?;
        }
    }
    let mut locks = BTreeSet::new();
    for op in &mut wallet.disk.operations {
        let payment = check(
            crypto.verify_payment(
                &op.bytes,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            ),
            "SHAPE_NATIVE_PAYMENT",
        )?;
        need(
            payment.tx_id() == &op.tx
                && !op.inputs.is_empty()
                && op.inputs.len() <= 2
                && op.inputs.iter().collect::<BTreeSet<_>>().len() == op.inputs.len()
                && op.inputs.iter().all(|nf| payment.nullifiers().contains(nf)),
            "SHAPE_OPERATION",
        )?;
        locks.extend(op.inputs.iter().copied());
        if ledger.applied().contains_key(&op.tx) {
            op.state = OperationState::Checkpointed;
        } else if op
            .inputs
            .iter()
            .any(|nf| ledger.spends().get(nf).is_some_and(|tx| *tx != op.tx))
        {
            op.state = OperationState::Conflicted;
        }
    }
    for note in notes.values_mut() {
        note.state = if ledger.spends().contains_key(&note.nullifier) {
            NoteState::Spent
        } else if note.position.is_none() {
            NoteState::FinalNotYetSpendable
        } else if locks.contains(&note.nullifier) {
            NoteState::Pending
        } else {
            NoteState::Spendable
        };
        if note.position.is_some() {
            witness(note, ledger, ledger.spends().get(&note.nullifier))?;
        }
    }
    wallet.notes = notes;
    wallet.ledger = Some(ledger.clone());
    Ok(())
}

fn verify_recipe(
    plan: &ValuePlan,
    wallets: &mut [Wallet],
    sources: &[WalletSource],
    requests: &[PaymentRequest],
    native: (&NativeCrypto, &Ledger),
    ledger: &Ledger,
    observations: (&Value, &Value),
) -> ScanResult<Vec<ActionResult>> {
    need(
        wallets.len() == 8
            && sources.len() == 8
            && requests.len() == ACTIONS
            && ledger.payment_context().fee == 1,
        "SHAPE_RECIPE",
    )?;
    let original: Vec<_> = wallets.iter().map(|w| w.disk.clone()).collect();
    let result = verify_recipe_inner(
        plan,
        wallets,
        sources,
        requests,
        native,
        ledger,
        observations,
    );
    for (wallet, disk) in wallets.iter_mut().zip(original) {
        wallet.disk = disk;
    }
    for wallet in wallets {
        check(wallet.store.check_current(), "SHAPE_WALLET_CHANGED")?;
    }
    result
}

fn verify_recipe_inner(
    plan: &ValuePlan,
    wallets: &mut [Wallet],
    sources: &[WalletSource],
    requests: &[PaymentRequest],
    native: (&NativeCrypto, &Ledger),
    ledger: &Ledger,
    observations: (&Value, &Value),
) -> ScanResult<Vec<ActionResult>> {
    use crate::note_shapes::{ExpectedInput, InputOrigin};
    let wi = |name: &str| {
        sources
            .iter()
            .position(|s| s.wallet_directory == plan.run_directory.join("wallets").join(name))
            .ok_or(Failure("SHAPE_WALLET_ROLE"))
    };
    let senders = plan
        .actions
        .iter()
        .map(|a| wi(&a.sender))
        .collect::<ScanResult<Vec<_>>>()?;
    let recipients = plan
        .actions
        .iter()
        .map(|a| wi(&a.recipient))
        .collect::<ScanResult<Vec<_>>>()?;
    let mut expected_balances = vec![0u128; 8];
    for (role, name) in roles(plan).iter().enumerate() {
        let index = wi(name)?;
        let notes = inventory(&wallets[index], native.1)?;
        let mut values: Vec<_> = notes
            .values()
            .filter(|n| n.note.value().inner() > 0)
            .map(|n| n.note.value().inner())
            .collect();
        values.sort_unstable();
        need(values == allocations(role), "SHAPE_INITIAL_INVENTORY")?;
        expected_balances[index] = values.iter().map(|v| u128::from(*v)).sum();
    }
    let mut txs = vec![None; ACTIONS];
    let mut original_states = [None; ACTIONS];
    // Match every operation to its exact native recipient/request and sender,
    // even if a prepared tx never reached the trace. No first-operation shortcut.
    for (index, wallet) in wallets.iter().enumerate() {
        for op in &wallet.disk.operations {
            let payment = check(
                native.0.verify_payment(
                    &op.bytes,
                    &ledger.payment_context(),
                    ledger.accepted_roots(),
                ),
                "SHAPE_NATIVE_PAYMENT",
            )?;
            need(payment.tx_id() == &op.tx, "SHAPE_OPERATION_TX")?;
            let mut matched = Vec::new();
            for i in 0..ACTIONS {
                if senders[i] != index {
                    continue;
                }
                let request = &requests[i];
                let recipient = &wallets[recipients[i]];
                let viewing = check(recipient.viewing_key(), "SHAPE_VIEWING_KEY")?;
                let mut notes = BTreeMap::new();
                check(
                    collect_payment(&mut notes, &viewing, &payment, None),
                    "SHAPE_RECIPIENT_DECRYPT",
                )?;
                let positive: Vec<_> = notes
                    .values()
                    .filter(|n| n.note.value().inner() > 0)
                    .collect();
                if positive.len() == 1
                    && positive[0].note.recipient() == request.receiver
                    && positive[0].note.value().inner() == amount(i)
                {
                    matched.push(i);
                }
            }
            need(
                matched.len() == 1,
                "SHAPE_UNDECLARED_OR_AMBIGUOUS_OPERATION",
            )?;
            let i = matched[0];
            need(
                txs[i].replace(op.tx).is_none(),
                "SHAPE_DUPLICATE_ACTION_OPERATION",
            )?;
            original_states[i] = Some(op.state);
        }
    }
    need(
        txs.iter().flatten().collect::<BTreeSet<_>>().len() == txs.iter().flatten().count(),
        "SHAPE_REUSED_OPERATION",
    )?;
    let included: Vec<_> = txs
        .iter()
        .map(|t| t.is_some_and(|tx| ledger.applied().contains_key(&tx)))
        .collect();
    need(
        ledger
            .committed_payments()
            .iter()
            .all(|e| txs.contains(&Some(*e.payment().tx_id())))
            && ledger.committed_payments().len() == included.iter().filter(|x| **x).count(),
        "SHAPE_UNDECLARED_PAYMENT",
    )?;
    need(
        ledger.issued() == 21
            && ledger.issued() == native.1.issued()
            && ledger.burned() == included.iter().filter(|x| **x).count() as u128
            && ledger.spends().len()
                == native.1.spends().len() + 2 * ledger.committed_payments().len(),
        "SHAPE_SUPPLY_CENSUS",
    )?;
    for wallet in wallets.iter_mut() {
        hydrate(wallet, native.0, ledger)?;
    }
    let mut results = Vec::new();
    for (i, action) in plan.actions.iter().enumerate() {
        let sender = &wallets[senders[i]];
        let recipient = &wallets[recipients[i]];
        let request = &requests[i];
        let viewing = check(sender.viewing_key(), "SHAPE_VIEWING_KEY")?;
        let recipient_viewing = check(recipient.viewing_key(), "SHAPE_VIEWING_KEY")?;
        need(
            request.amount == amount(i)
                && request.network == ledger.context().network
                && recipient_viewing.scope_for_address(&request.receiver) == Some(Scope::External),
            "SHAPE_REQUEST",
        )?;
        if let Some(tx) = &action.tx_id_hex {
            need(txs[i] == Some(id(tx)?), "SHAPE_ACTION_JOURNAL")?;
        }
        need(
            action.outcome != "DEPENDENCY_UNREACHED" || txs[i].is_none(),
            "SHAPE_UNREACHED_OPERATION",
        )?;
        need(
            action.outcome != "PASS" || included[i],
            "SHAPE_PASS_MISSING_INCLUSION",
        )?;
        let mut shape_facts = None;
        if let Some(tx) = txs[i] {
            if let Some(prior) = action.depends_on {
                need(
                    plan.actions[prior].outcome == "PASS" && included[prior],
                    "SHAPE_DEPENDENCY_ORIGINAL_PASS",
                )?;
            }
            let op = sender
                .disk
                .operations
                .iter()
                .find(|o| o.tx == tx)
                .ok_or(Failure("SHAPE_OPERATION"))?;
            let payment = check(
                native.0.verify_payment(
                    &op.bytes,
                    &ledger.payment_context(),
                    ledger.accepted_roots(),
                ),
                "SHAPE_NATIVE_PAYMENT",
            )?;
            let mut actual = Vec::new();
            for nf in &op.inputs {
                let note = sender.notes.get(nf).ok_or(Failure("SHAPE_INPUT_NOTE"))?;
                need(
                    note.note.value().inner() > 0 && payment.nullifiers().contains(nf),
                    "SHAPE_REAL_INPUT",
                )?;
                let origin = if native
                    .1
                    .genesis_entries()
                    .iter()
                    .any(|g| g.entry_id() == &note.origin)
                {
                    InputOrigin::Genesis
                } else {
                    let prior = ledger
                        .applied()
                        .get(&note.origin)
                        .ok_or(Failure("SHAPE_PRIOR_INCLUSION"))?;
                    if included[i] {
                        need(
                            prior.0 < ledger.applied()[&tx].0,
                            "SHAPE_STRICT_PRIOR_HEIGHT",
                        )?;
                    }
                    match viewing.scope_for_address(&note.note.recipient()) {
                        Some(Scope::External) => InputOrigin::Recipient(note.origin),
                        Some(Scope::Internal) => InputOrigin::Change(note.origin),
                        None => return Err(Failure("SHAPE_INPUT_OWNER")),
                    }
                };
                witness(note, ledger, if included[i] { Some(&tx) } else { None })?;
                actual.push(ExpectedInput {
                    value: note.note.value().inner(),
                    origin,
                });
            }
            match_origin_inputs(&actual, &expected_inputs(i, &txs)?)?;
            need(
                payment.fee() == 1
                    && actual.iter().map(|v| u128::from(v.value)).sum::<u128>()
                        == u128::from(amount(i) + change(i) + 1),
                "SHAPE_CONSERVATION",
            )?;
            let mut output = BTreeMap::new();
            check(
                collect_payment(&mut output, &viewing, &payment, None),
                "SHAPE_CHANGE",
            )?;
            let positive: Vec<_> = output
                .values()
                .filter(|n| n.note.value().inner() > 0)
                .collect();
            need(
                positive.len() == usize::from(change(i) > 0)
                    && positive.iter().all(|n| {
                        n.note.value().inner() == change(i)
                            && viewing.scope_for_address(&n.note.recipient())
                                == Some(Scope::Internal)
                    }),
                "SHAPE_EXACT_CHANGE",
            )?;
            if included[i] {
                need(
                    ledger
                        .committed_payments()
                        .iter()
                        .any(|e| e.payment().tx_id() == &tx && e.payment().bytes() == op.bytes),
                    "SHAPE_EXACT_COMMITTED_BYTES",
                )?;
                let cec = ledger.descriptor().mode() == Mode::Cec;
                let missing = cec && !recipient.disk.receipts.iter().any(|r| r.tx == tx);
                let checked = sender.assert_committed_note_shape(
                    native.0,
                    recipient,
                    &tx,
                    request,
                    &expected_inputs(i, &txs)?,
                    change(i),
                );
                match checked {
                    Ok(facts) => {
                        check_facts(&facts, i, cec)?;
                        shape_facts = Some(facts);
                    }
                    Err(WalletError::Receipt) if missing => {}
                    Err(_) => return Err(Failure("SHAPE_COMMITTED_ASSERTION")),
                }
                apply_transfer(&mut expected_balances, senders[i], recipients[i], amount(i))?;
            }
        }
        let disposition = if included[i] {
            if shape_facts.is_none() {
                "INCLUDED_CEC_RECEIPT_EVIDENCE_UNAVAILABLE"
            } else if action.outcome == "PASS" {
                "INCLUDED_SHAPE_VERIFIED"
            } else {
                "INCLUDED_LATER_OR_CENSORED_TIMING_UNCHANGED"
            }
        } else if txs[i].is_some() {
            "PREPARED_NOT_INCLUDED_NO_COMMITTED_SHAPE_CLAIM"
        } else {
            "NOT_PREPARED_SHAPE_UNAVAILABLE"
        };
        results.push(ActionResult {
            index: i,
            sample: action.sample.clone(),
            observed_outcome: action.outcome.clone(),
            tx_id_hex: action.tx_id_hex.clone(),
            prepared_transaction_id_hex: txs[i].map(hex::encode),
            original_operation_state: original_states[i],
            included_in_final_history: included[i],
            output_values_verified: txs[i].is_some(),
            shape: shape_facts,
            disposition,
            depends_on: action.depends_on,
            submitted_in_original_trace: submitted(&observations.0["actions"][i])?,
            drain_disposition: field(&observations.1["actions"][i], "disposition")?.into(),
            timing_outcome_unchanged: true,
        });
    }
    for (i, wallet) in wallets.iter().enumerate() {
        let mut total = 0u128;
        for note in wallet
            .notes
            .values()
            .filter(|n| n.note.value().inner() > 0 && n.position.is_some())
        {
            let spend = ledger.spends().get(&note.nullifier);
            need(
                spend.is_none_or(|tx| txs.contains(&Some(*tx))),
                "SHAPE_UNDECLARED_SPEND",
            )?;
            witness(note, ledger, spend)?;
            if spend.is_none() {
                total += u128::from(note.note.value().inner());
            }
        }
        need(total == expected_balances[i], "SHAPE_TERMINAL_INVENTORY")?;
        for receipt in &wallet.disk.receipts {
            let j = txs
                .iter()
                .position(|tx| *tx == Some(receipt.tx))
                .ok_or(Failure("SHAPE_UNDECLARED_RECEIPT"))?;
            need(
                senders[j] == i || recipients[j] == i,
                "SHAPE_UNRELATED_RECEIPT",
            )?;
            let payment = check(
                verify_receipt(native.0, ledger, &receipt.bytes),
                "SHAPE_NATIVE_CACHED_RECEIPT",
            )?;
            need(
                wallets[senders[j]]
                    .disk
                    .operations
                    .iter()
                    .any(|op| op.tx == receipt.tx && op.bytes == payment.bytes()),
                "SHAPE_RECEIPT_EXACT_BYTES",
            )?;
        }
    }
    Ok(results)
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
        Some(id(hash.as_str().ok_or(Failure("SHAPE_REFERENCE"))?)?),
    )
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
        "SHAPE_SIGNED_HISTORY_CONTEXT",
    )
}
fn final_prefix_context(plan: &ValuePlan, result: &Value) -> ScanResult<()> {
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
        "SHAPE_FINAL_PREFIX_BINDING",
    )
}

fn execute(plan_path: &Path, expected_plan: Id) -> ScanResult<()> {
    let (raw, _) = snapshot(plan_path, 64 * 1024, true)?;
    need(
        Sha256::digest(raw.as_slice()).as_slice() == expected_plan,
        "SHAPE_PLAN_HASH",
    )?;
    let plan: ValuePlan = check(
        serde_json::from_value(check(strict_json(&raw), "SHAPE_PLAN_JSON")?),
        "SHAPE_PLAN_ENCODING",
    )?;
    shape(&plan)?;
    let root = check(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize(),
        "SHAPE_ROOT",
    )?;
    let local = check(root.join(".local").canonicalize(), "SHAPE_ROOT")?;
    owner_path(&local, &plan.run_directory, true)?;
    owner_path(&plan.run_directory, plan_path, false)?;
    let mut guard = Guard::new(&plan.run_directory)?;
    let image = check(std::env::current_exe(), "SHAPE_EXECUTING_IMAGE")?;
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
        "SHAPE_MANIFEST_CONTEXT",
    )?;
    let evidence_root = root
        .parent()
        .ok_or(Failure("SHAPE_ROOT"))?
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
        "SHAPE_EXPORT_CONTEXT",
    )?;
    let files = report["files_sha256"]
        .as_object()
        .ok_or(Failure("SHAPE_EXPORT_ALLOWLIST"))?;
    need(
        !files.is_empty() && files.len() <= MAX_FILES,
        "SHAPE_EXPORT_LIMIT",
    )?;
    let mut public_files = Vec::new();
    let mut total = 0u64;
    for (relative, digest) in files {
        need(
            Path::new(relative)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "SHAPE_EXPORT_PATH",
        )?;
        let path = plan.export_directory.join(relative);
        within(&plan.export_directory, &path)?;
        let expected = id(digest.as_str().ok_or(Failure("SHAPE_EXPORT_HASH"))?)?;
        let bytes = guard.hold(&path, MAX_FILE, false, Some(expected))?;
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or(Failure("SHAPE_EXPORT_LIMIT"))?;
        need(total <= MAX_TOTAL, "SHAPE_EXPORT_LIMIT")?;
        public_files.push((path, expected));
    }
    let expected_identity = plan
        .export_directory
        .join("benchmarks")
        .join(format!("sequential-{}", plan.benchmark_name))
        .join("identity.json");
    need(
        plan.export_identity.path == expected_identity
            && public_files.iter().any(|(p, h)| {
                p == &expected_identity && id(&plan.export_identity.sha256).ok().as_ref() == Some(h)
            }),
        "SHAPE_IDENTITY_ALLOWLIST",
    )?;
    let export = guard.json(
        &expected_identity,
        false,
        Some(id(&plan.export_identity.sha256)?),
    )?;
    need(
        export["schema"] == "cec-sequential-namespace-identity-v2"
            && export["run_id"] == plan.run_id
            && export["mode"] == manifest["mode"]
            && export["profile_id_hex"] == plan.profile_id_hex
            && export["config_hash_hex"] == plan.config_hash_hex
            && export["engine_genesis_sha256"] == manifest["engine_genesis_sha256"]
            && export["required_wallet_scan_groups"] == serde_json::json!([8])
            && matches!(export["kind"].as_str(), Some("real_wallet")),
        "SHAPE_EXPORT_IDENTITY",
    )?;
    let directory = plan
        .run_directory
        .join("evidence")
        .join(format!("sequential-{}", plan.benchmark_name));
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
    final_prefix_context(&plan, &result)?;
    need(
        result["mode"] == export["mode"]
            && result["kind"] == export["kind"]
            && result["workload_sha256"] == plan.workload.sha256
            && export["workload_sha256"] == plan.workload.sha256,
        "SHAPE_WORKLOAD_BINDING",
    )?;
    let processes = held_json(
        &mut guard,
        &plan.run_directory.join("processes.json"),
        &hashes["process_history"],
    )?;
    context(&processes, &plan, "manifest_sha256")?;
    let process_rows = array(&processes, "processes", 8)?;
    need(process_rows.len() == 8, "SHAPE_PROCESS_CENSUS")?;
    for row in process_rows {
        guard.pid(&row["pid"])?;
    }
    let trace = held_json(
        &mut guard,
        &directory.join("driver/trace.json"),
        &hashes["driver_trace"],
    )?;
    let drain = held_json(
        &mut guard,
        &directory.join("driver/drain.json"),
        &hashes["driver_drain"],
    )?;
    let reference = held_json(
        &mut guard,
        &directory.join("private/driver-plan.json"),
        &hashes["driver_plan"],
    )?;
    need(
        hashes["driver_trace"] == plan.trace_sha256
            && hashes["driver_drain"] == plan.drain_sha256
            && hashes["driver_plan"] == plan.driver_plan_sha256
            && result["plans"]["reference_sha256"] == plan.driver_plan_sha256
            && result["plans"]["wrapper_sha256"] == plan.driver_plan_sha256
            && result["driver"]["plan_sha256"] == plan.driver_plan_sha256
            && result["driver"]["trace_sha256"] == plan.trace_sha256
            && result["driver"]["drain_sha256"] == plan.drain_sha256
            && export["driver_binary_sha256"] == plan.measured_driver_sha256
            && export["expected_trace_provenance"] == trace["provenance"]
            && trace["provenance"]["embedded_source_sha256"]
                == serde_json::json!(plan.measured_source_sha256)
            && trace["provenance"]["executing_binary_sha256"] == plan.measured_driver_sha256
            && export["helper_sha256"]["sequential_drain"] == plan.drain_validator_sha256,
        "SHAPE_EXACT_INPUT_BUILD_BINDING",
    )?;
    evidence_context(&plan, &trace, &drain, &reference, &result)?;
    within(&evidence_root, &plan.driver_freeze.path)?;
    let freeze = guard.json(
        &plan.driver_freeze.path,
        false,
        Some(id(&plan.driver_freeze.sha256)?),
    )?;
    build_context(&plan, &freeze)?;
    owner_path(&local, &plan.workload.path, false)?;
    let workload = guard.json(&plan.workload.path, true, Some(id(&plan.workload.sha256)?))?;
    need(
        workload.as_object().is_some_and(|o| o.len() == 3)
            && workload["schema"] == "cec-closed-loop-workload-v1"
            && workload["drain_seconds"] == 30,
        "SHAPE_WORKLOAD",
    )?;
    let workload_actions = array(&workload, "actions", ACTIONS)?;
    let reference_actions = array(&reference, "actions", ACTIONS)?;
    need(
        workload_actions.len() == ACTIONS && reference_actions.len() == ACTIONS,
        "SHAPE_ACTION_COUNT",
    )?;
    let mut sources = Vec::new();
    let mut requests = Vec::new();
    for (i, a) in plan.actions.iter().enumerate() {
        need(
            workload_actions[i]
                == serde_json::json!({"sample":a.sample,"sender":a.sender,
            "recipient":a.recipient,"amount":amount(i),"depends_on":predecessor(i)}),
            "SHAPE_ACTION_WORKLOAD",
        )?;
        let reference = &reference_actions[i];
        need(
            reference["sample"] == a.sample
                && reference["depends_on"] == serde_json::json!(predecessor(i))
                && reference["deadline_seconds"] == 120,
            "SHAPE_ACTION_REFERENCE",
        )?;
        for (role, name) in [
            ("sender_config", &a.sender),
            ("recipient_config", &a.recipient),
        ] {
            let relative = format!("wallet-configs/{name}.json");
            let config_path = plan.run_directory.join(&relative);
            need(
                reference[role].as_str() == config_path.to_str(),
                "SHAPE_ACTION_CONFIG",
            )?;
            let config: Value = check(
                serde_json::from_slice(&pinned(
                    &mut guard,
                    &plan.run_directory,
                    &manifest,
                    &relative,
                    JSON_MAX,
                )?),
                "SHAPE_CONFIG",
            )?;
            let source = WalletSource {
                wallet_directory: plan.run_directory.join("wallets").join(name),
                keyring_directory: plan.run_directory.join("keyrings").join(name),
            };
            need(
                config["wallet_dir"].as_str() == source.wallet_directory.to_str()
                    && config["keyring_dir"].as_str() == source.keyring_directory.to_str(),
                "SHAPE_WALLET_SCOPE",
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
                for entry in check(fs::read_dir(dir), "SHAPE_WALLET_IO")? {
                    let entry = check(entry, "SHAPE_WALLET_IO")?;
                    actual.insert(entry.file_name());
                }
                need(
                    actual == names.iter().map(std::ffi::OsString::from).collect(),
                    "SHAPE_WALLET_FILES",
                )?;
                for name in names {
                    guard.hold(&dir.join(name), MAX_WALLET_CIPHER, true, None)?;
                }
            }
            if !sources
                .iter()
                .any(|s: &WalletSource| s.wallet_directory == source.wallet_directory)
            {
                sources.push(source);
            }
        }
        let request_path = directory.join(format!("private/request-{i}.json"));
        need(
            reference["request_file"].as_str() == request_path.to_str(),
            "SHAPE_REQUEST_PATH",
        )?;
        let request = guard.json(&request_path, true, None)?;
        need(
            request.as_object().is_some_and(|o| o.len() == 2) && request["amount"] == amount(i),
            "SHAPE_REQUEST",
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
        "SHAPE_GENERATED",
    )?;
    let roster = array(&generated, "wallet_names", 8)?;
    let expected_names: BTreeSet<_> = plan
        .actions
        .iter()
        .flat_map(|a| [&a.sender, &a.recipient])
        .cloned()
        .collect();
    need(
        roster.len() == 8
            && roster
                .iter()
                .map(|v| v.as_str().unwrap_or("").to_owned())
                .collect::<BTreeSet<_>>()
                == expected_names,
        "SHAPE_WALLET_ROSTER",
    )?;
    let initial_plan: Value = check(
        serde_json::from_slice(&pinned(
            &mut guard,
            &plan.run_directory,
            &manifest,
            "normalized-plan.json",
            JSON_MAX,
        )?),
        "SHAPE_INITIAL_PLAN",
    )?;
    need(
        initial_plan["mode"] == manifest["mode"] && initial_plan["fixed_fee_atomic"] == "1",
        "SHAPE_INITIAL_PLAN",
    )?;
    let allocation_rows = array(&initial_plan, "wallets", 8)?;
    need(allocation_rows.len() == 8, "SHAPE_INITIAL_PLAN")?;
    for (i, role) in roles(&plan).iter().enumerate() {
        let found: Vec<_> = allocation_rows
            .iter()
            .filter(|v| v["name"] == **role)
            .collect();
        need(
            found.len() == 1
                && found[0]["allocations_atomic"]
                    == serde_json::json!(
                        allocations(i)
                            .iter()
                            .map(u64::to_string)
                            .collect::<Vec<_>>()
                    ),
            "SHAPE_INITIAL_ALLOCATION",
        )?;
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
                "SHAPE_HISTORY_ALLOWLIST",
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
        "SHAPE_NATIVE_REPLAY",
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
            "SHAPE_WALLET_OPEN",
        )?;
        // Compare in memory, never serialize seeds or their digests.
        need(
            wallets
                .iter()
                .all(|w: &Wallet| w.disk.seed != wallet.disk.seed),
            "SHAPE_REUSED_SEED",
        )?;
        wallet_networks.insert(wallet.disk.network);
        wallets.push(wallet);
    }
    need(wallet_networks.len() == 1, "SHAPE_WALLET_NETWORK")?;
    guard.recheck()?;
    let mut parsed_requests = Vec::new();
    for (i, r) in requests.iter().enumerate() {
        parsed_requests.push(check(
            PaymentRequest::from_address(
                field(r, "address")?,
                &ledger.context().network,
                amount(i),
            ),
            "SHAPE_REQUEST",
        )?);
    }
    let results = verify_recipe(
        &plan,
        &mut wallets,
        &sources,
        &parsed_requests,
        (&genesis.crypto(), genesis.ledger()),
        ledger,
        (&trace, &drain),
    )?;
    guard.recheck()?;
    for w in &wallets {
        check(w.store.check_current(), "SHAPE_WALLET_CHANGED")?;
    }
    let output_root = evidence_root.join("p6-workload-values");
    need(
        check(output_root.canonicalize(), "SHAPE_OUTPUT_PATH")? == output_root,
        "SHAPE_OUTPUT_PATH",
    )?;
    private(&output_root, true)?;
    within(
        &output_root,
        plan.output_file
            .parent()
            .ok_or(Failure("SHAPE_OUTPUT_PATH"))?,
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
        .ok_or(Failure("SHAPE_OUTPUT_PATH"))?;
    private(parent, true)?;
    need(
        plan.output_file.is_absolute()
            && plan.output_file.file_name().is_some()
            && plan
                .output_file
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "SHAPE_OUTPUT_PATH",
    )?;
    let mut result = serde_json::json!({"schema":"cec-w03w04-shape-values-result-v1", "status":if results.iter().all(|r|r.shape.is_some()) {"VERIFIED_COMPLETE"} else {"VERIFIED_PARTIAL"},
        "experiment":plan.experiment,"mode":trace["mode"],"run_id":plan.run_id,"profile_id_hex":plan.profile_id_hex,"config_hash_hex":plan.config_hash_hex,
        "plan_sha256":hex::encode(expected_plan),"run_manifest_sha256":plan.run_manifest_sha256,
        "export_report_sha256":plan.export_report_sha256,"export_identity_sha256":plan.export_identity.sha256,
        "source_sha256":hex::encode(Sha256::digest(include_bytes!("shape_workload_value_tests.rs"))),
        "privacy_helper_source_sha256":hex::encode(Sha256::digest(include_bytes!("privacy_scan_tests.rs"))),
        "verifier_binary_sha256":plan.verifier_binary_sha256,
        "verified_height":ledger.height(),"verified_state_hash_hex":hex::encode(ledger.state_hash()),
        "native_tip_hex":hex::encode(replay.native_tip()),"wallets_checked":wallets.len(),"actions":results,
        "trace_sha256":plan.trace_sha256,"drain_sha256":plan.drain_sha256,"driver_plan_sha256":plan.driver_plan_sha256,
        "measured_driver_sha256":plan.measured_driver_sha256,"measured_source_sha256":plan.measured_source_sha256,
        "driver_freeze_sha256":plan.driver_freeze.sha256,"drain_validator_sha256":plan.drain_validator_sha256,
        "original_trace_state":trace["state"],"drain_collection_state":drain["state"],
        "terminal_inventories_verified":true,"declared_origins_checked_when_prepared":true,
        "wallet_histories_unchanged":true,"timing_outcomes_unchanged":true,
        "limits":["seven_actions_eight_wallets_exact_note_shapes","not_a_privacy_scan_or_A5_verdict",
        "postrun_inclusion_does_not_change_observation_cutoffs","unprepared_or_missing_receipt_shape_evidence_unavailable"]});
    let mut output = check(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&plan.output_file),
        "SHAPE_OUTPUT_IO",
    )?;
    let write = |file: &mut File, value: &Value| -> ScanResult<()> {
        let raw = check(serde_json::to_vec_pretty(value), "SHAPE_OUTPUT_ENCODING")?;
        need(raw.len() <= 64 * 1024, "SHAPE_OUTPUT_LIMIT")?;
        check(
            file.write_all(&raw).and_then(|_| file.sync_all()),
            "SHAPE_OUTPUT_IO",
        )
    };
    write(&mut output, &result)?;
    if let Err(error) = guard.recheck() {
        result["status"] = serde_json::json!("FAIL");
        result["wallet_histories_unchanged"] = serde_json::json!(false);
        check(
            output.set_len(0).and_then(|_| output.rewind()),
            "SHAPE_OUTPUT_IO",
        )?;
        write(&mut output, &result)?;
        return Err(error);
    }
    check(
        File::open(parent).and_then(|f| f.sync_all()),
        "SHAPE_OUTPUT_IO",
    )?;
    Ok(())
}

#[test]
#[ignore = "explicit owner-only SHAPE plan; signed replay and read-only retained wallets"]
fn actual_closed_w03w04_private_shape_verification() {
    let result = (|| {
        let path =
            std::env::var_os("CEC_SHAPE_VALUE_PLAN").ok_or(Failure("SHAPE_PLAN_REQUIRED"))?;
        let hash = std::env::var("CEC_SHAPE_VALUE_PLAN_SHA256")
            .map_err(|_| Failure("SHAPE_PLAN_HASH_REQUIRED"))?;
        execute(Path::new(&path), id(&hash)?)
    })();
    if let Err(error) = result {
        panic!("{}", error.0);
    }
    println!("SHAPE_PRIVATE_VALUES_VERIFIED");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn shape_exact_seven_roles_edges_and_failed_warmup() {
        let mut p = public_plan();
        assert!(shape(&p).is_ok());
        p.actions[0].outcome = "TIMED_OUT".into();
        p.actions[0].tx_id_hex = None;
        assert!(shape(&p).is_ok());
        for i in 0..ACTIONS {
            let mut p = public_plan();
            p.actions[i].depends_on = Some(0);
            assert!(shape(&p).is_err());
        }
        let mut p = public_plan();
        p.actions[2].sender = "X".into();
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.actions[6].recipient = "D".into();
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.actions.pop();
        assert!(shape(&p).is_err());
    }
    #[test]
    fn shape_closed_plan_and_duplicate_null_fields() {
        let v = serde_json::to_value(public_plan()).unwrap();
        for key in ["tx_id_hex", "depends_on"] {
            let mut bad = v.clone();
            bad["actions"][0].as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<ValuePlan>(bad).is_err());
        }
        let mut bad = v.clone();
        bad["extra"] = true.into();
        assert!(serde_json::from_value::<ValuePlan>(bad).is_err());
        assert!(strict_json(br#"{"schema":1,"schema":2}"#).is_err());
        assert!(strict_json(br#"{"a":{"x":1,"x":2}}"#).is_err());
        let mut p = public_plan();
        p.experiment = "W02".into();
        assert!(shape(&p).is_err());
    }
    #[test]
    fn shape_origins_amounts_and_input_counts_are_not_interchangeable() {
        use crate::note_shapes::{ExpectedInput as E, InputOrigin as O};
        let txs: Vec<_> = (0..7).map(|i| Some([i as u8; 32])).collect();
        for i in 0..ACTIONS {
            let inputs = expected_inputs(i, &txs).unwrap_or_else(|e| panic!("{}", e.0));
            assert!(match_origin_inputs(&inputs, &inputs).is_ok());
            let mut bad = inputs.clone();
            bad[0].value += 1;
            assert!(match_origin_inputs(&bad, &inputs).is_err());
            assert!(match_origin_inputs(&[], &inputs).is_err());
        }
        let pair = expected_inputs(1, &txs).unwrap_or_else(|e| panic!("{}", e.0));
        assert!(match_origin_inputs(&[pair[1], pair[0]], &pair).is_ok());
        assert!(
            match_origin_inputs(
                &[E {
                    value: 11,
                    origin: O::Genesis
                }],
                &pair
            )
            .is_err()
        );
        let change = expected_inputs(5, &txs).unwrap_or_else(|e| panic!("{}", e.0));
        assert!(
            match_origin_inputs(
                &[E {
                    value: 10,
                    origin: O::Recipient([4; 32])
                }],
                &change
            )
            .is_err()
        );
        assert!(
            match_origin_inputs(
                &[E {
                    value: 10,
                    origin: O::Change([3; 32])
                }],
                &change
            )
            .is_err()
        );
    }
    #[test]
    fn shape_partial_original_and_drain_states_are_preserved() {
        let mut p = public_plan();
        p.actions[0].outcome = "TIMED_OUT".into();
        let (mut t, mut d, r, mut s) = public_evidence(&p);
        t["state"] = "INCOMPLETE".into();
        d["original_trace_state"] = "INCOMPLETE".into();
        d["state"] = "INCOMPLETE".into();
        s["driver_exit_code"] = 1.into();
        s["driver"]["state"] = "INCOMPLETE".into();
        s["driver"]["original_trace_state"] = "INCOMPLETE".into();
        s["driver"]["drain"]["collection_state"] = "INCOMPLETE".into();
        assert!(evidence_context(&p, &t, &d, &r, &s).is_ok());
        s["driver_exit_code"] = 0.into();
        assert!(evidence_context(&p, &t, &d, &r, &s).is_err());
    }
    fn public_plan() -> ValuePlan {
        ValuePlan {
            schema: "cec-w03w04-shape-values-plan-v1".into(),
            experiment: "W03_W04_NOTE_SHAPES".into(),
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
            trace_sha256: "1".repeat(64),
            drain_sha256: "2".repeat(64),
            driver_plan_sha256: "3".repeat(64),
            measured_driver_sha256: "4".repeat(64),
            measured_source_sha256: SOURCE_LABELS
                .into_iter()
                .map(|p| (p.into(), "5".repeat(64)))
                .collect(),
            driver_freeze: Reference {
                path: "/public/freeze.json".into(),
                sha256: "6".repeat(64),
            },
            drain_validator_sha256: "7".repeat(64),
            benchmark_name: "shape-public".into(),
            history: SignedHistory {
                directory: "/public/history".into(),
                height: 4,
                state_hash_hex: "1".repeat(64),
                native_tip_hex: "2".repeat(64),
            },
            actions: [
                ("warm", "warm-recipient"),
                ("A", "B"),
                ("A", "B"),
                ("B", "C"),
                ("C", "D"),
                ("C", "E"),
                ("C", "F"),
            ]
            .iter()
            .enumerate()
            .map(|(i, (s, r))| Action {
                sample: if i == 0 { "warmup" } else { "measured" }.into(),
                sender: (*s).into(),
                recipient: (*r).into(),
                tx_id_hex: Some(hex::encode([i as u8; 32])),
                outcome: "PASS".into(),
                depends_on: predecessor(i),
            })
            .collect(),
            output_file: "/public/result.json".into(),
        }
    }
    fn public_evidence(p: &ValuePlan) -> (Value, Value, Value, Value) {
        let actions:Vec<_>=p.actions.iter().map(|a|serde_json::json!({"sample":a.sample,"outcome":a.outcome,"tx_id_hex":a.tx_id_hex,"depends_on":a.depends_on,
            "started_ns":10,"deadline_ns":120000000010u64,"finished_ns":100,"commands":[{"command":"send","offsets_ns":{"submit_request_started":20}}]})).collect();
        let trace = serde_json::json!({"schema":"cec-wallet-end-to-end-trace-v1","run_id":p.run_id,"run_manifest_sha256":p.run_manifest_sha256,
            "mode":"cec","state":"PASS","provenance":{},"initial_empty_wallet_checks":[4],"actions":actions});
        let drain = serde_json::json!({"schema":"cec-wallet-end-to-end-drain-v1","run_id":p.run_id,"run_manifest_sha256":p.run_manifest_sha256,"mode":"cec",
            "state":"COLLECTION_COMPLETE","provenance":{},"original_trace_state":"PASS","original_trace_sha256":p.trace_sha256,"original_plan_sha256":p.driver_plan_sha256,
            "actions":p.actions.iter().enumerate().map(|(i,a)|serde_json::json!({"index":i,"sample":a.sample,"original_outcome":a.outcome,"tx_id_hex":a.tx_id_hex,
                "original_deadline_ns":120000000010u64,"submitted":true,"disposition":"COMPLETE_BEFORE_DRAIN"})).collect::<Vec<_>>()});
        let reference = serde_json::json!({"schema":"cec-wallet-end-to-end-plan-v2","run_id":p.run_id,"run_manifest_sha256":p.run_manifest_sha256,"run_directory":p.run_directory,
            "drain_seconds":30,"poll_interval_ms":1000,"max_polls_per_action":120,"artifact_timeout_ms":2000,"max_exact_retries":2});
        let result = serde_json::json!({"mode":"cec","driver_exit_code":0,"driver":{"schema":"cec-sequential-driver-observation-v2","state":"PASS","original_trace_state":"PASS","drain":{"collection_state":"COLLECTION_COMPLETE"}}});
        (trace, drain, reference, result)
    }
    #[test]
    fn shape_source_and_image_build_binding_rejects_drift() {
        let p = public_plan();
        let mut f = serde_json::json!({"schema":"cec-sequential-load-build-review-v1","state":"COMPONENT_PASS_NATIVE_NOT_RUN",
            "binaries":{"driver":{"sha256":p.measured_driver_sha256}},"source_sha256":{"crates/cec-wallet/examples/end_to_end.rs":"5".repeat(64)},
            "cargo":{"locked":true,"offline":true},"owned_processes":[],"original_source_copy_verified":true,
            "results":{"check":"PASS","clippy":"PASS","release_link":"PASS","pure_tests":{"passed":71,"failed":0,"ignored":0}}});
        for path in [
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
        ] {
            f["source_sha256"][path] = "5".repeat(64).into();
        }
        f["source_sha256"]["scripts/cec-sequential-drain.py"] =
            p.drain_validator_sha256.clone().into();
        assert!(build_context(&p, &f).is_ok());
        let mut missing_drain = f.clone();
        missing_drain["source_sha256"]
            .as_object_mut()
            .unwrap()
            .remove("scripts/cec-sequential-drain.py");
        assert!(build_context(&p, &missing_drain).is_err());
        for key in ["check", "clippy", "release_link"] {
            let mut x = f.clone();
            x["results"][key] = "FAIL".into();
            assert!(build_context(&p, &x).is_err());
        }
        let mut x = f.clone();
        x["binaries"]["driver"]["sha256"] = "0".repeat(64).into();
        assert!(build_context(&p, &x).is_err());
        let mut x = f;
        x["source_sha256"]["crates/cec-wallet/examples/end_to_end.rs"] = "0".repeat(64).into();
        assert!(build_context(&p, &x).is_err());
    }
    #[test]
    fn shape_exact_trace_drain_identity_and_original_outcomes() {
        let p = public_plan();
        let (t, d, r, s) = public_evidence(&p);
        assert!(evidence_context(&p, &t, &d, &r, &s).is_ok());
        for key in [
            "original_trace_sha256",
            "original_plan_sha256",
            "run_manifest_sha256",
        ] {
            let mut x = d.clone();
            x[key] = "0".repeat(64).into();
            assert!(evidence_context(&p, &t, &x, &r, &s).is_err());
        }
        let mut x = d.clone();
        x["actions"][2]["original_outcome"] = "TIMED_OUT".into();
        assert!(evidence_context(&p, &t, &x, &r, &s).is_err());
        let mut x = d.clone();
        x["actions"][2]["submitted"] = false.into();
        assert!(evidence_context(&p, &t, &x, &r, &s).is_err());
        let mut x = r.clone();
        x["drain_seconds"] = 29.into();
        assert!(evidence_context(&p, &t, &d, &x, &s).is_err());
        let mut x = s;
        x["driver_exit_code"] = 1.into();
        assert!(evidence_context(&p, &t, &d, &r, &x).is_err());
    }
    #[test]
    fn shape_signed_prefix_requires_every_exact_context_field() {
        let p = public_plan();
        let profile = cec_crypto::reference_profile_id();
        assert!(replay_context(&p, 4, [0x11; 32], [0x22; 32], profile, [0xcc; 32]).is_ok());
        for i in 0..6 {
            let mut a = (4, [0x11; 32], [0x22; 32], profile, [0xcc; 32]);
            match i {
                0 => a.0 = 3,
                1 => a.1 = [0; 32],
                2 => a.2 = [0; 32],
                3 => a.3 = [0; 32],
                _ => a.4 = [0; 32],
            }
            assert!(replay_context(&p, a.0, a.1, a.2, a.3, a.4).is_err());
        }
        let r = serde_json::json!({"verified_replay":{"status":"PASS","validators":4,"height":4,"verified":{
            "status":"VERIFIED_SIGNED_FULL_REPLAY","height":4,"state_hash_hex":p.history.state_hash_hex,"native_tip_hex":p.history.native_tip_hex}}});
        assert!(final_prefix_context(&p, &r).is_ok());
        for key in ["height", "validators"] {
            let mut x = r.clone();
            x["verified_replay"][key] = 3.into();
            assert!(final_prefix_context(&p, &x).is_err());
        }
        let mut x = r;
        x["verified_replay"]["verified"]["native_tip_hex"] = "0".repeat(64).into();
        assert!(final_prefix_context(&p, &x).is_err());
    }
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let mut nonce = [0u8; 16];
            OsRng.fill_bytes(&mut nonce);
            let path = std::env::temp_dir()
                .join(format!("cec-shape-public-values-{}", hex::encode(nonce)));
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
    fn shape_held_context_detects_mutation_symlinks_and_empty_lock_replacement() {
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
    fn shape_live_pid_and_active_lease_are_rejected() {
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
    // Fresh genuine native proofs and durable wallets, with mathematical ledger
    // transitions only. No VerifiedReplay token, engine, network or run receipt.
    fn native_component(mode: &str) {
        use cec_core::{
            certificate::{Certificate, Vote},
            cj,
            wire::{Phase, put_bytes},
        };
        use cec_ledger::{NetworkDescriptor, generate_genesis};
        use ed25519_dalek::{Signer, SigningKey};
        use libp2p_identity::Keypair;
        use serde_json::json;
        let scratch = Scratch::new();
        let crypto = NativeCrypto::new();
        let signers: Vec<_> = (0..4)
            .map(|_| {
                let mut seed = [0; 32];
                OsRng.fill_bytes(&mut seed);
                SigningKey::from_bytes(&seed)
            })
            .collect();
        let mut keys: Vec<_> = signers.into_iter().collect();
        keys.sort_by_key(|k| k.verifying_key().to_bytes());
        let members:Vec<_>=keys.iter().map(|key| {let mut native=[0;32];OsRng.fill_bytes(&mut native);
            json!({"cec_public_key_hex":hex::encode(key.verifying_key().to_bytes()),
            "comet_public_key_hex":hex::encode(SigningKey::from_bytes(&native).verifying_key().to_bytes()),
            "transport_peer_id":Keypair::generate_ed25519().public().to_peer_id().to_string()})}).collect();
        let raw=cj::encode(&json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
            "network_nonce_hex":hex::encode([42;32]),"mode":mode,"profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
            "roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,
            "max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap();
        let descriptor = NetworkDescriptor::parse(&raw).unwrap();
        let network = descriptor.network_id();
        let mut plan = public_plan();
        plan.run_directory = scratch.0.clone();
        let names: Vec<_> = roles(&plan).iter().map(|n| (*n).clone()).collect();
        fs::create_dir(scratch.0.join("wallets")).unwrap();
        fs::create_dir(scratch.0.join("keyrings")).unwrap();
        let sources: Vec<_> = names
            .iter()
            .map(|name| WalletSource {
                wallet_directory: scratch.0.join("wallets").join(name),
                keyring_directory: scratch.0.join("keyrings").join(name),
            })
            .collect();
        let mut wallets: Vec<_> = sources
            .iter()
            .map(|s| {
                Wallet::create(
                    &s.wallet_directory,
                    &s.keyring_directory,
                    network,
                    descriptor.profile_id(),
                )
                .unwrap()
            })
            .collect();
        let mut outputs = Vec::new();
        for (i, wallet) in wallets.iter_mut().enumerate() {
            for value in allocations(i) {
                let receiver = wallet.receiver().unwrap();
                outputs.push(PaymentOutput::new(
                    address::decode_address(&receiver, &network).unwrap(),
                    *value,
                ));
            }
        }
        let generated = generate_genesis(&crypto, &descriptor, &outputs).unwrap();
        let initial =
            Ledger::initialize(&crypto, &raw, &generated.metadata, &generated.bundles).unwrap();
        let mut ledger = initial.clone();
        for w in &mut wallets {
            w.initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
                .unwrap();
        }
        let senders = [0, 2, 2, 3, 4, 4, 4];
        let recipients = [1, 3, 3, 4, 5, 6, 7];
        let requests: Vec<_> = (0..7)
            .map(|i| {
                PaymentRequest::from_address(
                    &wallets[recipients[i]].receiver().unwrap(),
                    &network,
                    amount(i),
                )
                .unwrap()
            })
            .collect();
        for i in 0..7 {
            for w in &mut wallets {
                w.scan_verified(&crypto, &ledger).unwrap();
            }
            let submission = wallets[senders[i]]
                .prepare_payment(&crypto, &requests[i])
                .unwrap();
            let tx = *submission.tx_id();
            plan.actions[i].tx_id_hex = Some(hex::encode(tx));
            let cert = |phase| {
                let votes: Vec<_> = keys
                    .iter()
                    .enumerate()
                    .take(3)
                    .map(|(j, key)| Vote {
                        phase,
                        tx,
                        signer: j as u32,
                        signature: key.sign(&ledger.context().statement(phase, tx)).to_bytes(),
                    })
                    .collect();
                Certificate::collect(
                    &ledger.context(),
                    ledger.descriptor().roster(),
                    phase,
                    tx,
                    &votes,
                )
                .unwrap()
            };
            let bytes = if mode == "cec" {
                let receipt = Receipt::encode(
                    submission.bytes(),
                    &cert(Phase::Reserve),
                    &cert(Phase::Publish),
                )
                .unwrap();
                wallets[recipients[i]]
                    .receive_final(&crypto, &receipt, Some(&requests[i]))
                    .unwrap();
                receipt
            } else {
                submission.bytes().to_vec()
            };
            let mut entry = Vec::new();
            put_bytes(&mut entry, &bytes).unwrap();
            let prepared = ledger
                .prepare(&crypto, ledger.height() + 1, &[entry])
                .unwrap();
            ledger.activate(&prepared).unwrap();
        }
        // Last C operation remains pending on disk despite final signed-state
        // inclusion in a real experiment. This component retains that distinction.
        assert_eq!(
            wallets[4].disk.operations.last().unwrap().state,
            OperationState::Pending
        );
        drop(wallets);
        let mut wallets: Vec<_> = sources
            .iter()
            .map(|s| Wallet::open(&s.wallet_directory, &s.keyring_directory).unwrap())
            .collect();
        let before: Vec<_> = wallets.iter().map(|w| w.disk.clone()).collect();
        let fingerprints: Vec<_> = sources
            .iter()
            .map(|s| {
                [
                    s.wallet_directory.join("wallet.age"),
                    s.keyring_directory.join("current-head"),
                ]
                .map(|p| fs::read(p).unwrap())
            })
            .collect();
        let (trace, drain, _, _) = public_evidence(&plan);
        let run = |p: &ValuePlan, w: &mut [Wallet]| {
            verify_recipe(
                p,
                w,
                &sources,
                &requests,
                (&crypto, &initial),
                &ledger,
                (&trace, &drain),
            )
        };
        let result = run(&plan, &mut wallets).unwrap_or_else(|e| panic!("{}", e.0));
        assert_eq!(result.len(), 7);
        assert!(result.iter().all(|r| r.shape.is_some()));
        assert_eq!(
            result[6].original_operation_state,
            Some(OperationState::Pending)
        );
        assert_eq!(wallets[2].disk.operations.len(), 2);
        assert_eq!(wallets[4].disk.operations.len(), 3);
        for (w, disk) in wallets.iter().zip(&before) {
            assert!(w.disk == *disk);
            w.store.check_current().unwrap();
        }
        for (source, old) in sources.iter().zip(&fingerprints) {
            assert!(fs::read(source.wallet_directory.join("wallet.age")).unwrap() == old[0]);
            assert!(fs::read(source.keyring_directory.join("current-head")).unwrap() == old[1]);
        }
        let mut late = public_plan();
        late.actions = plan
            .actions
            .iter()
            .map(|a| Action {
                sample: a.sample.clone(),
                sender: a.sender.clone(),
                recipient: a.recipient.clone(),
                tx_id_hex: a.tx_id_hex.clone(),
                outcome: a.outcome.clone(),
                depends_on: a.depends_on,
            })
            .collect();
        late.run_directory = plan.run_directory.clone();
        late.actions[6].outcome = "TIMED_OUT".into();
        let late_result = run(&late, &mut wallets).unwrap_or_else(|e| panic!("{}", e.0));
        assert_eq!(
            late_result[6].disposition,
            "INCLUDED_LATER_OR_CENSORED_TIMING_UNCHANGED"
        );
        if mode == "cec" {
            let cached = wallets[7].disk.receipts.clone();
            wallets[7].disk.receipts.clear();
            let partial = run(&plan, &mut wallets).unwrap_or_else(|e| panic!("{}", e.0));
            assert!(partial[6].shape.is_none());
            assert_eq!(
                partial[6].disposition,
                "INCLUDED_CEC_RECEIPT_EVIDENCE_UNAVAILABLE"
            );
            wallets[7].disk.receipts = cached;
        }
        let inputs = wallets[2].disk.operations[0].inputs.clone();
        wallets[2].disk.operations[0].inputs.pop();
        assert!(run(&plan, &mut wallets).is_err());
        wallets[2].disk.operations[0].inputs = inputs;
        let extra = wallets[4].disk.operations[0].clone();
        wallets[4].disk.operations.push(extra);
        assert!(run(&plan, &mut wallets).is_err());
        wallets[4].disk.operations.pop();
        for w in &wallets {
            w.store.check_current().unwrap();
        }
    }

    #[test]
    #[ignore = "explicit fresh native proof component; not an actual stopped-run verification"]
    fn shape_native_component_cec_seven_actions_and_immutable_hydration() {
        native_component("cec");
    }
    #[test]
    #[ignore = "explicit fresh native proof component; not an actual stopped-run verification"]
    fn shape_native_component_bft_seven_actions_and_immutable_hydration() {
        native_component("bft-control");
    }
}
