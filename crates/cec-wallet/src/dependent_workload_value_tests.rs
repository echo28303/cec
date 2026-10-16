//! Explicit offline W02 verification. No production feature or wallet mutation.
//! Monetary values, decrypted notes and journals never implement public output.
use super::*;

const JSON_MAX: usize = 16 * 1024 * 1024;
const ACTIONS: usize = 5;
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
        plan.schema == "cec-w02-dependent-values-plan-v1"
            && name(&plan.benchmark_name)
            && plan.run_id.len() == 32
            && plan
                .run_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && plan.actions.len() == ACTIONS
            && (1..=4096).contains(&plan.history.height),
        "W02_PLAN_SHAPE",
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
        "W02_PROFILE",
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
        "W02_SOURCE_MAP",
    )?;
    for (p, h) in &plan.measured_source_sha256 {
        need(
            Path::new(p)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "W02_SOURCE_PATH",
        )?;
        id(h)?;
    }
    let roles = [
        &plan.actions[0].sender,
        &plan.actions[0].recipient,
        &plan.actions[1].sender,
        &plan.actions[1].recipient,
        &plan.actions[2].recipient,
        &plan.actions[3].sender,
        &plan.actions[3].recipient,
        &plan.actions[4].recipient,
    ];
    need(
        roles.iter().all(|r| name(r)) && roles.iter().collect::<BTreeSet<_>>().len() == 8,
        "W02_EIGHT_DISTINCT_ROLES",
    )?;
    need(
        plan.actions[2].sender == plan.actions[1].recipient
            && plan.actions[4].sender == plan.actions[3].recipient,
        "W02_CHAIN_ROLES",
    )?;
    let mut txs = BTreeSet::new();
    for (i, a) in plan.actions.iter().enumerate() {
        need(
            a.sample == if i == 0 { "warmup" } else { "measured" }
                && a.depends_on == predecessor(i)
                && outcome(&a.outcome),
            "W02_ACTION_SHAPE",
        )?;
        if let Some(tx) = &a.tx_id_hex {
            need(txs.insert(id(tx)?), "W02_REUSED_TRANSACTION")?;
        }
        need(
            a.outcome != "PASS" || a.tx_id_hex.is_some(),
            "W02_FALSE_PASS",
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
fn predecessor(i: usize) -> Option<usize> {
    match i {
        2 => Some(1),
        4 => Some(3),
        _ => None,
    }
}
fn amount(i: usize) -> u64 {
    if predecessor(i).is_some() { 20 } else { 40 }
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
    let a = v[key].as_array().ok_or(Failure("W02_ARRAY"))?;
    need(a.len() <= max, "W02_ARRAY_LIMIT")?;
    Ok(a)
}
fn number(v: &Value) -> ScanResult<u64> {
    v.as_u64().ok_or(Failure("W02_INTEGER"))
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
                        .ok_or_else(|| E::custom("W02_JSON_NUMBER"))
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
                            return Err(serde::de::Error::custom("W02_DUPLICATE_JSON"));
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
            && freeze["cargo"] == serde_json::json!({"locked":true,"offline":true})
            && freeze["owned_processes"] == serde_json::json!([])
            && freeze["original_source_copy_verified"] == true,
        "W02_BUILD_IDENTITY",
    )?;
    for key in ["check", "clippy", "release_link"] {
        need(freeze["results"][key] == "PASS", "W02_BUILD_QUALIFICATION")?;
    }
    need(
        number(&freeze["results"]["pure_tests"]["passed"])? >= 55
            && freeze["results"]["pure_tests"]["failed"] == 0
            && freeze["results"]["pure_tests"]["ignored"] == 0,
        "W02_BUILD_TESTS",
    )?;
    for (label, hash) in &plan.measured_source_sha256 {
        let path = match label.as_str() {
            "examples/end_to_end.rs" => "crates/cec-wallet/examples/end_to_end.rs".into(),
            "Cargo.lock" | "Cargo.toml" => label.clone(),
            "crypto-profile.json" | "crypto-lock.json" => format!("artifacts/{label}"),
            _ => format!("crates/{label}"),
        };
        need(freeze["source_sha256"][&path] == *hash, "W02_BUILD_SOURCE")?;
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
        "W02_INPUT_IO",
    )?;
    let before = check(f.metadata(), "W02_INPUT_IO")?;
    need(
        before.is_file() && before.nlink() == 1 && before.len() <= maximum as u64,
        "W02_INPUT_BOUND",
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    check(
        (&mut f).take((maximum + 1) as u64).read_to_end(&mut raw),
        "W02_INPUT_IO",
    )?;
    let after = check(f.metadata(), "W02_INPUT_IO")?;
    let named = check(fs::symlink_metadata(path), "W02_INPUT_IO")?;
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
        "W02_INPUT_CHANGED",
    )?;
    Ok((raw, before))
}
fn owner_path(root: &Path, path: &Path, directory: bool) -> ScanResult<()> {
    within(root, path)?;
    private(root, true)?;
    let mut cursor = root.to_path_buf();
    for part in check(path.strip_prefix(root), "W02_SCOPE")?.components() {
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
            "W02_LEASE_IO",
        )?;
        let meta = check(lock.metadata(), "W02_LEASE_IO")?;
        need(
            meta.is_file() && meta.nlink() == 1 && meta.len() == 0,
            "W02_LEASE_SHAPE",
        )?;
        // SAFETY: flock operates only on this retained descriptor, without waiting.
        need(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0,
            "W02_ACTIVE_RUN",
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
        let run = self.lock_path.parent().ok_or(Failure("W02_SCOPE"))?;
        if owner && path.starts_with(run) {
            owner_path(run, path, false)?;
        }
        let (raw, meta) = snapshot(path, maximum, owner)?;
        let digest: Id = Sha256::digest(raw.as_slice()).into();
        need(expected.is_none_or(|e| e == digest), "W02_HASH_MISMATCH")?;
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
            "W02_JSON",
        )
    }
    fn pid(&mut self, value: &Value) -> ScanResult<()> {
        let pid = number(value)?;
        need((2..=i32::MAX as u64).contains(&pid), "W02_PID")?;
        self.pids.insert(pid);
        Ok(())
    }
    fn recheck(&self) -> ScanResult<()> {
        need(
            identity(&check(self.lock.metadata(), "W02_LEASE_IO")?) == self.lock_identity
                && identity(&check(
                    fs::symlink_metadata(&self.lock_path),
                    "W02_LEASE_IO",
                )?) == self.lock_identity,
            "W02_LEASE_CHANGED",
        )?;
        for held in &self.held {
            let run = self.lock_path.parent().ok_or(Failure("W02_SCOPE"))?;
            if held.private && held.path.starts_with(run) {
                owner_path(run, &held.path, false)?;
            }
            let (raw, meta) = snapshot(&held.path, held.maximum, held.private)?;
            need(
                identity(&meta) == held.identity
                    && Sha256::digest(raw.as_slice()).as_slice() == held.digest,
                "W02_INPUT_CHANGED",
            )?;
        }
        for pid in &self.pids {
            need(
                !check(
                    Path::new("/proc").join(pid.to_string()).try_exists(),
                    "W02_PID_IO",
                )?,
                "W02_PROCESS_ACTIVE",
            )?;
        }
        if let Some(path) = &self.cgroup {
            need(
                !check(path.try_exists(), "W02_CGROUP_IO")?,
                "W02_CGROUP_PRESENT",
            )?;
        }
        Ok(())
    }
}

fn context(v: &Value, plan: &ValuePlan, manifest_key: &str) -> ScanResult<()> {
    need(
        v["run_id"] == plan.run_id && v[manifest_key] == plan.run_manifest_sha256,
        "W02_RUN_CONTEXT",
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
        "W02_CLOSED_COLLECTION_REQUIRED",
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
        "W02_CGROUP_IDENTITY",
    )?;
    guard.cgroup = Some(Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/')));
    let census = &result["namespace_census"];
    let rows = array(census, "identities", 1024)?;
    need(
        !rows.is_empty()
            && census["identities_absent"] == rows.len()
            && census["only_outer_and_wrapper_ancestors_live"] == true,
        "W02_CENSUS",
    )?;
    for row in rows {
        need(
            row["identity_absent"] == true
                && row["exit_code"].as_i64().is_some()
                && number(&row["start_ticks"])? > 0,
            "W02_TERMINAL_PROCESS",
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
                "W02_TERMINAL_PROCESS",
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
    need(positive.len() == 1, "W02_NOTE_COUNT")?;
    let note = positive[0];
    need(
        note.origin == *tx
            && note.note.value().inner() == value
            && viewing.scope_for_address(&note.note.recipient()) == Some(scope)
            && address.is_none_or(|a| a == note.note.recipient())
            && ExtractedNoteCommitment::from(note.note.commitment()).to_bytes() == note.commitment
            && note.note.nullifier(viewing).to_bytes() == note.nullifier,
        "W02_EXACT_NOTE",
    )?;
    Ok(note)
}
fn witness(note: &OwnedNote, ledger: &Ledger, spent_by: Option<&Id>) -> ScanResult<()> {
    let position = note.position.ok_or(Failure("W02_NOTE_POSITION"))?;
    let index = usize::try_from(position).map_err(|_| Failure("W02_NOTE_POSITION"))?;
    let commitment = ExtractedNoteCommitment::from(note.note.commitment());
    need(
        ledger.commitments().get(index) == Some(&note.commitment)
            && ledger.spends().get(&note.nullifier) == spent_by
            && check(ledger.tree().witness(position), "W02_WITNESS")?.root(commitment)
                == ledger.tree().root(),
        "W02_WITNESS",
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
    depends_on: Option<usize>,
    submitted_in_original_trace: bool,
    drain_disposition: String,
    exact_predecessor_origin_verified: Option<bool>,
    actual_predecessor_input_verified: Option<bool>,
}
fn disposition(action: &Action, included: bool, prepared: bool) -> ScanResult<&'static str> {
    need(
        action.outcome != "PASS" || included,
        "W02_PASS_MISSING_INCLUSION",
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
    let viewing = check(wallet.viewing_key(), "W02_VIEWING_KEY")?;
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
                "W02_GENESIS_NOTE",
            )?;
        }
    }
    Ok(notes)
}
fn predecessor_note<'a>(
    notes: &'a BTreeMap<Id, OwnedNote>,
    tx: &Id,
    receiver: Address,
    viewing: &FullViewingKey,
) -> ScanResult<&'a OwnedNote> {
    let selected: Vec<_> = notes
        .values()
        .filter(|n| n.origin == *tx && n.note.value().inner() > 0)
        .collect();
    need(selected.len() == 1, "W02_PREDECESSOR_NOTE_COUNT")?;
    let note = selected[0];
    need(
        note.note.value().inner() == 40
            && note.note.recipient() == receiver
            && viewing.scope_for_address(&receiver) == Some(Scope::External),
        "W02_PREDECESSOR_ORIGIN",
    )?;
    Ok(note)
}
fn input_binding(
    note: &OwnedNote,
    viewing: &FullViewingKey,
    inputs: &[Id],
    nullifiers: &[Id],
) -> ScanResult<()> {
    need(
        inputs == [note.nullifier]
            && nullifiers.contains(&note.nullifier)
            && ExtractedNoteCommitment::from(note.note.commitment()).to_bytes() == note.commitment
            && note.note.nullifier(viewing).to_bytes() == note.nullifier,
        "W02_EXACT_INPUT",
    )
}
fn apply_transfer(
    balances: &mut [u128],
    sender: usize,
    recipient: usize,
    value: u64,
) -> ScanResult<()> {
    balances[sender] = balances[sender]
        .checked_sub(u128::from(value) + 1)
        .ok_or(Failure("W02_BALANCE_ARITHMETIC"))?;
    balances[recipient] = balances[recipient]
        .checked_add(u128::from(value))
        .ok_or(Failure("W02_BALANCE_ARITHMETIC"))?;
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
            && trace["initial_empty_wallet_checks"] == serde_json::json!([2, 4])
            && result["driver"]["schema"] == "cec-sequential-driver-observation-v2"
            && result["driver"]["original_trace_state"] == trace["state"]
            && result["driver"]["drain"]["collection_state"] == drain["state"],
        "W02_EVIDENCE_CONTEXT",
    )?;
    let pass = trace["state"] == "PASS" && drain["state"] == "COLLECTION_COMPLETE";
    need(
        result["driver"]["state"] == if pass { "PASS" } else { "INCOMPLETE" }
            && result["driver_exit_code"] == if pass { 0 } else { 1 },
        "W02_EXIT_CONTEXT",
    )?;
    let rows = array(trace, "actions", ACTIONS)?;
    let drows = array(drain, "actions", ACTIONS)?;
    need(
        rows.len() == ACTIONS && drows.len() == ACTIONS,
        "W02_ACTION_COUNT",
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
            "W02_ACTION_CONTEXT",
        )?;
        let start = number(&row["started_ns"])?;
        need(
            start.checked_add(120_000_000_000) == row["deadline_ns"].as_u64()
                && row["finished_ns"].as_u64().is_some_and(|n| n >= start),
            "W02_ORIGINAL_CLOCK",
        )?;
        if a.outcome == "DEPENDENCY_UNREACHED" {
            need(
                a.depends_on.is_some() && a.tx_id_hex.is_none() && !submitted(row)?,
                "W02_UNREACHED",
            )?;
        }
    }
    Ok(())
}

fn verify_recipe(
    plan: &ValuePlan,
    wallets: &[Wallet],
    sources: &[WalletSource],
    requests: &[PaymentRequest],
    genesis: &ApplicationGenesis,
    ledger: &Ledger,
    observations: (&Value, &Value),
) -> ScanResult<Vec<ActionResult>> {
    let (trace, drain) = observations;
    need(
        wallets.len() == 8
            && sources.len() == 8
            && requests.len() == ACTIONS
            && ledger.payment_context().fee == 1,
        "W02_RECIPE",
    )?;
    let wi = |name: &str| -> ScanResult<usize> {
        sources
            .iter()
            .position(|s| s.wallet_directory == plan.run_directory.join("wallets").join(name))
            .ok_or(Failure("W02_WALLET_ROLE"))
    };
    let senders: Vec<_> = plan
        .actions
        .iter()
        .map(|a| wi(&a.sender))
        .collect::<ScanResult<_>>()?;
    let recipients: Vec<_> = plan
        .actions
        .iter()
        .map(|a| wi(&a.recipient))
        .collect::<ScanResult<_>>()?;
    let mut native_notes = Vec::new();
    let mut expected_balances = vec![0u128; 8];
    for (i, w) in wallets.iter().enumerate() {
        check(w.check_history(ledger), "W02_WALLET_HISTORY")?;
        need(!w.disk.seed_only_guard, "W02_GUARDED_WALLET")?;
        check(w.store.check_current(), "W02_WALLET_CHANGED")?;
        let mut notes = inventory(w, genesis.ledger())?;
        let positive: Vec<_> = notes
            .values()
            .filter(|n| n.note.value().inner() > 0)
            .collect();
        let funded = [0, 1, 3].iter().any(|a| senders[*a] == i);
        need(
            if funded {
                positive.len() == 1 && positive[0].note.value().inner() == 100
            } else {
                positive.is_empty()
            },
            "W02_INITIAL_INVENTORY",
        )?;
        expected_balances[i] = if funded { 100 } else { 0 };
        let outgoing = senders.contains(&i);
        need(
            w.disk.operations.len() <= usize::from(outgoing),
            "W02_EXTRA_OPERATION",
        )?;
        let viewing = check(w.viewing_key(), "W02_VIEWING_KEY")?;
        for e in ledger.committed_payments() {
            check(
                collect_payment(
                    &mut notes,
                    &viewing,
                    e.payment().legacy().expect("LEGACY_FIXTURE_REQUIRED"),
                    Some(e.first_position()),
                ),
                "W02_FINAL_DECRYPT",
            )?;
        }
        native_notes.push(notes);
    }
    let txs: Vec<_> = senders
        .iter()
        .map(|i| wallets[*i].disk.operations.first().map(|o| o.tx))
        .collect();
    let included: Vec<_> = txs
        .iter()
        .map(|t| t.is_some_and(|x| ledger.applied().contains_key(&x)))
        .collect();
    need(
        txs.iter().flatten().collect::<BTreeSet<_>>().len() == txs.iter().flatten().count(),
        "W02_REUSED_OPERATION",
    )?;
    need(
        ledger
            .committed_payments()
            .iter()
            .all(|e| txs.contains(&Some(*e.payment().tx_id()))),
        "W02_UNDECLARED_PAYMENT",
    )?;
    let mut results = Vec::new();
    for (i, a) in plan.actions.iter().enumerate() {
        let sender = &wallets[senders[i]];
        let recipient = &wallets[recipients[i]];
        let sv = check(sender.viewing_key(), "W02_VIEWING_KEY")?;
        let rv = check(recipient.viewing_key(), "W02_VIEWING_KEY")?;
        let request = &requests[i];
        let op = sender.disk.operations.first();
        need(
            request.amount == amount(i)
                && request.network == ledger.context().network
                && rv.scope_for_address(&request.receiver) == Some(Scope::External),
            "W02_REQUEST",
        )?;
        if let Some(tx) = &a.tx_id_hex {
            need(Some(id(tx)?) == txs[i], "W02_ACTION_JOURNAL")?;
        }
        if a.outcome == "DEPENDENCY_UNREACHED" {
            need(op.is_none(), "W02_UNREACHED_HAS_OPERATION")?;
        }
        let mut linked = None;
        if let Some(op) = op {
            let payment = check(
                genesis.crypto().verify_payment(
                    &op.bytes,
                    &ledger.payment_context(),
                    ledger.accepted_roots(),
                ),
                "W02_NATIVE_PAYMENT",
            )?;
            let input = if let Some(prior) = predecessor(i) {
                need(
                    plan.actions[prior].outcome == "PASS" && included[prior],
                    "W02_PREDECESSOR_NOT_ELIGIBLE",
                )?;
                let prior_tx = txs[prior].ok_or(Failure("W02_PREDECESSOR_TX"))?;
                let input = predecessor_note(
                    &native_notes[senders[i]],
                    &prior_tx,
                    requests[prior].receiver,
                    &sv,
                )?;
                linked = Some(true);
                input
            } else {
                let positive: Vec<_> = native_notes[senders[i]]
                    .values()
                    .filter(|n| {
                        genesis
                            .ledger()
                            .genesis_entries()
                            .iter()
                            .any(|g| g.entry_id() == &n.origin)
                            && n.note.value().inner() > 0
                    })
                    .collect();
                need(positive.len() == 1, "W02_GENESIS_INPUT")?;
                positive[0]
            };
            need(
                payment.tx_id() == &op.tx && payment.fee() == 1,
                "W02_PAYMENT_IDENTITY",
            )?;
            input_binding(input, &sv, &op.inputs, payment.nullifiers())?;
            let committed = ledger
                .committed_payments()
                .iter()
                .find(|e| e.payment().tx_id() == &op.tx);
            need(
                committed.is_none_or(|e| e.payment().bytes() == op.bytes),
                "W02_EXACT_HISTORY_PAYMENT",
            )?;
            let mut change = BTreeMap::new();
            let mut received = BTreeMap::new();
            let position = committed.map(|e| e.first_position());
            check(
                collect_payment(&mut change, &sv, &payment, position),
                "W02_CHANGE_DECRYPT",
            )?;
            check(
                collect_payment(&mut received, &rv, &payment, position),
                "W02_RECIPIENT_DECRYPT",
            )?;
            let change = exact_note(
                &change,
                &op.tx,
                input.note.value().inner() - amount(i) - 1,
                &sv,
                Scope::Internal,
                None,
            )?;
            let received = exact_note(
                &received,
                &op.tx,
                amount(i),
                &rv,
                Scope::External,
                Some(request.receiver),
            )?;
            need(change.action != received.action, "W02_DISTINCT_OUTPUTS")?;
            witness(input, ledger, if included[i] { Some(&op.tx) } else { None })?;
            if included[i] {
                witness(change, ledger, None)?;
                let next = if i == 1 {
                    Some(2)
                } else if i == 3 {
                    Some(4)
                } else {
                    None
                };
                let spent = next.filter(|j| included[*j]).and_then(|j| txs[j].as_ref());
                witness(received, ledger, spent)?;
                apply_transfer(&mut expected_balances, senders[i], recipients[i], amount(i))?;
            }
        }
        results.push(ActionResult {
            index: i,
            sample: a.sample.clone(),
            observed_outcome: a.outcome.clone(),
            tx_id_hex: a.tx_id_hex.clone(),
            included_in_final_history: included[i],
            output_values_verified: op.is_some(),
            amounts_and_witnesses_verified: included[i],
            timing_outcome_unchanged: true,
            disposition: disposition(a, included[i], op.is_some())?,
            depends_on: a.depends_on,
            submitted_in_original_trace: submitted(&trace["actions"][i])?,
            drain_disposition: field(&drain["actions"][i], "disposition")?.into(),
            exact_predecessor_origin_verified: linked,
            actual_predecessor_input_verified: linked,
        });
    }
    for (i, w) in wallets.iter().enumerate() {
        let mut total = 0u128;
        for note in native_notes[i]
            .values()
            .filter(|n| n.note.value().inner() > 0)
        {
            let spent = ledger.spends().get(&note.nullifier);
            if let Some(tx) = spent {
                need(txs.contains(&Some(*tx)), "W02_UNDECLARED_SPEND")?;
            }
            witness(note, ledger, spent)?;
            if spent.is_none() {
                total += u128::from(note.note.value().inner());
            }
        }
        need(total == expected_balances[i], "W02_TERMINAL_BALANCE")?;
        for r in &w.disk.receipts {
            need(txs.contains(&Some(r.tx)), "W02_UNRELATED_RECEIPT")?;
            let p = check(
                verify_receipt(&genesis.crypto(), ledger, &r.bytes),
                "W02_NATIVE_CACHED_RECEIPT",
            )?;
            let j = txs
                .iter()
                .position(|t| *t == Some(r.tx))
                .ok_or(Failure("W02_RECEIPT_TX"))?;
            need(
                p.tx_id() == &r.tx
                    && wallets[senders[j]]
                        .disk
                        .operations
                        .first()
                        .is_some_and(|o| o.bytes == p.bytes()),
                "W02_RECEIPT_BYTES",
            )?;
        }
        check(w.store.check_current(), "W02_WALLET_CHANGED")?;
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
        Some(id(hash.as_str().ok_or(Failure("W02_REFERENCE"))?)?),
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
        "W02_SIGNED_HISTORY_CONTEXT",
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
        "W02_FINAL_PREFIX_BINDING",
    )
}

fn execute(plan_path: &Path, expected_plan: Id) -> ScanResult<()> {
    let (raw, _) = snapshot(plan_path, 64 * 1024, true)?;
    need(
        Sha256::digest(raw.as_slice()).as_slice() == expected_plan,
        "W02_PLAN_HASH",
    )?;
    let plan: ValuePlan = check(
        serde_json::from_value(check(strict_json(&raw), "W02_PLAN_JSON")?),
        "W02_PLAN_ENCODING",
    )?;
    shape(&plan)?;
    let root = repository_root(std::env::var_os("CEC_LAB_REPOSITORY"))?;
    let local = check(root.join(".local").canonicalize(), "W02_ROOT")?;
    owner_path(&local, &plan.run_directory, true)?;
    owner_path(&plan.run_directory, plan_path, false)?;
    let mut guard = Guard::new(&plan.run_directory)?;
    let image = check(std::env::current_exe(), "W02_EXECUTING_IMAGE")?;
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
        "W02_MANIFEST_CONTEXT",
    )?;
    let evidence_root = root
        .parent()
        .ok_or(Failure("W02_ROOT"))?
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
        "W02_EXPORT_CONTEXT",
    )?;
    let files = report["files_sha256"]
        .as_object()
        .ok_or(Failure("W02_EXPORT_ALLOWLIST"))?;
    need(
        !files.is_empty() && files.len() <= MAX_FILES,
        "W02_EXPORT_LIMIT",
    )?;
    let mut public_files = Vec::new();
    let mut total = 0u64;
    for (relative, digest) in files {
        need(
            Path::new(relative)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "W02_EXPORT_PATH",
        )?;
        let path = plan.export_directory.join(relative);
        within(&plan.export_directory, &path)?;
        let expected = id(digest.as_str().ok_or(Failure("W02_EXPORT_HASH"))?)?;
        let bytes = guard.hold(&path, MAX_FILE, false, Some(expected))?;
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or(Failure("W02_EXPORT_LIMIT"))?;
        need(total <= MAX_TOTAL, "W02_EXPORT_LIMIT")?;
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
        "W02_IDENTITY_ALLOWLIST",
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
        "W02_EXPORT_IDENTITY",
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
        "W02_WORKLOAD_BINDING",
    )?;
    let processes = held_json(
        &mut guard,
        &plan.run_directory.join("processes.json"),
        &hashes["process_history"],
    )?;
    context(&processes, &plan, "manifest_sha256")?;
    let process_rows = array(&processes, "processes", 8)?;
    need(process_rows.len() == 8, "W02_PROCESS_CENSUS")?;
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
        "W02_EXACT_INPUT_BUILD_BINDING",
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
        "W02_WORKLOAD",
    )?;
    let workload_actions = array(&workload, "actions", ACTIONS)?;
    let reference_actions = array(&reference, "actions", ACTIONS)?;
    need(
        workload_actions.len() == ACTIONS && reference_actions.len() == ACTIONS,
        "W02_ACTION_COUNT",
    )?;
    let mut sources = Vec::new();
    let mut requests = Vec::new();
    for (i, a) in plan.actions.iter().enumerate() {
        need(
            workload_actions[i]
                == serde_json::json!({"sample":a.sample,"sender":a.sender,
            "recipient":a.recipient,"amount":amount(i),"depends_on":predecessor(i)}),
            "W02_ACTION_WORKLOAD",
        )?;
        let reference = &reference_actions[i];
        need(
            reference["sample"] == a.sample
                && reference["depends_on"] == serde_json::json!(predecessor(i))
                && reference["deadline_seconds"] == 120,
            "W02_ACTION_REFERENCE",
        )?;
        for (role, name) in [
            ("sender_config", &a.sender),
            ("recipient_config", &a.recipient),
        ] {
            let relative = format!("wallet-configs/{name}.json");
            let config_path = plan.run_directory.join(&relative);
            need(
                reference[role].as_str() == config_path.to_str(),
                "W02_ACTION_CONFIG",
            )?;
            let config: Value = check(
                serde_json::from_slice(&pinned(
                    &mut guard,
                    &plan.run_directory,
                    &manifest,
                    &relative,
                    JSON_MAX,
                )?),
                "W02_CONFIG",
            )?;
            let source = WalletSource {
                wallet_directory: plan.run_directory.join("wallets").join(name),
                keyring_directory: plan.run_directory.join("keyrings").join(name),
            };
            need(
                config["wallet_dir"].as_str() == source.wallet_directory.to_str()
                    && config["keyring_dir"].as_str() == source.keyring_directory.to_str(),
                "W02_WALLET_SCOPE",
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
                for entry in check(fs::read_dir(dir), "W02_WALLET_IO")? {
                    let entry = check(entry, "W02_WALLET_IO")?;
                    actual.insert(entry.file_name());
                }
                need(
                    actual == names.iter().map(std::ffi::OsString::from).collect(),
                    "W02_WALLET_FILES",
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
            "W02_REQUEST_PATH",
        )?;
        let request = guard.json(&request_path, true, None)?;
        need(
            request.as_object().is_some_and(|o| o.len() == 2) && request["amount"] == amount(i),
            "W02_REQUEST",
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
        "W02_GENERATED",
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
        "W02_WALLET_ROSTER",
    )?;
    let initial_plan: Value = check(
        serde_json::from_slice(&pinned(
            &mut guard,
            &plan.run_directory,
            &manifest,
            "normalized-plan.json",
            JSON_MAX,
        )?),
        "W02_INITIAL_PLAN",
    )?;
    need(
        initial_plan["mode"] == manifest["mode"] && initial_plan["fixed_fee_atomic"] == "1",
        "W02_INITIAL_PLAN",
    )?;
    let allocations = array(&initial_plan, "wallets", 8)?;
    need(allocations.len() == 8, "W02_INITIAL_PLAN")?;
    for a in &plan.actions {
        for name in [&a.sender, &a.recipient] {
            let funded = [0, 1, 3].iter().any(|i| plan.actions[*i].sender == *name);
            let matches: Vec<_> = allocations.iter().filter(|v| v["name"] == *name).collect();
            need(
                matches.len() == 1
                    && matches[0]["allocations_atomic"]
                        == if funded {
                            serde_json::json!(["100"])
                        } else {
                            serde_json::json!([])
                        },
                "W02_INITIAL_ALLOCATION",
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
                "W02_HISTORY_ALLOWLIST",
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
        "W02_NATIVE_REPLAY",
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
            "W02_WALLET_OPEN",
        )?;
        // Compare in memory, never serialize seeds or their digests.
        need(
            wallets
                .iter()
                .all(|w: &Wallet| w.disk.seed != wallet.disk.seed),
            "W02_REUSED_SEED",
        )?;
        wallet_networks.insert(wallet.disk.network);
        wallets.push(wallet);
    }
    need(wallet_networks.len() == 1, "W02_WALLET_NETWORK")?;
    guard.recheck()?;
    let mut parsed_requests = Vec::new();
    for (i, r) in requests.iter().enumerate() {
        parsed_requests.push(check(
            PaymentRequest::from_address(
                field(r, "address")?,
                &ledger.context().network,
                amount(i),
            ),
            "W02_REQUEST",
        )?);
    }
    let results = verify_recipe(
        &plan,
        &wallets,
        &sources,
        &parsed_requests,
        &genesis,
        ledger,
        (&trace, &drain),
    )?;
    guard.recheck()?;
    for w in &wallets {
        check(w.store.check_current(), "W02_WALLET_CHANGED")?;
    }
    let output_root = evidence_root.join("p6-workload-values");
    need(
        check(output_root.canonicalize(), "W02_OUTPUT_PATH")? == output_root,
        "W02_OUTPUT_PATH",
    )?;
    private(&output_root, true)?;
    within(
        &output_root,
        plan.output_file
            .parent()
            .ok_or(Failure("W02_OUTPUT_PATH"))?,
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
        .ok_or(Failure("W02_OUTPUT_PATH"))?;
    private(parent, true)?;
    need(
        plan.output_file.is_absolute()
            && plan.output_file.file_name().is_some()
            && plan
                .output_file
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "W02_OUTPUT_PATH",
    )?;
    let mut result = serde_json::json!({"schema":"cec-w02-dependent-values-result-v1", "status":"PASS",
        "run_id":plan.run_id,"profile_id_hex":plan.profile_id_hex,"config_hash_hex":plan.config_hash_hex,
        "plan_sha256":hex::encode(expected_plan),"run_manifest_sha256":plan.run_manifest_sha256,
        "export_report_sha256":plan.export_report_sha256,"export_identity_sha256":plan.export_identity.sha256,
        "source_sha256":hex::encode(Sha256::digest(include_bytes!("dependent_workload_value_tests.rs"))),
        "privacy_helper_source_sha256":hex::encode(Sha256::digest(include_bytes!("privacy_scan_tests.rs"))),
        "verifier_binary_sha256":plan.verifier_binary_sha256,
        "verified_height":ledger.height(),"verified_state_hash_hex":hex::encode(ledger.state_hash()),
        "native_tip_hex":hex::encode(replay.native_tip()),"wallets_checked":wallets.len(),"actions":results,
        "trace_sha256":plan.trace_sha256,"drain_sha256":plan.drain_sha256,"driver_plan_sha256":plan.driver_plan_sha256,
        "measured_driver_sha256":plan.measured_driver_sha256,"measured_source_sha256":plan.measured_source_sha256,
        "driver_freeze_sha256":plan.driver_freeze.sha256,"drain_validator_sha256":plan.drain_validator_sha256,
        "original_trace_state":trace["state"],"drain_collection_state":drain["state"],
        "terminal_inventories_verified":true,"two_chain_origins_checked_when_prepared":true,
        "wallet_histories_unchanged":true,"timing_outcomes_unchanged":true,
        "limits":["W02_five_actions_eight_wallets_two_exact_predecessor_chains","not_a_privacy_scan_or_A5_verdict",
        "postrun_inclusion_does_not_change_observation_cutoffs","unprepared_output_values_unavailable"]});
    let mut output = check(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&plan.output_file),
        "W02_OUTPUT_IO",
    )?;
    let write = |file: &mut File, value: &Value| -> ScanResult<()> {
        let raw = check(serde_json::to_vec_pretty(value), "W02_OUTPUT_ENCODING")?;
        need(raw.len() <= 64 * 1024, "W02_OUTPUT_LIMIT")?;
        check(
            file.write_all(&raw).and_then(|_| file.sync_all()),
            "W02_OUTPUT_IO",
        )
    };
    write(&mut output, &result)?;
    if let Err(error) = guard.recheck() {
        result["status"] = serde_json::json!("FAIL");
        result["wallet_histories_unchanged"] = serde_json::json!(false);
        check(
            output.set_len(0).and_then(|_| output.rewind()),
            "W02_OUTPUT_IO",
        )?;
        write(&mut output, &result)?;
        return Err(error);
    }
    check(
        File::open(parent).and_then(|f| f.sync_all()),
        "W02_OUTPUT_IO",
    )?;
    Ok(())
}

#[test]
#[ignore = "explicit owner-only W02 plan; signed replay and read-only retained wallets"]
fn actual_closed_w02_private_value_verification() {
    let result = (|| {
        let path = std::env::var_os("CEC_W02_VALUE_PLAN").ok_or(Failure("W02_PLAN_REQUIRED"))?;
        let hash = std::env::var("CEC_W02_VALUE_PLAN_SHA256")
            .map_err(|_| Failure("W02_PLAN_HASH_REQUIRED"))?;
        execute(Path::new(&path), id(&hash)?)
    })();
    if let Err(error) = result {
        panic!("{}", error.0);
    }
    println!("W02_PRIVATE_VALUES_VERIFIED");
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
            schema: "cec-w02-dependent-values-plan-v1".into(),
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
            benchmark_name: "w02-public".into(),
            history: SignedHistory {
                directory: "/public/history".into(),
                height: 4,
                state_hash_hex: "1".repeat(64),
                native_tip_hex: "2".repeat(64),
            },
            actions: [
                ("warm", "warm-recipient"),
                ("A", "B"),
                ("B", "C"),
                ("D", "E"),
                ("E", "F"),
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
            "mode":"cec","state":"PASS","provenance":{},"initial_empty_wallet_checks":[2,4],"actions":actions});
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
    fn w02_five_action_two_chain_shape_preserves_failed_warmup() {
        let mut p = public_plan();
        assert!(shape(&p).is_ok());
        p.actions[0].outcome = "TIMED_OUT".into();
        assert!(shape(&p).is_ok());
        p.actions[2].outcome = "DEPENDENCY_UNREACHED".into();
        p.actions[2].tx_id_hex = None;
        assert!(shape(&p).is_ok());
        p.actions[2].sender = "A".into();
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.actions[4].depends_on = Some(1);
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.actions[4].recipient = "C".into();
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.actions[3].tx_id_hex = p.actions[1].tx_id_hex.clone();
        assert!(shape(&p).is_err());
        let mut p = public_plan();
        p.profile_id_hex = "0".repeat(64);
        assert!(shape(&p).is_err());
    }
    #[test]
    fn w02_strict_plan_rejects_unknown_missing_null_and_duplicate_fields() {
        let value = serde_json::to_value(public_plan()).unwrap();
        assert!(serde_json::from_value::<ValuePlan>(value.clone()).is_ok());
        for key in ["depends_on", "tx_id_hex"] {
            let mut v = value.clone();
            v["actions"][2].as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<ValuePlan>(v).is_err());
        }
        for key in ["driver_freeze", "drain_sha256", "measured_source_sha256"] {
            let mut v = value.clone();
            v.as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<ValuePlan>(v).is_err());
        }
        let mut v = value.clone();
        v["allow_partial"] = true.into();
        assert!(serde_json::from_value::<ValuePlan>(v).is_err());
        let mut v = value;
        v["actions"][0]["sender"] = Value::Null;
        assert!(serde_json::from_value::<ValuePlan>(v).is_err());
        for raw in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"a":[{"b":1,"b":2}]}"#.as_slice(),
        ] {
            assert!(strict_json(raw).is_err());
        }
    }
    #[test]
    fn w02_source_and_image_build_binding_rejects_drift() {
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
        assert!(build_context(&p, &f).is_ok());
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
    fn w02_exact_trace_drain_identity_and_original_outcomes() {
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
    fn w02_incomplete_drain_and_original_failure_stay_honest() {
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
        assert!(
            disposition(&p.actions[0], true, true)
                .is_ok_and(|x| x == "INCLUDED_LATER_OR_CENSORED_TIMING_UNCHANGED")
        );
        assert!(
            disposition(&p.actions[0], false, false)
                .is_ok_and(|x| x == "NOT_PREPARED_OUTPUT_VALUES_NOT_CHECKED")
        );
        assert!(disposition(&p.actions[1], false, true).is_err());
        s["driver_exit_code"] = 0.into();
        assert!(evidence_context(&p, &t, &d, &r, &s).is_err());
    }
    #[test]
    fn w02_signed_prefix_requires_every_exact_context_field() {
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
    fn w02_exact_native_note_amount_scope_and_origin() {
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
    fn w02_predecessor_origin_and_real_input_journal_are_exact() {
        let (key, notes) = public_notes(40, Scope::External);
        let receiver = key.address_at(0u32, Scope::External);
        let n = predecessor_note(&notes, &[4; 32], receiver, &key)
            .unwrap_or_else(|e| panic!("{}", e.0));
        assert!(input_binding(n, &key, &[n.nullifier], &[[0; 32], n.nullifier]).is_ok());
        assert!(input_binding(n, &key, &[[0; 32]], &[[0; 32], n.nullifier]).is_err());
        assert!(input_binding(n, &key, &[n.nullifier], &[[0; 32]]).is_err());
        assert!(input_binding(n, &key, &[n.nullifier, n.nullifier], &[n.nullifier]).is_err());
        assert!(predecessor_note(&notes, &[3; 32], receiver, &key).is_err());
        assert!(
            predecessor_note(
                &notes,
                &[4; 32],
                key.address_at(1u32, Scope::External),
                &key
            )
            .is_err()
        );
        let (_, wrong) = public_notes(39, Scope::External);
        assert!(predecessor_note(&wrong, &[4; 32], receiver, &key).is_err());
        for (amount, scope) in [(19, Scope::Internal), (20, Scope::External)] {
            let (k, n) = public_notes(amount, scope);
            assert!(exact_note(&n, &[4; 32], amount, &k, scope, None).is_ok());
            assert!(exact_note(&n, &[4; 32], amount + 1, &k, scope, None).is_err());
        }
    }
    #[test]
    fn w02_terminal_values_include_late_first_legs_without_inventing_second_legs() {
        let mut b = [100, 0, 100, 0, 0, 100, 0, 0];
        for (s, r, v) in [(0, 1, 40), (2, 3, 40), (5, 6, 40)] {
            assert!(apply_transfer(&mut b, s, r, v).is_ok());
        }
        assert_eq!(b, [59, 40, 59, 40, 0, 59, 40, 0]);
        for (s, r, v) in [(3, 4, 20), (6, 7, 20)] {
            assert!(apply_transfer(&mut b, s, r, v).is_ok());
        }
        assert_eq!(b, [59, 40, 59, 19, 20, 59, 19, 20]);
        let mut empty = [100, 0, 100, 0, 0, 100, 0, 0];
        assert!(apply_transfer(&mut empty, 3, 4, 20).is_err());
    }
    #[test]
    fn w02_rejects_corrupt_native_commitment_and_duplicate_positive_output() {
        let (key, mut notes) = public_notes(59, Scope::Internal);
        notes.values_mut().next().unwrap().commitment = [0; 32];
        assert!(exact_note(&notes, &[4; 32], 59, &key, Scope::Internal, None).is_err());
        let (_, mut notes) = public_notes(59, Scope::Internal);
        let (_, extra) = public_notes(58, Scope::Internal);
        notes.extend(extra);
        assert!(exact_note(&notes, &[4; 32], 59, &key, Scope::Internal, None).is_err());
    }
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let mut nonce = [0u8; 16];
            OsRng.fill_bytes(&mut nonce);
            let path =
                std::env::temp_dir().join(format!("cec-w02-public-values-{}", hex::encode(nonce)));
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
    fn w02_held_context_detects_mutation_symlinks_and_empty_lock_replacement() {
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
    fn w02_live_pid_and_active_lease_are_rejected() {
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
    fn w02_actual_public_verifier_image_fits_held_image_bound() {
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
    fn w02_public_closed_collection_control_and_negatives() {
        let scratch = Scratch::new();
        scratch.file("operation.lock", b"");
        let plan = public_plan();
        let unit = format!("cec-bench-concurrent-{}.service", plan.benchmark_name);
        let uid = unsafe { libc::geteuid() };
        let result = serde_json::json!({"schema":"cec-sequential-namespace-supervisor-v1","status":"PASS",
            "run_id":plan.run_id,"manifest_sha256":plan.run_manifest_sha256,"driver_exit_code":0,
            "driver":{"expected_driver_exit_code":0},
            "cleanup_failure_codes":[],"stopped":{"status":"STOPPED","history_preserved":true,"process_records":8},
            "namespace_lease_released":true,"resource_contract_before":{"unit":unit,
            "relative_path":format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}")},
            "namespace_census":{"identities":[{"pid":2147483500u64,"start_ticks":1,"exit_code":0,"identity_absent":true}],
            "identities_absent":1,"only_outer_and_wrapper_ancestors_live":true,"live_cgroup_pids":[]},
            "lifecycle_task_io":{"complete":true,"direct_children":[{"pid":2147483500u64,"start_ticks":1,
            "terminal":"WAIT4_REAPED","exit_code":0}],"adopted_children":[]}});
        let closeout = serde_json::json!({"schema":"cec-sequential-closeout-v1","status":"PASS",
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
