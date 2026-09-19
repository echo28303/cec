//! Test-only v4 authorization for a closed admitted collector-loss retained fork.
//! No execution, wallet movement, database access, or native acceptance authority.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
const JSON_MAX: usize = 16 * 1024 * 1024;
const TOTAL_AUTH: usize = 256 * 1024 * 1024;
const P_SHA: &str = "489a77b332ced6f3671708700eed287ce701bb227504aa9ead3d7bd6e204b022";
const HELPER: &str = "8d320a04a68bab7ee7843e5f4f4fe8fc8052c5f8c839a27c2a78a95022a1be3e";
const FIXTURE_BUILD: &str = "5614d6f502e3891223ea103f4c2be214bd2d80523634ffd6350b8bf49b1fe67e";
const RUNTIME_BUILD: &str = "410eb020db3f65815e8bc65607656590abfffcfb3729fb3ac42c8b17b85ea30d";
const RUNTIME_COMMIT: &str = "c61952eca6a9b56c08c7769df664a8367a33ad12";
const ROLES: [&str; 4] = ["v000", "v001", "v002", "v003"];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reference {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Scope {
    ClosedCollectorLossNamespaceFixture {
        runtime_directory: PathBuf,
        public_result: Reference,
        external_closeout: Reference,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanV4 {
    schema: String,
    run_directory: PathBuf,
    run_manifest_sha256: String,
    export_directory: PathBuf,
    export_report_sha256: String,
    wallets: Vec<WalletSource>,
    history: History,
    output_file: PathBuf,
    collector_loss_namespace: Scope,
}
pub(super) fn parse_plan(raw: &[u8]) -> ScanResult<Option<(Plan, Scope)>> {
    let value: Value = check(serde_json::from_slice(raw), "CL4_PLAN_JSON")?;
    if value["schema"] != "cec-wallet-privacy-scan-plan-v4" {
        return Ok(None);
    }
    strict_json(raw)?;
    let p: PlanV4 = check(serde_json::from_slice(raw), "CL4_PLAN_FIELDS")?;
    need(
        p.wallets.len() == 2 && matches!(p.history, History::Signed { .. }),
        "CL4_PLAN_SCOPE",
    )?;
    Ok(Some((
        Plan {
            schema: p.schema,
            run_directory: p.run_directory,
            run_manifest_sha256: p.run_manifest_sha256,
            export_directory: p.export_directory,
            export_report_sha256: p.export_report_sha256,
            wallets: p.wallets,
            history: p.history,
            output_file: p.output_file,
        },
        p.collector_loss_namespace,
    )))
}
fn exact(v: &Value, keys: &[&str]) -> ScanResult<()> {
    let o = v.as_object().ok_or(Failure("CL4_OBJECT"))?;
    need(
        o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)),
        "CL4_CLOSED_FIELDS",
    )
}
fn hash(v: &Value) -> ScanResult<String> {
    let mut raw = check(serde_json::to_vec(v), "CL4_JSON")?;
    raw.push(b'\n');
    Ok(hex::encode(Sha256::digest(raw)))
}
fn integer(v: &Value, min: u64, max: u64) -> ScanResult<u64> {
    v.as_u64()
        .filter(|n| *n >= min && *n <= max)
        .ok_or(Failure("CL4_INTEGER"))
}
fn decimal(value: &Value) -> ScanResult<u64> {
    let s = value.as_str().ok_or(Failure("CL4_DECIMAL"))?;
    need(
        !s.is_empty()
            && s.len() <= 20
            && !s.starts_with('0')
            && s.bytes().all(|b| b.is_ascii_digit()),
        "CL4_DECIMAL",
    )?;
    check(s.parse(), "CL4_DECIMAL")
}
fn rows(v: &Value) -> ScanResult<&Vec<Value>> {
    v.as_array().ok_or(Failure("CL4_ARRAY"))
}

fn query_chronology(previous_end: Option<u64>, started: u64, observed: u64) -> ScanResult<()> {
    need(
        previous_end.is_none_or(|end| end <= started) && started <= observed,
        "CL4_QUERY_CHRONOLOGY",
    )
}

fn survivor_rounds(trace: &[(&str, &str, bool, u64, u64)]) -> ScanResult<()> {
    let mut pending: BTreeSet<_> = SURVIVORS
        .iter()
        .flat_map(|role| {
            ["payment", "publish_vote", "reservation_certificate"]
                .into_iter()
                .map(move |kind| (*role, kind))
        })
        .collect();
    let mut cursor = 0;
    let mut previous_end = None;
    // C.slots spaces unrecorded round starts. Query timestamps occur after
    // continuity checks, and shrinking pending sets change positions within a
    // round. Their difference cannot establish the two-second slot interval.
    // Authenticate the exact source separately; check the retained query order,
    // complete shrinking rounds, twelve-round cap and absolute stage bounds.
    for _ in 0..12 {
        let round: Vec<_> = pending.iter().copied().collect();
        for key in round {
            let &(role, kind, present, started, observed) = trace
                .get(cursor)
                .ok_or(Failure("CL4_SURVIVOR_INCOMPLETE_ROUND"))?;
            need(key == (role, kind), "CL4_SURVIVOR_ROUND_ORDER")?;
            query_chronology(previous_end, started, observed)?;
            previous_end = Some(observed);
            if present {
                pending.remove(&key);
            }
            cursor += 1;
        }
        if pending.is_empty() {
            return need(cursor == trace.len(), "CL4_SURVIVOR_EXTRA_QUERY");
        }
    }
    Err(Failure("CL4_SURVIVOR_ROUND_BOUND"))
}
struct Held {
    path: PathBuf,
    digest: Id,
    maximum: usize,
    private: bool,
    identity: (u64, u64, u32, u32, u64),
}
fn snapshot(path: &Path, maximum: usize, owner_only: bool) -> ScanResult<Zeroizing<Vec<u8>>> {
    if owner_only {
        private(path, false)?;
    }
    let mut file = check(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "CL4_INPUT_IO",
    )?;
    let before = check(file.metadata(), "CL4_INPUT_IO")?;
    need(
        before.is_file() && before.nlink() == 1 && before.len() <= maximum as u64,
        "CL4_INPUT_BOUND",
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    check(
        (&mut file).take((maximum + 1) as u64).read_to_end(&mut raw),
        "CL4_INPUT_IO",
    )?;
    let identity = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    need(
        raw.len() == before.len() as usize
            && identity(&before) == identity(&check(file.metadata(), "CL4_INPUT_IO")?)
            && identity(&before) == identity(&check(fs::symlink_metadata(path), "CL4_INPUT_IO")?),
        "CL4_INPUT_CHANGED",
    )?;
    Ok(raw)
}
fn private_within(root: &Path, path: &Path, directory: bool) -> ScanResult<()> {
    within(root, path)?;
    let mut cursor = root.to_path_buf();
    private(&cursor, true)?;
    for part in check(path.strip_prefix(root), "CL4_SCOPE")?.components() {
        cursor.push(part);
        private(&cursor, cursor != path || directory)?;
    }
    Ok(())
}
fn same_ref(value: &Value, path: &Path, digest: &str) -> bool {
    value["path"].as_str() == path.to_str() && value["sha256"].as_str() == Some(digest)
}
fn absent_pid(value: &Value) -> ScanResult<()> {
    let pid = value
        .as_u64()
        .filter(|n| *n > 0 && *n <= i32::MAX as u64)
        .ok_or(Failure("CL4_PROCESS_ID"))?;
    need(
        !check(
            Path::new("/proc").join(pid.to_string()).try_exists(),
            "CL4_PROCESS_IO",
        )?,
        "CL4_PROCESS_ACTIVE",
    )
}

struct Lease {
    file: File,
    path: PathBuf,
    identity: (u64, u64, u32, u32, u64),
}
fn lease_identity(meta: &fs::Metadata) -> (u64, u64, u32, u32, u64) {
    (
        meta.dev(),
        meta.ino(),
        meta.uid(),
        meta.mode(),
        meta.nlink(),
    )
}
impl Lease {
    fn check(&self) -> ScanResult<()> {
        need(
            lease_identity(&check(self.file.metadata(), "CL4_LOCK_IO")?) == self.identity
                && lease_identity(&check(fs::symlink_metadata(&self.path), "CL4_LOCK_IO")?)
                    == self.identity,
            "CL4_LOCK_CHANGED",
        )
    }
}

pub(super) struct Authorization {
    pub(super) source: WalletSource,
    held: Vec<Held>,
    locks: Vec<Lease>,
    processes: Vec<Value>,
    cgroup: PathBuf,
    total: usize,
    native_identities: Vec<Value>,
    retained: BTreeMap<u64, (u64, String)>,
}
impl Authorization {
    fn hold(
        &mut self,
        path: &Path,
        maximum: usize,
        owner_only: bool,
        expected: Option<Id>,
    ) -> ScanResult<Zeroizing<Vec<u8>>> {
        let raw = snapshot(path, maximum, owner_only)?;
        self.total = self
            .total
            .checked_add(raw.len())
            .ok_or(Failure("CL4_READ_BOUND"))?;
        need(self.total <= TOTAL_AUTH, "CL4_READ_BOUND")?;
        let digest: Id = Sha256::digest(raw.as_slice()).into();
        need(
            expected.is_none_or(|value| value == digest),
            "CL4_HASH_MISMATCH",
        )?;
        self.held.push(Held {
            path: path.to_path_buf(),
            digest,
            maximum,
            private: owner_only,
            identity: lease_identity(&check(fs::symlink_metadata(path), "CL4_INPUT_IO")?),
        });
        Ok(raw)
    }
    fn json(&mut self, path: &Path, owner_only: bool, expected: Option<Id>) -> ScanResult<Value> {
        strict_json(&self.hold(path, JSON_MAX, owner_only, expected)?)
    }
    fn reference(&mut self, value: &Value, root: &Path, owner_only: bool) -> ScanResult<Value> {
        let path = Path::new(field(value, "path")?);
        if owner_only {
            private_within(root, path, false)?;
        } else {
            within(root, path)?;
        }
        self.json(path, owner_only, Some(id(field(value, "sha256")?)?))
    }
    fn lock(&mut self, root: &Path, controller: bool) -> ScanResult<()> {
        let path = root.join(if controller {
            "publication-controller.lock"
        } else {
            "operation.lock"
        });
        private_within(root, &path, false)?;
        let file = check(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path),
            "CL4_LOCK_IO",
        )?;
        let meta = check(file.metadata(), "CL4_LOCK_IO")?;
        need(
            meta.is_file()
                && (if controller {
                    meta.len() > 0 && meta.len() <= 65536
                } else {
                    meta.len() == 0
                })
                && meta.nlink() == 1
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o077 == 0,
            "CL4_LOCK_IDENTITY",
        )?;
        let lease = Lease {
            identity: lease_identity(&meta),
            file,
            path,
        };
        lease.check()?;
        // SAFETY: flock acts only on the held descriptor; never creates/changes a file.
        need(
            unsafe { libc::flock(lease.file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0,
            "CL4_NOT_STOPPED",
        )?;
        lease.check()?;
        self.locks.push(lease);
        Ok(())
    }
    pub(super) fn recheck(&self) -> ScanResult<()> {
        for lease in &self.locks {
            lease.check()?;
        }
        for item in &self.held {
            let raw = snapshot(&item.path, item.maximum, item.private)?;
            need(
                lease_identity(&check(fs::symlink_metadata(&item.path), "CL4_INPUT_IO")?)
                    == item.identity
                    && Sha256::digest(raw.as_slice()).as_slice() == item.digest,
                "CL4_INPUT_CHANGED",
            )?;
        }
        for pid in &self.processes {
            absent_pid(pid)?;
        }
        need(
            !check(self.cgroup.try_exists(), "CL4_CGROUP_IO")?,
            "CL4_CGROUP_ACTIVE",
        )
    }
    pub(super) fn after_output(
        &self,
        result: &mut PublicResult,
        output: &mut File,
    ) -> ScanResult<()> {
        if let Err(primary) = self.recheck() {
            result.status = "FAIL";
            result.wallet_histories_unchanged = false;
            let raw = encode_result(result)?;
            // Never return success after a late identity/hash failure.
            check(
                output
                    .set_len(0)
                    .and_then(|_| output.rewind())
                    .and_then(|_| output.write_all(&raw))
                    .and_then(|_| output.sync_all()),
                "PUBLIC_RESULT_IO",
            )?;
            return Err(primary);
        }
        Ok(())
    }
    pub(super) fn load(
        scope: Scope,
        root: &Path,
        plan: &Plan,
        manifest: &Value,
        plan_path: &Path,
        plan_hash: Id,
    ) -> ScanResult<Self> {
        let Scope::ClosedCollectorLossNamespaceFixture {
            runtime_directory: d,
            public_result,
            external_closeout,
        } = scope;
        let run = &plan.run_directory;
        ordinary_wallets(plan)?;
        let local = root.join(".local");
        need(
            d == run.join("evidence/ironwood-publication-namespace-01"),
            "CL4_RUNTIME_PATH",
        )?;
        private_within(&local, &d, true)?;
        let a = d.join("publication-artifacts");
        let mut auth = Self {
            source: WalletSource {
                wallet_directory: a.join("fork-wallet"),
                keyring_directory: a.join("fork-keyring"),
            },
            held: Vec::new(),
            locks: Vec::new(),
            processes: Vec::new(),
            cgroup: PathBuf::from("/sys/fs/cgroup/invalid"),
            total: 0,
            native_identities: Vec::new(),
            retained: BTreeMap::new(),
        };
        auth.lock(run, false)?;
        auth.lock(&d, true)?;
        auth.hold(plan_path, 65536, true, Some(plan_hash))?;
        need(
            auth.json(
                &run.join("manifest.json"),
                true,
                Some(id(&plan.run_manifest_sha256)?),
            )? == *manifest,
            "CL4_MANIFEST",
        )?;
        let evidence = root
            .parent()
            .ok_or(Failure("CL4_ROOT"))?
            .join("cec-support/evidence");
        let public = auth.reference(
            &serde_json::json!({"path":public_result.path,"sha256":public_result.sha256}),
            &evidence,
            false,
        )?;
        let closed = auth.reference(
            &serde_json::json!({"path":external_closeout.path,"sha256":external_closeout.sha256}),
            &evidence,
            false,
        )?;
        exact(
            &public,
            &[
                "schema",
                "status",
                "run_id",
                "manifest_sha256",
                "config_hash_hex",
                "profile_id_hex",
                "runtime_directory",
                "runtime_plan",
                "publication_freeze",
                "private_result",
                "evidence_index",
                "source_sha256",
                "build_records",
                "fixture_binary_sha256",
                "case",
                "case_status",
                "native_acceptance",
            ],
        )?;
        need(
            public["schema"] == "cec-ironwood-collector-loss-namespace-public-result-v1"
                && public["status"] == "PASS"
                && public["run_id"] == manifest["run_id"]
                && public["manifest_sha256"] == plan.run_manifest_sha256
                && public["config_hash_hex"] == manifest["config_hash_hex"]
                && public["profile_id_hex"] == hex::encode(cec_crypto::reference_profile_id())
                && manifest["profile_id_hex"] == public["profile_id_hex"]
                && manifest["mode"] == "cec"
                && public["runtime_directory"].as_str() == d.to_str()
                && public["case"] == "admitted_collector_loss_survivor_takeover"
                && public["case_status"] == "PASS"
                && public["native_acceptance"] == "NOT_CLAIMED_BY_THIS_RECEIPT"
                && public["fixture_binary_sha256"] == HELPER,
            "CL4_PUBLIC_CONTEXT",
        )?;
        for (key, name) in [
            ("runtime_plan", "runtime-plan.json"),
            ("publication_freeze", "publication-freeze.json"),
            ("private_result", "publication-closeout-private.json"),
            (
                "evidence_index",
                "collector-loss-privacy-evidence-index.json",
            ),
        ] {
            exact(&public[key], &["path", "sha256"])?;
            need(
                public[key]["path"].as_str() == d.join(name).to_str(),
                "CL4_REFERENCE_PATH",
            )?;
        }
        let runtime = auth.reference(&public["runtime_plan"], &d, true)?;
        let freeze = auth.reference(&public["publication_freeze"], &d, true)?;
        let result = auth.reference(&public["private_result"], &d, true)?;
        exact(
            &runtime,
            &[
                "schema",
                "directory",
                "input",
                "input_sha256",
                "routes",
                "uid",
                "gid",
                "clock",
                "host_namespaces",
                "resources",
                "origin_ns",
                "work_deadline_ns",
                "stop_deadline_ns",
                "scope",
                "host_ram_before",
            ],
        )?;
        exact(
            &freeze,
            &[
                "schema",
                "runtime_plan_sha256",
                "controller_sha256",
                "run_id",
                "manifest_sha256",
                "network_id",
                "config_hash",
                "profile_id",
                "source_commit",
                "sources",
                "fixture_build",
                "fixture_helper",
                "seed_input_sha256",
                "entry_authority_sha256",
            ],
        )?;
        need(
            check(
                fs::metadata(d.join("collector-loss-privacy-evidence-index.json")),
                "CL4_INDEX_IO",
            )?
            .len()
                <= 4 * 1024 * 1024,
            "CL4_INDEX_BOUND",
        )?;
        let index = auth.reference(&public["evidence_index"], &d, true)?;
        exact(&index, &["schema", "run_id", "manifest_sha256", "files"])?;
        need(
            index["schema"] == "cec-collector-loss-namespace-privacy-evidence-index-v1"
                && index["run_id"] == manifest["run_id"]
                && index["manifest_sha256"] == plan.run_manifest_sha256,
            "CL4_INDEX_CONTEXT",
        )?;
        let mut files = BTreeMap::new();
        let mut previous = PathBuf::new();
        let indexed = rows(&index["files"])?;
        need(
            !indexed.is_empty() && indexed.len() <= 8192,
            "CL4_INDEX_BOUND",
        )?;
        for row in indexed {
            exact(row, &["path", "sha256"])?;
            let path = PathBuf::from(field(row, "path")?);
            private_within(run, &path, false)?;
            need(path > previous, "CL4_INDEX_ORDER")?;
            previous = path.clone();
            files.insert(path, id(field(row, "sha256")?)?);
        }
        let sentinel = auth.json(
            &run.join("RUN-SENTINEL.json"),
            true,
            Some(id(field(manifest, "sentinel_sha256")?)?),
        )?;
        need(
            sentinel["schema"] == "cec-lab-run-v0"
                && sentinel["run_id"] == manifest["run_id"]
                && sentinel["canonical_path"].as_str() == run.to_str()
                && !run.join("LOCAL-APP-TEST.json").exists(),
            "CL4_RUN_SENTINEL",
        )?;
        let marker = take_json(
            &mut auth,
            &mut files,
            &run.join("PUBLICATION-CONFLICT-TEST.json"),
        )?;
        need(
            marker
                == serde_json::json!({"schema":"cec-publication-conflict-test-v0","run_id":manifest["run_id"],"manifest_sha256":plan.run_manifest_sha256}),
            "CL4_MARKER",
        )?;
        let generated = take_json(&mut auth, &mut files, &run.join("generated-public.json"))?;
        let processes = take_json(&mut auth, &mut files, &run.join("processes.json"))?;
        let input = take_json(&mut auth, &mut files, &d.join("input.json"))?;
        need(
            runtime["schema"] == "cec-ironwood-publication-namespace-runtime-v1"
                && runtime["directory"].as_str() == d.to_str()
                && runtime["input"] == input
                && input["schema"] == "cec-ironwood-publication-namespace-input-v1"
                && input["run"].as_str() == run.to_str()
                && input["run_id"] == manifest["run_id"]
                && input["manifest_sha256"] == plan.run_manifest_sha256
                && input["mode"] == "cec"
                && runtime["input_sha256"] == hex::encode(auth.digest(&d.join("input.json"))?),
            "CL4_RUNTIME_CONTEXT",
        )?;
        need(
            freeze["schema"] == "cec-collector-loss-namespace-freeze-v1"
                && freeze["runtime_plan_sha256"] == public["runtime_plan"]["sha256"]
                && freeze["run_id"] == manifest["run_id"]
                && freeze["manifest_sha256"] == plan.run_manifest_sha256
                && freeze["config_hash"] == manifest["config_hash_hex"]
                && freeze["profile_id"] == "CEC-IRONWOOD-V3"
                && freeze["network_id"] == generated["network_id_hex"]
                && freeze["source_commit"] == RUNTIME_COMMIT,
            "CL4_FREEZE_CONTEXT",
        )?;
        auth.sources(root, &d, &public, &input, &freeze)?;
        let owner = take_json(&mut auth, &mut files, &d.join("owner.json"))?;
        let entry = take_json(
            &mut auth,
            &mut files,
            &d.join("publication-same-pid-entry.json"),
        )?;
        let authority = take_json(
            &mut auth,
            &mut files,
            &d.join("publication-entry-authority.json"),
        )?;
        let template = take_json(&mut auth, &mut files, &d.join("publication-template.json"))?;
        let controller = take_json(
            &mut auth,
            &mut files,
            &d.join("publication-controller.lock"),
        )?;
        let probe = take_json(
            &mut auth,
            &mut files,
            &d.join("publication-service-probe.json"),
        )?;
        let before = take_json(
            &mut auth,
            &mut files,
            &d.join("publication-entry-resources.json"),
        )?;
        need(
            entry["schema"] == "cec-publication-same-pid-entry-v1"
                && authority["schema"] == "cec-publication-entry-authority-v1"
                && controller["schema"] == "cec-publication-controller-owner-v1"
                && owner["schema"] == "cec-ironwood-namespace-output-owner-v1"
                && owner["canonical_directory"].as_str() == d.to_str()
                && owner["run_id"] == manifest["run_id"]
                && owner["manifest_sha256"] == plan.run_manifest_sha256
                && owner["input_sha256"] == runtime["input_sha256"]
                && entry["process"] == authority["process"]
                && entry["process"] == controller["process"]
                && entry["process"]["pid"] == owner["outer"]["pid"]
                && entry["process"]["start_ticks"] == owner["outer"]["start_ticks"]
                && [&entry, &authority, &controller].iter().all(|v| {
                    v["runtime_plan_sha256"] == public["runtime_plan"]["sha256"]
                        && v["clock"] == runtime["clock"]
                })
                && entry["controller_sha256"] == freeze["controller_sha256"]
                && authority["controller_sha256"] == freeze["controller_sha256"]
                && entry["cgroup"] == runtime["resources"]["cgroup"]
                && authority["cgroup"] == entry["cgroup"]
                && freeze["entry_authority_sha256"]
                    == hex::encode(auth.digest(&d.join("publication-entry-authority.json"))?)
                && entry["template_sha256"]
                    == hex::encode(auth.digest(&d.join("publication-template.json"))?)
                && template["schema"] == "cec-collector-loss-namespace-template-v1"
                && template["runtime_input_sha256"] == runtime["input_sha256"]
                && template["controller_sha256"] == freeze["controller_sha256"]
                && controller["run_id"] == manifest["run_id"]
                && controller["manifest_sha256"] == plan.run_manifest_sha256,
            "CL4_ENTRY_JOIN",
        )?;
        need(
            before["schema"] == "cec-publication-entry-resources-v1"
                && before["resources"] == runtime["resources"],
            "CL4_ENTRY_RESOURCES",
        )?;
        integer(
            &before["observed_ns"],
            integer(&runtime["origin_ns"], 1, u64::MAX)?,
            integer(&runtime["work_deadline_ns"], 1, u64::MAX)?,
        )?;
        zero_swap(&before["swap"])?;
        zero_swap(&result["swap_after"])?;
        auth.closed(
            &closed,
            &public,
            &public_result,
            &runtime,
            &result,
            &entry,
            &probe,
            &template,
            &processes,
        )?;
        for phase in ["fresh", "live", "stopped"] {
            let row = take_json(
                &mut auth,
                &mut files,
                &d.join(format!("publication-lease-terminal-{phase}.json")),
            )?;
            need(
                row == serde_json::json!({"schema":"cec-publication-lease-terminal-v1","status":"CLOSED","stage_or_close_exception":false,"lease_close_exception":false}),
                "CL4_LEASE_RELEASE",
            )?;
        }
        for action in ["seed", "inspect"] {
            let hand = take_json(
                &mut auth,
                &mut files,
                &d.join(format!("publication-handoff-{action}.json")),
            )?;
            let reacquire = take_json(
                &mut auth,
                &mut files,
                &d.join(format!("publication-reacquired-{action}.json")),
            )?;
            need(
                hand["schema"] == "cec-publication-offline-handoff-v1"
                    && reacquire["schema"] == "cec-publication-lease-reacquired-v1"
                    && hand["action"] == action
                    && reacquire["action"] == action
                    && hand["operational_lease"] == "RELEASED_FOR_HELPER"
                    && reacquire["new_held_run_lease"] == true
                    && [
                        "controller_owner_sha256",
                        "marker_sha256",
                        "process_history_sha256",
                    ]
                    .iter()
                    .all(|k| hand[*k] == reacquire[*k])
                    && hand["controller_owner_sha256"]
                        == hex::encode(auth.digest(&d.join("publication-controller.lock"))?)
                    && hand["marker_sha256"]
                        == hex::encode(auth.digest(&run.join("PUBLICATION-CONFLICT-TEST.json"))?),
                "CL4_PHASE_HANDOFF",
            )?;
            integer(
                &reacquire["observed_ns"],
                integer(&hand["observed_ns"], 1, u64::MAX)?,
                u64::MAX,
            )?;
            if action == "seed" {
                let empty = serde_json::json!({"run_id":manifest["run_id"],"manifest_sha256":plan.run_manifest_sha256,"processes":[]});
                let mut raw = check(serde_json::to_vec_pretty(&empty), "CL4_SEED_HISTORY_JSON")?;
                raw.push(b'\n');
                need(
                    hand["process_history_sha256"] == hex::encode(Sha256::digest(raw)),
                    "CL4_SEED_EMPTY_HISTORY",
                )?;
            }
            if action == "inspect" {
                need(
                    hand["process_history_sha256"]
                        == hex::encode(auth.digest(&run.join("processes.json"))?),
                    "CL4_STOPPED_HISTORY",
                )?;
            }
        }
        auth.census(&mut files, &d, &runtime, &result)?;
        auth.stages(&mut files, &d, plan, manifest, &runtime, &freeze, &result)?;
        need(files.is_empty(), "CL4_UNDECLARED_INDEX_ENTRY")?;
        auth.export_allowlist(plan, manifest, &processes, &public_result)?;
        auth.recheck()?; // No fork/keyring bytes before complete closed admission.
        let wallets: Vec<_> = plan
            .wallets
            .iter()
            .map(|w| (w.wallet_directory.clone(), w.keyring_directory.clone()))
            .chain(std::iter::once((
                auth.source.wallet_directory.clone(),
                auth.source.keyring_directory.clone(),
            )))
            .collect();
        for (wallet, keyring) in wallets {
            for (directory, names) in [
                (&wallet, vec!["wallet.age"]),
                (
                    &keyring,
                    vec!["identity.txt", "current-head", "writer.lock"],
                ),
            ] {
                private_within(&local, directory, true)?;
                let actual = check(fs::read_dir(directory), "CL4_WALLET_IO")?
                    .map(|r| check(r, "CL4_WALLET_IO").map(|r| r.file_name()))
                    .collect::<ScanResult<BTreeSet<_>>>()?;
                need(
                    actual == names.iter().map(std::ffi::OsString::from).collect(),
                    "CL4_WALLET_FILES",
                )?;
                for name in names {
                    let p = directory.join(name);
                    private_within(&local, &p, false)?;
                    auth.hold(
                        &p,
                        if name == "wallet.age" {
                            MAX_WALLET_CIPHER
                        } else if name == "writer.lock" {
                            0
                        } else {
                            1024
                        },
                        true,
                        None,
                    )?;
                }
            }
        }
        let archive = a.join("fork-sender-journal.age");
        private_within(&local, &archive, false)?;
        auth.hold(&archive, MAX_WALLET_CIPHER, true, None)?;
        Ok(auth)
    }
    fn digest(&self, path: &Path) -> ScanResult<Id> {
        self.held
            .iter()
            .find(|v| v.path == path)
            .map(|v| v.digest)
            .ok_or(Failure("CL4_UNHELD_REFERENCE"))
    }
    fn sources(
        &mut self,
        root: &Path,
        d: &Path,
        public: &Value,
        input: &Value,
        freeze: &Value,
    ) -> ScanResult<()> {
        let pins = pins()?;
        need(
            public["source_sha256"]
                == serde_json::to_value(&pins).map_err(|_| Failure("CL4_PINS"))?,
            "CL4_SOURCES",
        )?;
        let mut runtime = BTreeMap::new();
        let mut declared = BTreeMap::new();
        for (path, pin) in &pins {
            self.hold(&root.join(path), 512 * 1024, false, Some(id(pin)?))?;
            if collector_source(path) {
                self.hold(
                    &d.join("publication-sources").join(
                        Path::new(path)
                            .file_name()
                            .ok_or(Failure("CL4_SOURCE_NAME"))?,
                    ),
                    512 * 1024,
                    true,
                    Some(id(pin)?),
                )?;
                declared.insert(*path, *pin);
            } else if let Some(name) = path.strip_prefix("scripts/") {
                self.hold(
                    &d.join("source").join(name),
                    512 * 1024,
                    true,
                    Some(id(pin)?),
                )?;
                runtime.insert(name, *pin);
                if ![
                    "cec-lab",
                    "cec-net-topology.py",
                    "cec-net-routing.py",
                    "cec-net-exec.py",
                    "cec-net-forwarder.py",
                ]
                .contains(&name)
                {
                    declared.insert(name, *pin);
                }
            } else if path.ends_with(".py") {
                self.hold(
                    &d.join("publication-sources").join(
                        Path::new(path)
                            .file_name()
                            .ok_or(Failure("CL4_SOURCE_NAME"))?,
                    ),
                    512 * 1024,
                    true,
                    Some(id(pin)?),
                )?;
                declared.insert(*path, *pin);
            }
        }
        need(
            input["source_sha256"]
                == serde_json::to_value(runtime).map_err(|_| Failure("CL4_PINS"))?
                && freeze["sources"]
                    == serde_json::to_value(declared).map_err(|_| Failure("CL4_PINS"))?
                && freeze["controller_sha256"] == P_SHA,
            "CL4_SOURCE_JOINS",
        )?;
        exact(&public["build_records"], &["fixture", "runtime"])?;
        need(
            public["build_records"]["fixture"]["sha256"] == FIXTURE_BUILD
                && public["build_records"]["runtime"]["sha256"] == RUNTIME_BUILD
                && freeze["fixture_build"] == public["build_records"]["fixture"]
                && input["build_freeze"] == public["build_records"]["runtime"]
                && freeze["fixture_helper"]["sha256"] == HELPER,
            "CL4_BUILD_PINS",
        )?;
        let evidence = root
            .parent()
            .ok_or(Failure("CL4_ROOT"))?
            .join("cec-support/evidence");
        let build = self.reference(&public["build_records"]["fixture"], &evidence, false)?;
        self.reference(&public["build_records"]["runtime"], &evidence, false)?;
        need(
            build["schema"] == "cec-ironwood-publication-conflict-helper-build-v3"
                && build["binary"]["sha256"] == HELPER
                && build["binary"]["path"] == freeze["fixture_helper"]["path"]
                && build["production_runtime_checkpoint"] == RUNTIME_COMMIT
                && build["source_checkpoint"] == "faede97e59df9e7528d1bc30754b6c04a71acf6a"
                && build["status"] == "COMPONENT_QUALIFIED_NATIVE_NOT_RUN"
                && build["native_execution"] == false
                && build["source_sha256"]["crates/cec-lab/examples/ironwood_publication_conflict_fixture.rs"]
                    == pins["crates/cec-lab/examples/ironwood_publication_conflict_fixture.rs"]
                && build["qualified_runtime_source_reference"] == input["build_freeze"],
            "CL4_BUILD_CONTEXT",
        )
    }
    #[allow(clippy::too_many_arguments)] // Distinct independently pinned closure records.
    fn closed(
        &mut self,
        c: &Value,
        p: &Value,
        reference: &Reference,
        runtime: &Value,
        private: &Value,
        entry: &Value,
        probe: &Value,
        template: &Value,
        processes: &Value,
    ) -> ScanResult<()> {
        exact(
            c,
            &[
                "schema",
                "status",
                "case_status",
                "run_id",
                "manifest_sha256",
                "public_result",
                "private_result",
                "runtime_plan_sha256",
                "unit",
                "invocation_id",
                "cgroup",
                "observed_boot_id",
                "outer_launcher_pid",
                "unit_properties",
                "exact_unit_and_cgroup_absent",
                "outer_launcher_pid_absent",
                "controller_pid_absent",
                "service_probe_pid_absent",
                "all_retained_children_absent",
                "recorded_child_census",
            ],
        )?;
        need(
            c["schema"] == "cec-ironwood-collector-loss-namespace-external-closeout-v1"
                && c["status"] == "PASS"
                && c["case_status"] == "PASS"
                && c["run_id"] == p["run_id"]
                && c["manifest_sha256"] == p["manifest_sha256"]
                && same_ref(&c["public_result"], &reference.path, &reference.sha256)
                && c["private_result"] == p["private_result"]
                && c["runtime_plan_sha256"] == p["runtime_plan"]["sha256"]
                && c["unit_properties"]
                    == serde_json::json!({"MainPID":"0","ControlGroup":"","LoadState":"not-found","ActiveState":"inactive","SubState":"dead"})
                && [
                    "exact_unit_and_cgroup_absent",
                    "outer_launcher_pid_absent",
                    "controller_pid_absent",
                    "service_probe_pid_absent",
                    "all_retained_children_absent",
                ]
                .iter()
                .all(|k| c[*k] == true),
            "CL4_EXTERNAL_CLOSEOUT",
        )?;
        let unit = field(c, "unit")?;
        let name = unit
            .strip_prefix("cec-ram-collector-loss-")
            .and_then(|v| v.strip_suffix(".service"))
            .ok_or(Failure("CL4_UNIT"))?;
        need(
            !name.is_empty()
                && name.len() <= 48
                && name.as_bytes()[0].is_ascii_alphanumeric()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "CL4_UNIT",
        )?;
        let uid = unsafe { libc::geteuid() };
        let group = format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}");
        need(
            c["cgroup"] == group
                && runtime["resources"]["cgroup"] == group
                && entry["cgroup"] == group
                && c["unit"] == template["unit"]
                && c["invocation_id"] == entry["invocation_id"]
                && c["observed_boot_id"] == runtime["clock"]["boot_id"],
            "CL4_UNIT_CONTEXT",
        )?;
        let service = &entry["service"]["properties"];
        need(
            service["Id"] == unit
                && service["ControlGroup"] == group
                && service["InvocationID"] == entry["invocation_id"]
                && decimal(&service["MainPID"])?
                    == integer(&entry["process"]["pid"], 2, i32::MAX as u64)?
                && service["MemorySwapMax"] == "0"
                && service["ActiveState"] == "active"
                && service["SubState"] == "running"
                && probe["reaped"] == true
                && probe["identity_absent"] == true
                && probe["exit_code"] == 0
                && probe["pid"] == entry["service"]["probe"]["pid"]
                && probe["start_ticks"] == entry["service"]["probe"]["start_ticks"],
            "CL4_SERVICE_IDENTITY",
        )?;
        integer(&entry["process"]["start_ticks"], 1, u64::MAX)?;
        integer(&probe["start_ticks"], 1, u64::MAX)?;
        for pid in [
            &c["outer_launcher_pid"],
            &entry["process"]["pid"],
            &probe["pid"],
        ] {
            absent_pid(pid)?;
            self.processes.push(pid.clone());
        }
        self.cgroup = Path::new("/sys/fs/cgroup").join(group.trim_start_matches('/'));
        need(
            private["schema"] == "cec-collector-loss-namespace-closeout-v1"
                && private["status"] == "STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE"
                && private["result"]["schema"] == "cec-collector-loss-namespace-result-v1"
                && private["result"]["status"] == "STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE"
                && private["result"]["native_collector_loss_acceptance"] == "NOT_CLAIMED"
                && private["result"]["cleanup"] == serde_json::json!([])
                && private["result"]["stages"]["normal_stop"]["status"] == "PASS"
                && private["result"]["stages"]["normal_stop"]["ordinary_zero_exit"] == true
                && private["whole_tree"]["only_outer_and_wrapper_ancestors_live"] == true
                && private["whole_tree"]["external_unit_and_cgroup_absence"]
                    == "REQUIRED_AFTER_WRAPPER_EXIT"
                && private["whole_tree"]["identities"] == c["recorded_child_census"],
            "CL4_STAGE_CLOSEOUT",
        )?;
        let census = rows(&c["recorded_child_census"])?;
        need(
            !census.is_empty()
                && census.len() <= 1536
                && private["whole_tree"]["identities_absent"] == census.len(),
            "CL4_CENSUS_BOUND",
        )?;
        let mut identities = BTreeSet::new();
        for row in census {
            exact(
                row,
                &[
                    "pid",
                    "start_ticks",
                    "boot_id",
                    "label",
                    "exit_code",
                    "identity_absent",
                ],
            )?;
            let pid = integer(&row["pid"], 2, i32::MAX as u64)?;
            let ticks = integer(&row["start_ticks"], 1, u64::MAX)?;
            need(
                row["boot_id"] == runtime["clock"]["boot_id"]
                    && row["exit_code"] == 0
                    && row["identity_absent"] == true
                    && identities.insert((pid, ticks))
                    && field(row, "label")?.len() <= 128,
                "CL4_TERMINAL_CENSUS",
            )?;
            need(
                self.retained
                    .insert(pid, (ticks, field(row, "label")?.to_owned()))
                    .is_none(),
                "CL4_DUPLICATE_RETAINED_PID",
            )?;
            absent_pid(&row["pid"])?;
            self.processes.push(row["pid"].clone());
        }
        for pid in rows(&private["whole_tree"]["live_cgroup_pids"])? {
            absent_pid(pid)?;
            self.processes.push(pid.clone());
        }
        need(
            processes["run_id"] == p["run_id"]
                && processes["manifest_sha256"] == p["manifest_sha256"]
                && rows(&processes["processes"])?.len() == 10,
            "CL4_DAEMON_HISTORY",
        )?;
        ordinary_history(processes, census)?;
        let roles = rows(&processes["processes"])?[..8]
            .iter()
            .map(|r| Ok((field(r, "operator")?, field(r, "kind")?)))
            .collect::<ScanResult<BTreeSet<_>>>()?;
        let expected = ROLES
            .iter()
            .flat_map(|r| [(*r, "node"), (*r, "engine")])
            .collect::<BTreeSet<_>>();
        need(roles == expected, "CL4_NATIVE_ROLE_CENSUS")?;
        for row in rows(&processes["processes"])? {
            decimal(&row["start_ticks"])?;
            need(
                row["terminal"] == "EXIT_OBSERVED"
                    && row["exit_code"] == 0
                    && census.iter().any(|r| {
                        r["pid"] == row["pid"]
                            && r["start_ticks"].as_u64().map(|n| n.to_string()).as_deref()
                                == row["start_ticks"].as_str()
                    }),
                "CL4_ORDINARY_DAEMON_STOP",
            )?;
        }
        Ok(())
    }
    fn census(
        &mut self,
        files: &mut BTreeMap<PathBuf, Id>,
        d: &Path,
        runtime: &Value,
        result: &Value,
    ) -> ScanResult<()> {
        let mut actual = BTreeSet::new();
        for item in check(fs::read_dir(d), "CL4_CENSUS_IO")? {
            let p = check(item, "CL4_CENSUS_IO")?.path();
            let n = p
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(Failure("CL4_CENSUS_PATH"))?;
            if n.starts_with("process-") || n.starts_with("terminal-") {
                need(n.ends_with(".json"), "CL4_CENSUS_PATH")?;
                actual.insert(p);
            }
        }
        let census = rows(&result["whole_tree"]["identities"])?;
        need(actual.len() == 2 * census.len(), "CL4_PAIR_CENSUS")?;
        let mut seen = BTreeSet::new();
        let mut native = Vec::new();
        for path in actual.iter().filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("process-"))
        }) {
            let original = take_json(self, files, path)?;
            let name = path
                .file_name()
                .ok_or(Failure("CL4_CENSUS_PATH"))?
                .to_string_lossy()
                .replacen("process-", "terminal-", 1);
            let terminal_path = d.join(name);
            need(actual.contains(&terminal_path), "CL4_TERMINAL_MISSING")?;
            let terminal = take_json(self, files, &terminal_path)?;
            for k in ["pid", "start_ticks", "parent_pid", "boot_id", "label"] {
                need(original[k] == terminal[k], "CL4_TERMINAL_IDENTITY")?;
            }
            need(
                terminal["reaped"] == true
                    && terminal["identity_absent"] == true
                    && terminal["exit_code"] == 0
                    && terminal.get("cleanup_error").is_none()
                    && terminal["boot_id"] == runtime["clock"]["boot_id"]
                    && seen.insert(integer(&terminal["pid"], 2, i32::MAX as u64)?),
                "CL4_TERMINAL_STATE",
            )?;
            if ROLES.iter().any(|r| {
                [format!("{r}-node"), format!("{r}-engine")]
                    .contains(&field(&terminal, "label").unwrap_or("").to_owned())
            }) {
                native.push(terminal.clone());
            }
            need(
                census.iter().any(|r| {
                    [
                        "pid",
                        "start_ticks",
                        "boot_id",
                        "label",
                        "exit_code",
                        "identity_absent",
                    ]
                    .iter()
                    .all(|k| r[*k] == terminal[*k])
                }),
                "CL4_CENSUS_JOIN",
            )?;
        }
        for row in rows(&result["children"])? {
            need(
                row["reaped"] == true
                    && census.iter().any(|r| {
                        [
                            "pid",
                            "start_ticks",
                            "label",
                            "exit_code",
                            "identity_absent",
                        ]
                        .iter()
                        .all(|k| r[*k] == row[*k])
                    }),
                "CL4_DIRECT_CHILD_JOIN",
            )?;
        }
        need(native.len() == 10, "CL4_TEN_NATIVE_IDENTITIES")?;
        self.native_identities = native;
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    fn stages(
        &mut self,
        files: &mut BTreeMap<PathBuf, Id>,
        d: &Path,
        plan: &Plan,
        manifest: &Value,
        runtime: &Value,
        freeze: &Value,
        private: &Value,
    ) -> ScanResult<()> {
        let result = &private["result"];
        let stages = &result["stages"];
        exact(stages, &STAGES)?;
        let a = d.join("publication-artifacts");
        let seed_input = take_json(self, files, &d.join("publication-seed-input.json"))?;
        need(
            freeze["seed_input_sha256"]
                == hex::encode(self.digest(&d.join("publication-seed-input.json"))?),
            "CL4_SEED_INPUT",
        )?;
        let pre = take_json(self, files, &a.join("pre-state.json"))?;
        let prehash = hex::encode(self.digest(&a.join("pre-state.json"))?);
        need(
            pre["schema"] == "cec-publication-conflict-pre-state-v0"
                && pre["run_id"] == manifest["run_id"]
                && pre["manifest_sha256"] == plan.run_manifest_sha256,
            "CL4_PRESTATE",
        )?;
        let seed = &stages["seed"];
        let History::Signed { height, .. } = &plan.history else {
            return Err(Failure("CL4_SIGNED_HISTORY"));
        };
        for (action, phase, key) in [
            ("seed", None, "seed"),
            (
                "verify-survivors",
                Some("before-loss"),
                "verify_before_loss",
            ),
            ("verify-survivors", Some("after-loss"), "verify_after_loss"),
            ("verify-receipt", None, "receipt_verification"),
            ("inspect-takeover", None, "inspection"),
        ] {
            let name = phase.map_or_else(|| action.to_owned(), |p| format!("{action}-{p}"));
            let job = take_json(self, files, &a.join(format!("{name}-job.json")))?;
            let value = take_json(self, files, &a.join(format!("{name}-result.json")))?;
            let mut keys = vec![
                "schema",
                "run",
                "run_id",
                "manifest_sha256",
                "action",
                "artifact_directory",
                "output",
                "phase",
                "signed_height",
            ];
            keys.extend(if action == "seed" {
                vec!["sender", "recipient", "amount", "conflicting_amount"]
            } else {
                vec!["expected_pre_state_sha256"]
            });
            exact(&job, &keys)?;
            need(
                job["schema"] == "cec-publication-collector-loss-fixture-v1"
                    && job["action"] == action
                    && job["run"].as_str() == plan.run_directory.to_str()
                    && job["run_id"] == manifest["run_id"]
                    && job["manifest_sha256"] == plan.run_manifest_sha256
                    && job["artifact_directory"].as_str() == a.to_str()
                    && job["output"].as_str() == a.join(format!("{name}-result.json")).to_str()
                    && job["phase"] == serde_json::json!(phase)
                    && job["signed_height"]
                        == if action == "inspect-takeover" {
                            serde_json::json!(height)
                        } else {
                            Value::Null
                        }
                    && value == stages[key],
                "CL4_FIXTURE_JOB",
            )?;
            if action == "seed" {
                for k in ["sender", "recipient", "amount", "conflicting_amount"] {
                    need(job[k] == seed_input[k], "CL4_SEED_JOB")?;
                }
            } else {
                need(
                    job["expected_pre_state_sha256"] == prehash,
                    "CL4_PRESTATE_JOIN",
                )?;
            }
            fixture_result(
                &value,
                seed,
                action,
                phase,
                *height,
                manifest,
                &plan.run_manifest_sha256,
                &prehash,
            )?;
        }
        for (name, key, size) in [
            ("exact-payment.bin", "payment_sha256", "payment_bytes"),
            (
                "exact-conflicting-payment.bin",
                "conflicting_payment_sha256",
                "conflicting_payment_bytes",
            ),
            ("exact-rc.bin", "rc_sha256", "rc_bytes"),
        ] {
            let path = a.join(name);
            let raw = take(self, files, &path, 65536)?;
            need(
                seed[key] == hex::encode(self.digest(&path)?)
                    && pre[key] == seed[key]
                    && seed[size] == raw.len(),
                "CL4_EXACT_ARTIFACT",
            )?;
        }
        for key in ["verify_after_loss", "receipt_verification", "inspection"] {
            need(
                stages[key]["survivor_artifacts"]
                    == stages["verify_before_loss"]["survivor_artifacts"],
                "CL4_RETAINED_OWN_VOTES_UNCHANGED",
            )?;
        }
        let request = take(self, files, &a.join("collector-payment-request.json"), 1024)?;
        let q = strict_json(&request)?;
        exact(&q, &["address", "amount"])?;
        need(
            q["amount"] == 40
                && !field(&q, "address")?.is_empty()
                && field(&q, "address")?.len() <= 1024
                && seed["payment_request_sha256"]
                    == hex::encode(Sha256::digest(request.as_slice())),
            "CL4_PRIVATE_REQUEST",
        )?;
        let deadlines = &result["deadlines"];
        let start = integer(&deadlines["arm_ns"], 1, u64::MAX - 900_000_000_000)?;
        fixed_deadlines(deadlines, start)?;
        need(
            deadlines["gate_end_ns"].as_u64() < runtime["work_deadline_ns"].as_u64(),
            "CL4_ARM",
        )?;
        self.delivery(files, d, runtime, result)?;
        let mut last = start;
        let mut sequences = BTreeMap::new();
        for (phase, key, verify_key, until) in [
            (
                "before-loss",
                "survivors_before",
                "verify_before_loss",
                "survivors_ready_ns",
            ),
            (
                "after-loss",
                "survivors_after",
                "verify_after_loss",
                "after_verify_ns",
            ),
        ] {
            let folder = a.join(format!("collector-{phase}"));
            let observations = take_json(self, files, &folder.join("observations.json"))?;
            let obs = rows(&observations)?;
            need(
                !obs.is_empty() && obs.len() <= 111,
                "CL4_SURVIVOR_CALL_BOUND",
            )?;
            let threshold = if phase == "before-loss" {
                start
            } else {
                integer(&stages["victim_stop"]["observed_ns"], start, u64::MAX)?
            };
            let end = integer(&deadlines[until], threshold, u64::MAX)?;
            let mut found = BTreeSet::new();
            let mut query_trace = Vec::new();
            for row in obs {
                let value = self.artifact_call(
                    files,
                    d,
                    runtime,
                    seed,
                    row,
                    threshold,
                    end,
                    &mut sequences,
                )?;
                let role = field(row, "role")?;
                let kind = field(row, "kind")?;
                need(SURVIVORS.contains(&role), "CL4_SURVIVOR_ROLE")?;
                let started = integer(&row["started_ns"], threshold, end - 1)?;
                if kind == "receipt" {
                    need(
                        phase == "after-loss" && value.is_none() && found.len() == 9,
                        "CL4_POST_LOSS_RECEIPT_ABSENCE",
                    )?;
                } else {
                    query_trace.push((
                        role,
                        kind,
                        value.is_some(),
                        started,
                        integer(&row["observed_ns"], started, end - 1)?,
                    ));
                }
                if let Some(raw) = value {
                    need(
                        found.insert((role.to_owned(), kind.to_owned())),
                        "CL4_DUPLICATE_ARTIFACT",
                    )?;
                    let held = take(
                        self,
                        files,
                        &folder.join(format!("api-{role}-{kind}.bin")),
                        65536,
                    )?;
                    need(*held == raw, "CL4_RETAINED_ARTIFACT_BYTES")?;
                    let key = match kind {
                        "payment" => "payment_sha256",
                        "reservation_certificate" => "rc_sha256",
                        "publish_vote" => "publish_vote_sha256",
                        _ => return Err(Failure("CL4_ARTIFACT_KIND")),
                    };
                    let v = rows(&stages[verify_key]["survivor_artifacts"])?
                        .iter()
                        .find(|v| v["operator"] == role)
                        .ok_or(Failure("CL4_SURVIVOR_ORACLE"))?;
                    need(
                        v[key] == hex::encode(Sha256::digest(&raw)),
                        "CL4_SURVIVOR_ORACLE",
                    )?;
                }
            }
            survivor_rounds(&query_trace)?;
            need(
                found.len() == 9
                    && stages[key]["phase"] == phase
                    && stages[key]["status"] == "OBSERVED_NATIVE_VERIFICATION_REQUIRED"
                    && stages[key]["artifact_calls"] == obs.len(),
                "CL4_SURVIVOR_CENSUS",
            )?;
            let observed = integer(&stages[key]["observed_ns"], threshold, end - 1)?;
            need(
                obs.iter()
                    .all(|r| r["observed_ns"].as_u64().is_some_and(|n| n <= observed)),
                "CL4_SURVIVOR_TIME",
            )?;
            if phase == "before-loss" {
                last = observed;
            } else {
                let absent = obs
                    .iter()
                    .filter(|r| r["kind"] == "receipt")
                    .cloned()
                    .collect::<Vec<_>>();
                self.absence_files(files, &folder, &absent, &SURVIVORS, seed)?;
            }
        }
        let initial = rows(&stages["initial_receipt_absence"])?;
        for row in initial {
            need(
                self.artifact_call(
                    files,
                    d,
                    runtime,
                    seed,
                    row,
                    last,
                    integer(&deadlines["survivors_ready_ns"], last, u64::MAX)?,
                    &mut sequences,
                )?
                .is_none(),
                "CL4_INITIAL_NO_RECEIPT",
            )?;
        }
        self.absence_files(
            files,
            &a.join("collector-before-admission"),
            initial,
            &ROLES,
            seed,
        )?;
        last = initial
            .iter()
            .filter_map(|r| r["observed_ns"].as_u64())
            .max()
            .ok_or(Failure("CL4_ABSENCE"))?;
        self.wallet_command(
            files,
            d,
            plan,
            manifest,
            runtime,
            seed,
            &stages["admission"],
            "admit-v001",
            last,
            deadlines["admission_ns"]
                .as_u64()
                .ok_or(Failure("CL4_TIME"))?,
        )?;
        last = integer(&stages["admission"]["finished_ns"], last, u64::MAX)?;
        let after = rows(&stages["before_loss_absence"])?;
        for row in after {
            need(
                self.artifact_call(
                    files,
                    d,
                    runtime,
                    seed,
                    row,
                    last,
                    integer(&deadlines["before_verify_ns"], last, u64::MAX)?,
                    &mut sequences,
                )?
                .is_none(),
                "CL4_POST_ADMISSION_NO_RECEIPT",
            )?;
        }
        self.absence_files(files, &a.join("collector-before-loss"), after, &ROLES, seed)?;
        last = after
            .iter()
            .filter_map(|r| r["observed_ns"].as_u64())
            .max()
            .ok_or(Failure("CL4_ABSENCE"))?;
        lifecycle(stages, deadlines, last)?;
        let guard = take(
            self,
            files,
            &d.join("collector-v001-before-restart-guard.json"),
            65536,
        )?;
        let g = strict_json(&guard)?;
        exact(
            &g,
            &[
                "schema",
                "run_id",
                "manifest_sha256",
                "operator_id",
                "state",
                "engine_may_have_signed",
                "event",
            ],
        )?;
        need(
            g["schema"] == "cec-native-signing-guard-v0"
                && g["run_id"] == manifest["run_id"]
                && g["manifest_sha256"] == plan.run_manifest_sha256
                && g["operator_id"] == "v001"
                && g["engine_may_have_signed"] == false
                && g["event"] == "observed_stopped_state"
                && stages["victim_restart"]["guard_before_sha256"]
                    == hex::encode(Sha256::digest(guard.as_slice())),
            "CL4_RESTART_GUARD",
        )?;
        let old = self
            .native_identities
            .iter()
            .filter(|r| r["label"] == "v001-engine")
            .min_by_key(|r| r["start_ticks"].as_u64());
        // Ordinary native signing-state evidence is retained in processes.json, not S terminal JSON.
        let ordinary = self
            .held
            .iter()
            .find(|h| h.path == plan.run_directory.join("processes.json"))
            .ok_or(Failure("CL4_NATIVE_HISTORY"))?;
        let history = strict_json(&snapshot(&ordinary.path, JSON_MAX, true)?)?;
        let victim = rows(&history["processes"])?
            .iter()
            .find(|r| r["operator"] == "v001" && r["kind"] == "engine")
            .ok_or(Failure("CL4_NATIVE_HISTORY"))?;
        need(
            old.is_some_and(|r| r["pid"] == victim["pid"])
                && g["state"] == victim["native_signing_state_after_stop"],
            "CL4_RESTART_GUARD_STATE",
        )?;
        let released = integer(
            &result["release"]["adapter"]["actual_release_ns"],
            start,
            u64::MAX,
        )?;
        self.wallet_command(
            files,
            d,
            plan,
            manifest,
            runtime,
            seed,
            &stages["replacement"],
            "replace-v002",
            released,
            integer(&deadlines["replacement_ns"], released, u64::MAX)?,
        )?;
        let replacement = integer(&stages["replacement"]["finished_ns"], released, u64::MAX)?;
        let polls = take_json(self, files, &a.join("collector-receipt-polls.json"))?;
        let receipt = take_json(self, files, &a.join("collector-receipt-observation.json"))?;
        need(
            receipt == stages["receipt_observation"] && receipt["polls"] == polls,
            "CL4_RECEIPT_OBSERVATION",
        )?;
        let polls = rows(&polls)?;
        need(
            !polls.is_empty() && polls.len() <= 30,
            "CL4_RECEIPT_POLL_BOUND",
        )?;
        let mut previous = None;
        for (n, row) in polls.iter().enumerate() {
            need(
                row["role"] == "v002" && row["kind"] == "receipt",
                "CL4_RECEIPT_QUERY",
            )?;
            let start_call = integer(&row["started_ns"], replacement, u64::MAX)?;
            let observed_call = integer(&row["observed_ns"], start_call, u64::MAX)?;
            query_chronology(previous, start_call, observed_call)?;
            previous = Some(observed_call);
            let body = self.artifact_call(
                files,
                d,
                runtime,
                seed,
                row,
                replacement,
                integer(&deadlines["receipt_ns"], replacement, u64::MAX)?,
                &mut sequences,
            )?;
            if n + 1 == polls.len() {
                let body = body.ok_or(Failure("CL4_RECEIPT_REQUIRED"))?;
                let raw = take(self, files, &a.join("collector-receipt.bin"), 65536)?;
                need(
                    *raw == body
                        && receipt["sha256"] == hex::encode(Sha256::digest(&body))
                        && receipt["bytes"] == body.len()
                        && stages["receipt_verification"]["receipt_sha256"] == receipt["sha256"]
                        && stages["receipt_verification"]["receipt_bytes"] == receipt["bytes"],
                    "CL4_RECEIPT_NATIVE_JOIN",
                )?;
            } else {
                need(body.is_none(), "CL4_RECEIPT_FIRST_SUCCESS")?;
            }
        }
        let receipt_at = integer(
            &receipt["observed_ns"],
            integer(
                &polls.last().ok_or(Failure("CL4_RECEIPT"))?["observed_ns"],
                replacement,
                u64::MAX,
            )?,
            integer(&deadlines["receipt_ns"], replacement, u64::MAX)? - 1,
        )?;
        self.wallet_command(
            files,
            d,
            plan,
            manifest,
            runtime,
            seed,
            &stages["recipient_first"],
            "receive-final",
            receipt_at,
            integer(&deadlines["receive_final_ns"], receipt_at, u64::MAX)?,
        )?;
        need(
            stages["recipient_first"]["finished_ns"].as_u64()
                <= stages["victim_restart"]["observed_ns"].as_u64(),
            "CL4_RECEIVE_RESTART_ORDER",
        )?;
        let cp = take_json(self, files, &a.join("collector-checkpoint-readiness.json"))?;
        need(cp == stages["checkpoint_ready"], "CL4_CHECKPOINT_CANDIDATE")?;
        exact(&cp, &ROLES)?;
        let cp_rows = take_json(self, files, &a.join("collector-checkpoint-polls.json"))?;
        need(
            !rows(&cp_rows)?.is_empty() && rows(&cp_rows)?.len() <= 160,
            "CL4_CHECKPOINT_POLL_BOUND",
        )?;
        let poll_rows = rows(&cp_rows)?;
        need(poll_rows.len() % 4 == 0, "CL4_CHECKPOINT_ROUND_CENSUS")?;
        let mut last_round = None;
        let mut previous_time = integer(&stages["victim_restart"]["observed_ns"], 1, u64::MAX)?;
        for chunk in poll_rows.as_chunks::<4>().0 {
            let round = integer(&chunk[0]["round"], 0, 39)?;
            need(
                last_round.is_none_or(|r| round > r),
                "CL4_CHECKPOINT_ROUND_ORDER",
            )?;
            last_round = Some(round);
            for (role, row) in ROLES.iter().zip(chunk) {
                exact(row, &["round", "role", "observed_ns", "status"])?;
                need(
                    row["round"] == round
                        && row["role"] == *role
                        && ["CANDIDATE", "NOT_READY", "TRANSIENT_API_FAILURE"]
                            .contains(&field(row, "status")?),
                    "CL4_CHECKPOINT_POLL_FIELDS",
                )?;
                previous_time = integer(
                    &row["observed_ns"],
                    previous_time,
                    integer(&deadlines["checkpoint_ready_ns"], 1, u64::MAX)? - 1,
                )?;
            }
        }
        for row in &poll_rows[poll_rows.len() - 4..] {
            let role = field(row, "role")?;
            need(
                row["status"] == "CANDIDATE"
                    && cp[role]["observed_ns"].as_u64() >= row["observed_ns"].as_u64(),
                "CL4_CHECKPOINT_FRESH_ROUND",
            )?;
        }
        let mut candidate_end = 0;
        for role in ROLES {
            let t = integer(
                &cp[role]["observed_ns"],
                integer(&stages["victim_restart"]["observed_ns"], 1, u64::MAX)?,
                integer(&deadlines["checkpoint_ready_ns"], 1, u64::MAX)? - 1,
            )?;
            candidate_end = candidate_end.max(t);
            need(
                cp[role]["candidate_replay"]["tree_size"] == 4
                    && cp[role]["candidate_replay"]["root_hex"]
                        == cp["v000"]["candidate_replay"]["root_hex"],
                "CL4_CANDIDATE_CONTEXT",
            )?;
        }
        self.wallet_command(
            files,
            d,
            plan,
            manifest,
            runtime,
            seed,
            &stages["recipient_checkpointed"],
            "receive-checkpointed",
            candidate_end,
            integer(
                &deadlines["receive_checkpointed_ns"],
                candidate_end,
                u64::MAX,
            )?,
        )?;
        signed_join(stages, result, *height)?;
        let count = integer(&result["transport_requests"]["artifact_calls"], 1, 240)?;
        need(
            sequences.keys().copied().eq(0..count)
                && sequences
                    .values()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .all(|pair| pair[0].1 <= pair[1].0)
                && result["transport_requests"]["case_artifact_calls"] == count
                && result["case_artifact_totals"]["calls"] == count,
            "CL4_ARTIFACT_CENSUS",
        )?;
        let mut actual = BTreeSet::new();
        for entry in check(fs::read_dir(d), "CL4_ARTIFACT_DIRECTORY")? {
            let path = check(entry, "CL4_ARTIFACT_DIRECTORY")?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(Failure("CL4_ARTIFACT_PATH"))?;
            if name.starts_with("artifact-request-") || name.starts_with("artifact-response-") {
                actual.insert(path);
            }
        }
        let expected = (0..count)
            .flat_map(|i| {
                [
                    d.join(format!("artifact-request-{i:04}.json")),
                    d.join(format!("artifact-response-{i:04}.raw")),
                ]
            })
            .collect();
        need(actual == expected, "CL4_ARTIFACT_CENSUS")?;
        let byte_total: usize = self
            .held
            .iter()
            .filter(|v| {
                v.path.parent() == Some(d)
                    && v.path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("artifact-response-") && n.ends_with(".raw"))
            })
            .map(|v| {
                fs::metadata(&v.path)
                    .map(|m| m.len() as usize)
                    .map_err(|_| Failure("CL4_ARTIFACT_BYTES"))
            })
            .collect::<ScanResult<Vec<_>>>()?
            .into_iter()
            .sum();
        need(
            byte_total <= 240 * 65537
                && result["transport_requests"]["artifact_bytes"] == byte_total
                && result["transport_requests"]["case_artifact_bytes"] == byte_total
                && result["case_artifact_totals"]["bytes"] == byte_total,
            "CL4_ARTIFACT_BYTES",
        )?;
        integer(&result["transport_requests"]["control_calls"], 1, 17028)?;
        integer(
            &result["transport_requests"]["control_bytes"],
            1,
            2 * 1024 * 1024 * 1024,
        )?;
        need(
            stages["normal_stop"]["observed_ns"].as_u64()
                >= stages["recipient_checkpointed"]["finished_ns"].as_u64(),
            "CL4_CHECKPOINT_STOP_ORDER",
        )?;
        Ok(())
    }
    fn absence_files(
        &mut self,
        files: &mut BTreeMap<PathBuf, Id>,
        folder: &Path,
        observations: &[Value],
        roles: &[&str],
        seed: &Value,
    ) -> ScanResult<()> {
        need(observations.len() == roles.len(), "CL4_ABSENCE_CENSUS")?;
        for (role, row) in roles.iter().zip(observations) {
            need(
                row["role"] == *role && row["kind"] == "receipt",
                "CL4_ABSENCE_ROLE",
            )?;
            let req = take_json(
                self,
                files,
                &folder.join(format!("request-{role}-receipt.json")),
            )?;
            let body = take(
                self,
                files,
                &folder.join(format!("response-{role}-receipt.raw")),
                1024,
            )?;
            need(
                req == serde_json::json!({"operation":"get_artifact","tx_id_hex":seed["tx_id_hex"],"kind":"receipt"})
                    && strict_json(&body)?
                        == serde_json::json!({"ok":false,"code":"NOT_FOUND","data":null})
                    && row["body_sha256"] == hex::encode(Sha256::digest(body.as_slice())),
                "CL4_ABSENCE_BYTES",
            )?;
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    fn artifact_call(
        &mut self,
        files: &mut BTreeMap<PathBuf, Id>,
        d: &Path,
        runtime: &Value,
        seed: &Value,
        row: &Value,
        min: u64,
        max: u64,
        seen: &mut BTreeMap<u64, (u64, u64)>,
    ) -> ScanResult<Option<Vec<u8>>> {
        exact(
            row,
            &[
                "role",
                "kind",
                "started_ns",
                "observed_ns",
                "deadline_ns",
                "transport_sequence",
                "body_sha256",
            ],
        )?;
        let begin = integer(&row["started_ns"], min, max - 1)?;
        let end = integer(&row["observed_ns"], begin, max - 1)?;
        need(row["deadline_ns"] == max, "CL4_ARTIFACT_DEADLINE")?;
        let i = integer(&row["transport_sequence"], 0, 239)?;
        need(seen.insert(i, (begin, end)).is_none(), "CL4_ARTIFACT_ONCE")?;
        let req = take_json(
            self,
            files,
            &d.join(format!("artifact-request-{i:04}.json")),
        )?;
        let raw = take(
            self,
            files,
            &d.join(format!("artifact-response-{i:04}.raw")),
            65537,
        )?;
        exact(
            &req,
            &[
                "schema",
                "sequence",
                "runtime_plan_sha256",
                "tx_id_hex",
                "role",
                "query",
                "deadline_ns",
                "parent",
                "namespace",
                "clock",
                "holder",
                "max_bytes",
            ],
        )?;
        for key in ["parent", "holder"] {
            exact(&req[key], &["pid", "start_ticks"])?;
            integer(&req[key]["pid"], 2, i32::MAX as u64)?;
            integer(&req[key]["start_ticks"], 1, u64::MAX)?;
        }
        need(
            req["schema"] == "cec-publication-artifact-request-v1"
                && req["sequence"] == i
                && req["runtime_plan_sha256"]
                    == hex::encode(self.digest(&d.join("runtime-plan.json"))?)
                && req["tx_id_hex"] == seed["tx_id_hex"]
                && req["role"] == row["role"]
                && req["query"]
                    == serde_json::json!({"operation":"get_artifact","tx_id_hex":seed["tx_id_hex"],"kind":row["kind"]})
                && req["clock"] == runtime["clock"]
                && req["max_bytes"] == 65537
                && row["body_sha256"] == hex::encode(Sha256::digest(raw.as_slice())),
            "CL4_TRANSPORT_JOIN",
        )?;
        // Inner request begins after the outer observation clock; no false start+1s equality.
        integer(&req["deadline_ns"], begin + 1, max)?;
        need(
            end < integer(&req["deadline_ns"], 1, u64::MAX)?,
            "CL4_TRANSPORT_LATE",
        )?;
        need(
            self.retained
                .values()
                .any(|(_, l)| l == &format!("artifact-{i:04}")),
            "CL4_TRANSPORT_RETAINED_CHILD",
        )?;
        artifact_body(&raw, field(seed, "tx_id_hex")?, field(row, "kind")?)
    }
    #[allow(clippy::too_many_arguments)]
    fn wallet_command(
        &mut self,
        files: &mut BTreeMap<PathBuf, Id>,
        d: &Path,
        plan: &Plan,
        manifest: &Value,
        runtime: &Value,
        seed: &Value,
        value: &Value,
        step: &str,
        min: u64,
        max: u64,
    ) -> ScanResult<()> {
        let folder = d.join("collector-wallet");
        let row = take_json(self, files, &folder.join(format!("{step}-result.json")))?;
        exact(
            &row,
            &[
                "schema",
                "step",
                "run_id",
                "manifest_sha256",
                "runtime_plan_sha256",
                "tx_id_hex",
                "payment_sha256",
                "argv",
                "config_sha256",
                "wallet_binary_sha256",
                "started_ns",
                "finished_ns",
                "deadline_ns",
                "child",
                "result",
                "original_sender_history_unchanged",
                "scope",
            ],
        )?;
        need(
            row == *value
                && row["schema"] == "cec-collector-loss-wallet-command-v1"
                && row["step"] == step
                && row["run_id"] == manifest["run_id"]
                && row["manifest_sha256"] == plan.run_manifest_sha256
                && row["runtime_plan_sha256"]
                    == hex::encode(self.digest(&d.join("runtime-plan.json"))?)
                && row["tx_id_hex"] == seed["tx_id_hex"]
                && row["payment_sha256"] == seed["payment_sha256"],
            "CL4_WALLET_JOIN",
        )?;
        let started = integer(&row["started_ns"], min, max - 1)?;
        let deadline = integer(&row["deadline_ns"], started + 1, max)?;
        integer(&row["finished_ns"], started, deadline - 1)?;
        need(deadline - started <= 120_000_000_000, "CL4_WALLET_BOUND")?;
        let config_path = folder.join(format!("{step}-config.json"));
        let config = take_json(self, files, &config_path)?;
        need(
            row["config_sha256"] == hex::encode(self.digest(&config_path)?),
            "CL4_WALLET_CONFIG",
        )?;
        let retry = step == "admit-v001" || step == "replace-v002";
        let wallet = if retry { "alice" } else { "recipient" };
        let role = if step == "admit-v001" { "v001" } else { "v002" };
        let endpoint = rows(&runtime["routes"]["roster"])?
            .iter()
            .find(|r| r["operator_id"] == role)
            .ok_or(Failure("CL4_WALLET_ENDPOINT"))?;
        need(
            config["schema"] == "cec-wallet-cli-v1"
                && config["wallet_dir"].as_str()
                    == plan.run_directory.join("wallets").join(wallet).to_str()
                && config["keyring_dir"].as_str()
                    == plan.run_directory.join("keyrings").join(wallet).to_str()
                && config["api_address"] == endpoint["api"],
            "CL4_WALLET_SCOPE",
        )?;
        let original_path = plan
            .run_directory
            .join("wallet-configs")
            .join(format!("{wallet}.json"));
        private_within(&plan.run_directory, &original_path, false)?;
        let mut original = self.json(
            &original_path,
            true,
            Some(id(field(
                &manifest["immutable_files_sha256"],
                &format!("wallet-configs/{wallet}.json"),
            )?)?),
        )?;
        original["api_address"] = endpoint["api"].clone();
        need(
            config == original
                && config["proof_threads"] == 1
                && config["expected_config_hash"] == manifest["config_hash_hex"],
            "CL4_WALLET_INITIALIZER_JOIN",
        )?;
        need(
            row["wallet_binary_sha256"] == runtime["input"]["binary_sha256"]["wallet"]
                && row["wallet_binary_sha256"] == manifest["binaries"]["wallet"]["sha256"],
            "CL4_WALLET_BINARY",
        )?;
        let argv = rows(&row["argv"])?;
        need(
            argv.first().and_then(Value::as_str)
                == plan
                    .run_directory
                    .join(field(&manifest["binaries"]["wallet"], "file")?)
                    .to_str(),
            "CL4_WALLET_EXECUTABLE",
        )?;
        need(
            argv.len() == if retry { 6 } else { 8 }
                && argv[1] == if retry { "retry" } else { "receive" }
                && argv[2] == "--config"
                && argv[3].as_str() == config_path.to_str()
                && argv[4] == "--tx-id"
                && argv[5] == seed["tx_id_hex"],
            "CL4_WALLET_ARGV",
        )?;
        if !retry {
            need(
                argv[6] == "--request"
                    && argv[7].as_str()
                        == d.join("publication-artifacts/collector-payment-request.json")
                            .to_str(),
                "CL4_WALLET_REQUEST",
            )?;
        }
        let pid = integer(&row["child"]["pid"], 2, i32::MAX as u64)?;
        let (ticks, label) = self.retained.get(&pid).ok_or(Failure("CL4_WALLET_CHILD"))?;
        need(
            row["child"]["start_ticks"] == *ticks
                && label == &format!("collector-wallet-{step}")
                && row["child"]["exit_code"] == 0
                && row["child"]["reaped"] == true
                && row["child"]["identity_absent"] == true,
            "CL4_WALLET_CHILD",
        )?;
        wallet_outcome(&row["result"], step, field(seed, "tx_id_hex")?)?;
        need(
            row["original_sender_history_unchanged"]
                == if retry {
                    Value::Bool(true)
                } else {
                    Value::Null
                },
            "CL4_WALLET_UNCHANGED",
        )?;
        Ok(())
    }
    fn export_allowlist(
        &mut self,
        plan: &Plan,
        manifest: &Value,
        processes: &Value,
        public_ref: &Reference,
    ) -> ScanResult<()> {
        let report_path = plan.export_directory.join("report.json");
        let report = self.json(&report_path, false, Some(id(&plan.export_report_sha256)?))?;
        need(
            report["status"] == "PASS"
                && report["private_key_scan"] == "PASS"
                && report["run_id"] == manifest["run_id"]
                && report["output"].as_str() == plan.export_directory.to_str(),
            "CL4_EXPORT_CONTEXT",
        )?;
        let entries = report["files_sha256"]
            .as_object()
            .ok_or(Failure("CL4_EXPORT_FIELDS"))?;
        let mut permitted = BTreeSet::new();
        for name in rows(&manifest["public_files"])? {
            let n = name.as_str().ok_or(Failure("CL4_EXPORT_NAME"))?;
            let expected = id(field(&manifest["immutable_files_sha256"], n)?)?;
            permitted.insert(n.to_owned());
            need(
                entries.get(n).and_then(Value::as_str) == Some(hex::encode(expected).as_str()),
                "CL4_EXPORT_IMMUTABLE",
            )?;
        }
        for name in ["manifest-public.json", "status.json", "processes.json"] {
            permitted.insert(name.to_owned());
        }
        for role in ROLES {
            permitted.insert(format!("metrics/{role}.json"));
            permitted.insert(format!("verified-history/{role}-observer.log"));
        }
        permitted.insert("verified-history/result.json".into());
        for row in rows(&processes["processes"])? {
            let path = Path::new(field(row, "log")?);
            need(path.parent() == Some(Path::new("logs")), "CL4_LOG_PATH")?;
            permitted.insert(path.to_string_lossy().into_owned());
        }
        let History::Signed { directory, height } = &plan.history else {
            return Err(Failure("CL4_SIGNED_HISTORY"));
        };
        need(
            directory == &plan.export_directory.join("verified-history/v000"),
            "CL4_EXPORTED_PREFIX_PATH",
        )?;
        for role in ROLES {
            for n in 1..=*height {
                for kind in ["block", "commit"] {
                    permitted.insert(format!("verified-history/{role}/{kind}-{n}.json"));
                }
            }
        }
        permitted.insert("collector/result.json".into());
        let d = plan
            .run_directory
            .join("evidence/ironwood-publication-namespace-01");
        for name in public_case_paths() {
            let rel = format!("collector/runtime/{name}");
            if entries.contains_key(&rel) {
                let held = self.digest(&d.join(&name))?;
                need(
                    entries[&rel].as_str() == Some(hex::encode(held).as_str()),
                    "CL4_PUBLIC_CASE_BYTES",
                )?;
                permitted.insert(rel);
            }
        }
        need(
            entries.keys().cloned().collect::<BTreeSet<_>>() == permitted,
            "CL4_EXPORT_POSITIVE_ALLOWLIST",
        )?;
        need(
            entries["collector/result.json"] == public_ref.sha256,
            "CL4_PUBLIC_RECEIPT_EXPORT",
        )?;
        // Exactly two ordinary public-wrapping-key directories are declared by the plan;
        // decrypted coverage then adds the sole held fork. No private case directory copy.
        for (name, digest) in entries {
            let path = plan.export_directory.join(name);
            within(&plan.export_directory, &path)?;
            let raw = self.hold(
                &path,
                MAX_FILE,
                false,
                Some(id(digest.as_str().ok_or(Failure("CL4_EXPORT_HASH"))?)?),
            )?;
            if name == "processes.json" {
                need(
                    strict_json(&raw)? == processes["processes"],
                    "CL4_EXPORTED_PROCESSES",
                )?;
            }
            if name.starts_with("logs/") {
                let source = plan.run_directory.join(name);
                private_within(&plan.run_directory, &source, false)?;
                need(
                    *self.hold(&source, MAX_FILE, true, None)? == *raw,
                    "CL4_EXPORTED_LOG_BYTES",
                )?;
            }
        }
        Ok(())
    }
    fn delivery(
        &mut self,
        files: &mut BTreeMap<PathBuf, Id>,
        d: &Path,
        runtime: &Value,
        result: &Value,
    ) -> ScanResult<()> {
        let arm = take_json(self, files, &d.join("collector-loss-arm.json"))?;
        let ready = take_json(self, files, &d.join("publication-native-readiness.json"))?;
        need(
            arm["schema"] == "cec-collector-loss-arm-v1"
                && arm["clock"] == runtime["clock"]
                && arm["deadlines"] == result["deadlines"],
            "CL4_ARM",
        )?;
        let ns = integer(&arm["deadlines"]["arm_ns"], 1, u64::MAX - 900_000_000_000)?;
        fixed_deadlines(&arm["deadlines"], ns)?;
        for role in ROLES {
            integer(&ready[role]["observed_ns"], ns, ns + 45_000_000_000 - 1)?;
            let h = &ready[role]["health"];
            need(
                h["ready"] == true
                    && h["signing_halted"] == false
                    && h["reserve_count"] == 1
                    && h["config_hash_hex"] == runtime["input"]["config_hash_hex"]
                    && h["profile_id_hex"]
                        == runtime["input"]["profile_identity"]["profile_id_hex"],
                "CL4_READY_HEALTH",
            )?;
            integer(&h["height"], 2, 4096)?;
        }
        let gate_ready = integer(&result["gate_ready_observed_ns"], ns, ns + 5_000_000_000)?;
        integer(&result["node_start_ns"], gate_ready, ns + 45_000_000_000)?;
        let live = take_json(
            self,
            files,
            &d.join("collector-loss-delivery-v001-release.json"),
        )?;
        let evidence = take_json(
            self,
            files,
            &d.join("collector-loss-delivery-release-evidence.json"),
        )?;
        need(
            evidence["schema"] == "cec-collector-loss-delivery-release-evidence-v1"
                && evidence["gate_event"] == live
                && evidence["runtime_plan_sha256"]
                    == hex::encode(self.digest(&d.join("runtime-plan.json"))?),
            "CL4_RELEASE_EVIDENCE",
        )?;
        need(
            live["clock"] == runtime["clock"]
                && live["scheduled_release_ns"] == ns + 210_000_000_000
                && live["release_count"] == 1
                && evidence["route_plan_sha256"] == hash(&runtime["routes"])?
                && evidence["context"] == runtime["routes"]["context"]
                && result["release"]["adapter"]["input_sha256"] == evidence["input_sha256"]
                && result["release"]["adapter"]["evidence_sha256"]
                    == hex::encode(
                        self.digest(&d.join("collector-loss-delivery-release-evidence.json"))?,
                    ),
            "CL4_RELEASE_JOIN",
        )?;
        let released = integer(
            &live["actual_release_ns"],
            ns + 210_000_000_000,
            ns + 215_000_000_000,
        )?;
        need(
            result["release"]["adapter"]["actual_release_ns"] == released
                && rows(&live["events"])?.len() == 2
                && live["events"][0]["event"] == "ARMED"
                && live["events"][1]
                    == serde_json::json!({"event":"RELEASED","observed_ns":released}),
            "CL4_ACTUAL_RELEASE",
        )?;
        let internal = integer(&live["events"][0]["observed_ns"], ns, gate_ready)?;
        need(
            result["release"]["actual_gate_interval_ns"] == released - internal,
            "CL4_ACTUAL_GATE_INTERVAL",
        )?;
        let routes = rows(&runtime["routes"]["routes"])?;
        let selected: Vec<usize> = routes
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r["namespace"] == "v001"
                    && (r["direction"] == "egress" || r["direction"] == "ingress")
                    && r["service"] == "cec_peer"
            })
            .map(|(i, _)| i)
            .collect();
        need(
            selected.len() == 4
                && selected
                    .iter()
                    .filter(|i| routes[**i]["direction"] == "ingress")
                    .count()
                    == 1
                && selected
                    .iter()
                    .filter(|i| routes[**i]["direction"] == "egress")
                    .count()
                    == 3
                && live["route_indices"] == serde_json::json!(selected),
            "CL4_FOUR_ROUTES",
        )?;
        need(
            result["release"]["adapter"]["context"] == runtime["routes"]["context"]
                && result["release"]["adapter"]["scheduled_release_ns"] == ns + 210_000_000_000
                && result["release"]["post_readiness_rejections"]["route_indices"]
                    == serde_json::json!(selected)
                && result["release"]["post_readiness_rejections"]["node_ready_ns"]
                    == ready["v001"]["observed_ns"],
            "CL4_POST_READY_RESULT_JOIN",
        )?;
        let frozen = pins()?;
        let source_names = [
            "ironwood-native-namespace-smoke.py",
            "cec-net-delivery-gate.py",
            "cec-net-forwarder.py",
            "cec-net-routing.py",
            "cec-publication-delivery-adapter.py",
        ];
        let sources: BTreeMap<_, _> = source_names
            .iter()
            .map(|n| (*n, frozen[format!("scripts/{n}").as_str()]))
            .collect();
        let declaration = serde_json::json!({"schema":"cec-collector-loss-delivery-input-v1","sources":sources,
            "runtime_plan_sha256":hex::encode(self.digest(&d.join("runtime-plan.json"))?),"route_plan_sha256":hash(&runtime["routes"])?,
            "context":runtime["routes"]["context"],"route_indices":selected,"clock":runtime["clock"],"start_ns":ns,
            "ready_ns":ns+5_000_000_000u64,"release_ns":ns+210_000_000_000u64,"end_ns":ns+820_000_000_000u64,"max_connections":256});
        need(
            evidence["input_sha256"] == hash(&declaration)?
                && evidence["sources"] == declaration["sources"],
            "CL4_ADAPTER_DECLARATION",
        )?;
        for index in &selected {
            need(
                rows(&live["blocked_connections"])?.iter().any(|c| {
                    c["route_index"] == *index
                        && c["phase"] == "BLOCKED"
                        && c["paired"] == false
                        && c["closed"] == true
                        && c["disposition"] == "GATE_BLOCKED_WITHOUT_PAYLOAD_READ"
                        && c["accepted_ns"].as_u64().is_some_and(|n| {
                            n >= ready["v001"]["observed_ns"].as_u64().unwrap_or(u64::MAX)
                                && n < ns + 210_000_000_000
                        })
                }),
                "CL4_POST_READY_BLOCK",
            )?;
        }
        for role in ["v000", "v001", "v002", "v003", "client"] {
            let input = take_json(
                self,
                files,
                &d.join(format!("collector-loss-delivery-{role}-input.json")),
            )?;
            let base = if role == "v001" {
                &input["forwarder"]
            } else {
                &input
            };
            let row = take_json(
                self,
                files,
                &d.join(format!("collector-loss-delivery-{role}-ready.json")),
            )?;
            let final_row = take_json(
                self,
                files,
                &d.join(format!("collector-loss-delivery-{role}-result.json")),
            )?;
            need(
                base["participant"] == role
                    && base["plan"] == runtime["routes"]
                    && row["participant"] == role
                    && final_row["participant"] == role
                    && final_row["status"] == "STOPPED"
                    && final_row["error"].is_null()
                    && final_row["all_owned_sockets_closed"] == true
                    && final_row["input_sha256"]
                        == hex::encode(self.digest(
                            &d.join(format!("collector-loss-delivery-{role}-input.json")),
                        )?),
                "CL4_DELIVERY_ROLE",
            )?;
            let pid = integer(&row["pid"], 2, i32::MAX as u64)?;
            let (ticks, label) = self
                .retained
                .get(&pid)
                .ok_or(Failure("CL4_DELIVERY_RETAINED_IDENTITY"))?;
            need(
                label == &format!("collector-loss-delivery-{role}")
                    && row["input_sha256"] == final_row["input_sha256"]
                    && row["namespace"] == base["namespace"]
                    && final_row["namespace"] == base["namespace"],
                "CL4_DELIVERY_RETAINED_IDENTITY",
            )?;
            if role == "v001" {
                need(
                    live["process"]["pid"] == pid
                        && live["process"]["start_ticks"] == *ticks
                        && live["process"]["boot_id"] == runtime["clock"]["boot_id"]
                        && live["input_sha256"] == final_row["input_sha256"]
                        && live["gate_declaration_sha256"] == hash(&input["gate"])?
                        && live["namespace"] == base["namespace"]
                        && live["context"] == runtime["routes"]["context"],
                    "CL4_GATE_PROCESS_JOIN",
                )?;
            }
            zero_swap(&final_row["swap_before"])?;
            zero_swap(&final_row["swap_after"])?;
            if role == "v001" {
                let g = &final_row["gate"];
                need(
                    g["events"] == live["events"]
                        && g["actual_release_ns"] == released
                        && Value::Array(
                            rows(&g["connections"])?
                                .iter()
                                .filter(|c| {
                                    c["phase"] == "BLOCKED"
                                        && selected.iter().any(|i| c["route_index"] == *i)
                                })
                                .cloned()
                                .collect(),
                        ) == live["blocked_connections"],
                    "CL4_LIVE_FINAL_CONSISTENCY",
                )?;
            }
        }
        let delivery = take_json(self, files, &d.join("collector-loss-delivery-census.json"))?;
        need(
            !rows(&delivery)?.is_empty() && rows(&delivery)?.len() <= 1536,
            "CL4_DELIVERY_CENSUS",
        )?;
        need(
            result["stages"]["victim_stop"]["observed_ns"]
                .as_u64()
                .is_some_and(|n| n < ns + 160_000_000_000 && n < released),
            "CL4_STOP_BEFORE_RELEASE",
        )?;
        Ok(())
    }
}

fn take(
    auth: &mut Authorization,
    files: &mut BTreeMap<PathBuf, Id>,
    path: &Path,
    max: usize,
) -> ScanResult<Zeroizing<Vec<u8>>> {
    let expected = files.remove(path).ok_or(Failure("CL4_INDEX_MISSING"))?;
    auth.hold(path, max, true, Some(expected))
}
fn take_json(
    auth: &mut Authorization,
    files: &mut BTreeMap<PathBuf, Id>,
    path: &Path,
) -> ScanResult<Value> {
    strict_json(&take(auth, files, path, JSON_MAX)?)
}
fn zero_swap(v: &Value) -> ScanResult<()> {
    need(
        v == &serde_json::json!({"max_bytes":0,"current_bytes":0,"peak_bytes":0,"events":{"high":0,"max":0,"fail":0}}),
        "CL4_ZERO_SWAP",
    )
}
fn pins() -> ScanResult<BTreeMap<&'static str, &'static str>> {
    Ok([
        (
            "scripts/ironwood-publication-namespace.py",
            "489a77b332ced6f3671708700eed287ce701bb227504aa9ead3d7bd6e204b022",
        ),
        (
            "scripts/ironwood-native-namespace-smoke.py",
            "961a8cd1c961b029cde757cafa4f969c2e04b331f1ffdde28de210bb9e27a61d",
        ),
        (
            "scripts/cec-net-delivery-gate.py",
            "99b2904bbb580c45508df1cb6908e570895c75a2a83374c96ae9f02be7326cda",
        ),
        (
            "scripts/cec-publication-delivery-adapter.py",
            "06aec5752cd102c326eaf06d5962b35f4f78ea55ec936a7f9aadc931ea73f2f1",
        ),
        (
            "scripts/cec-publication-recovery-observer.py",
            "39dda1073019d5d070229f2b0d634403b117ad327ba3b3bdf7b31383b1d75653",
        ),
        (
            "scripts/cec-publication-artifact-transport.py",
            "a865e426631e79ed1f4fff9f61fcaafc866e73ed00037751bacff7b0e42fbbf7",
        ),
        (
            "scripts/cec-lab",
            "e85598e6d068c0de0758925863594b0c381badb94f25a8a1186e3eb127c0dd04",
        ),
        (
            "scripts/cec-net-topology.py",
            "1b4cf72e020f7201b8d086f065336539df1fb3ea1c938f4d69af2022f07b92fb",
        ),
        (
            "scripts/cec-net-routing.py",
            "4c430aed5a380acdcdc482ae1a8064b437bafe5eff816813bf9fc40a549418d1",
        ),
        (
            "scripts/cec-net-exec.py",
            "8d6c92bbb549c59b3739045389a19418f52b3b03f3d4bd1c320b96d347f4a567",
        ),
        (
            "scripts/cec-net-forwarder.py",
            "71260d5f5645c6fe4533926f85246f960e09defaad222813352ee81d597ebc9e",
        ),
        (
            "crates/cec-lab/tests/publication_availability.py",
            "10bb587e5924850ff0be8c474386c502f797772779828e089fbb8f81edf725cb",
        ),
        (
            "crates/cec-lab/tests/ironwood_publication_conflict.py",
            "83fbd358cdf3e3c71a0b09f46f0429b2061f0edb5769601dab5fbcba24788559",
        ),
        (
            "crates/cec-lab/examples/ironwood_publication_conflict_fixture.rs",
            "d455e5a20ec8fe21ca185473eba7707d4e7f1923c01deef8fa2b8377ff23a22d",
        ),
        (
            "scripts/cec-collector-loss-lifecycle.py",
            "9c2d561d9fb0e43ab79b4886af953c4d9e19205b676fee56a7332bed8d47c3e7",
        ),
        (
            "scripts/cec-collector-loss-restart.py",
            "f8ea0c274ae0670d6d6a302601abdc704a2bee26da48e2d97c7bc25ad988ffcb",
        ),
        (
            "scripts/cec-collector-loss-session.py",
            "7f817bb9df02936cb90ef3e37b26ac78b82f95a51b5664e7dff80a45b149fa98",
        ),
        (
            "scripts/cec-publication-collector-client.py",
            "effffbcdb4666e3e3adf87d4652ed9c04f3a55a6557a9ccb4799a8f17a2a9e4c",
        ),
    ]
    .into_iter()
    .collect())
}

// New receipts reject duplicate keys at every nesting level. This does not alter
// the legacy v1/v2 parsers or their semantics.
fn strict_json(raw: &[u8]) -> ScanResult<Value> {
    struct Strict(Value);
    impl<'de> Deserialize<'de> for Strict {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Strict;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("bounded unique-key JSON")
                }
                fn visit_bool<E: serde::de::Error>(
                    self,
                    v: bool,
                ) -> std::result::Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Strict, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| Strict(Value::Number(n)))
                        .ok_or_else(|| E::custom("CL4_NONFINITE"))
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_string<E: serde::de::Error>(
                    self,
                    v: String,
                ) -> std::result::Result<Strict, E> {
                    Ok(Strict(v.into()))
                }
                fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Strict, A::Error> {
                    let mut v = Vec::new();
                    while let Some(Strict(x)) = a.next_element()? {
                        v.push(x);
                    }
                    Ok(Strict(Value::Array(v)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Strict, A::Error> {
                    let mut m = serde_json::Map::new();
                    while let Some((k, Strict(v))) = a.next_entry::<String, Strict>()? {
                        if m.insert(k, v).is_some() {
                            return Err(serde::de::Error::custom("CL4_DUPLICATE_KEY"));
                        }
                    }
                    Ok(Strict(Value::Object(m)))
                }
            }
            d.deserialize_any(Visitor)
        }
    }
    check(serde_json::from_slice::<Strict>(raw), "CL4_JSON").map(|v| v.0)
}

const SURVIVORS: [&str; 3] = ["v000", "v002", "v003"];
const STAGES: [&str; 19] = [
    "seed",
    "survivors_before",
    "initial_receipt_absence",
    "admission",
    "before_loss_absence",
    "verify_before_loss",
    "victim_stop",
    "survivors_after",
    "verify_after_loss",
    "replacement",
    "receipt_observation",
    "receipt_verification",
    "recipient_first",
    "victim_restart",
    "checkpoint_ready",
    "recipient_checkpointed",
    "signed_replay",
    "normal_stop",
    "inspection",
];
const DEADLINES: [(&str, u64); 21] = [
    ("arm_ns", 0),
    ("gate_ready_ns", 5),
    ("node_ready_ns", 45),
    ("survivors_ready_ns", 85),
    ("admission_ns", 110),
    ("before_verify_ns", 140),
    ("victim_stop_ns", 160),
    ("after_verify_ns", 205),
    ("release_ns", 210),
    ("release_observed_ns", 215),
    ("replacement_ns", 265),
    ("receipt_ns", 325),
    ("receipt_verify_ns", 355),
    ("receive_final_ns", 395),
    ("restart_ns", 425),
    ("checkpoint_ready_ns", 510),
    ("receive_checkpointed_ns", 560),
    ("replay_ns", 680),
    ("native_stop_ns", 710),
    ("inspect_ns", 805),
    ("gate_end_ns", 820),
];
fn fixed_deadlines(v: &Value, start: u64) -> ScanResult<()> {
    exact(v, &DEADLINES.map(|(k, _)| k))?;
    for (k, n) in DEADLINES {
        need(
            v[k] == start
                .checked_add(n * 1_000_000_000)
                .ok_or(Failure("CL4_TIME_OVERFLOW"))?,
            "CL4_FIXED_DEADLINES",
        )?;
    }
    Ok(())
}
fn collector_source(path: &str) -> bool {
    matches!(
        path,
        "scripts/cec-collector-loss-session.py"
            | "scripts/cec-collector-loss-restart.py"
            | "scripts/cec-collector-loss-lifecycle.py"
            | "scripts/cec-publication-collector-client.py"
    )
}
fn ordinary_wallets(plan: &Plan) -> ScanResult<()> {
    let expected = ["alice", "recipient"]
        .into_iter()
        .map(|n| {
            (
                plan.run_directory.join("wallets").join(n),
                plan.run_directory.join("keyrings").join(n),
            )
        })
        .collect::<BTreeSet<_>>();
    let got = plan
        .wallets
        .iter()
        .map(|w| (w.wallet_directory.clone(), w.keyring_directory.clone()))
        .collect::<BTreeSet<_>>();
    need(
        plan.wallets.len() == 2 && got == expected,
        "CL4_EXACT_TWO_ORDINARY_WALLETS",
    )
}
fn ordinary_history(processes: &Value, census: &[Value]) -> ScanResult<()> {
    let history = rows(&processes["processes"])?;
    need(history.len() == 10, "CL4_TEN_ORDINARY_ROWS")?;
    let expected = ROLES
        .into_iter()
        .flat_map(|r| [(r, "node"), (r, "engine")])
        .collect::<BTreeSet<_>>();
    let mut initial = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for (n, row) in history.iter().enumerate() {
        let role = field(row, "operator")?;
        let kind = field(row, "kind")?;
        let pid = integer(&row["pid"], 2, i32::MAX as u64)?;
        let ticks = decimal(&row["start_ticks"])?;
        need(
            identities.insert((pid, ticks))
                && row["terminal"] == "EXIT_OBSERVED"
                && row["exit_code"] == 0,
            "CL4_ORDINARY_TERMINAL",
        )?;
        if n < 8 {
            need(
                initial.insert((role, kind)),
                "CL4_ORDINARY_INITIAL_DUPLICATE",
            )?;
        } else {
            need(
                role == "v001" && kind == if n == 8 { "node" } else { "engine" },
                "CL4_ORDINARY_RESTART_PAIR",
            )?;
            let old = history[..8]
                .iter()
                .find(|r| r["operator"] == "v001" && r["kind"] == kind)
                .ok_or(Failure("CL4_ORDINARY_INITIAL_PAIR"))?;
            need(
                ticks > decimal(&old["start_ticks"])? && row["pid"] != old["pid"],
                "CL4_ORDINARY_RESTART_IDENTITY",
            )?;
        }
        let matching = census
            .iter()
            .filter(|v| {
                v["pid"] == pid
                    && v["start_ticks"] == ticks
                    && v["boot_id"] == row["boot_id"]
                    && v["label"] == format!("{role}-{kind}")
                    && v["exit_code"] == 0
                    && v["identity_absent"] == true
            })
            .count();
        need(matching == 1, "CL4_ORDINARY_RETAINED_JOIN")?;
    }
    need(initial == expected, "CL4_ORDINARY_ROLE_SET")
}
const COMMON: [&str; 24] = [
    "schema",
    "status",
    "action",
    "run_id",
    "manifest_sha256",
    "config_hash_hex",
    "tx_id_hex",
    "payment_sha256",
    "payment_bytes",
    "conflicting_tx_id_hex",
    "conflicting_payment_sha256",
    "conflicting_payment_bytes",
    "exactly_one_overlapping_nullifier",
    "real_input_overlap_seed_evidence",
    "rc_sha256",
    "rc_bytes",
    "pre_state_sha256",
    "operator_signer_indexes",
    "scope",
    "victim",
    "replacement",
    "survivors",
    "fixture_constructed_receipt",
    "payment_request_sha256",
];
#[allow(clippy::too_many_arguments)]
fn fixture_result(
    v: &Value,
    seed: &Value,
    action: &str,
    phase: Option<&str>,
    height: u64,
    manifest: &Value,
    manifest_sha: &str,
    pre: &str,
) -> ScanResult<()> {
    let common = &COMMON[..24];
    let extra: Vec<&str> = match action {
        "seed" => vec![
            "seed_reserve_operators",
            "seed_conflicting_reserve_operator",
            "seed_publisher",
            "wallet_input_locks_and_exact_payments_persisted",
            "conflicting_nonoverlap_reservation_retained",
            "native_engine_started",
        ],
        "verify-survivors" => vec!["survivor_artifacts", "phase", "receipt_absent_operators"],
        "verify-receipt" => vec![
            "survivor_artifacts",
            "recipient_decryption",
            "receipt_sha256",
            "receipt_bytes",
            "pc_sha256",
            "strict_survivor_pc",
        ],
        "inspect-takeover" => vec![
            "survivor_artifacts",
            "validators",
            "signed_height",
            "signed_state_hash_hex",
            "native_tip_hex",
            "root_hex",
            "tree_size",
            "checkpoint_height",
            "issued_atomic",
            "burned_atomic",
            "no_U_receipt_or_checkpoint",
            "four_genuine_signed_replays",
            "physical_database_open_metadata_may_change",
            "receipt_sha256",
            "receipt_bytes",
            "pc_sha256",
            "strict_survivor_pc",
        ],
        _ => return Err(Failure("CL4_FIXTURE_ACTION")),
    };
    let keys = common.iter().copied().chain(extra).collect::<Vec<_>>();
    exact(v, &keys)?;
    need(
        v["schema"] == "cec-publication-collector-loss-fixture-result-v1"
            && v["status"] == "PASS"
            && v["action"] == action
            && v["run_id"] == manifest["run_id"]
            && v["manifest_sha256"] == manifest_sha
            && v["config_hash_hex"] == manifest["config_hash_hex"]
            && v["pre_state_sha256"] == pre,
        "CL4_FIXTURE_CONTEXT",
    )?;
    need(
        v["scope"] == "admitted_collector_loss_survivor_takeover"
            && v["victim"] == "v001"
            && v["replacement"] == "v002"
            && v["survivors"] == serde_json::json!(SURVIVORS)
            && v["fixture_constructed_receipt"] == false
            && v["exactly_one_overlapping_nullifier"] == true
            && v["real_input_overlap_seed_evidence"] == true,
        "CL4_FIXTURE_GENUINE_SCOPE",
    )?;
    for k in [
        "tx_id_hex",
        "payment_sha256",
        "conflicting_tx_id_hex",
        "conflicting_payment_sha256",
        "rc_sha256",
        "pre_state_sha256",
        "payment_request_sha256",
    ] {
        id(field(v, k)?)?;
    }
    need(
        v["tx_id_hex"] != v["conflicting_tx_id_hex"]
            && v["payment_sha256"] != v["conflicting_payment_sha256"],
        "CL4_T_U_DISTINCT",
    )?;
    for k in ["payment_bytes", "conflicting_payment_bytes", "rc_bytes"] {
        integer(&v[k], 1, 65536)?;
    }
    exact(&v["operator_signer_indexes"], &ROLES)?;
    let signers = ROLES
        .iter()
        .map(|r| integer(&v["operator_signer_indexes"][*r], 0, 3))
        .collect::<ScanResult<BTreeSet<_>>>()?;
    need(
        signers == [0, 1, 2, 3].into_iter().collect(),
        "CL4_SIGNER_MAP",
    )?;
    if action == "seed" {
        need(
            v["seed_reserve_operators"] == serde_json::json!(["v000", "v001", "v002"])
                && v["seed_conflicting_reserve_operator"] == "v003"
                && v["seed_publisher"] == "v000"
                && v["native_engine_started"] == false
                && v["wallet_input_locks_and_exact_payments_persisted"] == true
                && v["conflicting_nonoverlap_reservation_retained"] == true,
            "CL4_SEED_GENUINE",
        )?;
        return Ok(());
    }
    for key in common {
        if *key != "action" {
            need(v[*key] == seed[*key], "CL4_SEEDED_RESULT_CHANGED")?;
        }
    }
    let artifacts = rows(&v["survivor_artifacts"])?;
    need(artifacts.len() == 3, "CL4_THREE_SURVIVOR_VOTES")?;
    for (role, row) in SURVIVORS.iter().zip(artifacts) {
        exact(
            row,
            &[
                "operator",
                "signer_index",
                "payment_sha256",
                "rc_sha256",
                "publish_vote_sha256",
                "publish_vote_bytes",
                "strict_own_publish_signature",
            ],
        )?;
        need(
            row["operator"] == *role
                && row["signer_index"] == v["operator_signer_indexes"][*role]
                && row["payment_sha256"] == v["payment_sha256"]
                && row["rc_sha256"] == v["rc_sha256"]
                && row["publish_vote_bytes"] == 101
                && row["strict_own_publish_signature"] == "PASS",
            "CL4_STRICT_SURVIVOR",
        )?;
        id(field(row, "publish_vote_sha256")?)?;
    }
    if action == "verify-survivors" {
        need(
            v["phase"] == serde_json::json!(phase)
                && v["receipt_absent_operators"]
                    == if phase == Some("before-loss") {
                        serde_json::json!(ROLES)
                    } else {
                        serde_json::json!(SURVIVORS)
                    },
            "CL4_ABSENCE_PHASE",
        )?;
        return Ok(());
    }
    id(field(v, "receipt_sha256")?)?;
    id(field(v, "pc_sha256")?)?;
    integer(&v["receipt_bytes"], 1, 65536)?;
    need(v["strict_survivor_pc"] == true, "CL4_GENUINE_PC")?;
    if action == "verify-receipt" {
        return need(
            v["recipient_decryption"] == "SEPARATE_WALLET_ORACLE_REQUIRED",
            "CL4_RECIPIENT_ORACLE_REQUIRED",
        );
    }
    need(
        v["signed_height"] == height
            && v["tree_size"] == 4
            && v["issued_atomic"] == "200"
            && v["burned_atomic"] == "1"
            && v["no_U_receipt_or_checkpoint"] == true
            && v["four_genuine_signed_replays"] == true
            && v["physical_database_open_metadata_may_change"] == true,
        "CL4_MONETARY_HISTORY",
    )?;
    integer(&v["checkpoint_height"], 1, height)?;
    for k in ["signed_state_hash_hex", "native_tip_hex", "root_hex"] {
        id(field(v, k)?)?;
    }
    let validators = rows(&v["validators"])?;
    need(validators.len() == 4, "CL4_FOUR_STOPPED")?;
    for (role, row) in ROLES.iter().zip(validators) {
        exact(
            row,
            &[
                "operator",
                "signer_index",
                "height",
                "reserve_count",
                "checkpoint_height",
                "checkpoint_index",
                "own_publish_vote_present",
                "u_only_reservation_retained",
                "original_reserve_history_and_signature_unchanged",
                "continuity_unchanged",
            ],
        )?;
        need(
            row["operator"] == *role
                && row["signer_index"] == v["operator_signer_indexes"][*role]
                && row["reserve_count"] == 1
                && row["checkpoint_height"] == v["checkpoint_height"]
                && row["checkpoint_index"] == 0
                && row["original_reserve_history_and_signature_unchanged"] == true
                && row["continuity_unchanged"] == true
                && row["own_publish_vote_present"].is_boolean()
                && (*role == "v001" || row["own_publish_vote_present"] == true)
                && row["u_only_reservation_retained"]
                    == if *role == "v003" {
                        Value::Bool(true)
                    } else {
                        Value::Null
                    },
            "CL4_RESERVE_HISTORY",
        )?;
        integer(&row["height"], height, 4096)?;
    }
    Ok(())
}
fn lifecycle(stages: &Value, deadlines: &Value, min: u64) -> ScanResult<()> {
    for (key, schema, until) in [
        (
            "victim_stop",
            "cec-fixed-v001-stop-result-v1",
            "victim_stop_ns",
        ),
        ("victim_restart", "cec-fixed-v001-restart-v1", "restart_ns"),
        (
            "normal_stop",
            "cec-fixed-collector-final-stop-v1",
            "native_stop_ns",
        ),
    ] {
        let v = &stages[key];
        need(
            v["schema"] == schema && v["status"] == "PASS" && v["deadline_ns"] == deadlines[until],
            "CL4_LIFECYCLE_TAG",
        )?;
        integer(
            &v["observed_ns"],
            min,
            integer(&deadlines[until], min, u64::MAX)? - 1,
        )?;
        if key != "victim_stop" {
            need(
                v["history_entries"] == 10 && v["retired_history_unchanged"] == true,
                "CL4_RETIRED_HISTORY",
            )?;
        }
    }
    need(
        stages["victim_stop"]["terminal_labels"] == serde_json::json!(["v001-engine", "v001-node"])
            && stages["victim_restart"]["retained_signed_history_checked"] == true
            && stages["normal_stop"]["ordinary_zero_exit"] == true,
        "CL4_NATIVE_LIFECYCLE",
    )
}
fn signed_join(stages: &Value, result: &Value, height: u64) -> ScanResult<()> {
    let replay = &stages["signed_replay"];
    let inspect = &stages["inspection"];
    let receipt = &stages["receipt_verification"];
    need(
        replay["status"] == "PASS"
            && replay["validators"] == 4
            && replay["verified"]["status"] == "VERIFIED_SIGNED_FULL_REPLAY"
            && replay["height"] == height
            && result["signed_prefix_height"] == height
            && inspect["signed_height"] == height
            && replay["verified"]["root_hex"] == inspect["root_hex"]
            && replay["verified"]["tree_size"] == inspect["tree_size"]
            && replay["verified"]["state_hash_hex"] == inspect["signed_state_hash_hex"]
            && replay["verified"]["native_tip_hex"] == inspect["native_tip_hex"]
            && inspect["receipt_sha256"] == receipt["receipt_sha256"]
            && inspect["pc_sha256"] == receipt["pc_sha256"],
        "CL4_SIGNED_STOPPED_JOIN",
    )?;
    integer(
        &stages["recipient_checkpointed"]["result"]["checkpoint_height_verified"],
        integer(&inspect["checkpoint_height"], 1, height)?,
        4096,
    )?;
    for row in rows(&inspect["validators"])? {
        need(
            result["stopped_heights"][field(row, "operator")?] == row["height"],
            "CL4_STOPPED_HEIGHT",
        )?;
    }
    Ok(())
}
fn wallet_outcome(v: &Value, step: &str, tx: &str) -> ScanResult<()> {
    need(v["tx_id_hex"] == tx, "CL4_WALLET_TX")?;
    if ["admit-v001", "replace-v002"].contains(&step) {
        exact(
            v,
            &[
                "tx_id_hex",
                "state",
                "admission_reported",
                "code",
                "retry_exact_bytes",
            ],
        )?;
        need(
            v["state"] == "PENDING_UNKNOWN"
                && v["admission_reported"] == true
                && v["retry_exact_bytes"] == true
                && v["code"].is_null(),
            "CL4_ADMISSION_ONLY",
        )
    } else {
        exact(
            v,
            &[
                "tx_id_hex",
                "state",
                "receipt_independently_verified",
                "checkpoint_height_verified",
            ],
        )?;
        need(
            v["receipt_independently_verified"] == true
                && (v["state"] == "CHECKPOINTED" || v["state"] == "FINAL_NOT_YET_SPENDABLE"),
            "CL4_WALLET_NATIVE_RECEIPT",
        )?;
        let h = integer(&v["checkpoint_height_verified"], 0, 4096)?;
        // This is the independently synchronized prefix height, even when the
        // receipt's transaction is not yet included in that prefix.
        need(
            (v["state"] != "CHECKPOINTED" || h > 0)
                && (step != "receive-checkpointed" || v["state"] == "CHECKPOINTED"),
            "CL4_WALLET_CHECKPOINT",
        )
    }
}
fn artifact_body(raw: &[u8], tx: &str, kind: &str) -> ScanResult<Option<Vec<u8>>> {
    need(
        raw.len() <= 65536
            && [
                "payment",
                "reservation_certificate",
                "publish_vote",
                "receipt",
            ]
            .contains(&kind),
        "CL4_ARTIFACT_BOUND",
    )?;
    let v = strict_json(raw)?;
    exact(&v, &["ok", "code", "data"])?;
    if v == serde_json::json!({"ok":false,"code":"NOT_FOUND","data":null}) {
        return Ok(None);
    }
    need(
        v["ok"] == true && v["code"].is_null(),
        "CL4_ARTIFACT_STATUS",
    )?;
    exact(&v["data"], &["tx_id_hex", "kind", "artifact_b64"])?;
    need(
        v["data"]["tx_id_hex"] == tx && v["data"]["kind"] == kind,
        "CL4_ARTIFACT_CONTEXT",
    )?;
    let text = field(&v["data"], "artifact_b64")?;
    let raw = check(cec_api::decode(text, 65536), "CL4_ARTIFACT_BASE64")?;
    need(
        !raw.is_empty() && raw.len() <= 65536 && cec_api::encode(&raw) == text,
        "CL4_ARTIFACT_CANONICAL",
    )?;
    Ok(Some(raw))
}
fn public_case_paths() -> BTreeSet<String> {
    let mut names = [
        "collector-loss-arm.json",
        "publication-native-readiness.json",
        "collector-loss-delivery-v001-release.json",
        "collector-loss-delivery-release-evidence.json",
        "collector-loss-delivery-census.json",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<BTreeSet<_>>();
    for r in ["v000", "v001", "v002", "v003", "client"] {
        for k in ["input", "ready", "result"] {
            names.insert(format!("collector-loss-delivery-{r}-{k}.json"));
        }
    }
    for name in [
        "exact-payment.bin",
        "exact-conflicting-payment.bin",
        "exact-rc.bin",
        "collector-receipt.bin",
        "collector-receipt-observation.json",
        "collector-receipt-polls.json",
        "collector-checkpoint-readiness.json",
        "collector-checkpoint-polls.json",
    ] {
        names.insert(format!("publication-artifacts/{name}"));
    }
    for phase in ["before-loss", "after-loss"] {
        names.insert(format!(
            "publication-artifacts/collector-{phase}/observations.json"
        ));
        for r in SURVIVORS {
            for k in ["payment", "reservation_certificate", "publish_vote"] {
                names.insert(format!(
                    "publication-artifacts/collector-{phase}/api-{r}-{k}.bin"
                ));
            }
        }
    }
    for (phase, roles) in [
        ("before-admission", &ROLES[..]),
        ("before-loss", &ROLES[..]),
        ("after-loss", &SURVIVORS[..]),
    ] {
        for r in roles {
            for (kind, ext) in [("request", "json"), ("response", "raw")] {
                names.insert(format!(
                    "publication-artifacts/collector-{phase}/{kind}-{r}-receipt.{ext}"
                ));
            }
        }
    }
    names
}
#[derive(Serialize)]
struct CollectorResult<'a> {
    #[serde(flatten)]
    base: &'a PublicResult,
    collector_loss_namespace_scope: &'static str,
}
pub(super) fn encode_result(result: &PublicResult) -> ScanResult<Vec<u8>> {
    check(
        serde_json::to_vec_pretty(&CollectorResult {
            base: result,
            collector_loss_namespace_scope: "closed_collector_loss_namespace_fixture_fork_wallet_pending_operations_and_owned_notes",
        }),
        "PUBLIC_RESULT_ENCODING",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::DirBuilderExt;
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let mut nonce = [0u8; 16];
            OsRng.fill_bytes(&mut nonce);
            let p = std::env::temp_dir().join(format!(
                "cec-collector-v4-public-public-{}",
                hex::encode(nonce)
            ));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
        fn write(&self, name: &str, raw: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(p.parent().unwrap())
                .unwrap();
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p)
                .unwrap();
            f.write_all(raw).unwrap();
            p
        }
        fn auth(&self) -> Authorization {
            Authorization {
                source: WalletSource {
                    wallet_directory: self.0.join("fork-wallet"),
                    keyring_directory: self.0.join("fork-keyring"),
                },
                held: vec![],
                locks: vec![],
                processes: vec![],
                cgroup: PathBuf::from("/sys/fs/cgroup/cec-public-fixture-not-present"),
                total: 0,
                native_identities: Vec::new(),
                retained: BTreeMap::new(),
            }
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    struct Closed {
        public: Value,
        closed: Value,
        runtime: Value,
        result: Value,
        entry: Value,
        probe: Value,
        template: Value,
        processes: Value,
        reference: Reference,
    }
    impl Closed {
        fn fixture() -> Self {
            let unit = "cec-ram-collector-loss-public-fixture.service";
            let uid = unsafe { libc::geteuid() };
            let group = format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}");
            let boot = "11111111-1111-1111-1111-111111111111";
            let census:Vec<Value>=(0..10).map(|n|json!({"pid":2147483500u64+n,"start_ticks":100+n,"boot_id":boot,"label":format!("v{:03}-{}",if n<8 {n/2}else{1},if n%2==0{"node"}else{"engine"}),"exit_code":0,"identity_absent":true})).collect();
            let runtime = json!({"resources":{"cgroup":group},"clock":{"boot_id":boot}});
            let reference = Reference {
                path: "/public/result.json".into(),
                sha256: "a".repeat(64),
            };
            let public = json!({"run_id":"a".repeat(32),"manifest_sha256":"b".repeat(64),"runtime_plan":{"sha256":"c".repeat(64)},"private_result":{"path":"/public/private.json","sha256":"d".repeat(64)}});
            let process = json!({"pid":2147483600u64,"start_ticks":99,"parent_pid":2});
            let probe = json!({"pid":2147483601u64,"start_ticks":101,"parent_pid":2147483600u64,"exit_code":0,"reaped":true,"identity_absent":true});
            let entry = json!({"process":process,"cgroup":group,"invocation_id":"e".repeat(32),"service":{"properties":{"Id":unit,"ControlGroup":group,"InvocationID":"e".repeat(32),"MainPID":"2147483600","MemorySwapMax":"0","ActiveState":"active","SubState":"running"},"probe":probe}});
            let result = json!({"schema":"cec-collector-loss-namespace-closeout-v1","status":"STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE",
                "result":{"schema":"cec-collector-loss-namespace-result-v1","status":"STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE","native_collector_loss_acceptance":"NOT_CLAIMED","cleanup":[],"original":{"status":"PASS"},"recovery":{"status":"PASS"},"stages":{"normal_stop":{"status":"PASS","ordinary_zero_exit":true}}},
                "whole_tree":{"identities":census,"identities_absent":10,"only_outer_and_wrapper_ancestors_live":true,"external_unit_and_cgroup_absence":"REQUIRED_AFTER_WRAPPER_EXIT","live_cgroup_pids":[2147483600u64]}});
            let processes = json!({"run_id":public["run_id"],"manifest_sha256":public["manifest_sha256"],"processes":census.iter().map(|r|json!({"boot_id":r["boot_id"],"pid":r["pid"],"start_ticks":r["start_ticks"].as_u64().unwrap().to_string(),"operator":r["label"].as_str().unwrap().split('-').next().unwrap(),"kind":r["label"].as_str().unwrap().split('-').nth(1).unwrap(),"terminal":"EXIT_OBSERVED","exit_code":0})).collect::<Vec<_>>()});
            let closed = json!({"schema":"cec-ironwood-collector-loss-namespace-external-closeout-v1","status":"PASS","case_status":"PASS","run_id":public["run_id"],"manifest_sha256":public["manifest_sha256"],"public_result":{"path":reference.path,"sha256":reference.sha256},"private_result":public["private_result"],"runtime_plan_sha256":public["runtime_plan"]["sha256"],"unit":unit,"invocation_id":entry["invocation_id"],"cgroup":group,"observed_boot_id":boot,"outer_launcher_pid":2147483602u64,"unit_properties":{"MainPID":"0","ControlGroup":"","LoadState":"not-found","ActiveState":"inactive","SubState":"dead"},"exact_unit_and_cgroup_absent":true,"outer_launcher_pid_absent":true,"controller_pid_absent":true,"service_probe_pid_absent":true,"all_retained_children_absent":true,"recorded_child_census":census});
            Self {
                public,
                closed,
                runtime,
                result,
                entry,
                probe,
                template: json!({"unit":unit}),
                processes,
                reference,
            }
        }
        fn check(&self, a: &mut Authorization) -> ScanResult<()> {
            a.closed(
                &self.closed,
                &self.public,
                &self.reference,
                &self.runtime,
                &self.result,
                &self.entry,
                &self.probe,
                &self.template,
                &self.processes,
            )
        }
    }
    fn good<T>(value: ScanResult<T>) -> T {
        value.unwrap_or_else(|e| panic!("PUBLIC_FIXTURE_{}", e.0))
    }

    #[test]
    fn v4_shrinking_rounds_allow_unretained_query_clock_offsets() {
        let mut trace = Vec::new();
        for role in SURVIVORS {
            for kind in ["payment", "publish_vote", "reservation_certificate"] {
                let start = 1_000_000_000 + trace.len() as u64 * 100_000_000;
                trace.push((
                    role,
                    kind,
                    !(role == "v003" && kind == "reservation_certificate"),
                    start,
                    start + 1,
                ));
            }
        }
        // Slot starts may be 0 and2s, with1s and50ms of pre-query work.
        // Last pending query moves from position9 to position1 in round2.
        trace.push((
            "v003",
            "reservation_certificate",
            true,
            2_050_000_000,
            2_050_000_001,
        ));
        assert!(trace[9].3 - trace[8].3 < 2_000_000_000);
        good(survivor_rounds(&trace));
    }

    #[test]
    fn v4_survivor_round_order_completion_and_twelve_round_bound() {
        let keys: Vec<_> = SURVIVORS
            .into_iter()
            .flat_map(|role| {
                ["payment", "publish_vote", "reservation_certificate"]
                    .into_iter()
                    .map(move |kind| (role, kind))
            })
            .collect();
        let valid: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(n, &(role, kind))| (role, kind, true, 2 * n as u64, 2 * n as u64 + 1))
            .collect();
        good(survivor_rounds(&valid));
        for variant in 0..4 {
            let mut bad = valid.clone();
            match variant {
                0 => bad.swap(0, 1),
                1 => {
                    bad.pop();
                }
                2 => bad.push(("v003", "reservation_certificate", true, 20, 21)),
                _ => bad[1].3 = 0,
            }
            assert!(survivor_rounds(&bad).is_err());
        }
        let mut bounded = Vec::new();
        for round in 0..12 {
            for &(role, kind) in &keys {
                let start = bounded.len() as u64 * 2;
                bounded.push((role, kind, round == 11, start, start + 1));
            }
        }
        good(survivor_rounds(&bounded));
        for row in &mut bounded {
            row.2 = false;
        }
        assert!(survivor_rounds(&bounded).is_err());
    }

    #[test]
    fn v4_receipt_queries_use_retained_chronology_not_unretained_slot_gap() {
        good(query_chronology(None, 1_000_000_000, 1_100_000_000));
        good(query_chronology(
            Some(1_100_000_000),
            2_050_000_000,
            2_100_000_000,
        ));
        assert!(query_chronology(Some(2_100_000_000), 2_000_000_000, 2_200_000_000).is_err());
        assert!(query_chronology(None, 2, 1).is_err());
    }
    fn seed() -> Value {
        json!({"schema":"cec-publication-collector-loss-fixture-result-v1","status":"PASS","action":"seed","run_id":"r","manifest_sha256":"a".repeat(64),"config_hash_hex":"b".repeat(64),"tx_id_hex":"c".repeat(64),"payment_sha256":"d".repeat(64),"payment_bytes":100,"conflicting_tx_id_hex":"e".repeat(64),"conflicting_payment_sha256":"f".repeat(64),"conflicting_payment_bytes":101,"exactly_one_overlapping_nullifier":true,"real_input_overlap_seed_evidence":true,"rc_sha256":"1".repeat(64),"rc_bytes":102,"pre_state_sha256":"2".repeat(64),"operator_signer_indexes":{"v000":0,"v001":1,"v002":2,"v003":3},"scope":"admitted_collector_loss_survivor_takeover","victim":"v001","replacement":"v002","survivors":SURVIVORS,"fixture_constructed_receipt":false,"payment_request_sha256":"3".repeat(64),"seed_reserve_operators":["v000","v001","v002"],"seed_conflicting_reserve_operator":"v003","seed_publisher":"v000","wallet_input_locks_and_exact_payments_persisted":true,"conflicting_nonoverlap_reservation_retained":true,"native_engine_started":false})
    }
    fn oracle(action: &str, phase: Option<&str>) -> Value {
        let mut v = seed();
        if action == "seed" {
            return v;
        }
        let obj = v.as_object_mut().unwrap();
        for k in [
            "seed_reserve_operators",
            "seed_conflicting_reserve_operator",
            "seed_publisher",
            "wallet_input_locks_and_exact_payments_persisted",
            "conflicting_nonoverlap_reservation_retained",
            "native_engine_started",
        ] {
            obj.remove(k);
        }
        v["action"] = json!(action);
        v["survivor_artifacts"]=json!(SURVIVORS.iter().map(|r|json!({"operator":r,"signer_index":v["operator_signer_indexes"][*r],"payment_sha256":v["payment_sha256"],"rc_sha256":v["rc_sha256"],"publish_vote_sha256":"4".repeat(64),"publish_vote_bytes":101,"strict_own_publish_signature":"PASS"})).collect::<Vec<_>>());
        if action == "verify-survivors" {
            v["phase"] = json!(phase);
            v["receipt_absent_operators"] = if phase == Some("before-loss") {
                json!(ROLES)
            } else {
                json!(SURVIVORS)
            };
            return v;
        }
        for (k, x) in [
            ("receipt_sha256", json!("5".repeat(64))),
            ("receipt_bytes", json!(103)),
            ("pc_sha256", json!("6".repeat(64))),
            ("strict_survivor_pc", json!(true)),
        ] {
            v[k] = x;
        }
        if action == "verify-receipt" {
            v["recipient_decryption"] = json!("SEPARATE_WALLET_ORACLE_REQUIRED");
            return v;
        }
        for (k, x) in [
            ("signed_height", json!(8)),
            ("checkpoint_height", json!(6)),
            ("signed_state_hash_hex", json!("7".repeat(64))),
            ("native_tip_hex", json!("8".repeat(64))),
            ("root_hex", json!("9".repeat(64))),
            ("tree_size", json!(4)),
            ("issued_atomic", json!("200")),
            ("burned_atomic", json!("1")),
            ("no_U_receipt_or_checkpoint", json!(true)),
            ("four_genuine_signed_replays", json!(true)),
            ("physical_database_open_metadata_may_change", json!(true)),
        ] {
            v[k] = x;
        }
        v["validators"]=json!(ROLES.iter().map(|r|json!({"operator":r,"signer_index":v["operator_signer_indexes"][*r],"height":9,"reserve_count":1,"checkpoint_height":6,"checkpoint_index":0,"own_publish_vote_present":*r!="v001","u_only_reservation_retained":if *r=="v003"{Some(true)}else{None},"original_reserve_history_and_signature_unchanged":true,"continuity_unchanged":true})).collect::<Vec<_>>());
        v
    }
    fn fixture_check(v: &Value, action: &str, phase: Option<&str>) -> ScanResult<()> {
        fixture_result(
            v,
            &seed(),
            action,
            phase,
            8,
            &json!({"run_id":"r","config_hash_hex":"b".repeat(64)}),
            &"a".repeat(64),
            &"2".repeat(64),
        )
    }
    fn plan() -> Value {
        json!({"schema":"cec-wallet-privacy-scan-plan-v4","run_directory":"/public/run","run_manifest_sha256":"a".repeat(64),"export_directory":"/public/export","export_report_sha256":"b".repeat(64),"wallets":[{"wallet_directory":"/public/run/wallets/alice","keyring_directory":"/public/run/keyrings/alice"},{"wallet_directory":"/public/run/wallets/recipient","keyring_directory":"/public/run/keyrings/recipient"}],"history":{"kind":"signed","directory":"/public/export/verified-history/v000","height":8},"output_file":"/public/out","collector_loss_namespace":{"kind":"closed_collector_loss_namespace_fixture","runtime_directory":"/public/run/evidence/ironwood-publication-namespace-01","public_result":{"path":"/public/result","sha256":"c".repeat(64)},"external_closeout":{"path":"/public/closed","sha256":"d".repeat(64)}}})
    }
    #[test]
    fn v4_closed_admission_retains_ten_identities_without_opening_fork() {
        let s = Scratch::new();
        let f = Closed::fixture();
        let mut a = s.auth();
        good(f.check(&mut a));
        good(a.recheck());
        assert_eq!(a.retained.len(), 10);
        assert_eq!(a.processes.len(), 14);
        assert!(!a.source.wallet_directory.exists());
        assert!(f.closed.get("outer_launcher_start_ticks").is_none());
    }
    #[test]
    fn v4_closed_admission_rejects_partial_failed_live_and_wrong_case() {
        for n in 0..10 {
            let s = Scratch::new();
            let mut f = Closed::fixture();
            match n {
                0 => f.result["status"] = json!("FAIL"),
                1 => f.result["result"]["cleanup"] = json!(["PUBLIC_ERROR"]),
                2 => f.closed["unit"] = json!("cec-ram-publication-r1-public-fixture.service"),
                3 => f.closed["exact_unit_and_cgroup_absent"] = json!(false),
                4 => f.closed["recorded_child_census"][0]["exit_code"] = json!(1),
                5 => f.closed["outer_launcher_pid"] = json!(std::process::id()),
                6 => f.closed["unit_properties"]["MainPID"] = json!("1"),
                7 => f.probe["reaped"] = json!(false),
                8 => {
                    f.closed["schema"] =
                        json!("cec-ironwood-publication-namespace-external-closeout-v1")
                }
                _ => f.result["result"]["native_collector_loss_acceptance"] = json!("PASS"),
            };
            assert!(f.check(&mut s.auth()).is_err(), "PUBLIC_CASE_{n}");
        }
    }
    #[test]
    fn v4_exact_two_ordinary_wallets_and_one_derived_fork() {
        let p = plan();
        let (p, _) = good(parse_plan(&serde_json::to_vec(&p).unwrap())).unwrap();
        good(ordinary_wallets(&p));
        for n in 0..3 {
            let mut p = plan();
            p["wallets"][n % 2]["wallet_directory"] = json!(if n == 0 {
                "/public/run/wallets/other"
            } else {
                "/public/run/evidence/ironwood-publication-namespace-01/publication-artifacts/fork-wallet"
            });
            let (p, _) = good(parse_plan(&serde_json::to_vec(&p).unwrap())).unwrap();
            assert!(ordinary_wallets(&p).is_err());
        }
    }
    #[test]
    fn v4_plan_strict_tag_fields_duplicates_and_signed_only() {
        for n in 0..6 {
            let mut p = plan();
            match n {
                0 => p["extra"] = json!(true),
                1 => p["collector_loss_namespace"]["allow_failed"] = json!(true),
                2 => {
                    p["collector_loss_namespace"]["kind"] =
                        json!("closed_publication_namespace_fixture")
                }
                3 => p["history"] = json!({"kind":"trusted_genesis"}),
                4 => p["wallets"]
                    .as_array_mut()
                    .unwrap()
                    .pop()
                    .map(|_| ())
                    .unwrap(),
                _ => p["collector_loss_namespace"]["public_result"]["extra"] = json!(true),
            };
            assert!(parse_plan(&serde_json::to_vec(&p).unwrap()).is_err());
        }
        assert!(strict_json(br#"{"x":1,"x":2}"#).is_err());
        let mut p = plan();
        p["schema"] = json!("cec-wallet-privacy-scan-plan-v3");
        assert!(good(parse_plan(&serde_json::to_vec(&p).unwrap())).is_none());
    }
    #[test]
    fn v4_ten_native_history_preserves_duplicate_labels_not_duplicate_identities() {
        let f = Closed::fixture();
        good(ordinary_history(
            &f.processes,
            good(rows(&f.closed["recorded_child_census"])).as_slice(),
        ));
        for n in 0..8 {
            let mut p = f.processes.clone();
            match n {
                0 => {
                    p["processes"].as_array_mut().unwrap().truncate(8);
                }
                1 => p["processes"][8]["operator"] = json!("v002"),
                2 => p["processes"][9]["kind"] = json!("node"),
                3 => p["processes"][8]["pid"] = p["processes"][0]["pid"].clone(),
                4 => p["processes"][8]["start_ticks"] = json!("01"),
                5 => p["processes"][2]["exit_code"] = json!(1),
                6 => p["processes"][9]["boot_id"] = json!("different"),
                _ => p["processes"][9]["start_ticks"] = json!(true),
            };
            assert!(
                ordinary_history(
                    &p,
                    good(rows(&f.closed["recorded_child_census"])).as_slice()
                )
                .is_err(),
                "PUBLIC_NATIVE_{n}"
            );
        }
    }
    #[test]
    fn v4_all_five_genuine_oracle_shapes_admit() {
        for (a, p) in [
            ("seed", None),
            ("verify-survivors", Some("before-loss")),
            ("verify-survivors", Some("after-loss")),
            ("verify-receipt", None),
            ("inspect-takeover", None),
        ] {
            good(fixture_check(&oracle(a, p), a, p));
        }
    }
    #[test]
    fn v4_oracle_never_converts_candidate_or_receipt_into_checkpoint_proof() {
        for n in 0..8 {
            let mut v = oracle("inspect-takeover", None);
            match n {
                0 => v["four_genuine_signed_replays"] = json!(false),
                1 => v["tree_size"] = json!(2),
                2 => v["burned_atomic"] = json!("0"),
                3 => v["no_U_receipt_or_checkpoint"] = json!(false),
                4 => v["strict_survivor_pc"] = json!(false),
                5 => v["fixture_constructed_receipt"] = json!(true),
                6 => v["checkpoint_height"] = json!(9),
                _ => v["schema"] = json!("cec-publication-conflict-fixture-result-v0"),
            };
            assert!(fixture_check(&v, "inspect-takeover", None).is_err());
        }
    }
    #[test]
    fn v4_survivor_and_u_only_history_are_exact() {
        for n in 0..6 {
            let mut v = oracle("inspect-takeover", None);
            match n {
                0 => v["validators"][3]["u_only_reservation_retained"] = json!(false),
                1 => {
                    v["validators"][0]["original_reserve_history_and_signature_unchanged"] =
                        json!(false)
                }
                2 => v["survivor_artifacts"][1]["operator"] = json!("v001"),
                3 => v["survivor_artifacts"][2]["strict_own_publish_signature"] = json!("FAIL"),
                4 => v["validators"][0]["own_publish_vote_present"] = json!(false),
                _ => v["operator_signer_indexes"]["v001"] = json!(0),
            };
            assert!(fixture_check(&v, "inspect-takeover", None).is_err());
        }
    }
    #[test]
    fn v4_fixed_deadlines_reject_relaxation_and_overflow() {
        let mut v = json!({});
        for (k, n) in DEADLINES {
            v[k] = json!(1 + n * 1_000_000_000);
        }
        good(fixed_deadlines(&v, 1));
        v["release_ns"] = json!(60_000_000_001u64);
        assert!(fixed_deadlines(&v, 1).is_err());
        assert!(fixed_deadlines(&v, u64::MAX).is_err());
    }
    #[test]
    fn v4_wallet_admission_is_not_receipt_or_checkpoint() {
        let mut v = json!({"tx_id_hex":"t","state":"PENDING_UNKNOWN","admission_reported":true,"retry_exact_bytes":true,"code":null});
        good(wallet_outcome(&v, "admit-v001", "t"));
        v["state"] = json!("CHECKPOINTED");
        assert!(wallet_outcome(&v, "replace-v002", "t").is_err());
        let mut v = json!({"tx_id_hex":"t","state":"FINAL_NOT_YET_SPENDABLE","receipt_independently_verified":true,"checkpoint_height_verified":0});
        good(wallet_outcome(&v, "receive-final", "t"));
        assert!(wallet_outcome(&v, "receive-checkpointed", "t").is_err());
        v["state"] = json!("CHECKPOINTED");
        v["checkpoint_height_verified"] = json!(6);
        good(wallet_outcome(&v, "receive-checkpointed", "t"));
    }
    #[test]
    fn v4_wallet_checkpoint_final_receipt_can_follow_nonzero_verified_prefix() {
        let v = json!({"tx_id_hex":"t","state":"FINAL_NOT_YET_SPENDABLE","receipt_independently_verified":true,"checkpoint_height_verified":32});
        good(wallet_outcome(&v, "receive-final", "t"));
        assert!(wallet_outcome(&v, "receive-checkpointed", "t").is_err());
    }
    #[test]
    fn v4_wallet_checkpoint_zero_height_never_proves_checkpointed() {
        let v = json!({"tx_id_hex":"t","state":"CHECKPOINTED","receipt_independently_verified":true,"checkpoint_height_verified":0});
        for step in ["receive-final", "receive-checkpointed"] {
            assert!(wallet_outcome(&v, step, "t").is_err(), "{step}");
        }
    }
    #[test]
    fn v4_wallet_checkpoint_receipt_state_and_height_boundaries_stay_strict() {
        let mut v = json!({"tx_id_hex":"t","state":"FINAL_NOT_YET_SPENDABLE","receipt_independently_verified":true,"checkpoint_height_verified":0});
        for height in [0, 1, 32, 4096] {
            v["checkpoint_height_verified"] = json!(height);
            good(wallet_outcome(&v, "receive-final", "t"));
            assert!(wallet_outcome(&v, "receive-checkpointed", "t").is_err());
        }
        v["state"] = json!("CHECKPOINTED");
        for height in [1, 37, 4096] {
            v["checkpoint_height_verified"] = json!(height);
            for step in ["receive-final", "receive-checkpointed"] {
                good(wallet_outcome(&v, step, "t"));
            }
        }
        for height in [
            json!(-1),
            json!(4097),
            json!(true),
            json!("32"),
            Value::Null,
        ] {
            v["checkpoint_height_verified"] = height;
            for step in ["receive-final", "receive-checkpointed"] {
                assert!(wallet_outcome(&v, step, "t").is_err());
            }
        }
        v["checkpoint_height_verified"] = json!(37);
        v["receipt_independently_verified"] = json!(false);
        assert!(wallet_outcome(&v, "receive-final", "t").is_err());
        v["receipt_independently_verified"] = json!(true);
        assert!(wallet_outcome(&v, "receive-final", "other-tx").is_err());
        v["extra"] = json!(true);
        assert!(wallet_outcome(&v, "receive-final", "t").is_err());
    }
    #[test]
    fn v4_artifact_raw_envelopes_are_exact_and_bounded() {
        let good_raw = json!({"ok":true,"code":null,"data":{"tx_id_hex":"t","kind":"receipt","artifact_b64":cec_api::encode(b"PUBLIC_RECEIPT")}});
        assert_eq!(
            good(artifact_body(
                &serde_json::to_vec(&good_raw).unwrap(),
                "t",
                "receipt"
            )),
            Some(b"PUBLIC_RECEIPT".to_vec())
        );
        assert!(artifact_body(&vec![b'x'; 65537], "t", "receipt").is_err());
        assert!(artifact_body(&serde_json::to_vec(&good_raw).unwrap(), "u", "receipt").is_err());
        assert!(
            artifact_body(
                br#"{"ok":false,"code":"NOT_FOUND","data":null,"extra":true}"#,
                "t",
                "receipt"
            )
            .is_err()
        );
        assert!(
            good(artifact_body(
                br#"{"ok":false,"code":"NOT_FOUND","data":null}"#,
                "t",
                "receipt"
            ))
            .is_none()
        );
    }
    #[test]
    fn v4_export_excludes_private_request_guard_configs_logs_and_index() {
        let allowed = public_case_paths();
        assert!(allowed.contains("publication-artifacts/collector-receipt.bin"));
        for n in [
            "publication-artifacts/collector-payment-request.json",
            "collector-v001-before-restart-guard.json",
            "collector-wallet/receive-final-config.json",
            "collector-wallet/receive-final-result.json",
            "collector-wallet/receive-final.stdout",
            "collector-loss-privacy-evidence-index.json",
            "publication-artifacts/pre-state.json",
            "publication-artifacts/seed-result.json",
        ] {
            assert!(!allowed.contains(n));
        }
    }
    #[test]
    fn v4_source_partition_and_compiled_pins_are_exact() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/historical-collector-sources-v1");
        let p = good(pins());
        assert_eq!(p.len(), 18);
        let manifest: Value =
            serde_json::from_slice(&fs::read(root.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(
            manifest["schema"],
            "cec-historical-collector-source-fixtures-v1"
        );
        let rows = manifest["sources"].as_array().unwrap();
        assert_eq!(rows.len(), p.len());
        for (name, pin) in p {
            let retained = format!("{name}.txt");
            let raw = snapshot(&root.join(&retained), 512 * 1024, false)
                .unwrap_or_else(|_| panic!("PUBLIC_SOURCE_READ"));
            assert_eq!(hex::encode(Sha256::digest(raw.as_slice())), pin);
            let matches: Vec<_> = rows
                .iter()
                .filter(|row| row["original_path"] == name)
                .collect();
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0]["retained_path"], retained);
            assert_eq!(matches[0]["sha256"], pin);
            assert_eq!(matches[0]["bytes"], raw.len());
        }
        assert!(collector_source("scripts/cec-collector-loss-restart.py"));
        assert!(!collector_source(
            "scripts/ironwood-publication-namespace.py"
        ));
    }
    #[test]
    fn v4_shared_leases_reject_active_owner_and_replaced_inode() {
        let s = Scratch::new();
        let path = s.write("operation.lock", b"");
        let f = File::open(&path).unwrap();
        assert_eq!(
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(s.auth().lock(&s.0, false).is_err());
        drop(f);
        let mut a = s.auth();
        good(a.lock(&s.0, false));
        fs::rename(&path, s.0.join("old.lock")).unwrap();
        s.write("operation.lock", b"");
        assert!(a.recheck().is_err());
    }
    #[test]
    fn v4_held_mutation_and_once_only_index_consumption_reject() {
        let s = Scratch::new();
        let p = s.write("public.json", b"{}");
        let mut a = s.auth();
        let mut map = BTreeMap::from([(p.clone(), Sha256::digest(b"{}").into())]);
        good(take_json(&mut a, &mut map, &p));
        assert!(map.is_empty());
        assert!(take_json(&mut a, &mut map, &p).is_err());
        fs::write(&p, b"[]").unwrap();
        assert!(a.recheck().is_err());
    }
    #[test]
    fn v4_limits_and_zero_swap_reject_overflow() {
        let zero = json!({"max_bytes":0,"current_bytes":0,"peak_bytes":0,"events":{"high":0,"max":0,"fail":0}});
        good(zero_swap(&zero));
        let mut bad = zero;
        bad["peak_bytes"] = json!(1);
        assert!(zero_swap(&bad).is_err());
        let s = Scratch::new();
        let p = s.write("public", b"abc");
        let mut a = s.auth();
        a.total = TOTAL_AUTH - 2;
        assert!(a.hold(&p, 3, true, None).is_err());
        assert!(snapshot(&p, 2, true).is_err());
    }
    struct GateFixture {
        scratch: Scratch,
        auth: Authorization,
        files: BTreeMap<PathBuf, Id>,
        runtime: Value,
        result: Value,
    }
    impl GateFixture {
        fn new() -> Self {
            let scratch = Scratch::new();
            let mut auth = scratch.auth();
            let mut files = BTreeMap::new();
            let clock = json!({"boot_id":"public-clock"});
            let context = json!({"public":"context"});
            let routes = json!({"roster":[{"operator_id":"v001","api":"127.0.0.1:2"},{"operator_id":"v002","api":"127.0.0.1:3"}],"context":context,"routes":(0..4).map(|i|json!({"namespace":"v001","direction":if i==0{"ingress"}else{"egress"},"service":"cec_peer"})).collect::<Vec<_>>()});
            let runtime = json!({"work_deadline_ns":900_000_000_001u64,"routes":routes,"clock":clock,"input":{"binary_sha256":{"wallet":"b".repeat(64)},"config_hash_hex":"c","profile_identity":{"profile_id_hex":"p"}}});
            let runtime_raw = json_raw(&runtime);
            let runtime_path = scratch.write("runtime-plan.json", &runtime_raw);
            good(auth.hold(&runtime_path, JSON_MAX, true, None));
            let mut deadlines = json!({});
            for (k, n) in DEADLINES {
                deadlines[k] = json!(1 + n * 1_000_000_000);
            }
            let mut result = json!({"deadlines":deadlines,"gate_ready_observed_ns":1_000_000_001u64,"node_start_ns":2_000_000_001u64,"stages":{"victim_stop":{"observed_ns":150_000_000_001u64}}});
            let arm =
                json!({"schema":"cec-collector-loss-arm-v1","clock":clock,"deadlines":deadlines});
            put_json(&scratch, &mut files, "collector-loss-arm.json", &arm);
            let mut readiness = json!({});
            for r in ROLES {
                readiness[r] = json!({"observed_ns":3_000_000_001u64,"health":{"ready":true,"signing_halted":false,"reserve_count":1,"config_hash_hex":"c","profile_id_hex":"p","height":2}});
            }
            put_json(
                &scratch,
                &mut files,
                "publication-native-readiness.json",
                &readiness,
            );
            let sources: BTreeMap<_, _> = [
                "ironwood-native-namespace-smoke.py",
                "cec-net-delivery-gate.py",
                "cec-net-forwarder.py",
                "cec-net-routing.py",
                "cec-publication-delivery-adapter.py",
            ]
            .into_iter()
            .map(|n| (n, good(pins())[format!("scripts/{n}").as_str()]))
            .collect();
            let declaration = json!({"schema":"cec-collector-loss-delivery-input-v1","sources":sources,"runtime_plan_sha256":hex::encode(Sha256::digest(&runtime_raw)),"route_plan_sha256":good(hash(&routes)),"context":context,"route_indices":[0,1,2,3],"clock":clock,"start_ns":1,"ready_ns":5_000_000_001u64,"release_ns":210_000_000_001u64,"end_ns":820_000_000_001u64,"max_connections":256});
            let blocked=json!((0..4).map(|i|json!({"route_index":i,"phase":"BLOCKED","paired":false,"closed":true,"disposition":"GATE_BLOCKED_WITHOUT_PAYLOAD_READ","accepted_ns":4_000_000_001u64})).collect::<Vec<_>>());
            let events = json!([{"event":"ARMED","observed_ns":500_000_001},{"event":"RELEASED","observed_ns":210_000_000_001u64}]);
            let mut live = json!({"clock":clock,"scheduled_release_ns":210_000_000_001u64,"actual_release_ns":210_000_000_001u64,"release_count":1,"events":events,"route_indices":[0,1,2,3],"blocked_connections":blocked,"process":{"pid":2147483501u64,"start_ticks":101,"boot_id":"public-clock"},"context":context,"namespace":"public-namespace"});
            let swap = json!({"max_bytes":0,"current_bytes":0,"peak_bytes":0,"events":{"high":0,"max":0,"fail":0}});
            for (i, role) in ["v000", "v001", "v002", "v003", "client"]
                .iter()
                .enumerate()
            {
                let base = json!({"participant":role,"plan":routes,"namespace":"public-namespace"});
                let input = if *role == "v001" {
                    json!({"forwarder":base,"gate":{"public":"gate"}})
                } else {
                    base
                };
                let input_hash = put_json(
                    &scratch,
                    &mut files,
                    &format!("collector-loss-delivery-{role}-input.json"),
                    &input,
                );
                let ready = json!({"participant":role,"pid":2147483500u64+i as u64,"input_sha256":input_hash,"namespace":"public-namespace"});
                put_json(
                    &scratch,
                    &mut files,
                    &format!("collector-loss-delivery-{role}-ready.json"),
                    &ready,
                );
                let final_row = json!({"participant":role,"status":"STOPPED","error":null,"all_owned_sockets_closed":true,"input_sha256":input_hash,"namespace":"public-namespace","swap_before":swap,"swap_after":swap,"gate":{"events":events,"actual_release_ns":210_000_000_001u64,"connections":blocked}});
                put_json(
                    &scratch,
                    &mut files,
                    &format!("collector-loss-delivery-{role}-result.json"),
                    &final_row,
                );
                auth.retained.insert(
                    2147483500u64 + i as u64,
                    (100 + i as u64, format!("collector-loss-delivery-{role}")),
                );
                if *role == "v001" {
                    live["input_sha256"] = json!(input_hash);
                    live["gate_declaration_sha256"] = json!(good(hash(&input["gate"])));
                }
            }
            put_json(
                &scratch,
                &mut files,
                "collector-loss-delivery-v001-release.json",
                &live,
            );
            let evidence = json!({"schema":"cec-collector-loss-delivery-release-evidence-v1","gate_event":live,"runtime_plan_sha256":declaration["runtime_plan_sha256"],"route_plan_sha256":declaration["route_plan_sha256"],"context":context,"sources":sources,"input_sha256":good(hash(&declaration))});
            let sha = put_json(
                &scratch,
                &mut files,
                "collector-loss-delivery-release-evidence.json",
                &evidence,
            );
            result["release"] = json!({"adapter":{"input_sha256":evidence["input_sha256"],"evidence_sha256":sha,"actual_release_ns":210_000_000_001u64,"scheduled_release_ns":210_000_000_001u64,"context":context},"post_readiness_rejections":{"route_indices":[0,1,2,3],"node_ready_ns":3_000_000_001u64},"actual_gate_interval_ns":209_500_000_000u64});
            put_json(
                &scratch,
                &mut files,
                "collector-loss-delivery-census.json",
                &json!([{"public":true}]),
            );
            Self {
                scratch,
                auth,
                files,
                runtime,
                result,
            }
        }
        fn run(&mut self) -> ScanResult<()> {
            self.auth.delivery(
                &mut self.files,
                &self.scratch.0,
                &self.runtime,
                &self.result,
            )
        }
        fn mutate(&mut self, name: &str, change: impl FnOnce(&mut Value)) {
            let path = self.scratch.0.join(name);
            let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            change(&mut value);
            let raw = json_raw(&value);
            fs::write(&path, &raw).unwrap();
            self.files.insert(path, Sha256::digest(raw).into());
        }
    }
    fn json_raw(value: &Value) -> Vec<u8> {
        let mut raw = serde_json::to_vec(value).unwrap();
        raw.push(b'\n');
        raw
    }
    fn put_json(
        s: &Scratch,
        files: &mut BTreeMap<PathBuf, Id>,
        name: &str,
        value: &Value,
    ) -> String {
        let raw = json_raw(value);
        let path = s.write(name, &raw);
        let digest: Id = Sha256::digest(raw).into();
        files.insert(path, digest);
        hex::encode(digest)
    }
    #[test]
    fn v4_actual_gate_seam_accepts_four_retained_roles_and_closed_results() {
        let mut f = GateFixture::new();
        good(f.run());
        assert!(f.files.is_empty());
        good(f.auth.recheck());
    }
    #[test]
    fn v4_gate_seam_rejects_mutated_final_duplicate_release_and_missing_route() {
        for n in 0..5 {
            let mut f = GateFixture::new();
            match n {
                0 => f.mutate("collector-loss-delivery-v001-result.json", |v| {
                    v["gate"]["actual_release_ns"] = json!(210_000_000_002u64)
                }),
                1 => f.mutate("collector-loss-delivery-v001-release.json", |v| {
                    v["release_count"] = json!(2)
                }),
                2 => f.mutate("collector-loss-delivery-v001-release.json", |v| {
                    v["route_indices"] = json!([0, 1, 2])
                }),
                3 => f.result["stages"]["victim_stop"]["observed_ns"] = json!(211_000_000_001u64),
                _ => f.mutate("collector-loss-delivery-v001-result.json", |v| {
                    v["swap_after"]["current_bytes"] = json!(1)
                }),
            };
            assert!(f.run().is_err(), "PUBLIC_GATE_{n}");
        }
    }
    struct StageFixture {
        gate: GateFixture,
        plan: Plan,
        manifest: Value,
        freeze: Value,
    }
    fn put_raw(s: &Scratch, files: &mut BTreeMap<PathBuf, Id>, name: &str, raw: &[u8]) -> String {
        let path = s.write(name, raw);
        let h: Id = Sha256::digest(raw).into();
        files.insert(path, h);
        hex::encode(h)
    }
    impl StageFixture {
        fn new() -> Self {
            let mut gate = GateFixture::new();
            let run = gate.scratch.0.join("run");
            let (plan, _) = good(parse_plan(&serde_json::to_vec(&plan()).unwrap())).unwrap();
            let mut plan = plan;
            plan.run_directory = run.clone();
            plan.run_manifest_sha256 = "a".repeat(64);
            let mut seed = seed();
            for (name, key, size, bytes) in [
                (
                    "exact-payment.bin",
                    "payment_sha256",
                    "payment_bytes",
                    vec![1; 100],
                ),
                (
                    "exact-conflicting-payment.bin",
                    "conflicting_payment_sha256",
                    "conflicting_payment_bytes",
                    vec![2; 101],
                ),
                ("exact-rc.bin", "rc_sha256", "rc_bytes", vec![3; 102]),
            ] {
                let sha = put_raw(
                    &gate.scratch,
                    &mut gate.files,
                    &format!("publication-artifacts/{name}"),
                    &bytes,
                );
                seed[key] = json!(sha);
                seed[size] = json!(bytes.len());
            }
            let req = put_json(
                &gate.scratch,
                &mut gate.files,
                "publication-artifacts/collector-payment-request.json",
                &json!({"address":"PUBLIC_SYNTHETIC_ADDRESS","amount":40}),
            );
            seed["payment_request_sha256"] = json!(req);
            let pre = json!({"schema":"cec-publication-conflict-pre-state-v0","run_id":"r","manifest_sha256":"a".repeat(64),"payment_sha256":seed["payment_sha256"],"conflicting_payment_sha256":seed["conflicting_payment_sha256"],"rc_sha256":seed["rc_sha256"]});
            let pre_sha = put_json(
                &gate.scratch,
                &mut gate.files,
                "publication-artifacts/pre-state.json",
                &pre,
            );
            seed["pre_state_sha256"] = json!(pre_sha);
            let seed_input = json!({"sender":"alice","recipient":"recipient","amount":40,"conflicting_amount":41});
            let seed_sha = put_json(
                &gate.scratch,
                &mut gate.files,
                "publication-seed-input.json",
                &seed_input,
            );
            let freeze = json!({"seed_input_sha256":seed_sha});
            let mut stages = json!({});
            let a = gate.scratch.0.join("publication-artifacts");
            let vote = vec![4; 101];
            let receipt = b"PUBLIC_SYNTHETIC_RECEIPT";
            for (action, phase, key) in [
                ("seed", None, "seed"),
                (
                    "verify-survivors",
                    Some("before-loss"),
                    "verify_before_loss",
                ),
                ("verify-survivors", Some("after-loss"), "verify_after_loss"),
                ("verify-receipt", None, "receipt_verification"),
                ("inspect-takeover", None, "inspection"),
            ] {
                let name = phase.map_or_else(|| action.to_owned(), |p| format!("{action}-{p}"));
                let mut value = oracle(action, phase);
                for k in COMMON {
                    if k != "action" {
                        value[k] = seed[k].clone();
                    }
                }
                if action != "seed" {
                    for row in value["survivor_artifacts"].as_array_mut().unwrap() {
                        row["payment_sha256"] = seed["payment_sha256"].clone();
                        row["rc_sha256"] = seed["rc_sha256"].clone();
                        row["publish_vote_sha256"] = json!(hex::encode(Sha256::digest(&vote)));
                    }
                }
                if ["verify-receipt", "inspect-takeover"].contains(&action) {
                    value["receipt_sha256"] = json!(hex::encode(Sha256::digest(receipt)));
                    value["receipt_bytes"] = json!(receipt.len());
                }
                let mut job = json!({"schema":"cec-publication-collector-loss-fixture-v1","run":run,"run_id":"r","manifest_sha256":plan.run_manifest_sha256,"action":action,"artifact_directory":a,"output":a.join(format!("{name}-result.json")),"phase":phase,"signed_height":if action=="inspect-takeover"{Some(8)}else{None}});
                if action == "seed" {
                    for (k, v) in seed_input.as_object().unwrap() {
                        job[k] = v.clone();
                    }
                } else {
                    job["expected_pre_state_sha256"] = json!(pre_sha);
                }
                put_json(
                    &gate.scratch,
                    &mut gate.files,
                    &format!("publication-artifacts/{name}-job.json"),
                    &job,
                );
                put_json(
                    &gate.scratch,
                    &mut gate.files,
                    &format!("publication-artifacts/{name}-result.json"),
                    &value,
                );
                stages[key] = value;
            }
            let mut seq = 0;
            let mut byte_count = 0;
            for (phase, key, first, until) in [
                ("before-loss", "survivors_before", 5u64, 85u64),
                ("after-loss", "survivors_after", 151u64, 205u64),
            ] {
                let mut observations = vec![];
                for (role_index, role) in SURVIVORS.iter().enumerate() {
                    for (kind_index, kind) in ["payment", "publish_vote", "reservation_certificate"]
                        .iter()
                        .enumerate()
                    {
                        let body = match *kind {
                            "payment" => vec![1; 100],
                            "reservation_certificate" => vec![3; 102],
                            _ => vote.clone(),
                        };
                        let t = first + (role_index * 3 + kind_index) as u64;
                        observations.push(Self::query(
                            &mut gate,
                            &seed,
                            &mut seq,
                            &mut byte_count,
                            role,
                            kind,
                            Some(&body),
                            t,
                            until,
                        ));
                        put_raw(
                            &gate.scratch,
                            &mut gate.files,
                            &format!(
                                "publication-artifacts/collector-{phase}/api-{role}-{kind}.bin"
                            ),
                            &body,
                        );
                    }
                }
                if phase == "after-loss" {
                    for (i, role) in SURVIVORS.iter().enumerate() {
                        let row = Self::query(
                            &mut gate,
                            &seed,
                            &mut seq,
                            &mut byte_count,
                            role,
                            "receipt",
                            None,
                            161 + i as u64,
                            until,
                        );
                        Self::absence(&mut gate, &seed, "after-loss", role, &row);
                        observations.push(row);
                    }
                }
                put_json(
                    &gate.scratch,
                    &mut gate.files,
                    &format!("publication-artifacts/collector-{phase}/observations.json"),
                    &json!(observations),
                );
                stages[key] = json!({"status":"OBSERVED_NATIVE_VERIFICATION_REQUIRED","phase":phase,"artifact_calls":observations.len(),"observed_ns":if phase=="before-loss"{14_000_000_001u64}else{170_000_000_001u64}});
            }
            for (phase, key, first, until) in [
                ("before-admission", "initial_receipt_absence", 15u64, 85u64),
                ("before-loss", "before_loss_absence", 21u64, 140u64),
            ] {
                let mut observations = vec![];
                for (i, role) in ROLES.iter().enumerate() {
                    let row = Self::query(
                        &mut gate,
                        &seed,
                        &mut seq,
                        &mut byte_count,
                        role,
                        "receipt",
                        None,
                        first + i as u64,
                        until,
                    );
                    Self::absence(&mut gate, &seed, phase, role, &row);
                    observations.push(row);
                }
                stages[key] = json!(observations);
            }
            let receipt_row = Self::query(
                &mut gate,
                &seed,
                &mut seq,
                &mut byte_count,
                "v002",
                "receipt",
                Some(receipt),
                240,
                325,
            );
            put_raw(
                &gate.scratch,
                &mut gate.files,
                "publication-artifacts/collector-receipt.bin",
                receipt,
            );
            put_json(
                &gate.scratch,
                &mut gate.files,
                "publication-artifacts/collector-receipt-polls.json",
                &json!([receipt_row]),
            );
            let observation = json!({"status":"OBSERVED_NATIVE_VERIFICATION_REQUIRED","sha256":hex::encode(Sha256::digest(receipt)),"bytes":receipt.len(),"observed_ns":241_000_000_001u64,"polls":[receipt_row]});
            put_json(
                &gate.scratch,
                &mut gate.files,
                "publication-artifacts/collector-receipt-observation.json",
                &observation,
            );
            stages["receipt_observation"] = observation;
            stages["victim_stop"] = json!({"schema":"cec-fixed-v001-stop-result-v1","status":"PASS","deadline_ns":160_000_000_001u64,"observed_ns":150_000_000_001u64,"terminal_labels":["v001-engine","v001-node"]});
            let state = json!({"height":5,"public":"stopped"});
            let guard = json!({"schema":"cec-native-signing-guard-v0","run_id":"r","manifest_sha256":plan.run_manifest_sha256,"operator_id":"v001","state":state,"engine_may_have_signed":false,"event":"observed_stopped_state"});
            let guard_sha = put_json(
                &gate.scratch,
                &mut gate.files,
                "collector-v001-before-restart-guard.json",
                &guard,
            );
            stages["victim_restart"] = json!({"schema":"cec-fixed-v001-restart-v1","status":"PASS","deadline_ns":425_000_000_001u64,"observed_ns":400_000_000_001u64,"history_entries":10,"retired_history_unchanged":true,"retained_signed_history_checked":true,"guard_before_sha256":guard_sha});
            let hist = json!({"processes":[{"operator":"v001","kind":"engine","pid":2147483000u64,"native_signing_state_after_stop":state}]});
            let hp = gate.scratch.write("run/processes.json", &json_raw(&hist));
            good(gate.auth.hold(&hp, JSON_MAX, true, None));
            gate.auth
                .native_identities
                .push(json!({"label":"v001-engine","pid":2147483000u64,"start_ticks":100}));
            let mut cp = json!({});
            for r in ROLES {
                cp[r] = json!({"observed_ns":450_000_000_001u64,"candidate_replay":{"tree_size":4,"root_hex":"9".repeat(64)}});
            }
            put_json(
                &gate.scratch,
                &mut gate.files,
                "publication-artifacts/collector-checkpoint-readiness.json",
                &cp,
            );
            put_json(&gate.scratch,&mut gate.files,"publication-artifacts/collector-checkpoint-polls.json",&json!(ROLES.iter().map(|r|json!({"round":0,"role":r,"observed_ns":450_000_000_000u64,"status":"CANDIDATE"})).collect::<Vec<_>>()));
            stages["checkpoint_ready"] = cp;
            let mut manifest = json!({"run_id":"r","config_hash_hex":"b".repeat(64),"binaries":{"wallet":{"file":"bin/wallet","sha256":"b".repeat(64)}},"immutable_files_sha256":{}});
            for name in ["alice", "recipient"] {
                let config = json!({"schema":"cec-wallet-cli-v1","wallet_dir":run.join("wallets").join(name),"keyring_dir":run.join("keyrings").join(name),"api_address":"127.0.0.1:1","proof_threads":1,"expected_config_hash":manifest["config_hash_hex"]});
                let raw = json_raw(&config);
                gate.scratch
                    .write(&format!("run/wallet-configs/{name}.json"), &raw);
                manifest["immutable_files_sha256"][format!("wallet-configs/{name}.json")] =
                    json!(hex::encode(Sha256::digest(raw)));
            }
            for (step, key, start, until) in [
                ("admit-v001", "admission", 19u64, 110u64),
                ("replace-v002", "replacement", 220, 265),
                ("receive-final", "recipient_first", 260, 380),
                ("receive-checkpointed", "recipient_checkpointed", 500, 560),
            ] {
                let retry = step.starts_with("admit") || step.starts_with("replace");
                let name = if retry { "alice" } else { "recipient" };
                let mut config: Value = serde_json::from_slice(
                    &fs::read(run.join(format!("wallet-configs/{name}.json"))).unwrap(),
                )
                .unwrap();
                config["api_address"] = json!(if step == "admit-v001" {
                    "127.0.0.1:2"
                } else {
                    "127.0.0.1:3"
                });
                let path = gate
                    .scratch
                    .0
                    .join(format!("collector-wallet/{step}-config.json"));
                let csha = put_json(
                    &gate.scratch,
                    &mut gate.files,
                    &format!("collector-wallet/{step}-config.json"),
                    &config,
                );
                let mut argv = vec![
                    json!(run.join("bin/wallet")),
                    json!(if retry { "retry" } else { "receive" }),
                    json!("--config"),
                    json!(path),
                    json!("--tx-id"),
                    seed["tx_id_hex"].clone(),
                ];
                if !retry {
                    argv.extend([
                        json!("--request"),
                        json!(a.join("collector-payment-request.json")),
                    ]);
                }
                let outcome = if retry {
                    json!({"tx_id_hex":seed["tx_id_hex"],"state":"PENDING_UNKNOWN","admission_reported":true,"retry_exact_bytes":true,"code":null})
                } else {
                    json!({"tx_id_hex":seed["tx_id_hex"],"state":"CHECKPOINTED","receipt_independently_verified":true,"checkpoint_height_verified":6})
                };
                let pid = 2147482000u64 + start;
                gate.auth
                    .retained
                    .insert(pid, (start, format!("collector-wallet-{step}")));
                let row = json!({"schema":"cec-collector-loss-wallet-command-v1","step":step,"run_id":"r","manifest_sha256":plan.run_manifest_sha256,"runtime_plan_sha256":hex::encode(good(gate.auth.digest(&gate.scratch.0.join("runtime-plan.json")))),"tx_id_hex":seed["tx_id_hex"],"payment_sha256":seed["payment_sha256"],"argv":argv,"config_sha256":csha,"wallet_binary_sha256":"b".repeat(64),"started_ns":1+start*1_000_000_000,"finished_ns":1+(start+1)*1_000_000_000,"deadline_ns":1+until*1_000_000_000,"child":{"pid":pid,"start_ticks":start,"exit_code":0,"reaped":true,"identity_absent":true},"result":outcome,"original_sender_history_unchanged":if retry{Some(true)}else{None},"scope":"public-fixture"});
                put_json(
                    &gate.scratch,
                    &mut gate.files,
                    &format!("collector-wallet/{step}-result.json"),
                    &row,
                );
                stages[key] = row;
            }
            stages["normal_stop"] = json!({"schema":"cec-fixed-collector-final-stop-v1","status":"PASS","observed_ns":690_000_000_001u64,"deadline_ns":710_000_000_001u64,"history_entries":10,"ordinary_zero_exit":true,"retired_history_unchanged":true});
            stages["signed_replay"] = json!({"status":"PASS","height":8,"validators":4,"verified":{"status":"VERIFIED_SIGNED_FULL_REPLAY","height":8,"root_hex":"9".repeat(64),"tree_size":4,"state_hash_hex":"7".repeat(64),"native_tip_hex":"8".repeat(64)}});
            gate.result["stages"] = stages;
            gate.result["signed_prefix_height"] = json!(8);
            gate.result["stopped_heights"] = json!(
                ROLES
                    .into_iter()
                    .map(|r| (r, 9))
                    .collect::<BTreeMap<_, _>>()
            );
            gate.result["transport_requests"] = json!({"artifact_calls":seq,"case_artifact_calls":seq,"artifact_bytes":byte_count,"case_artifact_bytes":byte_count,"control_calls":100,"control_bytes":1000});
            gate.result["case_artifact_totals"] = json!({"calls":seq,"bytes":byte_count});
            Self {
                gate,
                plan,
                manifest,
                freeze,
            }
        }
        #[allow(clippy::too_many_arguments)]
        fn query(
            g: &mut GateFixture,
            seed: &Value,
            seq: &mut u64,
            bytes: &mut usize,
            role: &str,
            kind: &str,
            value: Option<&[u8]>,
            start: u64,
            until: u64,
        ) -> Value {
            let index = match start {
                5..=13 => start - 5,
                15..=18 => start - 6,
                21..=24 => start - 8,
                151..=159 => start - 134,
                161..=163 => start - 135,
                240 => 29,
                _ => panic!("PUBLIC_QUERY_TIME"),
            };
            let raw=json_raw(&value.map_or_else(||json!({"ok":false,"code":"NOT_FOUND","data":null}),|v|json!({"ok":true,"code":null,"data":{"tx_id_hex":seed["tx_id_hex"],"kind":kind,"artifact_b64":cec_api::encode(v)}})));
            *bytes += raw.len();
            let body_sha = put_raw(
                &g.scratch,
                &mut g.files,
                &format!("artifact-response-{:04}.raw", index),
                &raw,
            );
            let request = json!({"schema":"cec-publication-artifact-request-v1","sequence":index,"runtime_plan_sha256":hex::encode(good(g.auth.digest(&g.scratch.0.join("runtime-plan.json")))),"tx_id_hex":seed["tx_id_hex"],"role":role,"query":{"operation":"get_artifact","tx_id_hex":seed["tx_id_hex"],"kind":kind},"deadline_ns":start*1_000_000_000+999_000_000u64,"clock":g.runtime["clock"],"max_bytes":65537,"parent":{"pid":2147483600u64,"start_ticks":1},"holder":{"pid":2147483601u64,"start_ticks":2},"namespace":{"net":1,"user":2}});
            put_json(
                &g.scratch,
                &mut g.files,
                &format!("artifact-request-{:04}.json", index),
                &request,
            );
            g.auth.retained.insert(
                2147481000u64 + index,
                (100 + index, format!("artifact-{:04}", index)),
            );
            let row = json!({"role":role,"kind":kind,"started_ns":1+start*1_000_000_000,"observed_ns":2+start*1_000_000_000,"deadline_ns":1+until*1_000_000_000,"transport_sequence":index,"body_sha256":body_sha});
            *seq += 1;
            row
        }
        fn absence(g: &mut GateFixture, seed: &Value, phase: &str, role: &str, row: &Value) {
            let req =
                json!({"operation":"get_artifact","tx_id_hex":seed["tx_id_hex"],"kind":"receipt"});
            put_json(
                &g.scratch,
                &mut g.files,
                &format!("publication-artifacts/collector-{phase}/request-{role}-receipt.json"),
                &req,
            );
            let body = fs::read(g.scratch.0.join(format!(
                "artifact-response-{:04}.raw",
                row["transport_sequence"].as_u64().unwrap()
            )))
            .unwrap();
            put_raw(
                &g.scratch,
                &mut g.files,
                &format!("publication-artifacts/collector-{phase}/response-{role}-receipt.raw"),
                &body,
            );
        }
        fn run(&mut self) -> ScanResult<()> {
            self.gate.auth.stages(
                &mut self.gate.files,
                &self.gate.scratch.0,
                &self.plan,
                &self.manifest,
                &self.gate.runtime,
                &self.freeze,
                &json!({"result":self.gate.result}),
            )
        }
    }
    #[test]
    fn v4_nineteen_stage_retained_public_file_admission() {
        let mut f = StageFixture::new();
        good(f.run());
        assert!(f.gate.files.is_empty());
        good(f.gate.auth.recheck());
        assert!(!f.gate.auth.source.wallet_directory.exists());
    }
    #[test]
    fn v4_stage_admission_rejects_missing_stages_guard_and_cached_phase() {
        for n in 0..5 {
            let mut f = StageFixture::new();
            match n {
                0 => {
                    f.gate.result["stages"]
                        .as_object_mut()
                        .unwrap()
                        .remove("victim_stop");
                }
                1 => f.gate.result["stages"]["replacement"]["step"] = json!("admit-v001"),
                2 => f
                    .gate
                    .mutate("collector-v001-before-restart-guard.json", |v| {
                        v["state"]["height"] = json!(100)
                    }),
                3 => f.gate.mutate(
                    "publication-artifacts/collector-after-loss/observations.json",
                    |v| v[0]["started_ns"] = json!(5_000_000_001u64),
                ),
                _ => f.gate.result["signed_prefix_height"] = json!(9),
            };
            assert!(f.run().is_err(), "PUBLIC_STAGES_{n}");
        }
    }
    fn public_result_fixture() -> PublicResult {
        PublicResult {
            schema: "cec-wallet-privacy-scan-result-v4",
            status: "PASS",
            run_id: "public".into(),
            export_report_sha256: "a".repeat(64),
            scanned_files: 1,
            scanned_bytes: 2,
            failed_public_file_index: None,
            matched: false,
            coverage_counts: BTreeMap::new(),
            unique_matchers: 1,
            history_kind: "native_signed_history",
            verified_height: 8,
            wallet_histories_unchanged: true,
            exclusions: vec![],
            publication_fixture_scope: None,
            publication_namespace_scope: None,
        }
    }
    #[test]
    fn v4_late_recheck_rewrites_pass_without_losing_tag_and_returns_original_error() {
        let s = Scratch::new();
        let source = s.write("held", b"public-before");
        let mut a = s.auth();
        good(a.hold(&source, 64, true, None));
        let mut result = public_result_fixture();
        let path = s.write("result.json", &good(encode_result(&result)));
        let mut output = OpenOptions::new().write(true).open(&path).unwrap();
        fs::write(&source, b"public-after").unwrap();
        let error = a.after_output(&mut result, &mut output).err().unwrap();
        assert_eq!(error.0, "CL4_INPUT_CHANGED");
        let v: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(v["schema"], "cec-wallet-privacy-scan-result-v4");
        assert_eq!(v["status"], "FAIL");
        assert_eq!(v["wallet_histories_unchanged"], false);
        assert!(v["collector_loss_namespace_scope"].is_string());
        assert!(v.get("publication_namespace_scope").is_none());
    }
    #[test]
    fn v4_result_wrapper_leaves_legacy_serialization_bytes_unchanged() {
        let mut result = public_result_fixture();
        for schema in [
            "cec-wallet-privacy-scan-result-v1",
            "cec-wallet-privacy-scan-result-v2",
            "cec-wallet-privacy-scan-result-v3",
        ] {
            result.schema = schema;
            let before = serde_json::to_vec_pretty(&result).unwrap();
            let wrapped: Value = serde_json::from_slice(&good(encode_result(&result))).unwrap();
            let mut old: Value = serde_json::from_slice(&before).unwrap();
            old["collector_loss_namespace_scope"] =
                wrapped["collector_loss_namespace_scope"].clone();
            assert_eq!(old, wrapped);
            assert_eq!(before, serde_json::to_vec_pretty(&result).unwrap());
            assert!(
                !String::from_utf8(before)
                    .unwrap()
                    .contains("collector_loss_namespace_scope")
            );
        }
    }
    #[test]
    fn v4_signed_prefix_is_not_later_stopped_height() {
        let mut f = StageFixture::new();
        good(signed_join(&f.gate.result["stages"], &f.gate.result, 8));
        f.gate.result["stages"]["signed_replay"]["height"] = json!(9);
        assert!(signed_join(&f.gate.result["stages"], &f.gate.result, 8).is_err());
    }
    fn export_fixture(inject: bool) -> (Scratch, Authorization, Plan, Value, Value, Reference) {
        let s = Scratch::new();
        let a = s.auth();
        let (mut p, _) = good(parse_plan(&serde_json::to_vec(&plan()).unwrap())).unwrap();
        p.export_directory = s.0.join("export");
        p.run_directory = s.0.join("run");
        p.history = History::Signed {
            directory: p.export_directory.join("verified-history/v000"),
            height: 1,
        };
        let mut files = BTreeMap::<String, String>::new();
        let core = json!({"public":"bytes"});
        let raw = json_raw(&core);
        let sha = hex::encode(Sha256::digest(&raw));
        let manifest = json!({"run_id":"public","public_files":["engine-genesis.json"],"immutable_files_sha256":{"engine-genesis.json":sha}});
        let processes = json!({"processes":[]});
        let mut names = vec![
            "engine-genesis.json".into(),
            "manifest-public.json".into(),
            "status.json".into(),
            "processes.json".into(),
            "verified-history/result.json".into(),
            "collector/result.json".into(),
        ];
        for r in ROLES {
            names.push(format!("metrics/{r}.json"));
            names.push(format!("verified-history/{r}-observer.log"));
            names.push(format!("verified-history/{r}/block-1.json"));
            names.push(format!("verified-history/{r}/commit-1.json"));
        }
        if inject {
            names.push(
                "collector/runtime/publication-artifacts/collector-payment-request.json".into(),
            );
        }
        for name in names {
            let raw = if name == "processes.json" {
                json_raw(&json!([]))
            } else {
                raw.clone()
            };
            s.write(&format!("export/{name}"), &raw);
            files.insert(name, hex::encode(Sha256::digest(&raw)));
        }
        let report = json!({"status":"PASS","private_key_scan":"PASS","run_id":"public","output":p.export_directory,"files_sha256":files});
        let report_raw = json_raw(&report);
        s.write("export/report.json", &report_raw);
        p.export_report_sha256 = hex::encode(Sha256::digest(report_raw));
        let reference = Reference {
            path: s.0.join("receipt.json"),
            sha256: sha,
        };
        good(a.recheck());
        (s, a, p, manifest, processes, reference)
    }
    #[test]
    fn v4_exact_positive_public_export_allowlist_and_private_injection() {
        let (_s, mut a, p, m, processes, reference) = export_fixture(false);
        good(a.export_allowlist(&p, &m, &processes, &reference));
        good(a.recheck());
        let (_s, mut a, p, m, processes, reference) = export_fixture(true);
        assert_eq!(
            a.export_allowlist(&p, &m, &processes, &reference)
                .err()
                .unwrap()
                .0,
            "CL4_EXPORT_POSITIVE_ALLOWLIST"
        );
    }
}
