//! Explicit test-only v3 authorization for the retained, closed R1 namespace fork.
//! No execution, wallet movement, database access, or native acceptance authority.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
const JSON_MAX: usize = 16 * 1024 * 1024;
const TOTAL_AUTH: usize = 256 * 1024 * 1024;
const P_SHA: &str = "c354923ec297b6f33a0f913c566e9b45797c84bceacd6a5f315b0be6b84d0125"; // Reviewed P readiness repair 41bc2c4.
const HELPER: &str = "e8f5168aae3c403dbcf3b192db6a1ff3e776b35b833aae55402e13d077f8a720";
const FIXTURE_BUILD: &str = "5ece27e7317c1967f8cb432f0263c038b552f0821d5762926393bba41486cef7";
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
    ClosedPublicationNamespaceFixture {
        runtime_directory: PathBuf,
        public_result: Reference,
        external_closeout: Reference,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanV3 {
    schema: String,
    run_directory: PathBuf,
    run_manifest_sha256: String,
    export_directory: PathBuf,
    export_report_sha256: String,
    wallets: Vec<WalletSource>,
    history: History,
    output_file: PathBuf,
    publication_namespace: Scope,
}
pub(super) fn parse_plan(raw: &[u8]) -> ScanResult<Option<(Plan, Scope)>> {
    let value: Value = check(serde_json::from_slice(raw), "R1_PLAN_JSON")?;
    if value["schema"] != "cec-wallet-privacy-scan-plan-v3" {
        return Ok(None);
    }
    strict_json(raw)?;
    let p: PlanV3 = check(serde_json::from_slice(raw), "R1_PLAN_FIELDS")?;
    need(
        !p.wallets.is_empty()
            && p.wallets.len() < 16
            && matches!(p.history, History::Signed { .. }),
        "R1_PLAN_SCOPE",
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
        p.publication_namespace,
    )))
}
fn exact(v: &Value, keys: &[&str]) -> ScanResult<()> {
    let o = v.as_object().ok_or(Failure("R1_OBJECT"))?;
    need(
        o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)),
        "R1_CLOSED_FIELDS",
    )
}
fn hash(v: &Value) -> ScanResult<String> {
    let mut raw = check(serde_json::to_vec(v), "R1_JSON")?;
    raw.push(b'\n');
    Ok(hex::encode(Sha256::digest(raw)))
}
fn integer(v: &Value, min: u64, max: u64) -> ScanResult<u64> {
    v.as_u64()
        .filter(|n| *n >= min && *n <= max)
        .ok_or(Failure("R1_INTEGER"))
}
fn decimal(value: &Value) -> ScanResult<u64> {
    let s = value.as_str().ok_or(Failure("R1_DECIMAL"))?;
    need(
        !s.is_empty()
            && s.len() <= 20
            && !s.starts_with('0')
            && s.bytes().all(|b| b.is_ascii_digit()),
        "R1_DECIMAL",
    )?;
    check(s.parse(), "R1_DECIMAL")
}
fn rows(v: &Value) -> ScanResult<&Vec<Value>> {
    v.as_array().ok_or(Failure("R1_ARRAY"))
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
        "R1_INPUT_IO",
    )?;
    let before = check(file.metadata(), "R1_INPUT_IO")?;
    need(
        before.is_file() && before.nlink() == 1 && before.len() <= maximum as u64,
        "R1_INPUT_BOUND",
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    check(
        (&mut file).take((maximum + 1) as u64).read_to_end(&mut raw),
        "R1_INPUT_IO",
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
            && identity(&before) == identity(&check(file.metadata(), "R1_INPUT_IO")?)
            && identity(&before) == identity(&check(fs::symlink_metadata(path), "R1_INPUT_IO")?),
        "R1_INPUT_CHANGED",
    )?;
    Ok(raw)
}
fn private_within(root: &Path, path: &Path, directory: bool) -> ScanResult<()> {
    within(root, path)?;
    let mut cursor = root.to_path_buf();
    private(&cursor, true)?;
    for part in check(path.strip_prefix(root), "R1_SCOPE")?.components() {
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
        .ok_or(Failure("R1_PROCESS_ID"))?;
    need(
        !check(
            Path::new("/proc").join(pid.to_string()).try_exists(),
            "R1_PROCESS_IO",
        )?,
        "R1_PROCESS_ACTIVE",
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
            lease_identity(&check(self.file.metadata(), "R1_LOCK_IO")?) == self.identity
                && lease_identity(&check(fs::symlink_metadata(&self.path), "R1_LOCK_IO")?)
                    == self.identity,
            "R1_LOCK_CHANGED",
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
            .ok_or(Failure("R1_READ_BOUND"))?;
        need(self.total <= TOTAL_AUTH, "R1_READ_BOUND")?;
        let digest: Id = Sha256::digest(raw.as_slice()).into();
        need(
            expected.is_none_or(|value| value == digest),
            "R1_HASH_MISMATCH",
        )?;
        self.held.push(Held {
            path: path.to_path_buf(),
            digest,
            maximum,
            private: owner_only,
            identity: lease_identity(&check(fs::symlink_metadata(path), "R1_INPUT_IO")?),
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
            "R1_LOCK_IO",
        )?;
        let meta = check(file.metadata(), "R1_LOCK_IO")?;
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
            "R1_LOCK_IDENTITY",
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
            "R1_NOT_STOPPED",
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
                lease_identity(&check(fs::symlink_metadata(&item.path), "R1_INPUT_IO")?)
                    == item.identity
                    && Sha256::digest(raw.as_slice()).as_slice() == item.digest,
                "R1_INPUT_CHANGED",
            )?;
        }
        for pid in &self.processes {
            absent_pid(pid)?;
        }
        need(
            !check(self.cgroup.try_exists(), "R1_CGROUP_IO")?,
            "R1_CGROUP_ACTIVE",
        )
    }
    pub(super) fn load(
        scope: Scope,
        root: &Path,
        plan: &Plan,
        manifest: &Value,
        plan_path: &Path,
        plan_hash: Id,
    ) -> ScanResult<Self> {
        let Scope::ClosedPublicationNamespaceFixture {
            runtime_directory: d,
            public_result,
            external_closeout,
        } = scope;
        let run = &plan.run_directory;
        let local = root.join(".local");
        need(
            d == run.join("evidence/ironwood-publication-namespace-01"),
            "R1_RUNTIME_PATH",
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
            "R1_MANIFEST",
        )?;
        let evidence = root
            .parent()
            .ok_or(Failure("R1_ROOT"))?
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
                "original_status",
                "recovery_status",
                "native_acceptance",
            ],
        )?;
        need(
            public["schema"] == "cec-ironwood-publication-namespace-public-result-v1"
                && public["status"] == "PASS"
                && public["run_id"] == manifest["run_id"]
                && public["manifest_sha256"] == plan.run_manifest_sha256
                && public["config_hash_hex"] == manifest["config_hash_hex"]
                && public["profile_id_hex"] == hex::encode(cec_crypto::reference_profile_id())
                && manifest["profile_id_hex"] == public["profile_id_hex"]
                && manifest["mode"] == "cec"
                && public["runtime_directory"].as_str() == d.to_str()
                && public["original_status"] == "PASS"
                && public["recovery_status"] == "PASS"
                && public["native_acceptance"] == "NOT_CLAIMED_BY_THIS_RECEIPT"
                && public["fixture_binary_sha256"] == HELPER,
            "R1_PUBLIC_CONTEXT",
        )?;
        for (key, name) in [
            ("runtime_plan", "runtime-plan.json"),
            ("publication_freeze", "publication-freeze.json"),
            ("private_result", "publication-closeout-private.json"),
            ("evidence_index", "publication-privacy-evidence-index.json"),
        ] {
            exact(&public[key], &["path", "sha256"])?;
            need(
                public[key]["path"].as_str() == d.join(name).to_str(),
                "R1_REFERENCE_PATH",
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
                fs::metadata(d.join("publication-privacy-evidence-index.json")),
                "R1_INDEX_IO",
            )?
            .len()
                <= 4 * 1024 * 1024,
            "R1_INDEX_BOUND",
        )?;
        let index = auth.reference(&public["evidence_index"], &d, true)?;
        exact(&index, &["schema", "run_id", "manifest_sha256", "files"])?;
        need(
            index["schema"] == "cec-publication-namespace-privacy-evidence-index-v1"
                && index["run_id"] == manifest["run_id"]
                && index["manifest_sha256"] == plan.run_manifest_sha256,
            "R1_INDEX_CONTEXT",
        )?;
        let mut files = BTreeMap::new();
        let mut previous = PathBuf::new();
        let indexed = rows(&index["files"])?;
        need(
            !indexed.is_empty() && indexed.len() <= 8192,
            "R1_INDEX_BOUND",
        )?;
        for row in indexed {
            exact(row, &["path", "sha256"])?;
            let path = PathBuf::from(field(row, "path")?);
            private_within(run, &path, false)?;
            need(path > previous, "R1_INDEX_ORDER")?;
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
            "R1_RUN_SENTINEL",
        )?;
        let marker = take_json(
            &mut auth,
            &mut files,
            &run.join("PUBLICATION-CONFLICT-TEST.json"),
        )?;
        need(
            marker
                == serde_json::json!({"schema":"cec-publication-conflict-test-v0","run_id":manifest["run_id"],"manifest_sha256":plan.run_manifest_sha256}),
            "R1_MARKER",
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
            "R1_RUNTIME_CONTEXT",
        )?;
        need(
            freeze["schema"] == "cec-publication-namespace-freeze-v1"
                && freeze["runtime_plan_sha256"] == public["runtime_plan"]["sha256"]
                && freeze["run_id"] == manifest["run_id"]
                && freeze["manifest_sha256"] == plan.run_manifest_sha256
                && freeze["config_hash"] == manifest["config_hash_hex"]
                && freeze["profile_id"] == "CEC-IRONWOOD-V3"
                && freeze["network_id"] == generated["network_id_hex"]
                && freeze["source_commit"] == RUNTIME_COMMIT,
            "R1_FREEZE_CONTEXT",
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
                && template["schema"] == "cec-publication-namespace-template-v1"
                && template["runtime_input_sha256"] == runtime["input_sha256"]
                && template["controller_sha256"] == freeze["controller_sha256"]
                && controller["run_id"] == manifest["run_id"]
                && controller["manifest_sha256"] == plan.run_manifest_sha256,
            "R1_ENTRY_JOIN",
        )?;
        need(
            before["schema"] == "cec-publication-entry-resources-v1"
                && before["resources"] == runtime["resources"],
            "R1_ENTRY_RESOURCES",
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
                "R1_LEASE_RELEASE",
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
                "R1_PHASE_HANDOFF",
            )?;
            integer(
                &reacquire["observed_ns"],
                integer(&hand["observed_ns"], 1, u64::MAX)?,
                u64::MAX,
            )?;
            if action == "seed" {
                let empty = serde_json::json!({"run_id":manifest["run_id"],"manifest_sha256":plan.run_manifest_sha256,"processes":[]});
                let mut raw = check(serde_json::to_vec_pretty(&empty), "R1_SEED_HISTORY_JSON")?;
                raw.push(b'\n');
                need(
                    hand["process_history_sha256"] == hex::encode(Sha256::digest(raw)),
                    "R1_SEED_EMPTY_HISTORY",
                )?;
            }
            if action == "inspect" {
                need(
                    hand["process_history_sha256"]
                        == hex::encode(auth.digest(&run.join("processes.json"))?),
                    "R1_STOPPED_HISTORY",
                )?;
            }
        }
        auth.census(&mut files, &d, &runtime, &result)?;
        auth.stages(&mut files, &d, plan, manifest, &runtime, &freeze, &result)?;
        need(files.is_empty(), "R1_UNDECLARED_INDEX_ENTRY")?;
        auth.recheck()?; // No fork/keyring bytes before complete closed admission.
        for (directory, names) in [
            (&auth.source.wallet_directory.clone(), vec!["wallet.age"]),
            (
                &auth.source.keyring_directory.clone(),
                vec!["identity.txt", "current-head", "writer.lock"],
            ),
        ] {
            private_within(&local, directory, true)?;
            let actual = check(fs::read_dir(directory), "R1_WALLET_IO")?
                .map(|r| check(r, "R1_WALLET_IO").map(|r| r.file_name()))
                .collect::<ScanResult<BTreeSet<_>>>()?;
            need(
                actual == names.iter().map(std::ffi::OsString::from).collect(),
                "R1_WALLET_FILES",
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
            .ok_or(Failure("R1_UNHELD_REFERENCE"))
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
                == serde_json::to_value(&pins).map_err(|_| Failure("R1_PINS"))?,
            "R1_SOURCES",
        )?;
        let mut runtime = BTreeMap::new();
        let mut declared = BTreeMap::new();
        for (path, pin) in &pins {
            self.hold(&root.join(path), 512 * 1024, false, Some(id(pin)?))?;
            if let Some(name) = path.strip_prefix("scripts/") {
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
                            .ok_or(Failure("R1_SOURCE_NAME"))?,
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
                == serde_json::to_value(runtime).map_err(|_| Failure("R1_PINS"))?
                && freeze["sources"]
                    == serde_json::to_value(declared).map_err(|_| Failure("R1_PINS"))?
                && freeze["controller_sha256"] == P_SHA,
            "R1_SOURCE_JOINS",
        )?;
        exact(&public["build_records"], &["fixture", "runtime"])?;
        need(
            public["build_records"]["fixture"]["sha256"] == FIXTURE_BUILD
                && public["build_records"]["runtime"]["sha256"] == RUNTIME_BUILD
                && freeze["fixture_build"] == public["build_records"]["fixture"]
                && input["build_freeze"] == public["build_records"]["runtime"]
                && freeze["fixture_helper"]["sha256"] == HELPER,
            "R1_BUILD_PINS",
        )?;
        let evidence = root
            .parent()
            .ok_or(Failure("R1_ROOT"))?
            .join("cec-support/evidence");
        let build = self.reference(&public["build_records"]["fixture"], &evidence, false)?;
        self.reference(&public["build_records"]["runtime"], &evidence, false)?;
        need(
            build["schema"] == "cec-ironwood-publication-conflict-helper-build-v2"
                && build["binary"]["sha256"] == HELPER
                && build["binary"]["path"] == freeze["fixture_helper"]["path"]
                && build["production_runtime_checkpoint"] == RUNTIME_COMMIT
                && build["source_checkpoint"] == RUNTIME_COMMIT
                && build["qualified_runtime_source_reference"] == input["build_freeze"],
            "R1_BUILD_CONTEXT",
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
            c["schema"] == "cec-ironwood-publication-namespace-external-closeout-v1"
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
            "R1_EXTERNAL_CLOSEOUT",
        )?;
        let unit = field(c, "unit")?;
        let name = unit
            .strip_prefix("cec-ram-publication-r1-")
            .and_then(|v| v.strip_suffix(".service"))
            .ok_or(Failure("R1_UNIT"))?;
        need(
            !name.is_empty()
                && name.len() <= 48
                && name.as_bytes()[0].is_ascii_alphanumeric()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "R1_UNIT",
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
            "R1_UNIT_CONTEXT",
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
            "R1_SERVICE_IDENTITY",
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
            private["schema"] == "cec-publication-namespace-closeout-v1"
                && private["status"] == "STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE"
                && private["result"]["schema"] == "cec-publication-namespace-result-v1"
                && private["result"]["status"] == "STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE"
                && private["result"]["native_R1_acceptance"] == "NOT_CLAIMED"
                && private["result"]["cleanup"] == serde_json::json!([])
                && private["result"]["original"]["status"] == "PASS"
                && private["result"]["recovery"]["status"] == "PASS"
                && private["result"]["stages"]["normal_stop"]
                    == serde_json::json!({"status":"STOPPED","ordinary_zero_exit":true})
                && private["whole_tree"]["only_outer_and_wrapper_ancestors_live"] == true
                && private["whole_tree"]["external_unit_and_cgroup_absence"]
                    == "REQUIRED_AFTER_WRAPPER_EXIT"
                && private["whole_tree"]["identities"] == c["recorded_child_census"],
            "R1_STAGE_CLOSEOUT",
        )?;
        let census = rows(&c["recorded_child_census"])?;
        need(
            !census.is_empty()
                && census.len() <= 1536
                && private["whole_tree"]["identities_absent"] == census.len(),
            "R1_CENSUS_BOUND",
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
                "R1_TERMINAL_CENSUS",
            )?;
            self.retained
                .insert(pid, (ticks, field(row, "label")?.to_owned()));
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
                && rows(&processes["processes"])?.len() == 8,
            "R1_DAEMON_HISTORY",
        )?;
        let roles = rows(&processes["processes"])?
            .iter()
            .map(|r| Ok((field(r, "operator")?, field(r, "kind")?)))
            .collect::<ScanResult<BTreeSet<_>>>()?;
        let expected = ROLES
            .iter()
            .flat_map(|r| [(*r, "node"), (*r, "engine")])
            .collect::<BTreeSet<_>>();
        need(roles == expected, "R1_NATIVE_ROLE_CENSUS")?;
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
                "R1_ORDINARY_DAEMON_STOP",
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
        for item in check(fs::read_dir(d), "R1_CENSUS_IO")? {
            let p = check(item, "R1_CENSUS_IO")?.path();
            let n = p
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(Failure("R1_CENSUS_PATH"))?;
            if n.starts_with("process-") || n.starts_with("terminal-") {
                need(n.ends_with(".json"), "R1_CENSUS_PATH")?;
                actual.insert(p);
            }
        }
        let census = rows(&result["whole_tree"]["identities"])?;
        need(actual.len() == 2 * census.len(), "R1_PAIR_CENSUS")?;
        let mut seen = BTreeSet::new();
        let mut native = BTreeMap::new();
        for path in actual.iter().filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("process-"))
        }) {
            let original = take_json(self, files, path)?;
            let name = path
                .file_name()
                .ok_or(Failure("R1_CENSUS_PATH"))?
                .to_string_lossy()
                .replacen("process-", "terminal-", 1);
            let terminal_path = d.join(name);
            need(actual.contains(&terminal_path), "R1_TERMINAL_MISSING")?;
            let terminal = take_json(self, files, &terminal_path)?;
            for k in ["pid", "start_ticks", "parent_pid", "boot_id", "label"] {
                need(original[k] == terminal[k], "R1_TERMINAL_IDENTITY")?;
            }
            need(
                terminal["reaped"] == true
                    && terminal["identity_absent"] == true
                    && terminal["exit_code"] == 0
                    && terminal.get("cleanup_error").is_none()
                    && terminal["boot_id"] == runtime["clock"]["boot_id"]
                    && seen.insert(integer(&terminal["pid"], 2, i32::MAX as u64)?),
                "R1_TERMINAL_STATE",
            )?;
            native.insert(field(&terminal,"label")?.to_owned(), serde_json::json!({"pid":terminal["pid"],"start_ticks":terminal["start_ticks"],"parent_pid":terminal["parent_pid"]}));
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
                "R1_CENSUS_JOIN",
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
                "R1_DIRECT_CHILD_JOIN",
            )?;
        }
        for kind in ["node", "engine"] {
            for role in ROLES {
                self.native_identities.push(
                    native
                        .remove(&format!("{role}-{kind}"))
                        .ok_or(Failure("R1_MISSING_NATIVE_IDENTITY"))?,
                );
            }
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)] // Run, runtime and fixture identities remain distinct.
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
        exact(
            stages,
            &[
                "seed",
                "observation",
                "artifact_verification",
                "signed_replay",
                "normal_stop",
                "inspection",
            ],
        )?;
        let seed_input = take_json(self, files, &d.join("publication-seed-input.json"))?;
        need(
            freeze["seed_input_sha256"]
                == hex::encode(self.digest(&d.join("publication-seed-input.json"))?),
            "R1_SEED_INPUT",
        )?;
        let a = d.join("publication-artifacts");
        let pre = take_json(self, files, &a.join("pre-state.json"))?;
        let prehash = hex::encode(self.digest(&a.join("pre-state.json"))?);
        need(
            pre["schema"] == "cec-publication-conflict-pre-state-v0"
                && pre["run_id"] == manifest["run_id"]
                && pre["manifest_sha256"] == plan.run_manifest_sha256,
            "R1_PRESTATE",
        )?;
        let mut seed = Value::Null;
        let mut verify = Value::Null;
        for (action, key) in [
            ("seed", "seed"),
            ("verify", "artifact_verification"),
            ("inspect", "inspection"),
        ] {
            let job = take_json(self, files, &a.join(format!("{action}-job.json")))?;
            let v = take_json(self, files, &a.join(format!("{action}-result.json")))?;
            need(
                job["schema"] == "cec-publication-conflict-fixture-v0"
                    && job["action"] == action
                    && job["run"].as_str() == plan.run_directory.to_str()
                    && job["run_id"] == manifest["run_id"]
                    && job["manifest_sha256"] == plan.run_manifest_sha256
                    && job["output"].as_str() == a.join(format!("{action}-result.json")).to_str()
                    && job["artifact_directory"].as_str() == a.to_str()
                    && v == stages[key]
                    && v["status"] == "PASS"
                    && v["schema"] == "cec-publication-conflict-fixture-result-v0"
                    && v["action"] == action
                    && v["run_id"] == manifest["run_id"]
                    && v["manifest_sha256"] == plan.run_manifest_sha256
                    && v["config_hash_hex"] == manifest["config_hash_hex"]
                    && v["pre_state_sha256"] == prehash,
                "R1_FIXTURE_CONTEXT",
            )?;
            for k in [
                "exactly_one_overlapping_nullifier",
                "real_input_overlap_seed_evidence",
                "no_receipt_constructed",
            ] {
                need(v[k] == true, "R1_GENUINE_FIXTURE")?;
            }
            need(
                v["tree_size"] == 2
                    && v["scope"] == "preseeded_partial_conflict_publication"
                    && v["tx_id_hex"] != v["conflicting_tx_id_hex"],
                "R1_GENUINE_FIXTURE",
            )?;
            if action == "seed" {
                for k in ["sender", "recipient", "amount", "conflicting_amount"] {
                    need(job[k] == seed_input[k], "R1_SEED_JOB")?;
                }
                need(
                    job.get("expected_pre_state_sha256").is_none()
                        && v["wallet_input_locks_and_exact_payments_persisted"] == true
                        && v["conflicting_nonoverlap_reservation_retained"] == true
                        && v["native_engine_started"] == false
                        && v["seed_publisher"] == "v000"
                        && v["seed_conflicting_reserve_operator"] == "v003"
                        && v["seed_reserve_operators"]
                            == serde_json::json!(["v000", "v001", "v002"]),
                    "R1_SEED",
                )?;
                seed = v;
            } else {
                need(
                    job["expected_pre_state_sha256"] == prehash
                        && ["sender", "recipient", "amount", "conflicting_amount"]
                            .iter()
                            .all(|k| job.get(*k).is_none()),
                    "R1_READ_ONLY_JOB",
                )?;
                for k in [
                    "tx_id_hex",
                    "payment_sha256",
                    "payment_bytes",
                    "conflicting_tx_id_hex",
                    "conflicting_payment_sha256",
                    "conflicting_payment_bytes",
                    "rc_sha256",
                    "rc_bytes",
                    "operator_signer_indexes",
                    "root_hex",
                    "tree_size",
                ] {
                    need(v[k] == seed[k], "R1_FIXTURE_JOIN")?;
                }
                if action == "verify" {
                    need(
                        v["native_T_and_U_proofs_rc_and_all_four_own_votes_verified"] == true,
                        "R1_NATIVE_ARTIFACTS",
                    )?;
                    verify = v;
                } else {
                    need(
                        v["genesis_monetary_state_exact"] == true
                            && v["verified_live_artifacts"] == verify["validators"]
                            && rows(&v["validators"])?.len() == 4,
                        "R1_INSPECTION",
                    )?;
                    for (role, row) in ROLES.iter().zip(rows(&v["validators"])?) {
                        need(
                            row["operator"] == *role
                                && row["reserve_count"] == 1
                                && row["signer_index"] == seed["operator_signer_indexes"][*role]
                                && row["conflicting_partial_operator"] == (*role == "v003")
                                && row["u_nonoverlap_reservation_retained"]
                                    == if *role == "v003" {
                                        Value::Bool(true)
                                    } else {
                                        Value::Null
                                    },
                            "R1_STOPPED_RESERVE",
                        )?;
                        for k in [
                            "original_complete_reserve_history_and_vote_records_unchanged",
                            "original_signed_reserve_vote_unchanged",
                            "own_publication_retained",
                            "exact_T_certified_ownership",
                            "no_receipt",
                            "no_checkpoint_entry",
                            "continuity_unchanged",
                        ] {
                            need(row[k] == true, "R1_STOPPED_HISTORY")?;
                        }
                        need(
                            result["stopped_heights"][*role] == row["height"],
                            "R1_STOPPED_HEIGHT",
                        )?;
                    }
                }
            }
        }
        for (name, key) in [
            ("exact-payment.bin", "payment_sha256"),
            (
                "exact-conflicting-payment.bin",
                "conflicting_payment_sha256",
            ),
            ("exact-rc.bin", "rc_sha256"),
        ] {
            let p = a.join(name);
            take(self, files, &p, 65536)?;
            need(
                seed[key] == hex::encode(self.digest(&p)?) && pre[key] == seed[key],
                "R1_ARTIFACT_HASH",
            )?;
        }
        need(rows(&verify["validators"])?.len() == 4, "R1_FOUR_VOTES")?;
        for (role, row) in ROLES.iter().zip(rows(&verify["validators"])?) {
            need(
                row["operator"] == *role
                    && row["strict_own_publish_signature"] == "PASS"
                    && row["signer_index"] == seed["operator_signer_indexes"][*role],
                "R1_OWN_VOTE",
            )?;
            for (kind, key) in [
                ("payment", "payment_sha256"),
                ("reservation_certificate", "rc_sha256"),
                ("publish_vote", "publish_vote_sha256"),
            ] {
                let path = a.join(format!("api-{role}-{kind}.bin"));
                take(self, files, &path, 65536)?;
                need(
                    row[key] == hex::encode(self.digest(&path)?),
                    "R1_API_ARTIFACT",
                )?;
                if kind != "publish_vote" {
                    need(row[key] == seed[key], "R1_API_SEEDED_ARTIFACT")?;
                }
            }
        }
        let replay = &stages["signed_replay"];
        let History::Signed { height, .. } = &plan.history else {
            return Err(Failure("R1_SIGNED_HISTORY"));
        };
        need(
            replay["status"] == "PASS"
                && replay["validators"] == 4
                && replay["verified"]["status"] == "VERIFIED_SIGNED_FULL_REPLAY"
                && replay["height"] == *height
                && result["signed_prefix_height"] == *height
                && replay["verified"]["root_hex"] == seed["root_hex"]
                && replay["verified"]["tree_size"] == seed["tree_size"],
            "R1_SIGNED_REPLAY",
        )?;
        self.observation(files, d, runtime, result, &seed)
    }
    fn observation(
        &mut self,
        files: &mut BTreeMap<PathBuf, Id>,
        d: &Path,
        runtime: &Value,
        result: &Value,
        seed: &Value,
    ) -> ScanResult<()> {
        let arm = take_json(self, files, &d.join("publication-arm.json"))?;
        let ready = take_json(self, files, &d.join("publication-native-readiness.json"))?;
        need(
            arm["schema"] == "cec-publication-declaration-arm-v1"
                && arm["clock"] == runtime["clock"]
                && arm["deadlines"] == result["deadlines"],
            "R1_ARM",
        )?;
        let ns = integer(&arm["deadlines"]["arm_ns"], 1, u64::MAX - 360_000_000_000)?;
        for (k, seconds) in [
            ("arm_ns", 0),
            ("gate_ready_ns", 5),
            ("node_ready_ns", 45),
            ("pre_deadline_ns", 59),
            ("release_ns", 60),
            ("release_observed_ns", 65),
            ("observation_end_ns", 125),
            ("verify_end_ns", 155),
            ("replay_end_ns", 245),
            ("native_stop_ns", 290),
            ("inspect_end_ns", 350),
            ("gate_end_ns", 360),
        ] {
            need(
                arm["deadlines"][k] == ns + seconds * 1_000_000_000,
                "R1_FIXED_DEADLINES",
            )?;
        }
        for role in ROLES {
            integer(&ready[role]["observed_ns"], ns, ns + 45_000_000_000)?;
            let h = &ready[role]["health"];
            need(
                h["ready"] == true
                    && h["signing_halted"] == false
                    && h["reserve_count"] == 1
                    && h["config_hash_hex"] == runtime["input"]["config_hash_hex"]
                    && h["profile_id_hex"]
                        == runtime["input"]["profile_identity"]["profile_id_hex"],
                "R1_READY_HEALTH",
            )?;
            integer(&h["height"], 2, 4096)?;
        }
        let gate_ready = integer(&result["gate_ready_observed_ns"], ns, ns + 5_000_000_000)?;
        integer(&result["node_start_ns"], gate_ready, ns + 45_000_000_000)?;
        let live = take_json(self, files, &d.join("delivery-v000-release.json"))?;
        let evidence = take_json(self, files, &d.join("delivery-release-evidence.json"))?;
        need(
            evidence["schema"] == "cec-publication-delivery-release-evidence-v1"
                && evidence["gate_event"] == live
                && evidence["runtime_plan_sha256"]
                    == hex::encode(self.digest(&d.join("runtime-plan.json"))?),
            "R1_RELEASE_EVIDENCE",
        )?;
        need(
            live["clock"] == runtime["clock"]
                && live["scheduled_release_ns"] == ns + 60_000_000_000
                && live["release_count"] == 1
                && evidence["route_plan_sha256"] == hash(&runtime["routes"])?
                && evidence["context"] == runtime["routes"]["context"]
                && result["release"]["adapter"]["input_sha256"] == evidence["input_sha256"]
                && result["release"]["adapter"]["evidence_sha256"]
                    == hex::encode(self.digest(&d.join("delivery-release-evidence.json"))?),
            "R1_RELEASE_JOIN",
        )?;
        let released = integer(
            &live["actual_release_ns"],
            ns + 60_000_000_000,
            ns + 65_000_000_000,
        )?;
        need(
            result["release"]["adapter"]["actual_release_ns"] == released
                && rows(&live["events"])?.len() == 2
                && live["events"][0]["event"] == "ARMED"
                && live["events"][1]
                    == serde_json::json!({"event":"RELEASED","observed_ns":released}),
            "R1_ACTUAL_RELEASE",
        )?;
        let internal = integer(&live["events"][0]["observed_ns"], ns, gate_ready)?;
        need(
            result["release"]["actual_gate_interval_ns"] == released - internal,
            "R1_ACTUAL_GATE_INTERVAL",
        )?;
        let routes = rows(&runtime["routes"]["routes"])?;
        let selected: Vec<usize> = routes
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r["namespace"] == "v000" && r["direction"] == "egress" && r["service"] == "cec_peer"
            })
            .map(|(i, _)| i)
            .collect();
        need(
            selected.len() == 3 && live["route_indices"] == serde_json::json!(selected),
            "R1_THREE_ROUTES",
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
        let declaration = serde_json::json!({"schema":"cec-publication-delivery-input-v1","sources":sources,
            "runtime_plan_sha256":hex::encode(self.digest(&d.join("runtime-plan.json"))?),"route_plan_sha256":hash(&runtime["routes"])?,
            "context":runtime["routes"]["context"],"route_indices":selected,"clock":runtime["clock"],"start_ns":ns,
            "ready_ns":ns+5_000_000_000u64,"release_ns":ns+60_000_000_000u64,"end_ns":ns+360_000_000_000u64,"max_connections":256});
        need(
            evidence["input_sha256"] == hash(&declaration)?
                && evidence["sources"] == declaration["sources"],
            "R1_ADAPTER_DECLARATION",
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
                            n >= ready["v000"]["observed_ns"].as_u64().unwrap_or(u64::MAX)
                                && n < ns + 60_000_000_000
                        })
                }),
                "R1_POST_READY_BLOCK",
            )?;
        }
        for role in ["v000", "v001", "v002", "v003", "client"] {
            let input = take_json(self, files, &d.join(format!("delivery-{role}-input.json")))?;
            let base = if role == "v000" {
                &input["forwarder"]
            } else {
                &input
            };
            let row = take_json(self, files, &d.join(format!("delivery-{role}-ready.json")))?;
            let final_row =
                take_json(self, files, &d.join(format!("delivery-{role}-result.json")))?;
            need(
                base["participant"] == role
                    && base["plan"] == runtime["routes"]
                    && row["participant"] == role
                    && final_row["participant"] == role
                    && final_row["status"] == "STOPPED"
                    && final_row["error"].is_null()
                    && final_row["all_owned_sockets_closed"] == true
                    && final_row["input_sha256"]
                        == hex::encode(
                            self.digest(&d.join(format!("delivery-{role}-input.json")))?,
                        ),
                "R1_DELIVERY_ROLE",
            )?;
            let pid = integer(&row["pid"], 2, i32::MAX as u64)?;
            let (ticks, label) = self
                .retained
                .get(&pid)
                .ok_or(Failure("R1_DELIVERY_RETAINED_IDENTITY"))?;
            need(
                label == &format!("delivery-{role}")
                    && row["input_sha256"] == final_row["input_sha256"]
                    && row["namespace"] == base["namespace"]
                    && final_row["namespace"] == base["namespace"],
                "R1_DELIVERY_RETAINED_IDENTITY",
            )?;
            if role == "v000" {
                need(
                    live["process"]["pid"] == pid
                        && live["process"]["start_ticks"] == *ticks
                        && live["process"]["boot_id"] == runtime["clock"]["boot_id"]
                        && live["input_sha256"] == final_row["input_sha256"]
                        && live["gate_declaration_sha256"] == hash(&input["gate"])?
                        && live["namespace"] == base["namespace"]
                        && live["context"] == runtime["routes"]["context"],
                    "R1_GATE_PROCESS_JOIN",
                )?;
            }
            zero_swap(&final_row["swap_before"])?;
            zero_swap(&final_row["swap_after"])?;
            if role == "v000" {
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
                    "R1_LIVE_FINAL_CONSISTENCY",
                )?;
            }
        }
        let delivery = take_json(self, files, &d.join("delivery-census.json"))?;
        need(
            !rows(&delivery)?.is_empty() && rows(&delivery)?.len() <= 1536,
            "R1_DELIVERY_CENSUS",
        )?;
        let o = d.join("publication-observation");
        let input = take_json(self, files, &o.join("input.json"))?;
        let authenticated = take_json(self, files, &o.join("authenticated-release.json"))?;
        let report = take_json(self, files, &o.join("result.json"))?;
        take(self, files, &o.join("original-source.py"), 65536)?;
        need(
            hex::encode(self.digest(&o.join("original-source.py"))?)
                == pins()?["crates/cec-lab/tests/publication_availability.py"],
            "R1_ORIGINAL_SOURCE",
        )?;
        need(
            input["schema"] == "cec-publication-recovery-input-v1"
                && input["tx_id"] == seed["tx_id_hex"]
                && input["release_ns"] == ns + 60_000_000_000
                && authenticated["input_sha256"]
                    == hex::encode(self.digest(&o.join("input.json"))?)
                && authenticated["context"] == input["context"]
                && authenticated["actual_release_ns"] == released
                && authenticated["evidence_sha256"]
                    == result["release"]["adapter"]["evidence_sha256"]
                && report == result["stages"]["observation"]
                && report["original"] == result["original"]
                && report["recovery"] == result["recovery"],
            "R1_OBSERVER_CONTEXT",
        )?;
        exact(
            &input["context"],
            &[
                "run_id",
                "network_id",
                "config_hash",
                "profile_id",
                "manifest_sha256",
                "source_commit",
                "runtime_plan_sha256",
                "route_plan_sha256",
                "seed_state_sha256",
                "process_identity_sha256",
                "boot_id",
                "time_namespace",
            ],
        )?;
        let freeze = strict_json(&snapshot(&d.join("publication-freeze.json"), 65536, true)?)?;
        for key in [
            "run_id",
            "network_id",
            "config_hash",
            "profile_id",
            "manifest_sha256",
            "source_commit",
            "runtime_plan_sha256",
        ] {
            need(
                input["context"][key] == freeze[key],
                "R1_DISTINCT_OBSERVER_CONTEXT",
            )?;
        }
        need(
            input["context"]["route_plan_sha256"] == hash(&runtime["routes"])?
                && input["context"]["seed_state_sha256"] == seed["pre_state_sha256"]
                && input["context"]["process_identity_sha256"]
                    == hash(&Value::Array(self.native_identities.clone()))?
                && input["context"]["boot_id"] == runtime["clock"]["boot_id"]
                && input["context"]["time_namespace"].as_str()
                    == runtime["clock"]["time_namespace"]
                        .as_u64()
                        .map(|n| n.to_string())
                        .as_deref()
                && input["pre_deadline_ns"] == ns + 59_000_000_000u64
                && input["work_deadline_ns"] == ns + 125_000_000_000u64
                && authenticated["scheduled_release_ns"] == ns + 60_000_000_000u64,
            "R1_OBSERVER_BOUND_CONTEXT",
        )?;
        for (scope, key, limit, bytes) in [
            ("pre-release", "pre_release", 16, 2 * 1024 * 1024),
            ("original", "original", 480, 32 * 1024 * 1024),
            ("recovery", "recovery", 496, 32 * 1024 * 1024),
        ] {
            let dir = o.join(scope);
            let r = take_json(self, files, &dir.join("result.json"))?;
            need(
                r == report[key] && r["status"] == "PASS",
                "R1_LITERAL_OBSERVATION",
            )?;
            let calls = integer(&r["calls"], 16, limit)?;
            need(calls % 16 == 0, "R1_CALL_CENSUS")?;
            if scope == "pre-release" {
                need(
                    calls == 16 && r["artifacts"] == 5 && r["receipt_absent_on_all_four"] == true,
                    "R1_PRE_DISTRIBUTION",
                )?;
            }
            integer(
                &r["rounds"],
                1,
                if scope == "recovery" {
                    31
                } else if scope == "original" {
                    30
                } else {
                    1
                },
            )?;
            let mut total = 0;
            for n in 1..=calls {
                let meta = take_json(self, files, &dir.join(format!("call-{n:04}.json")))?;
                let raw = take(self, files, &dir.join(format!("call-{n:04}.raw")), 65536)?;
                need(
                    meta["response_bytes"] == raw.len()
                        && ROLES.contains(&field(&meta, "role")?)
                        && [
                            "payment",
                            "reservation_certificate",
                            "publish_vote",
                            "receipt",
                        ]
                        .contains(&field(&meta, "kind")?),
                    "R1_CALL_CONTEXT",
                )?;
                let start = integer(
                    &meta["started_ns"],
                    if scope == "pre-release" { ns } else { released },
                    released + 60_000_000_000,
                )?;
                integer(&meta["finished_ns"], start, start + 1_000_000_000)?;
                total += raw.len();
            }
            need(
                r["response_bytes"] == total && total <= bytes,
                "R1_RESPONSE_BUDGET",
            )?;
            let expected: BTreeSet<_> = (1..=calls)
                .flat_map(|n| [format!("call-{n:04}.json"), format!("call-{n:04}.raw")])
                .collect();
            let actual = check(fs::read_dir(&dir), "R1_CALL_IO")?
                .map(|p| {
                    check(p, "R1_CALL_IO").map(|p| p.file_name().to_string_lossy().into_owned())
                })
                .collect::<ScanResult<Vec<_>>>()?
                .into_iter()
                .filter(|n| n.starts_with("call-"))
                .collect::<BTreeSet<_>>();
            need(actual == expected, "R1_RETAINED_CALL_CENSUS")?;
        }
        Ok(())
    }
}
fn take(
    auth: &mut Authorization,
    files: &mut BTreeMap<PathBuf, Id>,
    path: &Path,
    max: usize,
) -> ScanResult<Zeroizing<Vec<u8>>> {
    let expected = files.remove(path).ok_or(Failure("R1_INDEX_MISSING"))?;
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
        "R1_ZERO_SWAP",
    )
}
fn pins() -> ScanResult<BTreeMap<&'static str, &'static str>> {
    Ok([
        ("scripts/ironwood-publication-namespace.py", P_SHA),
        (
            "scripts/ironwood-native-namespace-smoke.py",
            "5e01d1e7d27b5ee7df0526c8f45aa1bd646129544b71ed03e96a41d1a2e9d068",
        ),
        (
            "scripts/cec-net-delivery-gate.py",
            "99b2904bbb580c45508df1cb6908e570895c75a2a83374c96ae9f02be7326cda",
        ),
        (
            "scripts/cec-publication-delivery-adapter.py",
            "67db0f6a5b51f7e2dd5f3b7fa92f81c5e3334fb0f8045d0a3e39f6d703992840",
        ),
        (
            "scripts/cec-publication-recovery-observer.py",
            "97e360eb5c264471762bb3cc20fd5722d702f77296137d1278f9fe981020cdb6",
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
            "2015901f42a26960aca6b66aee43b7e9ee1ef827389de06d0d62a050c2bc94b8",
        ),
        (
            "crates/cec-lab/examples/ironwood_publication_conflict_fixture.rs",
            "89ce2a8837c64c7dd0197153da29b471d50a502c2486326caa98d577101ca97f",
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
                        .ok_or_else(|| E::custom("R1_NONFINITE"))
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
                            return Err(serde::de::Error::custom("R1_DUPLICATE_KEY"));
                        }
                    }
                    Ok(Strict(Value::Object(m)))
                }
            }
            d.deserialize_any(Visitor)
        }
    }
    check(serde_json::from_slice::<Strict>(raw), "R1_JSON").map(|v| v.0)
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
            let p =
                std::env::temp_dir().join(format!("cec-r1-privacy-public-{}", hex::encode(nonce)));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
        fn write(&self, name: &str, raw: &[u8]) -> PathBuf {
            let p = self.0.join(name);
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
            let unit = "cec-ram-publication-r1-public-fixture.service";
            let uid = unsafe { libc::geteuid() };
            let group = format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}");
            let boot = "11111111-1111-1111-1111-111111111111";
            let census:Vec<Value>=(0..8).map(|n|json!({"pid":2147483500u64+n,"start_ticks":100+n,"boot_id":boot,"label":format!("v{:03}-{}",n/2,if n%2==0{"node"}else{"engine"}),"exit_code":0,"identity_absent":true})).collect();
            let runtime = json!({"resources":{"cgroup":group},"clock":{"boot_id":boot}});
            let reference = Reference {
                path: "/public/result.json".into(),
                sha256: "a".repeat(64),
            };
            let public = json!({"run_id":"a".repeat(32),"manifest_sha256":"b".repeat(64),"runtime_plan":{"sha256":"c".repeat(64)},"private_result":{"path":"/public/private.json","sha256":"d".repeat(64)}});
            let process = json!({"pid":2147483600u64,"start_ticks":99,"parent_pid":2});
            let probe = json!({"pid":2147483601u64,"start_ticks":101,"parent_pid":2147483600u64,"exit_code":0,"reaped":true,"identity_absent":true});
            let entry = json!({"process":process,"cgroup":group,"invocation_id":"e".repeat(32),"service":{"properties":{"Id":unit,"ControlGroup":group,"InvocationID":"e".repeat(32),"MainPID":"2147483600","MemorySwapMax":"0","ActiveState":"active","SubState":"running"},"probe":probe}});
            let result = json!({"schema":"cec-publication-namespace-closeout-v1","status":"STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE",
                "result":{"schema":"cec-publication-namespace-result-v1","status":"STAGES_COMPLETE_NO_NATIVE_ACCEPTANCE","native_R1_acceptance":"NOT_CLAIMED","cleanup":[],"original":{"status":"PASS"},"recovery":{"status":"PASS"},"stages":{"normal_stop":{"status":"STOPPED","ordinary_zero_exit":true}}},
                "whole_tree":{"identities":census,"identities_absent":8,"only_outer_and_wrapper_ancestors_live":true,"external_unit_and_cgroup_absence":"REQUIRED_AFTER_WRAPPER_EXIT","live_cgroup_pids":[2147483600u64]}});
            let processes = json!({"run_id":public["run_id"],"manifest_sha256":public["manifest_sha256"],"processes":census.iter().map(|r|json!({"pid":r["pid"],"start_ticks":r["start_ticks"].as_u64().unwrap().to_string(),"operator":r["label"].as_str().unwrap().split('-').next().unwrap(),"kind":r["label"].as_str().unwrap().split('-').nth(1).unwrap(),"terminal":"EXIT_OBSERVED","exit_code":0})).collect::<Vec<_>>()});
            let closed = json!({"schema":"cec-ironwood-publication-namespace-external-closeout-v1","status":"PASS","case_status":"PASS","run_id":public["run_id"],"manifest_sha256":public["manifest_sha256"],"public_result":{"path":reference.path,"sha256":reference.sha256},"private_result":public["private_result"],"runtime_plan_sha256":public["runtime_plan"]["sha256"],"unit":unit,"invocation_id":entry["invocation_id"],"cgroup":group,"observed_boot_id":boot,"outer_launcher_pid":2147483602u64,"unit_properties":{"MainPID":"0","ControlGroup":"","LoadState":"not-found","ActiveState":"inactive","SubState":"dead"},"exact_unit_and_cgroup_absent":true,"outer_launcher_pid_absent":true,"controller_pid_absent":true,"service_probe_pid_absent":true,"all_retained_children_absent":true,"recorded_child_census":census});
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
    #[test]
    fn r1_closed_admission_accepts_actual_identity_shapes_without_invented_ancestry() {
        let s = Scratch::new();
        let mut auth = s.auth();
        let f = Closed::fixture();
        f.check(&mut auth)
            .unwrap_or_else(|e| panic!("PUBLIC_CLOSED_FIXTURE_{}", e.0));
        assert_eq!(auth.processes.len(), 12);
        assert!(auth.recheck().is_ok());
        assert!(f.closed.get("outer_launcher_start_ticks").is_none());
        assert!(!auth.source.wallet_directory.exists()); // Closure admission does not open wallets.
    }
    #[test]
    fn r1_closed_admission_rejects_failed_partial_and_stale_records() {
        for case in 0..13 {
            let s = Scratch::new();
            let mut a = s.auth();
            let mut f = Closed::fixture();
            match case {
                0 => f.result["result"]["original"]["status"] = json!("FAIL"),
                1 => f.result["result"]["recovery"]["status"] = json!("FAIL"),
                2 => f.result["status"] = json!("FAIL"),
                3 => f.result["result"]["cleanup"] = json!(["PUBLIC_ERROR"]),
                4 => f.closed["exact_unit_and_cgroup_absent"] = json!(false),
                5 => f.closed["unit_properties"]["MainPID"] = json!("123"),
                6 => f.closed["invocation_id"] = json!("f".repeat(32)),
                7 => f.probe["reaped"] = json!(false),
                8 => f.closed["private_result"]["sha256"] = json!("f".repeat(64)),
                9 => f.closed["recorded_child_census"][0]["exit_code"] = json!(1),
                10 => f.processes["processes"][0]["start_ticks"] = json!("999"),
                11 => {
                    f.result["result"]["stages"]["normal_stop"]["ordinary_zero_exit"] = json!(false)
                }
                _ => {
                    f.closed["schema"] =
                        json!("cec-ironwood-publication-conflict-external-closeout-v1")
                }
            }
            assert!(f.check(&mut a).is_err(), "CASE_{case}");
        }
    }
    #[test]
    fn r1_live_pid_old_service_prefix_and_duplicate_census_reject() {
        for case in 0..4 {
            let s = Scratch::new();
            let mut a = s.auth();
            let mut f = Closed::fixture();
            match case {
                0 => f.closed["outer_launcher_pid"] = json!(std::process::id()),
                1 => f.closed["unit"] = json!("cec-publication-r1-public-fixture.service"),
                2 => {
                    f.closed["recorded_child_census"][1] =
                        f.closed["recorded_child_census"][0].clone();
                    f.result["whole_tree"]["identities"] =
                        f.closed["recorded_child_census"].clone();
                }
                _ => f.closed["outer_launcher_start_ticks"] = json!(999),
            }
            assert!(f.check(&mut a).is_err());
        }
    }
    fn plan() -> Value {
        json!({"schema":"cec-wallet-privacy-scan-plan-v3","run_directory":"/public/run","run_manifest_sha256":"a".repeat(64),"export_directory":"/public/export","export_report_sha256":"b".repeat(64),"wallets":[{"wallet_directory":"/public/run/wallets/a","keyring_directory":"/public/run/keyrings/a"}],"history":{"kind":"signed","directory":"/public/history","height":2},"output_file":"/public/out","publication_namespace":{"kind":"closed_publication_namespace_fixture","runtime_directory":"/public/runtime","public_result":{"path":"/public/result","sha256":"c".repeat(64)},"external_closeout":{"path":"/public/closed","sha256":"d".repeat(64)}}})
    }
    #[test]
    fn r1_plan_is_separate_closed_tag_and_never_relaxes_v1_v2() {
        assert!(parse_plan(&serde_json::to_vec(&plan()).unwrap()).is_ok_and(|v| v.is_some()));
        for case in 0..6 {
            let mut p = plan();
            match case {
                0 => p["publication_namespace"]["kind"] = json!("closed_publication_fixture"),
                1 => p["publication_fixture"] = json!(null),
                2 => p["history"] = json!({"kind":"trusted_genesis"}),
                3 => p["publication_namespace"] = json!(null),
                4 => p["wallets"] = json!([]),
                _ => {
                    p["publication_namespace"]["public_result"]["allow_changed_source"] =
                        json!(true)
                }
            }
            assert!(parse_plan(&serde_json::to_vec(&p).unwrap()).is_err());
        }
        for version in ["v1", "v2"] {
            let mut p = plan();
            p["schema"] = json!(format!("cec-wallet-privacy-scan-plan-{version}"));
            let raw = serde_json::to_vec(&p).unwrap();
            assert!(parse_plan(&raw).is_ok_and(|v| v.is_none()));
            assert!(publication::parse_plan(&raw).is_err());
        }
    }
    #[test]
    fn r1_json_duplicate_and_nonfinite_metadata_reject() {
        for raw in [
            b"{\"x\":1,\"x\":2}".as_slice(),
            b"{\"x\":{\"a\":1,\"a\":2}}",
            b"{\"x\":NaN}",
        ] {
            assert!(strict_json(raw).is_err());
        }
        assert!(strict_json(b"{\"x\":[null,true,1,\"public\"]}").is_ok());
    }
    #[test]
    fn r1_held_source_index_and_ciphertext_cannot_change_or_be_replaced() {
        let s = Scratch::new();
        let p = s.write("public.json", b"{}");
        let mut a = s.auth();
        a.hold(&p, 10, true, None)
            .unwrap_or_else(|_| panic!("PUBLIC_HOLD"));
        assert!(a.recheck().is_ok());
        fs::rename(&p, s.0.join("retained.json")).unwrap();
        s.write("public.json", b"{}");
        assert!(a.recheck().is_err());
        let mut a = s.auth();
        a.hold(&p, 10, true, None)
            .unwrap_or_else(|_| panic!("PUBLIC_HOLD"));
        fs::write(&p, b"[]").unwrap();
        assert!(a.recheck().is_err());
        let link = s.0.join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(snapshot(&link, 10, true).is_err());
    }
    #[test]
    fn r1_nonempty_owner_lease_and_empty_run_lease_are_both_enforced() {
        let s = Scratch::new();
        s.write("operation.lock", b"");
        let owner = s.write(
            "publication-controller.lock",
            b"{\"schema\":\"public fixture\"}",
        );
        let mut a = s.auth();
        assert!(a.lock(&s.0, false).is_ok());
        assert!(a.lock(&s.0, true).is_ok());
        let contender = File::open(&owner).unwrap();
        assert_ne!(
            unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        fs::rename(&owner, s.0.join("old-owner.lock")).unwrap();
        s.write(
            "publication-controller.lock",
            b"{\"schema\":\"public fixture\"}",
        );
        assert!(a.recheck().is_err());
        drop(a);
        let mut a = s.auth();
        let exclusive = File::open(s.0.join("operation.lock")).unwrap();
        assert_eq!(
            unsafe { libc::flock(exclusive.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(a.lock(&s.0, false).is_err());
    }
    #[test]
    fn r1_swap_missing_peak_nonzero_events_and_unbounded_reads_reject() {
        let zero = json!({"max_bytes":0,"current_bytes":0,"peak_bytes":0,"events":{"high":0,"max":0,"fail":0}});
        assert!(zero_swap(&zero).is_ok());
        for k in ["max_bytes", "current_bytes", "peak_bytes"] {
            let mut v = zero.clone();
            v[k] = json!(1);
            assert!(zero_swap(&v).is_err());
        }
        let mut v = zero.clone();
        v["peak_bytes"] = Value::Null;
        assert!(zero_swap(&v).is_err());
        let mut v = zero;
        v["events"]["fail"] = json!(1);
        assert!(zero_swap(&v).is_err());
        let s = Scratch::new();
        let p = s.write("public", b"abc");
        let mut a = s.auth();
        a.total = TOTAL_AUTH - 2;
        assert!(a.hold(&p, 3, true, None).is_err());
        assert!(snapshot(&p, 2, true).is_err());
    }
    #[test]
    fn r1_index_hash_and_once_only_consumption_are_exact() {
        let s = Scratch::new();
        let p = s.write("public.json", b"{}");
        let mut a = s.auth();
        let mut index = BTreeMap::from([(p.clone(), Sha256::digest(b"{}").into())]);
        assert!(take_json(&mut a, &mut index, &p).is_ok());
        assert!(index.is_empty());
        assert!(take_json(&mut a, &mut index, &p).is_err());
        let mut index = BTreeMap::from([(p.clone(), [0; 32])]);
        assert!(take_json(&mut a, &mut index, &p).is_err());
    }
    #[test]
    fn r1_result_addition_preserves_v1_v2_optional_field_bytes() {
        let base = PublicResult {
            schema: "cec-wallet-privacy-scan-result-v1",
            status: "PASS",
            run_id: "public".into(),
            export_report_sha256: "a".repeat(64),
            scanned_files: 1,
            scanned_bytes: 2,
            failed_public_file_index: None,
            matched: false,
            coverage_counts: BTreeMap::new(),
            unique_matchers: 1,
            history_kind: "trusted_genesis_only",
            verified_height: 0,
            wallet_histories_unchanged: true,
            exclusions: vec![],
            publication_fixture_scope: None,
            publication_namespace_scope: None,
        };
        let mut p = serde_json::to_value(&base).unwrap();
        assert!(p.get("publication_namespace_scope").is_none());
        assert!(p.get("publication_fixture_scope").is_none());
        let mut v2 = base;
        v2.schema = "cec-wallet-privacy-scan-result-v2";
        v2.publication_fixture_scope =
            Some("closed_publication_fixture_fork_wallet_pending_operations_and_owned_notes");
        let r = serde_json::to_value(v2).unwrap();
        p["schema"] = json!("cec-wallet-privacy-scan-result-v2");
        p["publication_fixture_scope"] =
            json!("closed_publication_fixture_fork_wallet_pending_operations_and_owned_notes");
        assert_eq!(r, p);
    }
    #[test]
    fn r1_historical_public_source_pins_match_retained_controller_and_dependencies() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/historical-publication-sources-v1");
        let expected = pins().unwrap_or_else(|_| panic!("PUBLIC_PINS"));
        assert_eq!(expected.len(), 14);
        let manifest: Value =
            serde_json::from_slice(&fs::read(root.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(
            manifest["schema"],
            "cec-historical-publication-source-fixtures-v1"
        );
        assert_eq!(
            manifest["sources"].as_array().unwrap().len(),
            expected.len()
        );
        for (path, pin) in expected {
            let retained = format!("{path}.txt");
            let raw = snapshot(&root.join(&retained), 512 * 1024, false)
                .unwrap_or_else(|_| panic!("PUBLIC_SOURCE_READ"));
            assert_eq!(
                hex::encode(Sha256::digest(raw.as_slice())),
                pin,
                "PUBLIC_SOURCE_PIN"
            );
            let rows: Vec<_> = manifest["sources"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["original_path"] == path)
                .collect();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["retained_path"], retained);
            assert_eq!(rows[0]["sha256"], pin);
            assert_eq!(rows[0]["bytes"], raw.len());
        }
        assert_eq!(
            hash(&json!({"b":2,"a":1})).unwrap_or_default(),
            hex::encode(Sha256::digest(b"{\"a\":1,\"b\":2}\n"))
        );
    }

    #[test]
    fn r1_public_process_pairs_join_native_decimal_history_and_ordered_continuity() {
        let s = Scratch::new();
        let f = Closed::fixture();
        let mut a = s.auth();
        let mut files = BTreeMap::new();
        for row in f.result["whole_tree"]["identities"].as_array().unwrap() {
            let mut record = row.clone();
            record["parent_pid"] = json!(2147483600u64);
            record["reaped"] = json!(true);
            for prefix in ["process", "terminal"] {
                let raw = serde_json::to_vec(&record).unwrap();
                let path = s.write(&format!("{prefix}-2147483600-{}.json", row["pid"]), &raw);
                files.insert(path, Sha256::digest(raw).into());
            }
        }
        let mut result = f.result.clone();
        result["children"] = json!([]);
        f.check(&mut a)
            .unwrap_or_else(|e| panic!("PUBLIC_CLOSED_{}", e.0));
        a.census(&mut files, &s.0, &f.runtime, &result)
            .unwrap_or_else(|e| panic!("PUBLIC_CENSUS_{}", e.0));
        assert!(files.is_empty());
        assert_eq!(a.native_identities.len(), 8);
        assert_eq!(
            a.native_identities
                .iter()
                .map(|r| r["pid"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            vec![
                2147483500, 2147483502, 2147483504, 2147483506, 2147483501, 2147483503, 2147483505,
                2147483507
            ]
        );
        let mut files = BTreeMap::new();
        assert!(a.census(&mut files, &s.0, &f.runtime, &result).is_err());
    }
    #[test]
    fn r1_arbitrary_or_r0_fork_path_rejects_before_private_input_reads() {
        let raw = serde_json::to_vec(&plan()).unwrap();
        let (p, scope) = parse_plan(&raw)
            .unwrap_or_else(|_| panic!("PUBLIC_PLAN"))
            .unwrap();
        let failure = Authorization::load(
            scope,
            Path::new("/public/root"),
            &p,
            &json!({}),
            Path::new("/public/plan"),
            [0; 32],
        );
        assert!(matches!(failure, Err(Failure("R1_RUNTIME_PATH"))));
    }
}
