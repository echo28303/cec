//! Test-only v2 admission for the retained, closed publication-conflict fork.
//! References are operator supplied in the held private plan, never discovered.
use super::*;

const ADAPTER: &str = "crates/cec-lab/tests/ironwood_publication_conflict.py";
const ADAPTER_SHA: &str = "2015901f42a26960aca6b66aee43b7e9ee1ef827389de06d0d62a050c2bc94b8";
const FIXTURE: &str = "crates/cec-lab/examples/ironwood_publication_conflict_fixture.rs";
const FIXTURE_SHA: &str = "89ce2a8837c64c7dd0197153da29b471d50a502c2486326caa98d577101ca97f";
const IMAGE_SHA: &str = "e8f5168aae3c403dbcf3b192db6a1ff3e776b35b833aae55402e13d077f8a720";
const FIXTURE_BUILD: &str = "5ece27e7317c1967f8cb432f0263c038b552f0821d5762926393bba41486cef7";
const RUNTIME_BUILD: &str = "410eb020db3f65815e8bc65607656590abfffcfb3729fb3ac42c8b17b85ea30d";
const JSON_MAX: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reference {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Scope {
    ClosedPublicationFixture {
        controller_directory: PathBuf,
        public_result: Reference,
        external_closeout: Reference,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanV2 {
    schema: String,
    run_directory: PathBuf,
    run_manifest_sha256: String,
    export_directory: PathBuf,
    export_report_sha256: String,
    wallets: Vec<WalletSource>,
    history: History,
    output_file: PathBuf,
    publication_fixture: Scope,
}
pub(super) fn parse_plan(raw: &[u8]) -> ScanResult<(Plan, Option<Scope>)> {
    // Separate strict decoders: no v2 field (even null) becomes legal in v1.
    if let Ok(plan) = serde_json::from_slice::<Plan>(raw) {
        need(
            plan.schema == "cec-wallet-privacy-scan-plan-v1",
            "PRIVATE_SCAN_PLAN_LIMIT",
        )?;
        return Ok((plan, None));
    }
    let p: PlanV2 = check(serde_json::from_slice(raw), "INVALID_PRIVATE_SCAN_PLAN")?;
    need(
        p.schema == "cec-wallet-privacy-scan-plan-v2" && p.wallets.len() < 16,
        "PRIVATE_SCAN_PLAN_LIMIT",
    )?;
    Ok((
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
        Some(p.publication_fixture),
    ))
}

struct Held {
    path: PathBuf,
    digest: Id,
    maximum: usize,
    private: bool,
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
        "PUBLICATION_INPUT_IO",
    )?;
    let before = check(file.metadata(), "PUBLICATION_INPUT_IO")?;
    need(
        before.is_file() && before.nlink() == 1 && before.len() <= maximum as u64,
        "PUBLICATION_INPUT_BOUND",
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    check(
        (&mut file).take((maximum + 1) as u64).read_to_end(&mut raw),
        "PUBLICATION_INPUT_IO",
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
            && identity(&before) == identity(&check(file.metadata(), "PUBLICATION_INPUT_IO")?)
            && identity(&before)
                == identity(&check(fs::symlink_metadata(path), "PUBLICATION_INPUT_IO")?),
        "PUBLICATION_INPUT_CHANGED",
    )?;
    Ok(raw)
}
fn private_within(root: &Path, path: &Path, directory: bool) -> ScanResult<()> {
    within(root, path)?;
    let mut cursor = root.to_path_buf();
    private(&cursor, true)?;
    for part in check(path.strip_prefix(root), "PUBLICATION_SCOPE")?.components() {
        cursor.push(part);
        private(&cursor, cursor != path || directory)?;
    }
    Ok(())
}
fn array<'a>(value: &'a Value, key: &str) -> ScanResult<&'a Vec<Value>> {
    value[key].as_array().ok_or(Failure("PUBLICATION_CONTEXT"))
}
fn same_ref(value: &Value, path: &Path, digest: &str) -> bool {
    value["path"].as_str() == path.to_str() && value["sha256"].as_str() == Some(digest)
}
fn ref_in<'a>(rows: &'a [Value], path: &Path) -> ScanResult<&'a Value> {
    let found: Vec<_> = rows
        .iter()
        .filter(|v| v["path"].as_str() == path.to_str())
        .collect();
    need(found.len() == 1, "PUBLICATION_REFERENCE_CENSUS")?;
    Ok(found[0])
}
fn absent_pid(value: &Value) -> ScanResult<()> {
    let pid = value
        .as_u64()
        .filter(|n| *n > 0 && *n <= i32::MAX as u64)
        .ok_or(Failure("PUBLICATION_PROCESS_ID"))?;
    need(
        !check(
            Path::new("/proc").join(pid.to_string()).try_exists(),
            "PUBLICATION_PROCESS_IO",
        )?,
        "PUBLICATION_PROCESS_ACTIVE",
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
            lease_identity(&check(self.file.metadata(), "PUBLICATION_LOCK_IO")?) == self.identity
                && lease_identity(&check(
                    fs::symlink_metadata(&self.path),
                    "PUBLICATION_LOCK_IO",
                )?) == self.identity,
            "PUBLICATION_LOCK_CHANGED",
        )
    }
}

pub(super) struct Authorization {
    pub(super) source: WalletSource,
    held: Vec<Held>,
    locks: Vec<Lease>,
    processes: Vec<Value>,
    cgroup: PathBuf,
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
        let digest: Id = Sha256::digest(raw.as_slice()).into();
        need(
            expected.is_none_or(|value| value == digest),
            "PUBLICATION_HASH_MISMATCH",
        )?;
        self.held.push(Held {
            path: path.to_path_buf(),
            digest,
            maximum,
            private: owner_only,
        });
        Ok(raw)
    }
    fn json(&mut self, path: &Path, owner_only: bool, expected: Option<Id>) -> ScanResult<Value> {
        check(
            serde_json::from_slice(&self.hold(path, JSON_MAX, owner_only, expected)?),
            "PUBLICATION_JSON",
        )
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
    fn lock(&mut self, root: &Path) -> ScanResult<()> {
        let path = root.join("operation.lock");
        private_within(root, &path, false)?;
        let file = check(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path),
            "PUBLICATION_LOCK_IO",
        )?;
        let meta = check(file.metadata(), "PUBLICATION_LOCK_IO")?;
        need(
            meta.is_file()
                && meta.len() == 0
                && meta.nlink() == 1
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o077 == 0,
            "PUBLICATION_LOCK_IDENTITY",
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
            "PUBLICATION_NOT_STOPPED",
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
                Sha256::digest(raw.as_slice()).as_slice() == item.digest,
                "PUBLICATION_INPUT_CHANGED",
            )?;
        }
        for pid in &self.processes {
            absent_pid(pid)?;
        }
        need(
            !check(self.cgroup.try_exists(), "PUBLICATION_CGROUP_IO")?,
            "PUBLICATION_CGROUP_ACTIVE",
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
        let Scope::ClosedPublicationFixture {
            controller_directory: controller,
            public_result,
            external_closeout,
        } = scope;
        let local = root.join(".local");
        private_within(&local, &controller, true)?;
        need(
            !controller.starts_with(&plan.run_directory)
                && !plan.run_directory.starts_with(&controller),
            "PUBLICATION_DISJOINT_CONTROLLER",
        )?;
        let mut auth = Self {
            source: WalletSource {
                wallet_directory: controller.join("fork-wallet"),
                keyring_directory: controller.join("fork-keyring"),
            },
            held: Vec::new(),
            locks: Vec::new(),
            processes: Vec::new(),
            cgroup: PathBuf::from("/sys/fs/cgroup/invalid-uninitialized"),
        };
        auth.lock(&plan.run_directory)?;
        auth.lock(&controller)?;
        auth.hold(plan_path, 64 * 1024, true, Some(plan_hash))?;
        let held_manifest = auth.json(
            &plan.run_directory.join("manifest.json"),
            true,
            Some(id(&plan.run_manifest_sha256)?),
        )?;
        need(&held_manifest == manifest, "PUBLICATION_MANIFEST_CHANGED")?;
        let run_id = field(manifest, "run_id")?;
        let profile = hex::encode(cec_crypto::reference_profile_id());
        need(
            field(manifest, "mode")? == "cec" && field(manifest, "profile_id_hex")? == profile,
            "PUBLICATION_PROFILE",
        )?;
        let evidence = root
            .parent()
            .ok_or(Failure("PROJECT_PATH"))?
            .join("cec-support/evidence");
        for reference in [&public_result, &external_closeout] {
            within(&evidence, &reference.path)?;
        }
        let public = auth.json(&public_result.path, false, Some(id(&public_result.sha256)?))?;
        let closeout = auth.json(
            &external_closeout.path,
            false,
            Some(id(&external_closeout.sha256)?),
        )?;
        need(
            public["schema"] == "cec-ironwood-publication-conflict-public-result-v1"
                && public["status"] == "PASS"
                && public["run_id"] == run_id
                && public["manifest_sha256"] == plan.run_manifest_sha256
                && public["profile_id_hex"] == profile
                && closeout["schema"] == "cec-ironwood-publication-conflict-external-closeout-v1"
                && closeout["status"] == "PASS"
                && closeout["case_status"] == "PASS"
                && closeout["run_id"] == run_id
                && same_ref(
                    &closeout["public_result"],
                    &public_result.path,
                    &public_result.sha256,
                )
                && closeout["exact_cgroup_absent"] == true
                && closeout["outer_launcher_and_observed_controller_pid_absent"] == true
                && closeout["unit_properties"]
                    == serde_json::json!({"MainPID":"0","ControlGroup":"","LoadState":"not-found","ActiveState":"inactive","SubState":"dead"}),
            "PUBLICATION_CLOSED_RECEIPT",
        )?;
        let input = auth.reference(&public["input"], &local, true)?;
        let private_refs = array(&public, "private_evidence")?;
        let result_path = controller.join("result.json");
        let result_ref = ref_in(private_refs, &result_path)?;
        need(
            closeout["private_result"] == *result_ref,
            "PUBLICATION_RESULT_REFERENCE",
        )?;
        let result = auth.reference(result_ref, &controller, true)?;
        let sentinel = auth.reference(
            ref_in(private_refs, &controller.join("CONTROLLER-SENTINEL.json"))?,
            &controller,
            true,
        )?;
        let input_sha = field(&public["input"], "sha256")?;
        need(
            input["schema"] == "cec-ironwood-publication-conflict-input-v1"
                && input["mode"] == "cec"
                && input["run"].as_str() == plan.run_directory.to_str()
                && input["controller"].as_str() == controller.to_str()
                && input["run_id"] == run_id
                && input["manifest_sha256"] == plan.run_manifest_sha256
                && input["sentinel_sha256"] == manifest["sentinel_sha256"]
                && input["config_hash_hex"] == manifest["config_hash_hex"]
                && input["profile_identity"]["profile_name"] == "CEC-IRONWOOD-V3"
                && input["profile_identity"]["profile_id_hex"] == profile
                && result["schema"] == "cec-ironwood-publication-conflict-result-v1"
                && result["status"] == "PASS"
                && result["run_id"] == run_id
                && result["manifest_sha256"] == plan.run_manifest_sha256
                && result["input_sha256"] == input_sha
                && result["profile_identity"] == input["profile_identity"]
                && sentinel["schema"] == "cec-publication-conflict-test-v0"
                && sentinel["run_id"] == run_id
                && sentinel["manifest_sha256"] == plan.run_manifest_sha256
                && sentinel["input_sha256"] == input_sha
                && sentinel["canonical_path"].as_str() == controller.to_str()
                && sentinel["source_sha256"] == ADAPTER_SHA,
            "PUBLICATION_CONTEXT",
        )?;
        let run_sentinel = auth.json(
            &plan.run_directory.join("RUN-SENTINEL.json"),
            true,
            Some(id(field(manifest, "sentinel_sha256")?)?),
        )?;
        need(
            run_sentinel["schema"] == "cec-lab-run-v0"
                && run_sentinel["run_id"] == run_id
                && run_sentinel["canonical_path"].as_str() == plan.run_directory.to_str(),
            "PUBLICATION_RUN_SENTINEL",
        )?;
        for (name, expected) in [(ADAPTER, ADAPTER_SHA), (FIXTURE, FIXTURE_SHA)] {
            need(
                public["source_sha256"][name] == expected,
                "PUBLICATION_SOURCE",
            )?;
            auth.hold(&root.join(name), JSON_MAX, false, Some(id(expected)?))?;
        }
        need(
            result["source_sha256"] == public["source_sha256"]
                && input["source_sha256"] == public["source_sha256"]
                && result["fixture_binary_sha256"] == IMAGE_SHA
                && public["build_records"]["fixture"]["sha256"] == FIXTURE_BUILD
                && public["build_records"]["runtime"]["sha256"] == RUNTIME_BUILD
                && result["build_records"] == public["build_records"]
                && input["build_records"] == public["build_records"],
            "PUBLICATION_QUALIFIED_FIXTURE",
        )?;
        need(
            result["native_execution"] == "STARTED_FINITE_CASE"
                && result["active_owned_processes"] == 0
                && result["stop"]
                    == serde_json::json!({"status":"STOPPED","history_preserved":true,"owned_only":true})
                && result["all_recorded_direct_children_reaped"] == true
                && result["all_helper_groups_stopped"] == true
                && result["all_capture_groups_stopped"] == true
                && result["cleanup_errors"] == serde_json::json!([])
                && result["termination_signals"] == serde_json::json!([])
                && result["coalesced_termination_signals"] == 0,
            "PUBLICATION_NOT_STOPPED",
        )?;
        let stages = array(&result, "stages")?;
        let expected_stages = [
            ("seed", 120),
            ("native_start", 195),
            ("observe", 60),
            ("verify_artifacts", 30),
            ("signed_replay", 90),
            ("normal_stop", 45),
            ("stopped_inspection", 60),
        ];
        need(
            stages.len() == expected_stages.len()
                && stages
                    .iter()
                    .zip(expected_stages)
                    .all(|(row, (name, limit))| {
                        row["name"] == name
                            && row["status"] == "PASS"
                            && row["limit_seconds"] == limit
                    }),
            "PUBLICATION_STAGES",
        )?;
        for (action, result_key) in [
            ("seed", "seed"),
            ("verify", "artifact_verification"),
            ("inspect", "inspection"),
        ] {
            let row = auth.reference(
                ref_in(
                    private_refs,
                    &controller.join(format!("{action}-result.json")),
                )?,
                &controller,
                true,
            )?;
            need(
                row == result[result_key]
                    && row["status"] == "PASS"
                    && row["action"] == action
                    && row["schema"] == "cec-publication-conflict-fixture-result-v0"
                    && row["run_id"] == run_id
                    && row["manifest_sha256"] == plan.run_manifest_sha256
                    && row["config_hash_hex"] == manifest["config_hash_hex"],
                "PUBLICATION_FIXTURE_RESULT",
            )?;
        }
        need(
            result["seed"]["wallet_input_locks_and_exact_payments_persisted"] == true
                && result["artifact_verification"]["native_T_and_U_proofs_rc_and_all_four_own_votes_verified"]
                    == true
                && result["inspection"]["genesis_monetary_state_exact"] == true,
            "PUBLICATION_FIXTURE_RESULT",
        )?;
        let processes = auth.json(&plan.run_directory.join("processes.json"), true, None)?;
        need(
            processes["run_id"] == run_id
                && processes["manifest_sha256"] == plan.run_manifest_sha256
                && processes["processes"] == result["processes"],
            "PUBLICATION_PROCESS_CONTEXT",
        )?;
        for (file, key) in [
            ("helper-processes.json", "helper_processes"),
            ("capture-processes.json", "capture_children"),
        ] {
            let value = auth.reference(
                ref_in(private_refs, &controller.join(file))?,
                &controller,
                true,
            )?;
            need(
                value["processes"] == result[key],
                "PUBLICATION_PROCESS_CONTEXT",
            )?;
        }
        let mut census = Vec::new();
        let mut identities = std::collections::BTreeSet::new();
        for (key, kind, count) in [
            ("processes", "daemon", 8),
            ("helper_processes", "helper", 7),
            ("capture_children", "capture", 12),
        ] {
            let rows = array(&result, key)?;
            need(rows.len() == count, "PUBLICATION_PROCESS_BOUND")?;
            for row in rows {
                let pid = row["pid"]
                    .as_u64()
                    .filter(|p| *p > 1 && *p <= i32::MAX as u64)
                    .ok_or(Failure("PUBLICATION_PROCESS_ID"))?;
                let ticks = field(row, "start_ticks")?;
                let boot = field(row, "boot_id")?;
                need(
                    !ticks.is_empty()
                        && ticks.len() <= 20
                        && ticks.bytes().all(|b| b.is_ascii_digit())
                        && boot.len() == 36
                        && boot.bytes().enumerate().all(|(n, b)| {
                            if [8, 13, 18, 23].contains(&n) {
                                b == b'-'
                            } else {
                                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
                            }
                        })
                        && row["exit_code"] == 0
                        && row["terminal"]
                            == if kind == "daemon" {
                                "OWNED_CHILD_REAPED"
                            } else {
                                "OWNED_HELPER_REAPED"
                            }
                        && identities.insert((pid, ticks.to_owned(), boot.to_owned())),
                    "PUBLICATION_TERMINAL_CENSUS",
                )?;
                if kind == "daemon" {
                    need(
                        row.get("forced_kill").is_none_or(|v| v == false)
                            && row["native_history_refusal_probe"] == false
                            && matches!(
                                row["termination_signal"].as_str(),
                                Some("SIGINT" | "SIGTERM")
                            ),
                        "PUBLICATION_ORDINARY_STOP",
                    )?;
                }
                census.push(
                    serde_json::json!({"pid":pid,"start_ticks":ticks,"boot_id":boot,
                    "exit_code":0,"terminal":row["terminal"],"kind":kind}),
                );
                auth.processes.push(row["pid"].clone());
            }
        }
        need(
            closeout["recorded_child_census"] == Value::Array(census)
                && closeout["all_27_recorded_children_reaped_and_absent"] == true,
            "PUBLICATION_TERMINAL_CENSUS",
        )?;
        let properties = &result["service_enforcement"]["properties"];
        need(
            properties["Id"] == input["unit"] && closeout["unit"] == input["unit"],
            "PUBLICATION_UNIT",
        )?;
        let unit = field(&input, "unit")?;
        need(
            unit.starts_with("cec-publication-conflict-")
                && unit.ends_with(".service")
                && unit
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)),
            "PUBLICATION_UNIT",
        )?;
        let group = format!(
            "/user.slice/user-{}.slice/user@{}.service/app.slice/{unit}",
            unsafe { libc::geteuid() },
            unsafe { libc::geteuid() }
        );
        need(properties["ControlGroup"] == group, "PUBLICATION_CGROUP")?;
        auth.cgroup = Path::new("/sys/fs/cgroup").join(group.trim_start_matches('/'));
        let pid: u64 = check(
            field(properties, "MainPID")?.parse(),
            "PUBLICATION_PROCESS_ID",
        )?;
        auth.processes.push(Value::from(pid));
        auth.recheck()?; // Before touching any fork wallet/keyring contents.
        for (directory, names) in [
            (&auth.source.wallet_directory.clone(), &["wallet.age"][..]),
            (
                &auth.source.keyring_directory.clone(),
                &["identity.txt", "current-head", "writer.lock"][..],
            ),
        ] {
            private_within(&local, directory, true)?;
            let actual: std::collections::BTreeSet<_> =
                check(fs::read_dir(directory), "PUBLICATION_WALLET_IO")?
                    .map(|item| check(item, "PUBLICATION_WALLET_IO").map(|item| item.file_name()))
                    .collect::<ScanResult<_>>()?;
            need(
                actual == names.iter().map(std::ffi::OsString::from).collect(),
                "PUBLICATION_WALLET_FILES",
            )?;
            for name in names {
                let path = directory.join(name);
                private_within(&local, &path, false)?;
                auth.hold(
                    &path,
                    if *name == "wallet.age" {
                        MAX_WALLET_CIPHER
                    } else {
                        1024
                    },
                    true,
                    None,
                )?;
            }
        }
        let archive = controller.join("fork-sender-journal.age");
        private_within(&local, &archive, false)?;
        auth.hold(&archive, MAX_WALLET_CIPHER, true, None)?;
        Ok(auth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    struct Fixture {
        root: PathBuf,
        scratch: PathBuf,
        evidence: PathBuf,
        controller: PathBuf,
        run: PathBuf,
        plan: Plan,
        manifest: Value,
        input: Value,
        result: Value,
        sentinel: Value,
        public: Value,
        closeout: Value,
    }
    fn put(path: &Path, value: &Value) -> String {
        let raw = serde_json::to_vec(value).unwrap();
        fs::write(path, &raw).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        hex::encode(Sha256::digest(&raw))
    }
    fn reference(path: &Path, sha: &str) -> Value {
        json!({"path":path,"sha256":sha})
    }
    fn directory(path: &Path) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .unwrap();
    }
    impl Fixture {
        fn new() -> Self {
            let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .canonicalize()
                .unwrap();
            let mut nonce = [0u8; 16];
            OsRng.fill_bytes(&mut nonce);
            let name = format!("publication-scan-public-{}", hex::encode(nonce));
            let scratch = repository.join(".local").join(&name);
            directory(&scratch);
            // This verifier deliberately accepts only the retained v2 harness.
            // Give the synthetic case its original public source bytes rather
            // than treating today's checkout as the historical source tree.
            let root = scratch.join("cec");
            directory(&root.join(".local"));
            let originals = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/historical-publication-sources-v1");
            for (path, pin) in [(ADAPTER, ADAPTER_SHA), (FIXTURE, FIXTURE_SHA)] {
                let raw = fs::read(originals.join(format!("{path}.txt"))).unwrap();
                assert_eq!(hex::encode(Sha256::digest(&raw)), pin);
                let target = root.join(path);
                directory(target.parent().unwrap());
                fs::write(target, raw).unwrap();
            }
            let evidence = scratch.join("cec-support/evidence").join(&name);
            directory(&evidence);
            let run = root.join(".local/run");
            directory(&run);
            let controller = root.join(".local/controller");
            directory(&controller);
            for path in [
                run.join("operation.lock"),
                controller.join("operation.lock"),
            ] {
                fs::write(&path, []).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let run_id = "a".repeat(32);
            let run_sentinel =
                json!({"schema":"cec-lab-run-v0","run_id":run_id,"canonical_path":run});
            let sentinel_sha = put(&run.join("RUN-SENTINEL.json"), &run_sentinel);
            let profile = hex::encode(cec_crypto::reference_profile_id());
            let manifest = json!({"schema":"cec-lab-manifest-v0","mode":"cec","run_id":run_id,
                "sentinel_sha256":sentinel_sha,"profile_id_hex":profile,"config_hash_hex":"b".repeat(64)});
            let manifest_sha = put(&run.join("manifest.json"), &manifest);
            let profile_identity =
                json!({"profile_name":"CEC-IRONWOOD-V3","profile_id_hex":profile});
            let sources = json!({ADAPTER:ADAPTER_SHA,FIXTURE:FIXTURE_SHA});
            let builds =
                json!({"runtime":{"sha256":RUNTIME_BUILD},"fixture":{"sha256":FIXTURE_BUILD}});
            let unit = format!("cec-publication-conflict-{name}.service");
            let input = json!({"schema":"cec-ironwood-publication-conflict-input-v1","mode":"cec","run":run,
                "controller":controller,"run_id":run_id,"manifest_sha256":manifest_sha,"sentinel_sha256":sentinel_sha,
                "config_hash_hex":manifest["config_hash_hex"],"profile_identity":profile_identity,"source_sha256":sources,
                "build_records":builds,"unit":unit});
            let terminal_rows = |offset: u64, count: usize, daemon: bool| -> Vec<Value> {
                (0..count).map(|n| json!({"pid":2147483647u64-offset-n as u64,"start_ticks":(1000+offset+n as u64).to_string(),
                    "boot_id":"00000000-0000-0000-0000-000000000001","exit_code":0,
                    "terminal":if daemon {"OWNED_CHILD_REAPED"} else {"OWNED_HELPER_REAPED"},
                    "native_history_refusal_probe":false,"termination_signal":"SIGTERM"})).collect()
            };
            let result = json!({"schema":"cec-ironwood-publication-conflict-result-v1","status":"PASS","run_id":run_id,
                "manifest_sha256":manifest_sha,"profile_identity":profile_identity,"source_sha256":sources,
                "build_records":builds,"fixture_binary_sha256":IMAGE_SHA,"native_execution":"STARTED_FINITE_CASE",
                "active_owned_processes":0,"stop":{"status":"STOPPED","history_preserved":true,"owned_only":true},
                "all_recorded_direct_children_reaped":true,"all_helper_groups_stopped":true,"all_capture_groups_stopped":true,
                "cleanup_errors":[],"termination_signals":[],"coalesced_termination_signals":0,
                "stages":([("seed",120),("native_start",195),("observe",60),("verify_artifacts",30),("signed_replay",90),
                  ("normal_stop",45),("stopped_inspection",60)].map(|(name,limit)|json!({"name":name,"limit_seconds":limit,"status":"PASS"}))),
                "processes":terminal_rows(0,8,true),"helper_processes":terminal_rows(8,7,false),
                "capture_children":terminal_rows(15,12,false),"service_enforcement":{"properties":{"MainPID":"2147483644",
                  "Id":unit,"ControlGroup":format!("/user.slice/user-{}.slice/user@{}.service/app.slice/{unit}",unsafe {libc::geteuid()},unsafe {libc::geteuid()})}}});
            let sentinel = json!({"schema":"cec-publication-conflict-test-v0","run_id":run_id,
                "manifest_sha256":manifest_sha,"canonical_path":controller,"source_sha256":ADAPTER_SHA});
            let public = json!({"schema":"cec-ironwood-publication-conflict-public-result-v1","status":"PASS",
                "run_id":run_id,"manifest_sha256":manifest_sha,"profile_id_hex":profile,"source_sha256":sources,"build_records":builds});
            let closeout = json!({"schema":"cec-ironwood-publication-conflict-external-closeout-v1","status":"PASS",
                "case_status":"PASS","run_id":run_id,"exact_cgroup_absent":true,"unit":unit,
                "outer_launcher_and_observed_controller_pid_absent":true,"unit_properties":{
                  "MainPID":"0","ControlGroup":"","LoadState":"not-found","ActiveState":"inactive","SubState":"dead"}});
            for (dir, names) in [
                (controller.join("fork-wallet"), vec!["wallet.age"]),
                (
                    controller.join("fork-keyring"),
                    vec!["identity.txt", "current-head", "writer.lock"],
                ),
            ] {
                directory(&dir);
                for name in names {
                    put(
                        &dir.join(name),
                        &json!("PUBLIC_STRUCTURAL_FIXTURE_NO_SECRETS"),
                    );
                }
            }
            put(
                &controller.join("fork-sender-journal.age"),
                &json!("PUBLIC_PRE_FORK_ARCHIVE"),
            );
            let plan = Plan {
                schema: "cec-wallet-privacy-scan-plan-v2".into(),
                run_directory: run.clone(),
                run_manifest_sha256: manifest_sha,
                export_directory: evidence.join("export"),
                export_report_sha256: "c".repeat(64),
                wallets: vec![],
                history: History::TrustedGenesis {},
                output_file: evidence.join("unused-result.json"),
            };
            Self {
                root,
                scratch,
                evidence,
                controller,
                run,
                plan,
                manifest,
                input,
                result,
                sentinel,
                public,
                closeout,
            }
        }
        fn prepare(&mut self) -> (Scope, PathBuf, Id) {
            let input_path = self.root.join(".local/input.json");
            let input_sha = put(&input_path, &self.input);
            self.public["input"] = reference(&input_path, &input_sha);
            self.result["input_sha256"] = json!(input_sha);
            self.sentinel["input_sha256"] = json!(input_sha);
            let mut refs = vec![reference(
                &self.controller.join("CONTROLLER-SENTINEL.json"),
                &put(
                    &self.controller.join("CONTROLLER-SENTINEL.json"),
                    &self.sentinel,
                ),
            )];
            for (action, key) in [
                ("seed", "seed"),
                ("verify", "artifact_verification"),
                ("inspect", "inspection"),
            ] {
                let row = json!({"schema":"cec-publication-conflict-fixture-result-v0","status":"PASS","action":action,
                  "run_id":self.manifest["run_id"],"manifest_sha256":self.plan.run_manifest_sha256,
                  "config_hash_hex":self.manifest["config_hash_hex"],"wallet_input_locks_and_exact_payments_persisted":true,
                  "native_T_and_U_proofs_rc_and_all_four_own_votes_verified":true,"genesis_monetary_state_exact":true});
                self.result[key] = row.clone();
                let path = self.controller.join(format!("{action}-result.json"));
                refs.push(reference(&path, &put(&path, &row)));
            }
            let mut census = Vec::new();
            for (key, kind) in [
                ("processes", "daemon"),
                ("helper_processes", "helper"),
                ("capture_children", "capture"),
            ] {
                for row in self.result[key].as_array().unwrap() {
                    census.push(json!({"pid":row["pid"],"start_ticks":row["start_ticks"],"boot_id":row["boot_id"],
                        "exit_code":row["exit_code"],"terminal":row["terminal"],"kind":kind}));
                }
            }
            self.closeout["recorded_child_census"] = json!(census);
            self.closeout["all_27_recorded_children_reaped_and_absent"] = json!(true);
            for (file, key) in [
                ("helper-processes.json", "helper_processes"),
                ("capture-processes.json", "capture_children"),
            ] {
                let path = self.controller.join(file);
                refs.push(reference(
                    &path,
                    &put(&path, &json!({"processes":self.result[key]})),
                ));
            }
            let result_path = self.controller.join("result.json");
            let result_ref = reference(&result_path, &put(&result_path, &self.result));
            self.closeout["private_result"] = result_ref.clone();
            refs.push(result_ref);
            self.public["private_evidence"] = json!(refs);
            put(
                &self.run.join("processes.json"),
                &json!({"run_id":self.manifest["run_id"],
                "manifest_sha256":self.plan.run_manifest_sha256,"processes":self.result["processes"]}),
            );
            let public_path = self.evidence.join("public.json");
            let public_sha = put(&public_path, &self.public);
            self.closeout["public_result"] = reference(&public_path, &public_sha);
            let closeout_path = self.evidence.join("closeout.json");
            let closeout_sha = put(&closeout_path, &self.closeout);
            let plan_path = self.run.join("scan-plan.json");
            let plan_sha = put(
                &plan_path,
                &json!({
                "schema":"cec-wallet-privacy-scan-plan-v2", "run_directory":self.plan.run_directory,
                "run_manifest_sha256":self.plan.run_manifest_sha256,"export_directory":self.plan.export_directory,
                "export_report_sha256":self.plan.export_report_sha256,"history":{"kind":"trusted_genesis"},
                "wallets":[{"wallet_directory":self.run.join("wallets/alice"),"keyring_directory":self.run.join("keyrings/alice")}],
                "output_file":self.plan.output_file,"publication_fixture":{"kind":"closed_publication_fixture",
                    "controller_directory":self.controller,"public_result":reference(&public_path,&public_sha),
                    "external_closeout":reference(&closeout_path,&closeout_sha)}}),
            );
            (
                Scope::ClosedPublicationFixture {
                    controller_directory: self.controller.clone(),
                    public_result: Reference {
                        path: public_path,
                        sha256: public_sha,
                    },
                    external_closeout: Reference {
                        path: closeout_path,
                        sha256: closeout_sha,
                    },
                },
                plan_path,
                id(&plan_sha).unwrap_or([0; 32]),
            )
        }
        fn load(&mut self) -> ScanResult<Authorization> {
            let (_, path, hash) = self.prepare();
            let (plan, scope) = parse_plan(&read(&path, 64 * 1024)?)?;
            Authorization::load(
                scope.ok_or(Failure("PUBLICATION_SCOPE"))?,
                &self.root,
                &plan,
                &self.manifest,
                &path,
                hash,
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.scratch).unwrap();
        }
    }
    #[test]
    fn publication_v2_positive_closed_scope_is_exact_and_read_only() {
        let mut f = Fixture::new();
        let auth = f.load();
        assert!(auth.is_ok(), "PUBLIC_AUTH_POSITIVE_REJECTED");
        let auth = auth.unwrap_or_else(|_| unreachable!());
        assert!(auth.source.wallet_directory == f.controller.join("fork-wallet"));
        assert!(auth.source.keyring_directory == f.controller.join("fork-keyring"));
        assert!(auth.recheck().is_ok());
        drop(auth);
    }
    #[test]
    fn publication_v2_historical_source_bytes_must_match_before_admission() {
        for path in [ADAPTER, FIXTURE] {
            let mut f = Fixture::new();
            let target = f.root.join(path);
            let mut raw = fs::read(&target).unwrap();
            raw[0] ^= 1;
            fs::write(target, raw).unwrap();
            assert!(matches!(
                f.load(),
                Err(Failure("PUBLICATION_HASH_MISMATCH"))
            ));
        }
    }
    #[test]
    fn publication_v2_historical_source_bytes_remain_held_after_admission() {
        for path in [ADAPTER, FIXTURE] {
            let mut f = Fixture::new();
            let auth = f
                .load()
                .unwrap_or_else(|_| panic!("PUBLIC_AUTH_POSITIVE_REJECTED"));
            let target = f.root.join(path);
            let mut raw = fs::read(&target).unwrap();
            raw[0] ^= 1;
            fs::write(target, raw).unwrap();
            assert!(matches!(
                auth.recheck(),
                Err(Failure("PUBLICATION_INPUT_CHANGED"))
            ));
        }
    }
    #[test]
    fn publication_v2_rejects_failed_active_and_incomplete_closeout() {
        for change in 0..6 {
            let mut f = Fixture::new();
            match change {
                0 => f.result["status"] = json!("FAIL"),
                1 => f.result["active_owned_processes"] = json!(1),
                2 => f.result["stop"]["history_preserved"] = json!(false),
                3 => f.closeout["exact_cgroup_absent"] = json!(false),
                4 => f.result["cleanup_errors"] = json!(["PUBLIC_FAILURE"]),
                _ => f.result["stages"][0]["status"] = json!("FAIL"),
            }
            assert!(f.load().is_err(), "FAILED_PUBLIC_CONTEXT_ACCEPTED");
        }
    }
    #[test]
    fn publication_v2_rejects_wrong_run_profile_source_and_fixture() {
        for change in 0..6 {
            let mut f = Fixture::new();
            match change {
                0 => f.input["run_id"] = json!("d".repeat(32)),
                1 => f.input["profile_identity"]["profile_id_hex"] = json!("d".repeat(64)),
                2 => f.public["source_sha256"][ADAPTER] = json!("d".repeat(64)),
                3 => f.result["fixture_binary_sha256"] = json!("d".repeat(64)),
                4 => f.sentinel["canonical_path"] = json!(f.run),
                _ => f.public["build_records"]["fixture"]["sha256"] = json!("d".repeat(64)),
            }
            assert!(f.load().is_err(), "MISMATCHED_PUBLIC_CONTEXT_ACCEPTED");
        }
    }
    #[test]
    fn publication_v2_rejects_live_pid_and_locked_controller() {
        let mut f = Fixture::new();
        f.result["processes"][0]["pid"] = json!(std::process::id());
        assert!(f.load().is_err(), "LIVE_PROCESS_ACCEPTED");
        let mut f = Fixture::new();
        let file = File::open(f.controller.join("operation.lock")).unwrap();
        assert!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0);
        assert!(f.load().is_err(), "ACTIVE_CONTROLLER_ACCEPTED");
    }
    #[test]
    fn publication_v2_rejects_symlink_and_public_private_scope() {
        for mode in 0..3 {
            let mut f = Fixture::new();
            let path = f.controller.join("fork-wallet/wallet.age");
            if mode == 0 {
                fs::remove_file(&path).unwrap();
                std::os::unix::fs::symlink(f.controller.join("fork-sender-journal.age"), &path)
                    .unwrap();
            } else if mode == 1 {
                fs::set_permissions(&f.controller, fs::Permissions::from_mode(0o755)).unwrap();
            } else {
                put(
                    &f.controller.join("fork-wallet/extra"),
                    &json!("PUBLIC_EXTRA"),
                );
            }
            assert!(f.load().is_err(), "UNSAFE_PRIVATE_SCOPE_ACCEPTED");
        }
    }
    #[test]
    fn publication_v2_rechecks_context_and_retained_ciphertext() {
        for name in [
            "result.json",
            "fork-wallet/wallet.age",
            "fork-keyring/current-head",
            "fork-sender-journal.age",
        ] {
            let mut f = Fixture::new();
            let auth = f
                .load()
                .unwrap_or_else(|_| panic!("PUBLIC_AUTH_POSITIVE_REJECTED"));
            put(&f.controller.join(name), &json!("PUBLIC_DRIFT"));
            assert!(auth.recheck().is_err(), "LATE_DRIFT_ACCEPTED");
        }
    }
    #[test]
    fn publication_v2_rejects_replaced_empty_operation_lock() {
        let mut f = Fixture::new();
        let auth = f
            .load()
            .unwrap_or_else(|_| panic!("PUBLIC_AUTH_POSITIVE_REJECTED"));
        let path = f.controller.join("operation.lock");
        fs::rename(&path, f.controller.join("old-operation.lock")).unwrap();
        fs::write(&path, []).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(auth.recheck().is_err(), "REPLACED_EMPTY_LEASE_ACCEPTED");
    }
    #[test]
    fn publication_v2_rejects_failed_terminal_process_record() {
        let mut f = Fixture::new();
        f.result["helper_processes"][0]["exit_code"] = json!(1);
        assert!(f.load().is_err(), "FAILED_TERMINAL_PROCESS_ACCEPTED");
    }
    #[test]
    fn publication_v2_rejects_hash_drift_and_changed_terminal_census() {
        for changed_census in [false, true] {
            let mut f = Fixture::new();
            let (mut scope, path, hash) = f.prepare();
            let Scope::ClosedPublicationFixture {
                public_result,
                external_closeout,
                ..
            } = &mut scope;
            if changed_census {
                let mut row: Value = serde_json::from_slice(
                    &read(&external_closeout.path, JSON_MAX)
                        .unwrap_or_else(|_| panic!("PUBLIC_FIXTURE_READ")),
                )
                .unwrap();
                row["recorded_child_census"][0]["start_ticks"] = json!("999999");
                external_closeout.sha256 = put(&external_closeout.path, &row);
            } else {
                put(&public_result.path, &json!("PUBLIC_DRIFT"));
            }
            assert!(
                Authorization::load(scope, &f.root, &f.plan, &f.manifest, &path, hash).is_err(),
                "CHANGED_AUTHENTICATION_ACCEPTED"
            );
        }
    }
    #[test]
    fn publication_v1_schema_is_not_relaxed_and_v2_requires_tagged_scope() {
        let mut value = json!({"schema":"cec-wallet-privacy-scan-plan-v1","run_directory":"/public/run","run_manifest_sha256":"a".repeat(64),
            "export_directory":"/public/export","export_report_sha256":"b".repeat(64),"wallets":[],"history":{"kind":"trusted_genesis"},"output_file":"/public/out"});
        assert!(parse_plan(&serde_json::to_vec(&value).unwrap()).is_ok());
        value["publication_fixture"] = Value::Null;
        assert!(parse_plan(&serde_json::to_vec(&value).unwrap()).is_err());
        value["schema"] = json!("cec-wallet-privacy-scan-plan-v2");
        assert!(parse_plan(&serde_json::to_vec(&value).unwrap()).is_err());
        value["publication_fixture"] =
            json!({"kind":"arbitrary_private_directory","controller_directory":"/public/other"});
        assert!(parse_plan(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}
