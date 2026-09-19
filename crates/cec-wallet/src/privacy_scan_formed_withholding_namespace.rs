//! Test-only F01 privacy authority. No node, wallet mutation or gate authority.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

// Q/formed-native-privacy-qualification-05 binds the separately reviewed runtime
// and producer. Native execution and private scanning still require real evidence.
// Input records and synthetic tests cannot confer operational source authority.
const QUALIFICATION_SHA256: Option<&str> =
    Some("a7a396596f41199ff752601f9e85ff1b3572223171921d3004726f575c217a1d");
const D_NAME: &str = "evidence/ironwood-formed-withholding-namespace-01";
const MAX_JSON: usize = 16 * 1024 * 1024;
const MAX_AUTH: usize = 256 * 1024 * 1024;
const MAX_INDEX: usize = 32768;
const ROLES: [&str; 4] = ["v000", "v001", "v002", "v003"];
const STEPS: [&str; 5] = ["u-0", "u-1", "u-2", "u-3", "release"];
const STAGES: [&str; 16] = [
    "seed",
    "startup",
    "baseline",
    "formation",
    "u-0",
    "u-1",
    "u-2",
    "u-3",
    "empty-prefix",
    "release",
    "inclusion",
    "recipient",
    "replay",
    "live-tail",
    "stop-engines",
    "inspect",
];
const FIXTURES: [&str; 10] = [
    "seed",
    "verify-live-baseline",
    "verify-live-u-0",
    "verify-live-u-1",
    "verify-live-u-2",
    "verify-live-u-3",
    "verify-live-pre-release",
    "verify-empty-prefixes",
    "verify-inclusion",
    "inspect-stopped",
];
const SOURCES: [&str; 8] = [
    "ironwood-formed-withholding.py",
    "cec-formed-withholding-client.py",
    "ironwood-native-namespace-smoke.py",
    "cec-lab",
    "cec-net-topology.py",
    "cec-net-routing.py",
    "cec-net-exec.py",
    "cec-net-forwarder.py",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reference {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum ScanScope {
    ClosedFormedWithholdingNamespaceFixture {
        runtime_directory: PathBuf,
        public_result: Reference,
        external_closeout: Reference,
        qualification: Reference,
        producer_command: Reference,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanV5 {
    schema: String,
    run_directory: PathBuf,
    run_manifest_sha256: String,
    export_directory: PathBuf,
    export_report_sha256: String,
    wallets: Vec<WalletSource>,
    history: History,
    output_file: PathBuf,
    formed_withholding_namespace: ScanScope,
}
pub(super) fn parse_plan(raw: &[u8]) -> ScanResult<Option<(Plan, ScanScope)>> {
    let value: Value = check(serde_json::from_slice(raw), "F5_PLAN_JSON")?;
    if value["schema"] != "cec-wallet-privacy-scan-plan-v5" {
        return Ok(None);
    }
    strict_json(raw)?;
    let p: PlanV5 = check(serde_json::from_slice(raw), "F5_PLAN_FIELDS")?;
    need(
        p.wallets.len() == 2 && matches!(p.history, History::Signed { .. }),
        "F5_PLAN_SCOPE",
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
        p.formed_withholding_namespace,
    )))
}
fn exact(value: &Value, names: &[&str]) -> ScanResult<()> {
    let map = value.as_object().ok_or(Failure("F5_OBJECT"))?;
    need(
        map.len() == names.len() && names.iter().all(|k| map.contains_key(*k)),
        "F5_CLOSED_FIELDS",
    )
}
fn number(value: &Value, min: u64, max: u64) -> ScanResult<u64> {
    value
        .as_u64()
        .filter(|n| *n >= min && *n <= max)
        .ok_or(Failure("F5_INTEGER"))
}
fn rows(value: &Value) -> ScanResult<&Vec<Value>> {
    value.as_array().ok_or(Failure("F5_ARRAY"))
}
fn digest(value: &Value) -> ScanResult<Id> {
    id(value.as_str().ok_or(Failure("F5_DIGEST"))?)
}
fn canonical_decimal(value: &Value) -> ScanResult<u64> {
    let s = value.as_str().ok_or(Failure("F5_DECIMAL"))?;
    need(
        !s.is_empty()
            && s.len() <= 20
            && !s.starts_with('0')
            && s.bytes().all(|b| b.is_ascii_digit()),
        "F5_DECIMAL",
    )?;
    check(s.parse(), "F5_DECIMAL")
}
fn strict_json(raw: &[u8]) -> ScanResult<Value> {
    // Value's ordinary decoder accepts duplicate object keys. Reject them at
    // every nesting level before using any metadata to widen private scope.
    struct Strict;
    impl<'de> serde::de::Visitor<'de> for Strict {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("strict JSON")
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<Value, E> {
            Ok(Value::Bool(v))
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Value, E> {
            Ok(v.into())
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Value, E> {
            Ok(v.into())
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Value, E> {
            serde_json::Number::from_f64(v)
                .map(Value::Number)
                .ok_or_else(|| E::custom("F5_FLOAT"))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Value, E> {
            Ok(v.into())
        }
        fn visit_string<E: serde::de::Error>(self, v: String) -> std::result::Result<Value, E> {
            Ok(v.into())
        }
        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Value, A::Error> {
            let mut v = Vec::new();
            while let Some(item) = seq.next_element_seed(StrictSeed)? {
                v.push(item);
            }
            Ok(Value::Array(v))
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Value, A::Error> {
            let mut out = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom("F5_DUPLICATE"));
                }
                out.insert(key, map.next_value_seed(StrictSeed)?);
            }
            Ok(Value::Object(out))
        }
    }
    struct StrictSeed;
    impl<'de> serde::de::DeserializeSeed<'de> for StrictSeed {
        type Value = Value;
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            d: D,
        ) -> std::result::Result<Value, D::Error> {
            d.deserialize_any(Strict)
        }
    }
    let mut decoder = serde_json::Deserializer::from_slice(raw);
    let v = check(
        serde::de::DeserializeSeed::deserialize(StrictSeed, &mut decoder),
        "F5_JSON",
    )?;
    check(decoder.end(), "F5_JSON")?;
    Ok(v)
}
type Identity = (u64, u64, u32, u32, u64, u64, i64, i64, i64, i64);
fn identity(m: &fs::Metadata) -> Identity {
    (
        m.dev(),
        m.ino(),
        m.uid(),
        m.mode(),
        m.nlink(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn snapshot(
    path: &Path,
    maximum: usize,
    owner: bool,
) -> ScanResult<(Zeroizing<Vec<u8>>, Identity)> {
    need(
        check(path.canonicalize(), "F5_INPUT_IO")? == path,
        "F5_INPUT_PATH",
    )?;
    let mut f = check(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "F5_INPUT_IO",
    )?;
    let before = check(f.metadata(), "F5_INPUT_IO")?;
    need(
        before.is_file()
            && before.nlink() == 1
            && before.len() <= maximum as u64
            && before.uid() == unsafe { libc::geteuid() }
            && (!owner || before.mode() & 0o077 == 0),
        "F5_INPUT_BOUND",
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    check(
        (&mut f).take((maximum + 1) as u64).read_to_end(&mut raw),
        "F5_INPUT_IO",
    )?;
    need(
        raw.len() == before.len() as usize
            && identity(&before) == identity(&check(f.metadata(), "F5_INPUT_IO")?)
            && identity(&before) == identity(&check(fs::symlink_metadata(path), "F5_INPUT_IO")?),
        "F5_INPUT_CHANGED",
    )?;
    Ok((raw, identity(&before)))
}
struct Held {
    path: PathBuf,
    pin: Id,
    maximum: usize,
    owner: bool,
    identity: Identity,
}
struct Lease {
    file: File,
    path: PathBuf,
    identity: Identity,
}
impl Lease {
    fn check(&self) -> ScanResult<()> {
        need(
            identity(&check(self.file.metadata(), "F5_LEASE_IO")?) == self.identity
                && identity(&check(fs::symlink_metadata(&self.path), "F5_LEASE_IO")?)
                    == self.identity,
            "F5_LEASE_CHANGED",
        )
    }
}
pub(super) struct Authorization {
    pub(super) source: WalletSource,
    run: PathBuf,
    directory: PathBuf,
    output: PathBuf,
    held: Vec<Held>,
    locks: Vec<Lease>,
    total: usize,
    processes: BTreeSet<u64>,
    cgroup: PathBuf,
    index: BTreeMap<String, (Id, u64)>,
    t: Id,
    u: Id,
    receipt: Vec<u8>,
    signed_height: u64,
    seed: Value,
}
impl Authorization {
    fn hold(
        &mut self,
        path: &Path,
        max: usize,
        owner: bool,
        pin: Option<Id>,
    ) -> ScanResult<Zeroizing<Vec<u8>>> {
        let (raw, version) = snapshot(path, max, owner)?;
        self.total = self
            .total
            .checked_add(raw.len())
            .ok_or(Failure("F5_TOTAL_BOUND"))?;
        need(self.total <= MAX_AUTH, "F5_TOTAL_BOUND")?;
        let hash: Id = Sha256::digest(raw.as_slice()).into();
        need(pin.is_none_or(|p| p == hash), "F5_HASH_CHANGED")?;
        if let Some(prior) = self.held.iter().find(|p| p.path == path) {
            need(
                prior.pin == hash && prior.identity == version,
                "F5_HELD_CHANGED",
            )?;
        } else {
            self.held.push(Held {
                path: path.to_path_buf(),
                pin: hash,
                maximum: max,
                owner,
                identity: version,
            });
        }
        Ok(raw)
    }
    fn json(&mut self, path: &Path, owner: bool, pin: Option<Id>) -> ScanResult<Value> {
        strict_json(&self.hold(path, MAX_JSON, owner, pin)?)
    }
    fn reference(&mut self, r: &Reference, root: &Path) -> ScanResult<Value> {
        within(root, &r.path)?;
        self.json(&r.path, false, Some(id(&r.sha256)?))
    }
    fn indexed(&mut self, relative: &str) -> ScanResult<Zeroizing<Vec<u8>>> {
        let (pin, bytes) = *self
            .index
            .get(relative)
            .ok_or(Failure("F5_INDEX_MISSING"))?;
        let path = self.run.join(relative);
        within(&self.run, &path)?;
        let raw = self.hold(&path, MAX_FILE, true, Some(pin))?;
        need(raw.len() as u64 == bytes, "F5_INDEX_SIZE")?;
        Ok(raw)
    }
    fn row(&mut self, relative: &str) -> ScanResult<Value> {
        strict_json(&self.indexed(relative)?)
    }
    fn drow(&mut self, name: &str) -> ScanResult<Value> {
        self.row(&format!("{D_NAME}/{name}"))
    }
    fn lock(&mut self, path: &Path, empty: bool) -> ScanResult<()> {
        within(&self.run, path)?;
        private(path, false)?;
        let file = check(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path),
            "F5_LEASE_IO",
        )?;
        let m = check(file.metadata(), "F5_LEASE_IO")?;
        need(
            m.is_file()
                && m.nlink() == 1
                && if empty {
                    m.len() == 0
                } else {
                    m.len() > 0 && m.len() <= 65536
                },
            "F5_LEASE_IDENTITY",
        )?;
        let lease = Lease {
            file,
            path: path.to_path_buf(),
            identity: identity(&m),
        };
        lease.check()?;
        // SAFETY: advisory shared lock only on the retained existing descriptor.
        need(
            unsafe { libc::flock(lease.file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0,
            "F5_LEASE_ACTIVE",
        )?;
        lease.check()?;
        self.locks.push(lease);
        Ok(())
    }
    pub(super) fn recheck(&self) -> ScanResult<()> {
        for lease in &self.locks {
            lease.check()?;
        }
        for h in &self.held {
            let (raw, version) = snapshot(&h.path, h.maximum, h.owner)?;
            need(
                version == h.identity && Sha256::digest(raw.as_slice()).as_slice() == h.pin,
                "F5_LATE_INPUT_CHANGED",
            )?;
        }
        for pid in &self.processes {
            need(
                !check(
                    Path::new("/proc").join(pid.to_string()).try_exists(),
                    "F5_PROC_IO",
                )?,
                "F5_PROCESS_ACTIVE",
            )?;
        }
        need(
            !check(self.cgroup.try_exists(), "F5_CGROUP_IO")?,
            "F5_CGROUP_ACTIVE",
        )
    }
    pub(super) fn after_output(&self, result: &mut PublicResult, out: &mut File) -> ScanResult<()> {
        if let Err(primary) = self.recheck() {
            result.status = "FAIL";
            result.wallet_histories_unchanged = false;
            // Only this newly-created output descriptor can be modified. Preserve
            // the original authorization error if secondary output IO fails.
            let failed = encode_result(result).and_then(|raw| {
                check(
                    out.set_len(0)
                        .and_then(|_| out.rewind())
                        .and_then(|_| out.write_all(&raw))
                        .and_then(|_| out.sync_all()),
                    "F5_FAILED_RESULT_IO",
                )
            });
            if failed.is_err() {
                // If the FAIL rewrite cannot be retained, remove only this
                // invocation's exact newly created inode. Never leave a known
                // stale PASS path or delete a substituted caller inode.
                if let (Ok(fd), Ok(name)) = (out.metadata(), fs::symlink_metadata(&self.output))
                    && fd.dev() == name.dev()
                    && fd.ino() == name.ino()
                    && name.nlink() == 1
                {
                    let _ = fs::remove_file(&self.output);
                }
            }
            return Err(primary);
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct FormedResult<'a> {
    #[serde(flatten)]
    base: &'a PublicResult,
    formed_withholding_namespace_scope: &'static str,
    recipient_change_and_pending_readonly_verified: bool,
}
pub(super) fn encode_result(result: &PublicResult) -> ScanResult<Vec<u8>> {
    check(
        serde_json::to_vec_pretty(&FormedResult {
            base: result,
            formed_withholding_namespace_scope: "closed_formed_withholding_namespace_alice_bob_retained_fork_pending_and_owned_notes",
            recipient_change_and_pending_readonly_verified: result.wallet_histories_unchanged,
        }),
        "PUBLIC_RESULT_ENCODING",
    )
}

fn object_reference(v: &Value) -> ScanResult<Reference> {
    check(serde_json::from_value(v.clone()), "F5_REFERENCE")
}
fn zero_swap(v: &Value) -> ScanResult<()> {
    exact(v, &["max_bytes", "current_bytes", "peak_bytes", "events"])?;
    need(
        v["max_bytes"] == 0 && v["current_bytes"] == 0 && v["peak_bytes"] == 0,
        "F5_SWAP",
    )?;
    exact(&v["events"], &["high", "max", "fail"])?;
    need(
        v["events"]
            .as_object()
            .is_some_and(|o| o.values().all(|x| x.as_u64() == Some(0))),
        "F5_SWAP",
    )
}
fn pair(v: &Value) -> ScanResult<(u64, u64)> {
    Ok((
        number(&v["pid"], 1, i32::MAX as u64)?,
        number(&v["start_ticks"], 1, u64::MAX)?,
    ))
}
fn ordinary_wallets(plan: &Plan) -> ScanResult<()> {
    need(plan.wallets.len() == 2, "F5_WALLETS")?;
    for (s, name) in plan.wallets.iter().zip(["alice", "bob"]) {
        need(
            s.wallet_directory == plan.run_directory.join("wallets").join(name)
                && s.keyring_directory == plan.run_directory.join("keyrings").join(name),
            "F5_WALLETS",
        )?;
    }
    Ok(())
}
fn same_context(a: &Value, b: &Value, names: &[&str]) -> ScanResult<()> {
    need(
        names.iter().all(|k| !a[*k].is_null() && a[*k] == b[*k]),
        "F5_CONTEXT",
    )
}
const CONTEXT: [&str; 7] = [
    "run_id",
    "manifest_sha256",
    "config_hash_hex",
    "profile_id_hex",
    "genesis_sha256",
    "runtime_plan_sha256",
    "controller_sha256",
];
fn safe_relative(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('/')
        && Path::new(s)
            .components()
            .all(|p| matches!(p, Component::Normal(_)))
}
// Scanner evidence is a deliberately smaller fixed projection of the producer's
// exhaustive control/trace census. The independently pinned producer verifies
// those complex wire/trace layers; no arbitrary index path reaches this reader.
fn index_path(s: &str) -> bool {
    if !safe_relative(s) {
        return false;
    }
    if ["processes.json", "FORMED-WITHHOLDING-TEST.json"].contains(&s) {
        return true;
    }
    let Some(n) = s.strip_prefix(&format!("{D_NAME}/")) else {
        return false;
    };
    if [
        "runtime-plan.json",
        "formed-freeze.json",
        "formed-entry-resources.json",
        "formed-entry-authority.json",
        "formed-same-pid-entry.json",
        "formed-template.json",
        "formed-collected-native.json",
        "formed-entry-closeout-private.json",
        "formed-recipe.json",
        "formed-recipe-arm.json",
        "formed-recipe-live.json",
        "formed-recipient-result.json",
        "formed-recipient-config.json",
    ]
    .contains(&n)
    {
        return true;
    }
    if SOURCES.iter().any(|x| n == format!("source/{x}")) {
        return true;
    }
    if ["fresh", "live", "stopped"]
        .iter()
        .any(|x| n == format!("formed-lease-terminal-{x}.json"))
    {
        return true;
    }
    if ["seed", "inspect"].iter().any(|x| {
        ["handoff", "reacquired"]
            .iter()
            .any(|y| n == format!("formed-{y}-{x}.json"))
    }) {
        return true;
    }
    if STAGES.iter().any(|x| {
        ["attempt", "complete"]
            .iter()
            .any(|y| n == format!("formed-stage-{x}-{y}.json"))
    }) {
        return true;
    }
    if ROLES
        .iter()
        .any(|r| n == format!("formed-signed-replay-{r}.json"))
    {
        return true;
    }
    if [
        "plan.json",
        "formation-stage-seal.json",
        "former-job.json",
        "former-result.json",
        "formation-completion.json",
        "receipt.bin",
        "u.bin",
    ]
    .iter()
    .any(|x| n == format!("formed-client/{x}"))
    {
        return true;
    }
    if STEPS.iter().any(|s| {
        ["claim", "result", "launch", "completion"]
            .iter()
            .any(|k| n == format!("formed-client/ledger/{s}.{k}.json"))
    }) {
        return true;
    }
    if let Some(a) = n.strip_prefix("formed-artifacts/") {
        if [
            "pre-state.json",
            "exact-payment.bin",
            "exact-conflicting-payment.bin",
            "exact-rc.bin",
            "formed-receipt.bin",
            "formed-payment-request.json",
        ]
        .contains(&a)
        {
            return true;
        }
        if FIXTURES.iter().any(|x| {
            ["job", "result", "command"]
                .iter()
                .any(|y| a == format!("{x}-{y}.json"))
        }) {
            return true;
        }
        let p: Vec<_> = a.split('/').collect();
        if p.len() == 3
            && ["signed-empty-history", "signed-history", "stopped-history"].contains(&p[0])
            && ROLES.contains(&p[1])
        {
            for k in ["block", "commit"] {
                if let Some(h) = p[2]
                    .strip_prefix(&format!("{k}-"))
                    .and_then(|v| v.strip_suffix(".json"))
                {
                    return h
                        .parse::<u64>()
                        .is_ok_and(|v| (1..=4096).contains(&v) && v.to_string() == h);
                }
            }
        }
    }
    false
}
fn stage_rows(
    attempt: &Value,
    complete: &Value,
    name: &str,
    plan: &Value,
    arm: u64,
    previous: u64,
) -> ScanResult<u64> {
    exact(
        attempt,
        &[
            "schema",
            "stage",
            "runtime_plan_sha256",
            "deadline_ns",
            "consumed_ns",
        ],
    )?;
    exact(
        complete,
        &[
            "schema",
            "stage",
            "runtime_plan_sha256",
            "deadline_ns",
            "finished_ns",
        ],
    )?;
    need(
        attempt["schema"] == "cec-formed-native-stage-attempt-v1"
            && complete["schema"] == "cec-formed-native-stage-complete-v1"
            && attempt["stage"] == name
            && complete["stage"] == name
            && attempt["runtime_plan_sha256"] == *plan
            && complete["runtime_plan_sha256"] == *plan
            && attempt["deadline_ns"] == complete["deadline_ns"],
        "F5_STAGE",
    )?;
    let consumed = number(&attempt["consumed_ns"], previous, u64::MAX)?;
    let finished = number(&complete["finished_ns"], consumed, u64::MAX)?;
    let deadline = number(
        &attempt["deadline_ns"],
        finished.saturating_add(1),
        u64::MAX,
    )?;
    let offset = match name {
        "seed" => None,
        "startup" => Some(45),
        "baseline" => Some(120),
        "formation" => Some(180),
        "u-0" => Some(209),
        "u-1" => Some(239),
        "u-2" => Some(269),
        "u-3" => Some(299),
        "empty-prefix" => Some(299),
        "release" => Some(305),
        "inclusion" => Some(425),
        "recipient" => Some(485),
        "replay" | "live-tail" => Some(650),
        "stop-engines" => Some(680),
        "inspect" => Some(800),
        _ => return Err(Failure("F5_STAGE")),
    };
    if let Some(seconds) = offset {
        need(
            deadline
                == arm
                    .checked_add(seconds * 1_000_000_000)
                    .ok_or(Failure("F5_TIME"))?,
            "F5_STAGE_DEADLINE",
        )?;
    } else {
        need(
            finished <= arm && deadline.saturating_sub(consumed) <= 120_000_000_000,
            "F5_SEED_DEADLINE",
        )?;
    }
    Ok(finished)
}
impl Authorization {
    pub(super) fn load(
        scope: ScanScope,
        root: &Path,
        plan: &Plan,
        manifest: &Value,
        plan_path: &Path,
        plan_hash: Id,
    ) -> ScanResult<Self> {
        // Fail before any additional private input/wallet access until the
        // native-only qualification has been independently reviewed and pinned.
        let trusted = id(QUALIFICATION_SHA256.ok_or(Failure("F5_UNQUALIFIED"))?)?;
        let ScanScope::ClosedFormedWithholdingNamespaceFixture { qualification, .. } = &scope;
        need(
            id(&qualification.sha256)? == trusted,
            "F5_QUALIFICATION_PIN",
        )?;
        Self::load_qualified(scope, root, plan, manifest, plan_path, plan_hash, trusted)
    }
    fn load_qualified(
        scope: ScanScope,
        root: &Path,
        plan: &Plan,
        manifest: &Value,
        plan_path: &Path,
        plan_hash: Id,
        trusted: Id,
    ) -> ScanResult<Self> {
        let ScanScope::ClosedFormedWithholdingNamespaceFixture {
            runtime_directory: d,
            public_result,
            external_closeout,
            qualification,
            producer_command,
        } = scope;
        ordinary_wallets(plan)?;
        let run = &plan.run_directory;
        need(d == run.join(D_NAME), "F5_RUNTIME_PATH")?;
        within(&root.join(".local"), &d)?;
        private(&d, true)?;
        let mut a = Self {
            source: WalletSource {
                wallet_directory: d.join("formed-artifacts/fork-wallet"),
                keyring_directory: d.join("formed-artifacts/fork-keyring"),
            },
            run: run.clone(),
            directory: d.clone(),
            output: plan.output_file.clone(),
            held: vec![],
            locks: vec![],
            total: 0,
            processes: BTreeSet::new(),
            cgroup: PathBuf::from("/sys/fs/cgroup/invalid"),
            index: BTreeMap::new(),
            t: [0; 32],
            u: [0; 32],
            receipt: vec![],
            signed_height: 0,
            seed: Value::Null,
        };
        a.lock(&run.join("operation.lock"), true)?;
        a.lock(&d.join("formed-controller.lock"), false)?;
        a.lock(&d.join("formed-client/ledger/lease"), true)?;
        a.hold(plan_path, 65536, true, Some(plan_hash))?;
        need(
            a.json(
                &run.join("manifest.json"),
                true,
                Some(id(&plan.run_manifest_sha256)?),
            )? == *manifest,
            "F5_MANIFEST",
        )?;
        let support = root.parent().ok_or(Failure("F5_ROOT"))?.join("cec-support");
        need(
            id(&qualification.sha256)? == trusted,
            "F5_QUALIFICATION_PIN",
        )?;
        let q = a.reference(&qualification, &support)?;
        exact(
            &q,
            &[
                "schema",
                "status",
                "source_commit",
                "source_sha256",
                "runtime_build",
                "fixture_build",
                "former_build",
                "images",
                "producer",
            ],
        )?;
        need(
            q["schema"] == "cec-formed-privacy-qualification-v1"
                && q["status"] == "COMPONENT_QUALIFIED_NATIVE_NOT_RUN",
            "F5_QUALIFICATION",
        )?;
        need(
            field(&q, "source_commit")?.len() == 40
                && field(&q, "source_commit")?
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit()),
            "F5_SOURCE_COMMIT",
        )?;
        exact(&q["source_sha256"], &SOURCES)?;
        for key in ["runtime_build", "fixture_build", "former_build"] {
            a.reference(&object_reference(&q[key])?, &support)?;
        }
        exact(
            &q["images"],
            &[
                "engine",
                "engine_guard",
                "helper",
                "node",
                "wallet",
                "generator",
                "driver",
                "scenario",
                "fixture",
                "former",
                "tracer",
                "python",
            ],
        )?;
        for v in q["images"]
            .as_object()
            .ok_or(Failure("F5_IMAGES"))?
            .values()
        {
            exact(v, &["path", "sha256", "bytes"])?;
            digest(&v["sha256"])?;
            number(&v["bytes"], 1, 1024 * 1024 * 1024)?;
            need(Path::new(field(v, "path")?).is_absolute(), "F5_IMAGE_PATH")?;
        }
        let public = a.reference(&public_result, &support.join("evidence"))?;
        exact(
            &public,
            &[
                "schema",
                "status",
                "run_id",
                "manifest_sha256",
                "config_hash_hex",
                "profile_id_hex",
                "genesis_sha256",
                "runtime_plan_sha256",
                "controller_sha256",
                "qualification_sha256",
                "prelaunch",
                "native_command",
                "producer_plan",
                "collected_sha256",
                "closeout_sha256",
                "index",
                "signed_height",
                "stopped_heights",
                "export_scope",
            ],
        )?;
        need(
            public["schema"] == "cec-formed-withholding-public-result-v1"
                && public["status"] == "CLOSED_NATIVE_COLLECTION_REQUIRES_PRIVACY"
                && public["run_id"] == manifest["run_id"]
                && public["manifest_sha256"] == plan.run_manifest_sha256
                && public["config_hash_hex"] == manifest["config_hash_hex"]
                && public["profile_id_hex"] == manifest["profile_id_hex"]
                && public["profile_id_hex"] == hex::encode(cec_crypto::reference_profile_id())
                && manifest["mode"] == "cec"
                && public["genesis_sha256"] == manifest["engine_genesis_sha256"]
                && digest(&public["qualification_sha256"])? == trusted
                && public["controller_sha256"] == q["source_sha256"][SOURCES[0]]
                && public["export_scope"] == "FIXED_F01_ALLOWLIST_NO_PRIVATE_INPUTS",
            "F5_PUBLIC_CONTEXT",
        )?;
        a.signed_height = number(&public["signed_height"], 1, 4096)?;
        exact(&public["stopped_heights"], &ROLES)?;
        for r in ROLES {
            number(&public["stopped_heights"][r], a.signed_height, 4096)?;
        }
        let index_ref = object_reference(&public["index"])?;
        need(
            index_ref.path == d.join("formed-private-index.json"),
            "F5_INDEX_PATH",
        )?;
        private(&index_ref.path, false)?;
        let index = a.reference(&index_ref, &d)?;
        exact(
            &index,
            &[
                "schema",
                "run_id",
                "manifest_sha256",
                "runtime_plan_sha256",
                "files",
            ],
        )?;
        same_context(
            &index,
            &public,
            &["run_id", "manifest_sha256", "runtime_plan_sha256"],
        )?;
        need(index["schema"] == "cec-formed-private-index-v1", "F5_INDEX")?;
        let entries = index["files"].as_object().ok_or(Failure("F5_INDEX"))?;
        need(
            !entries.is_empty() && entries.len() <= MAX_INDEX,
            "F5_INDEX_BOUND",
        )?;
        for (n, v) in entries {
            need(index_path(n), "F5_INDEX_PATH")?;
            exact(v, &["sha256", "bytes"])?;
            a.index.insert(
                n.clone(),
                (
                    digest(&v["sha256"])?,
                    number(&v["bytes"], 0, MAX_FILE as u64)?,
                ),
            );
        }
        need(
            fixed_index_paths().iter().all(|n| a.index.contains_key(n)),
            "F5_INDEX_MISSING",
        )?;
        // Hold every admitted indexed byte, including retained histories. The
        // total bound is cumulative and never relaxed to accommodate an input.
        for n in a.index.keys().cloned().collect::<Vec<_>>() {
            a.indexed(&n)?;
        }
        let marker = a.row("FORMED-WITHHOLDING-TEST.json")?;
        exact(&marker, &["schema", "run_id", "manifest_sha256"])?;
        need(
            marker["schema"] == "cec-formed-withholding-test-v1",
            "F5_MARKER",
        )?;
        same_context(&marker, &public, &["run_id", "manifest_sha256"])?;
        let owner = a.json(&d.join("formed-controller.lock"), true, None)?;
        let authority = a.drow("formed-entry-authority.json")?;
        need(
            owner["schema"] == "cec-formed-controller-owner-v1"
                && authority["schema"] == "cec-formed-entry-authority-v1"
                && owner["process"] == authority["process"]
                && authority["controller_sha256"] == public["controller_sha256"],
            "F5_CONTROLLER_OWNER",
        )?;
        same_context(
            &owner,
            &public,
            &["run_id", "manifest_sha256", "runtime_plan_sha256"],
        )?;
        same_context(&authority, &public, &["runtime_plan_sha256"])?;
        let collected = a.drow("formed-collected-native.json")?;
        same_context(&collected, &public, &CONTEXT)?;
        need(
            collected["schema"] == "cec-formed-collected-native-v1"
                && collected["status"] == "COLLECTED_NATIVE_REQUIRES_OFFLINE_EXPORT_PRIVACY"
                && collected["export"] == "NOT_RUN"
                && collected["privacy_scan"] == "NOT_RUN"
                && collected["signed_height"] == public["signed_height"]
                && collected["stopped_heights"] == public["stopped_heights"],
            "F5_NATIVE_COLLECTION",
        )?;
        need(
            a.index[&format!("{D_NAME}/formed-collected-native.json")].0
                == digest(&public["collected_sha256"])?
                && a.index
                    .get(&format!("{D_NAME}/formed-entry-closeout-private.json"))
                    .ok_or(Failure("F5_INDEX_MISSING"))?
                    .0
                    == digest(&public["closeout_sha256"])?
                && collected["closeout_sha256"] == public["closeout_sha256"],
            "F5_NATIVE_DIGEST",
        )?;
        for source in SOURCES {
            need(
                a.index
                    .get(&format!("{D_NAME}/source/{source}"))
                    .map(|r| r.0)
                    == Some(digest(&q["source_sha256"][source])?),
                "F5_SOURCE_PIN",
            )?;
        }
        let runtime = a.drow("runtime-plan.json")?;
        need(
            a.index
                .get(&format!("{D_NAME}/runtime-plan.json"))
                .map(|r| r.0)
                == Some(digest(&public["runtime_plan_sha256"])?),
            "F5_RUNTIME_HASH",
        )?;
        need(
            runtime["input"]["source_sha256"] == q["source_sha256"]
                && runtime["input"]["run"].as_str() == run.to_str(),
            "F5_RUNTIME_SOURCE",
        )?;
        for role in [
            "engine",
            "engine_guard",
            "helper",
            "node",
            "wallet",
            "generator",
            "driver",
            "scenario",
        ] {
            need(
                runtime["input"]["binary_sha256"][role] == q["images"][role]["sha256"]
                    && manifest["binaries"][role]["sha256"] == q["images"][role]["sha256"],
                "F5_RUNTIME_IMAGE",
            )?;
        }
        let freeze = a.drow("formed-freeze.json")?;
        same_context(&freeze, &public, &CONTEXT)?;
        for role in ["fixture", "former", "tracer"] {
            need(
                freeze[format!("{role}_image")] == q["images"][role],
                "F5_FIXTURE_IMAGE",
            )?;
        }
        let closed = a.reference(&external_closeout, &support.join("evidence"))?;
        a.closeout(&closed, &collected, &public)?;
        a.prelaunch_and_producer(
            &q,
            &public,
            &public_result,
            &external_closeout,
            &producer_command,
            &support,
        )?;
        a.native_evidence(&q, &public, &collected)?;
        a.export(plan, manifest, &public_result)?;
        for s in [&plan.wallets[0], &plan.wallets[1], &a.source] {
            within(run, &s.wallet_directory)?;
            within(run, &s.keyring_directory)?;
            private(&s.wallet_directory, true)?;
            private(&s.keyring_directory, true)?;
        }
        // Pin only authorized encrypted wallet/head files here; secrets are
        // decrypted later by the unchanged generic matcher and native checks.
        for (w, k) in [
            (run.join("wallets/alice"), run.join("keyrings/alice")),
            (run.join("wallets/bob"), run.join("keyrings/bob")),
            (
                a.source.wallet_directory.clone(),
                a.source.keyring_directory.clone(),
            ),
        ] {
            a.hold(&w.join("wallet.age"), MAX_WALLET_CIPHER, true, None)?;
            a.hold(&k.join("current-head"), 1024, true, None)?;
            a.hold(&k.join("identity.txt"), 256, true, None)?;
        }
        a.hold(
            &d.join("formed-artifacts/fork-sender-journal.age"),
            MAX_WALLET_CIPHER,
            true,
            None,
        )?;
        a.recheck()?;
        Ok(a)
    }
    fn closeout(&mut self, closed: &Value, collected: &Value, public: &Value) -> ScanResult<()> {
        exact(
            closed,
            &[
                "schema",
                "status",
                "run_id",
                "manifest_sha256",
                "runtime_plan_sha256",
                "collected_sha256",
                "closeout_sha256",
                "unit",
                "cgroup",
                "unit_properties",
                "identities",
                "launcher_pid",
                "native_identities",
                "former_identity",
                "swap_before",
                "swap_after",
                "lease_terminals",
            ],
        )?;
        same_context(
            closed,
            public,
            &[
                "run_id",
                "manifest_sha256",
                "runtime_plan_sha256",
                "collected_sha256",
                "closeout_sha256",
            ],
        )?;
        need(
            closed["schema"] == "cec-formed-withholding-external-closeout-v1"
                && closed["status"] == "CLOSED",
            "F5_CLOSEOUT",
        )?;
        let unit = field(closed, "unit")?;
        need(
            unit.starts_with("cec-ram-formed-withholding-")
                && unit.ends_with(".service")
                && unit.len() <= 120
                && unit
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)),
            "F5_UNIT",
        )?;
        let props = &closed["unit_properties"];
        exact(
            props,
            &[
                "Id",
                "LoadState",
                "ActiveState",
                "SubState",
                "MainPID",
                "ControlGroup",
            ],
        )?;
        need(
            props["Id"] == unit
                && props["LoadState"] == "not-found"
                && props["ActiveState"] == "inactive"
                && props["SubState"] == "dead"
                && props["MainPID"] == "0"
                && props["ControlGroup"] == "",
            "F5_UNIT_PRESENT",
        )?;
        let group = field(closed, "cgroup")?;
        need(
            group.starts_with("/user.slice/")
                && group.ends_with(&format!("/{unit}"))
                && safe_relative(&group[1..]),
            "F5_CGROUP",
        )?;
        self.cgroup = Path::new("/sys/fs/cgroup").join(&group[1..]);
        zero_swap(&closed["swap_before"])?;
        zero_swap(&closed["swap_after"])?;
        let private = self.drow("formed-entry-closeout-private.json")?;
        need(
            private["schema"] == "cec-formed-entry-closeout-v1"
                && private["status"] == "CLOSED_NATIVE_COLLECTION"
                && private["native_started"] == true
                && rows(&private["secondary_failures"])?.is_empty()
                && rows(&private["phase_close_failures"])?.is_empty(),
            "F5_PRIVATE_CLOSEOUT",
        )?;
        let tree = &private["whole_tree"];
        need(
            tree["only_outer_and_wrapper_ancestors_live"] == true,
            "F5_TREE",
        )?;
        let terminal = rows(&tree["identities"])?;
        need(
            !terminal.is_empty()
                && terminal.len() <= 1024
                && tree["identities_absent"] == terminal.len(),
            "F5_TREE_CENSUS",
        )?;
        let mut keys = BTreeSet::new();
        for t in terminal {
            let key = pair(t)?;
            need(
                keys.insert(key) && t["exit_code"] == 0 && t["identity_absent"] == true,
                "F5_TERMINAL",
            )?;
            self.processes.insert(key.0);
        }
        let mut external = BTreeSet::new();
        for t in rows(&closed["identities"])? {
            exact(t, &["pid", "start_ticks"])?;
            need(external.insert(pair(t)?), "F5_IDENTITY_DUPLICATE")?;
        }
        need(keys == external, "F5_TERMINAL_CENSUS")?;
        self.processes
            .insert(number(&closed["launcher_pid"], 1, i32::MAX as u64)?);
        for t in rows(&private["children"])? {
            need(
                keys.contains(&pair(t)?)
                    && t["reaped"] == true
                    && t["identity_absent"] == true
                    && t["exit_code"] == 0
                    && t.get("cleanup_error").is_none_or(Value::is_null),
                "F5_OWNED_CHILD",
            )?;
        }
        let history = self.row("processes.json")?;
        let processes = rows(&history["processes"])?;
        need(
            processes.len() == 8 && rows(&closed["native_identities"])?.len() == 8,
            "F5_NATIVE_EIGHT",
        )?;
        let mut roles = BTreeSet::new();
        let mut native_pairs = BTreeSet::new();
        for native in rows(&closed["native_identities"])? {
            exact(native, &["operator", "kind", "pid", "start_ticks"])?;
            let role = field(native, "operator")?;
            let kind = field(native, "kind")?;
            let key = pair(native)?;
            need(
                ROLES.contains(&role)
                    && ["node", "engine"].contains(&kind)
                    && roles.insert((role, kind))
                    && native_pairs.insert(key)
                    && keys.contains(&key),
                "F5_NATIVE_PAIR",
            )?;
            let matching: Vec<_> = processes
                .iter()
                .filter(|p| p["pid"].as_u64() == Some(key.0))
                .collect();
            need(matching.len() == 1, "F5_NATIVE_PROCESS")?;
            let p = matching[0];
            need(
                canonical_decimal(&p["start_ticks"])? == key.1
                    && p["operator"] == role
                    && p["kind"] == kind
                    && p["exit_code"] == 0
                    && p["terminal"] == "EXIT_OBSERVED",
                "F5_NATIVE_PROCESS",
            )?;
            let t = terminal
                .iter()
                .find(|t| pair(t).ok() == Some(key))
                .ok_or(Failure("F5_NATIVE_TERMINAL"))?;
            need(t["label"] == format!("{role}-{kind}"), "F5_NATIVE_LABEL")?;
        }
        let formation = self.drow("formed-client/formation-completion.json")?;
        let former = &formation["former"];
        let tracer = &formation["tracer"];
        exact(
            &closed["former_identity"],
            &["pid", "start_ticks", "parent_pid"],
        )?;
        need(
            pair(former)? == pair(&closed["former_identity"])?
                && former["parent_pid"] == closed["former_identity"]["parent_pid"]
                && former["parent_pid"] == tracer["pid"]
                && keys.contains(&pair(tracer)?)
                && !keys.contains(&pair(former)?)
                && former["terminal_source"] == "process_trace"
                && former["exit_code"] == 0
                && former["identity_absent"] == true
                && former.get("reaped").is_none()
                && tracer["exit_code"] == 0
                && tracer["reaped"] == true
                && tracer["identity_absent"] == true,
            "F5_FORMER_GRAPH",
        )?;
        self.processes.insert(pair(former)?.0);
        exact(&closed["lease_terminals"], &["fresh", "live", "stopped"])?;
        for phase in ["fresh", "live", "stopped"] {
            let name = format!("formed-lease-terminal-{phase}.json");
            let row = self.drow(&name)?;
            need(
                row["schema"] == "cec-formed-lease-terminal-v1"
                    && row["status"] == "CLOSED"
                    && row["stage_or_close_exception"] == false
                    && row["lease_close_exception"] == false
                    && self.index.get(&format!("{D_NAME}/{name}")).map(|r| r.0)
                        == Some(digest(&closed["lease_terminals"][phase])?),
                "F5_LEASE_TERMINAL",
            )?;
        }
        same_context(collected, public, &CONTEXT)?;
        Ok(())
    }
    fn prelaunch_and_producer(
        &mut self,
        q: &Value,
        public: &Value,
        public_ref: &Reference,
        closed_ref: &Reference,
        command_ref: &Reference,
        support: &Path,
    ) -> ScanResult<()> {
        let local = self
            .run
            .parent()
            .and_then(Path::parent)
            .ok_or(Failure("F5_RUN_PARENT"))?
            .to_path_buf();
        let prelaunch = self.reference(&object_reference(&public["prelaunch"])?, &local)?;
        need(
            prelaunch["schema"] == "cec-f01-prelaunch-seal-v1"
                && prelaunch["status"] == "SEALED_NATIVE_NOT_RUN",
            "F5_PRELAUNCH",
        )?;
        let prepared = self.reference(&object_reference(&prelaunch["prepared"])?, &local)?;
        need(
            prepared == prelaunch["prepared_record"]
                && prepared["schema"] == "cec-f01-prepared-inputs-v1"
                && prepared["status"] == "PREPARED_NATIVE_NOT_RUN"
                && prepared["native_execution"] == false
                && prepared["privacy_verification"] == "NOT_RUN"
                && prepared["runtime_source_sha256"] == q["source_sha256"],
            "F5_PREPARED",
        )?;
        same_context(
            &prepared,
            public,
            &[
                "run_id",
                "manifest_sha256",
                "config_hash_hex",
                "profile_id_hex",
                "genesis_sha256",
            ],
        )?;
        let native = self.reference(
            &object_reference(&public["native_command"])?,
            &support.join("evidence"),
        )?;
        command_success(&native)?;
        need(native["command"] == prepared["argv"], "F5_NATIVE_COMMAND")?;
        self.command_log(&object_reference(&public["native_command"])?, &native)?;
        exact(&q["producer"], &["source", "plan_schema"])?;
        need(
            q["producer"]["plan_schema"] == "cec-formed-withholding-producer-plan-v1",
            "F5_PRODUCER_SCHEMA",
        )?;
        let source = object_reference(&q["producer"]["source"])?;
        within(support, &source.path)?;
        self.hold(&source.path, MAX_JSON, false, Some(id(&source.sha256)?))?;
        let planref = object_reference(&public["producer_plan"])?;
        let plan = self.reference(&planref, &support.join("evidence"))?;
        exact(
            &plan,
            &[
                "schema",
                "run_id",
                "manifest_sha256",
                "runtime_plan_sha256",
                "qualification_sha256",
                "prelaunch",
                "public_result",
                "external_closeout",
                "inputs",
            ],
        )?;
        same_context(
            &plan,
            public,
            &[
                "run_id",
                "manifest_sha256",
                "runtime_plan_sha256",
                "qualification_sha256",
                "prelaunch",
            ],
        )?;
        need(
            plan["schema"] == q["producer"]["plan_schema"]
                && plan["public_result"].as_str() == public_ref.path.to_str()
                && plan["external_closeout"].as_str() == closed_ref.path.to_str(),
            "F5_PRODUCER_PLAN",
        )?;
        let inputs = self.reference(
            &object_reference(&plan["inputs"])?,
            &support.join("evidence"),
        )?;
        exact(
            &inputs,
            &["schema", "qualification", "native_command", "index_paths"],
        )?;
        need(
            inputs["schema"] == "cec-formed-withholding-producer-inputs-v1"
                && inputs["native_command"] == public["native_command"]
                && digest(&inputs["qualification"]["sha256"])?
                    == digest(&public["qualification_sha256"])?,
            "F5_PRODUCER_INPUTS",
        )?;
        let qualified = self.reference(&object_reference(&inputs["qualification"])?, support)?;
        need(qualified == *q, "F5_PRODUCER_INPUTS")?;
        let census = self.reference(&object_reference(&inputs["index_paths"])?, support)?;
        need(census == index_contract(), "F5_INDEX_CONTRACT")?;
        let command = self.reference(command_ref, &support.join("evidence"))?;
        command_success(&command)?;
        self.processes
            .insert(number(&command["pid"], 1, i32::MAX as u64)?);
        let argv = rows(&command["command"])?;
        let split = argv
            .iter()
            .position(|v| v == "--")
            .ok_or(Failure("F5_PRODUCER_ARGV"))?;
        need(
            argv.first() == Some(&Value::from("python3"))
                && argv.get(2) == Some(&Value::from("scripts/cec-ram-only.py")),
            "F5_PRODUCER_WRAPPER",
        )?;
        let expected = serde_json::json!([
            "python3",
            "-I",
            "-B",
            source.path,
            "--plan",
            planref.path,
            "--plan-sha256",
            planref.sha256
        ]);
        need(
            &argv[split + 1..] == rows(&expected)?.as_slice(),
            "F5_PRODUCER_ARGV",
        )?;
        let log = self.command_log(command_ref, &command)?;
        let emitted: Vec<Value> = log
            .split(|b| *b == b'\n')
            .filter_map(|r| strict_json(r).ok())
            .filter(|v| v["status"] == "CLOSED_NATIVE_COLLECTION_REQUIRES_PRIVACY")
            .collect();
        need(emitted.len() == 1, "F5_PRODUCER_OUTPUT")?;
        exact(
            &emitted[0],
            &["status", "public_result", "external_closeout"],
        )?;
        need(
            emitted[0]["public_result"]
                == serde_json::json!({"path":public_ref.path,"sha256":public_ref.sha256})
                && emitted[0]["external_closeout"]
                    == serde_json::json!({"path":closed_ref.path,"sha256":closed_ref.sha256}),
            "F5_PRODUCER_OUTPUT",
        )?;
        Ok(())
    }
    fn command_log(
        &mut self,
        reference: &Reference,
        command: &Value,
    ) -> ScanResult<Zeroizing<Vec<u8>>> {
        let path = reference.path.with_extension("log");
        within(
            reference.path.parent().ok_or(Failure("F5_COMMAND_PATH"))?,
            &path,
        )?;
        self.hold(
            &path,
            MAX_JSON,
            false,
            Some(digest(&command["log_sha256"])?),
        )
    }
    fn native_evidence(&mut self, q: &Value, public: &Value, collected: &Value) -> ScanResult<()> {
        let arm = number(&collected["arm_ns"], 1, u64::MAX - 820_000_000_000)?;
        let mut previous = 1;
        for name in STAGES {
            previous = stage_rows(
                &self.drow(&format!("formed-stage-{name}-attempt.json"))?,
                &self.drow(&format!("formed-stage-{name}-complete.json"))?,
                name,
                &public["runtime_plan_sha256"],
                arm,
                previous,
            )?;
        }
        exact(&collected["fixture_commands"], &FIXTURES)?;
        let closed = self.drow("formed-entry-closeout-private.json")?;
        let children = rows(&closed["children"])?;
        let mut fixture_results = BTreeMap::new();
        let mut fixture_pairs = BTreeSet::new();
        for name in FIXTURES {
            let stem = format!("formed-artifacts/{name}");
            let job = self.drow(&(stem.clone() + "-job.json"))?;
            let result = self.drow(&(stem.clone() + "-result.json"))?;
            let cmd = self.drow(&(stem.clone() + "-command.json"))?;
            exact(
                &cmd,
                &[
                    "schema",
                    "input_sha256",
                    "result_sha256",
                    "image_sha256",
                    "child",
                    "observed_ns",
                    "action",
                    "observation",
                    "deadline_ns",
                ],
            )?;
            let jobhash = self.index[&format!("{D_NAME}/{stem}-job.json")].0;
            let result_hash = self.index[&format!("{D_NAME}/{stem}-result.json")].0;
            need(
                cmd["schema"] == "cec-formed-fixture-command-v1"
                    && digest(&cmd["input_sha256"])? == jobhash
                    && digest(&cmd["result_sha256"])? == result_hash
                    && cmd["image_sha256"] == q["images"]["fixture"]["sha256"]
                    && digest(&collected["fixture_commands"][name])?
                        == self.index[&format!("{D_NAME}/{stem}-command.json")].0,
                "F5_FIXTURE_COMMAND",
            )?;
            let action = if name.starts_with("verify-live-") {
                "verify-live"
            } else {
                name
            };
            need(
                job["schema"] == "cec-publication-formed-withholding-fixture-v1"
                    && job["action"] == action
                    && result["schema"] == "cec-publication-formed-withholding-fixture-result-v1"
                    && result["status"] == "PASS"
                    && result["action"] == action
                    && cmd["action"] == action
                    && cmd["observation"] == job["observation"]
                    && job["run"].as_str() == self.run.to_str()
                    && job["artifact_directory"].as_str()
                        == self.directory.join("formed-artifacts").to_str()
                    && job["output"].as_str()
                        == self.directory.join(format!("{stem}-result.json")).to_str(),
                "F5_FIXTURE_CONTEXT",
            )?;
            same_context(
                &job,
                public,
                &[
                    "run_id",
                    "manifest_sha256",
                    "config_hash_hex",
                    "profile_id_hex",
                ],
            )?;
            same_context(
                &result,
                public,
                &["run_id", "manifest_sha256", "config_hash_hex"],
            )?;
            let key = pair(&cmd["child"])?;
            need(fixture_pairs.insert(key), "F5_FIXTURE_REUSED")?;
            let child = children
                .iter()
                .find(|r| pair(r).ok() == Some(key))
                .ok_or(Failure("F5_FIXTURE_CHILD"))?;
            need(
                child["argv"]
                    == serde_json::json!([
                        q["images"]["fixture"]["path"],
                        "--input",
                        self.directory.join(format!("{stem}-job.json")),
                        "--input-sha256",
                        hex::encode(jobhash)
                    ])
                    && child["signals"] == serde_json::json!([])
                    && number(&cmd["observed_ns"], 1, u64::MAX)?
                        < number(&cmd["deadline_ns"], 1, u64::MAX)?,
                "F5_FIXTURE_CHILD",
            )?;
            fixture_results.insert(name, result);
        }
        self.seed = fixture_results["seed"].clone();
        self.t = digest(&self.seed["tx_id_hex"])?;
        self.u = digest(&self.seed["conflicting_tx_id_hex"])?;
        need(
            self.t != self.u
                && self.seed["no_receipt_constructed"] == true
                && self.seed["native_engine_started"] == false
                && self.seed["wallet_input_locks_and_exact_payments_persisted"] == true
                && self.seed["conflicting_nonoverlap_reservation_retained"] == true
                && self.seed["exactly_one_overlapping_nullifier"] == true
                && self.seed["tree_size"] == 2,
            "F5_SEED",
        )?;
        for (name, key) in [
            ("exact-payment.bin", "payment_sha256"),
            (
                "exact-conflicting-payment.bin",
                "conflicting_payment_sha256",
            ),
            ("exact-rc.bin", "rc_sha256"),
            ("pre-state.json", "pre_state_sha256"),
            ("formed-payment-request.json", "payment_request_sha256"),
        ] {
            need(
                self.index
                    .get(&format!("{D_NAME}/formed-artifacts/{name}"))
                    .map(|p| p.0)
                    == Some(digest(&self.seed[key])?),
                "F5_SEED_ARTIFACT",
            )?;
        }
        let pre = self.drow("formed-artifacts/pre-state.json")?;
        same_context(
            &pre,
            &self.seed,
            &[
                "run_id",
                "manifest_sha256",
                "config_hash_hex",
                "tx_id_hex",
                "conflicting_tx_id_hex",
                "wallets",
                "payment_sha256",
                "conflicting_payment_sha256",
                "rc_sha256",
                "payment_request_sha256",
            ],
        )?;
        need(
            pre["schema"] == "cec-formed-withholding-pre-state-v1" && pre["sender"] == "alice",
            "F5_PRE_STATE",
        )?;
        for name in FIXTURES.iter().filter(|n| n.starts_with("verify-live-")) {
            let r = &fixture_results[name];
            need(
                r["t_receipts"] == 0 && r["u_receipts"] == 0 && rows(&r["validators"])?.len() == 4,
                "F5_LIVE_RECEIPT",
            )?;
            for (v, role) in rows(&r["validators"])?.iter().zip(ROLES) {
                need(
                    v["operator"] == role
                        && v["strict_own_publish_signature"] == "PASS"
                        && v["payment_sha256"] == self.seed["payment_sha256"]
                        && v["rc_sha256"] == self.seed["rc_sha256"]
                        && v["signer_index"] == self.seed["operator_signer_indexes"][role],
                    "F5_LIVE_VOTE",
                )?;
            }
        }
        self.receipt = self
            .indexed(&format!("{D_NAME}/formed-artifacts/formed-receipt.bin"))?
            .to_vec();
        need(
            !self.receipt.is_empty()
                && self.receipt.len() <= 65536
                && self
                    .indexed(&format!("{D_NAME}/formed-client/receipt.bin"))?
                    .as_slice()
                    == self.receipt,
            "F5_RECEIPT_BYTES",
        )?;
        let client_plan = self.drow("formed-client/plan.json")?;
        same_context(
            &client_plan,
            public,
            &[
                "run_id",
                "manifest_sha256",
                "config_hash_hex",
                "profile_id_hex",
                "genesis_sha256",
                "runtime_plan_sha256",
            ],
        )?;
        need(
            client_plan["client_sha256"] == q["source_sha256"]["cec-formed-withholding-client.py"]
                && client_plan["interpreter_sha256"] == q["images"]["python"]["sha256"]
                && client_plan["parent"]["source_sha256"] == public["controller_sha256"]
                && client_plan["arm_ns"] == arm,
            "F5_CLIENT_CONTEXT",
        )?;
        self.formation_and_actions(&q["images"], &collected["oracle"], arm)?;
        let inclusion = &fixture_results["verify-inclusion"];
        let inspection = &fixture_results["inspect-stopped"];
        need(
            *inspection == collected["inspection"]
                && inspection["wallets"] == self.seed["wallets"]
                && inclusion["signed_height"] == self.signed_height
                && inclusion["tree_size"] == 4
                && inclusion["t_entries"] == 1
                && inclusion["u_entries"] == 0
                && inspection["signed_height"] == self.signed_height
                && inspection["root_hex"] == inclusion["root_hex"]
                && inspection["tree_size"] == 4,
            "F5_INCLUSION_STOPPED",
        )?;
        let empty = &fixture_results["verify-empty-prefixes"];
        exact(&collected["oracle"]["formed"]["heights"], &ROLES)?;
        let formed_height = ROLES
            .iter()
            .map(|r| number(&collected["oracle"]["formed"]["heights"][r], 2, 4094))
            .collect::<ScanResult<Vec<_>>>()?
            .into_iter()
            .max()
            .ok_or(Failure("F5_FORMATION_HEIGHT"))?;
        let empty_height = number(&empty["height"], formed_height + 2, 4096)?;
        need(
            collected["oracle"]["empty-prefixes"]["verified"] == *empty,
            "F5_EMPTY_ORACLE",
        )?;

        need(
            empty["t_entries"] == 0 && empty["u_entries"] == 0,
            "F5_EMPTY_PREFIX",
        )?;
        let mut expected_index = fixed_index_paths();
        for (role, v) in ROLES.into_iter().zip(rows(&inspection["validators"])?) {
            need(
                v["operator"] == role
                    && v["height"] == public["stopped_heights"][role]
                    && v["reserve_count"] == 1
                    && v["certified_tx_id_hex"] == hex::encode(self.t)
                    && v["t_inclusions"] == 1
                    && v["u_inclusions"] == 0
                    && v["u_only_reserved_to"]
                        == if role == "v003" {
                            Value::from(hex::encode(self.u))
                        } else {
                            Value::Null
                        },
                "F5_STOPPED_VALIDATOR",
            )?;
            let members = rows(&pre["members"])?;
            need(members.len() == 4, "F5_PRE_MEMBERS")?;
            let before = members
                .iter()
                .find(|m| m["operator"] == role)
                .ok_or(Failure("F5_PRE_MEMBER"))?;
            let history = check(
                serde_json::to_vec(&before["reserve_history"]),
                "F5_RESERVE_ENCODING",
            )?;
            let vote = check(
                hex::decode(field(before, "reserve_vote_hex")?),
                "F5_RESERVE_VOTE",
            )?;
            let baseline = rows(&fixture_results["verify-live-baseline"]["validators"])?
                .iter()
                .find(|m| m["operator"] == role)
                .ok_or(Failure("F5_BASELINE_ROLE"))?;
            need(
                digest(&v["reserve_history_sha256"])? == Id::from(Sha256::digest(history))
                    && digest(&v["reserve_vote_sha256"])? == Id::from(Sha256::digest(vote))
                    && v["publish_vote_sha256"] == baseline["publish_vote_sha256"]
                    && v["rc_sha256"] == self.seed["rc_sha256"]
                    && v["payment_sha256"] == self.seed["payment_sha256"]
                    && v["checkpoint_receipt_sha256"] == inclusion["receipt_sha256"],
                "F5_IMMUTABLE_RESERVATION_HISTORY",
            )?;
            let replay = self.drow(&format!("formed-signed-replay-{role}.json"))?;
            need(
                replay["status"] == "VERIFIED_SIGNED_FULL_REPLAY"
                    && replay["height"] == self.signed_height
                    && replay["verified_blocks"] == self.signed_height
                    && replay["tree_size"] == 4
                    && replay["root_hex"] == inclusion["root_hex"]
                    && replay["engine_genesis_sha256"] == public["genesis_sha256"],
                "F5_REPLAY",
            )?;
            amount(&replay["issued_atomic"])?;
            amount(&replay["burned_atomic"])?;
            number(&replay["spent_count"], 0, u64::MAX)?;
            for (scope, height) in [
                ("signed-empty-history", empty_height),
                ("signed-history", self.signed_height),
                (
                    "stopped-history",
                    number(&public["stopped_heights"][role], self.signed_height, 4096)?,
                ),
            ] {
                for n in 1..=height {
                    for kind in ["block", "commit"] {
                        let path =
                            format!("{D_NAME}/formed-artifacts/{scope}/{role}/{kind}-{n}.json");
                        need(self.index.contains_key(&path), "F5_HISTORY_MISSING")?;
                        expected_index.insert(path);
                    }
                }
            }
        }
        need(
            rows(&inspection["validators"])?.len() == 4
                && self.index.keys().cloned().collect::<BTreeSet<_>>() == expected_index,
            "F5_STOPPED_FOUR_OR_INDEX",
        )?;
        let recipient = self.drow("formed-recipient-result.json")?;
        need(
            recipient["tx_id_hex"] == hex::encode(self.t)
                && recipient["state"] == "CHECKPOINTED"
                && recipient["receipt_independently_verified"] == true
                && number(&recipient["checkpoint_height_verified"], 1, 4096)?
                    >= number(&inclusion["checkpoint_height"], 1, self.signed_height)?
                && collected["stages"]["recipient"]["result"] == recipient
                && digest(&collected["stages"]["recipient"]["result_sha256"])?
                    == self.index[&format!("{D_NAME}/formed-recipient-result.json")].0
                && collected["stages"]["recipient"]["request_sha256"]
                    == self.seed["payment_request_sha256"],
            "F5_RECIPIENT",
        )?;
        Ok(())
    }
    fn formation_and_actions(
        &mut self,
        images: &Value,
        oracle: &Value,
        arm: u64,
    ) -> ScanResult<()> {
        let seal = self.drow("formed-client/formation-stage-seal.json")?;
        let result = self.drow("formed-client/former-result.json")?;
        let complete = self.drow("formed-client/formation-completion.json")?;
        let plan = self.drow("formed-client/plan.json")?;
        let runtime = self.drow("runtime-plan.json")?;
        let python = copied_interpreter(
            &images["python"],
            &runtime["input"]["tool_images"]["python"],
            &plan["parent"]["image"],
        )?;
        let mut signers = Vec::new();
        for r in &ROLES[..3] {
            signers.push(number(&self.seed["operator_signer_indexes"][r], 0, 3)?);
        }
        signers.sort_unstable();
        need(
            signers.windows(2).all(|p| p[0] < p[1])
                && seal["publish_signers"] == serde_json::json!(signers)
                && result["publish_signers"] == seal["publish_signers"]
                && plan["formation"]["publish_signers"] == seal["publish_signers"]
                && plan["schema"] == "cec-formed-withholding-client-plan-v2"
                && result["schema"] == "cec-offline-formed-receipt-result-v1"
                && result["status"] == "PASS_FORMATION_ONLY"
                && result["helper_sha256"] == images["former"]["sha256"]
                && result["observer_sha256"] == images["helper"]["sha256"]
                && result["tx_id_hex"] == hex::encode(self.t)
                && result["payment_sha256"] == self.seed["payment_sha256"]
                && result["rc_sha256"] == self.seed["rc_sha256"]
                && digest(&result["receipt_sha256"])? == Id::from(Sha256::digest(&self.receipt))
                && result["receipt_bytes"] == self.receipt.len()
                && rows(&seal["observation_sha256"])?.len() == 24,
            "F5_FORMATION_SEAL",
        )?;
        for (name, key) in [
            ("former-job.json", "job_sha256"),
            ("former-result.json", "result_sha256"),
            ("receipt.bin", "receipt_sha256"),
        ] {
            need(
                digest(&complete[key])? == self.index[&format!("{D_NAME}/formed-client/{name}")].0
                    && plan["formation"][key] == complete[key],
                "F5_FORMATION_CAPTURE",
            )?;
        }
        need(
            oracle["formed"]["completion"] == complete && oracle["formed"]["result"] == result,
            "F5_FORMATION_ORACLE",
        )?;
        let closed = self.drow("formed-entry-closeout-private.json")?;
        let children = rows(&closed["children"])?;
        let mut seen = BTreeSet::from([pair(&complete["tracer"])?, pair(&complete["former"])?]);
        need(seen.len() == 2, "F5_FORMATION_IDENTITIES")?;
        let upayment = self.indexed(&format!("{D_NAME}/formed-client/u.bin"))?;
        need(
            Sha256::digest(upayment.as_slice()).as_slice()
                == digest(&self.seed["conflicting_payment_sha256"])?,
            "F5_U_BYTES",
        )?;
        let plan_hash = self.index[&format!("{D_NAME}/formed-client/plan.json")].0;
        for (i, step) in STEPS.into_iter().enumerate() {
            let claim = self.drow(&format!("formed-client/ledger/{step}.claim.json"))?;
            let result = self.drow(&format!("formed-client/ledger/{step}.result.json"))?;
            let launch = self.drow(&format!("formed-client/ledger/{step}.launch.json"))?;
            let child = pair(&result["child"])?;
            let terminal = children
                .iter()
                .find(|r| pair(r).ok() == Some(child))
                .ok_or(Failure("F5_ACTION_TERMINAL"))?;
            let expected_argv = serde_json::json!([
                python,
                "-B",
                self.directory
                    .join("source/cec-formed-withholding-client.py"),
                "--directory",
                self.directory.join("formed-client"),
                "--plan-sha256",
                hex::encode(plan_hash),
                "--step",
                step
            ]);
            need(
                terminal["actual_argv"] == expected_argv
                    && launch["argv"] == expected_argv
                    && terminal["signals"] == serde_json::json!([])
                    && terminal["reaped"] == true
                    && terminal["exit_code"] == 0
                    && terminal["identity_absent"] == true,
                "F5_ACTION_TERMINAL",
            )?;
            if i == 4 {
                need(oracle["released"] == result, "F5_RELEASE_ORACLE")?;
            }

            need(
                seen.insert(child)
                    && pair(&claim["child"])? == child
                    && result["schema"] == "cec-formed-withholding-action-result-v1"
                    && result["status"]
                        == if step == "release" {
                            "CHECKTX_ADMITTED_ONLY"
                        } else {
                            "U_ADMITTED_ONLY"
                        }
                    && result["step"] == step
                    && digest(&result["plan_sha256"])? == plan_hash
                    && digest(&result["claim_sha256"])?
                        == self.index[&format!("{D_NAME}/formed-client/ledger/{step}.claim.json")]
                            .0
                    && digest(&claim["launch_sha256"])?
                        == self.index[&format!("{D_NAME}/formed-client/ledger/{step}.launch.json")]
                            .0
                    && launch["schema"] == "cec-formed-withholding-launch-v1"
                    && launch["step"] == step
                    && launch["plan_sha256"] == result["plan_sha256"],
                "F5_ACTION_JOIN",
            )?;
            let offset = [185, 215, 245, 275, 300][i] * 1_000_000_000u64;
            // Child transport timing/endpoint fields are validated by the pinned
            // producer using the exact client source. Here retain slot ordering
            // and bind literal request bytes independently.
            number(
                &launch["created_ns"],
                arm + offset,
                arm + offset
                    + if i == 4 {
                        5_000_000_000
                    } else {
                        24_000_000_000
                    },
            )?;
            let start = number(
                &result["started_ns"],
                number(
                    &launch["created_ns"],
                    arm + offset,
                    arm + offset + 1_000_000_000,
                )?,
                arm + offset + 1_000_000_000,
            )?;
            number(
                &result["finished_ns"],
                start,
                arm + offset
                    + if i == 4 {
                        5_000_000_000
                    } else {
                        10_000_000_000
                    },
            )?;
            let request = if i == 4 {
                let mut wire = (self.receipt.len() as u32).to_le_bytes().to_vec();
                wire.extend_from_slice(&self.receipt);
                serde_json::json!({"jsonrpc":"2.0","id":1,"method":"broadcast_tx_sync","params":{"tx":cec_api::encode(&wire)}})
            } else {
                serde_json::json!({"operation":"submit_payment","payment_b64":cec_api::encode(&upayment)})
            };
            let mut raw = check(serde_json::to_vec(&request), "F5_REQUEST_ENCODING")?;
            raw.push(b'\n');
            need(
                digest(&result["request_sha256"])? == Id::from(Sha256::digest(raw)),
                "F5_REQUEST_DIGEST",
            )?;
            if i < 4 {
                let completion =
                    self.drow(&format!("formed-client/ledger/{step}.completion.json"))?;
                need(
                    pair(&completion["child"])? == child
                        && completion["child"]["reaped"] == true
                        && completion["child"]["exit_code"] == 0
                        && completion["child"]["identity_absent"] == true,
                    "F5_ACTION_COMPLETION",
                )?;
                let o = &oracle[step];
                need(o["admission"] == result, "F5_U_ORACLE")?;
                exact(&o["observations"], &ROLES)?;
                let absent: Vec<_> = ROLES
                    .iter()
                    .flat_map(|r| [format!("{r}-t"), format!("{r}-u")])
                    .collect();
                exact(
                    &o["absences"],
                    &absent.iter().map(String::as_str).collect::<Vec<_>>(),
                )?;
                for v in o["absences"]
                    .as_object()
                    .ok_or(Failure("F5_U_ORACLE"))?
                    .values()
                {
                    need(
                        *v == serde_json::json!({"ok":false,"code":"NOT_FOUND","data":null}),
                        "F5_PREMATURE_RECEIPT",
                    )?;
                }
                for role in ROLES {
                    let v = &o["observations"][role];
                    let h = &v["health"];
                    let s = &v["status"];
                    need(
                        h["ready"] == true
                            && h["signing_halted"] == false
                            && h["reserve_count"] == 1
                            && h["config_hash_hex"] == self.seed["config_hash_hex"],
                        "F5_U_HEALTH",
                    )?;
                    if role == ROLES[i] {
                        need(
                            h["backlog"] == 0
                                && s["tx_id_hex"] == hex::encode(self.u)
                                && s["last_error"] == "UNAVAILABLE"
                                && s["receipt_b64"].is_null()
                                && s["checkpoint_height"].is_null()
                                && ["UNKNOWN", "PENDING_UNKNOWN"]
                                    .iter()
                                    .any(|x| s["status"] == *x),
                            "F5_U_STALL",
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
    fn export(&mut self, plan: &Plan, manifest: &Value, public: &Reference) -> ScanResult<()> {
        let report = self.json(
            &plan.export_directory.join("report.json"),
            false,
            Some(id(&plan.export_report_sha256)?),
        )?;
        need(
            report["status"] == "PASS"
                && report["private_key_scan"] == "PASS"
                && report["run_id"] == manifest["run_id"]
                && report["output"].as_str() == plan.export_directory.to_str(),
            "F5_EXPORT",
        )?;
        let files = report["files_sha256"]
            .as_object()
            .ok_or(Failure("F5_EXPORT_FILES"))?;
        let mut allowed = BTreeSet::new();
        for v in rows(&manifest["public_files"])? {
            let n = v.as_str().ok_or(Failure("F5_EXPORT_PATH"))?;
            need(safe_relative(n), "F5_EXPORT_PATH")?;
            allowed.insert(n.to_owned());
            need(
                files.get(n) == manifest["immutable_files_sha256"].get(n),
                "F5_EXPORT_IMMUTABLE",
            )?;
        }
        for n in [
            "manifest-public.json",
            "status.json",
            "processes.json",
            "verified-history/result.json",
            "formed/result.json",
        ] {
            allowed.insert(n.to_owned());
        }
        let processes = self.row("processes.json")?;
        for p in rows(&processes["processes"])? {
            let n = field(p, "log")?;
            need(
                Path::new(n).parent() == Some(Path::new("logs")) && safe_relative(n),
                "F5_EXPORT_LOG",
            )?;
            allowed.insert(n.to_owned());
        }
        let History::Signed { directory, height } = &plan.history else {
            return Err(Failure("F5_SIGNED_HISTORY"));
        };
        need(
            *height == self.signed_height
                && directory == &plan.export_directory.join("verified-history/v000"),
            "F5_SIGNED_HISTORY",
        )?;
        for r in ROLES {
            allowed.insert(format!("metrics/{r}.json"));
            allowed.insert(format!("verified-history/{r}-observer.log"));
            for h in 1..=*height {
                for k in ["block", "commit"] {
                    let n = format!("verified-history/{r}/{k}-{h}.json");
                    allowed.insert(n.clone());
                    let pin = self
                        .index
                        .get(&format!(
                            "{D_NAME}/formed-artifacts/signed-history/{r}/{k}-{h}.json"
                        ))
                        .ok_or(Failure("F5_HISTORY_MISSING"))?
                        .0;
                    need(
                        files.get(&n).and_then(Value::as_str) == Some(hex::encode(pin).as_str()),
                        "F5_EXPORTED_HISTORY",
                    )?;
                }
            }
        }
        need(
            files.keys().cloned().collect::<BTreeSet<_>>() == allowed
                && files["formed/result.json"] == public.sha256,
            "F5_EXPORT_POSITIVE_ALLOWLIST",
        )?;
        for (n, pin) in files {
            let path = plan.export_directory.join(n);
            within(&plan.export_directory, &path)?;
            let raw = self.hold(
                &path,
                MAX_FILE,
                false,
                Some(id(pin.as_str().ok_or(Failure("F5_EXPORT_HASH"))?)?),
            )?;
            if n == "processes.json" {
                need(
                    strict_json(&raw)? == processes["processes"],
                    "F5_EXPORTED_PROCESSES",
                )?;
            }
            if n.starts_with("logs/") {
                let source = self.run.join(n);
                within(&self.run, &source)?;
                need(
                    self.hold(&source, MAX_FILE, true, None)?.as_slice() == raw.as_slice(),
                    "F5_EXPORTED_LOG_CHANGED",
                )?;
            }
        }
        Ok(())
    }
    pub(super) fn verify_values(&self, ledger: &Ledger, crypto: &NativeCrypto) -> ScanResult<()> {
        self.recheck()?;
        let payment = check(
            verify_receipt(crypto, ledger, &self.receipt),
            "F5_NATIVE_RECEIPT",
        )?;
        need(
            *payment.tx_id() == self.t
                && ledger.applied().contains_key(&self.t)
                && !ledger.applied().contains_key(&self.u)
                && ledger.applied().len() == 1
                && ledger.commitments().len() == 4,
            "F5_NATIVE_INCLUSION",
        )?;
        let committed: Vec<_> = ledger
            .committed_payments()
            .iter()
            .filter(|r| r.payment().tx_id() == &self.t)
            .collect();
        need(committed.len() == 1, "F5_NATIVE_T_ONCE")?;
        let request = self.read_held(
            &self
                .directory
                .join("formed-artifacts/formed-payment-request.json"),
        )?;
        let req = strict_json(&request)?;
        exact(&req, &["address", "amount"])?;
        need(req["amount"] == 40, "F5_PAYMENT_REQUEST")?;
        let receiver = check(
            PaymentRequest::from_address(field(&req, "address")?, &ledger.context().network, 40),
            "F5_PAYMENT_REQUEST",
        )?;
        for (name, walletdir, keydir, tx, amount, scope) in [
            (
                "sender",
                self.run.join("wallets/alice"),
                self.run.join("keyrings/alice"),
                self.t,
                Some(59),
                Scope::Internal,
            ),
            (
                "recipient",
                self.run.join("wallets/bob"),
                self.run.join("keyrings/bob"),
                self.t,
                Some(40),
                Scope::External,
            ),
            (
                "fork",
                self.source.wallet_directory.clone(),
                self.source.keyring_directory.clone(),
                self.u,
                None,
                Scope::Internal,
            ),
        ] {
            let wallet = check(Wallet::open(&walletdir, &keydir), "F5_WALLET_OPEN")?;
            check(wallet.check_network(ledger), "F5_WALLET_NETWORK")?;
            let viewing = check(wallet.viewing_key(), "F5_WALLET_VIEW")?;
            if name != "recipient" {
                need(
                    wallet.pending_ids().collect::<Vec<_>>() == vec![tx],
                    "F5_PENDING_IDS",
                )?;
                let retry = check(wallet.retry(&tx), "F5_PENDING_RETRY")?;
                let pin = digest(
                    &self.seed[if name == "sender" {
                        "payment_sha256"
                    } else {
                        "conflicting_payment_sha256"
                    }],
                )?;
                need(
                    Sha256::digest(&retry.bytes).as_slice() == pin,
                    "F5_PENDING_BYTES",
                )?;
                let pending = serde_json::json!([{"tx_id_hex":hex::encode(tx),"payment_sha256":hex::encode(pin)}]);
                let encoded = check(serde_json::to_vec(&pending), "F5_PENDING_ENCODING")?;
                need(
                    Sha256::digest(encoded).as_slice()
                        == digest(
                            &self.seed["wallets"][if name == "sender" {
                                "sender_pending_sha256"
                            } else {
                                "fork_pending_sha256"
                            }],
                        )?
                        && file_digest(&walletdir.join("wallet.age"), MAX_WALLET_CIPHER)?
                            == digest(
                                &self.seed["wallets"][if name == "sender" {
                                    "sender_state_sha256"
                                } else {
                                    "fork_state_sha256"
                                }],
                            )?,
                    "F5_PENDING_STATE",
                )?;
            } else {
                need(
                    wallet.disk.operations.is_empty()
                        && wallet.disk.receipts.iter().any(|r| r.bytes == self.receipt),
                    "F5_RECIPIENT_CACHE",
                )?;
            }
            if let Some(value) = amount {
                let mut notes = BTreeMap::new();
                check(
                    collect_payment(
                        &mut notes,
                        &viewing,
                        &payment,
                        Some(committed[0].first_position()),
                    ),
                    "F5_OWNED_NOTE",
                )?;
                verify_note(
                    &notes,
                    &tx,
                    value,
                    &viewing,
                    scope,
                    if name == "recipient" {
                        Some(receiver.receiver)
                    } else {
                        None
                    },
                    ledger,
                )?;
            }
            check(wallet.store.check_current(), "F5_WALLET_CHANGED")?;
        }
        self.recheck()
    }
    fn read_held(&self, path: &Path) -> ScanResult<Zeroizing<Vec<u8>>> {
        let h = self
            .held
            .iter()
            .find(|h| h.path == path)
            .ok_or(Failure("F5_UNHELD"))?;
        let (raw, v) = snapshot(path, h.maximum, h.owner)?;
        need(
            v == h.identity && Sha256::digest(raw.as_slice()).as_slice() == h.pin,
            "F5_LATE_INPUT_CHANGED",
        )?;
        Ok(raw)
    }
}
fn copied_interpreter<'a>(
    qualified: &Value,
    runtime: &'a Value,
    parent: &Value,
) -> ScanResult<&'a str> {
    exact(qualified, &["path", "sha256", "bytes"])?;
    exact(runtime, &["path", "sha256", "bytes"])?;
    exact(parent, &["path", "sha256", "bytes", "device", "inode"])?;
    let path = field(runtime, "path")?;
    need(
        Path::new(path).is_absolute()
            && safe_relative(path.trim_start_matches('/'))
            && parent["path"] == runtime["path"]
            && runtime["sha256"] == qualified["sha256"]
            && runtime["bytes"] == qualified["bytes"]
            && parent["sha256"] == qualified["sha256"]
            && parent["bytes"] == qualified["bytes"],
        "F5_INTERPRETER_COPY",
    )?;
    digest(&qualified["sha256"])?;
    number(&qualified["bytes"], 1, 1024 * 1024 * 1024)?;
    number(&parent["device"], 1, u64::MAX)?;
    number(&parent["inode"], 1, u64::MAX)?;
    Ok(path)
}
fn command_success(command: &Value) -> ScanResult<()> {
    need(
        command["state"] == "TERMINAL"
            && command["exit_code"] == 0
            && command["timed_out"] == false,
        "F5_COMMAND_FAILED",
    )?;
    number(&command["pid"], 1, i32::MAX as u64)?;
    digest(&command["log_sha256"])?;
    Ok(())
}
fn amount(v: &Value) -> ScanResult<u128> {
    let s = v.as_str().ok_or(Failure("F5_AMOUNT_STRING"))?;
    need(
        !s.is_empty()
            && s.len() <= 39
            && (s == "0" || !s.starts_with('0'))
            && s.bytes().all(|b| b.is_ascii_digit()),
        "F5_AMOUNT_STRING",
    )?;
    check(s.parse(), "F5_AMOUNT_STRING")
}
fn note_metadata<'a>(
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
    need(positive.len() == 1, "F5_NOTE_COUNT")?;
    let n = positive[0];
    let c = ExtractedNoteCommitment::from(n.note.commitment());
    need(
        n.origin == *tx
            && n.note.value().inner() == value
            && viewing.scope_for_address(&n.note.recipient()) == Some(scope)
            && address.is_none_or(|a| a == n.note.recipient())
            && c.to_bytes() == n.commitment
            && n.note.nullifier(viewing).to_bytes() == n.nullifier,
        "F5_EXACT_NOTE",
    )?;
    Ok(n)
}
fn verify_note(
    notes: &BTreeMap<Id, OwnedNote>,
    tx: &Id,
    value: u64,
    viewing: &FullViewingKey,
    scope: Scope,
    address: Option<Address>,
    ledger: &Ledger,
) -> ScanResult<()> {
    let n = note_metadata(notes, tx, value, viewing, scope, address)?;
    let position = n.position.ok_or(Failure("F5_NOTE_POSITION"))?;
    let c = ExtractedNoteCommitment::from(n.note.commitment());
    need(
        ledger.commitments().get(position as usize) == Some(&n.commitment)
            && !ledger.spends().contains_key(&n.nullifier)
            && check(ledger.tree().witness(position), "F5_NOTE_WITNESS")?.root(c)
                == ledger.tree().root(),
        "F5_EXACT_WITNESS",
    )
}
fn fixed_index_paths() -> BTreeSet<String> {
    let mut names = BTreeSet::from([
        "processes.json".to_owned(),
        "FORMED-WITHHOLDING-TEST.json".to_owned(),
    ]);
    for n in [
        "runtime-plan.json",
        "formed-freeze.json",
        "formed-entry-resources.json",
        "formed-entry-authority.json",
        "formed-same-pid-entry.json",
        "formed-template.json",
        "formed-collected-native.json",
        "formed-entry-closeout-private.json",
        "formed-recipe.json",
        "formed-recipe-arm.json",
        "formed-recipe-live.json",
        "formed-recipient-result.json",
        "formed-recipient-config.json",
    ] {
        names.insert(format!("{D_NAME}/{n}"));
    }
    for n in SOURCES {
        names.insert(format!("{D_NAME}/source/{n}"));
    }
    for phase in ["fresh", "live", "stopped"] {
        names.insert(format!("{D_NAME}/formed-lease-terminal-{phase}.json"));
    }
    for phase in ["seed", "inspect"] {
        for verb in ["handoff", "reacquired"] {
            names.insert(format!("{D_NAME}/formed-{verb}-{phase}.json"));
        }
    }
    for stage in STAGES {
        for suffix in ["attempt", "complete"] {
            names.insert(format!("{D_NAME}/formed-stage-{stage}-{suffix}.json"));
        }
    }
    for role in ROLES {
        names.insert(format!("{D_NAME}/formed-signed-replay-{role}.json"));
    }
    for name in [
        "plan.json",
        "formation-stage-seal.json",
        "former-job.json",
        "former-result.json",
        "formation-completion.json",
        "receipt.bin",
        "u.bin",
    ] {
        names.insert(format!("{D_NAME}/formed-client/{name}"));
    }
    for step in STEPS {
        for suffix in ["claim", "result", "launch", "completion"] {
            if step != "release" || suffix != "completion" {
                names.insert(format!(
                    "{D_NAME}/formed-client/ledger/{step}.{suffix}.json"
                ));
            }
        }
    }
    for name in [
        "pre-state.json",
        "exact-payment.bin",
        "exact-conflicting-payment.bin",
        "exact-rc.bin",
        "formed-receipt.bin",
        "formed-payment-request.json",
    ] {
        names.insert(format!("{D_NAME}/formed-artifacts/{name}"));
    }
    for fixture in FIXTURES {
        for suffix in ["job", "result", "command"] {
            names.insert(format!("{D_NAME}/formed-artifacts/{fixture}-{suffix}.json"));
        }
    }
    names
}
fn index_contract() -> Value {
    serde_json::json!({"schema":"cec-formed-scanner-index-paths-v1","fixed":fixed_index_paths(),
        "history":{"base":format!("{D_NAME}/formed-artifacts"),"roles":ROLES,"kinds":["block","commit"],
            "scopes":{"signed-empty-history":"verify-empty-prefixes-result.height","signed-history":"public_result.signed_height","stopped-history":"public_result.stopped_heights[role]"},
            "first":1,"maximum":4096,"filename":"KIND-HEIGHT.json"},
        "bounds":{"files":MAX_INDEX,"file_bytes":MAX_FILE,"authorization_read_bytes":MAX_AUTH},
        "public_extension":["formed/result.json"],"private_index_exported":false})
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::{
        note::{NoteVersion, RandomSeed, Rho},
        value::NoteValue,
    };
    use serde_json::json;
    use std::os::unix::fs::DirBuilderExt;
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let mut nonce = [0u8; 16];
            OsRng.fill_bytes(&mut nonce);
            let p = std::env::temp_dir().join(format!("cec-f01-v5-public-{}", hex::encode(nonce)));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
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
            f.write_all(bytes).unwrap();
            p
        }
        fn auth(&self) -> Authorization {
            Authorization {
                source: WalletSource {
                    wallet_directory: self.0.join("fork-wallet"),
                    keyring_directory: self.0.join("fork-keyring"),
                },
                run: self.0.clone(),
                directory: self.0.join(D_NAME),
                output: self.0.join("result.json"),
                held: vec![],
                locks: vec![],
                total: 0,
                processes: BTreeSet::new(),
                cgroup: self.0.join("absent-cgroup"),
                index: BTreeMap::new(),
                t: [1; 32],
                u: [2; 32],
                receipt: vec![],
                signed_height: 2,
                seed: Value::Null,
            }
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn plan_value() -> Value {
        json!({"schema":"cec-wallet-privacy-scan-plan-v5","run_directory":"/public/run","run_manifest_sha256":"11".repeat(32),
        "export_directory":"/public/export","export_report_sha256":"22".repeat(32),"wallets":[{"wallet_directory":"/public/run/wallets/alice","keyring_directory":"/public/run/keyrings/alice"},{"wallet_directory":"/public/run/wallets/bob","keyring_directory":"/public/run/keyrings/bob"}],
        "history":{"kind":"signed","directory":"/public/export/verified-history/v000","height":2},"output_file":"/public/result.json",
        "formed_withholding_namespace":{"kind":"closed_formed_withholding_namespace_fixture","runtime_directory":format!("/public/run/{D_NAME}"),
            "public_result":{"path":"/public/result","sha256":"33".repeat(32)},"external_closeout":{"path":"/public/closed","sha256":"44".repeat(32)},
            "qualification":{"path":"/public/qualified","sha256":"55".repeat(32)},"producer_command":{"path":"/public/command","sha256":"66".repeat(32)}}})
    }
    fn parsed(v: Value) -> ScanResult<(Plan, ScanScope)> {
        parse_plan(&serde_json::to_vec(&v).unwrap())?.ok_or(Failure("PUBLIC_PLAN_NOT_V5"))
    }
    #[test]
    fn v5_closed_tag_and_exact_two_wallets() {
        let (p, _) = parsed(plan_value()).unwrap_or_else(|_| panic!("PUBLIC_PLAN"));
        assert!(ordinary_wallets(&p).is_ok());
    }
    #[test]
    fn v5_rejects_extra_plan_or_scope_fields() {
        for scope in [false, true] {
            let mut v = plan_value();
            if scope {
                v["formed_withholding_namespace"]["callback"] = json!("untrusted");
            } else {
                v["callback"] = json!("untrusted");
            }
            assert!(parsed(v).is_err());
        }
    }
    #[test]
    fn v5_rejects_trusted_genesis_and_arbitrary_wallet() {
        let mut v = plan_value();
        v["history"] = json!({"kind":"trusted_genesis"});
        assert!(parsed(v).is_err());
        let mut v = plan_value();
        v["wallets"][0]["wallet_directory"] = json!("/public/run/wallets/carol");
        let (p, _) = parsed(v).unwrap_or_else(|_| panic!("PUBLIC_PLAN"));
        assert!(ordinary_wallets(&p).is_err());
    }
    #[test]
    fn v5_cannot_adopt_input_qualification() {
        let (p, s) = parsed(plan_value()).unwrap_or_else(|_| panic!("PUBLIC_PLAN"));
        assert!(matches!(
            Authorization::load(
                s,
                Path::new("/does-not-exist"),
                &p,
                &Value::Null,
                Path::new("/missing"),
                [0; 32]
            ),
            Err(Failure("F5_QUALIFICATION_PIN"))
        ));
    }
    #[test]
    fn v5_historical_tags_are_not_adopted() {
        for tag in [
            "cec-wallet-privacy-scan-plan-v1",
            "cec-wallet-privacy-scan-plan-v2",
            "cec-wallet-privacy-scan-plan-v3",
            "cec-wallet-privacy-scan-plan-v4",
        ] {
            let mut v = plan_value();
            v["schema"] = json!(tag);
            assert!(
                parse_plan(&serde_json::to_vec(&v).unwrap())
                    .unwrap_or_else(|_| panic!("PUBLIC_TAG"))
                    .is_none()
            );
        }
    }
    #[test]
    fn v5_duplicate_nested_key_rejected() {
        assert!(strict_json(br#"{"a":{"x":1,"x":2}}"#).is_err());
        assert!(strict_json(br#"{"a":1} garbage"#).is_err());
        assert!(strict_json(br#"{"duration_seconds":0.25}"#).is_ok());
    }
    #[test]
    fn v5_integer_bool_float_and_native_amount_types() {
        for v in [json!(true), json!(1.0), json!(-1), Value::Null] {
            assert!(number(&v, 0, 10).is_err());
        }
        assert_eq!(amount(&json!("0")).ok(), Some(0));
        assert_eq!(amount(&json!(u128::MAX.to_string())).ok(), Some(u128::MAX));
        for v in [
            json!(1),
            json!("01"),
            json!("-1"),
            json!("340282366920938463463374607431768211456"),
        ] {
            assert!(amount(&v).is_err());
        }
    }
    #[test]
    fn v5_index_excludes_private_and_unbounded_paths() {
        for n in [
            "wallets/alice/wallet.age",
            "nodes/v000/state.sqlite",
            "../keys",
            "/etc/passwd",
        ] {
            assert!(!index_path(n));
        }
        for n in [
            "formed-artifacts/fork-wallet/wallet.age",
            "former-trace/process.42",
            "formed-artifacts/signed-history/v000/block-4097.json",
            "formed-artifacts/signed-history/v000/block-01.json",
        ] {
            assert!(!index_path(&format!("{D_NAME}/{n}")));
        }
    }
    #[test]
    fn v5_exact_scanner_index_has_no_release_completion() {
        let p = fixed_index_paths();
        assert!(p.iter().all(|n| index_path(n)));
        assert!(p.contains(&format!(
            "{D_NAME}/formed-client/ledger/u-3.completion.json"
        )));
        assert!(!p.contains(&format!(
            "{D_NAME}/formed-client/ledger/release.completion.json"
        )));
        println!("F5_INDEX_CONTRACT={}", index_contract());
        assert_eq!(
            index_contract()["public_extension"],
            json!(["formed/result.json"])
        );
    }
    fn stage(name: &str, deadline: u64, start: u64, end: u64) -> (Value, Value) {
        (
            json!({"schema":"cec-formed-native-stage-attempt-v1","stage":name,"runtime_plan_sha256":"11".repeat(32),"deadline_ns":deadline,"consumed_ns":start}),
            json!({"schema":"cec-formed-native-stage-complete-v1","stage":name,"runtime_plan_sha256":"11".repeat(32),"deadline_ns":deadline,"finished_ns":end}),
        )
    }
    #[test]
    fn v5_stage_absolute_deadline_and_consumed_order() {
        let arm = 1_000_000_000;
        let (a, c) = stage(
            "u-0",
            arm + 209_000_000_000,
            arm + 185_000_000_000,
            arm + 186_000_000_000,
        );
        assert!(stage_rows(&a, &c, "u-0", &a["runtime_plan_sha256"], arm, 1).is_ok());
        let mut b = a.clone();
        b["deadline_ns"] = json!(arm + 210_000_000_000);
        assert!(stage_rows(&b, &c, "u-0", &a["runtime_plan_sha256"], arm, 1).is_err());
        assert!(
            stage_rows(
                &a,
                &c,
                "u-0",
                &a["runtime_plan_sha256"],
                arm,
                arm + 187_000_000_000
            )
            .is_err()
        );
    }
    #[test]
    fn v5_stage_rejects_finishing_on_deadline() {
        let (a, c) = stage("release", 305_000_000_001, 300_000_000_001, 305_000_000_001);
        assert!(stage_rows(&a, &c, "release", &a["runtime_plan_sha256"], 1, 1).is_err());
    }
    #[test]
    fn v5_zero_swap_requires_all_observations() {
        let v = json!({"max_bytes":0,"current_bytes":0,"peak_bytes":0,"events":{"high":0,"max":0,"fail":0}});
        assert!(zero_swap(&v).is_ok());
        for key in ["max_bytes", "current_bytes", "peak_bytes"] {
            let mut b = v.clone();
            b[key] = json!(1);
            assert!(zero_swap(&b).is_err());
        }
        let mut b = v.clone();
        b["peak_bytes"] = Value::Null;
        assert!(zero_swap(&b).is_err());
        let mut b = v;
        b["events"]["fail"] = json!(1);
        assert!(zero_swap(&b).is_err());
    }
    #[test]
    fn v5_failed_command_never_admitted() {
        let mut c = json!({"state":"TERMINAL","exit_code":0,"timed_out":false,"pid":42,"log_sha256":"aa".repeat(32)});
        assert!(command_success(&c).is_ok());
        c["exit_code"] = json!(1);
        assert!(command_success(&c).is_err());
        c["exit_code"] = json!(0);
        c["timed_out"] = json!(true);
        assert!(command_success(&c).is_err());
    }
    #[test]
    fn v5_hardlink_and_symlink_refusal() {
        let s = Scratch::new();
        let p = s.write("a", b"public");
        fs::hard_link(&p, s.0.join("alias")).unwrap();
        assert!(snapshot(&p, 32, true).is_err());
        fs::remove_file(s.0.join("alias")).unwrap();
        std::os::unix::fs::symlink(&p, s.0.join("link")).unwrap();
        assert!(snapshot(&s.0.join("link"), 32, true).is_err());
    }
    #[test]
    fn v5_same_bytes_replacement_refused() {
        let s = Scratch::new();
        let p = s.write("a", b"public");
        let mut a = s.auth();
        assert!(a.hold(&p, 32, true, None).is_ok());
        let replacement = s.write("b", b"public");
        fs::rename(replacement, p).unwrap();
        assert!(a.recheck().is_err());
    }
    #[test]
    fn v5_shared_leases_block_existing_exclusive_owner() {
        let s = Scratch::new();
        let p = s.write("lease", b"");
        let file = File::open(&p).unwrap();
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(s.auth().lock(&p, true).is_err());
        drop(file);
        let mut a = s.auth();
        assert!(a.lock(&p, true).is_ok());
        assert!(a.recheck().is_ok());
    }
    #[test]
    fn v5_lease_name_substitution_refused() {
        let s = Scratch::new();
        let p = s.write("lease", b"");
        let mut a = s.auth();
        assert!(a.lock(&p, true).is_ok());
        let new = s.write("other", b"");
        fs::rename(new, p).unwrap();
        assert!(a.recheck().is_err());
    }
    #[test]
    fn v5_live_process_and_cgroup_refused() {
        let s = Scratch::new();
        let mut a = s.auth();
        a.processes.insert(u64::from(std::process::id()));
        assert!(a.recheck().is_err());
        a.processes.clear();
        fs::create_dir(&a.cgroup).unwrap();
        assert!(a.recheck().is_err());
    }
    fn result() -> PublicResult {
        PublicResult {
            schema: "cec-wallet-privacy-scan-result-v5",
            status: "PASS",
            run_id: "public".into(),
            export_report_sha256: "11".repeat(32),
            scanned_files: 1,
            scanned_bytes: 1,
            failed_public_file_index: None,
            matched: false,
            coverage_counts: BTreeMap::new(),
            unique_matchers: 1,
            history_kind: "signed",
            verified_height: 2,
            wallet_histories_unchanged: true,
            exclusions: vec![],
            publication_fixture_scope: None,
            publication_namespace_scope: None,
        }
    }
    #[test]
    fn v5_late_failure_rewrites_only_owned_result() {
        let s = Scratch::new();
        let p = s.write("held", b"a");
        let mut a = s.auth();
        a.hold(&p, 8, true, None)
            .unwrap_or_else(|_| panic!("PUBLIC_HELD"));
        let path = s.write("result.json", b"PASS");
        let mut out = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        fs::write(p, b"b").unwrap();
        let mut r = result();
        assert!(matches!(
            a.after_output(&mut r, &mut out),
            Err(Failure("F5_LATE_INPUT_CHANGED"))
        ));
        let v: Value = serde_json::from_slice(&fs::read(&a.output).unwrap()).unwrap();
        assert_eq!(v["status"], "FAIL");
        assert_eq!(v["recipient_change_and_pending_readonly_verified"], false);
    }
    #[test]
    fn v5_late_readonly_output_preserves_primary_and_unlinks_stale_pass() {
        let s = Scratch::new();
        let p = s.write("held", b"a");
        let mut a = s.auth();
        a.hold(&p, 8, true, None)
            .unwrap_or_else(|_| panic!("PUBLIC_HELD"));
        let path = s.write("result.json", b"PASS");
        let mut out = File::open(path).unwrap();
        fs::write(p, b"b").unwrap();
        assert!(matches!(
            a.after_output(&mut result(), &mut out),
            Err(Failure("F5_LATE_INPUT_CHANGED"))
        ));
        assert!(!a.output.exists());
    }
    #[test]
    fn v5_late_output_substitution_is_not_deleted() {
        let s = Scratch::new();
        let p = s.write("held", b"a");
        let mut a = s.auth();
        a.hold(&p, 8, true, None)
            .unwrap_or_else(|_| panic!("PUBLIC_HELD"));
        let path = s.write("result.json", b"PASS");
        let mut out = File::open(&path).unwrap();
        let replacement = s.write("other", b"OTHER");
        fs::rename(replacement, &path).unwrap();
        fs::write(p, b"b").unwrap();
        assert!(a.after_output(&mut result(), &mut out).is_err());
        assert_eq!(fs::read(path).unwrap(), b"OTHER");
    }
    #[test]
    fn v5_result_omits_private_values_and_fingerprints() {
        let raw = encode_result(&result()).unwrap_or_else(|_| panic!("PUBLIC_RESULT"));
        let text = String::from_utf8(raw).unwrap();
        for secret in [
            "sender_state_sha256",
            "fork_pending_sha256",
            "wallet.age",
            "address",
            "amount",
        ] {
            assert!(!text.contains(secret));
        }
    }
    fn public_export_fixture() -> (Scratch, Authorization, Plan, Value, Reference) {
        let s = Scratch::new();
        let mut a = s.auth();
        a.signed_height = 1;
        let mut processes = vec![];
        for role in ROLES {
            for kind in ["node", "engine"] {
                processes.push(json!({"log":format!("logs/{role}-{kind}.stdout")}));
            }
        }
        let original = json!({"processes":processes});
        let raw = serde_json::to_vec(&original).unwrap();
        s.write("processes.json", &raw);
        a.index.insert(
            "processes.json".into(),
            (Sha256::digest(&raw).into(), raw.len() as u64),
        );
        let (mut plan, _) = parsed(plan_value()).unwrap_or_else(|_| panic!("PUBLIC_PLAN"));
        plan.run_directory = s.0.clone();
        plan.export_directory = s.0.join("export");
        plan.history = History::Signed {
            directory: plan.export_directory.join("verified-history/v000"),
            height: 1,
        };
        let mut data: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for n in [
            "manifest-public.json",
            "status.json",
            "verified-history/result.json",
            "formed/result.json",
            "profile-public.json",
        ] {
            data.insert(n.into(), b"{}".to_vec());
        }
        data.insert(
            "processes.json".into(),
            serde_json::to_vec(&original["processes"]).unwrap(),
        );
        for role in ROLES {
            data.insert(format!("metrics/{role}.json"), b"{}".to_vec());
            data.insert(
                format!("verified-history/{role}-observer.log"),
                b"public".to_vec(),
            );
            for kind in ["node", "engine"] {
                let n = format!("logs/{role}-{kind}.stdout");
                s.write(&n, b"public");
                data.insert(n, b"public".to_vec());
            }
            for kind in ["block", "commit"] {
                let n = format!("verified-history/{role}/{kind}-1.json");
                let raw = b"{}".to_vec();
                a.index.insert(
                    format!("{D_NAME}/formed-artifacts/signed-history/{role}/{kind}-1.json"),
                    (Sha256::digest(&raw).into(), raw.len() as u64),
                );
                data.insert(n, raw);
            }
        }
        let mut hashes = serde_json::Map::new();
        for (n, raw) in &data {
            s.write(&format!("export/{n}"), raw);
            hashes.insert(n.clone(), json!(hex::encode(Sha256::digest(raw))));
        }
        let manifest = json!({"run_id":"public","public_files":["profile-public.json"],"immutable_files_sha256":{"profile-public.json":hashes["profile-public.json"]}});
        let public = Reference {
            path: s.0.join("public-result.json"),
            sha256: hashes["formed/result.json"].as_str().unwrap().to_owned(),
        };
        let report = json!({"status":"PASS","private_key_scan":"PASS","run_id":"public","output":plan.export_directory,"files_sha256":hashes});
        let raw = serde_json::to_vec(&report).unwrap();
        plan.export_report_sha256 = hex::encode(Sha256::digest(&raw));
        s.write("export/report.json", &raw);
        (s, a, plan, manifest, public)
    }
    #[test]
    fn v5_public_export_admits_exact_core_and_one_formed_projection() {
        let (_s, mut a, p, m, r) = public_export_fixture();
        assert!(a.export(&p, &m, &r).is_ok());
    }
    #[test]
    fn v5_public_export_rejects_private_or_unreviewed_projection() {
        for name in [
            "formed/runtime/pre-state.json",
            "formed/formed-payment-request.json",
            "wallets/alice/wallet.age",
        ] {
            let (s, mut a, mut p, m, r) = public_export_fixture();
            let path = s.0.join("export/report.json");
            let mut report: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            report["files_sha256"][name] = json!("11".repeat(32));
            let raw = serde_json::to_vec(&report).unwrap();
            p.export_report_sha256 = hex::encode(Sha256::digest(&raw));
            fs::write(path, raw).unwrap();
            assert!(a.export(&p, &m, &r).is_err());
        }
    }
    #[test]
    fn v5_public_export_rejects_prefix_substitution() {
        let (s, mut a, mut p, m, r) = public_export_fixture();
        let path = s.0.join("export/report.json");
        let mut report: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        report["files_sha256"]["verified-history/v000/block-1.json"] = json!("11".repeat(32));
        let raw = serde_json::to_vec(&report).unwrap();
        p.export_report_sha256 = hex::encode(Sha256::digest(&raw));
        fs::write(path, raw).unwrap();
        assert!(a.export(&p, &m, &r).is_err());
    }
    #[test]
    fn v5_public_export_rejects_changed_native_log() {
        let (s, mut a, mut p, m, r) = public_export_fixture();
        let path = s.0.join("export/report.json");
        let mut report: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let n = "logs/v000-node.stdout";
        fs::write(s.0.join("export").join(n), b"different").unwrap();
        report["files_sha256"][n] = json!(hex::encode(Sha256::digest(b"different")));
        let raw = serde_json::to_vec(&report).unwrap();
        p.export_report_sha256 = hex::encode(Sha256::digest(&raw));
        fs::write(path, raw).unwrap();
        assert!(a.export(&p, &m, &r).is_err());
    }

    #[test]
    fn v5_legacy_loader_does_not_widen_scope() {
        let s = Scratch::new();
        let path = s.write("plan.json", &serde_json::to_vec(&plan_value()).unwrap());
        assert!(matches!(
            Inputs::load(&path),
            Err(Failure("F5_EXPLICIT_SCANNER_ONLY"))
        ));
    }

    fn public_note(value: u64, scope: Scope) -> (FullViewingKey, BTreeMap<Id, OwnedNote>) {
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
        let c = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        let mut notes = BTreeMap::new();
        collect_notes(
            &mut notes,
            &viewing,
            [4; 32],
            &[c, [0; 32]],
            vec![ReceivedNote {
                action_index: 0,
                note,
                address,
                memo: [0; 512],
            }],
            Some(0),
        )
        .unwrap();
        (viewing, notes)
    }
    #[test]
    fn v5_genuine_note_metadata_recipient_and_change() {
        for (amount, scope) in [(40, Scope::External), (59, Scope::Internal)] {
            let (v, n) = public_note(amount, scope);
            assert!(note_metadata(&n, &[4; 32], amount, &v, scope, None).is_ok());
        }
    }
    #[test]
    fn v5_note_wrong_origin_amount_scope_address_rejected() {
        let (v, n) = public_note(40, Scope::External);
        for (tx, value, scope, address) in [
            ([3; 32], 40, Scope::External, None),
            ([4; 32], 39, Scope::External, None),
            ([4; 32], 40, Scope::Internal, None),
            (
                [4; 32],
                40,
                Scope::External,
                Some(v.address_at(1u32, Scope::External)),
            ),
        ] {
            assert!(note_metadata(&n, &tx, value, &v, scope, address).is_err());
        }
    }
    #[test]
    fn v5_note_commitment_nullifier_and_padding_rejected() {
        let (v, mut n) = public_note(40, Scope::External);
        n.values_mut().next().unwrap().commitment = [0; 32];
        assert!(note_metadata(&n, &[4; 32], 40, &v, Scope::External, None).is_err());
        let (v, mut n) = public_note(40, Scope::External);
        n.values_mut().next().unwrap().nullifier = [0; 32];
        assert!(note_metadata(&n, &[4; 32], 40, &v, Scope::External, None).is_err());
        let (v, n) = public_note(0, Scope::External);
        assert!(note_metadata(&n, &[4; 32], 0, &v, Scope::External, None).is_err());
    }
    fn public_closeout_fixture(change: &str) -> (Scratch, Authorization, Value, Value, Value) {
        let scratch = Scratch::new();
        let mut a = scratch.auth();
        let mut terminal = vec![];
        let mut native = vec![];
        let mut ordinary = vec![];
        for (i, (role, kind)) in ROLES
            .iter()
            .flat_map(|r| [(r, "node"), (r, "engine")])
            .enumerate()
        {
            let pid = 2_000_000_000u64 + i as u64;
            let ticks = 100 + i as u64;
            terminal.push(json!({"pid":pid,"start_ticks":ticks,"label":format!("{role}-{kind}"),"exit_code":0,"identity_absent":true,"reaped":true}));
            native.push(json!({"operator":role,"kind":kind,"pid":pid,"start_ticks":ticks}));
            ordinary.push(json!({"operator":role,"kind":kind,"pid":pid,"start_ticks":ticks.to_string(),"exit_code":0,"terminal":"EXIT_OBSERVED"}));
        }
        let tracer = json!({"pid":2_000_000_010u64,"start_ticks":110,"label":"former-tracer","exit_code":0,"identity_absent":true,"reaped":true});
        terminal.push(tracer.clone());
        let mut former = json!({"pid":2_000_000_011u64,"start_ticks":111,"parent_pid":tracer["pid"],"terminal_source":"process_trace","exit_code":0,"identity_absent":true});
        if change == "former-reaped" {
            former["reaped"] = json!(true);
        }
        if change == "integer-ordinary" {
            ordinary[0]["start_ticks"] = json!(100);
        }
        if change == "exit-one" {
            terminal[0]["exit_code"] = json!(1);
        }
        if change == "duplicate-native" {
            native[7] = native[0].clone();
        }
        let public = json!({"run_id":"public","manifest_sha256":"11".repeat(32),"runtime_plan_sha256":"22".repeat(32),"collected_sha256":"33".repeat(32),"closeout_sha256":"44".repeat(32),"config_hash_hex":"55".repeat(32),"profile_id_hex":"66".repeat(32),"genesis_sha256":"77".repeat(32),"controller_sha256":"88".repeat(32)});
        let collected = public.clone();
        let mut leases = serde_json::Map::new();
        let mut put = |name: &str, value: Value| {
            let raw = serde_json::to_vec(&value).unwrap();
            scratch.write(name, &raw);
            let hash: Id = Sha256::digest(&raw).into();
            a.index.insert(name.to_owned(), (hash, raw.len() as u64));
            hash
        };
        put("processes.json", json!({"processes":ordinary}));
        put(
            &format!("{D_NAME}/formed-entry-closeout-private.json"),
            json!({"schema":"cec-formed-entry-closeout-v1","status":"CLOSED_NATIVE_COLLECTION","native_started":true,"secondary_failures":[],"phase_close_failures":[],"whole_tree":{"identities":terminal,"identities_absent":9,"only_outer_and_wrapper_ancestors_live":true},"children":terminal}),
        );
        put(
            &format!("{D_NAME}/formed-client/formation-completion.json"),
            json!({"former":former,"tracer":tracer}),
        );
        for phase in ["fresh", "live", "stopped"] {
            let hash = put(
                &format!("{D_NAME}/formed-lease-terminal-{phase}.json"),
                json!({"schema":"cec-formed-lease-terminal-v1","status":"CLOSED","stage_or_close_exception":change=="lease-failed","lease_close_exception":false}),
            );
            leases.insert(phase.into(), json!(hex::encode(hash)));
        }
        let mut closed = json!({"schema":"cec-formed-withholding-external-closeout-v1","status":"CLOSED","run_id":public["run_id"],"manifest_sha256":public["manifest_sha256"],"runtime_plan_sha256":public["runtime_plan_sha256"],"collected_sha256":public["collected_sha256"],"closeout_sha256":public["closeout_sha256"],"unit":"cec-ram-formed-withholding-public.service","cgroup":"/user.slice/user-1000.slice/user@1000.service/app.slice/cec-ram-formed-withholding-public.service","unit_properties":{"Id":"cec-ram-formed-withholding-public.service","LoadState":"not-found","ActiveState":"inactive","SubState":"dead","MainPID":"0","ControlGroup":""},"identities":terminal.iter().map(|v|json!({"pid":v["pid"],"start_ticks":v["start_ticks"]})).collect::<Vec<_>>(),"launcher_pid":2_000_000_012u64,"native_identities":native,"former_identity":{"pid":former["pid"],"start_ticks":former["start_ticks"],"parent_pid":former["parent_pid"]},"swap_before":{"max_bytes":0,"current_bytes":0,"peak_bytes":0,"events":{"high":0,"max":0,"fail":0}},"swap_after":{"max_bytes":0,"current_bytes":0,"peak_bytes":0,"events":{"high":0,"max":0,"fail":0}},"lease_terminals":leases});
        if change == "missing-terminal" {
            closed["identities"].as_array_mut().unwrap().pop();
        }
        (scratch, a, closed, collected, public)
    }
    #[test]
    fn v5_actual_shape_eight_native_and_separate_former_admitted() {
        let (_s, mut a, c, n, p) = public_closeout_fixture("");
        assert!(a.closeout(&c, &n, &p).is_ok());
        assert_eq!(a.processes.len(), 11);
    }
    #[test]
    fn v5_no_false_former_reap_or_integer_ordinary_ticks() {
        for change in ["former-reaped", "integer-ordinary"] {
            let (_s, mut a, c, n, p) = public_closeout_fixture(change);
            assert!(a.closeout(&c, &n, &p).is_err());
        }
    }
    #[test]
    fn v5_native_duplicate_nonzero_and_missing_terminal_rejected() {
        for change in ["duplicate-native", "exit-one", "missing-terminal"] {
            let (_s, mut a, c, n, p) = public_closeout_fixture(change);
            assert!(a.closeout(&c, &n, &p).is_err());
        }
    }
    #[test]
    fn v5_failed_phase_lease_cannot_authorize_closed_run() {
        let (_s, mut a, c, n, p) = public_closeout_fixture("lease-failed");
        assert!(a.closeout(&c, &n, &p).is_err());
    }
    #[test]
    fn v5_qualified_python_origin_and_fresh_copy_paths_are_distinct() {
        let origin = json!({"path":"/qualified/bin/python","sha256":"11".repeat(32),"bytes":100});
        let copy = json!({"path":"/fresh-input/bin/python","sha256":"11".repeat(32),"bytes":100});
        let parent = json!({"path":"/fresh-input/bin/python","sha256":"11".repeat(32),"bytes":100,"device":1,"inode":2});
        assert_eq!(
            copied_interpreter(&origin, &copy, &parent).ok(),
            Some("/fresh-input/bin/python")
        );
    }
    #[test]
    fn v5_python_copy_requires_exact_bytes_hash_and_parent_path() {
        let origin = json!({"path":"/qualified/bin/python","sha256":"11".repeat(32),"bytes":100});
        let copy = json!({"path":"/fresh-input/bin/python","sha256":"11".repeat(32),"bytes":100});
        let parent = json!({"path":"/fresh-input/bin/python","sha256":"11".repeat(32),"bytes":100,"device":1,"inode":2});
        for key in ["sha256", "bytes", "path"] {
            let mut bad = parent.clone();
            bad[key] = if key == "bytes" {
                json!(101)
            } else {
                json!("wrong")
            };
            assert!(copied_interpreter(&origin, &copy, &bad).is_err());
        }
        let mut bad = copy;
        bad["sha256"] = json!("22".repeat(32));
        assert!(copied_interpreter(&origin, &bad, &parent).is_err());
    }
}
