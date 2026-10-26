//! Bounded ordinary positive API verification for an explicitly SHA-bound plan.
//! Run this only inside the reviewed caller deadline and RAM-only service.
//! This separate example never opens a writer, wallet, signing key, or socket.
//! Historical validity comes from production native signed-history replay.
use cec_abci::observer::VerifiedReplay;
use cec_core::{
    Id,
    certificate::{Certificate, Receipt, Vote},
    wire::{Phase, Reader},
};
use cec_ledger::Mode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, &'static str>;
const MAX_PAYMENTS: usize = 32;
const MAX_PUBLIC: usize = 8 * 1024 * 1024;
const MAX_IMAGE: usize = 1024 * 1024 * 1024;
const SELF_SOURCE: &str = "crates/cec-lab/examples/artifact_verify_current.rs";
const MAX_INPUT: usize = 9 * 1024 * 1024;
const MAX_FRAME: usize = 65_536;
const MAX_HEIGHT: u64 = 512;
const MAX_HISTORY: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Payment,
    ReservationCertificate,
    PublishVote,
    Receipt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    node_index: usize,
    tx_id_hex: String,
    kind: Kind,
    #[serde(deserialize_with = "required_nullable_hex")]
    artifact_hex: Option<String>,
}

// An absent publication vote is represented by an explicit JSON null. The
// field itself is required by the closed artifact contract.
fn required_nullable_hex<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PhaseJob {
    Preflight,
    Final,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    schema: String,
    phase: PhaseJob,
    plan_sha256: String,
    history_directory: PathBuf,
    history_height: u64,
    history_files_sha256: BTreeMap<String, String>,
    artifacts: Vec<Artifact>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verifier {
    path: PathBuf,
    sha256: String,
    build_manifest: Reference,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payment {
    path: PathBuf,
    sha256: String,
    tx_id_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    history_height: u64,
    tx_ids: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bounds {
    max_height: u64,
    max_history_bytes: u64,
    max_requests: u64,
    timeout_seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    repository_root: PathBuf,
    source_commit: String,
    source_tree: String,
    source_files_sha256: BTreeMap<String, String>,
    harness: Reference,
    support_files_sha256: BTreeMap<String, String>,
    qualified_artifacts: BTreeMap<PathBuf, String>,
    run_dir: PathBuf,
    run_id: String,
    manifest_sha256: String,
    sentinel_sha256: String,
    profile_id_hex: String,
    run_binaries_sha256: BTreeMap<String, String>,
    public_report: PathBuf,
    public_report_sha256: String,
    native_verifier: Verifier,
    payment: Payment,
    baseline: Baseline,
    output_dir: PathBuf,
    bounds: Bounds,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HelperBuild {
    schema: String,
    state: String,
    base_source_commit: String,
    base_source_tree: String,
    source_root: PathBuf,
    source_files: BTreeMap<String, String>,
    source_census: Reference,
    source_archive: Reference,
    binary_files: BTreeMap<String, Reference>,
    build_command: Vec<String>,
    build_log: Reference,
    cargo_artifacts: Reference,
    toolchain: String,
    features: Vec<String>,
    review_adoption: Reference,
    build_record: Reference,
}

// Deserialize every map through this visitor before the typed closed schemas.
// serde_json::Value alone would silently collapse duplicate map keys.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unique JSON fields")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Unique(Value::Number(n)))
                    .ok_or_else(|| E::custom("JSON_NUMBER"))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut values = Vec::new();
                while let Some(Unique(v)) = seq.next_element()? {
                    values.push(v);
                }
                Ok(Unique(Value::Array(values)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some((k, Unique(v))) = map.next_entry::<String, Unique>()? {
                    if values.insert(k, v).is_some() {
                        return Err(serde::de::Error::custom("DUPLICATE_JSON_FIELD"));
                    }
                }
                Ok(Unique(Value::Object(values)))
            }
        }
        d.deserialize_any(Visitor)
    }
}
fn parsed<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T> {
    let Unique(value) = serde_json::from_slice(raw).map_err(|_| "STRICT_JSON")?;
    serde_json::from_value(value).map_err(|_| "CLOSED_JSON_SCHEMA")
}
fn hex_text(text: &str, bytes: usize) -> bool {
    text.len() == bytes * 2
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn expected_ids(baseline: &[String], payment: &str, phase: PhaseJob) -> Result<BTreeSet<Id>> {
    require(
        baseline.len() < MAX_PAYMENTS && baseline.windows(2).all(|p| p[0] < p[1]),
        "BASELINE_SORTED_BOUND",
    )?;
    let mut ids = baseline
        .iter()
        .map(|s| id(s))
        .collect::<Result<BTreeSet<_>>>()?;
    let payment = id(payment)?;
    require(!ids.contains(&payment), "FRESH_PAYMENT_ID")?;
    if phase == PhaseJob::Final {
        ids.insert(payment);
    }
    Ok(ids)
}
fn relative(root: &Path, name: &str) -> Result<PathBuf> {
    require(
        !name.is_empty()
            && name.len() <= 512
            && !name.starts_with('/')
            && name
                .split('/')
                .all(|s| !s.is_empty() && s != "." && s != ".." && s != ".local" && s != ".git"),
        "PUBLIC_RELATIVE_PATH",
    )?;
    Ok(root.join(name))
}
fn directory(path: &Path, root: &Path, private: bool) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| "DIRECTORY_METADATA")?;
    require(
        path.is_absolute()
            && path.canonicalize().map_err(|_| "DIRECTORY_PATH")? == path
            && path.starts_with(root)
            && meta.is_dir()
            && !meta.file_type().is_symlink(),
        "DIRECTORY_BOUNDARY",
    )?;
    if private {
        require(
            meta.uid()
                == fs::metadata("/proc/self")
                    .map_err(|_| "PROCESS_METADATA")?
                    .uid()
                && meta.mode() & 0o077 == 0,
            "PRIVATE_DIRECTORY",
        )?;
    }
    Ok(())
}
fn pinned(path: &Path, root: &Path, maximum: usize, private: bool, pin: &str) -> Result<Vec<u8>> {
    require(hex_text(pin, 32), "SHA256_ENCODING")?;
    let raw = read(path, root, maximum, private)?;
    require(sha(&raw) == pin, "SHA256_BINDING")?;
    Ok(raw)
}
fn reference(reference: &Reference, root: &Path, maximum: usize) -> Result<Vec<u8>> {
    pinned(&reference.path, root, maximum, false, &reference.sha256)
}

fn require(condition: bool, code: &'static str) -> Result<()> {
    if condition { Ok(()) } else { Err(code) }
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn regular(path: &Path, root: &Path, maximum: u64, private: bool) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "INPUT_METADATA")?;
    let canonical = path.canonicalize().map_err(|_| "INPUT_CANONICAL_PATH")?;
    require(
        canonical == path
            && canonical.starts_with(root)
            && metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() <= maximum,
        "BOUNDED_REGULAR_INPUT",
    )?;
    if private {
        let uid = fs::metadata("/proc/self")
            .map_err(|_| "PROCESS_METADATA")?
            .uid();
        require(
            metadata.uid() == uid && metadata.mode() & 0o077 == 0,
            "PRIVATE_INPUT",
        )?;
    }
    Ok(metadata)
}

fn read(path: &Path, root: &Path, maximum: usize, private: bool) -> Result<Vec<u8>> {
    let metadata = regular(path, root, maximum as u64, private)?;
    let input = File::open(path).map_err(|_| "INPUT_OPEN")?;
    let opened = input.metadata().map_err(|_| "OPENED_METADATA")?;
    require(
        metadata.dev() == opened.dev() && metadata.ino() == opened.ino(),
        "INPUT_CHANGED",
    )?;
    let mut bytes = Vec::new();
    input
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "INPUT_READ")?;
    require(
        bytes.len() <= maximum && bytes.len() as u64 == metadata.len(),
        "INPUT_LENGTH_CHANGED",
    )?;
    Ok(bytes)
}

fn id(value: &str) -> Result<Id> {
    require(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "ID_ENCODING",
    )?;
    cec_lab::id(value).map_err(|_| "ID_ENCODING")
}

fn signer_indices(certificate: &Certificate, n: usize) -> Result<BTreeSet<usize>> {
    // Called only after production certificate validation. This reads the
    // authenticated canonical bitmap; it is not an alternate signature check.
    let bytes = certificate.encode().map_err(|_| "CERTIFICATE_ENCODING")?;
    let mut reader = Reader::new(&bytes, MAX_FRAME).map_err(|_| "CERTIFICATE_BOUND")?;
    reader.take(33).map_err(|_| "CERTIFICATE_PREFIX")?;
    let bitmap = reader
        .bytes(n.div_ceil(8))
        .map_err(|_| "CERTIFICATE_BITMAP")?;
    Ok((0..n)
        .filter(|index| bitmap[index / 8] & (1 << (index % 8)) != 0)
        .collect())
}

fn map(value: &Value) -> Result<BTreeMap<String, String>> {
    serde_json::from_value(value.clone()).map_err(|_| "SHA_MAP_SCHEMA")
}
fn evidence_ref(value: &Value, root: &Path, maximum: usize) -> Result<Vec<u8>> {
    let r: Reference = serde_json::from_value(value.clone()).map_err(|_| "EVIDENCE_REFERENCE")?;
    reference(&r, root, maximum)
}
fn one<'a>(records: &'a [Value], schema: &str) -> Result<&'a Value> {
    let matches = records
        .iter()
        .filter(|v| v["schema"] == schema)
        .collect::<Vec<_>>();
    require(matches.len() == 1, "EXACT_QUALIFICATION_RECORD")?;
    Ok(matches[0])
}
fn source_map(root: &Path, sources: &BTreeMap<String, String>) -> Result<()> {
    require(
        !sources.is_empty() && sources.len() <= 1024,
        "SOURCE_MAP_BOUND",
    )?;
    let mut total = 0_u64;
    for (name, pin) in sources {
        let bytes = pinned(&relative(root, name)?, root, MAX_PUBLIC, false, pin)?;
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or("SOURCE_ARITHMETIC")?;
        require(total <= MAX_HISTORY, "SOURCE_TOTAL_BOUND")?;
    }
    Ok(())
}
fn source_join(
    source_commit: &str,
    source_tree: &str,
    actual: &BTreeMap<String, String>,
    build: &Value,
    census: &Value,
    network: &Value,
    operational: &Value,
) -> Result<BTreeMap<String, String>> {
    // The adopted build/network records describe operational source, including
    // the reviewed owner document change. Only the original compiled census
    // describes the source archived with the retained executable compilation.
    let tracked = census["tracked_files"].as_object().ok_or("CENSUS_FILES")?;
    require(!tracked.is_empty() && tracked.len() <= 1024, "CENSUS_COUNT")?;
    let compiled = tracked
        .iter()
        .map(|(name, row)| {
            let pin = row["sha256"].as_str().ok_or("CENSUS_HASH")?;
            require(hex_text(pin, 32), "CENSUS_HASH")?;
            Ok((name.clone(), pin.to_owned()))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    require(
        build["source_commit"] == source_commit
            && census["source_commit"] == source_commit
            && census["source_tree"] == source_tree
            && operational["base_commit"] == source_commit
            && operational["base_tree"] == source_tree
            && map(&operational["operational_source_sha256"])? == *actual
            && map(&build["source_files"])? == *actual
            && map(&network["source_sha256"])? == *actual
            && compiled.keys().eq(actual.keys()),
        "RUNTIME_SOURCE_JOIN",
    )?;
    let changes = compiled
        .iter()
        .filter(|(name, pin)| actual.get(*name) != Some(*pin))
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>();
    require(
        changes == ["AGENTS.md"]
            && operational["document_delta"]
                .as_object()
                .is_some_and(|v| v.len() == 1)
            && operational["document_delta"]["AGENTS.md"]["compiled_sha256"].as_str()
                == compiled.get("AGENTS.md").map(String::as_str)
            && operational["document_delta"]["AGENTS.md"]["operational_sha256"].as_str()
                == actual.get("AGENTS.md").map(String::as_str),
        "EXACT_OWNER_DOCUMENT_DISPOSITION",
    )?;
    Ok(compiled)
}

fn validate_authority(plan: &Plan, manifest: &Value, support: &Path) -> Result<()> {
    let root = &plan.repository_root;
    let run = &plan.run_dir;
    source_map(root, &plan.source_files_sha256)?;
    require(
        plan.support_files_sha256
            .contains_key("scripts/cec-api-matrix.py")
            && plan
                .support_files_sha256
                .contains_key("scripts/cec-ram-only.py")
            && plan.support_files_sha256.len() <= 16,
        "SUPPORT_SOURCE_SET",
    )?;
    source_map(root, &plan.support_files_sha256)?;
    pinned(
        &plan.harness.path,
        &root.join(".local"),
        MAX_PUBLIC,
        true,
        &plan.harness.sha256,
    )?;
    require(
        (4..=32).contains(&plan.qualified_artifacts.len()),
        "QUALIFICATION_COUNT",
    )?;
    let mut records = Vec::new();
    for (path, pin) in &plan.qualified_artifacts {
        records.push(parsed::<Value>(&pinned(
            path, support, MAX_PUBLIC, false, pin,
        )?)?);
    }
    let build = one(&records, "cec-ironwood-smoke-build-freeze-v1")?;
    let census = one(&records, "cec-positive-final-source-census-v1")?;
    let network = one(&records, "cec-concurrent-network-freeze-v2")?;
    let operational = one(&records, "cec-ordinary-operational-source-census-v1")?;
    let compiled = source_join(
        &plan.source_commit,
        &plan.source_tree,
        &plan.source_files_sha256,
        build,
        census,
        network,
        operational,
    )?;
    // Authenticate the existing disposition/archive chain without interpreting
    // archives or silently treating owner instruction edits as compiled code.
    let census_ref: Reference =
        serde_json::from_value(operational["compiled_source_census"].clone())
            .map_err(|_| "COMPILED_CENSUS_REF")?;
    require(
        plan.qualified_artifacts.get(&census_ref.path) == Some(&census_ref.sha256),
        "COMPILED_CENSUS_PIN_JOIN",
    )?;
    for name in ["applicability", "source_disposition"] {
        evidence_ref(&operational[name], support, MAX_PUBLIC)?;
    }
    evidence_ref(
        &operational["compiled_source_archive"],
        &root.join(".local"),
        MAX_IMAGE,
    )?;
    evidence_ref(
        &operational["operational_source_archive"],
        support,
        MAX_IMAGE,
    )?;
    require(
        operational["compiled_source_archive"]["path"] == build["source_archive"]
            && operational["compiled_source_archive"]["sha256"] == build["source_archive_sha256"],
        "RUNTIME_ARCHIVE_JOIN",
    )?;
    let binaries = manifest["binaries"]
        .as_object()
        .ok_or("MANIFEST_BINARIES")?;
    require(
        binaries.len() == plan.run_binaries_sha256.len() && (4..=16).contains(&binaries.len()),
        "RUN_BINARY_SET",
    )?;
    for (name, row) in binaries {
        let pin = plan.run_binaries_sha256.get(name).ok_or("RUN_BINARY_PIN")?;
        require(row["sha256"] == *pin, "MANIFEST_BINARY_JOIN")?;
        let path = relative(run, row["file"].as_str().ok_or("BINARY_FILE")?)?;
        require(path.starts_with(run.join("bin")), "RUN_BINARY_BOUNDARY")?;
        pinned(&path, run, MAX_IMAGE, true, pin)?;
        if name == "scenario" {
            require(
                compiled.get("scripts/cec-scenarios.py") == Some(pin),
                "SCENARIO_SOURCE_JOIN",
            )?;
        } else {
            require(
                network["binaries"][name]["sha256"] == *pin,
                "NETWORK_BINARY_JOIN",
            )?;
        }
    }
    require(
        binaries
            .get("helper")
            .is_some_and(|v| v["file"] == "bin/cec-engine-observer"),
        "OBSERVER_ROLE",
    )?;
    let verifier = &plan.native_verifier;
    require(
        std::env::current_exe().map_err(|_| "CURRENT_IMAGE")? == verifier.path,
        "EXACT_RUNNING_IMAGE",
    )?;
    pinned(
        &verifier.path,
        &root.join(".local"),
        MAX_IMAGE,
        true,
        &verifier.sha256,
    )?;
    require(
        regular(&verifier.path, &root.join(".local"), MAX_IMAGE as u64, true)?.mode() & 0o100 != 0,
        "VERIFIER_EXECUTABLE",
    )?;
    let helper: HelperBuild = parsed(&reference(&verifier.build_manifest, support, MAX_PUBLIC)?)?;
    require(
        helper.schema == "cec-api-native-helper-build-v1"
            && helper.state == "REVIEWED_LOCAL_BUILD"
            && hex_text(&helper.base_source_commit, 20)
            && hex_text(&helper.base_source_tree, 20)
            && helper.source_files.get(SELF_SOURCE)
                == Some(&sha(include_bytes!("artifact_verify_current.rs")))
            && helper.source_files.get("Cargo.lock")
                == Some(&sha(include_bytes!("../../../Cargo.lock")))
            && helper.binary_files.len() == 1,
        "HELPER_BUILD_SOURCE",
    )?;
    let image = helper
        .binary_files
        .get("artifact_verify_current")
        .ok_or("HELPER_IMAGE_ROLE")?;
    require(
        image.path == verifier.path && image.sha256 == verifier.sha256,
        "HELPER_IMAGE_JOIN",
    )?;
    directory(&helper.source_root, Path::new("/"), false)?;
    source_map(&helper.source_root, &helper.source_files)?;
    // Existing runtime crypto/ledger source must match the actual helper build.
    // The successor example is intentionally additional source, with its own pin.
    for (name, pin) in &compiled {
        if name.starts_with("crates/")
            || name.starts_with("artifacts/")
            || [
                "Cargo.lock",
                "Cargo.toml",
                "rust-toolchain.toml",
                ".cargo/config.toml",
            ]
            .contains(&name.as_str())
        {
            require(
                helper.source_files.get(name) == Some(pin),
                "HELPER_RUNTIME_SOURCE_APPLICABILITY",
            )?;
        }
    }
    reference(&helper.source_archive, Path::new("/"), MAX_IMAGE)?;
    reference(&helper.source_census, support, MAX_PUBLIC)?;
    reference(&helper.cargo_artifacts, support, MAX_PUBLIC)?;
    reference(&helper.review_adoption, support, MAX_PUBLIC)?;
    reference(&helper.build_log, support, 16 * 1024 * 1024)?;
    let record: Value = parsed(&reference(&helper.build_record, support, MAX_PUBLIC)?)?;
    require(
        record["state"] == "TERMINAL"
            && record["exit_code"] == 0
            && record["timed_out"] == false
            && record["cwd"] == helper.source_root.to_string_lossy().as_ref()
            && record["command"] == json!(helper.build_command)
            && record["log_sha256"] == helper.build_log.sha256,
        "TERMINAL_HELPER_BUILD_JOIN",
    )?;
    require(
        !helper.build_command.is_empty()
            && helper.build_command.len() <= 128
            && helper.build_command.iter().all(|s| s.len() <= 4096)
            && !helper.toolchain.is_empty()
            && helper.toolchain.len() <= 512
            && helper.features.len() <= 32
            && helper
                .features
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 128),
        "HELPER_BUILD_BOUNDS",
    )?;
    Ok(())
}

fn run() -> Result<Value> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    require(
        args.len() == 8
            && args[0] == "--plan"
            && args[2] == "--plan-sha256"
            && args[4] == "--input"
            && args[6] == "--input-sha256",
        "USAGE_PLAN_INPUT_PINS",
    )?;
    let plan_path = PathBuf::from(&args[1]);
    let input_path = PathBuf::from(&args[5]);
    let plan_pin = args[3].to_str().ok_or("PLAN_PIN")?;
    let input_pin = args[7].to_str().ok_or("INPUT_PIN")?;
    let plan: Plan = parsed(&pinned(
        &plan_path,
        Path::new("/"),
        MAX_PUBLIC,
        false,
        plan_pin,
    )?)?;
    let root = &plan.repository_root;
    let run = &plan.run_dir;
    directory(root, Path::new("/"), false)?;
    directory(run, &root.join(".local"), true)?;
    let support = root
        .parent()
        .ok_or("SUPPORT_PARENT")?
        .join("cec-support/evidence");
    directory(&support, Path::new("/"), false)?;
    directory(&plan.public_report, &support.join("lab"), false)?;
    directory(&plan.output_dir, &run.join("evidence"), true)?;
    require(
        plan.output_dir.parent() == Some(run.join("evidence").as_path()),
        "OUTPUT_DIRECT_CHILD",
    )?;
    require(
        plan.schema == "cec-api-ordinary-plan-v1"
            && hex_text(&plan.run_id, 16)
            && hex_text(&plan.source_commit, 20)
            && hex_text(&plan.source_tree, 20)
            && (1..=MAX_HEIGHT).contains(&plan.baseline.history_height)
            && (plan.baseline.history_height..=MAX_HEIGHT).contains(&plan.bounds.max_height)
            && (1..=MAX_HISTORY).contains(&plan.bounds.max_history_bytes)
            && (1..=384).contains(&plan.bounds.max_requests)
            && (1..=600).contains(&plan.bounds.timeout_seconds),
        "PLAN_BOUNDS",
    )?;
    let manifest: Value = parsed(&pinned(
        &run.join("manifest.json"),
        run,
        4 * 1024 * 1024,
        true,
        &plan.manifest_sha256,
    )?)?;
    let sentinel: Value = parsed(&pinned(
        &run.join("RUN-SENTINEL.json"),
        run,
        MAX_PUBLIC,
        true,
        &plan.sentinel_sha256,
    )?)?;
    require(
        manifest["schema"] == "cec-lab-manifest-v0"
            && sentinel["schema"] == "cec-lab-run-v0"
            && manifest["run_id"] == plan.run_id
            && sentinel["run_id"] == plan.run_id
            && manifest["canonical_path"] == run.to_string_lossy().as_ref()
            && sentinel["canonical_path"] == run.to_string_lossy().as_ref()
            && manifest["sentinel_sha256"] == plan.sentinel_sha256
            && manifest["profile_id_hex"] == plan.profile_id_hex
            && manifest["mode"] == "cec"
            && manifest["code_commit"] == plan.source_commit,
        "RUN_IDENTITY",
    )?;
    validate_authority(&plan, &manifest, &support)?;
    pinned(
        &plan.public_report.join("report.json"),
        &support,
        MAX_PUBLIC,
        false,
        &plan.public_report_sha256,
    )?;
    let identity = cec_lab::profile_identity().map_err(|_| "CURRENT_PROFILE_QUALIFICATION")?;
    require(
        identity["profile_name"] == "CEC-IRONWOOD-V3"
            && identity["profile_id_hex"] == plan.profile_id_hex,
        "CURRENT_IRONWOOD_PROFILE",
    )?;
    // Whitelist only public genesis/profile material; never walk the manifest's
    // immutable file list, which also names private validator/wallet keys.
    for name in [
        "generated-public.json",
        "engine-genesis.json",
        "profile/crypto-profile.json",
        "profile/crypto-lock.json",
        "profile/verification-key.bin",
        "profile/Cargo.lock",
    ] {
        let pin = manifest["immutable_files_sha256"][name]
            .as_str()
            .ok_or("PUBLIC_GENESIS_PIN")?;
        pinned(&run.join(name), run, 64 * 1024 * 1024, true, pin)?;
    }
    let raw = pinned(&input_path, &plan.output_dir, MAX_INPUT, true, input_pin)?;
    let job: Job = parsed(&raw)?;
    require(
        job.schema == "cec-api-ordinary-verification-v1"
            && job.plan_sha256 == plan_pin
            && (1..=plan.bounds.max_height).contains(&job.history_height),
        "JOB_IDENTITY_BOUND",
    )?;
    let expected = expected_ids(&plan.baseline.tx_ids, &plan.payment.tx_id_hex, job.phase)?;
    let wanted_history = match job.phase {
        PhaseJob::Preflight => {
            require(
                job.artifacts.is_empty() && job.history_height == plan.baseline.history_height,
                "PREFLIGHT_BOUND",
            )?;
            plan.public_report.join("verified-history/v000")
        }
        PhaseJob::Final => {
            require(
                job.artifacts.len() == expected.len() * 4 * 4
                    && job.history_height >= plan.baseline.history_height,
                "FINAL_MATRIX_BOUND",
            )?;
            plan.output_dir.join("api-history")
        }
    };
    require(
        job.history_directory == wanted_history,
        "HISTORY_PHASE_BOUNDARY",
    )?;
    directory(&job.history_directory, Path::new("/"), false)?;
    require(
        job.history_files_sha256.len() == job.history_height as usize * 2,
        "HISTORY_COMPLETE_MAP",
    )?;
    let mut history_bytes = 0_u64;
    for height in 1..=job.history_height {
        for (name, maximum) in [("block", 16 * 1024 * 1024), ("commit", 4 * 1024 * 1024)] {
            let file = format!("{name}-{height}.json");
            let pin = job
                .history_files_sha256
                .get(&file)
                .ok_or("HISTORY_FILE_PIN")?;
            let bytes = pinned(
                &job.history_directory.join(file),
                &job.history_directory,
                maximum,
                false,
                pin,
            )?;
            history_bytes = history_bytes
                .checked_add(bytes.len() as u64)
                .ok_or("HISTORY_ARITHMETIC")?;
            require(
                history_bytes <= plan.bounds.max_history_bytes,
                "HISTORY_BYTE_BOUND",
            )?;
        }
    }
    let genesis = cec_lab::load_genesis(run).map_err(|_| "NATIVE_GENESIS_VALIDATION")?;
    let history = VerifiedReplay::replay(
        &genesis,
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        &job.history_directory,
        job.history_height,
    )
    .map_err(|_| "SIGNED_NATIVE_REPLAY")?;
    for block in history.blocks() {
        for (name, actual) in [
            ("block", block.block_file_sha256),
            ("commit", block.commit_file_sha256),
        ] {
            require(
                job.history_files_sha256
                    .get(&format!("{name}-{}.json", block.height))
                    == Some(&hex::encode(actual)),
                "REPLAY_EXACT_HISTORY_BYTES",
            )?;
        }
    }
    let ledger = history.ledger();
    let descriptor = ledger.descriptor();
    let roster = descriptor.roster();
    let observed = ledger
        .committed_payments()
        .iter()
        .map(|p| *p.payment().tx_id())
        .collect::<BTreeSet<_>>();
    require(
        descriptor.mode() == Mode::Cec
            && roster.len() == 4
            && roster.quorum() == 3
            && ledger.context().profile == id(&plan.profile_id_hex)?
            && descriptor.limits().max_frame_bytes == MAX_FRAME
            && observed == expected
            && ledger.committed_payments().len() == expected.len(),
        "EXACT_COMMITTED_SET_N4",
    )?;
    let selected_bytes = pinned(
        &plan.payment.path,
        run,
        descriptor.limits().max_transaction_bytes,
        true,
        &plan.payment.sha256,
    )?;
    let selected = genesis
        .crypto()
        .verify_payment(
            &selected_bytes,
            &ledger.payment_context(),
            ledger.accepted_roots(),
        )
        .map_err(|_| "SELECTED_NATIVE_PAYMENT")?;
    require(
        selected.tx_id() == &id(&plan.payment.tx_id_hex)?,
        "SELECTED_TX_ID",
    )?;
    if job.phase == PhaseJob::Preflight {
        require(
            !ledger.applied().contains_key(selected.tx_id())
                && selected
                    .nullifiers()
                    .iter()
                    .all(|nf| !ledger.spends().contains_key(nf)),
            "SELECTED_UNSPENT",
        )?;
    } else {
        require(
            ledger
                .committed_payments()
                .iter()
                .any(|p| p.payment().bytes() == selected_bytes),
            "SELECTED_EXACT_COMMITTED_BYTES",
        )?;
    }
    let context = ledger.context();
    let crypto = genesis.crypto();
    let mut payments = BTreeMap::new();
    for committed in ledger.committed_payments() {
        let original = committed.payment();
        // Exact bytes were valid at their original committed height during
        // replay. Reverify the monetary relation/authorization against the
        // accumulated historical root set, without treating a historical
        // payment as a new spend of the now-spent nullifiers.
        let verified = crypto
            .verify_payment(
                original.bytes(),
                &ledger.payment_context(),
                ledger.accepted_roots(),
            )
            .map_err(|_| "COMMITTED_NATIVE_PAYMENT")?;
        require(verified.tx_id() == original.tx_id(), "COMMITTED_ID_BINDING")?;
        payments.insert(*verified.tx_id(), verified);
    }
    let mut seen = BTreeSet::new();
    let mut held_votes = BTreeSet::new();
    let mut required_signers: BTreeMap<Id, BTreeSet<usize>> = BTreeMap::new();
    let mut absent_votes = Vec::new();
    let mut verified_count = 0_usize;
    let mut by_kind = BTreeMap::new();
    for artifact in &job.artifacts {
        let tx = id(&artifact.tx_id_hex)?;
        require(
            artifact.node_index < roster.len()
                && payments.contains_key(&tx)
                && seen.insert((artifact.node_index, tx, artifact.kind)),
            "UNIQUE_KNOWN_ARTIFACT_RECORD",
        )?;
        let Some(text) = &artifact.artifact_hex else {
            require(
                artifact.kind == Kind::PublishVote,
                "COMMITTED_ARTIFACT_MISSING",
            )?;
            absent_votes.push((artifact.node_index, tx));
            continue;
        };
        require(
            !text.is_empty()
                && text.len() <= MAX_FRAME * 2
                && text.len() % 2 == 0
                && text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "ARTIFACT_HEX_BOUND",
        )?;
        let bytes = hex::decode(text).map_err(|_| "ARTIFACT_HEX")?;
        let payment = payments.get(&tx).ok_or("COMMITTED_PAYMENT_MISSING")?;
        match artifact.kind {
            Kind::Payment => require(bytes == payment.bytes(), "EXACT_COMMITTED_T")?,
            Kind::ReservationCertificate => {
                let rc = Certificate::decode(&bytes, roster)
                    .map_err(|_| "RC_DECODE")?
                    .verify(&context, roster)
                    .map_err(|_| "RC_VERIFY_STRICT")?;
                require(
                    rc.phase() == Phase::Reserve && rc.tx_id() == tx,
                    "RC_CONTEXT_ID_PHASE",
                )?;
            }
            Kind::PublishVote => {
                let vote = Vote::decode(&bytes).map_err(|_| "VOTE_DECODE")?;
                require(
                    vote.phase == Phase::Publish
                        && vote.tx == tx
                        && vote.signer as usize == artifact.node_index,
                    "LOCAL_VOTE_ID_PHASE_SIGNER",
                )?;
                roster
                    .verify_vote(&context, &vote)
                    .map_err(|_| "VOTE_VERIFY_STRICT")?;
                held_votes.insert((artifact.node_index, tx));
            }
            Kind::Receipt => {
                let receipt = Receipt::decode(
                    &bytes,
                    &context,
                    roster,
                    descriptor.limits().max_transaction_bytes,
                )
                .map_err(|_| "RECEIPT_VERIFY_STRICT")?;
                require(
                    receipt.payment == payment.bytes(),
                    "RECEIPT_EXACT_COMMITTED_T",
                )?;
                required_signers
                    .entry(tx)
                    .or_default()
                    .extend(signer_indices(receipt.publish.certificate(), roster.len())?);
            }
        }
        *by_kind.entry(artifact.kind).or_insert(0_usize) += 1;
        verified_count += 1;
    }
    if job.phase == PhaseJob::Final {
        require(
            seen.len() == expected.len() * 4 * 4,
            "COMPLETE_ARTIFACT_MATRIX",
        )?;
        for (tx, signers) in &required_signers {
            for index in signers {
                require(
                    held_votes.contains(&(*index, *tx)),
                    "PC_SIGNER_VOTE_NOT_RETAINED",
                )?;
            }
        }
        for (index, tx) in &absent_votes {
            require(
                required_signers
                    .get(tx)
                    .is_some_and(|signers| !signers.contains(index)),
                "ABSENCE_NOT_JUSTIFIED",
            )?;
        }
        require(
            required_signers.len() == expected.len()
                && by_kind.get(&Kind::PublishVote).copied().unwrap_or(0)
                    >= expected.len() * roster.quorum(),
            "ALL_PAYMENTS_QUORUM_VOTES_RETAINED",
        )?;
    }
    Ok(
        json!({"schema":"cec-api-ordinary-native-result-v1","status":"PASS",
        "phase":job.phase,"plan_sha256":plan_pin,"input_sha256":input_pin,"run_id":plan.run_id,
        "history_height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),
        "root_hex":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),"spent_count":ledger.spends().len(),
        "issued_atomic":ledger.issued().to_string(),"collected_fees_atomic":ledger.collected_fees().to_string(),
        "native_tip_hex":hex::encode(history.native_tip()),"tx_ids":observed.iter().map(hex::encode).collect::<Vec<_>>(),
        "verified_artifacts":verified_count,"payment_tx_id_hex":plan.payment.tx_id_hex,
        "payment_validation":if job.phase==PhaseJob::Preflight {"VALID_UNSPENT"} else {"CHECKPOINTED"}}),
    )
}

fn main() {
    match run() {
        Ok(result) => {
            let text = result.to_string();
            if text.len() > 65_536 {
                eprintln!("ARTIFACT_VERIFY_REJECT OUTPUT_BOUND");
                std::process::exit(1);
            }
            println!("{text}");
        }
        Err(code) => {
            eprintln!("ARTIFACT_VERIFY_REJECT {code}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(value: u8) -> String {
        hex::encode([value; 32])
    }

    #[test]
    fn artifact_nullable_hex_field_is_required() {
        let mut record = json!({
            "node_index": 0,
            "tx_id_hex": tx(1),
            "kind": "publish_vote",
            "artifact_hex": null
        });
        let absent: Artifact = parsed(&serde_json::to_vec(&record).unwrap()).unwrap();
        assert!(absent.artifact_hex.is_none());
        record["artifact_hex"] = json!("01");
        let present: Artifact = parsed(&serde_json::to_vec(&record).unwrap()).unwrap();
        assert_eq!(present.artifact_hex.as_deref(), Some("01"));
        record.as_object_mut().unwrap().remove("artifact_hex");
        assert!(parsed::<Artifact>(&serde_json::to_vec(&record).unwrap()).is_err());
    }

    #[test]
    fn fresh_genesis_baseline_and_one_final_payment() {
        let payment = tx(3);
        assert!(
            expected_ids(&[], &payment, PhaseJob::Preflight)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            expected_ids(&[], &payment, PhaseJob::Final).unwrap(),
            BTreeSet::from([[3; 32]])
        );
    }

    #[test]
    fn finite_nonempty_baseline_keeps_every_committed_id() {
        let baseline = vec![tx(1), tx(2), tx(4)];
        assert_eq!(
            expected_ids(&baseline, &tx(3), PhaseJob::Preflight)
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            expected_ids(&baseline, &tx(3), PhaseJob::Final).unwrap(),
            BTreeSet::from([[1; 32], [2; 32], [3; 32], [4; 32]])
        );
    }

    #[test]
    fn maximum_declared_positive_set_has_complete_n4_matrix() {
        let baseline = (0..31).map(tx).collect::<Vec<_>>();
        let committed = expected_ids(&baseline, &tx(31), PhaseJob::Final).unwrap();
        let mut matrix = BTreeSet::new();
        for node in 0..4 {
            for tx in &committed {
                for kind in [
                    Kind::Payment,
                    Kind::ReservationCertificate,
                    Kind::PublishVote,
                    Kind::Receipt,
                ] {
                    matrix.insert((node, *tx, kind));
                }
            }
        }
        assert_eq!(committed.len(), MAX_PAYMENTS);
        assert_eq!(matrix.len(), 512);
    }

    #[test]
    fn positive_job_contract_and_all_artifact_kind_spellings() {
        let kinds = [
            "payment",
            "reservation_certificate",
            "publish_vote",
            "receipt",
        ];
        for kind in kinds {
            let job: Job=parsed(json!({"schema":"cec-api-ordinary-verification-v1",
                "phase":"final","plan_sha256":tx(1),"history_directory":"/public/api-history",
                "history_height":1,"history_files_sha256":{"block-1.json":tx(2),"commit-1.json":tx(3)},
                "artifacts":[{"node_index":0,"tx_id_hex":tx(4),"kind":kind,"artifact_hex":"00"}]
            }).to_string().as_bytes()).unwrap();
            assert_eq!(job.artifacts.len(), 1);
            assert_eq!(serde_json::to_value(job.artifacts[0].kind).unwrap(), kind);
            assert_eq!(job.history_files_sha256.len(), 2);
        }
    }

    #[test]
    fn ordinary_plan_closed_schema_round_trip() {
        let reference = json!({"path":"/public/evidence.json","sha256":tx(1)});
        let fixture = json!({"schema":"cec-api-ordinary-plan-v1","repository_root":"/cec",
            "source_commit":"12".repeat(20),"source_tree":"34".repeat(20),
            "source_files_sha256":{"Cargo.lock":tx(1)},"harness":{"path":"/cec/.local/harness.py","sha256":tx(1)},
            "support_files_sha256":{"scripts/cec-api-matrix.py":tx(1),"scripts/cec-ram-only.py":tx(1)},
            "qualified_artifacts":{"/public/build.json":tx(1)},"run_dir":"/cec/.local/run",
            "run_id":"56".repeat(16),"manifest_sha256":tx(1),"sentinel_sha256":tx(1),"profile_id_hex":tx(1),
            "run_binaries_sha256":{"helper":tx(1)},"public_report":"/public/report","public_report_sha256":tx(1),
            "native_verifier":{"path":"/cec/.local/bin/artifact_verify_current","sha256":tx(1),"build_manifest":reference},
            "payment":{"path":"/cec/.local/run/payment.bin","sha256":tx(1),"tx_id_hex":tx(2)},
            "baseline":{"history_height":1,"tx_ids":[]},"output_dir":"/cec/.local/run/evidence/new",
            "bounds":{"max_height":512,"max_history_bytes":268435456,"max_requests":384,"timeout_seconds":600}});
        let plan: Plan = parsed(fixture.to_string().as_bytes()).unwrap();
        assert_eq!(plan.schema, "cec-api-ordinary-plan-v1");
        assert!(
            expected_ids(
                &plan.baseline.tx_ids,
                &plan.payment.tx_id_hex,
                PhaseJob::Preflight
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(plan.bounds.max_height, MAX_HEIGHT);
        assert_eq!(plan.bounds.max_history_bytes, MAX_HISTORY);
    }

    #[test]
    fn adopted_operational_graph_keeps_original_compiled_census_separate() {
        // Exact public two-file projection of the reviewed operational successor
        // and original 914 census. This is the real AGENTS delta and Cargo.lock
        // identity, not an assumption that build.source_files is compiled source.
        let commit = "914ef8a1954af40a154ec719650d6f4b197c15a1";
        let tree = "f789c5ce6c83e1b5a3d9dfaf7865fdf092abe7e4";
        let before = "6caed04f182abbe9d27ec0424f889a7dc515b85736fb7f929956d5fd093ca678";
        let after = "b98a00ae7966a3bffbff23b85a40d398c3ce69a59160f0a83583200a6a5be8e6";
        let cargo = "5893c9e049e3442332616ead725a868ad06c71280d8ec4ee209f393a5d537a46";
        let actual = map(&json!({"AGENTS.md":after,"Cargo.lock":cargo})).unwrap();
        let build = json!({"source_commit":commit,"source_files":actual});
        let network = json!({"source_sha256":actual});
        let census = json!({"source_commit":commit,"source_tree":tree,"tracked_files":{
            "AGENTS.md":{"sha256":before},"Cargo.lock":{"sha256":cargo}}});
        let operational = json!({"base_commit":commit,"base_tree":tree,
            "operational_source_sha256":actual,"document_delta":{
                "AGENTS.md":{"compiled_sha256":before,"operational_sha256":after}}});
        let compiled = source_join(
            commit,
            tree,
            &actual,
            &build,
            &census,
            &network,
            &operational,
        )
        .unwrap();
        assert_eq!(compiled["AGENTS.md"], before);
        assert_eq!(actual["AGENTS.md"], after);
        assert_eq!(compiled["Cargo.lock"], actual["Cargo.lock"]);
        assert_ne!(compiled, map(&build["source_files"]).unwrap());
    }

    #[test]
    fn public_hash_binding_known_answer() {
        assert_eq!(
            sha(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(id(&tx(8)).unwrap(), [8; 32]);
        assert_eq!(
            relative(Path::new("/public"), "crates/example.rs").unwrap(),
            Path::new("/public/crates/example.rs")
        );
    }
}
