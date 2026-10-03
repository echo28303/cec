//! Read-only component qualification from an exact genuine production corpus.
//! This neither initializes a network nor opens/copies/resets signing stores.
//! Run the stopped original run under the maintained lab operation lock:
//! CEC_NSR_CACHE_RUN=/absolute/run CEC_NSR_CACHE_CORPUS=/absolute/run/corpus.json
//! CEC_NSR_CACHE_MANIFEST_SHA256=<exact hash> CEC_NSR_CACHE_CORPUS_SHA256=<exact hash>
//! cargo test --release -p cec-abci candidate_cache::genuine_tests::genuine_hundred_reuse_and_thousand_cold_equivalence -- --ignored --exact --nocapture --test-threads=1
//!
//! The old `cec-p1-receipt-corpus-v1` path remains checkpoint-only. An NSR PP
//! derivative uses `cec-nsr-signed-receipt-corpus-v1`, explicit `population: PP`
//! and `source_role: nsr-proof-prepared-full-pipeline`, exact run/manifest/genesis,
//! config/profile identities, 1000 measured rows plus one excluded warmup row.
//! `parent` supplies height/state_hash_hex/native_tip_hex; root_hex/history_hex
//! are optional external assertions, always independently derived by signed replay.
//! `final_height` and run-relative `history_directory` select a complete native
//! history. Each entry additionally pins block_height, zero-based block_index,
//! block_file_sha256 and commit_file_sha256. `bindings` pins run-relative files
//! and SHA256 for run_plan, concurrent_plan, reference_plan, setup_trace,
//! driver_trace, preoffer_ready, result, auxiliary_build and replay. Both parent
//! and final history are independently verified; every corpus receipt must match
//! exact bytes from the pinned native verifier's authenticated block transcript.
//! This is component qualification using PP evidence; it does not measure timing
//! or grant native throughput, durability, re-spend, or full campaign acceptance.
use super::*;
use crate::{
    cli::ProfileFiles, genesis::ApplicationGenesis, native::NativeProcess, observer::VerifiedReplay,
};
use cec_crypto::{NativeCrypto, reference_profile_id};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

const JSON_BYTES: u64 = 4 * 1024 * 1024;
const MAX_STATE_FILES: usize = 16_384;
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

fn need(condition: bool, code: &'static str) {
    assert!(condition, "{code}");
}
fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().expect("NSR_CACHE_FIELD")
}
fn id(encoded: &str) -> Id {
    need(
        encoded.len() == 64
            && encoded
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "NSR_CACHE_ID_ENCODING",
    );
    hex::decode(encoded)
        .expect("NSR_CACHE_ID_ENCODING")
        .try_into()
        .expect("NSR_CACHE_ID_LENGTH")
}
fn sha(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn bounded(path: &Path, maximum: u64) -> Vec<u8> {
    let metadata = fs::symlink_metadata(path).expect("NSR_CACHE_INPUT_METADATA");
    need(
        metadata.is_file() && !metadata.file_type().is_symlink() && metadata.len() <= maximum,
        "NSR_CACHE_INPUT_BOUND",
    );
    let mut bytes = Vec::new();
    File::open(path)
        .expect("NSR_CACHE_INPUT_OPEN")
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .expect("NSR_CACHE_INPUT_READ");
    need(bytes.len() as u64 <= maximum, "NSR_CACHE_INPUT_BOUND");
    bytes
}
fn inside(root: &Path, path: &Path) {
    need(
        path.is_absolute()
            && path.starts_with(root)
            && path != root
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "NSR_CACHE_PATH_BOUNDARY",
    );
    let mut current = root.to_path_buf();
    for part in path
        .strip_prefix(root)
        .expect("NSR_CACHE_PATH_BOUNDARY")
        .components()
    {
        current.push(part);
        let metadata = fs::symlink_metadata(&current).expect("NSR_CACHE_PATH_METADATA");
        need(
            !metadata.file_type().is_symlink(),
            "NSR_CACHE_SYMLINK_REFUSED",
        );
    }
}
fn pinned(run: &Path, manifest: &Value, relative: &str) -> PathBuf {
    let path = run.join(relative);
    inside(run, &path);
    need(
        sha(&bounded(&path, 64 * 1024 * 1024))
            == id(manifest["immutable_files_sha256"][relative]
                .as_str()
                .expect("NSR_CACHE_UNPINNED_INPUT")),
        "NSR_CACHE_INPUT_PIN",
    );
    path
}

// Retain historical generations. A terminal marker is evidence, not proof of
// absence: independently reject an exact same-boot live PID/start generation.
const MAX_PROCESS_HISTORY: usize = 10_000;
const PROCESS_HISTORY_BYTES: u64 = 16 * 1024 * 1024;
fn history_text<'a>(value: &'a Value, field: &str) -> Result<&'a str, &'static str> {
    value[field].as_str().ok_or("NSR_CACHE_PROCESS_FIELD")
}
fn canonical_boot(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
fn canonical_start(value: &str) -> Option<u64> {
    let number = value.parse::<u64>().ok()?;
    (number > 0 && number.to_string() == value).then_some(number)
}
fn validate_stopped_history(
    run: &Path,
    manifest: &Value,
    processes: &Value,
    guards: &BTreeMap<String, Value>,
    manifest_hash: Id,
    current_boot: &str,
    mut observe: impl FnMut(u32) -> std::io::Result<Option<(u64, char)>>,
) -> Result<(), &'static str> {
    if !canonical_boot(current_boot)
        || processes["run_id"] != manifest["run_id"]
        || processes["manifest_sha256"] != hex::encode(manifest_hash)
        || manifest["native_signing_guard_version"] != 1
    {
        return Err("NSR_CACHE_PROCESS_CONTEXT");
    }
    let rows = processes["processes"]
        .as_array()
        .ok_or("NSR_CACHE_PROCESS_HISTORY")?;
    if rows.len() > MAX_PROCESS_HISTORY {
        return Err("NSR_CACHE_PROCESS_HISTORY_BOUND");
    }
    let validators = manifest["validators"]
        .as_array()
        .ok_or("NSR_CACHE_PROCESS_ROSTER")?;
    if validators.len() != 9 {
        return Err("NSR_CACHE_PROCESS_ROSTER");
    }
    let mut roster = BTreeMap::new();
    for validator in validators {
        let operator = history_text(validator, "operator_id")?;
        if roster.insert(operator, validator).is_some() {
            return Err("NSR_CACHE_PROCESS_ROSTER");
        }
    }
    let mut generations = BTreeSet::new();
    for row in rows {
        let operator = history_text(row, "operator")?;
        let validator = roster.get(operator).ok_or("NSR_CACHE_PROCESS_OPERATOR")?;
        let kind = history_text(row, "kind")?;
        let role = match kind {
            "node" => "node",
            "engine" => "engine_guard",
            _ => return Err("NSR_CACHE_PROCESS_ROLE"),
        };
        let image = &manifest["binaries"][role];
        let relative = Path::new(history_text(image, "file")?);
        if relative.parent() != Some(Path::new("bin"))
            || relative
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err("NSR_CACHE_PROCESS_IMAGE");
        }
        let digest = history_text(image, "sha256")?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("NSR_CACHE_PROCESS_IMAGE");
        }
        let executable = run.join(relative).to_string_lossy().into_owned();
        if history_text(row, "executable")? != executable {
            return Err("NSR_CACHE_PROCESS_IMAGE");
        }
        let expected = if kind == "node" {
            vec![
                executable,
                "--config".into(),
                run.join(history_text(validator, "node_config")?)
                    .to_string_lossy()
                    .into_owned(),
            ]
        } else {
            vec![
                executable,
                "start".into(),
                "--home".into(),
                run.join(history_text(validator, "engine_home")?)
                    .to_string_lossy()
                    .into_owned(),
                "--guard-dir".into(),
                run.join(history_text(validator, "native_guard_directory")?)
                    .to_string_lossy()
                    .into_owned(),
                "--run-id".into(),
                history_text(manifest, "run_id")?.into(),
                "--cec-config-hash".into(),
                history_text(manifest, "config_hash_hex")?.into(),
                "--genesis-sha256".into(),
                history_text(manifest, "engine_genesis_sha256")?.into(),
            ]
        };
        if row["argv"] != json!(expected) {
            return Err("NSR_CACHE_PROCESS_ARGUMENTS");
        }
        let log = Path::new(history_text(row, "log")?);
        if log.parent() != Some(Path::new("logs"))
            || log.components().any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err("NSR_CACHE_PROCESS_LOG_PATH");
        }
        let pid = row["pid"]
            .as_u64()
            .filter(|n| *n > 0 && *n <= i32::MAX as u64)
            .ok_or("NSR_CACHE_PROCESS_PID")? as u32;
        let start =
            canonical_start(history_text(row, "start_ticks")?).ok_or("NSR_CACHE_PROCESS_START")?;
        let boot = history_text(row, "boot_id")?;
        if !canonical_boot(boot) || !generations.insert((boot.to_owned(), pid, start)) {
            return Err("NSR_CACHE_PROCESS_GENERATION");
        }
        if !matches!(
            history_text(row, "terminal")?,
            "STOPPED_EXIT_UNOBSERVED" | "NOT_RUNNING_EXIT_UNOBSERVED"
        ) {
            return Err("NSR_CACHE_PROCESS_TERMINAL");
        }
        if boot == current_boot {
            if let Some((observed_start, state)) =
                observe(pid).map_err(|_| "NSR_CACHE_PROCESS_OBSERVATION")?
            {
                if observed_start == start && !matches!(state, 'Z' | 'X') {
                    return Err("NSR_CACHE_PROCESS_STILL_LIVE");
                }
            }
        }
    }
    for (operator, _) in roster {
        let guard = guards
            .get(operator)
            .ok_or("NSR_CACHE_STOPPED_GUARD_MISSING")?;
        if guard["schema"] != "cec-native-signing-guard-v0"
            || guard["run_id"] != manifest["run_id"]
            || guard["manifest_sha256"] != hex::encode(manifest_hash)
            || guard["operator_id"] != operator
            || guard["engine_may_have_signed"] != false
        {
            return Err("NSR_CACHE_STOPPED_GUARD_CONTEXT");
        }
        let latest_engine = rows
            .iter()
            .rev()
            .find(|row| row["operator"] == operator && row["kind"] == "engine");
        if let Some(engine) = latest_engine {
            if guard["event"] != "observed_stopped_state"
                || engine["native_signing_state_after_stop"].is_null()
                || engine["native_signing_state_after_stop"] != guard["state"]
                || !rows
                    .iter()
                    .any(|row| row["operator"] == operator && row["kind"] == "node")
            {
                return Err("NSR_CACHE_STOPPED_GUARD_STATE");
            }
        } else if !rows.is_empty() || guard["event"] != "fresh_native_identity" {
            return Err("NSR_CACHE_STOPPED_HISTORY_INCOMPLETE");
        }
    }
    Ok(())
}
fn observed_process(pid: u32) -> std::io::Result<Option<(u64, char)>> {
    let mut file = match File::open(format!("/proc/{pid}/stat")) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidData, "NSR_CACHE_PROCESS_STAT");
    let mut bytes = Vec::new();
    (&mut file).take(64 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 {
        return Err(invalid());
    }
    let raw = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let split = raw.rfind(") ").ok_or_else(invalid)?;
    let recorded_pid = raw
        .split_once(" (")
        .ok_or_else(invalid)?
        .0
        .parse::<u32>()
        .map_err(|_| invalid())?;
    let fields = raw[split + 2..].split_whitespace().collect::<Vec<_>>();
    if recorded_pid != pid || fields.len() <= 19 || fields[0].len() != 1 {
        return Err(invalid());
    }
    let state = fields[0].chars().next().ok_or_else(invalid)?;
    if !"RSDZTtXxKWPI".contains(state) {
        return Err(invalid());
    }
    let start = canonical_start(fields[19]).ok_or_else(invalid)?;
    Ok(Some((start, state)))
}
// Shared by all four executable image sites through stopped_image_sha.
// The reader seam makes EOF/growth/visibility failures testable without large files.
fn stopped_stream_sha(reader: &mut impl Read, expected: u64) -> Result<Id, &'static str> {
    const MAX_IMAGE_BYTES: u64 = 1024 * 1024 * 1024;
    if expected == 0 || expected > MAX_IMAGE_BYTES {
        return Err("NSR_CACHE_STOPPED_IMAGE_LENGTH");
    }
    let mut digest = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let count = reader
            .read(&mut buf)
            .map_err(|_| "NSR_CACHE_STOPPED_IMAGE_READ")?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or("NSR_CACHE_STOPPED_IMAGE_OVERFLOW")?;
        if total > expected || total > MAX_IMAGE_BYTES {
            return Err("NSR_CACHE_STOPPED_IMAGE_GREW");
        }
        digest.update(&buf[..count]);
    }
    if total != expected {
        return Err("NSR_CACHE_STOPPED_IMAGE_SHORTENED");
    }
    Ok(digest.finalize().into())
}

fn validate_stopped_completion(
    initial_processes: &[u8],
    final_processes: &[u8],
    initial_guards: &BTreeMap<PathBuf, Id>,
    final_guards: &BTreeMap<PathBuf, Id>,
    initial_boot: &str,
    final_boot: &str,
) -> Result<(), &'static str> {
    if initial_processes != final_processes {
        return Err("NSR_CACHE_PROCESS_HISTORY_CHANGED");
    }
    if initial_guards != final_guards {
        return Err("NSR_CACHE_STOPPED_GUARD_CHANGED");
    }
    if initial_boot != final_boot {
        return Err("NSR_CACHE_BOOT_CHANGED");
    }
    Ok(())
}

// Stream immutable run-local images with a finite bound; never allocate the image.
fn stopped_image_sha(path: &Path) -> Id {
    const MAX_IMAGE_BYTES: u64 = 1024 * 1024 * 1024;
    let before = fs::symlink_metadata(path).expect("NSR_CACHE_STOPPED_IMAGE_METADATA");
    need(
        before.is_file() && !before.file_type().is_symlink(),
        "NSR_CACHE_STOPPED_IMAGE_TYPE",
    );
    need(
        before.len() > 0 && before.len() <= MAX_IMAGE_BYTES,
        "NSR_CACHE_STOPPED_IMAGE_LENGTH",
    );
    let mut file = File::open(path).expect("NSR_CACHE_STOPPED_IMAGE_OPEN");
    let opened = file
        .metadata()
        .expect("NSR_CACHE_STOPPED_IMAGE_OPEN_METADATA");
    let identity = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    need(
        identity(&before) == identity(&opened),
        "NSR_CACHE_STOPPED_IMAGE_PRE_READ_CHANGE",
    );
    let digest =
        stopped_stream_sha(&mut file, before.len()).expect("NSR_CACHE_STOPPED_IMAGE_STREAM");
    let after = fs::symlink_metadata(path).expect("NSR_CACHE_STOPPED_IMAGE_FINAL_METADATA");
    need(
        after.is_file() && !after.file_type().is_symlink(),
        "NSR_CACHE_STOPPED_IMAGE_FINAL_TYPE",
    );
    need(
        identity(&before) == identity(&after),
        "NSR_CACHE_STOPPED_IMAGE_READ_CHANGE",
    );
    digest
}

fn stopped_source_guards(
    run: &Path,
    manifest: &Value,
) -> (BTreeMap<String, Value>, BTreeMap<PathBuf, Id>) {
    let mut guards = BTreeMap::new();
    let mut fingerprints = BTreeMap::new();
    for validator in manifest["validators"]
        .as_array()
        .expect("NSR_CACHE_VALIDATORS")
    {
        let operator = text(validator, "operator_id");
        need(
            !operator.is_empty()
                && Path::new(operator).components().count() == 1
                && Path::new(operator)
                    .components()
                    .all(|c| matches!(c, Component::Normal(_))),
            "NSR_CACHE_GUARD_PATH",
        );
        let path = run
            .join("native-signing-guards")
            .join(format!("{operator}.json"));
        inside(run, &path);
        let raw = bounded(&path, 16 * 1024);
        fingerprints.insert(path, sha(&raw));
        need(
            guards
                .insert(
                    operator.to_owned(),
                    serde_json::from_slice(&raw).expect("NSR_CACHE_GUARD_ENCODING"),
                )
                .is_none(),
            "NSR_CACHE_PROCESS_ROSTER",
        );
    }
    for role in ["node", "engine_guard"] {
        let image = &manifest["binaries"][role];
        let path = run.join(text(image, "file"));
        inside(run, &path);
        need(
            stopped_image_sha(&path) == id(text(image, "sha256")),
            "NSR_CACHE_STOPPED_IMAGE_PIN",
        );
    }
    (guards, fingerprints)
}
fn stopped_history_fixture() -> (PathBuf, String, Id, Value, Value, BTreeMap<String, Value>) {
    // Disposable metadata only; no process, crypto, wallet, store or run mutation.
    let run = Path::new("/synthetic/stopped-run");
    let boot = "11111111-1111-1111-1111-111111111111";
    let hash = [1; 32];
    let mut validators = Vec::new();
    let mut rows = Vec::new();
    let mut guards = BTreeMap::new();
    for i in 0..9 {
        let operator = format!("v{i:03}");
        let validator = json!({"operator_id":operator,"node_config":format!("validators/{operator}/node.json"),
            "engine_home":format!("validators/{operator}/comet-home"),"native_guard_directory":format!("validators/{operator}/native-guard")});
        let state = json!({"height":1,"state_sha256":"00".repeat(32)});
        for kind in ["node", "engine"] {
            let executable = if kind == "node" {
                "/synthetic/stopped-run/bin/cec-node"
            } else {
                "/synthetic/stopped-run/bin/cec-engine-guard"
            };
            let argv = if kind == "node" {
                vec![
                    executable.to_owned(),
                    "--config".into(),
                    format!("/synthetic/stopped-run/validators/{operator}/node.json"),
                ]
            } else {
                vec![
                    executable.to_owned(),
                    "start".into(),
                    "--home".into(),
                    format!("/synthetic/stopped-run/validators/{operator}/comet-home"),
                    "--guard-dir".into(),
                    format!("/synthetic/stopped-run/validators/{operator}/native-guard"),
                    "--run-id".into(),
                    "synthetic".into(),
                    "--cec-config-hash".into(),
                    "11".repeat(32),
                    "--genesis-sha256".into(),
                    "22".repeat(32),
                ]
            };
            rows.push(json!({"operator":operator,"kind":kind,"pid":100+i*2+usize::from(kind=="engine"),"start_ticks":"17",
                "boot_id":boot,"executable":executable,"argv":argv,"log":format!("logs/{operator}-{kind}.log"),
                "terminal":"STOPPED_EXIT_UNOBSERVED","native_signing_state_after_stop":state}));
        }
        guards.insert(operator.clone(),json!({"schema":"cec-native-signing-guard-v0","run_id":"synthetic","manifest_sha256":hex::encode(hash),
            "operator_id":operator,"engine_may_have_signed":false,"event":"observed_stopped_state","state":state}));
        validators.push(validator);
    }
    let manifest = json!({"run_id":"synthetic","native_signing_guard_version":1,"validators":validators,
        "config_hash_hex":"11".repeat(32),"engine_genesis_sha256":"22".repeat(32),"binaries":{
            "node":{"file":"bin/cec-node","sha256":"33".repeat(32)},"engine_guard":{"file":"bin/cec-engine-guard","sha256":"44".repeat(32)}}});
    let processes =
        json!({"run_id":"synthetic","manifest_sha256":hex::encode(hash),"processes":rows});
    (
        run.to_path_buf(),
        boot.to_owned(),
        hash,
        manifest,
        processes,
        guards,
    )
}

#[test]
fn stopped_history_admits_retained_generations_and_rejects_forged_stops() {
    let (run, boot, hash, manifest, processes, mut guards) = stopped_history_fixture();
    let run = run.as_path();
    let boot = boot.as_str();
    assert!(
        validate_stopped_history(run, &manifest, &processes, &guards, hash, boot, |_| Ok(
            None
        ))
        .is_ok()
    );
    assert_eq!(
        validate_stopped_history(run, &manifest, &processes, &guards, hash, boot, |_| Ok(
            Some((17, 'S'))
        ))
        .err(),
        Some("NSR_CACHE_PROCESS_STILL_LIVE")
    );
    assert!(
        validate_stopped_history(run, &manifest, &processes, &guards, hash, boot, |_| Ok(
            Some((18, 'S'))
        ))
        .is_ok()
    );
    assert!(
        validate_stopped_history(run, &manifest, &processes, &guards, hash, boot, |_| Ok(
            Some((17, 'Z'))
        ))
        .is_ok()
    );
    assert!(
        validate_stopped_history(
            run,
            &manifest,
            &processes,
            &guards,
            hash,
            "22222222-2222-2222-2222-222222222222",
            |_| panic!("old boot must not inspect reused PID")
        )
        .is_ok()
    );
    assert!(
        validate_stopped_history(run, &manifest, &processes, &guards, hash, boot, |_| Err(
            std::io::Error::from(std::io::ErrorKind::PermissionDenied)
        ))
        .is_err()
    );
    for (field, value) in [
        ("pid", json!(true)),
        ("start_ticks", json!("017")),
        ("boot_id", json!("invalid")),
        ("executable", json!("/other/image")),
        ("argv", json!(["/other/image"])),
        ("terminal", json!("RUNNING")),
        ("kind", json!("other")),
    ] {
        let mut changed = processes.clone();
        changed["processes"][0][field] = value;
        assert!(
            validate_stopped_history(run, &manifest, &changed, &guards, hash, boot, |_| Ok(None))
                .is_err()
        );
    }
    let mut changed = processes.clone();
    changed["processes"].as_array_mut().unwrap().pop();
    assert!(
        validate_stopped_history(run, &manifest, &changed, &guards, hash, boot, |_| Ok(None))
            .is_err()
    );
    let mut changed = processes.clone();
    changed["processes"]
        .as_array_mut()
        .unwrap()
        .push(processes["processes"][0].clone());
    assert!(
        validate_stopped_history(run, &manifest, &changed, &guards, hash, boot, |_| Ok(None))
            .is_err()
    );
    let mut changed = guards.clone();
    changed.get_mut("v000").unwrap()["engine_may_have_signed"] = json!(true);
    assert!(
        validate_stopped_history(run, &manifest, &processes, &changed, hash, boot, |_| Ok(
            None
        ))
        .is_err()
    );
    let mut changed = guards.clone();
    changed.get_mut("v000").unwrap()["state"]["height"] = json!(2);
    assert!(
        validate_stopped_history(run, &manifest, &processes, &changed, hash, boot, |_| Ok(
            None
        ))
        .is_err()
    );
    let mut changed = processes.clone();
    changed["processes"] = json!(vec![
        processes["processes"][0].clone();
        MAX_PROCESS_HISTORY + 1
    ]);
    assert!(
        validate_stopped_history(run, &manifest, &changed, &guards, hash, boot, |_| Ok(None))
            .is_err()
    );
    let mut empty = processes.clone();
    empty["processes"] = json!([]);
    assert!(
        validate_stopped_history(run, &manifest, &empty, &guards, hash, boot, |_| Ok(None))
            .is_err()
    );
    for guard in guards.values_mut() {
        guard["event"] = json!("fresh_native_identity");
    }
    assert!(
        validate_stopped_history(run, &manifest, &empty, &guards, hash, boot, |_| Ok(None)).is_ok()
    );
}

#[test]
fn stopped_history_checks_exact_latest_state_and_all_visibility_failures() {
    let (run, boot, hash, manifest, processes, guards) = stopped_history_fixture();
    let validate = |p: &Value, g: &BTreeMap<String, Value>| {
        validate_stopped_history(&run, &manifest, p, g, hash, &boot, |_| Ok(None))
    };
    assert_eq!(processes["processes"].as_array().unwrap().len(), 18);
    let mut p = processes.clone();
    for row in p["processes"].as_array_mut().unwrap() {
        row["terminal"] = json!("NOT_RUNNING_EXIT_UNOBSERVED");
    }
    assert!(validate(&p, &guards).is_ok());
    for field in [
        "pid",
        "start_ticks",
        "boot_id",
        "executable",
        "argv",
        "operator",
        "terminal",
    ] {
        let mut p = processes.clone();
        p["processes"][0].as_object_mut().unwrap().remove(field);
        assert!(
            validate(&p, &guards).is_err(),
            "required generation identity"
        );
    }
    let mut p = processes.clone();
    p["processes"][0]["argv"][2] = json!("/synthetic/other/node.json");
    assert_eq!(
        validate(&p, &guards).err(),
        Some("NSR_CACHE_PROCESS_ARGUMENTS")
    );
    let mut p = processes.clone();
    p["processes"][0]["executable"] = p["processes"][1]["executable"].clone();
    assert_eq!(validate(&p, &guards).err(), Some("NSR_CACHE_PROCESS_IMAGE"));
    let mut p = processes.clone();
    let mut later = p["processes"][1].clone();
    later["pid"] = json!(500);
    later["start_ticks"] = json!("18");
    later["native_signing_state_after_stop"]["height"] = json!(2);
    p["processes"].as_array_mut().unwrap().push(later.clone());
    assert_eq!(
        validate(&p, &guards).err(),
        Some("NSR_CACHE_STOPPED_GUARD_STATE")
    );
    let mut g = guards.clone();
    g.get_mut("v000").unwrap()["state"] = later["native_signing_state_after_stop"].clone();
    assert!(validate(&p, &g).is_ok());
    let mut g = guards.clone();
    g.get_mut("v000").unwrap()["event"] = json!("fresh_native_identity");
    assert_eq!(
        validate(&processes, &g).err(),
        Some("NSR_CACHE_STOPPED_GUARD_STATE")
    );
    for kind in [
        std::io::ErrorKind::PermissionDenied,
        std::io::ErrorKind::InvalidData,
        std::io::ErrorKind::UnexpectedEof,
    ] {
        assert_eq!(
            validate_stopped_history(&run, &manifest, &processes, &guards, hash, &boot, |_| Err(
                std::io::Error::from(kind)
            ))
            .err(),
            Some("NSR_CACHE_PROCESS_OBSERVATION")
        );
    }
}

#[test]
fn stopped_completion_preserves_entire_history_guards_and_boot() {
    let (_, boot, _, _, processes, _) = stopped_history_fixture();
    let initial = serde_json::to_vec(&processes).unwrap();
    let fingerprints = BTreeMap::from([(PathBuf::from("synthetic/guard.json"), [1; 32])]);
    assert!(
        validate_stopped_completion(
            &initial,
            &initial,
            &fingerprints,
            &fingerprints,
            &boot,
            &boot
        )
        .is_ok()
    );
    let deleted = serde_json::to_vec(&json!({"processes":[]})).unwrap();
    assert_eq!(
        validate_stopped_completion(
            &initial,
            &deleted,
            &fingerprints,
            &fingerprints,
            &boot,
            &boot
        )
        .err(),
        Some("NSR_CACHE_PROCESS_HISTORY_CHANGED")
    );
    let mut reformatted = initial.clone();
    reformatted.push(b'\n');
    assert_eq!(
        validate_stopped_completion(
            &initial,
            &reformatted,
            &fingerprints,
            &fingerprints,
            &boot,
            &boot
        )
        .err(),
        Some("NSR_CACHE_PROCESS_HISTORY_CHANGED")
    );
    let changed = BTreeMap::from([(PathBuf::from("synthetic/guard.json"), [2; 32])]);
    assert_eq!(
        validate_stopped_completion(&initial, &initial, &fingerprints, &changed, &boot, &boot)
            .err(),
        Some("NSR_CACHE_STOPPED_GUARD_CHANGED")
    );
    assert_eq!(
        validate_stopped_completion(
            &initial,
            &initial,
            &fingerprints,
            &BTreeMap::new(),
            &boot,
            &boot
        )
        .err(),
        Some("NSR_CACHE_STOPPED_GUARD_CHANGED")
    );
    assert_eq!(
        validate_stopped_completion(
            &initial,
            &initial,
            &fingerprints,
            &fingerprints,
            &boot,
            "22222222-2222-2222-2222-222222222222"
        )
        .err(),
        Some("NSR_CACHE_BOOT_CHANGED")
    );
}

#[test]
fn stopped_executable_stream_refuses_oversize_eof_growth_and_read_errors() {
    use std::io::Cursor;
    struct Unreadable;
    impl Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("oversize must fail before reading");
        }
    }
    assert_eq!(
        stopped_stream_sha(&mut Unreadable, 1024 * 1024 * 1024 + 1).err(),
        Some("NSR_CACHE_STOPPED_IMAGE_LENGTH")
    );
    assert_eq!(
        stopped_stream_sha(&mut Unreadable, 0).err(),
        Some("NSR_CACHE_STOPPED_IMAGE_LENGTH")
    );
    // Exact maximum is admitted by the bound and then fails short EOF, with no GiB allocation.
    assert_eq!(
        stopped_stream_sha(&mut Cursor::new([]), 1024 * 1024 * 1024).err(),
        Some("NSR_CACHE_STOPPED_IMAGE_SHORTENED")
    );
    for length in [1, 65535, 65536, 65537, 131073] {
        let data = vec![42u8; length];
        assert_eq!(
            stopped_stream_sha(&mut Cursor::new(&data), length as u64).unwrap(),
            sha(&data)
        );
        assert_eq!(
            stopped_stream_sha(&mut Cursor::new(&data), length as u64 + 1).err(),
            Some("NSR_CACHE_STOPPED_IMAGE_SHORTENED")
        );
        if length > 1 {
            assert_eq!(
                stopped_stream_sha(&mut Cursor::new(&data), length as u64 - 1).err(),
                Some("NSR_CACHE_STOPPED_IMAGE_GREW")
            );
        }
    }
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
    }
    assert_eq!(
        stopped_stream_sha(&mut Failing, 1).err(),
        Some("NSR_CACHE_STOPPED_IMAGE_READ")
    );
}

#[test]
fn stopped_executable_files_pin_bytes_and_refuse_invalid_metadata() {
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "cec-stopped-image-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("disposable image fixture directory");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for name in ["link", "oversized", "empty", "image"] {
                let _ = fs::remove_file(self.0.join(name));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let image = root.join("image");
    fs::write(&image, b"disposable executable bytes").unwrap();
    fs::set_permissions(&image, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(
        stopped_image_sha(&image),
        sha(b"disposable executable bytes")
    );
    assert_ne!(
        stopped_image_sha(&image),
        [0; 32],
        "a wrong manifest pin must differ"
    );
    let empty = root.join("empty");
    File::create(&empty).unwrap();
    assert!(std::panic::catch_unwind(|| stopped_image_sha(&empty)).is_err());
    let oversized = root.join("oversized");
    File::create(&oversized)
        .unwrap()
        .set_len(1024 * 1024 * 1024 + 1)
        .unwrap();
    // A sparse metadata-only file is rejected before streaming any GiB.
    assert!(std::panic::catch_unwind(|| stopped_image_sha(&oversized)).is_err());
    let link = root.join("link");
    symlink(&image, &link).unwrap();
    assert!(std::panic::catch_unwind(|| stopped_image_sha(&link)).is_err());
    assert!(std::panic::catch_unwind(|| stopped_image_sha(&root)).is_err());
}

// Hash original private database bytes only into local memory. Never print
// hashes, file names, contents, keys or wallet state. No DB API is opened.
fn original_state(run: &Path, databases: &[PathBuf]) -> BTreeMap<PathBuf, (u64, Id)> {
    let mut pending = databases.to_vec();
    let mut fingerprints = BTreeMap::new();
    let mut total = 0u64;
    let mut visited = 0usize;
    let owner = fs::metadata("/proc/self").expect("NSR_CACHE_OWNER").uid();
    while let Some(path) = pending.pop() {
        visited = visited.checked_add(1).expect("NSR_CACHE_STATE_OVERFLOW");
        need(visited <= MAX_STATE_FILES, "NSR_CACHE_STATE_FILE_BOUND");
        inside(run, &path);
        let metadata = fs::symlink_metadata(&path).expect("NSR_CACHE_STATE_METADATA");
        need(
            metadata.uid() == owner && !metadata.file_type().is_symlink(),
            "NSR_CACHE_STATE_OWNER",
        );
        if metadata.is_dir() {
            pending.extend(
                fs::read_dir(&path)
                    .expect("NSR_CACHE_STATE_DIRECTORY")
                    .map(|entry| entry.expect("NSR_CACHE_STATE_ENTRY").path()),
            );
            need(
                pending.len() + fingerprints.len() <= MAX_STATE_FILES,
                "NSR_CACHE_STATE_FILE_BOUND",
            );
            continue;
        }
        need(metadata.is_file(), "NSR_CACHE_STATE_REGULAR");
        total = total
            .checked_add(metadata.len())
            .expect("NSR_CACHE_STATE_OVERFLOW");
        need(
            total <= MAX_STATE_BYTES && fingerprints.len() < MAX_STATE_FILES,
            "NSR_CACHE_STATE_BYTE_BOUND",
        );
        let mut file = File::open(&path).expect("NSR_CACHE_STATE_OPEN");
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut read = 0u64;
        loop {
            let bytes = file.read(&mut buffer).expect("NSR_CACHE_STATE_READ");
            if bytes == 0 {
                break;
            }
            read = read
                .checked_add(bytes as u64)
                .expect("NSR_CACHE_STATE_OVERFLOW");
            need(read <= metadata.len(), "NSR_CACHE_STATE_CHANGED");
            digest.update(&buffer[..bytes]);
        }
        need(read == metadata.len(), "NSR_CACHE_STATE_CHANGED");
        fingerprints.insert(
            path.strip_prefix(run)
                .expect("NSR_CACHE_STATE_PATH")
                .to_path_buf(),
            (read, digest.finalize().into()),
        );
    }
    need(
        !fingerprints.is_empty() && total > 0,
        "NSR_CACHE_ORIGINAL_STATE_REQUIRED",
    );
    fingerprints
}
fn equal_prepared(a: &PreparedCheckpoint, b: &PreparedCheckpoint) {
    need(
        a.context() == b.context()
            && a.height() == b.height()
            && a.previous_hash() == b.previous_hash()
            && a.input_hash() == b.input_hash()
            && a.state_hash() == b.state_hash()
            && a.root() == b.root()
            && a.tree_size() == b.tree_size()
            && a.history() == b.history()
            && a.burned() == b.burned()
            && a.spent_count() == b.spent_count()
            && a.entries() == b.entries()
            && a.commitments() == b.commitments()
            && a.delta().spends() == b.delta().spends()
            && a.delta().applied() == b.delta().applied(),
        "NSR_CACHE_PREPARED_EQUIVALENCE",
    );
}
fn equal_activated(parent: &Ledger, a: &PreparedCheckpoint, b: &PreparedCheckpoint) {
    let mut left = parent.clone();
    let mut right = parent.clone();
    left.activate(a).expect("NSR_CACHE_LEFT_ACTIVATION");
    right.activate(b).expect("NSR_CACHE_RIGHT_ACTIVATION");
    need(
        left.height() == right.height()
            && left.state_hash() == right.state_hash()
            && left.root() == right.root()
            && left.tree_size() == right.tree_size()
            && left.history() == right.history()
            && left.issued() == right.issued()
            && left.burned() == right.burned()
            && left.spends() == right.spends()
            && left.applied() == right.applied()
            && left.accepted_roots() == right.accepted_roots()
            && left.commitments() == right.commitments()
            && left.committed_payments().len()
                == parent.committed_payments().len() + a.payments().len()
            && right.committed_payments().len()
                == parent.committed_payments().len() + b.payments().len(),
        "NSR_CACHE_ACTIVATED_EQUIVALENCE",
    );
}

struct SignedParent {
    parent: VerifiedReplay,
    complete: VerifiedReplay,
    entries: BTreeMap<(u64, usize), Vec<u8>>,
    measured_ids: BTreeSet<Id>,
    warmup_id: Id,
}
fn binding(run: &Path, corpus: &Value, role: &str, maximum: u64) -> Value {
    let record = &corpus["bindings"][role];
    let path = run.join(text(record, "file"));
    inside(run, &path);
    let bytes = bounded(&path, maximum);
    need(
        sha(&bytes) == id(text(record, "sha256")),
        "NSR_CACHE_SOURCE_PIN",
    );
    serde_json::from_slice(&bytes).expect("NSR_CACHE_SOURCE_ENCODING")
}
fn uint(value: &Value, field: &str, maximum: u64) -> u64 {
    value[field]
        .as_u64()
        .filter(|n| *n > 0 && *n <= maximum)
        .expect("NSR_CACHE_SOURCE_BOUND")
}
fn signed_parent(
    run: &Path,
    corpus: &Value,
    manifest: &Value,
    genesis: &ApplicationGenesis,
    helper: &Path,
    genesis_file: &Path,
) -> SignedParent {
    need(
        corpus["source_role"] == "nsr-proof-prepared-full-pipeline"
            && corpus["population"] == "PP"
            && id(text(corpus, "config_hash_hex")) == genesis.ledger().context().config
            && id(text(corpus, "profile_id_hex")) == genesis.ledger().context().profile,
        "NSR_CACHE_PP_CONTEXT_ROLE",
    );
    let run_plan = binding(run, corpus, "run_plan", JSON_BYTES);
    let concurrent = binding(run, corpus, "concurrent_plan", JSON_BYTES);
    let reference = binding(run, corpus, "reference_plan", JSON_BYTES);
    let ready = binding(run, corpus, "preoffer_ready", JSON_BYTES);
    let result = binding(run, corpus, "result", JSON_BYTES);
    let replay = binding(run, corpus, "replay", JSON_BYTES);
    let auxiliary = binding(run, corpus, "auxiliary_build", JSON_BYTES);
    let trace = binding(run, corpus, "driver_trace", 1024 * 1024 * 1024);
    let setup = binding(run, corpus, "setup_trace", 1024 * 1024 * 1024);
    need(
        run_plan["schema"] == "cec-nsr-run-plan-v1"
            && run_plan["population"] == "PP"
            && run_plan["count"] == 1000
            && run_plan["mode"] == "cec"
            && concurrent["schema"] == "cec-concurrent-load-plan-v5"
            && concurrent["kind"] == "consensus_only"
            && concurrent["measured_actions"] == 1000
            && reference["run_id"] == manifest["run_id"]
            && reference["run_manifest_sha256"] == corpus["manifest_sha256"]
            && ready["schema"] == "cec-nsr-preoffer-ready-v1"
            && ready["run_id"] == manifest["run_id"]
            && ready["phase"] == "SETUP_COMPLETE"
            && ready["reference_plan_sha256"] == corpus["bindings"]["reference_plan"]["sha256"]
            && trace["schema"] == "cec-concurrent-load-trace-v5"
            && trace["kind"] == "consensus_only"
            && trace["state"] == "PASS"
            && trace["run_id"] == manifest["run_id"]
            && trace["run_manifest_sha256"] == corpus["manifest_sha256"]
            && trace["plan_sha256"] == corpus["bindings"]["concurrent_plan"]["sha256"]
            && setup["run_id"] == manifest["run_id"]
            && setup["run_manifest_sha256"] == corpus["manifest_sha256"]
            && result["schema"] == "cec-nsr-native-result-v1"
            && result["logical_id"] == run_plan["logical_id"]
            && result["status"] == "PASS"
            && result["population"] == "PP"
            && result["planned"] == 1000
            && result["completed_unique"] == 1000
            && result["verified_replay"] == "PASS",
        "NSR_CACHE_PP_PIPELINE_SOURCE",
    );
    let reference_path = run.join(text(&corpus["bindings"]["reference_plan"], "file"));
    need(
        concurrent["reference_plan_file"] == reference_path.to_string_lossy().as_ref(),
        "NSR_CACHE_REFERENCE_PLAN_LINK",
    );
    let image = run.join("evidence/nsr/nsr_concurrent");
    inside(run, &image);
    need(
        auxiliary["schema"] == "cec-artifact-build-v1",
        "NSR_CACHE_AUXILIARY_BUILD_SCHEMA",
    );
    let image_sha = id(text(&auxiliary["roles"]["nsr_concurrent"], "sha256"));
    need(
        stopped_image_sha(&image) == image_sha
            && trace["provenance"]["executing_binary_sha256"] == hex::encode(image_sha),
        "NSR_CACHE_PP_EXECUTABLE_ROLE",
    );
    let prep_rows = setup["setup_commands"]
        .as_array()
        .expect("NSR_CACHE_PP_PREPARATION")
        .iter()
        .filter(|row| row["kind"] == "genuine_pregeneration")
        .collect::<Vec<_>>();
    let prep = prep_rows
        .iter()
        .map(|row| uint(row, "action", 1000))
        .collect::<BTreeSet<_>>();
    need(
        prep_rows.len() == 1000 && prep == (1..=1000).collect::<BTreeSet<_>>(),
        "NSR_CACHE_PP_GENUINE_PREPARATION_POPULATION",
    );
    let actions = trace["actions"].as_array().expect("NSR_CACHE_PP_ACTIONS");
    need(actions.len() == 1000, "NSR_CACHE_PP_ACTION_POPULATION");
    let mut measured_ids = BTreeSet::new();
    let mut indices = BTreeSet::new();
    for action in actions {
        need(
            indices.insert(uint(action, "index", 1000))
                && measured_ids.insert(id(text(action, "tx_id_hex"))),
            "NSR_CACHE_PP_DISTINCT_ACTIONS",
        );
    }
    let setup_actions = setup["actions"]
        .as_array()
        .expect("NSR_CACHE_SETUP_ACTIONS");
    let warmup = setup_actions.first().expect("NSR_CACHE_SETUP_WARMUP");
    need(
        setup_actions.len() == 1001 && warmup["sample"] == "warmup" && warmup["outcome"] == "PASS",
        "NSR_CACHE_PP_GENUINE_WARMUP",
    );
    let warmup_id = id(text(warmup, "tx_id_hex"));
    need(
        !measured_ids.contains(&warmup_id),
        "NSR_CACHE_PP_WARMUP_SEPARATE",
    );
    for field in ["root_hex", "history_hex"] {
        need(
            corpus["parent"][field].is_null() || corpus["parent"][field].is_string(),
            "NSR_CACHE_PARENT_OPTIONAL_IDENTITY",
        );
    }
    let parent_height = uint(&corpus["parent"], "height", 4096);
    let final_height = uint(corpus, "final_height", 4096);
    need(
        final_height > parent_height
            && result["verified_height"] == final_height
            && replay["height"] == final_height
            && replay["status"] == "PASS"
            && replay["verified"]["status"] == "VERIFIED_SIGNED_FULL_REPLAY",
        "NSR_CACHE_SIGNED_FINAL_HEIGHT",
    );
    let initial = &trace["bounds"]["initial_shared_history"];
    need(
        initial["height"] == parent_height
            && initial["state_hash_hex"] == corpus["parent"]["state_hash_hex"]
            && initial["native_tip_hex"] == corpus["parent"]["native_tip_hex"],
        "NSR_CACHE_PP_PREOFFER_PARENT",
    );
    let history = run.join(text(corpus, "history_directory"));
    inside(run, &history);
    let parent = VerifiedReplay::replay(genesis, helper, genesis_file, &history, parent_height)
        .expect("NSR_CACHE_SIGNED_PARENT_REPLAY");
    need(
        parent.ledger().state_hash() == id(text(&corpus["parent"], "state_hash_hex"))
            && corpus["parent"]["root_hex"]
                .as_str()
                .is_none_or(|root| parent.ledger().root() == id(root))
            && corpus["parent"]["history_hex"]
                .as_str()
                .is_none_or(|history| parent.ledger().history() == id(history))
            && parent.native_tip() == id(text(&corpus["parent"], "native_tip_hex")),
        "NSR_CACHE_SIGNED_PARENT_IDENTITY",
    );
    let complete = VerifiedReplay::replay(genesis, helper, genesis_file, &history, final_height)
        .expect("NSR_CACHE_SIGNED_COMPLETE_REPLAY");
    need(
        complete
            .blocks()
            .iter()
            .any(|block| block.height == parent_height && block.block_hash == parent.native_tip())
            && complete.ledger().state_hash() == id(text(&replay["verified"], "state_hash_hex"))
            && complete.native_tip() == id(text(&replay["verified"], "native_tip_hex")),
        "NSR_CACHE_SIGNED_HISTORY_PREFIX",
    );
    // Native verification is repeated to retain exact signed transaction bytes,
    // rather than implementing a second permissive RPC/base64 decoder here.
    let height = final_height.to_string();
    let genesis_sha = hex::encode(genesis.engine_sha256());
    let mut native = NativeProcess::spawn(
        helper,
        &[
            OsStr::new("--genesis"),
            genesis_file.as_os_str(),
            OsStr::new("--genesis-sha256"),
            OsStr::new(&genesis_sha),
            OsStr::new("--blocks"),
            history.as_os_str(),
            OsStr::new("--height"),
            OsStr::new(&height),
        ],
    )
    .expect("NSR_CACHE_SIGNED_BYTES_HELPER");
    let start: Value = native.line().expect("NSR_CACHE_SIGNED_BYTES_START");
    need(
        start["schema"] == "cec-native-observer-start-v0"
            && start["chain_id"] == genesis.ledger().chain_id()
            && start["genesis_sha256"] == genesis_sha
            && start["end_height"] == final_height,
        "NSR_CACHE_SIGNED_BYTES_IDENTITY",
    );
    let mut entries = BTreeMap::new();
    let mut bytes = 0usize;
    for evidence in complete.blocks() {
        let block: Value = native.line().expect("NSR_CACHE_SIGNED_BYTES_BLOCK");
        need(
            block["schema"] == "cec-native-observer-block-v0"
                && block["height"] == evidence.height
                && id(text(&block, "block_hash_hex")) == evidence.block_hash
                && id(text(&block, "block_file_sha256")) == evidence.block_file_sha256
                && id(text(&block, "commit_file_sha256")) == evidence.commit_file_sha256,
            "NSR_CACHE_SIGNED_BYTES_BINDING",
        );
        let transactions = block["entries_hex"]
            .as_array()
            .expect("NSR_CACHE_SIGNED_BYTES_ENTRIES");
        need(
            transactions.len()
                <= genesis
                    .ledger()
                    .descriptor()
                    .limits()
                    .max_checkpoint_transactions,
            "NSR_CACHE_SIGNED_BYTES_COUNT",
        );
        for (index, transaction) in transactions.iter().enumerate() {
            let entry = crate::genesis::decode_hex(
                transaction
                    .as_str()
                    .expect("NSR_CACHE_SIGNED_ENTRY_ENCODING"),
                genesis.ledger().descriptor().limits().max_checkpoint_bytes,
            )
            .expect("NSR_CACHE_SIGNED_ENTRY_BOUND");
            bytes = bytes
                .checked_add(entry.len())
                .expect("NSR_CACHE_SIGNED_BYTES_OVERFLOW");
            need(
                bytes <= 64 * 1024 * 1024 && entries.len() < 4096,
                "NSR_CACHE_SIGNED_HISTORY_BYTES",
            );
            entries.insert((evidence.height, index), entry);
        }
    }
    let finish: Value = native.line().expect("NSR_CACHE_SIGNED_BYTES_COMPLETE");
    need(
        finish["schema"] == "cec-native-observer-complete-v0"
            && finish["verified_height"] == final_height,
        "NSR_CACHE_SIGNED_BYTES_COMPLETE",
    );
    native.finish().expect("NSR_CACHE_SIGNED_BYTES_EXIT");
    SignedParent {
        parent,
        complete,
        entries,
        measured_ids,
        warmup_id,
    }
}
fn signed_row(context: &SignedParent, corpus: &Value, row: &Value, tx: Id, entry: &[u8]) {
    let height = uint(row, "block_height", 4096);
    let index = row["block_index"]
        .as_u64()
        .filter(|n| *n < 1024)
        .expect("NSR_CACHE_SIGNED_ENTRY_INDEX") as usize;
    let evidence = context
        .complete
        .blocks()
        .iter()
        .find(|block| block.height == height)
        .expect("NSR_CACHE_SIGNED_ENTRY_HEIGHT");
    need(
        context
            .entries
            .get(&(height, index))
            .is_some_and(|native| native == entry)
            && evidence.block_file_sha256 == id(text(row, "block_file_sha256"))
            && evidence.commit_file_sha256 == id(text(row, "commit_file_sha256")),
        "NSR_CACHE_SIGNED_ENTRY_EXACT_BYTES",
    );
    if row["sample"] == "measured" {
        need(
            height
                > corpus["parent"]["height"]
                    .as_u64()
                    .expect("NSR_CACHE_PARENT_HEIGHT")
                && context.measured_ids.contains(&tx),
            "NSR_CACHE_PP_MEASURED_INCLUSION",
        );
    } else {
        need(
            tx == context.warmup_id && height <= context.parent.ledger().height(),
            "NSR_CACHE_PP_WARMUP_INCLUSION",
        );
    }
}

#[test]
#[ignore = "requires an exact stopped original N9 run and genuine 1000-payment corpus"]
fn genuine_hundred_reuse_and_thousand_cold_equivalence() {
    let run = PathBuf::from(std::env::var_os("CEC_NSR_CACHE_RUN").expect("NSR_CACHE_RUN_REQUIRED"));
    let corpus_path =
        PathBuf::from(std::env::var_os("CEC_NSR_CACHE_CORPUS").expect("NSR_CACHE_CORPUS_REQUIRED"));
    let expected_manifest =
        id(&std::env::var("CEC_NSR_CACHE_MANIFEST_SHA256")
            .expect("NSR_CACHE_MANIFEST_HASH_REQUIRED"));
    let expected_corpus =
        id(&std::env::var("CEC_NSR_CACHE_CORPUS_SHA256").expect("NSR_CACHE_CORPUS_HASH_REQUIRED"));
    need(
        run.is_absolute() && run.canonicalize().expect("NSR_CACHE_RUN_CANONICAL") == run,
        "NSR_CACHE_RUN_CANONICAL",
    );
    let owner = fs::metadata("/proc/self").expect("NSR_CACHE_OWNER").uid();
    let metadata = fs::symlink_metadata(&run).expect("NSR_CACHE_RUN_METADATA");
    need(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == owner
            && metadata.mode() & 0o077 == 0,
        "NSR_CACHE_PRIVATE_RUN",
    );
    inside(&run, &corpus_path);
    inside(&run, &run.join("operation.lock"));
    let _lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(run.join("operation.lock"))
        .expect("NSR_CACHE_LOCK_OPEN");
    _lock.try_lock().expect("NSR_CACHE_RUN_BUSY");
    let raw_manifest = bounded(&run.join("manifest.json"), JSON_BYTES);
    need(
        sha(&raw_manifest) == expected_manifest,
        "NSR_CACHE_MANIFEST_PIN",
    );
    let manifest: Value =
        serde_json::from_slice(&raw_manifest).expect("NSR_CACHE_MANIFEST_ENCODING");
    let raw_processes = bounded(&run.join("processes.json"), PROCESS_HISTORY_BYTES);
    let processes: Value =
        serde_json::from_slice(&raw_processes).expect("NSR_CACHE_PROCESS_ENCODING");
    let (guards, guard_fingerprints) = stopped_source_guards(&run, &manifest);
    let current_boot = String::from_utf8(bounded(Path::new("/proc/sys/kernel/random/boot_id"), 64))
        .expect("NSR_CACHE_BOOT_ENCODING");
    need(
        validate_stopped_history(
            &run,
            &manifest,
            &processes,
            &guards,
            expected_manifest,
            current_boot.trim_end(),
            observed_process,
        )
        .is_ok(),
        "NSR_CACHE_STOPPED_ORIGINAL_RUN",
    );
    need(
        manifest["canonical_path"] == run.to_string_lossy().as_ref()
            && manifest["mode"] == "cec"
            && manifest["resources"]["checkpoint_interval_ms"] == 15000
            && processes["run_id"] == manifest["run_id"]
            && processes["manifest_sha256"] == hex::encode(expected_manifest),
        "NSR_CACHE_STOPPED_ORIGINAL_RUN",
    );
    let raw_corpus = bounded(&corpus_path, JSON_BYTES);
    need(sha(&raw_corpus) == expected_corpus, "NSR_CACHE_CORPUS_PIN");
    let corpus: Value = serde_json::from_slice(&raw_corpus).expect("NSR_CACHE_CORPUS_ENCODING");
    need(
        (corpus["schema"] == "cec-p1-receipt-corpus-v1"
            || corpus["schema"] == "cec-nsr-signed-receipt-corpus-v1")
            && corpus["status"] == "PASS"
            && corpus["run_id"] == manifest["run_id"]
            && corpus["manifest_sha256"] == hex::encode(expected_manifest)
            && corpus["validators"] == 9
            && corpus["quorum"] == 7
            && corpus["measured_count"] == 1000
            && (corpus["schema"] == "cec-nsr-signed-receipt-corpus-v1"
                || (7..=9).contains(&corpus["signer_count"].as_u64().expect("NSR_CACHE_SIGNERS"))),
        "NSR_CACHE_CORPUS_BINDING",
    );
    if corpus["schema"] == "cec-nsr-signed-receipt-corpus-v1" {
        need(
            corpus["bindings"]["process_history"]["file"] == "processes.json"
                && sha(&raw_processes)
                    == id(text(&corpus["bindings"]["process_history"], "sha256")),
            "NSR_CACHE_ORIGINAL_PROCESS_HISTORY_PIN",
        );
    }
    let validators = manifest["validators"]
        .as_array()
        .expect("NSR_CACHE_VALIDATORS");
    need(validators.len() == 9, "NSR_CACHE_N9_REQUIRED");
    let databases = validators
        .iter()
        .map(|validator| {
            let config: Value = serde_json::from_slice(&bounded(
                &pinned(&run, &manifest, text(validator, "node_config")),
                JSON_BYTES,
            ))
            .expect("NSR_CACHE_NODE_CONFIG");
            let database = PathBuf::from(text(&config, "database"));
            inside(&run, &database);
            database
        })
        .collect::<Vec<_>>();
    need(
        databases.iter().collect::<BTreeSet<_>>().len() == 9,
        "NSR_CACHE_DISTINCT_ORIGINAL_STORES",
    );
    let before = original_state(&run, &databases);
    let genesis_path = pinned(&run, &manifest, "engine-genesis.json");
    let helper = run.join(text(&manifest["binaries"]["helper"], "file"));
    inside(&run, &helper);
    need(
        stopped_image_sha(&helper) == id(text(&manifest["binaries"]["helper"], "sha256")),
        "NSR_CACHE_NATIVE_HELPER_PIN",
    );
    for artifact in [
        "crypto-profile.json",
        "crypto-lock.json",
        "verification-key.bin",
        "Cargo.lock",
    ] {
        pinned(&run, &manifest, &format!("profile/{artifact}"));
    }
    let profile = ProfileFiles::load(&run.join("profile")).expect("NSR_CACHE_VERIFIED_PROFILE");
    let genesis = ApplicationGenesis::load(
        &helper,
        &genesis_path,
        id(text(&corpus, "genesis_sha256")),
        id(text(&manifest, "config_hash_hex")),
        profile.artifacts(),
    )
    .expect("NSR_CACHE_AUTHENTIC_GENESIS");
    need(
        genesis.ledger().height() == 0
            && genesis.ledger().descriptor().roster().len() == 9
            && genesis.ledger().descriptor().roster().quorum() == 7,
        "NSR_CACHE_ORIGINAL_GENESIS",
    );
    let signed = (corpus["schema"] == "cec-nsr-signed-receipt-corpus-v1")
        .then(|| signed_parent(&run, &corpus, &manifest, &genesis, &helper, &genesis_path));
    let ledger = signed
        .as_ref()
        .map_or(genesis.ledger(), |context| context.parent.ledger());
    let height = ledger
        .height()
        .checked_add(1)
        .expect("NSR_CACHE_NEXT_HEIGHT");
    let rows = corpus["entries"].as_array().expect("NSR_CACHE_CORPUS_ROWS");
    need(rows.len() == 1001, "NSR_CACHE_COMPLETE_CORPUS_REQUIRED");
    let root = corpus_path.parent().expect("NSR_CACHE_CORPUS_PARENT");
    let mut ids = BTreeSet::new();
    let mut measured = Vec::new();
    let mut warmup = Vec::new();
    let receipt_bound = ledger
        .descriptor()
        .limits()
        .max_transaction_bytes
        .checked_add(
            cec_core::certificate::Certificate::max_size(ledger.descriptor().roster())
                .expect("NSR_CACHE_CERTIFICATE_BOUND")
                .checked_mul(2)
                .expect("NSR_CACHE_ENTRY_OVERFLOW"),
        )
        .and_then(|bytes| bytes.checked_add(16))
        .expect("NSR_CACHE_ENTRY_OVERFLOW");
    let mut corpus_bytes = 0usize;
    for row in rows {
        let path = root.join(text(row, "file"));
        inside(root, &path);
        let entry = bounded(&path, receipt_bound as u64);
        corpus_bytes = corpus_bytes
            .checked_add(entry.len())
            .expect("NSR_CACHE_CORPUS_OVERFLOW");
        need(corpus_bytes <= 64 * 1024 * 1024, "NSR_CACHE_CORPUS_BYTES");
        need(
            sha(&entry) == id(text(row, "sha256")) && row["native_bytes"] == entry.len(),
            "NSR_CACHE_RECEIPT_PIN",
        );
        let tx = ledger
            .entry_id(&entry)
            .expect("NSR_CACHE_AUTHENTIC_ENTRY_SHAPE");
        need(
            tx == id(text(row, "tx_id_hex")) && ids.insert(tx),
            "NSR_CACHE_DISTINCT_RECEIPTS",
        );
        if let Some(context) = &signed {
            signed_row(context, &corpus, row, tx, &entry);
        }
        match text(row, "sample") {
            "measured" => measured.push((tx, entry)),
            "warmup" => warmup.push(entry),
            _ => panic!("NSR_CACHE_UNKNOWN_SAMPLE"),
        }
    }
    need(
        measured.len() == 1000 && warmup.len() == 1,
        "NSR_CACHE_EXACT_POPULATIONS",
    );
    measured.sort_by_key(|(tx, _)| *tx);
    let entries = measured
        .into_iter()
        .map(|(_, entry)| entry)
        .collect::<Vec<_>>();
    let crypto = genesis.crypto();
    let warmup = if let Some(context) = &signed {
        need(
            ids.len() == context.measured_ids.len() + 1
                && context.measured_ids.iter().all(|tx| ids.contains(tx)),
            "NSR_CACHE_EXACT_PP_RECEIPT_POPULATION",
        );
        ledger
            .committed_payments()
            .iter()
            .find(|payment| payment.payment().tx_id() == &context.warmup_id)
            .expect("NSR_CACHE_PARENT_WARMUP_PAYMENT")
            .payment()
            .clone()
    } else {
        ledger
            .validate_entry(&crypto, &warmup[0])
            .expect("NSR_CACHE_GENUINE_WARMUP")
    };
    let hundred = ledger
        .prepare(&crypto, height, &entries[..100])
        .expect("NSR_CACHE_GENUINE_HUNDRED");
    let metrics_enabled = crate::callback_metrics::snapshot()["enabled"] == true;
    let retention = || crate::callback_metrics::snapshot()["candidate_cache"].clone();
    let metric = |value: &Value, name: &str| value[name].as_u64().expect("NSR_CACHE_METRIC_UINT");
    let baseline = retention();
    let check_retention = |cache: &CandidateCache| {
        if metrics_enabled {
            let current = retention();
            need(
                metric(&current, "retained_count")
                    == metric(&baseline, "retained_count") + cache.entries.len() as u64
                    && metric(&current, "charged_bytes")
                        == metric(&baseline, "charged_bytes") + cache.bytes as u64,
                "NSR_CACHE_REAL_RETENTION_GAUGES",
            );
        }
    };
    let mut cache = CandidateCache::default();
    cache.insert(ledger, hundred.clone());
    check_retention(&cache);
    need(
        cache.entries.len() == 1 && cache.bytes <= MAX_BYTES,
        "NSR_CACHE_HUNDRED_RETAINED",
    );
    let reused = cache
        .get(ledger, height, &entries[..100])
        .expect("NSR_CACHE_HUNDRED_ACTUAL_HIT");
    cache.insert(ledger, hundred.clone());
    check_retention(&cache);
    if metrics_enabled {
        need(
            metric(&retention(), "hits") == metric(&baseline, "hits") + 1,
            "NSR_CACHE_ACTUAL_HIT_METRIC",
        );
    }
    need(
        cache.entries.len() == 1 && cache.bytes <= MAX_BYTES,
        "NSR_CACHE_DUPLICATE_NOT_CHARGED",
    );
    let cold = NativeCrypto::checked_with_profile(profile.artifacts(), &reference_profile_id())
        .expect("NSR_CACHE_COLD_PROFILE");
    let hundred_cold = ledger
        .prepare(&cold, height, &entries[..100])
        .expect("NSR_CACHE_COLD_HUNDRED");
    equal_prepared(&reused, &hundred_cold);
    equal_activated(ledger, &reused, &hundred_cold);
    need(
        cold.verification_stats().proof_checks >= 100,
        "NSR_CACHE_REAL_HUNDRED_PROOFS",
    );
    for group in 1..=4 {
        let candidate = ledger
            .prepare(&crypto, height, &entries[group * 100..(group + 1) * 100])
            .expect("NSR_CACHE_GENUINE_PRESSURE_CANDIDATE");
        cache.insert(ledger, candidate);
        check_retention(&cache);
        need(
            cache.entries.len() <= MAX_CANDIDATES && cache.bytes <= MAX_BYTES,
            "NSR_CACHE_PRESSURE_BOUNDED",
        );
    }
    need(
        cache.get(ledger, height, &entries[..100]).is_none(),
        "NSR_CACHE_PRESSURE_EVICTION",
    );
    if metrics_enabled {
        let current = retention();
        need(
            metric(&current, "capacity_evictions") > metric(&baseline, "capacity_evictions")
                && metric(&current, "misses") == metric(&baseline, "misses") + 1
                && metric(&current, "charged_bytes_peak") >= metric(&current, "charged_bytes"),
            "NSR_CACHE_ACTUAL_PRESSURE_METRICS",
        );
    }
    let thousand = ledger
        .prepare(&crypto, height, &entries)
        .expect("NSR_CACHE_GENUINE_THOUSAND");
    let mut input_nullifiers = BTreeSet::new();
    for payment in thousand.payments().iter().chain(std::iter::once(&warmup)) {
        for nullifier in payment.nullifiers() {
            need(
                input_nullifiers.insert(*nullifier),
                "NSR_CACHE_DISTINCT_INPUTS",
            );
        }
    }
    let mut large = CandidateCache::default();
    large.insert(ledger, thousand.clone());
    check_retention(&cache);
    need(
        large.entries.is_empty()
            && large.bytes == 0
            && large.get(ledger, height, &entries).is_none(),
        "NSR_CACHE_THOUSAND_RETENTION_REFUSED",
    );
    if metrics_enabled {
        need(
            metric(&retention(), "overcharge_refusals")
                == metric(&baseline, "overcharge_refusals") + 1,
            "NSR_CACHE_ACTUAL_COLD_REFUSAL_METRIC",
        );
    }
    let cold = NativeCrypto::checked_with_profile(profile.artifacts(), &reference_profile_id())
        .expect("NSR_CACHE_COLD_PROFILE");
    let thousand_cold = ledger
        .prepare(&cold, height, &entries)
        .expect("NSR_CACHE_COMPLETE_COLD_THOUSAND");
    need(
        thousand.payments().len() == 1000
            && thousand_cold.payments().len() == 1000
            && cold.verification_stats().proof_checks >= 1000,
        "NSR_CACHE_COMPLETE_GENUINE_THOUSAND_PROOFS",
    );
    equal_prepared(&thousand, &thousand_cold);
    equal_activated(ledger, &thousand, &thousand_cold);
    let mut advanced = ledger.clone();
    advanced
        .activate(&hundred)
        .expect("NSR_CACHE_PARENT_ACTIVATION");
    let obsolete = cache.entries.len() as u64;
    let before_parent = retention();
    need(
        cache
            .get(
                &advanced,
                height.checked_add(1).expect("NSR_CACHE_FOLLOWING_HEIGHT"),
                &entries[100..200],
            )
            .is_none()
            && cache.entries.is_empty()
            && cache.bytes == 0,
        "NSR_CACHE_STALE_PARENT_REMOVED",
    );
    check_retention(&cache);
    if metrics_enabled {
        need(
            metric(&retention(), "obsolete_parent_removals")
                == metric(&before_parent, "obsolete_parent_removals") + obsolete,
            "NSR_CACHE_ACTUAL_PARENT_REMOVAL_METRIC",
        );
    }
    // Exercise observed clear and lifetime release with an authentic candidate;
    // these preparations remain process-local and never alter original state.
    cache.insert(ledger, hundred.clone());
    let before_clear = retention();
    cache.clear();
    check_retention(&cache);
    if metrics_enabled {
        need(
            metric(&retention(), "clear_removals") == metric(&before_clear, "clear_removals") + 1,
            "NSR_CACHE_ACTUAL_CLEAR_METRIC",
        );
    }
    need(
        cache.entries.is_empty() && cache.bytes == 0,
        "NSR_CACHE_RESTART_EMPTY",
    );
    cache.insert(ledger, hundred.clone());
    let before_drop = retention();
    drop(cache);
    drop(large);
    if metrics_enabled {
        let current = retention();
        need(
            metric(&current, "retained_count") == metric(&baseline, "retained_count")
                && metric(&current, "charged_bytes") == metric(&baseline, "charged_bytes")
                && metric(&current, "live_caches") == metric(&baseline, "live_caches")
                && metric(&current, "drop_removals") == metric(&before_drop, "drop_removals") + 1,
            "NSR_CACHE_ACTUAL_DROP_RELEASE_METRIC",
        );
    }
    let final_processes = bounded(&run.join("processes.json"), PROCESS_HISTORY_BYTES);
    let final_guards = guard_fingerprints
        .keys()
        .map(|path| (path.clone(), sha(&bounded(path, 16 * 1024))))
        .collect::<BTreeMap<_, _>>();
    let final_boot = String::from_utf8(bounded(Path::new("/proc/sys/kernel/random/boot_id"), 64))
        .expect("NSR_CACHE_FINAL_BOOT_ENCODING");
    need(
        validate_stopped_completion(
            &raw_processes,
            &final_processes,
            &guard_fingerprints,
            &final_guards,
            &current_boot,
            &final_boot,
        )
        .is_ok(),
        "NSR_CACHE_STOPPED_COMPLETION_CHANGED",
    );
    need(
        validate_stopped_history(
            &run,
            &manifest,
            &processes,
            &guards,
            expected_manifest,
            final_boot.trim_end(),
            observed_process,
        )
        .is_ok(),
        "NSR_CACHE_STOPPED_SOURCE_BECAME_LIVE",
    );
    let after = original_state(&run, &databases);
    need(
        before == after,
        "NSR_CACHE_ORIGINAL_SIGNING_STATE_UNCHANGED",
    );
    println!(
        "{}",
        json!({"schema":"cec-nsr-genuine-candidate-cache-qualification-v1","status":"PASS","scope":"read-only component cache and deterministic in-memory activation; source workload classification remains explicit",
            "source_population":if signed.is_some() {"PP"} else {"CHECKPOINT_ONLY"},
            "source_role":if signed.is_some() {"nsr-proof-prepared-full-pipeline"} else {"preformed-checkpoint-only-corpus"},
            "parent_height":ledger.height(),
            "parent_signed_history_verified":signed.is_some(),"measured_receipts":1000,"excluded_warmup_receipts":1,"actual_cache_hit_payments":100,"complete_cold_payments":1000,"cold_proof_checks":cold.verification_stats().proof_checks,"candidate_limit":MAX_CANDIDATES,"candidate_byte_limit":MAX_BYTES,"pressure_eviction":true,"exact_cached_cold_equivalence":true,"candidate_retention_metrics_exercised":metrics_enabled,"original_validator_database_bytes_unchanged":true,"native_pipeline_acceptance":false})
    );
}

// This appended fixture preserves every byte of the historical cache test above.
// It exercises actual PrepareProposal/ProcessProposal, not a selector reimplementation.
// The public snapshot seam cannot invoke durable callbacks or mint/sign payments.
fn with_genuine_prepare_fixture<T>(
    action: impl FnOnce(&std::sync::Arc<ApplicationGenesis>, &Ledger, &ProfileFiles, &[Vec<u8>]) -> T,
) -> T {
    let run = PathBuf::from(std::env::var_os("CEC_NSR_CACHE_RUN").expect("NSR_CACHE_RUN_REQUIRED"));
    let corpus_path =
        PathBuf::from(std::env::var_os("CEC_NSR_CACHE_CORPUS").expect("NSR_CACHE_CORPUS_REQUIRED"));
    let expected_manifest =
        id(&std::env::var("CEC_NSR_CACHE_MANIFEST_SHA256")
            .expect("NSR_CACHE_MANIFEST_HASH_REQUIRED"));
    let expected_corpus =
        id(&std::env::var("CEC_NSR_CACHE_CORPUS_SHA256").expect("NSR_CACHE_CORPUS_HASH_REQUIRED"));
    need(
        run.is_absolute() && run.canonicalize().expect("NSR_CACHE_RUN_CANONICAL") == run,
        "NSR_CACHE_RUN_CANONICAL",
    );
    let owner = fs::metadata("/proc/self").expect("NSR_CACHE_OWNER").uid();
    let metadata = fs::symlink_metadata(&run).expect("NSR_CACHE_RUN_METADATA");
    need(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == owner
            && metadata.mode() & 0o077 == 0,
        "NSR_CACHE_PRIVATE_RUN",
    );
    inside(&run, &corpus_path);
    inside(&run, &run.join("operation.lock"));
    let _lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(run.join("operation.lock"))
        .expect("NSR_CACHE_LOCK_OPEN");
    _lock.try_lock().expect("NSR_CACHE_RUN_BUSY");
    let raw_manifest = bounded(&run.join("manifest.json"), JSON_BYTES);
    need(
        sha(&raw_manifest) == expected_manifest,
        "NSR_CACHE_MANIFEST_PIN",
    );
    let manifest: Value =
        serde_json::from_slice(&raw_manifest).expect("NSR_CACHE_MANIFEST_ENCODING");
    let raw_processes = bounded(&run.join("processes.json"), PROCESS_HISTORY_BYTES);
    let processes: Value =
        serde_json::from_slice(&raw_processes).expect("NSR_CACHE_PROCESS_ENCODING");
    let (guards, guard_fingerprints) = stopped_source_guards(&run, &manifest);
    let current_boot = String::from_utf8(bounded(Path::new("/proc/sys/kernel/random/boot_id"), 64))
        .expect("NSR_CACHE_BOOT_ENCODING");
    need(
        validate_stopped_history(
            &run,
            &manifest,
            &processes,
            &guards,
            expected_manifest,
            current_boot.trim_end(),
            observed_process,
        )
        .is_ok(),
        "NSR_CACHE_STOPPED_ORIGINAL_RUN",
    );
    need(
        manifest["canonical_path"] == run.to_string_lossy().as_ref()
            && manifest["mode"] == "cec"
            && manifest["resources"]["checkpoint_interval_ms"] == 15000
            && processes["run_id"] == manifest["run_id"]
            && processes["manifest_sha256"] == hex::encode(expected_manifest),
        "NSR_CACHE_STOPPED_ORIGINAL_RUN",
    );
    let raw_corpus = bounded(&corpus_path, JSON_BYTES);
    need(sha(&raw_corpus) == expected_corpus, "NSR_CACHE_CORPUS_PIN");
    let corpus: Value = serde_json::from_slice(&raw_corpus).expect("NSR_CACHE_CORPUS_ENCODING");
    need(
        (corpus["schema"] == "cec-p1-receipt-corpus-v1"
            || corpus["schema"] == "cec-nsr-signed-receipt-corpus-v1")
            && corpus["status"] == "PASS"
            && corpus["run_id"] == manifest["run_id"]
            && corpus["manifest_sha256"] == hex::encode(expected_manifest)
            && corpus["validators"] == 9
            && corpus["quorum"] == 7
            && corpus["measured_count"] == 1000
            && (corpus["schema"] == "cec-nsr-signed-receipt-corpus-v1"
                || (7..=9).contains(&corpus["signer_count"].as_u64().expect("NSR_CACHE_SIGNERS"))),
        "NSR_CACHE_CORPUS_BINDING",
    );
    if corpus["schema"] == "cec-nsr-signed-receipt-corpus-v1" {
        need(
            corpus["bindings"]["process_history"]["file"] == "processes.json"
                && sha(&raw_processes)
                    == id(text(&corpus["bindings"]["process_history"], "sha256")),
            "NSR_CACHE_ORIGINAL_PROCESS_HISTORY_PIN",
        );
    }
    let validators = manifest["validators"]
        .as_array()
        .expect("NSR_CACHE_VALIDATORS");
    need(validators.len() == 9, "NSR_CACHE_N9_REQUIRED");
    let databases = validators
        .iter()
        .map(|validator| {
            let config: Value = serde_json::from_slice(&bounded(
                &pinned(&run, &manifest, text(validator, "node_config")),
                JSON_BYTES,
            ))
            .expect("NSR_CACHE_NODE_CONFIG");
            let database = PathBuf::from(text(&config, "database"));
            inside(&run, &database);
            database
        })
        .collect::<Vec<_>>();
    need(
        databases.iter().collect::<BTreeSet<_>>().len() == 9,
        "NSR_CACHE_DISTINCT_ORIGINAL_STORES",
    );
    let before = original_state(&run, &databases);
    // Retain the exact existing byte-fingerprint guard only; no DB API or identity is opened.
    let genesis_path = pinned(&run, &manifest, "engine-genesis.json");
    let helper = run.join(text(&manifest["binaries"]["helper"], "file"));
    inside(&run, &helper);
    need(
        stopped_image_sha(&helper) == id(text(&manifest["binaries"]["helper"], "sha256")),
        "NSR_CACHE_NATIVE_HELPER_PIN",
    );
    for artifact in [
        "crypto-profile.json",
        "crypto-lock.json",
        "verification-key.bin",
        "Cargo.lock",
    ] {
        pinned(&run, &manifest, &format!("profile/{artifact}"));
    }
    let profile = ProfileFiles::load(&run.join("profile")).expect("NSR_CACHE_VERIFIED_PROFILE");
    let genesis = ApplicationGenesis::load(
        &helper,
        &genesis_path,
        id(text(&corpus, "genesis_sha256")),
        id(text(&manifest, "config_hash_hex")),
        profile.artifacts(),
    )
    .expect("NSR_CACHE_AUTHENTIC_GENESIS");
    need(
        genesis.ledger().height() == 0
            && genesis.ledger().descriptor().roster().len() == 9
            && genesis.ledger().descriptor().roster().quorum() == 7,
        "NSR_CACHE_ORIGINAL_GENESIS",
    );
    let signed = (corpus["schema"] == "cec-nsr-signed-receipt-corpus-v1")
        .then(|| signed_parent(&run, &corpus, &manifest, &genesis, &helper, &genesis_path));
    let ledger = signed
        .as_ref()
        .map_or(genesis.ledger(), |context| context.parent.ledger());
    let height = ledger
        .height()
        .checked_add(1)
        .expect("NSR_CACHE_NEXT_HEIGHT");
    let rows = corpus["entries"].as_array().expect("NSR_CACHE_CORPUS_ROWS");
    need(rows.len() == 1001, "NSR_CACHE_COMPLETE_CORPUS_REQUIRED");
    let root = corpus_path.parent().expect("NSR_CACHE_CORPUS_PARENT");
    let mut ids = BTreeSet::new();
    let mut measured = Vec::new();
    let mut warmup = Vec::new();
    let receipt_bound = ledger
        .descriptor()
        .limits()
        .max_transaction_bytes
        .checked_add(
            cec_core::certificate::Certificate::max_size(ledger.descriptor().roster())
                .expect("NSR_CACHE_CERTIFICATE_BOUND")
                .checked_mul(2)
                .expect("NSR_CACHE_ENTRY_OVERFLOW"),
        )
        .and_then(|bytes| bytes.checked_add(16))
        .expect("NSR_CACHE_ENTRY_OVERFLOW");
    let mut corpus_bytes = 0usize;
    for row in rows {
        let path = root.join(text(row, "file"));
        inside(root, &path);
        let entry = bounded(&path, receipt_bound as u64);
        corpus_bytes = corpus_bytes
            .checked_add(entry.len())
            .expect("NSR_CACHE_CORPUS_OVERFLOW");
        need(corpus_bytes <= 64 * 1024 * 1024, "NSR_CACHE_CORPUS_BYTES");
        need(
            sha(&entry) == id(text(row, "sha256")) && row["native_bytes"] == entry.len(),
            "NSR_CACHE_RECEIPT_PIN",
        );
        let tx = ledger
            .entry_id(&entry)
            .expect("NSR_CACHE_AUTHENTIC_ENTRY_SHAPE");
        need(
            tx == id(text(row, "tx_id_hex")) && ids.insert(tx),
            "NSR_CACHE_DISTINCT_RECEIPTS",
        );
        if let Some(context) = &signed {
            signed_row(context, &corpus, row, tx, &entry);
        }
        match text(row, "sample") {
            "measured" => measured.push((tx, entry)),
            "warmup" => warmup.push(entry),
            _ => panic!("NSR_CACHE_UNKNOWN_SAMPLE"),
        }
    }
    need(
        measured.len() == 1000 && warmup.len() == 1,
        "NSR_CACHE_EXACT_POPULATIONS",
    );
    measured.sort_by_key(|(tx, _)| *tx);
    let entries = measured
        .into_iter()
        .map(|(_, entry)| entry)
        .collect::<Vec<_>>();

    need(signed.is_some(), "NSR_PREPARE_SIGNED_PP_CONTEXT_REQUIRED");
    need(
        ledger.descriptor().limits().max_checkpoint_bytes == 16 * 1024 * 1024
            && ledger.descriptor().limits().max_checkpoint_transactions == 1024
            && genesis.native_block_bytes() == 32 * 1024 * 1024,
        "NSR_PREPARE_EXACT_NATIVE_PROFILE",
    );
    let parent = ledger.clone();
    let genesis = std::sync::Arc::new(genesis);
    let output = action(&genesis, &parent, &profile, &entries);
    let final_processes = bounded(&run.join("processes.json"), PROCESS_HISTORY_BYTES);
    let final_guards = guard_fingerprints
        .keys()
        .map(|path| (path.clone(), sha(&bounded(path, 16 * 1024))))
        .collect::<BTreeMap<_, _>>();
    let final_boot = String::from_utf8(bounded(Path::new("/proc/sys/kernel/random/boot_id"), 64))
        .expect("NSR_CACHE_FINAL_BOOT_ENCODING");
    need(
        validate_stopped_completion(
            &raw_processes,
            &final_processes,
            &guard_fingerprints,
            &final_guards,
            &current_boot,
            &final_boot,
        )
        .is_ok(),
        "NSR_CACHE_STOPPED_COMPLETION_CHANGED",
    );
    need(
        validate_stopped_history(
            &run,
            &manifest,
            &processes,
            &guards,
            expected_manifest,
            final_boot.trim_end(),
            observed_process,
        )
        .is_ok(),
        "NSR_CACHE_STOPPED_SOURCE_BECAME_LIVE",
    );

    need(
        before == original_state(&run, &databases),
        "NSR_PREPARE_ORIGINAL_PRIVATE_STATE_UNCHANGED",
    );
    need(
        sha(&bounded(&run.join("manifest.json"), JSON_BYTES)) == expected_manifest
            && sha(&bounded(&corpus_path, JSON_BYTES)) == expected_corpus,
        "NSR_PREPARE_ORIGINAL_PUBLIC_BINDINGS_UNCHANGED",
    );
    output
}

fn prepare_public_application(
    genesis: &std::sync::Arc<ApplicationGenesis>,
    ledger: &Ledger,
    profile: &ProfileFiles,
) -> (
    crate::application::CecApplication,
    std::sync::Arc<NativeCrypto>,
) {
    let mut crypto =
        NativeCrypto::checked_with_profile(profile.artifacts(), &reference_profile_id())
            .expect("NSR_PREPARE_CHECKED_PROFILE");
    crypto
        .configure_verification(8, 64)
        .expect("NSR_PREPARE_EIGHT_PROOF_WORKERS");
    let crypto = std::sync::Arc::new(crypto);
    let app = crate::application::CecApplication::from_public_snapshot_for_test(
        genesis.clone(),
        ledger.clone(),
        crypto.clone(),
        (ledger.context(), ledger.genesis_hash()),
    )
    .expect("NSR_PREPARE_PUBLIC_SNAPSHOT_APPLICATION");
    (app, crypto)
}

fn prepare_data_bytes(entries: &[Vec<u8>]) -> usize {
    use prost::Message;
    tendermint_proto::v0_38::types::Data {
        txs: entries.to_vec(),
    }
    .encoded_len()
}

#[test]
#[ignore = "exact stopped genuine NSR12 corpus; public Prepare/Process component only"]
fn genuine_prepare_proposal_finite_native_and_exact_data_boundaries() {
    use tendermint_abci::Application;
    use tendermint_proto::v0_38::abci::{
        RequestPrepareProposal, RequestProcessProposal, response_process_proposal::ProposalStatus,
    };
    let summary = with_genuine_prepare_fixture(|genesis, parent, profile, entries| {
        need(
            entries.len() == 1000,
            "NSR_PREPARE_EXACT_GENUINE_POPULATION",
        );
        let height = i64::try_from(parent.height().checked_add(1).expect("NSR_PREPARE_HEIGHT"))
            .expect("NSR_PREPARE_HEIGHT_BOUND");
        // Production native callback observation from the retained N9/32MiB run.
        // This is the received allowance, not the smaller conservative genesis
        // allowance or the enclosing block size, and never i64::MAX.
        let actual_native_allowance = 33_523_479_i64;
        let exact = prepare_data_bytes(entries);
        let raw = entries
            .iter()
            .try_fold(0usize, |sum, entry| sum.checked_add(entry.len()))
            .expect("NSR_PREPARE_RAW_SIZE");
        need(
            exact > raw
                && exact <= actual_native_allowance as usize
                && raw <= 16 * 1024 * 1024
                && entries.len() < 1024,
            "NSR_PREPARE_NEAREST_VALID_DATA_BOUNDARY",
        );
        let (app, app_crypto) = prepare_public_application(genesis, parent, profile);
        let mut wrong_context = parent.context();
        wrong_context.network[0] ^= 1;
        need(
            matches!(
                crate::application::CecApplication::from_public_snapshot_for_test(
                    genesis.clone(),
                    parent.clone(),
                    app_crypto.clone(),
                    (wrong_context, parent.genesis_hash())
                ),
                Err(cec_store::StoreError::Configuration)
            ),
            "NSR_PREPARE_PUBLIC_CONSTRUCTOR_CONTEXT_REFUSAL",
        );
        let mut wrong_genesis = parent.genesis_hash();
        wrong_genesis[0] ^= 1;
        need(
            matches!(
                crate::application::CecApplication::from_public_snapshot_for_test(
                    genesis.clone(),
                    parent.clone(),
                    app_crypto.clone(),
                    (parent.context(), wrong_genesis)
                ),
                Err(cec_store::StoreError::Configuration)
            ),
            "NSR_PREPARE_PUBLIC_CONSTRUCTOR_GENESIS_REFUSAL",
        );
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            app.finalize_block(tendermint_proto::v0_38::abci::RequestFinalizeBlock {
                height,
                hash: vec![0; 32].into(),
                ..Default::default()
            });
        }));
        need(
            refused.err().is_some_and(|payload| {
                payload.downcast_ref::<&str>().is_some_and(|text| {
                    *text == "CEC_TEST_PUBLIC_SNAPSHOT_DURABLE_CALLBACK_REFUSED"
                }) || payload
                    .downcast_ref::<String>()
                    .is_some_and(|text| text == "CEC_TEST_PUBLIC_SNAPSHOT_DURABLE_CALLBACK_REFUSED")
            }),
            "NSR_PREPARE_PUBLIC_SNAPSHOT_DURABLE_REFUSAL",
        );
        let prepare = |offered: &[Vec<u8>], limit: i64| {
            app.prepare_proposal(RequestPrepareProposal {
                height,
                max_tx_bytes: limit,
                txs: offered.iter().cloned().map(Into::into).collect(),
                ..Default::default()
            })
            .txs
            .into_iter()
            .map(|entry| entry.to_vec())
            .collect::<Vec<_>>()
        };
        let process_and_cold = |selected: &[Vec<u8>], offered_limit: i64| {
            need(
                prepare_data_bytes(selected) <= offered_limit as usize
                    && selected.len() <= parent.descriptor().limits().max_checkpoint_transactions
                    && selected.iter().map(Vec::len).sum::<usize>()
                        <= parent.descriptor().limits().max_checkpoint_bytes,
                "NSR_PREPARE_SELECTED_FINITE_BOUNDS",
            );
            need(
                app.process_proposal(RequestProcessProposal {
                    height,
                    txs: selected.iter().cloned().map(Into::into).collect(),
                    ..Default::default()
                })
                .status
                    == ProposalStatus::Accept as i32,
                "NSR_PREPARE_REAL_PROCESS_ACCEPTS",
            );
            let mut cold =
                NativeCrypto::checked_with_profile(profile.artifacts(), &reference_profile_id())
                    .expect("NSR_PREPARE_INDEPENDENT_COLD_PROFILE");
            cold.configure_verification(8, 64)
                .expect("NSR_PREPARE_COLD_EIGHT_WORKERS");
            let expected = parent
                .prepare(&cold, height as u64, selected)
                .expect("NSR_PREPARE_SELECTED_COLD_MONETARY_VALIDITY");
            need(
                expected.entries() == selected
                    && expected.payments().len() == selected.len()
                    && cold.verification_stats().proof_checks >= selected.len() as u64,
                "NSR_PREPARE_EXACT_SELECTED_COLD_PROOFS",
            );
            let prepared = parent
                .prepare(&app_crypto, height as u64, selected)
                .expect("NSR_PREPARE_SELECTED_APP_CRYPTO");
            equal_prepared(&prepared, &expected);
            equal_activated(parent, &prepared, &expected);
            let mut activated = parent.clone();
            activated
                .activate(&expected)
                .expect("NSR_PREPARE_COLD_ACTIVATION");
            need(
                activated.issued() == parent.issued()
                    && activated.burned()
                        == parent
                            .burned()
                            .checked_add(
                                (parent.descriptor().fee() as u128)
                                    .checked_mul(selected.len() as u128)
                                    .expect("NSR_PREPARE_FEE_SUM"),
                            )
                            .expect("NSR_PREPARE_BURN_OVERFLOW"),
                "NSR_PREPARE_GENUINE_FEE_CONSERVATION",
            );
        };
        let all = prepare(entries, actual_native_allowance);
        need(all == entries, "NSR_PREPARE_ACTUAL_ALLOWANCE_ALL_THOUSAND");
        process_and_cold(&all, actual_native_allowance);
        let exact_selected = prepare(
            entries,
            i64::try_from(exact).expect("NSR_PREPARE_EXACT_I64"),
        );
        need(
            exact_selected == entries && prepare_data_bytes(&exact_selected) == exact,
            "NSR_PREPARE_EXACT_DATA_ALL_THOUSAND",
        );
        let below = prepare(
            entries,
            i64::try_from(exact - 1).expect("NSR_PREPARE_BELOW_I64"),
        );
        need(
            below == entries[..999] && prepare_data_bytes(&below) <= exact - 1,
            "NSR_PREPARE_ONE_BELOW_VALID_SORTED_PREFIX",
        );
        process_and_cold(&below, (exact - 1) as i64);
        let first_size = prepare_data_bytes(&entries[..1]);
        let empty = prepare(&[], actual_native_allowance);
        need(empty.is_empty(), "NSR_PREPARE_EMPTY_OFFERED");
        process_and_cold(&empty, actual_native_allowance);
        let zero = prepare(&entries[..1], 0);
        need(zero.is_empty(), "NSR_PREPARE_ZERO_ALLOWANCE");
        process_and_cold(&zero, 0);
        let below_first = prepare(&entries[..1], (first_size - 1) as i64);
        need(below_first.is_empty(), "NSR_PREPARE_BELOW_FIRST_ENTRY");
        process_and_cold(&below_first, (first_size - 1) as i64);
        let first = prepare(&entries[..1], first_size as i64);
        need(first == entries[..1], "NSR_PREPARE_EXACT_FIRST_ENTRY");
        process_and_cold(&first, first_size as i64);
        // Finite over-profile request cannot enlarge application profile caps.
        let larger = prepare(entries, 2 * genesis.native_block_bytes() as i64);
        need(
            larger == entries,
            "NSR_PREPARE_LARGER_FINITE_REQUEST_STILL_PROFILE_BOUNDED",
        );
        // The offered list cap is4*1024, distinct from selected count1024.
        // Authentic duplicates fill that offered prefix; later genuine entries
        // are deliberately outside it. No synthetic proof/payment is admitted.
        let mut offered = vec![entries[0].clone(); 4 * 1024];
        offered.extend_from_slice(&entries[1..]);
        let capped = prepare(&offered, actual_native_allowance);
        need(
            capped == entries[..1],
            "NSR_PREPARE_OFFERED_PREFIX_CAP_IS_FINITE",
        );
        process_and_cold(&capped, actual_native_allowance);
        need(
            parent.height() + 1 == height as u64,
            "NSR_PREPARE_PUBLIC_PARENT_NOT_MUTATED",
        );
        json!({"schema":"cec-nsr-genuine-prepare-boundary-v1","status":"PASS",
            "scope":"actual offline PrepareProposal/ProcessProposal over authenticated public snapshot; cold Ledger equivalence",
            "genuine_entries":1000,"configured_count_limit":1024,"checkpoint_payload_limit":16777216,
            "native_block_profile_bytes":33554432,"actual_prepare_allowance":actual_native_allowance,
            "exercised_raw_payload_bytes":raw,"exact_encoded_data_bytes":exact,"one_below_selected":below.len(),
            "offered_prefix_limit":4096,"original_database_api_access":false,"original_private_key_access":false,
            "original_database_fingerprint_guard_unchanged":true,
            "original_process_and_public_guard_history_unchanged":true,"durable_finalize_exercised":false,
            "full_1024_genuine_or_16MiB_block_claim":false,"native_pipeline_acceptance":false})
    });
    println!("{summary}");
}

// Run this exact ignored selector separately under the root's existing owned
// supervisor. Its required terminal result is exit78, not a libtest PASS. No
// recursive child launcher or new supervision framework is added here.
#[test]
#[ignore = "isolated genuine callback refusal; expected process exit78"]
fn genuine_prepare_proposal_negative_allowance_refuses() {
    use tendermint_abci::Application;
    use tendermint_proto::v0_38::abci::RequestPrepareProposal;
    with_genuine_prepare_fixture::<()>(|genesis, parent, profile, _entries| {
        let (app, _crypto) = prepare_public_application(genesis, parent, profile);
        app.prepare_proposal(RequestPrepareProposal {
            height: i64::try_from(parent.height() + 1).expect("NSR_PREPARE_NEGATIVE_HEIGHT"),
            max_tx_bytes: -1,
            ..Default::default()
        });
        panic!("NSR_PREPARE_NEGATIVE_ALLOWANCE_UNEXPECTEDLY_RETURNED");
    });
}
