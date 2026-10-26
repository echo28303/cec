//! One offline positive payment from fresh initialized Alice to Recipient.
//! Candidate example: root must review/build/pin before use. No API submission.
//! Runtime keys remain in the fresh run; only Wallet's normal durable APIs sign.
use cec_abci::observer::VerifiedReplay;
use cec_wallet::{PaymentRequest, Wallet};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, &'static str>;
const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec";
const RUN: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/runs/ironwood-n4-api-ordinary-02";
const MAX_JSON: u64 = 8 * 1024 * 1024;
const MAX_HISTORY: u64 = 256 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    run_directory: PathBuf,
    run_id: String,
    manifest_sha256: String,
    sentinel_sha256: String,
    helper_sha256: String,
    runtime_binaries_sha256: BTreeMap<String, String>,
    public_report: PathBuf,
    public_report_sha256: String,
    history_height: u64,
    history_files_sha256: BTreeMap<String, String>,
    sender_wallet: String,
    recipient_wallet: String,
    amount_atomic: u64,
    output_directory: PathBuf,
}

// Reject duplicate object keys recursively before deserializing any map.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unique JSON")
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
    let Unique(v) = serde_json::from_slice(raw).map_err(|_| "STRICT_JSON")?;
    serde_json::from_value(v).map_err(|_| "CLOSED_JSON_SCHEMA")
}
fn need(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn hex_text(v: &str, len: usize) -> bool {
    v.len() == len
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn owner() -> Result<u32> {
    Ok(fs::metadata("/proc/self").map_err(|_| "OWNER")?.uid())
}
fn directory(path: &Path, private: bool) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| "DIRECTORY")?;
    need(
        path.is_absolute()
            && path.canonicalize().map_err(|_| "CANONICAL_DIRECTORY")? == path
            && m.is_dir()
            && m.uid() == owner()?
            && m.mode() & 0o022 == 0
            && (!private || m.mode() & 0o077 == 0),
        "OWNED_CANONICAL_DIRECTORY",
    )
}
fn same(a: &Metadata, b: &Metadata) -> bool {
    (
        a.dev(),
        a.ino(),
        a.uid(),
        a.mode(),
        a.nlink(),
        a.len(),
        a.mtime(),
        a.mtime_nsec(),
        a.ctime(),
        a.ctime_nsec(),
    ) == (
        b.dev(),
        b.ino(),
        b.uid(),
        b.mode(),
        b.nlink(),
        b.len(),
        b.mtime(),
        b.mtime_nsec(),
        b.ctime(),
        b.ctime_nsec(),
    )
}
struct Held {
    files: Vec<(PathBuf, Metadata)>,
}
impl Held {
    fn read(
        &mut self,
        path: &Path,
        maximum: u64,
        private: bool,
        pin: Option<&str>,
    ) -> Result<Vec<u8>> {
        let before = fs::symlink_metadata(path).map_err(|_| "INPUT_METADATA")?;
        need(
            path.is_absolute()
                && path.canonicalize().map_err(|_| "INPUT_CANONICAL")? == path
                && before.is_file()
                && before.uid() == owner()?
                && before.nlink() == 1
                && before.mode() & 0o022 == 0
                && (!private || before.mode() & 0o077 == 0)
                && before.len() <= maximum,
            "INPUT_BOUNDARY",
        )?;
        let mut f = File::open(path).map_err(|_| "INPUT_OPEN")?;
        need(
            same(&before, &f.metadata().map_err(|_| "INPUT_METADATA")?),
            "INPUT_OPEN_CHANGED",
        )?;
        let mut raw = Vec::new();
        f.by_ref()
            .take(maximum + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "INPUT_READ")?;
        need(
            raw.len() as u64 == before.len()
                && same(&before, &f.metadata().map_err(|_| "INPUT_METADATA")?)
                && same(
                    &before,
                    &fs::symlink_metadata(path).map_err(|_| "INPUT_METADATA")?,
                ),
            "INPUT_CHANGED",
        )?;
        if let Some(pin) = pin {
            need(hex_text(pin, 64) && sha(&raw) == pin, "INPUT_HASH")?;
        }
        self.files.push((path.to_owned(), before));
        Ok(raw)
    }
    fn json(&mut self, path: &Path, private: bool, pin: Option<&str>) -> Result<Value> {
        parsed(&self.read(path, MAX_JSON, private, pin)?)
    }
    fn recheck(&self) -> Result<()> {
        for (p, m) in &self.files {
            need(
                same(m, &fs::symlink_metadata(p).map_err(|_| "INPUT_METADATA")?),
                "HELD_INPUT_CHANGED",
            )?;
        }
        Ok(())
    }
}
fn relative(root: &Path, name: &str) -> Result<PathBuf> {
    need(
        !name.is_empty()
            && !name.starts_with('/')
            && name.len() <= 512
            && name
                .split('/')
                .all(|x| !x.is_empty() && x != "." && x != ".."),
        "RELATIVE_PATH",
    )?;
    Ok(root.join(name))
}
fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().ok_or("STRING_FIELD")
}
fn create(path: &Path, raw: &[u8]) -> Result<()> {
    cec_lab::write_new(path, raw).map_err(|_| "CREATE_ONLY_OUTPUT")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).map_err(|_| "OUTPUT_MODE")?;
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| "OUTPUT_SYNC")?;
    let mut h = Held { files: vec![] };
    need(
        h.read(path, MAX_JSON, true, Some(&sha(raw)))? == raw,
        "OUTPUT_READBACK",
    )
}
fn zero_swap() -> Result<()> {
    let group = fs::read_to_string("/proc/self/cgroup").map_err(|_| "CGROUP")?;
    let path = group.trim().strip_prefix("0::/").ok_or("CGROUP")?;
    need(
        !path.contains('\n') && !path.split('/').any(|p| p == ".."),
        "CGROUP",
    )?;
    for name in ["memory.swap.max", "memory.swap.current", "memory.swap.peak"] {
        need(
            fs::read_to_string(Path::new("/sys/fs/cgroup").join(path).join(name))
                .map_err(|_| "CGROUP")?
                .trim()
                == "0",
            "ZERO_SWAP",
        )?;
    }
    Ok(())
}
fn run(plan_path: &Path, pin: &str) -> Result<Value> {
    zero_swap()?;
    let mut h = Held { files: vec![] };
    let plan: Plan = parsed(&h.read(plan_path, 1024 * 1024, true, Some(pin))?)?;
    let root = Path::new(ROOT);
    let run = &plan.run_directory;
    need(
        plan.schema == "cec-api-payment-prepare-plan-v1"
            && run == Path::new(RUN)
            && hex_text(&plan.run_id, 32)
            && plan.sender_wallet == "alice"
            && plan.recipient_wallet == "recipient"
            && (1..=512).contains(&plan.history_height)
            && (1..=98).contains(&plan.amount_atomic)
            && plan.output_directory == run.join("evidence/api-bootstrap")
            && plan_path.starts_with(run)
            && plan_path != plan.output_directory,
        "PLAN_SCOPE",
    )?;
    directory(root, false)?;
    directory(run, true)?;
    directory(&run.join("evidence"), true)?;
    let image = std::env::current_exe().map_err(|_| "SELF_IMAGE")?;
    need(
        image.starts_with(root.join(".local")),
        "SELF_IMAGE_BOUNDARY",
    )?;
    h.read(&image, 1024 * 1024 * 1024, true, Some(&plan.helper_sha256))?;
    // Same nonblocking flock primitive used by Wallet's encrypted store and lab.
    let lockpath = run.join("operation.lock");
    h.read(&lockpath, 0, true, None)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lockpath)
        .map_err(|_| "RUN_LOCK")?;
    lock.try_lock().map_err(|_| "RUN_BUSY")?;
    let manifest = h.json(
        &run.join("manifest.json"),
        true,
        Some(&plan.manifest_sha256),
    )?;
    let sentinel = h.json(
        &run.join("RUN-SENTINEL.json"),
        true,
        Some(&plan.sentinel_sha256),
    )?;
    need(
        manifest["schema"] == "cec-lab-manifest-v0"
            && sentinel["schema"] == "cec-lab-run-v0"
            && manifest["run_id"] == plan.run_id
            && sentinel["run_id"] == plan.run_id
            && manifest["canonical_path"] == RUN
            && sentinel["canonical_path"] == RUN
            && manifest["sentinel_sha256"] == plan.sentinel_sha256
            && manifest["mode"] == "cec"
            && manifest["validators"]
                .as_array()
                .is_some_and(|a| a.len() == 4),
        "RUN_IDENTITY",
    )?;
    need(
        h.read(&run.join("manifest.sha256"), 128, true, None)?
            == format!("{}\n", plan.manifest_sha256).as_bytes(),
        "MANIFEST_SIDECAR",
    )?;
    let binaries = manifest["binaries"].as_object().ok_or("BINARY_MAP")?;
    need(
        binaries.len() == plan.runtime_binaries_sha256.len() && binaries.len() == 8,
        "BINARY_MAP",
    )?;
    for (name, item) in binaries {
        let expected = plan.runtime_binaries_sha256.get(name).ok_or("BINARY_MAP")?;
        need(field(item, "sha256")? == expected, "BINARY_PIN")?;
        h.read(
            &relative(run, field(item, "file")?)?,
            1024 * 1024 * 1024,
            true,
            Some(expected),
        )?;
    }
    let immutable = manifest["immutable_files_sha256"]
        .as_object()
        .ok_or("IMMUTABLE_MAP")?;
    need(
        !immutable.is_empty() && immutable.len() <= 512,
        "IMMUTABLE_BOUND",
    )?;
    // Only public genesis/profile inputs consumed here. Do not read validator
    // signing keys merely because the broader lab manifest also pins them.
    for name in [
        "network-descriptor.json",
        "genesis-public.json",
        "genesis-bundles.bin",
        "generated-public.json",
        "key-possession.json",
        "app-state.json",
        "engine-genesis.json",
        "profile/crypto-profile.json",
        "profile/crypto-lock.json",
        "profile/verification-key.bin",
        "profile/Cargo.lock",
    ] {
        let pin = immutable.get(name).ok_or("PUBLIC_GENESIS_INPUT")?;
        h.read(
            &relative(run, name)?,
            64 * 1024 * 1024,
            false,
            Some(pin.as_str().ok_or("IMMUTABLE_PIN")?),
        )?;
    }
    let processes = h.json(&run.join("processes.json"), true, None)?;
    need(
        processes["run_id"] == plan.run_id && processes["manifest_sha256"] == plan.manifest_sha256,
        "PROCESS_IDENTITY",
    )?;
    let rows = processes["processes"].as_array().ok_or("PROCESS_ROWS")?;
    need(rows.len() == 8, "FRESH_SINGLE_BOOTSTRAP_LIFECYCLE")?;
    for row in rows {
        let pid = row["pid"].as_u64().ok_or("PROCESS_PID")?;
        need(
            pid > 1 && pid <= u32::MAX as u64 && !Path::new("/proc").join(pid.to_string()).exists(),
            "ALL_RECORDED_PROCESSES_ABSENT",
        )?;
    }
    let report = &plan.public_report;
    directory(report, false)?;
    need(
        report.starts_with(
            root.parent()
                .ok_or("SUPPORT")?
                .join("cec-support/evidence/lab"),
        ),
        "REPORT_BOUNDARY",
    )?;
    let summary = h.json(
        &report.join("report.json"),
        false,
        Some(&plan.public_report_sha256),
    )?;
    need(
        summary["status"] == "PASS"
            && summary["private_key_scan"] == "PASS"
            && summary["run_id"] == plan.run_id,
        "REPORT_IDENTITY",
    )?;
    let report_files = summary["files_sha256"].as_object().ok_or("REPORT_FILES")?;
    let status_path = report.join("status.json");
    let status = h.json(
        &status_path,
        false,
        Some(
            report_files
                .get("status.json")
                .and_then(Value::as_str)
                .ok_or("REPORT_STATUS_PIN")?,
        ),
    )?;
    need(
        status["run_id"] == plan.run_id && status["ready"] == true,
        "READY_BASELINE_REPORT",
    )?;
    let history = report.join("verified-history/v000");
    directory(&history, false)?;
    let mut total = 0_u64;
    need(
        plan.history_files_sha256.len() == 2 * plan.history_height as usize,
        "HISTORY_CENSUS",
    )?;
    for height in 1..=plan.history_height {
        for kind in ["block", "commit"] {
            let name = format!("{kind}-{height}.json");
            let pin = plan.history_files_sha256.get(&name).ok_or("HISTORY_PIN")?;
            let report_name = format!("verified-history/v000/{name}");
            need(
                report_files.get(&report_name).and_then(Value::as_str) == Some(pin.as_str()),
                "HISTORY_REPORT_JOIN",
            )?;
            let raw = h.read(&history.join(&name), 16 * 1024 * 1024, false, Some(pin))?;
            total = total.checked_add(raw.len() as u64).ok_or("HISTORY_TOTAL")?;
            need(total <= MAX_HISTORY, "HISTORY_TOTAL")?;
        }
    }
    for name in ["wallets", "keyrings"] {
        directory(&run.join(name), true)?;
        for wallet in ["alice", "recipient"] {
            directory(&run.join(name).join(wallet), true)?;
        }
    }
    need(
        fs::symlink_metadata(&plan.output_directory)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "CREATE_ONLY_DIRECTORY",
    )?;
    let genesis = cec_lab::load_genesis(run).map_err(|_| "NATIVE_GENESIS")?;
    let replay = VerifiedReplay::replay(
        &genesis,
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        &history,
        plan.history_height,
    )
    .map_err(|_| "SIGNED_HISTORY_REPLAY")?;
    // Proof-checked genesis already inserts its native nullifiers. An empty
    // ordinary-payment history must preserve that initial state, not erase it.
    let initial = genesis.ledger();
    need(
        replay.ledger().height() == plan.history_height
            && replay.ledger().committed_payments().is_empty()
            && replay.ledger().applied() == initial.applied()
            && replay.ledger().spends() == initial.spends()
            && replay.ledger().root() == initial.root()
            && replay.ledger().tree_size() == initial.tree_size()
            && replay.ledger().issued() == initial.issued()
            && replay.ledger().collected_fees() == initial.collected_fees(),
        "EMPTY_SIGNED_BASELINE",
    )?;
    h.recheck()?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&plan.output_directory)
        .map_err(|_| "CREATE_ONLY_DIRECTORY")?;
    File::open(run.join("evidence"))
        .and_then(|f| f.sync_all())
        .map_err(|_| "DIRECTORY_SYNC")?;
    create(&plan.output_directory.join("INTENT.json"),&serde_json::to_vec(&json!({"schema":"cec-api-payment-prepare-intent-v1","plan_sha256":pin,"run_id":plan.run_id,"state":"ONE_SHOT_PREPARATION_INTENT_NO_SUBMISSION"})).map_err(|_| "INTENT_JSON")?)?;
    let crypto = genesis.crypto();
    let mut recipient = Wallet::open(
        &run.join("wallets/recipient"),
        &run.join("keyrings/recipient"),
    )
    .map_err(|_| "RECIPIENT_WALLET")?;
    need(
        recipient.pending_ids().next().is_none(),
        "RECIPIENT_PENDING",
    )?;
    let address = recipient.receiver().map_err(|_| "RECIPIENT_ADDRESS")?;
    drop(recipient);
    let request = PaymentRequest::from_address(
        &address,
        &replay.ledger().context().network,
        plan.amount_atomic,
    )
    .map_err(|_| "PAYMENT_REQUEST")?;
    let mut sender = Wallet::open(&run.join("wallets/alice"), &run.join("keyrings/alice"))
        .map_err(|_| "SENDER_WALLET")?;
    need(sender.pending_ids().next().is_none(), "SENDER_PENDING")?;
    sender
        .scan(&crypto, &replay)
        .map_err(|_| "SENDER_NATIVE_SCAN")?;
    let submission = sender
        .prepare_payment(&crypto, &request)
        .map_err(|_| "NATIVE_PREPARE")?;
    need(submission.bytes().len() == 9257, "PAYMENT_LENGTH")?;
    let verified = crypto
        .verify_payment(
            submission.bytes(),
            &replay.ledger().payment_context(),
            replay.ledger().accepted_roots(),
        )
        .map_err(|_| "NATIVE_PAYMENT_VALIDATION")?;
    need(
        verified.tx_id() == submission.tx_id()
            && verified
                .nullifiers()
                .iter()
                .all(|nf| !replay.ledger().spends().contains_key(nf)),
        "NATIVE_UNSPENT",
    )?;
    let output = plan.output_directory.join("payment.bin");
    create(&output, submission.bytes())?;
    let result = json!({"schema":"cec-api-payment-prepared-v1","status":"PREPARED_UNSUBMITTED","run_id":plan.run_id,"plan_sha256":pin,
      "history_height":plan.history_height,"payment":{"path":output,"sha256":sha(submission.bytes()),"tx_id_hex":hex::encode(submission.tx_id())},
      "submission_attempted":false,"native_preflight":"REQUIRED_BY_API_HARNESS"});
    create(
        &plan.output_directory.join("RESULT.json"),
        &serde_json::to_vec(&result).map_err(|_| "RESULT_JSON")?,
    )?;
    h.recheck()?;
    zero_swap()?;
    drop(sender);
    drop(lock);
    Ok(result)
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let result = std::panic::catch_unwind(|| {
        need(
            args.len() == 4
                && args[0] == "--plan"
                && args[2] == "--plan-sha256"
                && hex_text(&args[3], 64),
            "ARGUMENTS",
        )?;
        run(Path::new(&args[1]), &args[3])
    });
    match result {
        Ok(Ok(v)) => println!("{v}"),
        Ok(Err(code)) => {
            eprintln!("{code}");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("PREPARATION_PANIC");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_nested_pins_are_rejected() {
        assert!(parsed::<Value>(br#"{"pins":{"a":"first","a":"second"}}"#).is_err());
    }
    #[test]
    fn lowercase_hash_shape_is_exact() {
        assert!(hex_text(&"a".repeat(64), 64));
        assert!(!hex_text(&"A".repeat(64), 64));
        assert!(!hex_text(&"a".repeat(63), 64));
    }
    #[test]
    fn relative_inputs_cannot_escape() {
        let base = Path::new("/PUBLIC-SYNTHETIC");
        for name in ["../key", "a/../key", "/key", "a//key", "./key", ""] {
            assert!(relative(base, name).is_err());
        }
        assert_eq!(
            relative(base, "profile/crypto-profile.json").unwrap(),
            base.join("profile/crypto-profile.json")
        );
    }
    #[test]
    fn malformed_prepare_plan_is_rejected_without_wallet_work() {
        assert!(
            parsed::<Plan>(br#"{"schema":"cec-api-payment-prepare-plan-v1","amount_atomic":1.0}"#)
                .is_err()
        );
        assert!(
            parsed::<Plan>(
                br#"{"schema":"cec-api-payment-prepare-plan-v1","seed":"PUBLIC-SYNTHETIC"}"#
            )
            .is_err()
        );
    }
}
