//! Finite storage-primitive benchmark using the reference Store API unchanged.
//! Build/run only in a separately coordinated local resource slot.
use cec_store::Store;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::Command,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const WARMUP: usize = 10;
const MEASURED: usize = 100;
const TOTAL: usize = WARMUP + MEASURED;
const VALUE_BYTES: usize = 9_216;
const KEY_BYTES: usize = 112;
const SEED: &[u8] = b"CEC-STORAGE-MICROBENCH-v1:public-deterministic-payload";
type Result<T> = std::result::Result<T, &'static str>;

fn stage<T, E>(result: std::result::Result<T, E>, name: &'static str) -> Result<T> {
    result.map_err(|_| name)
}
fn require(condition: bool, name: &'static str) -> Result<()> {
    if condition { Ok(()) } else { Err(name) }
}
fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn file_sha(path: &Path) -> Result<String> {
    let mut file = stage(File::open(path), "artifact open")?;
    let size = stage(file.metadata(), "artifact metadata")?.len();
    require(size <= 1024 * 1024 * 1024, "artifact size bound")?;
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 65_536];
    let mut consumed = 0_u64;
    loop {
        let n = stage(file.read(&mut buffer), "artifact hash read")?;
        if n == 0 {
            break;
        }
        consumed += n as u64;
        require(consumed <= size, "artifact changed while hashing")?;
        hash.update(&buffer[..n]);
    }
    require(consumed == size, "artifact hash length")?;
    Ok(hex::encode(hash.finalize()))
}
fn new_directory(path: &Path) -> Result<()> {
    stage(
        fs::DirBuilder::new().mode(0o700).create(path),
        "fresh owner-only directory",
    )
}
fn private_parent(path: &Path) -> Result<()> {
    if !path.exists() {
        new_directory(path)?;
    }
    let m = stage(fs::symlink_metadata(path), "private parent metadata")?;
    let own_uid = stage(fs::metadata("/proc/self"), "process owner metadata")?.uid();
    require(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == own_uid
            && m.permissions().mode() & 0o077 == 0,
        "private parent permissions",
    )
}
fn write_json(path: &Path, value: &Value) -> Result<()> {
    let mut file = stage(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path),
        "fresh evidence file",
    )?;
    stage(
        serde_json::to_writer_pretty(&mut file, value),
        "evidence encoding",
    )?;
    stage(file.write_all(b"\n"), "evidence newline")?;
    stage(file.sync_all(), "evidence sync")?;
    stage(
        File::open(path.parent().ok_or("evidence parent")?).and_then(|f| f.sync_all()),
        "evidence directory sync",
    )
}

struct Row {
    family: &'static str,
    key: Vec<u8>,
    value: Vec<u8>,
}
fn payload(index: usize, tag: u8, length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(length);
    for block in 0..length.div_ceil(32) {
        let mut hash = Sha256::new();
        hash.update(SEED);
        hash.update((index as u64).to_le_bytes());
        hash.update([tag]);
        hash.update((block as u64).to_le_bytes());
        bytes.extend(hash.finalize());
    }
    bytes.truncate(length);
    bytes
}
fn batch(index: usize) -> Vec<Row> {
    vec![
        Row {
            family: "tx",
            key: payload(index, 0, 32),
            value: payload(index, 1, 8_192),
        },
        Row {
            family: "reserve_history",
            key: payload(index, 2, 32),
            value: payload(index, 3, 32),
        },
        Row {
            family: "reserve_history",
            key: payload(index, 4, 32),
            value: payload(index, 5, 32),
        },
        Row {
            family: "meta",
            key: (index as u64).to_be_bytes().to_vec(),
            value: (index as u64).to_le_bytes().to_vec(),
        },
        Row {
            family: "outbox",
            key: (index as u64).to_be_bytes().to_vec(),
            value: payload(index, 6, 952),
        },
    ]
}
fn elapsed_ns(start: Instant) -> Result<u64> {
    stage(u64::try_from(start.elapsed().as_nanos()), "duration range")
}
fn summary(samples: &[u64]) -> Value {
    if samples.is_empty() {
        return json!({"samples":0,"median_ms":null,"p95_ms":null,"p99_ms":null});
    }
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    let percentile = |p: usize| ordered[(ordered.len() * p).div_ceil(100) - 1] as f64 / 1e6;
    json!({"samples":ordered.len(),"median_ms":percentile(50),"p95_ms":percentile(95),
        "p99_ms":percentile(99),"min_ms":ordered[0] as f64/1e6,
        "max_ms":ordered[ordered.len()-1] as f64/1e6,
        "method":"nearest rank; no interpolation or confidence interval"})
}
fn command(root: &Path, name: &str, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new(name)
        .args(args)
        .current_dir(root)
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    (output.status.success() && output.stdout.len() <= 16 * 1024 * 1024).then_some(output.stdout)
}
fn text_command(root: &Path, name: &str, args: &[&str]) -> Option<String> {
    String::from_utf8(command(root, name, args)?)
        .ok()
        .map(|s| s.trim().to_owned())
}
fn proc_values(path: &str) -> Option<BTreeMap<String, u64>> {
    let text = fs::read_to_string(path).ok()?;
    Some(
        text.lines()
            .filter_map(|line| {
                let (key, value) = line.split_once(':')?;
                Some((
                    key.to_owned(),
                    value.split_whitespace().next()?.parse().ok()?,
                ))
            })
            .collect(),
    )
}
fn cpu_ticks() -> Option<u64> {
    let text = fs::read_to_string("/proc/self/stat").ok()?;
    let fields = text
        .rsplit_once(") ")?
        .1
        .split_whitespace()
        .collect::<Vec<_>>();
    fields
        .get(11)?
        .parse::<u64>()
        .ok()?
        .checked_add(fields.get(12)?.parse().ok()?)
}
fn io_delta(
    before: &Option<BTreeMap<String, u64>>,
    after: &Option<BTreeMap<String, u64>>,
) -> Value {
    let mut result = serde_json::Map::new();
    for name in [
        "rchar",
        "wchar",
        "syscr",
        "syscw",
        "read_bytes",
        "write_bytes",
        "cancelled_write_bytes",
    ] {
        let delta = before.as_ref().and_then(|b| {
            after
                .as_ref()
                .and_then(|a| a.get(name)?.checked_sub(*b.get(name)?))
        });
        result.insert(name.to_owned(), json!(delta));
    }
    Value::Object(result)
}
fn storage_size(path: &Path) -> Option<Value> {
    let mut bytes = 0_u64;
    let mut allocated = 0_u64;
    let mut count = 0_usize;
    let mut directories = vec![path.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).ok()? {
            let entry = entry.ok()?;
            let meta = fs::symlink_metadata(entry.path()).ok()?;
            count += 1;
            if count > 4096 || meta.file_type().is_symlink() {
                return None;
            }
            if meta.is_dir() {
                directories.push(entry.path());
            } else if meta.is_file() {
                bytes = bytes.checked_add(meta.len())?;
                allocated = allocated.checked_add(meta.blocks().checked_mul(512)?)?;
            }
        }
    }
    Some(
        json!({"file_bytes":bytes,"allocated_file_bytes":allocated,"entries":count,
        "scope":"after reopen readback and final close; database files only, directory blocks excluded"}),
    )
}
fn sources() -> BTreeMap<&'static str, String> {
    [
        (
            "crates/cec-store/examples/durable_microbench.rs",
            include_bytes!("durable_microbench.rs").as_slice(),
        ),
        (
            "crates/cec-store/src/lib.rs",
            include_bytes!("../src/lib.rs").as_slice(),
        ),
        (
            "crates/cec-store/Cargo.toml",
            include_bytes!("../Cargo.toml").as_slice(),
        ),
        (
            "Cargo.toml",
            include_bytes!("../../../Cargo.toml").as_slice(),
        ),
        (
            "Cargo.lock",
            include_bytes!("../../../Cargo.lock").as_slice(),
        ),
        (
            "rust-toolchain.toml",
            include_bytes!("../../../rust-toolchain.toml").as_slice(),
        ),
    ]
    .into_iter()
    .map(|(path, bytes)| (path, sha(bytes)))
    .collect()
}
fn locked_version(name: &str) -> Option<&'static str> {
    let package = format!("name = \"{name}\"");
    include_str!("../../../Cargo.lock")
        .split("[[package]]")
        .find(|block| block.lines().any(|line| line == package))?
        .lines()
        .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
}

fn run() -> Result<()> {
    require(
        std::env::args().skip(1).collect::<Vec<_>>() == ["--run"],
        "usage: durable_microbench --run",
    )?;
    require(!cfg!(debug_assertions), "release build required")?;
    let root = stage(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize(),
        "workspace path",
    )?;
    private_parent(&root.join(".local"))?;
    let parent = root.join(".local/storage-microbench");
    private_parent(&parent)?;
    let started_unix_ns =
        stage(SystemTime::now().duration_since(UNIX_EPOCH), "wall clock")?.as_nanos();
    let run_id = format!("durable-{}-{started_unix_ns}", std::process::id());
    let run_dir = parent.join(&run_id);
    new_directory(&run_dir)?;
    let database = run_dir.join("database");
    let public_parent = root.join("../cec-support/evidence/p6-storage-microbench/runs");
    stage(fs::create_dir_all(&public_parent), "public evidence parent")?;
    let public = public_parent.join(&run_id);
    new_directory(&public)?;
    let embedded = sources();
    let executable = file_sha(Path::new("/proc/self/exe"))?;
    let commit = text_command(&root, "git", &["rev-parse", "HEAD"]);
    let filesystem = command(
        &root,
        "findmnt",
        &[
            "--json",
            "--target",
            run_dir.to_str().ok_or("run path encoding")?,
            "--output",
            "SOURCE,FSTYPE,TARGET,OPTIONS",
        ],
    )
    .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok());
    let filesystem = filesystem.ok_or("filesystem identity unavailable")?;
    let kind = filesystem["filesystems"][0]["fstype"]
        .as_str()
        .ok_or("filesystem type unavailable")?;
    require(
        !matches!(kind, "tmpfs" | "ramfs" | "devtmpfs"),
        "reference storage must not be RAM-backed",
    )?;
    let ticks_per_second = text_command(&root, "getconf", &["CLK_TCK"])
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n != 0);
    let plan = json!({"schema":"cec-storage-microbench-plan-v1","status":"RUNNING","run_id":run_id,
        "started_unix_ns":started_unix_ns.to_string(),"warmup_batches":WARMUP,"measured_batches":MEASURED,
        "batch":{"records":5,"column_families":["tx","reserve_history","meta","outbox"],"value_bytes":VALUE_BYTES,"key_bytes":KEY_BYTES},
        "payload_seed_hex":hex::encode(SEED),"payload_algorithm":"SHA256(seed || index_u64_le || tag_u8 || block_u64_le), truncated; counter values explicit index LE",
        "api":"cec_store::Store::{create,write,get,open_existing}; no direct RocksDB configuration",
        "durability":{"wal":true,"sync":true,"compression":"reference Store LZ4","background_jobs":2,"write_buffer_bytes":16*1024*1024,"max_write_buffers":2},
        "interval":"Sequential closed-loop write interval includes sample bookkeeping; each individual sample times only Store::write. Batch construction, open, warmup, close/reopen, readback and evidence IO are outside individual measured write samples",
        "percentiles":"nearest-rank p50,p95,p99 selected before execution; 100 observations are not stable tail estimates",
        "executable_sha256":executable,"embedded_source_sha256":embedded,"code_commit":commit,
        "code_commit_scope":"runtime checkout HEAD; exact compiled measured sources identified by embedded hashes",
        "dirty_tree_status":text_command(&root,"git",&["status","--porcelain=v1"]),
        "tracked_diff_sha256":command(&root,"git",&["diff","--binary","HEAD"]).map(|v|sha(&v)),
        "rustc":text_command(&root,"rustc",&["-Vv"]),"cargo":text_command(&root,"cargo",&["-V"]),
        "package_version":env!("CARGO_PKG_VERSION"),"rocksdb_rust_version":locked_version("rocksdb"),
        "librocksdb_sys_version":locked_version("librocksdb-sys"),"debug_assertions":cfg!(debug_assertions),
        "release_profile":"workspace release debug=1; full build command/settings retained in outer command evidence",
        "host":{"uname":text_command(&root,"uname",&["-a"]),"os_release":fs::read_to_string("/etc/os-release").ok(),
            "cpu_model":fs::read_to_string("/proc/cpuinfo").ok().and_then(|v|v.lines().find_map(|s|s.strip_prefix("model name\t:").map(str::trim).map(str::to_owned))),
            "logical_parallelism":std::thread::available_parallelism().ok().map(|n|n.get()),"mem_total_kib":proc_values("/proc/meminfo").and_then(|m|m.get("MemTotal").copied()),
            "filesystem":filesystem},
        "resources":{"application_threads":1,"rocksdb_background_jobs":2,"clock_ticks_per_second":ticks_per_second,
            "cargo_build_jobs":std::env::var("CARGO_BUILD_JOBS").ok(),"rayon_threads":std::env::var("RAYON_NUM_THREADS").ok()},
        "scope":"Storage primitive only; no validator key, signing, native crypto, protocol transition, network or engine"});
    write_json(
        &run_dir.join("RUN-SENTINEL.json"),
        &json!({"schema":"cec-storage-microbench-run-v1","run_id":run_id,
        "canonical_path":stage(run_dir.canonicalize(),"run canonical path")?,"executable_sha256":executable,"signing_identity":null}),
    )?;
    write_json(&public.join("plan.json"), &plan)?;

    let batches = (0..TOTAL).map(batch).collect::<Vec<_>>();
    require(
        batches.iter().all(|b| {
            b.iter().map(|r| r.value.len()).sum::<usize>() == VALUE_BYTES
                && b.iter().map(|r| r.key.len()).sum::<usize>() == KEY_BYTES
        }),
        "workload byte counts",
    )?;
    let rows = batches
        .iter()
        .map(|b| {
            b.iter()
                .map(|r| (r.family, r.key.as_slice(), r.value.as_slice()))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let opening = Instant::now();
    let mut store = stage(Store::create(&database), "Store::create")?;
    let create_ns = elapsed_ns(opening)?;
    let mut samples = Vec::with_capacity(TOTAL);
    let mut measured = Vec::with_capacity(MEASURED);
    let mut passed = 0usize;
    let mut failed = false;
    let mut measurement_ns = None;
    let mut cpu_seconds = None;
    let mut io = io_delta(&None, &None);
    for phase in ["warmup", "measured"] {
        if failed {
            break;
        }
        let range = if phase == "warmup" {
            0..WARMUP
        } else {
            WARMUP..TOTAL
        };
        let cpu_before = cpu_ticks();
        let io_before = proc_values("/proc/self/io");
        let interval = Instant::now();
        for index in range {
            let start = Instant::now();
            let result = store.write(&rows[index]);
            let duration_ns = elapsed_ns(start)?;
            let ok = result.is_ok();
            samples.push(json!({"phase":phase,"batch_index":index,"duration_ns":duration_ns,
                "status":if ok{"PASS"}else{"FAIL"},"error":if ok {None}else{Some("Store::write failed")}}));
            if !ok {
                failed = true;
                break;
            }
            passed += 1;
            if phase == "measured" {
                measured.push(duration_ns);
            }
        }
        let duration = elapsed_ns(interval)?;
        let io_after = proc_values("/proc/self/io");
        let cpu_after = cpu_ticks();
        if phase == "measured" {
            measurement_ns = Some(duration);
            cpu_seconds = cpu_before
                .and_then(|a| cpu_after.and_then(|b| b.checked_sub(a)))
                .and_then(|ticks| ticks_per_second.map(|rate| ticks as f64 / rate as f64));
            io = io_delta(&io_before, &io_after);
        }
    }
    let closing = Instant::now();
    drop(store);
    let close_ns = elapsed_ns(closing)?;
    let reopening = Instant::now();
    let readback = (|| -> Result<(u64, u64, String)> {
        let reopened = stage(Store::open_existing(&database), "Store::open_existing")?;
        let reopen_ns = elapsed_ns(reopening)?;
        let reading = Instant::now();
        let mut hash = Sha256::new();
        for row in batches.iter().take(passed).flatten() {
            let actual = stage(
                reopened.get(row.family, &row.key),
                "Store::get after reopen",
            )?
            .ok_or("missing reopened row")?;
            require(actual == row.value, "exact reopened value mismatch")?;
            hash.update((row.family.len() as u64).to_le_bytes());
            hash.update(row.family.as_bytes());
            hash.update((row.key.len() as u64).to_le_bytes());
            hash.update(&row.key);
            hash.update((actual.len() as u64).to_le_bytes());
            hash.update(actual);
        }
        Ok((
            reopen_ns,
            elapsed_ns(reading)?,
            hex::encode(hash.finalize()),
        ))
    })();
    let status = if !failed && passed == TOTAL && readback.is_ok() {
        "PASS"
    } else {
        "FAIL"
    };
    let retained = storage_size(&database);
    let peak_rss = proc_values("/proc/self/status")
        .and_then(|m| m.get("VmHWM").copied())
        .and_then(|k| k.checked_mul(1024));
    let measurement_seconds = measurement_ns.map(|n| n as f64 / 1e9);
    let limits = [
        "Storage primitive only: no signing, protocol history, proofs, certificates, network, checkpoint engine or payment finality.",
        "One sequential closed-loop run with 10 warmup and 100 measured writes; no independent repetitions, overload/open-loop population, stable tail inference or confidence interval.",
        "Approximately 1 MiB workload is smaller than the reference 16 MiB per-CF write buffer; no sustained compaction or long-run backlog claim.",
        "CPU ticks/IO snapshots bracket the measured loop; peak RSS covers the whole process including setup/open/reopen. Missing counters are null.",
        "Kernel process-attributed IO counters and allocated-file bytes are distinct from device-level write amplification; physical device traffic and compaction counters are unmeasured.",
        "Store::write latency includes WriteBatch assembly, CF lookups and synchronized WAL write. Prebuilt public payloads and readback are excluded.",
        "Reference sync completion is measured under the honest-storage assumption; this is not a crash or electrical power-loss experiment.",
        "This common primitive is used by both modes; schema mode=cec is a report label, not a matched CEC-versus-BFT experiment.",
    ];
    let details = json!({"schema":"cec-storage-microbench-details-v1","status":status,"run_id":run_id,
        "plan_sha256":file_sha(&public.join("plan.json"))?,"executable_sha256":executable,"embedded_source_sha256":embedded,
        "batches_attempted":samples.len(),"batches_completed":passed,"measured_completed":measured.len(),
        "raw_samples":samples,"durable_batch_latency":summary(&measured),"measurement_ns":measurement_ns,
        "successful_batches_per_second":measurement_seconds.filter(|n|*n>0.0).map(|n|measured.len() as f64/n),
        "logical_measured_bytes":measured.len()*(VALUE_BYTES+KEY_BYTES),"logical_retained_bytes":passed*(VALUE_BYTES+KEY_BYTES),
        "setup_and_validation":{"create_ns":create_ns,"first_close_ns":close_ns,"reopen_ns":readback.as_ref().ok().map(|v|v.0),
            "exact_readback_ns":readback.as_ref().ok().map(|v|v.1),"readback_sha256":readback.as_ref().ok().map(|v|&v.2),
            "rows_verified":if readback.is_ok(){Some(passed*5)}else{None},"readback_error":readback.as_ref().err()},
        "resources":{"cpu_seconds":cpu_seconds,"cpu_clock_ticks_per_second":ticks_per_second,"process_peak_rss_bytes":peak_rss,
            "process_io_delta":io,"retained_database":retained,"device_io_bytes":null,"compaction_activity":null,"wire_bytes":null},"limitations":limits});
    write_json(&public.join("details.json"), &details)?;
    let empty_latency = json!({"samples":0,"median_ms":null,"p95_ms":null,"p99_ms":null});
    write_json(
        &public.join("benchmark-result.json"),
        &json!({"schema_version":"cec-benchmark-result-v0","status":status,
        "run_id":run_id,"mode":"cec","config_hash_hex":null,"code_commit":commit,"measurement_seconds":measurement_seconds,
        "counts":{"attempted":null,"admitted":null,"reserved":null,"final":null,"receiver_verified":null,"checkpointed":null,"respendable":null,"rejected":null,"stalled":null,"timed_out":null},
        "latencies":{"proof":empty_latency,"reservation":empty_latency,"publication":empty_latency,"receiver_verification":empty_latency,"checkpoint_lag":empty_latency,"dependent_respend":empty_latency},
        "resources":{"cpu_seconds":cpu_seconds,"peak_rss_bytes":peak_rss,"wire_bytes":null,"logical_retained_bytes":passed*(VALUE_BYTES+KEY_BYTES),
            "physical_storage_bytes":retained.as_ref().and_then(|v|v["allocated_file_bytes"].as_u64())},
        "limitations":limits,"evidence_paths":["plan.json","details.json"]}),
    )?;
    write_json(
        &run_dir.join("EVIDENCE.json"),
        &json!({"run_id":run_id,"public_path":public,
        "plan_sha256":file_sha(&public.join("plan.json"))?,"details_sha256":file_sha(&public.join("details.json"))?,
        "benchmark_result_sha256":file_sha(&public.join("benchmark-result.json"))?}),
    )?;
    println!(
        "{}",
        json!({"status":status,"run_id":run_id,"evidence":public,"measured_batches":measured.len(),"readback_rows":if readback.is_ok(){Some(passed*5)}else{None}})
    );
    require(status == "PASS", "benchmark write/readback checks")
}
fn main() {
    if let Err(name) = run() {
        eprintln!("durable_microbench: FAIL stage={name}");
        std::process::exit(1);
    }
}
