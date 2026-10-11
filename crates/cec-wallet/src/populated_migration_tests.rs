//! Populated legacy migration qualification with exact retained private rows.
//! The cfg(test) child needs no production DATA-authority getter.
//! Original B0 journals only; no create/restore/reset/copy of private state.
//! Primary must review source/artifact/plan pins and supervise7200s/cleanup150s.
use super::*;
use crate::{
    Wallet, WalletDisk,
    cli::Config,
    indexed_store::Failpoint,
    migration_v2::{LegacySource, LockedLegacySource},
    runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
};
use cec_abci::{
    incremental::VerifiedIncremental,
    joint_head::{Context, OpenedJointHead},
    observer::VerifiedReplay,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
const ENV: &str = "CEC_LLWR_POPULATED_MIGRATION_PLAN600";
const CHILD: &str = "wallet_store::populated_migration_tests::genuine_populated_migration_child";
fn ok<T, E>(v: std::result::Result<T, E>, c: &'static str) -> T {
    v.unwrap_or_else(|_| panic!("{c}"))
}
fn need(v: bool, c: &'static str) {
    assert!(v, "{c}");
}
fn same(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}
fn read(p: &Path, b: u64) -> Vec<u8> {
    let m = ok(std::fs::symlink_metadata(p), "MIGRATION_METADATA");
    need(
        p.is_absolute()
            && ok(p.canonicalize(), "MIGRATION_PATH") == p
            && m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && m.len() <= b,
        "MIGRATION_PRIVATE_PATH",
    );
    let mut f = ok(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(p),
        "MIGRATION_IO",
    );
    let mut v = Vec::new();
    need(
        same(&m, &ok(f.metadata(), "MIGRATION_FSTAT")),
        "MIGRATION_FILE_RACE",
    );
    ok((&mut f).take(b + 1).read_to_end(&mut v), "MIGRATION_IO");
    need(
        same(&m, &ok(f.metadata(), "MIGRATION_FSTAT"))
            && same(&m, &ok(std::fs::symlink_metadata(p), "MIGRATION_FSTAT")),
        "MIGRATION_FILE_RACE",
    );
    need(v.len() as u64 == m.len(), "MIGRATION_LENGTH");
    v
}
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
fn verify(p: &Pin) {
    let m = ok(std::fs::symlink_metadata(&p.path), "MIGRATION_PIN");
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o022 == 0
            && m.len() <= 1024 * 1024 * 1024
            && ok(p.path.canonicalize(), "MIGRATION_PIN") == p.path,
        "MIGRATION_PIN",
    );
    let mut f = ok(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&p.path),
        "MIGRATION_PIN",
    );
    need(
        same(&m, &ok(f.metadata(), "MIGRATION_FSTAT")),
        "MIGRATION_PIN_RACE",
    );
    let mut h = Sha256::new();
    let mut buf = [0; 65536];
    let mut total = 0u64;
    loop {
        let n = ok(f.read(&mut buf), "MIGRATION_PIN");
        if n == 0 {
            break;
        }
        total = ok(
            total.checked_add(n as u64).ok_or(()),
            "MIGRATION_PIN_OVERFLOW",
        );
        need(total <= m.len(), "MIGRATION_GROWING_PIN");
        h.update(&buf[..n]);
    }
    need(
        total == m.len()
            && same(&m, &ok(f.metadata(), "MIGRATION_FSTAT"))
            && same(
                &m,
                &ok(std::fs::symlink_metadata(&p.path), "MIGRATION_FSTAT"),
            )
            && hex::encode(h.finalize()) == p.sha256,
        "MIGRATION_PIN",
    );
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Case {
    label: String,
    run: PathBuf,
    alias: String,
    original_config: Pin,
    derived_config: Pin,
    manifest: Pin,
    role_trace: Pin,
    signed_result: Pin,
    history: PathBuf,
    height: u64,
    native_tip: String,
    state_hash: String,
    public: PathBuf,
    evidence: PathBuf,
    require_child: bool,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    test_binary: Pin,
    current_helper: Pin,
    test_build: Pin,
    helper_build: Pin,
    test_role: String,
    helper_role: String,
    inventory_helper: Pin,
    integrated_candidate_relative: String,
    source_files: Vec<Pin>,
    input_pins: Vec<Pin>,
    cases: Vec<Case>,
    socket_parent: PathBuf,
    closure: Pin,
    isolation: String,
    host_network_inode: u64,
}
fn hash(v: &[u8]) -> Id {
    Sha256::digest(v).into()
}
fn public_json(p: &Pin) -> serde_json::Value {
    verify(p);
    let mut f = ok(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&p.path),
        "MIGRATION_JSON",
    );
    let mut v = Vec::new();
    ok(
        (&mut f).take(8 * 1024 * 1024 + 1).read_to_end(&mut v),
        "MIGRATION_JSON",
    );
    need(v.len() <= 8 * 1024 * 1024, "MIGRATION_JSON_BOUND");
    need(hex::encode(hash(&v)) == p.sha256, "MIGRATION_JSON_HASH");
    ok(serde_json::from_slice(&v), "MIGRATION_JSON_CODEC")
}
fn load() -> Plan {
    let path = PathBuf::from(ok(
        std::env::var_os(ENV).ok_or(()),
        "MIGRATION_PLAN_REQUIRED",
    ));
    let p: Plan = ok(
        serde_json::from_slice(&read(&path, 65536)),
        "MIGRATION_PLAN_CODEC",
    );
    need(
        p.schema == "cec-llwr-populated-migration-plan-v2"
            && p.cases.len() == 2
            && p.source_files.len() <= 512
            && p.input_pins.len() <= 64,
        "MIGRATION_PLAN_SCOPE",
    );
    verify(&p.test_binary);
    verify(&p.current_helper);
    need(
        ok(std::env::current_exe(), "MIGRATION_IMAGE") == p.test_binary.path,
        "MIGRATION_EXACT_IMAGE",
    );
    need(
        p.test_binary.path
            == PathBuf::from(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256",
            )
            .join(&p.test_binary.sha256)
            && p.current_helper.path
                == PathBuf::from(
                    "/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256",
                )
                .join(&p.current_helper.sha256),
        "MIGRATION_CANONICAL_STORE_ROLES",
    );
    need(
        p.isolation == "fresh-user-net-current-user"
            && ok(
                std::fs::metadata("/proc/self/ns/net"),
                "MIGRATION_NETWORK_NAMESPACE",
            )
            .ino()
                != p.host_network_inode,
        "MIGRATION_OFFLINE_ISOLATED_NAMESPACE",
    );
    let closure = public_json(&p.closure);
    let consumer = ok(serde_json::to_value(&p), "MIGRATION_PLAN_CODEC");
    for (k, v) in ok(consumer.as_object().ok_or(()), "MIGRATION_PLAN_CODEC") {
        if k != "closure" && k != "cases" {
            need(closure[k] == *v, "MIGRATION_CLOSURE_BINDING");
        }
    }
    for f in p.source_files.iter().chain(&p.input_pins) {
        verify(f);
    }
    need(
        p.integrated_candidate_relative == "crates/cec-wallet/src/populated_migration_tests.rs"
            && p.source_files
                .iter()
                .any(|f| f.path.ends_with(&p.integrated_candidate_relative)),
        "MIGRATION_ACTUAL_TEST_SOURCE",
    );
    for (build, role, image) in [
        (&p.test_build, &p.test_role, &p.test_binary),
        (&p.helper_build, &p.helper_role, &p.current_helper),
    ] {
        need(
            build.path
                == PathBuf::from(
                    "/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/builds",
                )
                .join(format!("{}.json", build.sha256)),
            "MIGRATION_CANONICAL_BUILD",
        );
        let v = public_json(build);
        need(
            v["roles"][role]["sha256"].as_str() == Some(image.sha256.as_str()),
            "MIGRATION_ARTIFACT_ROLE",
        );
    }
    for (index, c) in p.cases.iter().enumerate() {
        need(
            c.run
                == PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec/.local/llwr-v1.0-20261005")
                    .join(if index == 0 { "B0-N9-02" } else { "B0-N4" }),
            "MIGRATION_EXACT_ORIGINAL_RUN",
        );
        need(
            (c.label.as_str(), c.alias.as_str())
                == if index == 0 {
                    ("ordinary", "m2-s0")
                } else {
                    ("recovery", "heal")
                },
            "MIGRATION_EXACT_ROLE",
        );
        let mut fullcase = closure["cases"][index].clone();
        let obj = ok(fullcase.as_object_mut().ok_or(()), "MIGRATION_CASE_CODEC");
        for name in ["corpus_pins", "cache_pins"] {
            let rows = ok(obj.remove(name).ok_or(()), "MIGRATION_CORPUS");
            let pins: Vec<Pin> = ok(serde_json::from_value(rows), "MIGRATION_CORPUS_CODEC");
            need(pins.len() <= 2 * 9 * 4096, "MIGRATION_CORPUS_BOUND");
            for row in &pins {
                verify(row);
            }
        }
        need(
            fullcase == ok(serde_json::to_value(c), "MIGRATION_CASE_CODEC"),
            "MIGRATION_CASE_BINDING",
        );
        need((1..=4096).contains(&c.height), "MIGRATION_HEIGHT_BOUND");
        let m = public_json(&c.manifest);
        need(
            m["canonical_path"].as_str() == c.run.to_str()
                && c.original_config.path
                    == c.run
                        .join("wallet-configs")
                        .join(format!("{}.json", c.alias))
                && m["immutable_files_sha256"][format!("wallet-configs/{}.json", c.alias)].as_str()
                    == Some(c.original_config.sha256.as_str()),
            "MIGRATION_RUN_CONFIG_BINDING",
        );
        let old = public_json(&c.original_config);
        let mut expected = old.clone();
        expected["api_address"] = serde_json::json!("127.0.0.1:9");
        expected["history_cache"] = serde_json::json!(c.history);
        expected["public_pages_v2"] = serde_json::json!(c.public);
        expected["native_observer"] = serde_json::json!(p.current_helper.path);
        need(
            public_json(&c.derived_config) == expected,
            "MIGRATION_CONFIG_ONLY_APPROVED_DERIVATION",
        );
        need(
            old["wallet_dir"].as_str() == c.run.join("wallets").join(&c.alias).to_str()
                && old["keyring_dir"].as_str() == c.run.join("keyrings").join(&c.alias).to_str(),
            "MIGRATION_ORIGINAL_LOCATIONS",
        );
        for field in [
            "cargo_lock",
            "crypto_lock",
            "crypto_profile",
            "engine_genesis_file",
            "verification_key",
            "native_observer",
        ] {
            let path = PathBuf::from(ok(old[field].as_str().ok_or(()), "MIGRATION_TRUST_FIELD"));
            let relative = ok(path.strip_prefix(&c.run), "MIGRATION_TRUST_SCOPE");
            let expected = if field == "native_observer" {
                need(
                    m["binaries"]["helper"]["file"].as_str() == relative.to_str(),
                    "MIGRATION_ORIGINAL_HELPER",
                );
                &m["binaries"]["helper"]["sha256"]
            } else {
                &m["immutable_files_sha256"]
                    [ok(relative.to_str().ok_or(()), "MIGRATION_TRUST_PATH")]
            };
            let pin = Pin {
                path,
                sha256: ok(expected.as_str().ok_or(()), "MIGRATION_TRUST_PIN").to_string(),
            };
            verify(&pin);
        }
        let signed = public_json(&c.signed_result);
        need(
            signed["status"] == "PASS"
                && signed["verified"]["status"] == "VERIFIED_SIGNED_FULL_REPLAY"
                && signed["height"].as_u64() == Some(c.height)
                && signed["verified"]["native_tip_hex"].as_str() == Some(c.native_tip.as_str())
                && signed["verified"]["state_hash_hex"].as_str() == Some(c.state_hash.as_str())
                && signed["verified"]["engine_genesis_sha256"] == m["engine_genesis_sha256"],
            "MIGRATION_SIGNED_CAPTURE",
        );
    }
    p
}
fn timeout() -> Instant {
    Instant::now() + Duration::from_secs(1800)
}
fn admit(p: &Plan, c: &Case, migrate: bool) {
    let environment = ok(
        RuntimeEnvironment::load_until(&c.derived_config.path, timeout()),
        "MIGRATION_CURRENT_PROFILE",
    );
    let socket = p
        .socket_parent
        .join(format!("g204-{}.sock", std::process::id()));
    let handle = ok(
        environment.start_until(
            &c.derived_config.path,
            &socket,
            RuntimeOpenOptions {
                migrate_legacy: migrate,
                offline_height: migrate.then_some(c.height),
            },
            timeout(),
        ),
        "MIGRATION_REAL_ADMISSION",
    );
    ok(handle.shutdown(), "MIGRATION_ACTOR_REAP");
    need(!socket.exists(), "MIGRATION_SOCKET_REAP");
}
struct Owned(std::process::Child);
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn kill(p: &Plan, index: usize, boundary: &str) {
    let mut fds = [-1; 2];
    need(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0,
        "MIGRATION_PIPE",
    );
    let mut input = unsafe { File::from_raw_fd(fds[0]) };
    let output = unsafe { File::from_raw_fd(fds[1]) };
    let fd = output.as_raw_fd();
    let mut command = Command::new(&p.test_binary.path);
    command.env_clear();
    for name in [
        "PATH",
        "HOME",
        ENV,
        "CEC_ARTIFACT_STORE",
        "CEC_LAB_REPOSITORY",
    ] {
        if let Some(v) = std::env::var_os(name) {
            command.env(name, v);
        }
    }
    command.env("RAYON_NUM_THREADS", "2").env("GOMAXPROCS", "2");
    command
        .args(["--exact", CHILD, "--ignored", "--test-threads=1"])
        .env("CEC_LLWR_MIGRATION_CASE", index.to_string())
        .env("CEC_LLWR_MIGRATION_BOUNDARY", boundary)
        .env("CEC_LLWR_MIGRATION_RECEIPT_FD", fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = Owned(ok(command.spawn(), "MIGRATION_CHILD"));
    drop(output);
    let end = timeout();
    loop {
        if let Some(status) = ok(child.0.try_wait(), "MIGRATION_WAIT") {
            need(
                status.signal() == Some(libc::SIGKILL),
                "MIGRATION_ACTUAL_SIGKILL",
            );
            let mut marker = Vec::new();
            ok(
                (&mut input).take(128).read_to_end(&mut marker),
                "MIGRATION_MARKER",
            );
            need(
                marker == format!("LLWR_KILL_{}_DURABLE\n", boundary.to_uppercase()).as_bytes(),
                "MIGRATION_EXACT_BOUNDARY",
            );
            let path = p.cases[index].evidence.join(format!("{boundary}.kill"));
            let mut f = ok(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path),
                "MIGRATION_RECEIPT",
            );
            ok(f.write_all(&marker), "MIGRATION_RECEIPT");
            ok(f.sync_all(), "MIGRATION_RECEIPT");
            return;
        }
        need(Instant::now() < end, "MIGRATION_TIMEOUT_NOT_PASS");
        std::thread::sleep(Duration::from_millis(25));
    }
}
fn publish_result(path: &Path, value: &serde_json::Value) {
    let bytes = ok(serde_json::to_vec(value), "MIGRATION_RESULT_CODEC");
    need(bytes.len() <= 65536, "MIGRATION_RESULT_BOUND");
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = ok(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp),
        "MIGRATION_RESULT",
    );
    ok(file.write_all(&bytes), "MIGRATION_RESULT");
    ok(file.sync_all(), "MIGRATION_RESULT");
    ok(std::fs::hard_link(&tmp, path), "MIGRATION_RESULT_EXCLUSIVE");
    ok(
        File::open(ok(path.parent().ok_or(()), "MIGRATION_RESULT")).and_then(|f| f.sync_all()),
        "MIGRATION_RESULT_DIRSYNC",
    );
    ok(std::fs::remove_file(&tmp), "MIGRATION_RESULT_TEMP");
}
fn compare(c: &Case, source: &LegacySource) {
    let before = source.disk_data();
    let config = ok(Config::read(&c.derived_config.path), "MIGRATION_CONFIG");
    let genesis = ok(
        config.bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), timeout()),
        "MIGRATION_NATIVE_GENESIS",
    );
    let full = ok(
        VerifiedReplay::replay(
            &genesis,
            &config.native_observer,
            &config.engine_genesis_file,
            &c.history,
            c.height,
        ),
        "MIGRATION_NATIVE_FULL_ORACLE",
    );
    need(
        hex::encode(full.native_tip()) == c.native_tip
            && hex::encode(full.ledger().state_hash()) == c.state_hash,
        "MIGRATION_EXACT_CAPTURED_PREFIX",
    );
    let identity: Id = ok(
        read(&config.keyring_dir.join("llwr-wallet-id"), 32).try_into(),
        "MIGRATION_WALLET_ID",
    );
    let root = config.wallet_dir.join("indexed-objects-v2");
    let head = ok(
        OpenedJointHead::open(
            &config.keyring_dir,
            &root.join("objects"),
            Context {
                network: genesis.ledger().context().network,
                config: genesis.ledger().context().config,
                profile: genesis.ledger().context().profile,
                genesis: genesis.ledger().genesis_hash(),
            },
            identity,
        ),
        "MIGRATION_SAME_LEASE",
    );
    let anchor = ok(head.selected_head_bytes(), "MIGRATION_SELECTED_HEAD");
    need(
        Wallet::open(&config.wallet_dir, &config.keyring_dir).is_err(),
        "MIGRATION_NEW_EXCLUDES_LEGACY_WRITER",
    );
    need(
        matches!(
            OpenedJointHead::open(
                &config.keyring_dir,
                &root.join("objects"),
                head.expected_context().clone(),
                identity,
            ),
            Err(cec_abci::joint_head::Error::Busy)
        ),
        "MIGRATION_NEW_WRITER_EXCLUSION",
    );
    let private = ok(head.private_selection(), "MIGRATION_ROOTED_PRIVATE");
    need(
        private.legacy_source_cipher_sha == Some(source.original_cipher_sha()),
        "MIGRATION_RETAINED_CIPHER_ROOT",
    );
    need(
        read(
            &config.keyring_dir.join(format!(
                "retained-head-{}",
                hex::encode(source.expected_anchor_sha())
            )),
            4096,
        ) == source.original_anchor(),
        "MIGRATION_RETAINED_ORIGINAL_ANCHOR",
    );
    need(
        hash(&read(
            &config.wallet_dir.join("wallet.age"),
            65 * 1024 * 1024,
        )) == source.original_cipher_sha(),
        "MIGRATION_ORIGINAL_CIPHERTEXT_UNCHANGED",
    );
    let mut store = ok(WalletStore::open_joint(&root, head), "MIGRATION_STORE");
    let (a, b, blob): (Id, Id, BlobRef) = ok(
        store.required(b"p/legacy-exact-source"),
        "MIGRATION_RETAINED_SOURCE",
    );
    need(
        a == source.expected_anchor_sha()
            && b == source.original_cipher_sha()
            && ok(
                store.blob_equals(&blob, source.original_plaintext()),
                "MIGRATION_EXACT_PLAINTEXT",
            ),
        "MIGRATION_EXACT_SOURCE_BYTES",
    );
    let view = ok(
        VerifiedIncremental::restore(
            &genesis,
            ok(store.joint_head(), "MIGRATION_HEAD"),
            &c.public,
        ),
        "MIGRATION_NATIVE_ROOTED_VIEW",
    );
    need(
        view.height() == c.height && view.state_hash() == full.ledger().state_hash(),
        "MIGRATION_FULL_PAGED_EQUIVALENCE",
    );
    let metadata = ok(store.metadata(), "MIGRATION_METADATA");
    need(
        metadata.next_receiver == before.next_receiver
            && metadata.next_change == before.next_change
            && metadata.seed_only_guard == before.seed_only_guard
            && metadata.contradiction_guard == before.contradiction_guard
            && metadata.resolution_cursor == before.resolution_cursor as u64
            && metadata.operation_count == before.operations.len() as u64
            && metadata.receipt_count
                == before
                    .receipts
                    .iter()
                    .chain(before.contradiction_evidence.iter())
                    .map(|r| r.tx)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len() as u64,
        "MIGRATION_EXACT_COUNTS_COUNTERS_GUARDS",
    );
    for parent in before.operations.iter().filter(|o| o.recovery_of.is_none()) {
        for (index, child) in before
            .operations
            .iter()
            .filter(|o| o.recovery_of == Some(parent.tx))
            .enumerate()
        {
            let mut childkey = key(b"p/child/", &parent.tx);
            childkey.extend(((index as u64) + 1).to_be_bytes());
            let id: Id = ok(store.required(&childkey), "MIGRATION_EXACT_CHILD_ORDER");
            need(id == child.tx, "MIGRATION_EXACT_CHILD_ORDER");
        }
    }
    for old in &before.operations {
        let exact: crate::Operation = ok(
            store.required(&key(b"p/legacy-operation/", &old.tx)),
            "MIGRATION_LEGACY_ROW",
        );
        need(exact == *old, "MIGRATION_EXACT_STATE_LINEAGE_INVALIDATION");
        if let Some(inv) = &old.invalidated {
            let retained: crate::Invalidation = ok(
                store.required(&key(b"p/legacy-invalidation/", &old.tx)),
                "MIGRATION_INVALIDATION",
            );
            need(retained == *inv, "MIGRATION_EXACT_INVALIDATION");
        }
        let current = ok(
            ok(store.operation(&old.tx), "MIGRATION_OP").ok_or(()),
            "MIGRATION_OP_MISSING",
        );
        need(
            current.owned_real_inputs == old.inputs
                && current.original == old.recovery_of
                && ok(
                    store.blob_equals(&current.bytes, &old.bytes),
                    "MIGRATION_BYTES",
                ),
            "MIGRATION_EXACT_BYTES_INPUTS",
        );
    }
    for old in before
        .receipts
        .iter()
        .chain(before.contradiction_evidence.iter())
    {
        let exact = ok(
            ok(store.receipt(&old.tx), "MIGRATION_RECEIPT_ROW").ok_or(()),
            "MIGRATION_RECEIPT_MISSING",
        );
        need(
            exact.tx == old.tx
                && ok(
                    store.blob_equals(&exact.bytes, &old.bytes),
                    "MIGRATION_RECEIPT_BYTES",
                ),
            "MIGRATION_EXACT_RECEIPT",
        );
    }
    ok(store.audit(), "MIGRATION_COMPLETE_AUDIT");
    need(
        ok(
            ok(store.joint_head(), "MIGRATION_HEAD").selected_head_bytes(),
            "MIGRATION_HEAD",
        ) == anchor,
        "MIGRATION_READONLY_COMPARE",
    );
}
fn qualify_selected_original_cases(indices: &[usize]) {
    let p = load();
    need(
        indices == &[0, 1] || indices == &[1],
        "MIGRATION_EXACT_SUPPORTED_CASE_SELECTION",
    );
    for &index in indices {
        let c = &p.cases[index];
        let config = ok(Config::read(&c.derived_config.path), "MIGRATION_CONFIG");
        let genesis = ok(
            config.bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), timeout()),
            "MIGRATION_NATIVE_GENESIS",
        );
        let full = ok(
            VerifiedReplay::replay(
                &genesis,
                &config.native_observer,
                &config.engine_genesis_file,
                &c.history,
                c.height,
            ),
            "MIGRATION_BEFORE_FULL_NATIVE",
        );
        need(
            hex::encode(full.native_tip()) == c.native_tip
                && hex::encode(full.ledger().state_hash()) == c.state_hash,
            "MIGRATION_BEFORE_EXACT_PREFIX",
        );
    }
    for &index in indices {
        let c = &p.cases[index];
        need(
            c.run
                == PathBuf::from("/media/echo/WD4TB1/privacy_coin/cec/.local/llwr-v1.0-20261005")
                    .join(if index == 0 { "B0-N9-02" } else { "B0-N4" }),
            "MIGRATION_EXACT_ORIGINAL_RUN",
        );
        let config = ok(
            Config::read(&c.original_config.path),
            "MIGRATION_ORIGINAL_CONFIG",
        );
        let original = ok(
            Wallet::open(&config.wallet_dir, &config.keyring_dir),
            "MIGRATION_ORIGINAL_LEGACY_REQUIRED",
        );
        need(
            !original.disk.operations.is_empty(),
            "MIGRATION_POPULATED_OPERATIONS_REQUIRED",
        );
        // Cached fast-final receipts are created by receive_final, not by scan.
        // The ordinary baseline covers positive receipt copying; the exact heal
        // role instead requires its genuine trace-matched parent/child below.
        need(
            (index == 0
                && c.label == "ordinary"
                && c.alias == "m2-s0"
                && !c.require_child
                && !original.disk.receipts.is_empty())
                || (index == 1 && c.label == "recovery" && c.alias == "heal" && c.require_child),
            "MIGRATION_EXACT_ROLE_POPULATION",
        );
        if c.require_child {
            let trace = public_json(&c.role_trace);
            let case = &trace["scenarios"]["heal"];
            need(
                trace["workflow"] == "manual-existing-v2-driver"
                    && trace["attempt_id"] == "B0-N4-01"
                    && case["status"] == "PASS"
                    && case["signed_replays"].as_u64() == Some(4),
                "MIGRATION_GENUINE_ORIGINAL_ROLE",
            );
            let parent: Id = ok(
                ok(
                    hex::decode(ok(
                        case["original_tx_id_hex"].as_str().ok_or(()),
                        "MIGRATION_ROLE_TX",
                    )),
                    "MIGRATION_ROLE_TX",
                )
                .try_into(),
                "MIGRATION_ROLE_TX",
            );
            let child: Id = ok(
                ok(
                    hex::decode(ok(
                        case["recovery_tx_id_hex"].as_str().ok_or(()),
                        "MIGRATION_ROLE_TX",
                    )),
                    "MIGRATION_ROLE_TX",
                )
                .try_into(),
                "MIGRATION_ROLE_TX",
            );
            need(
                original
                    .disk
                    .operations
                    .iter()
                    .any(|o| o.tx == parent && o.recovery_of.is_none())
                    && original
                        .disk
                        .operations
                        .iter()
                        .any(|o| o.tx == child && o.recovery_of == Some(parent)),
                "MIGRATION_TRACE_MATCHED_CHILD_ASSOCIATION",
            );
            need(
                original
                    .disk
                    .operations
                    .iter()
                    .any(|o| o.recovery_of.is_some()),
                "MIGRATION_GENUINE_CHILD_REQUIRED",
            );
        }
        let before = original.disk.clone(); // private in memory only
        let (oldanchor, oldcipher) = ok(
            original.store.migration_snapshot(),
            "MIGRATION_OLD_EXACT_SNAPSHOT",
        );
        need(
            matches!(
                Wallet::open(&config.wallet_dir, &config.keyring_dir),
                Err(crate::WalletError::Busy)
            ),
            "MIGRATION_OLD_WRITER_EXCLUSION",
        );
        drop(original);
        let mut locked = ok(
            LockedLegacySource::open(&config.wallet_dir, &config.keyring_dir),
            "MIGRATION_ORIGINAL_SOURCE",
        );
        let identity = ok(
            locked.prepare_wallet_identity(),
            "MIGRATION_EXISTING_IDENTITY",
        );
        let objects = config.wallet_dir.join("indexed-objects-v2");
        for dir in [objects.clone(), objects.join("objects")] {
            if dir.exists() {
                ok(
                    crate::secret_store::private_dir(&dir),
                    "MIGRATION_PRIVATE_OBJECT_DIRECTORY",
                );
            } else {
                ok(
                    crate::secret_store::create_private_dir(&dir),
                    "MIGRATION_PRIVATE_OBJECT_DIRECTORY",
                );
            }
        }
        let derived = ok(Config::read(&c.derived_config.path), "MIGRATION_CONFIG");
        let genesis = ok(
            derived.bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), timeout()),
            "MIGRATION_REAL_CONTEXT",
        );
        let context = Context {
            network: genesis.ledger().context().network,
            config: genesis.ledger().context().config,
            profile: genesis.ledger().context().profile,
            genesis: genesis.ledger().genesis_hash(),
        };
        need(
            matches!(
                OpenedJointHead::open_for_migration(
                    &config.keyring_dir,
                    &objects.join("objects"),
                    context,
                    identity,
                    hash(&oldanchor)
                ),
                Err(cec_abci::joint_head::Error::Busy)
            ),
            "MIGRATION_OLD_LEASE_EXCLUDES_NEW_WRITER",
        );
        let source = ok(locked.release(), "MIGRATION_OLD_LEASE_RELEASE");
        need(
            source.disk_data() == &before
                && source.original_anchor() == oldanchor
                && source.original_ciphertext() == oldcipher.as_slice(),
            "MIGRATION_SOURCE_RACE_REFUSAL",
        );
        let wrapping = hash(&zeroize::Zeroizing::new(read(
            &config.keyring_dir.join("identity.txt"),
            4096,
        )));
        // Evidence dir and public history cache are new DATA paths prepared by helper.
        for boundary in ["object", "manifest", "head"] {
            kill(&p, index, boundary);
            if boundary != "head" {
                let reopened = ok(
                    Wallet::open(&config.wallet_dir, &config.keyring_dir),
                    "MIGRATION_PRESELECT_REOPEN",
                );
                need(
                    reopened.disk == before,
                    "MIGRATION_PRESELECT_EXACT_PRIVATE_HISTORY",
                );
                let (a, b) = ok(
                    reopened.store.migration_snapshot(),
                    "MIGRATION_PRESELECT_SNAPSHOT",
                );
                need(
                    a == oldanchor && b.as_slice() == oldcipher.as_slice(),
                    "MIGRATION_PRESELECT_BYTE_IDENTITY",
                );
                drop(reopened);
            } else {
                need(
                    Wallet::open(&config.wallet_dir, &config.keyring_dir).is_err(),
                    "MIGRATION_LEGACY_FORMAT_FENCE",
                );
            }
        }
        compare(c, &source);
        admit(&p, c, false);
        compare(c, &source);
        need(
            hash(&zeroize::Zeroizing::new(read(
                &config.keyring_dir.join("identity.txt"),
                4096,
            ))) == wrapping,
            "MIGRATION_NO_FRESH_WRAPPING_IDENTITY",
        );
        publish_result(
            &c.evidence.join("result.json"),
            &serde_json::json!({"schema":"cec-llwr-populated-migration-case-v1","status":"COMPONENT_PASS","label":c.label,"height":c.height,"state_hash_hex":c.state_hash,"native_tip_hex":c.native_tip,"nonempty_operations":before.operations.len(),"nonempty_receipts":before.receipts.len(),"genuine_child_associations":before.operations.iter().filter(|o|o.recovery_of.is_some()).count(),"retained_invalidations":before.operations.iter().filter(|o|o.invalidated.is_some()).count(),"invalidation_scope":if before.operations.iter().any(|o|o.invalidated.is_some()){"GENUINE_PRESENT_EXACT_PRESERVED"}else{"NOT_PRESENT_NOT_QUALIFIED"},"actual_sigkill_boundaries":3,"exact_source_bytes":true,"old_and_new_writer_exclusion":true,"warm_idempotent":true,"no_new_monetary_effects":true,"no_new_signing":true}),
        ); // warm idempotence, no rewind
    }
}
#[test]
#[ignore = "Original baseline wallets; prospectively charged offline component only"]
fn genuine_populated_legacy_migration_exact_history_and_sigkill() {
    qualify_selected_original_cases(&[0, 1]);
}

#[test]
#[ignore = "Untested ORIGINAL heal only; never rerun the already migrated ordinary wallet"]
fn genuine_populated_recovery_legacy_migration_exact_history_and_sigkill() {
    qualify_selected_original_cases(&[1]);
}

#[test]
#[ignore = "Parent-owned actual migration SIGKILL child only"]
fn genuine_populated_migration_child() {
    let index: usize = ok(
        ok(std::env::var("CEC_LLWR_MIGRATION_CASE"), "MIGRATION_CASE").parse(),
        "MIGRATION_CASE",
    );
    let boundary = ok(
        std::env::var("CEC_LLWR_MIGRATION_BOUNDARY"),
        "MIGRATION_BOUNDARY",
    );
    let point = match boundary.as_str() {
        "object" => Failpoint::KillObjectDurable,
        "manifest" => Failpoint::KillManifestDurable,
        "head" => Failpoint::KillHeadDurable,
        _ => panic!("MIGRATION_BOUNDARY"),
    };
    let fd: i32 = ok(
        ok(
            std::env::var("CEC_LLWR_MIGRATION_RECEIPT_FD"),
            "MIGRATION_FD",
        )
        .parse(),
        "MIGRATION_FD",
    );
    need(fd >= 3, "MIGRATION_FD");
    // Inherit only across the parent->fault-child exec. Future Config/native
    // children must not retain the writer and delay receipt EOF after SIGKILL.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    need(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
        "MIGRATION_RECEIPT_CLOEXEC",
    );
    let writer = unsafe { File::from_raw_fd(fd) };
    need(
        ok(writer.metadata(), "MIGRATION_PIPE").mode() & libc::S_IFMT == libc::S_IFIFO,
        "MIGRATION_REAL_PIPE",
    );
    let p = load(); // receipt is CLOEXEC before any configuration/native work
    need(index < p.cases.len(), "MIGRATION_CASE_BOUND");
    IndexedStore::set_crash_receipt(writer);
    IndexedStore::fail_next_joint_migration(point);
    admit(&p, &p.cases[index], true);
    panic!("MIGRATION_REAL_KILL_NOT_REACHED");
}
