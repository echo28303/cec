//! DATA presentation checks and an opt-in, two-phase public-only native audit.
use super::*;
use crate::{
    genesis::EngineAppState,
    nam_fixtures::{self as fixture, financial_handover},
};
use cec_crypto::NativeCrypto;
use cec_ledger::staking::Power;
use cec_nam::note::FieldBytes;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

const HELPER_SHA: &str = "2f94330386657511e1bf07ecbbce17726f3cbf947db7161cc6b42dc4e179d878";

fn arguments(
    candidate: &Path,
    sha: &str,
    config: &str,
    helper: &Path,
    profile: &Path,
) -> Vec<String> {
    [
        "--audit-dpos-native-genesis".into(),
        "--genesis".into(),
        candidate.display().to_string(),
        "--genesis-sha256".into(),
        sha.into(),
        "--config-hash".into(),
        config.into(),
        "--native-helper".into(),
        helper.display().to_string(),
        "--profile".into(),
        profile.display().to_string(),
    ]
    .into()
}

fn data_arguments() -> Vec<String> {
    arguments(
        Path::new("candidate"),
        &"ab".repeat(32),
        &"cd".repeat(32),
        Path::new("helper"),
        Path::new("profile"),
    )
}

#[test]
fn exact_mode_parser_and_existing_mode_separation() {
    let base = data_arguments();
    let groups = [
        &base[0..1],
        &base[1..3],
        &base[3..5],
        &base[5..7],
        &base[7..9],
        &base[9..11],
    ];
    fn permutations(groups: &[&[String]], used: &mut [bool; 6], out: &mut Vec<String>) {
        if used.iter().all(|used| *used) {
            assert!(NodeOptions::parse(out.clone().into_iter()).is_ok());
            return;
        }
        for i in 0..6 {
            if !used[i] {
                used[i] = true;
                let length = out.len();
                out.extend_from_slice(groups[i]);
                permutations(groups, used, out);
                out.truncate(length);
                used[i] = false;
            }
        }
    }
    permutations(&groups, &mut [false; 6], &mut vec![]);
    // The five common valued options remain valid ordinary startup input.
    let ordinary = NodeOptions::parse(base[1..].iter().cloned()).unwrap();
    assert!(!ordinary.audit_dpos_native_genesis);
    for missing in 1..6 {
        let bad = groups
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .flat_map(|(_, group)| group.iter().cloned());
        assert!(NodeOptions::parse(bad).is_err());
    }
    for group in groups {
        let mut bad = base.clone();
        bad.extend_from_slice(group);
        assert!(NodeOptions::parse(bad.into_iter()).is_err());
    }
    for extra in [
        vec!["--audit-dpos-genesis"],
        vec!["--nam-genesis", "x"],
        vec!["--create"],
        vec!["--inspect"],
        vec!["--replay"],
        vec!["--s07-client-observe"],
        vec!["--s07-development"],
        vec!["--create-client-guard"],
        vec!["--recover-client-guard"],
        vec!["--store", "x"],
        vec!["--identity", "x"],
        vec!["--listen", "127.0.0.1:1"],
        vec!["--engine-rpc", "x"],
        vec!["--blocks", "x"],
        vec!["--height", "1"],
        vec!["--dpos-local-authorization", "x"],
        vec!["--trusted-header", "x"],
        vec!["--client-guard", "x"],
        vec!["--force"],
        vec!["--self-pin"],
        vec!["--trusted", "true"],
        vec!["--output", "x"],
        vec!["positional"],
        vec!["--unknown"],
    ] {
        let mut bad = base.clone();
        bad.extend(extra.iter().map(|s| s.to_string()));
        assert!(NodeOptions::parse(bad.into_iter()).is_err(), "{extra:?}");
    }
    for index in [2, 4, 6, 8, 10] {
        for value in ["", "--inspect"] {
            let mut bad = base.clone();
            bad[index] = value.into();
            assert!(NodeOptions::parse(bad.into_iter()).is_err());
        }
    }
    for index in [4, 6] {
        for value in ["a".repeat(63), "AA".repeat(32), "gg".repeat(32)] {
            let mut bad = base.clone();
            bad[index] = value;
            assert!(NodeOptions::parse(bad.into_iter()).is_err());
        }
    }
    let mut bad = base;
    bad.pop();
    assert!(NodeOptions::parse(bad.into_iter()).is_err());
    assert!(
        NodeOptions::parse(
            [
                "--audit-dpos-genesis",
                "--nam-genesis",
                "candidate",
                "--profile",
                "profile"
            ]
            .into_iter()
            .map(String::from)
        )
        .is_ok()
    );
    for mode in ["--create", "--inspect", "--replay"] {
        assert!(NodeOptions::parse([mode.to_string()].into_iter()).is_ok());
    }
}

// Unauthenticated DATA, used only at the report's presentation boundary.
fn data_powers() -> Vec<Power> {
    (1..=4)
        .map(|i| Power {
            pool: [i; 32],
            consensus: [i + 4; 32],
            power: (1u64 << 53) + u64::from(i),
        })
        .collect()
}

fn data_report() -> NativeGenesisAudit {
    NativeGenesisAudit {
        schema: "cec-dpos-native-genesis-audit-v1",
        status: "AUTHENTICATED_CLOSED_DPOS_NATIVE_GENESIS",
        engine_genesis_sha256_hex: "ab".repeat(32),
        context: ContextReport {
            chain_id: "cec0-data".into(),
            config_hash_hex: "01".repeat(32),
            descriptor_id_hex: "02".repeat(32),
            artifact_id_hex: "03".repeat(32),
            bootstrap_hex: "04".repeat(32),
            genesis_hex: "05".repeat(32),
            proof_hex: "06".repeat(32),
            policy_hex: "07".repeat(32),
            local_profile_hex: "08".repeat(32),
        },
        initial_height: "1".into(),
        authority: project_authority(&data_powers()).unwrap(),
    }
}

#[test]
fn data_exact_shape_order_precision_count_and_output_bounds() {
    let mut report = data_report();
    let rows = (1..=4u8)
        .map(|i| {
            format!(
                "{{\"pool_id_hex\":\"{}\",\"consensus_key_hex\":\"{}\",\"initial_power\":\"{}\"}}",
                hex::encode([i; 32]),
                hex::encode([i + 4; 32]),
                (1u64 << 53) + u64::from(i)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let expected = format!(
        concat!(
            "{{\"schema\":\"cec-dpos-native-genesis-audit-v1\",\"status\":\"AUTHENTICATED_CLOSED_DPOS_NATIVE_GENESIS\",",
            "\"engine_genesis_sha256_hex\":\"{}\",\"context\":{{\"chain_id\":\"cec0-data\",\"config_hash_hex\":\"{}\",",
            "\"descriptor_id_hex\":\"{}\",\"artifact_id_hex\":\"{}\",\"bootstrap_hex\":\"{}\",\"genesis_hex\":\"{}\",",
            "\"proof_hex\":\"{}\",\"policy_hex\":\"{}\",\"local_profile_hex\":\"{}\"}},\"initial_height\":\"1\",\"authority\":[{}]}}\n"
        ),
        "ab".repeat(32),
        "01".repeat(32),
        "02".repeat(32),
        "03".repeat(32),
        "04".repeat(32),
        "05".repeat(32),
        "06".repeat(32),
        "07".repeat(32),
        "08".repeat(32),
        rows
    );
    assert_eq!(report.document().unwrap(), expected.as_bytes());
    let mut written = vec![];
    report.write_to(&mut written).unwrap();
    assert_eq!(written, expected.as_bytes());
    let powers = data_powers();
    assert!(project_authority(&[]).is_err());
    assert!(project_authority(&powers[..3]).is_err());
    let mut bad = powers.clone();
    bad.push(powers[3]);
    assert!(project_authority(&bad).is_err());
    bad = powers.clone();
    bad.swap(0, 1);
    assert!(project_authority(&bad).is_err());
    bad = powers.clone();
    bad[1].pool = bad[0].pool;
    assert!(project_authority(&bad).is_err());
    bad = powers.clone();
    bad[1].consensus = bad[0].consensus;
    assert!(project_authority(&bad).is_err());
    // Valid u64 above 2^53 and the maintained native per-row range.
    let mut edge = powers;
    edge[0].power = i64::MAX as u64 / 8;
    assert_eq!(
        project_authority(&edge).unwrap()[0].initial_power,
        edge[0].power.to_string()
    );
    let document_size = report.document().unwrap().len() - 1;
    report
        .context
        .chain_id
        .push_str(&"x".repeat(MAX_DOCUMENT_BYTES - document_size));
    assert_eq!(report.document().unwrap().len(), MAX_DOCUMENT_BYTES + 1);
    report.context.chain_id.push('x');
    let mut empty = vec![];
    assert!(report.write_to(&mut empty).is_err());
    assert!(empty.is_empty());
}

#[test]
fn data_write_and_flush_errors_remain_failures() {
    struct FailedOutput {
        written: usize,
        fail_flush: bool,
    }
    impl Write for FailedOutput {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.written > 0 && !self.fail_flush {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let n = if self.fail_flush {
                bytes.len()
            } else {
                bytes.len().min(17)
            };
            self.written += n;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }
    for fail_flush in [false, true] {
        let mut output = FailedOutput {
            written: 0,
            fail_flush,
        };
        assert!(data_report().write_to(&mut output).is_err());
        assert!(output.written > 0);
    }
}

fn random_id() -> [u8; 32] {
    let mut bytes = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes
}
fn fresh_key() -> SigningKey {
    let mut seed = random_id();
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}
fn root() -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os("CEC_S11_P2_ROOT")
            .expect("explicit retained public fixture root required"),
    );
    assert!(path.is_absolute());
    path
}
fn helper() -> PathBuf {
    let path =
        PathBuf::from(std::env::var_os("CEC_S11_P2_HELPER").expect("preverified helper required"));
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(&path).unwrap())),
        HELPER_SHA
    );
    path
}
fn private_file(path: &Path) -> fs::File {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
}
fn save(path: &Path, bytes: &[u8]) {
    let mut file = private_file(path);
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}
fn save_json(path: &Path, value: &Value) {
    save(path, &serde_json::to_vec(value).unwrap());
}
fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn pins(trust: &cec_ledger::InitializationTrust) -> Value {
    json!({"schema":"cec-nam-initialization-trust-v1","genesis_artifact":hex::encode(trust.genesis.artifact),"proof":hex::encode(trust.genesis.proof),"policy":hex::encode(trust.genesis.policy),"descriptor":hex::encode(trust.descriptor)})
}
fn profile(path: &Path, f: &fixture::Fixture) {
    fs::create_dir(path).unwrap();
    save(
        &path.join("nam-parameters.bin"),
        f.artifacts.parameter_bytes(),
    );
    save(&path.join("nam-verifier.bin"), f.artifacts.verifier_bytes());
    save(
        &path.join("Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    save_json(&path.join("initialization-trust.json"), &pins(&f.trust));
}

fn native_wrapper(ledger: &cec_ledger::Ledger) -> Value {
    // The existing protobuf serde representation supplies the native base64 key.
    use tendermint_proto::v0_38::crypto::public_key::Sum;
    let app = EngineAppState {
        network_descriptor: ledger.descriptor().bytes().to_vec(),
        nam_genesis: ledger.descriptor().nam_genesis().bytes().to_vec(),
        config_hash: ledger.context().config,
    };
    json!({
        "genesis_time":"1970-01-01T00:01:40.000000123Z", "chain_id":ledger.chain_id(), "initial_height":"1",
        "consensus_params":{
            "block":{"max_bytes":"33554432","max_gas":"-1"},
            "evidence":{"max_age_duration":"172800000000000","max_age_num_blocks":"100000","max_bytes":"1048576"},
            "validator":{"pub_key_types":["ed25519"]}, "version":{"app":"0"},
            "abci":{"vote_extensions_enable_height":"0"}
        },
        "validators":ledger.staking().unwrap().authority_at(1).unwrap().iter().map(|p| {
            let encoded = serde_json::to_value(Sum::Ed25519(p.consensus.to_vec())).unwrap();
            json!({"address":hex::encode_upper(&Sha256::digest(p.consensus)[..20]),
                "pub_key":encoded,
                "power":p.power.to_string(),"name":""})
        }).collect::<Vec<_>>(),
        "app_hash":hex::encode_upper(ledger.state_hash()),
        "app_state":serde_json::from_slice::<Value>(&app.encode().unwrap()).unwrap()
    })
}

#[test]
#[ignore = "one fresh genuine owner-proof fixture; explicit root/helper and bounded selection"]
fn prepare_genuine_native_fixture() {
    let _ = helper(); // Resolve the exact available executable before proof work.
    let root = root();
    fs::create_dir(&root).expect("fresh-only fixture root must not exist");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let public_root = root.join("public");
    fs::create_dir(&public_root).unwrap();
    let started = Instant::now();
    let native = std::array::from_fn::<_, 4, _>(|_| fresh_key());
    let cec = std::array::from_fn::<_, 4, _>(|_| fresh_key());
    let public = cec.each_ref().map(|key| key.verifying_key().to_bytes());
    let operators = std::array::from_fn::<_, 4, _>(|_| fresh_key());
    let finalizer = fresh_key();
    let mut secret = random_id();
    secret[30..].fill(0);
    secret[0] |= 1;
    let bond_secret = FieldBytes::new(secret).unwrap();
    secret.fill(0);
    let keys = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret,
        network: random_id(),
    };
    let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
    let (mut f, _) =
        financial_handover::fixture_with_operational_entry_keys(&public, artifacts, &native, &keys);
    // Retain the correctly pinned original P4 descriptor as the unsupported candidate.
    let original = f.ledger(&NativeCrypto::new());
    let unsupported = native_wrapper(&original);
    save_json(&public_root.join("unsupported-native.json"), &unsupported);
    profile(&public_root.join("unsupported-profile"), &f);
    let unsupported_config = hex::encode(original.context().config);
    drop(original);
    // Existing public-only specialization from s07_native_tests::initialize_fixture.
    let mut descriptor: Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s08-operational-entry-local-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_ledger::staking::operational_entry_profile()));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    f.descriptor = fixture::cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    let ledger = f.ledger(&NativeCrypto::new());
    assert!(!ledger.descriptor().network_admission_allowed());
    assert_eq!(ledger.staking().unwrap().config().epoch_blocks(), 5);
    let wrapper = native_wrapper(&ledger);
    let native_bytes = serde_json::to_vec(&wrapper).unwrap();
    let sha = hex::encode(Sha256::digest(&native_bytes));
    save(&public_root.join("engine-genesis.json"), &native_bytes);
    profile(&public_root.join("profile"), &f);
    let descriptor = ledger.descriptor();
    let g = descriptor.nam_genesis();
    let c = g.context();
    let powers = ledger.staking().unwrap().authority_at(1).unwrap();
    assert_eq!(powers.len(), 4);
    let expected = json!({"schema":"cec-dpos-native-genesis-audit-v1","status":"AUTHENTICATED_CLOSED_DPOS_NATIVE_GENESIS",
        "engine_genesis_sha256_hex":sha,"context":{"chain_id":ledger.chain_id(),"config_hash_hex":hex::encode(ledger.context().config),
        "descriptor_id_hex":hex::encode(cec_ledger::descriptor_digest(descriptor.bytes())),"artifact_id_hex":hex::encode(g.artifact_identity()),
        "bootstrap_hex":hex::encode(c.bootstrap),"genesis_hex":hex::encode(c.genesis),"proof_hex":hex::encode(c.proof),"policy_hex":hex::encode(c.policy),
        "local_profile_hex":hex::encode(descriptor.staking_config().unwrap().local_profile)},"initial_height":"1",
        "authority":powers.iter().map(|p|json!({"pool_id_hex":hex::encode(p.pool),"consensus_key_hex":hex::encode(p.consensus),"initial_power":p.power.to_string()})).collect::<Vec<_>>()});
    save_json(&public_root.join("expected-report.json"), &expected);
    save(
        &public_root.join("wrong-helper"),
        b"#!/bin/sh\necho wrong-capability\n",
    );
    fs::set_permissions(
        public_root.join("wrong-helper"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    save_json(
        &public_root.join("fixture-inputs.json"),
        &json!({"unsupported_config_hash_hex":unsupported_config,
        "unsupported_sha256_hex":hex::encode(Sha256::digest(serde_json::to_vec(&unsupported).unwrap()))}),
    );
    // Persist public candidates once; each has its own explicit raw-hash pin.
    for name in ["key", "power"] {
        let mut candidate = wrapper.clone();
        if name == "key" {
            let key = fresh_key().verifying_key().to_bytes();
            candidate["validators"][0]["pub_key"] = serde_json::to_value(
                tendermint_proto::v0_38::crypto::public_key::Sum::Ed25519(key.to_vec()),
            )
            .unwrap();
            candidate["validators"][0]["address"] =
                json!(hex::encode_upper(&Sha256::digest(key)[..20]));
        } else {
            candidate["validators"][0]["power"] = json!((powers[0].power + 1).to_string());
        }
        let bytes = serde_json::to_vec(&candidate).unwrap();
        save(&public_root.join(format!("wrong-{name}.json")), &bytes);
        save(
            &public_root.join(format!("wrong-{name}.sha256")),
            hex::encode(Sha256::digest(&bytes)).as_bytes(),
        );
    }
    eprintln!(
        "S11-P2 one genuine public fixture prepared in {:?}",
        started.elapsed()
    );
}

// Do not compare atime: reading public files may update it. Hashes retain exact
// file bytes; metadata retains names, types, modes and ownership, without following links.
type Snapshot = BTreeMap<PathBuf, (u32, u32, u32, Vec<u8>)>;
fn snapshot(root: &Path) -> Snapshot {
    fn walk(root: &Path, path: &Path, out: &mut Snapshot) {
        let m = fs::symlink_metadata(path).unwrap();
        let bytes = if m.is_file() {
            Sha256::digest(fs::read(path).unwrap()).to_vec()
        } else if m.file_type().is_symlink() {
            fs::read_link(path)
                .unwrap()
                .as_os_str()
                .as_encoded_bytes()
                .to_vec()
        } else {
            vec![]
        };
        out.insert(
            path.strip_prefix(root).unwrap().to_path_buf(),
            (m.mode(), m.uid(), m.gid(), bytes),
        );
        if m.is_dir() {
            for item in fs::read_dir(path).unwrap() {
                walk(root, &item.unwrap().path(), out);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn run_node(
    root: &Path,
    node: &Path,
    label: &str,
    args: &[String],
) -> (ExitStatus, Vec<u8>, String) {
    let logs = root.join("attempts");
    fs::create_dir_all(&logs).unwrap();
    fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).unwrap();
    let attempt = logs.join(format!(
        "{label}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&attempt).unwrap();
    let before = snapshot(&root.join("public"));
    let mut child = Command::new(node)
        .args(args)
        .current_dir(root.join("public"))
        .stdin(Stdio::null())
        .stdout(private_file(&attempt.join("stdout")))
        .stderr(private_file(&attempt.join("stderr")))
        .process_group(0)
        .spawn()
        .unwrap();
    let pid = child.id() as i32;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(180) {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
            let _ = child.wait();
            panic!(
                "bounded node attempt timed out; retained {}",
                attempt.display()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // wait also confirms the direct child was reaped after try_wait's cached status.
    assert_eq!(child.wait().unwrap(), status);
    let remaining = unsafe { libc::kill(-pid, 0) };
    if remaining != -1 {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    assert_eq!(remaining, -1, "native inspection child group still active");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
    assert_eq!(
        before,
        snapshot(&root.join("public")),
        "public input mutation: {label}"
    );
    let stdout = fs::read(attempt.join("stdout")).unwrap();
    let stderr = fs::read_to_string(attempt.join("stderr")).unwrap();
    eprintln!(
        "S11-P2 {label}: {status}, {:?}; retained {}",
        start.elapsed(),
        attempt.display()
    );
    (status, stdout, stderr)
}
fn refusal(root: &Path, node: &Path, label: &str, args: &[String], gate: Option<&str>) {
    let (status, stdout, stderr) = run_node(root, node, label, args);
    assert!(!status.success(), "{label}: expected refusal");
    assert!(stdout.is_empty(), "{label}: refusal emitted success bytes");
    assert!(!stderr.is_empty(), "{label}: missing diagnostic");
    if let Some(gate) = gate {
        assert!(
            stderr.contains(gate),
            "{label}: wrong refusal gate: {stderr}"
        );
    }
}

// Restore even if a refusal assertion panics, so a consumer correction can
// reuse the one completed proof fixture without repairing launch pins by hand.
struct RestorePins {
    path: PathBuf,
    bytes: Vec<u8>,
    permissions: fs::Permissions,
}
impl Drop for RestorePins {
    fn drop(&mut self) {
        fs::write(&self.path, &self.bytes).expect("restore test launch pins");
        fs::set_permissions(&self.path, self.permissions.clone())
            .expect("restore test launch pin mode");
    }
}

#[test]
#[ignore = "actual node, prepared public fixture and exact helper; no proof regeneration"]
fn genuine_node_consumer_and_refusals() {
    let root = root();
    let public = root.join("public");
    let helper = helper();
    let node = PathBuf::from(
        std::env::var_os("CEC_S11_P2_NODE").expect("actual cec-abci-node executable required"),
    );
    let expected = read_json(&public.join("expected-report.json"));
    let config = expected["context"]["config_hash_hex"].as_str().unwrap();
    let sha = expected["engine_genesis_sha256_hex"].as_str().unwrap();
    let args = arguments(
        Path::new("engine-genesis.json"),
        sha,
        config,
        &helper,
        Path::new("profile"),
    );
    let (status, stdout, stderr) = run_node(&root, &node, "success", &args);
    assert!(status.success(), "{stderr}");
    assert!(stderr.is_empty(), "success contaminated stderr: {stderr}");
    assert!(stdout.ends_with(b"\n") && !stdout.ends_with(b"\n\n"));
    assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
    assert!(stdout.len() <= MAX_DOCUMENT_BYTES + 1);
    assert_eq!(serde_json::from_slice::<Value>(&stdout).unwrap(), expected);
    let p = NamProfileFiles::load(&public.join("profile")).unwrap();
    let before = snapshot(&public);
    // Direct handler revalidates independently of the parser, before any reader/helper.
    for flag in 0..10 {
        let mut bad = NodeOptions::parse(args.clone().into_iter()).unwrap();
        match flag {
            0 => bad.audit_dpos_native_genesis = false,
            1 => bad.create = true,
            2 => bad.inspect = true,
            3 => bad.replay = true,
            4 => bad.s07_client_observe = true,
            5 => bad.s07_development = true,
            6 => bad.create_client_guard = true,
            7 => bad.recover_client_guard = true,
            8 => bad.audit_dpos_genesis = true,
            _ => {
                bad.values.insert("--store".into(), "forbidden".into());
            }
        }
        assert!(bad.audit_dpos_native_genesis(&p).is_err());
    }
    for key in [
        "--genesis",
        "--genesis-sha256",
        "--config-hash",
        "--native-helper",
        "--profile",
    ] {
        let mut bad = NodeOptions::parse(args.clone().into_iter()).unwrap();
        bad.values.remove(key);
        assert!(bad.audit_dpos_native_genesis(&p).is_err());
    }
    assert_eq!(before, snapshot(&public));
    for (label, index, value, gate) in [
        ("wrong-native-sha", 4, "00".repeat(32), "Native(Incomplete)"),
        ("wrong-config", 6, "00".repeat(32), "Contract"),
    ] {
        let mut bad = args.clone();
        bad[index] = value;
        refusal(&root, &node, label, &bad, Some(gate));
    }
    for name in ["key", "power"] {
        let independent_sha =
            fs::read_to_string(public.join(format!("wrong-{name}.sha256"))).unwrap();
        let bad = arguments(
            &public.join(format!("wrong-{name}.json")),
            &independent_sha,
            config,
            &helper,
            &public.join("profile"),
        );
        refusal(
            &root,
            &node,
            &format!("native-{name}-association"),
            &bad,
            // The fixed helper checks roster keys before emitting its contract;
            // Rust checks the independently pinned power association afterward.
            Some(if name == "key" {
                "Native(Incomplete)"
            } else {
                "Contract"
            }),
        );
    }
    let inputs = read_json(&public.join("fixture-inputs.json"));
    let bad = arguments(
        &public.join("unsupported-native.json"),
        inputs["unsupported_sha256_hex"].as_str().unwrap(),
        inputs["unsupported_config_hash_hex"].as_str().unwrap(),
        &helper,
        &public.join("unsupported-profile"),
    );
    refusal(
        &root,
        &node,
        "unsupported-correctly-pinned-profile",
        &bad,
        // The keyed helper rejects the unsupported schema/profile before output.
        Some("Native(Incomplete)"),
    );
    let pins_path = public.join("profile/initialization-trust.json");
    let good_pins = fs::read(&pins_path).unwrap();
    let restore = RestorePins {
        path: pins_path.clone(),
        bytes: good_pins.clone(),
        permissions: fs::metadata(&pins_path).unwrap().permissions(),
    };
    let mut wrong = read_json(&pins_path);
    wrong["descriptor"] = json!("00".repeat(32));
    fs::write(&pins_path, serde_json::to_vec(&wrong).unwrap()).unwrap();
    refusal(
        &root,
        &node,
        "wrong-descriptor-pin",
        &args,
        Some("Ledger(Descriptor)"),
    );
    fs::write(&pins_path, &good_pins).unwrap();
    // P1 owns the full unchanged loader matrix. Exercise representative missing/malformed pins.
    fs::remove_file(&pins_path).unwrap();
    refusal(&root, &node, "missing-profile-pins", &args, None);
    save(&pins_path, b"{");
    refusal(&root, &node, "malformed-profile-pins", &args, None);
    fs::write(&pins_path, &good_pins).unwrap();
    drop(restore);
    // Wrong bytes/capability cannot execute: the exact compiled binary lock owns refusal.
    let wrong_helper = public.join("wrong-helper");
    let mut bad = args.clone();
    bad[8] = wrong_helper.display().to_string();
    refusal(
        &root,
        &node,
        "wrong-helper-bytes-capability",
        &bad,
        Some("Native(BinaryPin)"),
    );
    let mut bad = args.clone();
    bad.extend(["--store".into(), "forbidden".into()]);
    refusal(&root, &node, "mixed-mode-process", &bad, None);
    refusal(&root, &node, "missing-audit-switch", &args[1..], None);
}
