//! Explicit L22 native workload slice: genuine fresh v3 genesis, sixteen
//! independent ordinary payments, 11,520 new signed timed checkpoints, actual
//! current protected native archive and public v3 transport restore. This
//! measures the declared sparse payment workload, never maximum CEC throughput.
use super::public_recovery::{self, Domain, Input, Source};
use super::*;
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{
    block_context::{BlockContext, ConsensusTime},
    certificate::{Certificate, Receipt as NativeReceipt, Vote},
    wire::Phase,
};
use cec_crypto::{PaymentOutput, ProfileArtifacts};
use cec_wallet::{
    CurrentWallet, PaymentRequest,
    runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
    wallet_setup::WalletSetup,
};
use ed25519_dalek::Signer;
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

fn dir(p: &Path) {
    fs::DirBuilder::new().mode(0o700).create(p).unwrap()
}
fn save(p: &Path, b: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .unwrap();
    f.write_all(b).unwrap();
    f.sync_all().unwrap()
}
fn sha(p: &Path) -> String {
    hex::encode(digest(&fs::read(p).unwrap()))
}
fn child(builder: &Path, root: &Path, test: &str, vars: &[(&str, String)], seeds: Option<&[u8]>) {
    let log = |ext: &str| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(format!("{test}.{ext}")))
            .unwrap()
    };
    let mut c = Command::new(builder);
    c.arg(format!("-test.run=^{test}$"))
        .arg("-test.timeout=1200s")
        .env_clear()
        .env("GOMAXPROCS", "4")
        .stdin(if seeds.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(log("stdout"))
        .stderr(log("stderr"))
        .process_group(0);
    for (k, v) in vars {
        c.env(k, v);
    }
    let mut c = c.spawn().unwrap();
    if let Some(s) = seeds {
        c.stdin.take().unwrap().write_all(s).unwrap();
    }
    let end = Instant::now() + Duration::from_secs(1200);
    loop {
        if let Some(status) = c.try_wait().unwrap() {
            assert!(status.success(), "PUBLIC_NATIVE_BUILDER_FAILED");
            break;
        }
        if Instant::now() >= end {
            unsafe {
                libc::kill(-(c.id() as i32), libc::SIGKILL);
            }
            let _ = c.wait();
            panic!("PUBLIC_NATIVE_BUILDER_DEADLINE")
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
fn inputs(root: &Path, prefix: &str, out: &mut Vec<Input>) {
    let mut names = fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap())
        .collect::<Vec<_>>();
    names.sort_by_key(|e| e.file_name());
    for e in names {
        let p = e.path();
        let m = fs::symlink_metadata(&p).unwrap();
        assert!(!m.file_type().is_symlink());
        let name = format!("{prefix}/{}", e.file_name().to_str().unwrap());
        if m.is_dir() {
            inputs(&p, &name, out)
        } else {
            assert!(m.is_file());
            out.push(Input {
                name,
                domain: Domain::Native,
                source: Source::File(p.clone()),
                mode: m.mode() & 0o777,
                expected_sha256: Some(digest(&fs::read(p).unwrap())),
            });
        }
    }
}

#[test]
#[ignore = "explicit L22 fresh genuine sparse native workload; CEC_ETH_PUBLIC_WORKLOAD_TEMPLATE and BUILDER required; sixteen real proofs and 11520 checkpoints"]
fn l22_fresh_native_payment_history_public_v3_recovery() {
    let template = PathBuf::from(
        std::env::var_os("CEC_ETH_PUBLIC_WORKLOAD_TEMPLATE")
            .expect("PUBLIC_WORKLOAD_TEMPLATE_REQUIRED"),
    );
    let builder = PathBuf::from(
        std::env::var_os("CEC_ETH_PUBLIC_WORKLOAD_BUILDER")
            .expect("PUBLIC_WORKLOAD_BUILDER_REQUIRED"),
    );
    assert!(template.is_absolute() && builder.is_absolute());
    let mut config: Value = serde_json::from_slice(&fs::read(&template).unwrap()).unwrap();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap();
    let root = manifest.join(".local/eth-public-policy-v1").join(format!(
        "l22-native-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)
        .unwrap();
    let source_genesis: Value =
        serde_json::from_slice(&fs::read(config["engine_genesis_file"].as_str().unwrap()).unwrap())
            .unwrap();
    let mut descriptor: Value = serde_json::from_slice(
        &hex::decode(
            source_genesis["app_state"]["network_descriptor_hex"]
                .as_str()
                .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut native_seeds = Zeroizing::new(Vec::new());
    let mut cec_seeds = Zeroizing::new(Vec::new());
    let mut public = Vec::new();
    for member in descriptor["roster"].as_array_mut().unwrap() {
        let cec = Secret::generate().unwrap();
        let native = Secret::generate().unwrap();
        cec_seeds.extend_from_slice(cec.as_bytes());
        native_seeds.extend_from_slice(native.as_bytes());
        member["cec_public_key_hex"] = json!(hex::encode(
            SigningKey::from_bytes(cec.as_bytes())
                .verifying_key()
                .to_bytes()
        ));
        member["comet_public_key_hex"] = json!(hex::encode(
            SigningKey::from_bytes(native.as_bytes())
                .verifying_key()
                .to_bytes()
        ));
        member["transport_peer_id"] = json!(
            libp2p_identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id()
                .to_string()
        );
        public.push(member["comet_public_key_hex"].clone());
    }
    assert_eq!(public.len(), 4);
    descriptor["network_nonce_hex"] = json!(hex::encode(Secret::generate().unwrap().as_bytes()));
    descriptor["schema_version"] = json!("cec-network-descriptor-v3");
    descriptor["recovery_contract"] = json!("cec-recovery-convergence-v2");
    descriptor["swap_contract"] = json!(cec_ledger::descriptor::SWAP_CONTRACT);
    descriptor["swap_fee_policy_id_hex"] = json!(hex::encode([87; 32]));
    let descriptor_raw = cec_core::cj::encode(&descriptor).unwrap();
    let d = cec_ledger::NetworkDescriptor::parse(&descriptor_raw).unwrap();
    let crypto = NativeCrypto::checked_new().unwrap();
    let wallet_path = root.join("wallet");
    let keys = root.join("keyring");
    let enrollment =
        WalletSetup::create(&wallet_path, &keys, d.network_id(), d.profile_id()).unwrap();
    let address = enrollment.receiver().unwrap();
    let receiver = cec_wallet::address::decode_address(&address, &d.network_id()).unwrap();
    let setup = Instant::now();
    let generated = cec_ledger::generate_genesis(
        &crypto,
        &d,
        &(0..16)
            .map(|_| PaymentOutput::new(receiver, 101))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut ledger = cec_ledger::Ledger::initialize(
        &crypto,
        &descriptor_raw,
        &generated.metadata,
        &generated.bundles,
    )
    .unwrap();
    let app = EngineAppState {
        network_descriptor: descriptor_raw,
        crypto_profile_descriptor: fs::read(config["crypto_profile"].as_str().unwrap()).unwrap(),
        genesis_metadata: generated.metadata,
        genesis_bundles: generated.bundles,
        config_hash: ledger.context().config,
    };
    let genesis_path = root.join("engine-genesis.json");
    let wrapper_path = root.join("wrapper-request.json");
    let wrapper = json!({"schema":"cec-llwr-backend-fairness-wrapper-v1","output":genesis_path,"chain_id":ledger.chain_id(),"app_hash_hex":hex::encode(ledger.state_hash()),"app_state":serde_json::from_slice::<Value>(&app.encode().unwrap()).unwrap(),"native_public_keys_hex":public,"empty_prefix_rows":[]});
    save(&wrapper_path, &serde_json::to_vec(&wrapper).unwrap());
    child(
        &builder,
        &root,
        "TestLLWRBackendFairnessGenesisWrapper",
        &[
            (
                "CEC_LLWR_BACKEND_FAIRNESS_WRAPPER_REQUEST",
                wrapper_path.to_str().unwrap().into(),
            ),
            (
                "CEC_LLWR_BACKEND_FAIRNESS_WRAPPER_REQUEST_SHA256",
                sha(&wrapper_path),
            ),
            (
                "CEC_LLWR_BACKEND_FAIRNESS_WRAPPER_SOURCE_SHA256",
                sha(&manifest.join("tools/engine-observer/llwr_backend_fairness_fixture_test.go")),
            ),
        ],
        None,
    );
    let profile = fs::read(config["crypto_profile"].as_str().unwrap()).unwrap();
    let lock = fs::read(config["crypto_lock"].as_str().unwrap()).unwrap();
    let vk = fs::read(config["verification_key"].as_str().unwrap()).unwrap();
    let cargo = fs::read(config["cargo_lock"].as_str().unwrap()).unwrap();
    let observer = PathBuf::from(config["native_observer"].as_str().unwrap());
    let genesis = ApplicationGenesis::load(
        &observer,
        &genesis_path,
        digest(&fs::read(&genesis_path).unwrap()),
        ledger.context().config,
        ProfileArtifacts {
            profile: Some(&profile),
            lock: Some(&lock),
            verification_key: Some(&vk),
            cargo_lock: Some(&cargo),
        },
    )
    .unwrap();
    drop(enrollment);
    let pages = root.join("public-pages");
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    config["wallet_dir"] = json!(wallet_path);
    config["keyring_dir"] = json!(keys);
    config["engine_genesis_file"] = json!(genesis_path);
    config["expected_engine_sha256"] = json!(sha(&genesis_path));
    config["expected_config_hash"] = json!(hex::encode(ledger.context().config));
    config["history_cache"] = json!(root.join("initial-history"));
    config["public_pages_v2"] = json!(pages);
    config["api_address"] = json!(listener.local_addr().unwrap().to_string());
    config["proof_threads"] = json!(2);
    let initial_cfg = root.join("initial-config.json");
    save(&initial_cfg, &serde_json::to_vec(&config).unwrap());
    RuntimeEnvironment::load(&initial_cfg)
        .unwrap()
        .initialize_fresh(&initial_cfg, 0)
        .unwrap();
    let mut wallet = CurrentWallet::open(&initial_cfg).unwrap();
    let mut payments = BTreeMap::new();
    for i in 0..16u64 {
        let submitted = wallet
            .prepare_payment(
                &crypto,
                &PaymentRequest::from_address(&address, &d.network_id(), 100).unwrap(),
            )
            .unwrap();
        payments.insert(2 + i * 720, submitted.bytes().to_vec());
    }
    let mut rows = Vec::with_capacity(11520);
    let mut monetary = 0u64;
    for height in 1..=11520 {
        let time = 1700000000 + (height - 1) * 15;
        let block = BlockContext {
            height,
            time: Some(ConsensusTime {
                seconds: time as i64,
                nanos: 0,
            }),
        };
        let mut entries = Vec::new();
        if let Some(payment) = payments.get(&height) {
            let tx = cec_crypto::transaction_id(payment);
            let certificate = |phase| {
                let votes = (0..ledger.descriptor().roster().quorum())
                    .map(|i| Vote {
                        phase,
                        tx,
                        signer: i as u32,
                        signature: SigningKey::from_bytes(
                            cec_seeds[i * 32..(i + 1) * 32].try_into().unwrap(),
                        )
                        .sign(&ledger.context().statement(phase, tx))
                        .to_bytes(),
                    })
                    .collect::<Vec<_>>();
                Certificate::collect(
                    &ledger.context(),
                    ledger.descriptor().roster(),
                    phase,
                    tx,
                    &votes,
                )
                .unwrap()
            };
            let receipt = NativeReceipt::encode(
                payment,
                &certificate(Phase::Reserve),
                &certificate(Phase::Publish),
            )
            .unwrap();
            let mut framed = Vec::new();
            cec_core::wire::put_bytes(&mut framed, &receipt).unwrap();
            entries.push(framed);
            monetary += 1;
        }
        let before = ledger.state_hash();
        let prepared = ledger
            .prepare_with_context(&crypto, block, &entries)
            .unwrap();
        ledger.activate(&prepared).unwrap();
        rows.push(json!({"schema":"cec-swap-signed-schedule-row-v1","height":height,"header_app_hash_hex":hex::encode(before),"post_app_hash_hex":hex::encode(ledger.state_hash()),"entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>(),"time_seconds":time,"time_nanos":0}));
    }
    assert_eq!(monetary, 16);
    drop(wallet);
    let history = root.join("history");
    let request = root.join("workload-request.json");
    save(&request,&serde_json::to_vec(&json!({"schema":"cec-eth-public-workload-request-v1","engine_genesis_file":genesis_path,"engine_genesis_sha256":sha(&genesis_path),"output_directory":history,"native_public_keys_hex":public,"rows":rows})).unwrap());
    child(
        &builder,
        &root,
        "TestETHPublicPolicySignedWorkload",
        &[
            (
                "CEC_ETH_PUBLIC_WORKLOAD_REQUEST",
                request.to_str().unwrap().into(),
            ),
            ("CEC_ETH_PUBLIC_WORKLOAD_REQUEST_SHA256", sha(&request)),
            (
                "CEC_ETH_PUBLIC_WORKLOAD_SOURCE_SHA256",
                sha(&manifest.join("tools/engine-observer/eth_public_workload_fixture_test.go")),
            ),
        ],
        Some(&native_seeds),
    );
    drop(native_seeds);
    drop(cec_seeds);
    let setup_ms = setup.elapsed().as_millis();
    let replay_start = Instant::now();
    let full = VerifiedReplay::replay_until(
        &genesis,
        &observer,
        &genesis_path,
        &history,
        11520,
        Instant::now() + Duration::from_secs(1800),
    )
    .unwrap();
    let full_replay_ms = replay_start.elapsed().as_millis();
    assert_eq!(full.ledger().state_hash(), ledger.state_hash());
    assert_eq!(full.ledger().burned(), 16);
    assert_eq!(full.ledger().applied().len(), 16);
    let native_bytes = (1..=11520)
        .map(|h| {
            fs::metadata(history.join(format!("block-{h}.json")))
                .unwrap()
                .len()
                + fs::metadata(history.join(format!("commit-{h}.json")))
                    .unwrap()
                    .len()
        })
        .sum::<u64>();
    assert!(native_bytes / 11520 <= 256 * 1024);
    config["wallet_dir"] = json!(wallet_path);
    config["keyring_dir"] = json!(keys);
    config["engine_genesis_file"] = json!(genesis_path);
    config["expected_engine_sha256"] = json!(sha(&genesis_path));
    config["expected_config_hash"] = json!(hex::encode(ledger.context().config));
    config["history_cache"] = json!(history);
    config["public_pages_v2"] = json!(pages);
    config["api_address"] = json!(listener.local_addr().unwrap().to_string());
    config["proof_threads"] = json!(2);
    let cfg = root.join("config.json");
    save(&cfg, &serde_json::to_vec(&config).unwrap());
    let socket_root = std::env::temp_dir().join(format!(
        "cec-public-native-{}-{}",
        std::process::id(),
        hex::encode(&d.network_id()[..4])
    ));
    dir(&socket_root);
    let env = RuntimeEnvironment::load(&cfg).unwrap();
    let protected_start = Instant::now();
    let mut wallet = CurrentWallet::open(&cfg).unwrap();
    wallet.scan(&crypto, &full).unwrap();
    drop(wallet);
    let runtime = env
        .start_until(
            &cfg,
            &socket_root.join("runtime.sock"),
            RuntimeOpenOptions::default(),
            Instant::now() + Duration::from_secs(1800),
        )
        .unwrap();
    runtime.shutdown().unwrap();
    let protected_ms = protected_start.elapsed().as_millis();
    let archive = root.join("native.archive");
    let snapshot = env
        .export_archive_locked(&cfg, &archive, Instant::now() + Duration::from_secs(1800))
        .unwrap();
    assert_eq!(snapshot.report().verified_height, 11520);
    let mut members = Vec::new();
    inputs(&keys, "native/keyring", &mut members);
    inputs(&history, "native/history", &mut members);
    members.push(Input {
        name: "native/native.archive".into(),
        domain: Domain::Native,
        source: Source::File(archive.clone()),
        mode: 0o600,
        expected_sha256: Some(digest(&fs::read(&archive).unwrap())),
    });
    members.push(Input {
        name: "native/engine-genesis.json".into(),
        domain: Domain::Native,
        source: Source::File(genesis_path.clone()),
        mode: 0o600,
        expected_sha256: Some(digest(&fs::read(&genesis_path).unwrap())),
    });
    use cec_swap_core::public_store::{RoleLease, SharedRoleBudget, Usage, WriteClass};
    let role_address =
        cec_swap_base::transaction::address_for_key(Secret::generate().unwrap().as_bytes())
            .unwrap();
    let role = RoleLease::acquire(11155111, role_address).unwrap();
    let budget = SharedRoleBudget::create(
        &root,
        &root.join("role-budget"),
        &root.join("role-budget-keyring"),
        cec_swap_core::public_policy::policy_digest(),
        Usage {
            native_bytes: 11520 * 256 * 1024,
            metadata_bytes: 1024 * 1024,
            files: 50000,
            native_heights: 11520,
            ..Usage::default()
        },
        role,
        digest(&fs::read(&genesis_path).unwrap()),
    )
    .unwrap();
    for input in &members {
        let Source::File(path) = &input.source else {
            unreachable!()
        };
        budget
            .register_file(
                path,
                Usage {
                    native_bytes: fs::metadata(path).unwrap().len(),
                    files: 1,
                    native_heights: u64::from(input.name.starts_with("native/history/block-")),
                    ..Usage::default()
                },
                WriteClass::Routine,
            )
            .unwrap();
    }
    let export_start = Instant::now();
    let original_members = members
        .iter()
        .map(|input| {
            assert!(input.mode == 0o400 || input.mode == 0o600);
            (
                input.name.clone(),
                (input.expected_sha256.unwrap(), input.mode),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let counters=public_recovery::export_with_budget(&root.join("public-export"),&root.join("export-keyring"),json!({"workload":"sixteen ordinary payments and 11520 new 15 s checkpoints","native_heights":11520,"observations":0,"snapshots":0,"policy":cec_swap_core::public_policy::policy_digest()}),members,&budget).unwrap();
    let export_ms = export_start.elapsed().as_millis();
    drop(snapshot);
    let import_start = Instant::now();
    let restored = public_recovery::import(
        &root.join("public-export"),
        &root.join("export-keyring"),
        &root.join("restored-members"),
    )
    .unwrap();
    let import_ms = import_start.elapsed().as_millis();
    assert_eq!(
        restored.counters.ciphertext_bytes,
        counters.ciphertext_bytes
    );
    // The v3 parser deliberately emits flat quarantine files. Materialize only
    // the exact captured native members into a fresh private runtime tree after
    // complete authentication, retaining their original hashes and permissions.
    let runtime_members = root.join("restored-native");
    dir(&runtime_members);
    assert_eq!(
        restored.files.len() + restored.identities.len(),
        original_members.len()
    );
    for (name, (expected, mode)) in &original_members {
        assert!(
            name == "native/native.archive"
                || name == "native/engine-genesis.json"
                || name.starts_with("native/history/")
                || name.starts_with("native/keyring/")
        );
        assert!(
            !name
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        );
        assert!(
            Path::new(name)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
        );
        let target = runtime_members.join(name);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(target.parent().unwrap())
            .unwrap();
        let bytes = if let Some(identity) = restored.identities.get(name) {
            Zeroizing::new(identity.to_vec())
        } else {
            Zeroizing::new(fs::read(restored.files.get(name).unwrap()).unwrap())
        };
        assert_eq!(digest(&bytes), *expected);
        save(&target, &bytes);
        fs::set_permissions(&target, fs::Permissions::from_mode(*mode)).unwrap();
        assert_eq!(digest(&fs::read(&target).unwrap()), *expected);
    }
    let restored_wallet = root.join("restored-wallet");
    dir(&restored_wallet);
    let restored_keys = runtime_members.join("native/keyring");
    let restored_pages = root.join("restored-public-pages");
    dir(&restored_pages);
    let restored_history = runtime_members.join("native/history");
    let restored_genesis = runtime_members.join("native/engine-genesis.json");
    let restored_archive = runtime_members.join("native/native.archive");
    let mut restored_config = config.clone();
    restored_config["wallet_dir"] = json!(restored_wallet);
    restored_config["keyring_dir"] = json!(restored_keys);
    restored_config["engine_genesis_file"] = json!(restored_genesis);
    restored_config["history_cache"] = json!(restored_history);
    restored_config["public_pages_v2"] = json!(restored_pages);
    let restored_cfg = root.join("restored-config.json");
    save(
        &restored_cfg,
        &serde_json::to_vec(&restored_config).unwrap(),
    );
    let restore_start = Instant::now();
    let restored_env = RuntimeEnvironment::load(&restored_cfg).unwrap();
    let restored_native = restored_env
        .restore_swap_archive(
            &restored_cfg,
            &restored_archive,
            Instant::now() + Duration::from_secs(1800),
        )
        .unwrap();
    assert_eq!(restored_native.verified_height, 11520);
    let restore_ms = restore_start.elapsed().as_millis();
    let repaired = root.join("repaired-public-pages");
    let repair_start = Instant::now();
    let repair = restored_env
        .repair_cache(
            &restored_cfg,
            &repaired,
            Instant::now() + Duration::from_secs(1800),
        )
        .unwrap();
    assert_eq!(repair.verified_height, 11520);
    let repair_ms = repair_start.elapsed().as_millis();
    restored_config["public_pages_v2"] = json!(repaired);
    let warm_cfg = root.join("restored-repaired-config.json");
    save(&warm_cfg, &serde_json::to_vec(&restored_config).unwrap());
    let restart_start = Instant::now();
    let restarted = restored_env
        .start_until(
            &warm_cfg,
            &socket_root.join("restored.sock"),
            RuntimeOpenOptions::default(),
            Instant::now() + Duration::from_secs(1800),
        )
        .unwrap();
    restarted.shutdown().unwrap();
    let restart_ms = restart_start.elapsed().as_millis();
    let report = json!({"schema":"cec-public-l22-native-workload-v1","status":"PASS_NATIVE_WORKLOAD_RECOVERY_SLICE_ONLY","injected_horizon_seconds":172800,"existing_prefix_heights":0,"new_heights":11520,"total_heights":11520,"ordinary_payments":16,"native_block_commit_bytes":native_bytes,"measured_combined_average_bytes":native_bytes/11520,"actual_native_archive_bytes":fs::metadata(&archive).unwrap().len(),"actual_setup_execution_ms":setup_ms,"actual_full_native_common_replay_ms":full_replay_ms,"actual_protected_current_scan_ms":protected_ms,"actual_v3_export_ms":export_ms,"actual_v3_import_ms":import_ms,"actual_native_inner_restore_ms":restore_ms,"actual_native_cache_repair_ms":repair_ms,"actual_restored_runtime_restart_ms":restart_ms,"encrypted_bundle_counters":counters,"live_role_usage":budget.usage().unwrap(),"workload_limit":"Sparse ordinary payment workload only; maximum 256 KiB average and complete per-role ETH engine restore not qualified by this selector","observer_sha256":sha(&observer),"builder_sha256":sha(&builder),"genesis_sha256":sha(&genesis_path),"request_sha256":sha(&request)});
    save(
        &root.join("measurement.json"),
        &serde_json::to_vec_pretty(&report).unwrap(),
    );
    println!(
        "L22_NATIVE_MEASUREMENT {}",
        root.join("measurement.json").display()
    );
    drop(listener);
    drop(full);
}
