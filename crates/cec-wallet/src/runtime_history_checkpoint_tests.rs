//! Finite transport + genuine native/common replay; no signing state is used.
use super::*;
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_api::checkpoints::{Checkpoint, Operation, Page, Replay};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Read},
    os::unix::fs::DirBuilderExt,
};

struct PublicServer {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Vec<(usize, usize)>>>,
}
impl PublicServer {
    fn new(history: PathBuf, binary: bool) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut sizes = Vec::new();
            while !stopped.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(e) => panic!("PUBLIC_ACCEPT_{:?}", e.kind()),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut input = BufReader::new(&mut stream);
                let mut length = None;
                let mut accept = false;
                let mut total = 0;
                loop {
                    let mut line = String::new();
                    assert!(input.read_line(&mut line).unwrap() > 0);
                    total += line.len();
                    assert!(total <= 8192);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = Some(v.trim().parse::<usize>().unwrap());
                    }
                    if let Some(v) = line.strip_prefix("accept: ") {
                        assert_eq!(v.trim(), cec_api::checkpoints::ACCEPT);
                        accept = true;
                    }
                }
                assert!(accept, "TYPED_ACCEPT_MISSING");
                let length = length.filter(|n| *n <= 4096).unwrap();
                let mut raw = vec![0; length];
                input.read_exact(&mut raw).unwrap();
                drop(input);
                let request: Request = serde_json::from_slice(&raw).unwrap();
                let operation = Operation::from_request(&request).unwrap();
                let Operation::Stream { from_height, limit } = operation else {
                    panic!("PUBLIC_OPERATION")
                };
                let mut records = Vec::new();
                let mut next = from_height;
                while next <= 3 && records.len() < usize::from(limit) {
                    // Transport replay fields are deliberately only DATA; native
                    // signatures and the common evaluator authenticate the files.
                    records.push(Checkpoint {
                        height: next,
                        block: fs::read(history.join(format!("block-{next}.json")))
                            .unwrap()
                            .into(),
                        commit: fs::read(history.join(format!("commit-{next}.json")))
                            .unwrap()
                            .into(),
                        replay: Some(Replay {
                            state_hash: [0; 32],
                            root: [0; 32],
                            tree_size: 0,
                            engine_block_hash: [0; 32],
                        }),
                    });
                    next += 1;
                }
                let legacy = Page {
                    checkpoints: records.clone(),
                    next_height: next,
                    tip_height: 3,
                }
                .into_json(operation)
                .unwrap();
                let legacy = serde_json::to_vec(&cec_api::Response::success(legacy)).unwrap();
                let framed = cec_api::checkpoints::encode(
                    operation,
                    Ok(Page {
                        checkpoints: records,
                        next_height: next,
                        tip_height: 3,
                    }),
                )
                .unwrap();
                sizes.push((legacy.len(), framed.len()));
                let (content, body) = if binary {
                    (cec_api::checkpoints::MEDIA_TYPE, framed)
                } else {
                    ("application/json", legacy)
                };
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: {content}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",body.len()).unwrap();
                stream.write_all(&body).unwrap();
            }
            sizes
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }
    fn finish(&mut self) -> Vec<(usize, usize)> {
        self.stop.store(true, Ordering::Release);
        self.thread.take().unwrap().join().unwrap()
    }
}
impl Drop for PublicServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

#[test]
#[ignore = "genuine signed three-height public fixture and exact pinned observer required"]
fn genuine_checkpoint_representations_preserve_files_and_native_replay() {
    let fixture = PathBuf::from(std::env::var_os("CEC_PHASE3_SIGNED_PUBLIC_ROOT").unwrap());
    let helper = PathBuf::from(std::env::var_os("CEC_PHASE3_OBSERVER").unwrap());
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/efficiency-phase3/history")
        .join(format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let source = root.join("public-lexical");
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    let metadata: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.join("cec-fixture.json")).unwrap()).unwrap();
    let config: [u8; 32] = hex::decode(metadata["config_hash_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let expected: [u8; 32] = hex::decode(metadata["final_state_hash_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let engine = fixture.join("engine-genesis.json");
    let genesis = ApplicationGenesis::load(
        &helper,
        &engine,
        Sha256::digest(fs::read(&engine).unwrap()).into(),
        config,
        cec_crypto::ProfileArtifacts::embedded(),
    )
    .unwrap();
    // Only lexical whitespace changes: these original public RPC response bytes
    // must survive both formats, and still authenticate natively.
    for height in 1..=3 {
        for kind in ["block", "commit"] {
            let mut bytes = vec![b' ', b'\n'];
            bytes.extend(
                fs::read(fixture.join("nine").join(format!("{kind}-{height}.json"))).unwrap(),
            );
            bytes.extend_from_slice(b"\n  ");
            fs::write(source.join(format!("{kind}-{height}.json")), bytes).unwrap();
        }
    }
    let mut results = Vec::new();
    let mut prior_files: Option<Vec<Vec<u8>>> = None;
    for binary in [false, true] {
        for snapshot in [false, true] {
            let label = format!(
                "{}-{}",
                if binary { "binary" } else { "json" },
                if snapshot { "snapshot" } else { "suffix" }
            );
            let cache = root.join(&label);
            fs::DirBuilder::new().mode(0o700).create(&cache).unwrap();
            let mut server = PublicServer::new(source.clone(), binary);
            let cfg = HistoryConfig {
                address: server.address,
                private_network: None,
                cache: cache.clone(),
                request_timeout: Duration::from_secs(5),
            };
            let deadline = Instant::now() + Duration::from_secs(90);
            let cancel = Arc::new(AtomicBool::new(false));
            let (work, held) = if snapshot {
                let mut work = HistoryWork::default();
                let mut data = S23DataWork::default();
                assert_eq!(
                    s23_snapshot_data(&cfg, 0, &cancel, deadline, &mut work, &mut data).unwrap(),
                    3
                );
                (work, None)
            } else {
                let result = download_suffix_budgeted(&cfg, 0, 3, cancel.clone(), deadline, None)
                    .map_err(|f| f.error)
                    .unwrap();
                assert_eq!(result.target_height, 3);
                assert!(matches!(acquire(&cfg), Err(HistoryError::Busy)));
                (result.work, Some(result))
            };
            let sizes = server.finish();
            assert_eq!(
                work.binary_responses,
                if binary { sizes.len() as u64 } else { 0 }
            );
            assert_eq!(
                work.legacy_json_responses,
                if binary { 0 } else { sizes.len() as u64 }
            );
            assert_eq!(
                work.binary_response_body_bytes,
                if binary {
                    sizes.iter().map(|x| x.1 as u64).sum()
                } else {
                    0
                }
            );
            assert_eq!(work.response_json_bytes == 0, binary);
            let files = (1..=3)
                .flat_map(|height| {
                    ["block", "commit"]
                        .into_iter()
                        .map(move |kind| format!("{kind}-{height}.json"))
                })
                .map(|name| {
                    let bytes = fs::read(cache.join(&name)).unwrap();
                    assert_eq!(bytes, fs::read(source.join(name)).unwrap());
                    bytes
                })
                .collect::<Vec<_>>();
            if let Some(prior) = &prior_files {
                assert_eq!(prior, &files);
            } else {
                prior_files = Some(files);
            }
            assert_eq!(
                VerifiedReplay::replay_until(&genesis, &helper, &engine, &cache, 3, deadline)
                    .unwrap()
                    .ledger()
                    .state_hash(),
                expected
            );
            drop(held);
            drop(acquire(&cfg).unwrap());
            if binary && snapshot {
                let path = cache.join("commit-3.json");
                let mut value: serde_json::Value =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                let result = if value.get("result").is_some() {
                    &mut value["result"]
                } else {
                    &mut value
                };
                let signature = result["signed_header"]["commit"]["signatures"][0]["signature"]
                    .as_str()
                    .unwrap();
                let mut signature = cec_api::decode(signature, 64).unwrap();
                signature[0] ^= 1;
                result["signed_header"]["commit"]["signatures"][0]["signature"] =
                    cec_api::encode(&signature).into();
                fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
                assert!(
                    VerifiedReplay::replay_until(&genesis, &helper, &engine, &cache, 3, deadline)
                        .is_err()
                );
            }
            results.push(serde_json::json!({"case":label,"work":work,"actual_response_lengths_json_binary":sizes}));
        }
    }
    fs::write(
        root.join("results.json"),
        serde_json::to_vec_pretty(&results).unwrap(),
    )
    .unwrap();
    println!(
        "P3_1_GENUINE_PASS representations=2 consumers=2 heights=3 exact_files=6 native_replays=4 authenticated_tamper_refused=1"
    );
}
