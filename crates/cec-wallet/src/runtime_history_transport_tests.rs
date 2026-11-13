//! Structural current-checkpoint HTTP/cache regressions; not monetary history.
#[cfg(test)]
mod tests {
    use super::super::*;
    use cec_api::{Code, Request, Response};
    use rand_core::RngCore;
    use std::{
        fs::{self, DirBuilder, File},
        io::{BufRead, BufReader, Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        sync::{
            Arc, Barrier, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };
    struct Server {
        address: SocketAddr,
        stop: Arc<AtomicBool>,
        requested: Arc<Mutex<Vec<u64>>>,
        busy_responses: Arc<AtomicUsize>,
        busy_heights: Arc<Mutex<std::collections::BTreeSet<u64>>>,
        thread: Option<JoinHandle<()>>,
    }
    impl Server {
        fn new(tip: u64, payload: usize, malformed: bool) -> Self {
            Self::with_reply_cancellation(tip, payload, malformed, None)
        }
        fn with_reply_cancellation(
            tip: u64,
            payload: usize,
            malformed: bool,
            cancel: Option<Arc<AtomicBool>>,
        ) -> Self {
            Self::with_behavior(tip, payload, malformed, cancel, Vec::new(), false, None)
        }
        fn with_behavior(
            tip: u64,
            payload: usize,
            malformed: bool,
            cancel: Option<Arc<AtomicBool>>,
            codes: Vec<Option<Code>>,
            repeat_last: bool,
            reader_limit: Option<usize>,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let requested = Arc::new(Mutex::new(Vec::new()));
            let thread_stop = stop.clone();
            let seen = requested.clone();
            let active_readers = Arc::new(AtomicUsize::new(0));
            let busy_responses = Arc::new(AtomicUsize::new(0));
            let busy_heights = Arc::new(Mutex::new(std::collections::BTreeSet::new()));
            let refused_heights = busy_heights.clone();
            let refused = busy_responses.clone();
            // Fixed-size synthetic payload; fresh HTTP codec reads/writes happen
            // for every checkpoint. No sparse-file/counter-only approximation.
            let block = vec![0x5a; payload];
            let commit = b"STRUCTURAL_UNSIGNED_COMMIT".to_vec();
            let thread = thread::spawn(move || {
                let mut request_index = 0;
                let mut workers = Vec::new();
                while !thread_stop.load(Ordering::Acquire) {
                    let (mut stream, _) = match listener.accept() {
                        Ok(connection) => connection,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                            continue;
                        }
                        Err(_) => break,
                    };
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let code = match codes.get(request_index) {
                        Some(code) => *code,
                        None if repeat_last => codes.last().copied().flatten(),
                        None => None,
                    };
                    request_index += 1;
                    let (seen, active_readers, refused, refused_heights, cancel, block, commit) = (
                        seen.clone(),
                        active_readers.clone(),
                        refused.clone(),
                        refused_heights.clone(),
                        cancel.clone(),
                        block.clone(),
                        commit.clone(),
                    );
                    let mut reply = move || {
                        let request = read_request(&mut stream);
                        let operation = request
                            .as_ref()
                            .and_then(cec_api::checkpoints::Operation::from_request);
                        let response = match request {
                            Some(Request::StreamCheckpoints {
                                from_height,
                                limit: 1,
                            }) => {
                                seen.lock().unwrap().push(from_height);
                                // Exercise a real reply arriving after cancellation,
                                // rather than cancelling before the HTTP request.
                                if let Some(cancel) = &cancel {
                                    cancel.store(true, Ordering::Release);
                                }
                                let admitted = reader_limit.is_none_or(|limit| {
                                    active_readers
                                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                                            (n < limit).then_some(n + 1)
                                        })
                                        .is_ok()
                                });
                                let code = code.or((!admitted).then_some(Code::Busy));
                                let response = if let Some(code) = code {
                                    if code == Code::Busy {
                                        refused.fetch_add(1, Ordering::Relaxed);
                                        refused_heights.lock().unwrap().insert(from_height);
                                    }
                                    Err(code)
                                } else {
                                    // Structural two-reader service pressure. The node's
                                    // real storage_read permit regression is separate.
                                    if reader_limit.is_some() {
                                        thread::sleep(Duration::from_millis(25));
                                    }
                                    let checkpoints = if from_height > tip {
                                        Vec::new()
                                    } else {
                                        vec![cec_api::checkpoints::Checkpoint {
                                            height: from_height,
                                            block: block.into(),
                                            commit: commit.into(),
                                            replay: cec_api::checkpoints::Replay {
                                                state_hash: [1; 32],
                                                root: [2; 32],
                                                tree_size: 0,
                                                engine_block_hash: [3; 32],
                                            },
                                        }]
                                    };
                                    Ok(cec_api::checkpoints::Page {
                                        next_height: from_height
                                            + u64::from(!checkpoints.is_empty()),
                                        tip_height: tip,
                                        checkpoints,
                                    })
                                };
                                if admitted && reader_limit.is_some() {
                                    active_readers.fetch_sub(1, Ordering::AcqRel);
                                }
                                response
                            }
                            _ => Err(Code::Malformed),
                        };
                        let (media, mut bytes) = match operation {
                            Some(operation) => (
                                cec_api::checkpoints::MEDIA_TYPE,
                                cec_api::checkpoints::encode(operation, response).unwrap(),
                            ),
                            None => (
                                "application/json",
                                serde_json::to_vec(&Response::error(Code::Malformed)).unwrap(),
                            ),
                        };
                        if malformed && bytes.starts_with(b"CECCHK1\0") && bytes.len() > 32 {
                            // Inject a wrong-height current frame after the valid encoder.
                            let h = u64::from_be_bytes(bytes[32..40].try_into().unwrap());
                            bytes[32..40].copy_from_slice(&(h + 1).to_be_bytes());
                        }
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                            bytes.len()
                        );
                        let _ = stream
                            .write_all(header.as_bytes())
                            .and_then(|_| stream.write_all(&bytes));
                    };
                    if reader_limit.is_some() {
                        workers.push(thread::spawn(reply));
                    } else {
                        reply();
                    }
                }
                for worker in workers {
                    worker.join().unwrap();
                }
            });
            Self {
                address,
                stop,
                requested,
                busy_responses,
                busy_heights,
                thread: Some(thread),
            }
        }
    }
    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
        }
    }
    fn read_request(stream: &mut TcpStream) -> Option<Request> {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let mut length = None;
        let mut total = 0;
        loop {
            line.clear();
            if reader.read_line(&mut line).ok()? == 0 {
                return None;
            }
            total += line.len();
            if total > 8192 {
                return None;
            }
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse::<usize>().ok();
            }
        }
        let length = length.filter(|n| *n <= 4096)?;
        let mut body = vec![0; length];
        reader.read_exact(&mut body).ok()?;
        serde_json::from_slice(&body).ok()
    }
    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "cec-llwr-history-{}-{}",
            std::process::id(),
            rand_core::OsRng.next_u64()
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }
    fn history_config(server: &Server, cache: PathBuf) -> HistoryConfig {
        HistoryConfig {
            private_network: None,
            address: server.address,
            cache,
            request_timeout: Duration::from_secs(5),
        }
    }
    fn download(
        config: &HistoryConfig,
        after: u64,
        count: u64,
    ) -> Result<HistoryResult, HistoryFailure> {
        download_suffix(
            config,
            after,
            count,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(30),
        )
    }
    #[test]
    fn actual_suffix_crosses_4096_without_touching_old_cache() {
        let root = root();
        let old = root.join("block-1.json");
        fs::write(&old, b"OLD_PUBLIC_CACHE_CANARY").unwrap();
        let server = Server::new(4101, 1024, false);
        let config = history_config(&server, root.clone());
        let result = download(&config, 4096, 2).ok().unwrap();
        assert_eq!(
            (
                result.after_height,
                result.target_height,
                result.observed_tip
            ),
            (4096, 4098, 4101)
        );
        assert_eq!(*server.requested.lock().unwrap(), vec![4097, 4098]);
        assert_eq!(result.work.files_written, 4);
        assert_eq!(result.work.block_bytes_downloaded, 2048);
        assert_eq!(result.work.file_sync_attempts, 4);
        assert_eq!(result.work.directory_sync_attempts, 4);
        assert_eq!(fs::read(&old).unwrap(), b"OLD_PUBLIC_CACHE_CANARY");
        assert!(!root.join("block-4096.json").exists());
        drop(result);
        let second = download(&config, 4098, 2).ok().unwrap();
        assert_eq!(second.target_height, 4100);
        assert_eq!(
            *server.requested.lock().unwrap(),
            vec![4097, 4098, 4099, 4100]
        );
    }
    #[test]
    fn public_observation_download_is_one_finite_turn_with_successor() {
        let server = Server::new(MAX_TURN + 10, 32, false);
        let cache = root();
        let config = history_config(&server, cache.clone());
        let target = download_p10_observation(
            &config,
            0,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(30),
        )
        .ok()
        .unwrap();
        assert_eq!(target, MAX_TURN - 1);
        assert_eq!(
            *server.requested.lock().unwrap(),
            (1..=MAX_TURN).collect::<Vec<_>>()
        );
        assert!(cache.join(format!("block-{}.json", target + 1)).is_file());
        assert!(cache.join(format!("commit-{}.json", target + 1)).is_file());
        assert!(!cache.join(format!("block-{}.json", target + 2)).exists());
        drop(server);
        fs::remove_dir_all(cache).unwrap();

        // A source at the protected base cannot provide H+1. Refuse without
        // inventing a target or extending the source into a second turn.
        let server = Server::new(7, 32, false);
        let cache = root();
        let config = history_config(&server, cache.clone());
        let failure = download_p10_observation(
            &config,
            7,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(5),
        )
        .err()
        .unwrap();
        assert_eq!(failure.error, HistoryError::Evidence);
        assert_eq!(failure.work.requests_attempted, 1);
        assert_eq!(failure.work.files_written, 0);
        assert_eq!(*server.requested.lock().unwrap(), vec![8]);
        drop(server);
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn no_change_download_writes_zero_files() {
        let server = Server::new(8192, 32, false);
        let result = download(&history_config(&server, root()), 8192, 1)
            .ok()
            .unwrap();
        assert_eq!(result.target_height, 8192);
        assert_eq!(result.work.requests_attempted, 1);
        assert_eq!(result.work.files_written, 0);
        assert_eq!(result.work.block_bytes_downloaded, 0);
    }
    #[test]
    fn no_change_http_reply_cannot_publish_after_cancellation() {
        let cancel = Arc::new(AtomicBool::new(false));
        let server = Server::with_reply_cancellation(8192, 32, false, Some(cancel.clone()));
        let cache = root();
        let old = cache.join("block-8192.json");
        fs::write(&old, b"RETAINED_PREFIX_BEFORE_CANCELLED_REPLY").unwrap();
        let result = download_suffix(
            &history_config(&server, cache),
            8192,
            1,
            cancel,
            Instant::now() + Duration::from_secs(5),
        );
        let failure = result
            .err()
            .expect("post-request cancellation refuses even an empty suffix");
        assert_eq!(failure.error, HistoryError::Cancelled);
        assert_eq!(failure.work.requests_attempted, 1);
        assert_eq!(failure.work.files_written, 0);
        assert_eq!(failure.work.file_sync_attempts, 0);
        assert_eq!(failure.work.directory_sync_attempts, 0);
        assert_eq!(*server.requested.lock().unwrap(), vec![8193]);
        assert_eq!(
            fs::read(old).unwrap(),
            b"RETAINED_PREFIX_BEFORE_CANCELLED_REPLY"
        );
    }
    #[test]
    fn cache_lease_survives_download_until_native_caller_drops_result() {
        let server = Server::new(8192, 32, false);
        let config = history_config(&server, root());
        let retained = download(&config, 8192, 1).ok().unwrap();
        assert!(matches!(
            download(&config, 8192, 1),
            Err(HistoryFailure {
                error: HistoryError::Busy,
                ..
            })
        ));
        drop(retained);
        assert!(download(&config, 8192, 1).is_ok());
    }
    #[test]
    fn actual_cache_writer_conflict_cancel_and_bad_sequence_refuse() {
        let server = Server::new(1, 32, false);
        let config = history_config(&server, root());
        let result = download(&config, 0, 1).ok().unwrap();
        assert_eq!(result.target_height, 1);
        drop(result);
        let lock = File::options()
            .read(true)
            .write(true)
            .open(config.cache.join("cache.lock"))
            .unwrap();
        lock.try_lock().unwrap();
        assert!(matches!(
            download(&config, 1, 1),
            Err(HistoryFailure {
                error: HistoryError::Busy,
                ..
            })
        ));
        drop(lock);
        assert!(matches!(
            download_suffix(
                &config,
                1,
                1,
                Arc::new(AtomicBool::new(true)),
                Instant::now() + Duration::from_secs(1)
            ),
            Err(HistoryFailure {
                error: HistoryError::Cancelled,
                ..
            })
        ));
        let bad = Server::new(1, 32, true);
        let bad_config = history_config(&bad, root());
        let failure = download(&bad_config, 0, 1).err().unwrap();
        // Current transport rejects malformed framing before a Page reaches the cache.
        assert_eq!(failure.error, HistoryError::Unavailable);
        assert_eq!(failure.work.files_written, 0);
    }
    #[test]
    fn integer_and_turn_bounds_refuse_before_network() {
        let server = Server::new(0, 32, false);
        let config = history_config(&server, root());
        for (after, count) in [(i64::MAX as u64 + 1, 1), (0, 0), (0, 2049)] {
            assert!(matches!(
                download(&config, after, count),
                Err(HistoryFailure {
                    error: HistoryError::Configuration,
                    ..
                })
            ));
        }
        assert!(server.requested.lock().unwrap().is_empty());
    }
    #[test]
    fn api_busy_once_retries_only_the_same_public_checkpoint() {
        let server = Server::with_behavior(
            2,
            32,
            false,
            None,
            vec![None, Some(Code::Busy), None],
            false,
            None,
        );
        let config = history_config(&server, root());
        let result = download(&config, 0, 2).ok().unwrap();
        assert_eq!(*server.requested.lock().unwrap(), vec![1, 2, 2]);
        assert_eq!(result.work.requests_attempted, 3);
        assert_eq!(result.work.api_busy_responses, 1);
        assert_eq!(result.work.busy_read_retries, 1);
        assert_eq!(result.work.last_api_error_code, Some(Code::Busy as u16));
        assert_eq!(result.work.last_transport_error_code, None);
        assert_eq!(result.work.files_written, 4);
        assert_eq!(result.target_height, 2);
    }
    #[test]
    fn api_busy_beyond_old_cutoff_progresses_within_original_deadline() {
        let mut replies = vec![Some(Code::Busy); 12];
        replies.push(None);
        let server = Server::with_behavior(1, 32, false, None, replies, false, None);
        let config = history_config(&server, root());
        let deadline = Instant::now() + Duration::from_secs(2);
        let result = download_suffix(&config, 0, 1, Arc::new(AtomicBool::new(false)), deadline)
            .ok()
            .expect("explicit Busy must respect the original deadline, not an eight-read cutoff");
        assert!(Instant::now() < deadline);
        assert_eq!(result.work.requests_attempted, 13);
        assert_eq!(result.work.api_busy_responses, 12);
        assert_eq!(result.work.busy_read_retries, 12);
        assert_eq!(result.work.files_written, 2);
        assert_eq!(*server.requested.lock().unwrap(), vec![1; 13]);
    }
    #[test]
    fn permanent_api_busy_is_finite_and_preserves_partial_public_cache() {
        let server =
            Server::with_behavior(2, 32, false, None, vec![None, Some(Code::Busy)], true, None);
        let config = history_config(&server, root());
        let old = config.cache.join("block-0.json");
        fs::write(&old, b"RETAINED_PUBLIC_CANARY").unwrap();
        let began = Instant::now();
        let deadline = began + Duration::from_millis(150);
        let failure = download_suffix(&config, 0, 2, Arc::new(AtomicBool::new(false)), deadline)
            .err()
            .unwrap();
        assert_eq!(failure.error, HistoryError::Deadline);
        assert!(Instant::now() >= deadline);
        assert!(began.elapsed() < Duration::from_secs(1));
        let busy = failure.work.api_busy_responses;
        assert!((1..=6).contains(&busy));
        assert_eq!(failure.work.requests_attempted, 1 + busy);
        assert_eq!(failure.work.busy_read_retries, busy - 1);
        assert_eq!(failure.work.last_api_error_code, Some(Code::Busy as u16));
        assert_eq!(failure.work.files_written, 2);
        assert_eq!(
            *server.requested.lock().unwrap(),
            [vec![1], vec![2; busy as usize]].concat()
        );
        assert!(config.cache.join("block-1.json").exists());
        assert!(!config.cache.join("block-2.json").exists());
        assert_eq!(fs::read(old).unwrap(), b"RETAINED_PUBLIC_CANARY");
    }
    #[test]
    fn non_busy_api_refusals_keep_exact_code_without_retry() {
        for code in [
            Code::WrongNetwork,
            Code::WrongProfile,
            Code::Malformed,
            Code::SafetyHalt,
        ] {
            let server = Server::with_behavior(1, 32, false, None, vec![Some(code)], true, None);
            let failure = download(&history_config(&server, root()), 0, 1)
                .err()
                .unwrap();
            assert_eq!(failure.error, HistoryError::ApiRefused);
            assert_eq!(failure.work.last_api_error_code, Some(code as u16));
            assert_eq!(failure.work.requests_attempted, 1);
            assert_eq!(failure.work.api_busy_responses, 0);
            assert_eq!(failure.work.busy_read_retries, 0);
            assert_eq!(failure.work.files_written, 0);
            assert_eq!(*server.requested.lock().unwrap(), vec![1]);
        }
    }
    #[test]
    fn malformed_success_payload_is_not_retried() {
        let server = Server::new(1, 32, true);
        let failure = download(&history_config(&server, root()), 0, 1)
            .err()
            .unwrap();
        // Current transport rejects malformed framing before a Page reaches the cache.
        assert_eq!(failure.error, HistoryError::Unavailable);
        assert_eq!(failure.work.requests_attempted, 1);
        assert_eq!(failure.work.busy_read_retries, 0);
        assert_eq!(failure.work.files_written, 0);
        assert_eq!(*server.requested.lock().unwrap(), vec![1]);
    }
    #[test]
    fn api_busy_cancellation_and_original_deadline_stop_further_reads() {
        let cancel = Arc::new(AtomicBool::new(false));
        let server = Server::with_behavior(
            1,
            32,
            false,
            Some(cancel.clone()),
            vec![Some(Code::Busy)],
            true,
            None,
        );
        let failure = download_suffix(
            &history_config(&server, root()),
            0,
            1,
            cancel,
            Instant::now() + Duration::from_secs(5),
        )
        .err()
        .unwrap();
        assert_eq!(failure.error, HistoryError::Cancelled);
        assert_eq!(failure.work.requests_attempted, 1);
        assert_eq!(failure.work.api_busy_responses, 1);
        assert_eq!(failure.work.busy_read_retries, 0);
        assert_eq!(failure.work.files_written, 0);
        let server = Server::with_behavior(1, 32, false, None, vec![Some(Code::Busy)], true, None);
        let failure = download_suffix(
            &history_config(&server, root()),
            0,
            1,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_millis(75),
        )
        .err()
        .unwrap();
        assert_eq!(failure.error, HistoryError::Deadline);
        assert!(failure.work.requests_attempted < 8);
        assert!(failure.work.requests_attempted > 0);
        assert_eq!(failure.work.files_written, 0);
    }
    #[test]
    fn cancellation_after_busy_response_prevents_next_checkpoint_attempt() {
        let cancel = Arc::new(AtomicBool::new(false));
        let server = Server::with_behavior(1, 32, false, None, vec![Some(Code::Busy)], true, None);
        let observed = server.busy_responses.clone();
        let cancelled = cancel.clone();
        let canceller = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            while observed.load(Ordering::Acquire) == 0 {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(1));
            }
            // Cancellation follows a produced Busy reply, rather than
            // preceding the first HTTP request. No next read may follow.
            thread::sleep(Duration::from_millis(5));
            cancelled.store(true, Ordering::Release);
        });
        let failure = download_suffix(
            &history_config(&server, root()),
            0,
            1,
            cancel,
            Instant::now() + Duration::from_secs(5),
        )
        .err()
        .unwrap();
        canceller.join().unwrap();
        assert_eq!(failure.error, HistoryError::Cancelled);
        assert_eq!(failure.work.api_busy_responses, 1);
        assert_eq!(failure.work.requests_attempted, 1);
        assert_eq!(failure.work.busy_read_retries, 0);
        assert_eq!(failure.work.files_written, 0);
        assert_eq!(*server.requested.lock().unwrap(), vec![1]);
    }
    fn cold_http_clients_complete_under_sustained_two_reader_contention(client_count: usize) {
        const HEIGHT: u64 = 96;
        let server = Server::with_behavior(HEIGHT, 4096, false, None, Vec::new(), false, Some(2));
        let start = Arc::new(Barrier::new(client_count));
        let mut clients = Vec::new();
        for _ in 0..client_count {
            let config = history_config(&server, root());
            let start = start.clone();
            clients.push(thread::spawn(move || {
                start.wait();
                let result = download(&config, 0, HEIGHT)
                    .ok()
                    .expect("finite read-only contention recovery");
                assert_eq!(result.target_height, HEIGHT);
                assert_eq!(result.work.files_written, 2 * HEIGHT);
                assert_eq!(result.work.file_sync_attempts, 2 * HEIGHT);
                assert_eq!(result.work.directory_sync_attempts, 2 * HEIGHT);
                assert_eq!(
                    result.work.requests_attempted,
                    HEIGHT + result.work.busy_read_retries
                );
                assert_eq!(
                    result.work.api_busy_responses,
                    result.work.busy_read_retries
                );
                result.work.api_busy_responses
            }));
        }
        let busy: u64 = clients
            .into_iter()
            .map(|client| client.join().unwrap())
            .sum();
        assert!(busy > 0, "real HTTP Busy responses must be observed");
        assert_eq!(server.busy_responses.load(Ordering::Relaxed) as u64, busy);
        assert_eq!(
            server.requested.lock().unwrap().len() as u64,
            client_count as u64 * HEIGHT + busy
        );
        let busy_heights = server.busy_heights.lock().unwrap().len();
        assert!(
            busy_heights > 1,
            "contention must recur beyond the first checkpoint"
        );
        eprintln!("STRUCTURAL_HTTP_CONTENTION_DISTINCT_BUSY_HEIGHTS={busy_heights}");
        eprintln!(
            "STRUCTURAL_HTTP_CONTENTION clients={client_count} reader_limit=2 checkpoint_reads={} api_busy_responses={} request_attempts={} files_written={}",
            client_count as u64 * HEIGHT,
            busy,
            client_count as u64 * HEIGHT + busy,
            2 * client_count as u64 * HEIGHT
        );
    }
    #[test]
    fn four_cold_http_clients_complete_under_sustained_two_reader_contention() {
        cold_http_clients_complete_under_sustained_two_reader_contention(4);
    }
    #[test]
    fn ten_cold_http_clients_complete_under_sustained_two_reader_contention() {
        cold_http_clients_complete_under_sustained_two_reader_contention(10);
    }
    #[test]
    fn twelve_cold_http_clients_complete_under_sustained_two_reader_contention() {
        cold_http_clients_complete_under_sustained_two_reader_contention(12);
    }
    #[test]
    #[ignore = "actual >1GiB structural public HTTP/cache I/O; not native monetary history"]
    fn cumulative_structural_public_stream_above_one_gib() {
        const COUNT: u64 = 1537;
        const PAYLOAD: usize = 768 * 1024;
        let server = Server::new(4096 + COUNT, PAYLOAD, false);
        let config = history_config(&server, root());
        let result = download_suffix(
            &config,
            4096,
            COUNT,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(1800),
        )
        .ok()
        .unwrap();
        let expected = COUNT * PAYLOAD as u64;
        assert!(expected > 1024 * 1024 * 1024);
        assert_eq!(result.work.block_bytes_downloaded, expected);
        assert!(result.work.bytes_written > 1024 * 1024 * 1024);
        assert_eq!(result.work.files_written, COUNT * 2);
        assert_eq!(server.requested.lock().unwrap().len() as u64, COUNT);
        // Read and hash all actually written bytes with a fixed buffer; file
        // lengths alone are insufficient structural I/O evidence.
        use sha2::{Digest, Sha256};
        let payload_digest: [u8; 32] = Sha256::digest(vec![0x5a; PAYLOAD]).into();
        let mut reread = 0u64;
        let mut buffer = [0; 64 * 1024];
        for height in 4097..=4096 + COUNT {
            let mut file = File::open(config.cache.join(format!("block-{height}.json"))).unwrap();
            let mut digest = Sha256::new();
            loop {
                let n = file.read(&mut buffer).unwrap();
                if n == 0 {
                    break;
                }
                digest.update(&buffer[..n]);
                reread += n as u64;
            }
            let actual: [u8; 32] = digest.finalize().into();
            assert_eq!(actual, payload_digest);
        }
        assert_eq!(reread, expected);
        println!(
            "STRUCTURAL_PUBLIC_STREAM_PASS blocks={COUNT} block_bytes={expected} reread_bytes={reread}"
        );
    }
}
