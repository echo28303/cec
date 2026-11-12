//! Test-only driver for the fresh-key signed S07 COMPONENT fixture.
//! Included directly by owning test modules; this is not a production API.
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::Duration,
};

/// Vectors follow lexicographic genesis consensus-key order. The Go fixture
/// retains exactly those four identities and verifies the signed public history.
pub struct BlockRequest<'a> {
    pub height: u64,
    pub app_hash: [u8; 32],
    pub entries: &'a [Vec<u8>],
    pub previous_validators: Option<&'a [cec_ledger::NativePower]>,
    pub current_validators: Option<&'a [cec_ledger::NativePower]>,
    pub next_validators: Option<&'a [cec_ledger::NativePower]>,
    pub current_powers: Option<&'a [u64]>,
    pub next_powers: Option<&'a [u64]>,
    pub time: Option<(u64, u32)>,
    pub evidence_case: &'a str,
    pub reference_height: Option<u64>,
    pub conflicting_height: Option<u64>,
    pub duplicate_consensus: Option<[u8; 32]>,
    pub retained_evidence_hash: Option<[u8; 32]>,
}
impl<'a> BlockRequest<'a> {
    pub fn new(height: u64, app_hash: [u8; 32], entries: &'a [Vec<u8>]) -> Self {
        Self {
            height,
            app_hash,
            entries,
            previous_validators: None,
            current_validators: None,
            next_validators: None,
            current_powers: None,
            next_powers: None,
            time: None,
            evidence_case: "none",
            reference_height: None,
            conflicting_height: None,
            duplicate_consensus: None,
            retained_evidence_hash: None,
        }
    }
    fn encode(self) -> Value {
        let mut request = json!({
            "op": "block", "height": self.height,
            "header_app_hash_hex": hex::encode(self.app_hash),
            "entries_hex": self.entries.iter().map(hex::encode).collect::<Vec<_>>(),
            "evidence_case": self.evidence_case,
        });
        for (name, rows) in [
            ("previous_validators", self.previous_validators),
            ("current_validators", self.current_validators),
            ("next_validators", self.next_validators),
        ] {
            if let Some(rows) = rows {
                request[name]=json!(rows.iter().map(|p|json!({"consensus_key_hex":hex::encode(p.consensus),"power":p.power})).collect::<Vec<_>>());
            }
        }
        if let Some(powers) = self.current_powers {
            request["current_powers"] = json!(powers);
        }
        if let Some(powers) = self.next_powers {
            request["next_powers"] = json!(powers);
        }
        if let Some((seconds, nanos)) = self.time {
            request["time_seconds"] = json!(seconds);
            request["time_nanos"] = json!(nanos);
        }
        if let Some(height) = self.reference_height {
            request["reference_height"] = json!(height);
        }
        if let Some(height) = self.conflicting_height {
            request["conflicting_height"] = json!(height);
        }
        if let Some(key) = self.duplicate_consensus {
            request["duplicate_consensus_hex"] = json!(hex::encode(key));
        }
        if let Some(hash) = self.retained_evidence_hash {
            request["retained_evidence_hash_hex"] = json!(hex::encode(hash));
        }
        request
    }
}

pub struct Driver {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    diagnostics: fs::File,
    retained: Option<(std::path::PathBuf, u64)>,
}
impl Driver {
    pub fn new(binary: &Path, root: &Path) -> Self {
        Self::with_timeout(binary, root, Duration::from_secs(180))
    }
    /// A declared component budget includes time spent constructing genuine
    /// owner proofs between requests. It never extends a financial deadline.
    pub fn with_timeout(binary: &Path, root: &Path, timeout: Duration) -> Self {
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        Self::spawn(binary, root, &format!("{}s", timeout.as_secs()))
    }
    /// Fresh F1 custody/history only. Existing decisions forbid a new H0 driver.
    /// Retention is evidence for exact-duty reconciliation, not restart authority.
    pub fn with_retained_timeout(binary: &Path, root: &Path, timeout: Duration) -> Self {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let metadata = fs::symlink_metadata(root).unwrap();
        assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        let decisions = root.parent().unwrap().join("driver-decisions");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&decisions)
            .unwrap();
        fs::File::open(root.parent().unwrap())
            .unwrap()
            .sync_all()
            .unwrap();
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 0));
        driver
    }
    /// Resume only the complete original F1 init/H1/H2 transcript. The worker
    /// independently reconciles signed bytes and keys before accepting H3.
    pub fn with_retained_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        use std::os::unix::fs::PermissionsExt;
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let decisions = root.parent().unwrap().join("driver-decisions");
        for directory in [root, decisions.as_path()] {
            let metadata = fs::symlink_metadata(directory).unwrap();
            assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(
            fs::read_dir(&decisions).unwrap().count(),
            6,
            "only the complete original init/H1/H2 duties may continue"
        );
        for sequence in 0..3 {
            for kind in ["request", "response"] {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let metadata = fs::symlink_metadata(&path).unwrap();
                assert!(metadata.is_file() && !metadata.file_type().is_symlink());
                assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
                let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                assert_eq!(value["op"], if sequence == 0 { "init" } else { "block" });
                if sequence > 0 {
                    assert_eq!(value["height"], sequence);
                }
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 3));
        driver
    }
    /// The exact diagnosed F1 timing H6 cut: init,H1,H2,resume,H3,H4,
    /// retained original evidence,H5,H6. No other prefix may select this path.
    pub fn with_retained_timing_h6(binary: &Path, root: &Path, timeout: Duration) -> Self {
        use std::os::unix::fs::PermissionsExt;
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let decisions = root.parent().unwrap().join("driver-decisions");
        assert_eq!(
            fs::read_dir(&decisions).unwrap().count(),
            18,
            "complete exact H6 duties required"
        );
        for (sequence, operation) in [
            "init",
            "block",
            "block",
            "resume_b05_f1_h2",
            "block",
            "block",
            "materialize_evidence",
            "block",
            "block",
        ]
        .into_iter()
        .enumerate()
        {
            for kind in ["request", "response"] {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let metadata = fs::symlink_metadata(&path).unwrap();
                assert!(metadata.is_file() && !metadata.file_type().is_symlink());
                assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
                let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                assert_eq!(value["op"], operation);
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 9));
        driver
    }
    fn retain(&self, sequence: u64, kind: &str, value: &Value) {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some((directory, _)) = &self.retained {
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(directory.join(format!("{sequence:04}-{kind}.json")))
                .unwrap();
            serde_json::to_writer(&mut file, value).unwrap();
            file.write_all(b"\n").unwrap();
            file.sync_all().unwrap();
            fs::File::open(directory).unwrap().sync_all().unwrap();
        }
    }
    /// The finite outer test owner gates all new effects and joins this signer.
    /// No independent Go alarm may abort an admitted signing operation during
    /// the owner's cleanup reserve or honestly reported drain overrun.
    pub fn with_owned_lifetime(binary: &Path, root: &Path) -> Self {
        Self::spawn(binary, root, "0")
    }
    fn spawn(binary: &Path, root: &Path, timeout: &str) -> Self {
        let mut child = Command::new(binary)
            .args([
                "-test.run",
                "^TestS07SignedEvidenceFixture$",
                "-test.v=true",
            ])
            .arg(format!("-test.timeout={timeout}"))
            .env("CEC_S07_SIGNED_ROOT", root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(
                fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(root.parent().unwrap().join("fixture-stderr.log"))
                    .unwrap(),
            )
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            // Keep bounded non-protocol fixture errors in the private component
            // directory. Requests (including initialization keys) are never logged.
            diagnostics: {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(root.parent().unwrap().join("fixture-stdout.log"))
                    .unwrap()
            },
            child,
            retained: None,
        }
    }
    pub fn call(&mut self, request: Value) -> Value {
        let sequence = self.retained.as_ref().map_or(0, |(_, sequence)| *sequence);
        self.retain(sequence, "request", &request);
        serde_json::to_writer(&mut self.input, &request).unwrap();
        self.input.write_all(b"\n").unwrap();
        self.input.flush().unwrap();
        let mut diagnostics = String::new();
        loop {
            let mut line = String::new();
            assert!(
                self.output.read_line(&mut line).unwrap() > 0,
                "fixture stopped: {diagnostics}"
            );
            assert!(line.len() < 128 * 1024);
            if let Some(raw) = line.strip_prefix("S07:") {
                let response = serde_json::from_str(raw).unwrap();
                self.retain(sequence, "response", &response);
                if let Some((_, sequence)) = &mut self.retained {
                    *sequence += 1;
                }
                return response;
            }
            assert!(diagnostics.len() + line.len() < 128 * 1024);
            diagnostics.push_str(&line);
            self.diagnostics.write_all(line.as_bytes()).unwrap();
            self.diagnostics.flush().unwrap();
        }
    }
    pub fn block(&mut self, request: BlockRequest<'_>) -> Value {
        self.call(request.encode())
    }
    pub fn finish(&mut self) {
        assert_eq!(self.call(json!({"op":"finish"}))["op"], "finish");
        assert!(self.child.wait().unwrap().success());
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Test-only loopback transport over the fixture's genuine signed public files.
/// It never synthesizes a header, validator or signature.
pub struct PublicRpc {
    address: std::net::SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl PublicRpc {
    pub fn new(history: std::path::PathBuf) -> Self {
        use std::{
            io::Read,
            net::TcpListener,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let thread = std::thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                let (mut socket, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("fixture HTTP accept: {e}"),
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = [0; 8192];
                let n = socket.read(&mut request).unwrap();
                let line = std::str::from_utf8(&request[..n])
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap();
                let path = line.split_whitespace().nth(1).unwrap();
                let (kind, query) = path.trim_start_matches('/').split_once('?').unwrap();
                assert!(matches!(kind, "block" | "commit" | "validators"));
                let height: u64 = query
                    .split('&')
                    .find_map(|p| p.strip_prefix("height="))
                    .unwrap()
                    .parse()
                    .unwrap();
                assert!((1..=65).contains(&height));
                let raw: Value = match fs::read(history.join(format!("{kind}-{height}.json"))) {
                    Ok(bytes) => serde_json::from_slice(&bytes).unwrap(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        // Negative history checks must reach the verifier's
                        // refusal, without killing this public-only transport.
                        let body = br#"{"jsonrpc":"2.0","id":-1,"error":{"code":-32603,"message":"fixture history unavailable"}}"#;
                        write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                        socket.write_all(body).unwrap();
                        continue;
                    }
                    Err(error) => panic!("fixture history read failed: {error}"),
                };
                let body =
                    serde_json::to_vec(&json!({"jsonrpc":"2.0","id":-1,"result":raw})).unwrap();
                write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
                socket.write_all(&body).unwrap();
            }
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }
    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }
}
impl Drop for PublicRpc {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        self.thread.take().unwrap().join().unwrap();
    }
}
