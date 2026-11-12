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
            child,
        }
    }
    pub fn call(&mut self, request: Value) -> Value {
        serde_json::to_writer(&mut self.input, &request).unwrap();
        self.input.write_all(b"\n").unwrap();
        self.input.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(
                self.output.read_line(&mut line).unwrap() > 0,
                "fixture stopped"
            );
            assert!(line.len() < 128 * 1024);
            if let Some(raw) = line.strip_prefix("S07:") {
                return serde_json::from_str(raw).unwrap();
            }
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
