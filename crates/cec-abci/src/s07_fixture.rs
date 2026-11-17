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
    pub fn encode(self) -> Value {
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
                request[name] = json!(rows
                    .iter()
                    .map(|p| json!({"consensus_key_hex":hex::encode(p.consensus),"power":p.power}))
                    .collect::<Vec<_>>());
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

/// Select only the independently pinned, owner-authorized operational reset.
/// Original permit bytes, context, signing history and financial terms remain intact.
pub fn a1_effective_execution_permit(
    parent: &Path,
    original: &Value,
    original_permit_sha: [u8; 32],
) -> Value {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Some(expected) = std::env::var_os("CEC_B10_A1_EXECUTION_RESET_SHA256") else {
        assert!(std::env::var_os("CEC_B10_A1_EXECUTION_RESET_SEQUENCE").is_none());
        return original.clone();
    };
    assert_eq!(
        parent,
        Path::new(cec_core::pndr_dpos_b10_a1_binding::RUN_ROOT)
    );
    assert_eq!(parent.canonicalize().unwrap(), parent);
    let read = |path: &Path| {
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .unwrap();
        let m = f.metadata().unwrap();
        assert!(
            m.is_file()
                && m.mode() & 0o777 == 0o600
                && m.nlink() == 1
                && m.len() > 0
                && m.len() <= 8192
        );
        assert_eq!(m.uid(), unsafe { libc::geteuid() });
        let mut raw = Vec::new();
        f.take(8193).read_to_end(&mut raw).unwrap();
        assert!(raw.len() <= 8192);
        raw
    };
    let digest = |b: &[u8]| hex::encode(Sha256::digest(b));
    assert_eq!(
        digest(&serde_json::to_vec(original).unwrap()),
        hex::encode(original_permit_sha)
    );
    assert_eq!(original["schema"], "cec-dpos-b10-a1-h10-continuation-v1");
    assert_eq!(
        original["run_root"],
        cec_core::pndr_dpos_b10_a1_binding::RUN_ROOT
    );
    assert_eq!(
        original["local_profile_hex"],
        hex::encode(cec_core::pndr_dpos_b10_a1_binding::profile())
    );
    let sequence = std::env::var("CEC_B10_A1_EXECUTION_RESET_SEQUENCE").unwrap();
    let n = sequence.parse::<u8>().unwrap();
    assert!((1..=2).contains(&n) && sequence == n.to_string());
    let raw = read(&parent.join(format!("execution-reset-{n:02}.json")));
    assert_eq!(digest(&raw), expected.into_string().unwrap());
    let r: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(serde_json::to_vec(&r).unwrap(), raw);
    assert_eq!(r.as_object().unwrap().len(), 10);
    assert_eq!(r["schema"], "cec-dpos-b10-a1-execution-reset-v1");
    assert_eq!(r["run_root"], original["run_root"]);
    assert_eq!(r["permit_sha256"], hex::encode(original_permit_sha));
    assert_eq!(r["reset_sequence"].as_u64(), Some(u64::from(n)));
    assert_eq!(
        r["previous_work_expires_unix"],
        original["work_expires_unix"]
    );
    assert_eq!(r["previous_expires_unix"], original["expires_unix"]);
    let grant = read(
        &parent
            .parent()
            .unwrap()
            .join("additional-execution-authority-01.json"),
    );
    assert_eq!(r["owner_authority_sha256"], digest(&grant));
    let g: Value = serde_json::from_slice(&grant).unwrap();
    assert_eq!(g["schema"], "cec-a1-additional-execution-authority-v1");
    for (k, v) in [
        ("deadline_resets_authorized", 2),
        ("additional_run_attempts_authorized", 10),
        ("per_reset_work_seconds", 1500),
        ("per_reset_cleanup_seconds", 300),
    ] {
        assert_eq!(g[k].as_u64(), Some(v));
    }
    assert_eq!(g["new_primary_authorized"], false);
    assert_eq!(
        g["current_window_work_expires_unix"],
        original["work_expires_unix"]
    );
    assert_eq!(g["current_window_expires_unix"], original["expires_unix"]);
    let begin = r["not_before_unix"].as_u64().unwrap();
    let work = r["work_expires_unix"].as_u64().unwrap();
    let expires = r["expires_unix"].as_u64().unwrap();
    assert!(
        begin >= original["not_before_unix"].as_u64().unwrap()
            && work > begin
            && work - begin <= 1500
            && work > original["work_expires_unix"].as_u64().unwrap()
    );
    assert_eq!(expires.checked_sub(work), Some(300));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(begin <= now && now < work);
    let mut effective = original.clone();
    for k in ["not_before_unix", "work_expires_unix", "expires_unix"] {
        effective[k] = r[k].clone();
    }
    effective
}

pub struct Driver {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    diagnostics: fs::File,
    retained: Option<(std::path::PathBuf, u64)>,
    reconciled_a1_zero_sign_request: bool,
    reconciled_a1_restore_request: Option<(u64, Vec<u8>)>,
    reconciled_a6_restore_response: Option<Vec<u8>>,
    reconciled_a6_enrollment_block_request: Option<Vec<u8>>,
    a1_continuation_deadlines: Option<(u64, u64)>,
    reconciled_b06_zero_sign_request: bool,
    reconciled_b06_h11_zero_sign_request: bool,
}
impl Driver {
    /// Closed target06/H17 restoration. Its fixed zero-sign ordinal18 may be
    /// replayed only with the identical request and exact retained response.
    pub fn with_a6_h17_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
    ) -> Self {
        Self::with_a6_closed_continuation(
            binary, root, timeout, genesis, tip, permit, source, work, expires, 17,
        )
        .0
    }
    /// Closed Wide01 committed/signed20 restoration, with a fixed zero-sign
    /// audit at ordinal21 and the first later native decision at ordinal22.
    pub fn with_a6_wide_h20_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
    ) -> Self {
        Self::with_a6_closed_continuation(
            binary, root, timeout, genesis, tip, permit, source, work, expires, 20,
        )
        .0
    }
    /// H18 private Guards and the already signed selector19 are different cuts.
    /// Restore every original decision through19, then return its exact cached
    /// public request/response. This method never signs or initializes.
    pub fn with_a6_h18_signed19_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        signed_tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
    ) -> (Self, Value, Value) {
        Self::with_a6_signed_cut(
            binary, root, timeout, genesis, signed_tip, permit, source, work, expires, 18,
        )
    }
    pub fn with_a6_h19_signed20_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        signed_tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
    ) -> (Self, Value, Value) {
        Self::with_a6_signed_cut(
            binary, root, timeout, genesis, signed_tip, permit, source, work, expires, 19,
        )
    }
    pub fn with_a6_wide_h65_signed66_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        signed_tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
    ) -> (Self, Value, Value) {
        Self::with_a6_signed_cut(
            binary, root, timeout, genesis, signed_tip, permit, source, work, expires, 65,
        )
    }
    pub fn with_a6_wide_h65_published_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        signed_tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
    ) -> (Self, Value, Value) {
        Self::with_a6_signed_cut(
            binary, root, timeout, genesis, signed_tip, permit, source, work, expires, 66,
        )
    }
    pub fn with_a6_wide_h72_signed73_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        signed_tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
    ) -> (Self, Value, Value) {
        Self::with_a6_signed_cut(
            binary, root, timeout, genesis, signed_tip, permit, source, work, expires, 72,
        )
    }
    /// Out-of-ordinal no-sign control for the one pre-sign rejected H21.
    /// Original decision21 remains occupied by its unchanged block request.
    pub fn with_a6_enrollment_h20_pending21_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
    ) -> (Self, Value) {
        use sha2::{Digest, Sha256};
        use std::{
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        let parent = Path::new(cec_core::pndr_dpos_b10_a6_binding::ENROLLMENT_RUN_ROOT);
        assert_eq!(root, parent.join("public"));
        assert_eq!(root.canonicalize().unwrap(), root);
        let decisions = parent.join("driver-decisions");
        let mut names = fs::read_dir(&decisions)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        let mut expected = (0..21)
            .flat_map(|n| {
                [
                    std::ffi::OsString::from(format!("{n:04}-request.json")),
                    std::ffi::OsString::from(format!("{n:04}-response.json")),
                ]
            })
            .collect::<Vec<_>>();
        expected.push(std::ffi::OsString::from("0021-request.json"));
        expected.sort();
        assert_eq!(names, expected);
        for name in ["block-21.json", "commit-21.json", "validators-22.json"] {
            assert!(!root.join("blocks").join(name).exists());
        }
        assert!(
            !parent
                .join("controls/enrollment-h20-pending21-signing-attempt.json")
                .exists()
        );
        let path = decisions.join("0021-request.json");
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .unwrap();
        let before = file.metadata().unwrap();
        assert!(
            before.is_file()
                && before.mode() & 0o777 == 0o600
                && before.uid() == unsafe { libc::geteuid() }
                && before.nlink() == 1
                && before.len() > 0
                && before.len() <= 2 * 1024 * 1024
        );
        let mut pending = Vec::new();
        (&mut file)
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut pending)
            .unwrap();
        assert_eq!(pending.len() as u64, before.len());
        for current in [
            file.metadata().unwrap(),
            fs::symlink_metadata(&path).unwrap(),
        ] {
            assert!(current.is_file() && !current.file_type().is_symlink());
            assert_eq!(
                (
                    current.dev(),
                    current.ino(),
                    current.len(),
                    current.mode(),
                    current.uid(),
                    current.nlink(),
                    current.mtime(),
                    current.mtime_nsec(),
                    current.ctime(),
                    current.ctime_nsec()
                ),
                (
                    before.dev(),
                    before.ino(),
                    before.len(),
                    before.mode(),
                    before.uid(),
                    before.nlink(),
                    before.mtime(),
                    before.mtime_nsec(),
                    before.ctime(),
                    before.ctime_nsec()
                )
            );
        }
        let request: Value = serde_json::from_slice(&pending).unwrap();
        assert_eq!(request["op"], "block");
        assert_eq!(request["height"], 21);
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.a1_continuation_deadlines = Some((work, expires));
        let control = json!({"op":"resume_b10_a6_enrollment_h20_pending21","purpose":"same-enrollment01-h20-exact-pending21","height":20,"genesis_sha256":hex::encode(genesis),"tip_block_hash_hex":hex::encode(tip),"permit_sha256":hex::encode(permit),"source_commit":hex::encode(source)});
        let response = driver.call(control.clone());
        assert_eq!(response["op"], control["op"]);
        assert_eq!(response["height"], 20);
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["genesis_sha256"], hex::encode(genesis));
        assert_eq!(response["block_hash_hex"], hex::encode(tip));
        assert_eq!(
            response["pending_request_sha256"],
            hex::encode(Sha256::digest(&pending))
        );
        let audit = json!({"request":control,"response":response});
        let bytes = cec_core::cj::encode(&audit).unwrap();
        let audit_path = parent.join("enrollment-h20-pending21-producer-audit.json");
        if audit_path.exists() {
            assert_eq!(fs::read(&audit_path).unwrap(), bytes);
        } else {
            let mut out = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&audit_path)
                .unwrap();
            out.write_all(&bytes).unwrap();
            out.sync_all().unwrap();
            fs::File::open(parent).unwrap().sync_all().unwrap();
        }
        driver.retained = Some((decisions, 21));
        driver.reconciled_a6_enrollment_block_request = Some(pending);
        (driver, request)
    }
    pub fn with_a6_enrollment_h21_signed22_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
    ) -> (Self, Value, Value) {
        use sha2::{Digest, Sha256};
        use std::{
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        let parent = Path::new(cec_core::pndr_dpos_b10_a6_binding::ENROLLMENT_RUN_ROOT);
        assert_eq!(root, parent.join("public"));
        assert_eq!(root.canonicalize().unwrap(), root);
        let decisions = parent.join("driver-decisions");
        let mut names = fs::read_dir(&decisions)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        let mut expected = (0..23)
            .flat_map(|n| {
                [
                    std::ffi::OsString::from(format!("{n:04}-request.json")),
                    std::ffi::OsString::from(format!("{n:04}-response.json")),
                ]
            })
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(names, expected);
        for name in ["block-23.json", "commit-23.json", "validators-24.json"] {
            assert!(!root.join("blocks").join(name).exists());
        }
        assert!(
            parent
                .join("controls/enrollment-h20-pending21-signing-attempt.json")
                .is_file()
        );
        let path = decisions.join("0022-request.json");
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .unwrap();
        let before = file.metadata().unwrap();
        assert!(
            before.is_file()
                && before.mode() & 0o777 == 0o600
                && before.uid() == unsafe { libc::geteuid() }
                && before.nlink() == 1
                && before.len() > 0
                && before.len() <= 2 * 1024 * 1024
        );
        let mut pending = Vec::new();
        (&mut file)
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut pending)
            .unwrap();
        assert_eq!(pending.len() as u64, before.len());
        for current in [
            file.metadata().unwrap(),
            fs::symlink_metadata(&path).unwrap(),
        ] {
            assert!(current.is_file() && !current.file_type().is_symlink());
            assert_eq!(
                (
                    current.dev(),
                    current.ino(),
                    current.len(),
                    current.mode(),
                    current.uid(),
                    current.nlink(),
                    current.mtime(),
                    current.mtime_nsec(),
                    current.ctime(),
                    current.ctime_nsec()
                ),
                (
                    before.dev(),
                    before.ino(),
                    before.len(),
                    before.mode(),
                    before.uid(),
                    before.nlink(),
                    before.mtime(),
                    before.mtime_nsec(),
                    before.ctime(),
                    before.ctime_nsec()
                )
            );
        }
        let request: Value = serde_json::from_slice(&pending).unwrap();
        assert_eq!(request["op"], "block");
        assert_eq!(request["height"], 22);
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.a1_continuation_deadlines = Some((work, expires));
        let control = json!({"op":"resume_b10_a6_enrollment_h21_signed22","purpose":"same-enrollment01-h21-completed21-exact-signed22","height":22,"genesis_sha256":hex::encode(genesis),"tip_block_hash_hex":hex::encode(tip),"permit_sha256":hex::encode(permit),"source_commit":hex::encode(source)});
        let response = driver.call(control.clone());
        assert_eq!(response["op"], control["op"]);
        assert_eq!(response["height"], 22);
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["genesis_sha256"], hex::encode(genesis));
        assert_eq!(response["block_hash_hex"], hex::encode(tip));
        assert_eq!(
            response["cached_request_sha256"],
            hex::encode(Sha256::digest(&pending))
        );
        let cached_response_path = decisions.join("0022-response.json");
        let cached_response_meta = fs::symlink_metadata(&cached_response_path).unwrap();
        assert!(
            cached_response_meta.is_file()
                && !cached_response_meta.file_type().is_symlink()
                && cached_response_meta.mode() & 0o777 == 0o600
                && cached_response_meta.nlink() == 1
                && cached_response_meta.uid() == unsafe { libc::geteuid() }
                && cached_response_meta.len() <= 2 * 1024 * 1024
        );
        let cached_response = fs::read(&cached_response_path).unwrap();
        assert_eq!(cached_response.len() as u64, cached_response_meta.len());
        assert_eq!(
            response["cached_response_sha256"],
            hex::encode(Sha256::digest(&cached_response))
        );
        let signed: Value = serde_json::from_slice(&cached_response).unwrap();
        assert_eq!(signed["op"], "block");
        assert_eq!(signed["height"], 22);
        assert_eq!(signed["block_hash_hex"], hex::encode(tip));
        let audit = json!({"request":control,"response":response});
        let bytes = cec_core::cj::encode(&audit).unwrap();
        let audit_path = parent.join("enrollment-h21-signed22-producer-audit-03.json");
        if audit_path.exists() {
            assert_eq!(fs::read(&audit_path).unwrap(), bytes);
        } else {
            let mut out = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&audit_path)
                .unwrap();
            out.write_all(&bytes).unwrap();
            out.sync_all().unwrap();
            fs::File::open(parent).unwrap().sync_all().unwrap();
        }
        driver.retained = Some((decisions, 23));
        (driver, request, signed)
    }
    fn with_a6_signed_cut(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        signed_tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
        cut: u8,
    ) -> (Self, Value, Value) {
        let ordinal = match cut {
            18 => 20,
            19 => 22,
            65 | 66 => 67,
            72 => 76,
            _ => panic!("unselected signed cut"),
        };
        let (driver, restored) = Self::with_a6_closed_continuation(
            binary, root, timeout, genesis, signed_tip, permit, source, work, expires, cut,
        );
        let read = |kind: &str| {
            use std::{
                io::Read,
                os::unix::fs::{MetadataExt, OpenOptionsExt},
            };
            let path = root
                .parent()
                .unwrap()
                .join(format!("driver-decisions/{ordinal:04}-{kind}.json"));
            let mut file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
                .unwrap();
            let before = file.metadata().unwrap();
            assert!(
                before.is_file()
                    && before.mode() & 0o777 == 0o600
                    && before.uid() == unsafe { libc::geteuid() }
                    && before.nlink() == 1
                    && before.len() > 0
                    && before.len() <= 2 * 1024 * 1024
            );
            let mut bytes = Vec::new();
            (&mut file)
                .take(2 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .unwrap();
            let after = file.metadata().unwrap();
            let named = fs::symlink_metadata(path).unwrap();
            assert_eq!(u64::try_from(bytes.len()).unwrap(), before.len());
            for current in [after, named] {
                assert!(current.is_file() && !current.file_type().is_symlink());
                assert_eq!(
                    (
                        current.dev(),
                        current.ino(),
                        current.len(),
                        current.mode(),
                        current.uid(),
                        current.nlink(),
                        current.mtime(),
                        current.mtime_nsec(),
                        current.ctime(),
                        current.ctime_nsec()
                    ),
                    (
                        before.dev(),
                        before.ino(),
                        before.len(),
                        before.mode(),
                        before.uid(),
                        before.nlink(),
                        before.mtime(),
                        before.mtime_nsec(),
                        before.ctime(),
                        before.ctime_nsec()
                    )
                );
            }
            use sha2::{Digest, Sha256};
            assert_eq!(
                restored[format!("cached_{kind}_sha256")],
                hex::encode(Sha256::digest(&bytes))
            );
            serde_json::from_slice(&bytes).unwrap()
        };
        let request = read("request");
        let response = read("response");
        (driver, request, response)
    }
    fn with_a6_closed_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        tip: [u8; 32],
        permit: [u8; 32],
        source: [u8; 20],
        work: u64,
        expires: u64,
        cut: u8,
    ) -> (Self, Value) {
        use std::os::unix::fs::MetadataExt;
        let parent = Path::new(if matches!(cut, 20 | 65 | 66 | 72) {
            cec_core::pndr_dpos_b10_a6_binding::WIDE_RUN_ROOT
        } else {
            cec_core::pndr_dpos_b10_a6_binding::OWNER_HISTORY_RUN_ROOT
        });
        assert_eq!(root, parent.join("public"));
        assert_eq!(root.canonicalize().unwrap(), root);
        let (base, height, first_new, operation, purpose) = match cut {
            17 => (
                18,
                17,
                18,
                "resume_b10_a6_v6_h17",
                "same-target06-h17-three-original-plans",
            ),
            18 => (
                21,
                19,
                20,
                "resume_b10_a6_v6_h18_signed19",
                "same-target06-h18-exact-signed-selector19",
            ),
            19 => (
                23,
                20,
                21,
                "resume_b10_a6_v6_h19_signed20",
                "same-target06-h19-exact-published-target20",
            ),
            20 => (
                21,
                20,
                21,
                "resume_b10_a6_wide_h20",
                "same-wide01-h20-before-financial-work",
            ),
            65 => (
                68,
                66,
                67,
                "resume_b10_a6_wide_h65_signed66",
                "same-wide01-h65-exact-signed-empty66",
            ),
            66 => (
                69,
                66,
                67,
                "resume_b10_a6_wide_h65_published_adopt",
                "same-wide01-h65-published-adopt-exact-empty66",
            ),
            72 => (
                77,
                73,
                74,
                "resume_b10_a6_wide_h72_signed73",
                "same-wide01-h72-two-applied-originals-exact-empty73",
            ),
            _ => panic!("unselected exact A6 cut"),
        };
        let decisions = parent.join("driver-decisions");
        let directory = fs::symlink_metadata(&decisions).unwrap();
        assert!(directory.is_dir() && !directory.file_type().is_symlink());
        assert_eq!(directory.mode() & 0o777, 0o700);
        assert_eq!(directory.uid(), unsafe { libc::geteuid() });
        let mut names = fs::read_dir(&decisions)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        assert!(
            (base * 2..=base * 2 + 2).contains(&names.len()),
            "only the exact private prefix and fixed no-sign audit may exist"
        );
        let retained_audit = names.len() > base * 2;
        let retained_response = names.len() == base * 2 + 2;
        let mut expected = (0..base)
            .flat_map(|n| {
                [
                    std::ffi::OsString::from(format!("{n:04}-request.json")),
                    std::ffi::OsString::from(format!("{n:04}-response.json")),
                ]
            })
            .collect::<Vec<_>>();
        if retained_audit {
            expected.push(std::ffi::OsString::from(format!("{base:04}-request.json")));
        }
        if retained_response {
            expected.push(std::ffi::OsString::from(format!("{base:04}-response.json")));
        }
        expected.sort();
        assert_eq!(names, expected);
        for name in names {
            let m = fs::symlink_metadata(decisions.join(name)).unwrap();
            assert!(m.is_file() && !m.file_type().is_symlink());
            assert_eq!(m.mode() & 0o777, 0o600);
            assert_eq!(m.uid(), unsafe { libc::geteuid() });
            assert_eq!(m.nlink(), 1);
            assert!(m.len() > 0 && m.len() <= 64 * 1024 * 1024);
        }
        assert!(!root.join(format!("blocks/block-{first_new}.json")).exists());
        assert!(
            !root
                .join(format!("blocks/commit-{first_new}.json"))
                .exists()
        );
        assert!(
            !root
                .join(format!("blocks/validators-{}.json", first_new + 1))
                .exists()
        );
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        if retained_audit {
            driver.reconciled_a1_restore_request = Some((
                u64::try_from(base).unwrap(),
                fs::read(decisions.join(format!("{base:04}-request.json"))).unwrap(),
            ));
        }
        if retained_response {
            driver.reconciled_a6_restore_response =
                Some(fs::read(decisions.join(format!("{base:04}-response.json"))).unwrap());
        }
        driver.retained = Some((decisions, u64::try_from(base).unwrap()));
        driver.a1_continuation_deadlines = Some((work, expires));
        let restored=driver.call(json!({"op":operation,"purpose":purpose,"height":height,"genesis_sha256":hex::encode(genesis),"tip_block_hash_hex":hex::encode(tip),"permit_sha256":hex::encode(permit),"source_commit":hex::encode(source)}));
        assert_eq!(restored["op"], operation);
        assert_eq!(restored["height"], height);
        assert_eq!(restored["genesis_sha256"], hex::encode(genesis));
        assert_eq!(restored["block_hash_hex"], hex::encode(tip));
        assert_eq!(restored["new_signatures"], 0);
        if matches!(cut, 18 | 19 | 65 | 66 | 72) {
            assert_eq!(
                restored["committed_height"],
                if cut == 66 { 65 } else { cut }
            );
            assert_eq!(restored["first_new_native_signature"], first_new);
        }
        (driver, restored)
    }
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
    /// The sole A2 H0 restore has a complete INIT pair but no native vote or
    /// financial writer history. It authenticates that original without INIT,
    /// a new key, or a new signature; later heads require their own full reader.
    pub fn with_a2_h0_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::MetadataExt;
        let parent = Path::new(cec_core::pndr_dpos_b10_a2_binding::RUN_ROOT);
        assert_eq!(root, parent.join("public"));
        assert_eq!(root.canonicalize().unwrap(), root);
        let decisions = parent.join("driver-decisions");
        let mut names = fs::read_dir(&decisions)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            vec![
                std::ffi::OsString::from("0000-request.json"),
                std::ffi::OsString::from("0000-response.json")
            ]
        );
        let read = |path: &Path| {
            let metadata = fs::symlink_metadata(path).unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.mode() & 0o777, 0o600);
            assert_eq!(metadata.nlink(), 1);
            assert!(metadata.len() <= 2_097_152);
            fs::read(path).unwrap()
        };
        let hash = |raw: &[u8]| hex::encode(Sha256::digest(raw));
        let init_request = read(&decisions.join("0000-request.json"));
        let init_response = read(&decisions.join("0000-response.json"));
        let authorization = read(&parent.join("authorization.json"));
        let genesis = fs::read(parent.join("engine/config/genesis.json")).unwrap();
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 1));
        let response = driver.call(json!({"op":"resume_b10_a2_h0","height":0,
            "source_commit":std::env::var("CEC_B10_A2_SOURCE_COMMIT").unwrap(),
            "engine_genesis_sha256":hash(&genesis),
            "original_init_request_sha256":hash(&init_request),
            "original_init_response_sha256":hash(&init_response),
            "authorization_sha256":hash(&authorization)}));
        assert_eq!(response["op"], "resume_b10_a2_h0");
        assert_eq!(response["height"], 0);
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["genesis_sha256"], hash(&genesis));
        driver
    }
    /// Exact A3 H10: normal original private owners must be ready first.
    pub fn with_a3_h10_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        tip: [u8; 32],
        writers: &[std::sync::Arc<cec_store::DurableWriter>],
    ) -> Self {
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b10_a3_binding::RUN_ROOT).join("public")
        );
        assert_eq!(root.canonicalize().unwrap(), root);
        assert_eq!(writers.len(), 4);
        let state = writers[0].snapshot().unwrap().state_hash();
        for writer in writers {
            assert_eq!(writer.snapshot().unwrap().height(), 10);
            assert_eq!(writer.snapshot().unwrap().state_hash(), state);
            assert!(writer.financial_handover_status().unwrap().ready);
            assert_eq!(
                writer
                    .financial_handover_status()
                    .unwrap()
                    .lifetime_known_originals,
                0
            );
        }
        let decisions = root.parent().unwrap().join("driver-decisions");
        let mut names = fs::read_dir(&decisions)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        let reconcile = Path::new(&std::env::var("CEC_B10_A3_INVOCATION_PATH").unwrap())
            .file_name()
            .unwrap()
            == "03.json";
        let mut expected = (0..11)
            .flat_map(|i| {
                [
                    format!("{i:04}-request.json"),
                    format!("{i:04}-response.json"),
                ]
            })
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        if reconcile {
            expected.push(std::ffi::OsString::from("0011-request.json"));
            expected.sort();
        }
        assert_eq!(names, expected);
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, if reconcile { 12 } else { 11 }));
        let permit = std::env::var("CEC_B10_A3_INVOCATION_SHA256").unwrap();
        let response=driver.call(json!({"op":if reconcile {"resume_b10_a3_h10_reconcile"}else{"resume_b10_a3_h10"},
            "purpose":if reconcile {"same-a3-partial-exit-01-h10-pending-restore"}else{"same-a3-partial-exit-01-h10-original-owner"},
            "height":10,"genesis_sha256":hex::encode(genesis),"tip_block_hash_hex":hex::encode(tip),
            "permit_sha256":permit,"source_commit":std::env::var("CEC_B10_A3_SOURCE_COMMIT").unwrap()}));
        assert_eq!(response["height"], 10);
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["genesis_sha256"], hex::encode(genesis));
        assert_eq!(response["block_hash_hex"], hex::encode(tip));
        assert_eq!(response["permit_sha256"], permit);
        driver
    }
    /// Exact A3 H18 continuation after all four original Guard/DB opens and
    /// the original owner's two-plan reopen. No public replay replaces custody.
    pub fn with_a3_h18_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        tip: [u8; 32],
        writers: &[std::sync::Arc<cec_store::DurableWriter>],
    ) -> Self {
        let parent = Path::new(cec_core::pndr_dpos_b10_a3_binding::RUN_ROOT);
        assert_eq!(root, parent.join("public"));
        assert_eq!(root.canonicalize().unwrap(), root);
        assert_eq!(
            Path::new(&std::env::var("CEC_B10_A3_INVOCATION_PATH").unwrap()),
            parent.join("invocations/04.json")
        );
        assert_eq!(writers.len(), 4);
        let state = writers[0].snapshot().unwrap().state_hash();
        for writer in writers {
            assert_eq!(writer.snapshot().unwrap().height(), 18);
            assert_eq!(writer.snapshot().unwrap().state_hash(), state);
            assert!(writer.financial_handover_status().unwrap().ready);
            assert_eq!(
                writer
                    .financial_handover_status()
                    .unwrap()
                    .lifetime_known_originals,
                2
            );
        }
        let decisions = parent.join("driver-decisions");
        let mut names = fs::read_dir(&decisions)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        let mut expected = (0..21)
            .flat_map(|i| {
                [
                    format!("{i:04}-request.json"),
                    format!("{i:04}-response.json"),
                ]
            })
            .filter(|name| name != "0011-response.json")
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(names, expected); // 41 original files; no current H19 duty.
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 21));
        let permit = std::env::var("CEC_B10_A3_INVOCATION_SHA256").unwrap();
        let response = driver.call(json!({"op":"resume_b10_a3_h18",
            "purpose":"same-a3-partial-exit-01-h18-original-partial-request", "height":18,
            "genesis_sha256":hex::encode(genesis),"tip_block_hash_hex":hex::encode(tip),
            "permit_sha256":permit,"source_commit":std::env::var("CEC_B10_A3_SOURCE_COMMIT").unwrap()}));
        assert_eq!(response["op"], "resume_b10_a3_h18");
        assert_eq!(response["height"], 18);
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["genesis_sha256"], hex::encode(genesis));
        assert_eq!(response["block_hash_hex"], hex::encode(tip));
        assert_eq!(response["permit_sha256"], permit);
        driver
    }
    /// Continue only A2's original H22 after complete normal Guard/DB opens.
    /// Public replay never supplies private signing knowledge at a writer.
    pub fn with_a2_retained_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        genesis: [u8; 32],
        tip: [u8; 32],
        height: u64,
        writers: &[std::sync::Arc<cec_store::DurableWriter>],
    ) -> Self {
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b10_a2_binding::RUN_ROOT).join("public")
        );
        assert_eq!(root.canonicalize().unwrap(), root);
        assert_eq!(writers.len(), 4);
        let state = writers[0].snapshot().unwrap().state_hash();
        for writer in writers {
            assert_eq!(writer.snapshot().unwrap().height(), height);
            assert_eq!(writer.snapshot().unwrap().state_hash(), state);
            assert!(writer.financial_handover_status().unwrap().ready);
        }
        let decisions = root.parent().unwrap().join("driver-decisions");
        let mut actual = fs::read_dir(&decisions)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        actual.sort();
        let next_decision = match std::env::var("CEC_B10_A2_INVOCATION_PATH")
            .unwrap()
            .as_str()
        {
            path if height == 22 && Path::new(path).file_name().unwrap() == "03.json" => 24,
            path if height == 22 && Path::new(path).file_name().unwrap() == "04.json" => 25,
            path if height == 26 && Path::new(path).file_name().unwrap() == "05.json" => 30,
            _ => panic!("unselected H22 restore"),
        };
        let expected = (0..next_decision)
            .flat_map(|seq| {
                [
                    format!("{seq:04}-request.json"),
                    format!("{seq:04}-response.json"),
                ]
            })
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, next_decision));
        let permit = std::env::var("CEC_B10_A2_INVOCATION_SHA256").unwrap();
        let response=driver.call(json!({"op":if height == 26 {"resume_b10_a2_h26"} else {"resume_b10_a2_h22"},
            "purpose":if height == 26 {"same-a2-retained-01-h26-original-withdraw"} else {"same-a2-retained-01-h22-original-capture"},"height":height,
            "genesis_sha256":hex::encode(genesis),"tip_block_hash_hex":hex::encode(tip),
            "permit_sha256":permit,"source_commit":std::env::var("CEC_B10_A2_SOURCE_COMMIT").unwrap()}));
        assert_eq!(response["height"], height);
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["genesis_sha256"], hex::encode(genesis));
        assert_eq!(response["block_hash_hex"], hex::encode(tip));
        assert_eq!(response["permit_sha256"], permit);
        driver
    }
    /// Restore exactly the original A1 H10 producer after all four owning Guards
    /// have authenticated their unchanged private exclusions and reconciled DBs.
    /// The supplement is independently selected; it never renews the old clock.
    pub fn with_a1_h10_continuation(
        binary: &Path,
        root: &Path,
        permit_path: &Path,
        independently_expected_permit_sha256: [u8; 32],
        executed_source: [u8; 20],
        remaining_work: Duration,
        writers: &[std::sync::Arc<cec_store::DurableWriter>],
    ) -> Self {
        use cec_core::pndr_dpos_b10_a1_binding as a1;
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::MetadataExt;
        fn read(path: &Path, maximum: u64) -> Vec<u8> {
            use std::io::Read;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .unwrap();
            let m = f.metadata().unwrap();
            assert!(m.is_file() && m.mode() & 0o777 == 0o600 && m.nlink() == 1);
            assert_eq!(m.uid(), unsafe { libc::geteuid() });
            assert!(m.len() > 0 && m.len() <= maximum);
            let mut raw = Vec::new();
            f.take(maximum + 1).read_to_end(&mut raw).unwrap();
            assert!(raw.len() as u64 <= maximum);
            raw
        }
        let now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        let digest = |raw: &[u8]| hex::encode(Sha256::digest(raw));
        assert_eq!(root, Path::new(a1::RUN_ROOT).join("public"));
        assert_eq!(root.canonicalize().unwrap(), root);
        let parent = root.parent().unwrap();
        assert_eq!(permit_path, parent.join("continuation-h10-01.json"));
        assert!(independently_expected_permit_sha256 != [0; 32] && executed_source != [0; 20]);
        let raw = read(permit_path, 8192);
        assert_eq!(
            digest(&raw),
            hex::encode(independently_expected_permit_sha256)
        );
        let p: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            serde_json::to_vec(&p).unwrap(),
            raw,
            "noncanonical A1 supplement"
        );
        let expected_fields = [
            "schema",
            "run_root",
            "source_commit",
            "original_execution_sha256",
            "authorization_sha256",
            "engine_genesis_sha256",
            "tip_block_hash_hex",
            "local_profile_hex",
            "height",
            "original_started_unix",
            "original_work_expires_unix",
            "original_expires_unix",
            "not_before_unix",
            "work_expires_unix",
            "expires_unix",
            "max_native_height",
            "max_fresh_work",
            "max_originals",
            "max_admission_markers",
            "max_handovers",
        ];
        assert_eq!(p.as_object().unwrap().len(), expected_fields.len());
        assert!(expected_fields.iter().all(|k| p.get(*k).is_some()));
        assert_eq!(p["schema"], "cec-dpos-b10-a1-h10-continuation-v1");
        assert_eq!(p["run_root"], a1::RUN_ROOT);
        let authority_source = p["source_commit"].as_str().unwrap();
        assert_eq!(authority_source.len(), 40);
        assert!(
            authority_source
                .bytes()
                .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
        );
        assert_eq!(
            std::env::var("CEC_B10_A1_CONTINUATION_SOURCE_COMMIT").unwrap(),
            hex::encode(executed_source)
        );
        let corrected = authority_source != hex::encode(executed_source);
        assert_eq!(p["local_profile_hex"], hex::encode(a1::profile()));
        for (key, value) in [
            ("height", 10),
            ("original_started_unix", 1794778327),
            ("original_work_expires_unix", 1794779827),
            ("original_expires_unix", 1794780127),
            ("max_native_height", 64),
            ("max_fresh_work", 2),
            ("max_originals", 12),
            ("max_admission_markers", 8),
            ("max_handovers", 8),
        ] {
            assert_eq!(p[key].as_u64(), Some(value));
        }
        let p = a1_effective_execution_permit(parent, &p, independently_expected_permit_sha256);
        let authority_source = p["source_commit"].as_str().unwrap();
        let not_before = p["not_before_unix"].as_u64().unwrap();
        let work = p["work_expires_unix"].as_u64().unwrap();
        let expires = p["expires_unix"].as_u64().unwrap();
        assert!(not_before >= 1794779827 && work > not_before && work - not_before <= 1500);
        assert_eq!(expires.checked_sub(work), Some(300));
        assert!(
            now() >= not_before && now() < work,
            "A1 supplement is not currently usable"
        );
        for (key, name) in [
            ("original_execution_sha256", "EXECUTION-STARTED.json"),
            ("authorization_sha256", "authorization.json"),
        ] {
            assert_eq!(p[key], digest(&read(&parent.join(name), 1024 * 1024)));
        }
        let genesis = p["engine_genesis_sha256"].as_str().unwrap();
        let tip = p["tip_block_hash_hex"].as_str().unwrap();
        assert_eq!(
            genesis,
            digest(&fs::read(root.join("engine-genesis.json")).unwrap())
        );
        for hash in [genesis, tip] {
            assert_eq!(hash.len(), 64);
            assert!(
                hash.bytes()
                    .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
            );
        }
        for name in ["owner", "claimant", "custody/target-output.opening"] {
            assert!(
                matches!(fs::symlink_metadata(parent.join(name)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            );
        }
        for name in ["requests", "controls"] {
            let path = parent.join(name);
            assert_eq!(path.canonicalize().unwrap(), path);
            assert_eq!(fs::read_dir(path).unwrap().count(), 0);
        }
        let decisions = parent.join("driver-decisions");
        for directory in [parent, root, decisions.as_path()] {
            let m = fs::symlink_metadata(directory).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink() && m.mode() & 0o777 == 0o700);
            assert_eq!(m.uid(), unsafe { libc::geteuid() });
        }
        assert_eq!(
            fs::read_dir(&decisions).unwrap().count(),
            if corrected { 23 } else { 22 },
            "incomplete or additional original duty"
        );
        let restore_request = json!({"op":"resume_b10_a1_h10_pre_financial",
            "purpose":"same-b10-a1-retained-01-h10-pre-financial", "height":10,
            "genesis_sha256":genesis,"tip_block_hash_hex":tip,
            "permit_sha256":hex::encode(independently_expected_permit_sha256),
            "source_commit":authority_source});
        let pending = if corrected {
            let pending = read(&decisions.join("0011-request.json"), 8192);
            assert!(
                matches!(fs::symlink_metadata(decisions.join("0011-response.json")), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            );
            let mut canonical = serde_json::to_vec(&restore_request).unwrap();
            canonical.push(b'\n');
            assert!(pending == canonical, "different A1 pending duty");
            let sequence = std::env::var("CEC_B10_A1_H10_CORRECTION_SEQUENCE")
                .unwrap_or_else(|_| "1".to_owned());
            let number = sequence.parse::<u8>().unwrap();
            assert!(
                (1..=10).contains(&number) && sequence == number.to_string(),
                "noncanonical A1 correction sequence"
            );
            let correction = read(
                &parent.join(format!("continuation-h10-01-correction-{number:02}.json")),
                8192,
            );
            let expected = std::env::var("CEC_B10_A1_H10_CORRECTION_SHA256").unwrap();
            assert_eq!(expected.len(), 64);
            assert_eq!(digest(&correction), expected);
            let c: Value = serde_json::from_slice(&correction).unwrap();
            assert_eq!(serde_json::to_vec(&c).unwrap(), correction);
            assert_eq!(c.as_object().unwrap().len(), 8);
            assert_eq!(
                c["schema"],
                "cec-dpos-b10-a1-h10-continuation-correction-v1"
            );
            assert_eq!(c["run_root"], a1::RUN_ROOT);
            assert_eq!(
                c["permit_sha256"],
                hex::encode(independently_expected_permit_sha256)
            );
            assert_eq!(c["authority_source_commit"], authority_source);
            assert_eq!(c["executed_source_commit"], hex::encode(executed_source));
            assert_eq!(c["pending_request_sha256"], digest(&pending));
            assert_eq!(c["work_expires_unix"], p["work_expires_unix"]);
            assert_eq!(c["expires_unix"], p["expires_unix"]);
            Some(pending)
        } else {
            assert!(std::env::var_os("CEC_B10_A1_H10_CORRECTION_SHA256").is_none());
            None
        };
        for sequence in 0..=10 {
            let request: Value = serde_json::from_slice(&read(
                &decisions.join(format!("{sequence:04}-request.json")),
                64 * 1024 * 1024,
            ))
            .unwrap();
            let response: Value = serde_json::from_slice(&read(
                &decisions.join(format!("{sequence:04}-response.json")),
                64 * 1024 * 1024,
            ))
            .unwrap();
            assert_eq!(request["op"], if sequence == 0 { "init" } else { "block" });
            assert_eq!(response["op"], request["op"]);
            if sequence == 0 {
                assert_eq!(response["genesis_sha256"], genesis);
            } else {
                assert_eq!(request["height"], sequence);
                assert_eq!(response["height"], sequence);
                assert!(request["entries_hex"].as_array().unwrap().is_empty());
                if sequence == 10 {
                    assert_eq!(response["block_hash_hex"], tip);
                }
            }
        }
        assert_eq!(writers.len(), 4);
        let first = writers[0].snapshot().unwrap();
        assert!(first.descriptor().dpos_b10_retained_local());
        assert_eq!(first.height(), 10);
        let expected_keys = first
            .descriptor()
            .members()
            .iter()
            .map(|m| m.cec_public_key)
            .collect::<std::collections::BTreeSet<_>>();
        let mut actual_keys = std::collections::BTreeSet::new();
        for writer in writers {
            assert_eq!(
                std::sync::Arc::strong_count(writer),
                1,
                "financial actor already owns this writer"
            );
            assert!(actual_keys.insert(writer.public_key().unwrap()));
            let state = writer.snapshot().unwrap();
            assert_eq!(state.height(), 10);
            assert!(state.context() == first.context());
            assert_eq!(state.state_hash(), first.state_hash());
            let status = writer.financial_handover_status().unwrap();
            assert!(status.ready && status.lifetime_known_originals == 0);
            for height in 1..=10 {
                let cp = writer.checkpoint_record(height).unwrap().unwrap();
                assert!(cp.committed && cp.height == height && cp.entries.is_empty());
                if height == 10 {
                    assert_eq!(hex::encode(cp.engine_block_hash), tip);
                    assert_eq!(cp.state_hash, first.state_hash());
                }
            }
        }
        assert!(actual_keys == expected_keys);
        assert!(
            remaining_work > Duration::ZERO
                && remaining_work.subsec_nanos() == 0
                && remaining_work.as_secs() <= 1500
        );
        // The outer controller supplies remaining work, not a renewed allowance.
        // Keep the original supplement's separate cleanup tail available.
        let process_budget = remaining_work
            .checked_add(Duration::from_secs(300))
            .unwrap();
        let remaining = expires.checked_sub(now()).unwrap();
        assert!(remaining > 0 && now() < work);
        let mut driver = Self::spawn(
            binary,
            root,
            &format!("{}s", process_budget.as_secs().min(remaining)),
        );
        driver.retained = Some((decisions, 11));
        driver.a1_continuation_deadlines = Some((work, expires));
        driver.reconciled_a1_restore_request = pending.map(|bytes| (11, bytes));
        let response = driver.call(restore_request);
        assert_eq!(response["op"], "resume_b10_a1_h10_pre_financial");
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["height"], 10);
        assert_eq!(response["genesis_sha256"], genesis);
        assert_eq!(response["block_hash_hex"], tip);
        assert_eq!(
            response["permit_sha256"],
            hex::encode(independently_expected_permit_sha256)
        );
        driver
    }
    /// Restore the already-settled original target at H22; never prepare it again.
    pub fn with_a1_h22_continuation(
        binary: &Path,
        root: &Path,
        permit_path: &Path,
        independent_permit_sha256: [u8; 32],
        executed_source: [u8; 20],
        remaining_work: Duration,
        writers: &[std::sync::Arc<cec_store::DurableWriter>],
    ) -> Self {
        use cec_core::pndr_dpos_b10_a1_binding as a1;
        use sha2::{Digest, Sha256};
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let read = |path: &Path, maximum: u64| {
            let f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .unwrap();
            let m = f.metadata().unwrap();
            assert!(
                m.is_file()
                    && m.mode() & 0o777 == 0o600
                    && m.nlink() == 1
                    && m.len() > 0
                    && m.len() <= maximum
            );
            assert_eq!(m.uid(), unsafe { libc::geteuid() });
            let mut raw = Vec::new();
            f.take(maximum + 1).read_to_end(&mut raw).unwrap();
            assert!(raw.len() as u64 <= maximum);
            raw
        };
        let digest = |b: &[u8]| hex::encode(Sha256::digest(b));
        let id = |v: &Value| -> [u8; 32] {
            hex::decode(v.as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        assert_eq!(root, Path::new(a1::RUN_ROOT).join("public"));
        assert_eq!(root.canonicalize().unwrap(), root);
        let parent = root.parent().unwrap();
        assert_eq!(permit_path, parent.join("continuation-h22-01.json"));
        assert!(independent_permit_sha256 != [0; 32] && executed_source != [0; 20]);
        assert!(std::env::var_os("CEC_B10_A1_H10_CORRECTION_SHA256").is_none());
        let raw = read(permit_path, 8192);
        assert_eq!(digest(&raw), hex::encode(independent_permit_sha256));
        let p: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(serde_json::to_vec(&p).unwrap(), raw);
        let fields = [
            "schema",
            "run_root",
            "source_commit",
            "original_h10_permit_sha256",
            "execution_reset_sha256",
            "engine_genesis_sha256",
            "tip_block_hash_hex",
            "state_hash_hex",
            "local_profile_hex",
            "target_tx_hex",
            "target_receipt_sha256",
            "height",
            "not_before_unix",
            "work_expires_unix",
            "expires_unix",
            "max_native_height",
            "max_fresh_work",
            "max_originals",
            "max_admission_markers",
            "max_handovers",
        ];
        assert_eq!(p.as_object().unwrap().len(), fields.len());
        assert!(fields.iter().all(|k| p.get(*k).is_some()));
        assert_eq!(p["schema"], "cec-dpos-b10-a1-h22-continuation-v1");
        assert_eq!(p["run_root"], a1::RUN_ROOT);
        assert_eq!(p["local_profile_hex"], hex::encode(a1::profile()));
        let authority_source = p["source_commit"].as_str().unwrap();
        assert_eq!(authority_source.len(), 40);
        assert!(
            authority_source
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let corrected = authority_source != hex::encode(executed_source);
        assert_eq!(
            std::env::var("CEC_B10_A1_CONTINUATION_SOURCE_COMMIT").unwrap(),
            hex::encode(executed_source)
        );
        for (k, v) in [
            ("height", 22),
            ("max_native_height", 64),
            ("max_fresh_work", 2),
            ("max_originals", 12),
            ("max_admission_markers", 8),
            ("max_handovers", 8),
        ] {
            assert_eq!(p[k].as_u64(), Some(v));
        }
        let original = read(&parent.join("continuation-h10-01.json"), 8192);
        assert_eq!(p["original_h10_permit_sha256"], digest(&original));
        let original: Value = serde_json::from_slice(&original).unwrap();
        let effective =
            a1_effective_execution_permit(parent, &original, id(&p["original_h10_permit_sha256"]));
        assert_eq!(
            p["execution_reset_sha256"],
            std::env::var("CEC_B10_A1_EXECUTION_RESET_SHA256").unwrap()
        );
        for k in [
            "not_before_unix",
            "work_expires_unix",
            "expires_unix",
            "engine_genesis_sha256",
            "local_profile_hex",
        ] {
            assert_eq!(p[k], effective[k]);
        }
        let work = p["work_expires_unix"].as_u64().unwrap();
        let expires = p["expires_unix"].as_u64().unwrap();
        assert!(now() < work);
        for name in [
            "owner",
            "claimant",
            "requests",
            "controls",
            "driver-decisions",
        ] {
            let path = parent.join(name);
            let m = fs::symlink_metadata(&path).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink() && m.mode() & 0o777 == 0o700);
            assert_eq!(m.uid(), unsafe { libc::geteuid() });
            assert_eq!(path.canonicalize().unwrap(), path);
        }
        // The original claimant opening belongs to its authenticated encrypted
        // Caller store, opened by the owning H22 caller before this constructor.
        // Native custody contains no exported plaintext output opening.
        assert_eq!(
            p["target_receipt_sha256"],
            digest(&read(
                &parent.join("requests/target.receipt"),
                64 * 1024 * 1024
            ))
        );
        let decisions = parent.join("driver-decisions");
        assert_eq!(
            fs::read_dir(&decisions).unwrap().count(),
            if corrected { 49 } else { 48 }
        );
        let restore_request = json!({"op":"resume_b10_a1_h22_tail","purpose":"same-b10-a1-retained-01-h22-tail","height":22,"genesis_sha256":p["engine_genesis_sha256"],"tip_block_hash_hex":p["tip_block_hash_hex"],"permit_sha256":hex::encode(independent_permit_sha256),"source_commit":authority_source});
        let pending = if corrected {
            let pending = read(&decisions.join("0024-request.json"), 8192);
            assert!(
                matches!(fs::symlink_metadata(decisions.join("0024-response.json")),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
            );
            let mut canonical = serde_json::to_vec(&restore_request).unwrap();
            canonical.push(b'\n');
            assert!(pending == canonical, "different H22 pending duty");
            let sequence = std::env::var("CEC_B10_A1_H22_CORRECTION_SEQUENCE")
                .unwrap_or_else(|_| "1".to_owned());
            let n = sequence.parse::<u8>().unwrap();
            assert!((1..=10).contains(&n) && sequence == n.to_string());
            let correction = read(
                &parent.join(format!("continuation-h22-01-correction-{n:02}.json")),
                8192,
            );
            let expected = std::env::var("CEC_B10_A1_H22_CORRECTION_SHA256").unwrap();
            assert_eq!(expected.len(), 64);
            assert_eq!(digest(&correction), expected);
            let c: Value = serde_json::from_slice(&correction).unwrap();
            assert_eq!(serde_json::to_vec(&c).unwrap(), correction);
            assert_eq!(c.as_object().unwrap().len(), 8);
            assert_eq!(
                c["schema"],
                "cec-dpos-b10-a1-h22-continuation-correction-v1"
            );
            assert_eq!(c["run_root"], a1::RUN_ROOT);
            assert_eq!(c["permit_sha256"], hex::encode(independent_permit_sha256));
            assert_eq!(c["authority_source_commit"], authority_source);
            assert_eq!(c["executed_source_commit"], hex::encode(executed_source));
            assert_eq!(c["pending_request_sha256"], digest(&pending));
            assert_eq!(c["work_expires_unix"], p["work_expires_unix"]);
            assert_eq!(c["expires_unix"], p["expires_unix"]);
            Some(pending)
        } else {
            assert!(std::env::var_os("CEC_B10_A1_H22_CORRECTION_SHA256").is_none());
            None
        };
        let mut height = 0u64;
        for sequence in 0..24 {
            let request: Value = serde_json::from_slice(&read(
                &decisions.join(format!("{sequence:04}-request.json")),
                64 * 1024 * 1024,
            ))
            .unwrap();
            let response: Value = serde_json::from_slice(&read(
                &decisions.join(format!("{sequence:04}-response.json")),
                64 * 1024 * 1024,
            ))
            .unwrap();
            assert_eq!(request["op"], response["op"]);
            if sequence == 0 {
                assert_eq!(request["op"], "init");
                assert_eq!(response["genesis_sha256"], p["engine_genesis_sha256"]);
            } else if sequence == 11 {
                assert_eq!(request["op"], "resume_b10_a1_h10_pre_financial");
                assert_eq!(
                    request["purpose"],
                    "same-b10-a1-retained-01-h10-pre-financial"
                );
                assert_eq!(request["height"], 10);
                assert_eq!(response["height"], 10);
                assert_eq!(response["new_signatures"], 0);
                assert_eq!(request["permit_sha256"], p["original_h10_permit_sha256"]);
                assert_eq!(response["permit_sha256"], request["permit_sha256"]);
                assert_eq!(request["source_commit"], original["source_commit"]);
                assert_eq!(request["genesis_sha256"], p["engine_genesis_sha256"]);
                assert_eq!(response["genesis_sha256"], request["genesis_sha256"]);
                assert_eq!(response["block_hash_hex"], request["tip_block_hash_hex"]);
            } else {
                height += 1;
                assert_eq!(request["op"], "block");
                assert_eq!(request["height"], height);
                assert_eq!(response["height"], height);
                if height == 22 {
                    assert_eq!(response["block_hash_hex"], p["tip_block_hash_hex"]);
                }
            }
        }
        assert_eq!(height, 22);
        assert_eq!(writers.len(), 4);
        let first = writers[0].snapshot().unwrap();
        assert!(first.descriptor().dpos_b10_retained_local());
        assert_eq!(first.height(), 22);
        assert_eq!(first.state_hash(), id(&p["state_hash_hex"]));
        let expected = first
            .descriptor()
            .members()
            .iter()
            .map(|m| m.cec_public_key)
            .collect::<std::collections::BTreeSet<_>>();
        let mut actual = std::collections::BTreeSet::new();
        let target = id(&p["target_tx_hex"]);
        for writer in writers {
            assert_eq!(std::sync::Arc::strong_count(writer), 1);
            assert!(actual.insert(writer.public_key().unwrap()));
            let state = writer.snapshot().unwrap();
            assert_eq!(state.height(), 22);
            assert_eq!(state.state_hash(), first.state_hash());
            assert!(state.context() == first.context());
            assert_eq!(state.applied().len(), 1);
            assert_eq!(state.applied().get(&target).unwrap().0, 21);
            let status = writer.financial_handover_status().unwrap();
            assert!(status.ready && status.lifetime_known_originals == 1);
            let cp = writer.checkpoint_record(22).unwrap().unwrap();
            assert!(cp.committed && cp.entries.is_empty());
            assert_eq!(cp.engine_block_hash, id(&p["tip_block_hash_hex"]));
            assert_eq!(cp.state_hash, first.state_hash());
            let settled = writer.checkpoint_record(21).unwrap().unwrap();
            assert!(settled.committed && settled.entries.len() == 1);
        }
        assert!(actual == expected);
        assert!(
            remaining_work > Duration::ZERO
                && remaining_work.subsec_nanos() == 0
                && remaining_work.as_secs() <= 1500
        );
        let budget = remaining_work
            .checked_add(Duration::from_secs(300))
            .unwrap()
            .as_secs()
            .min(expires.checked_sub(now()).unwrap());
        assert!(budget > 0 && now() < work);
        let mut driver = Self::spawn(binary, root, &format!("{budget}s"));
        driver.retained = Some((decisions, 24));
        driver.a1_continuation_deadlines = Some((work, expires));
        driver.reconciled_a1_restore_request = pending.map(|bytes| (24, bytes));
        let response = driver.call(restore_request);
        assert_eq!(response["op"], "resume_b10_a1_h22_tail");
        assert_eq!(response["height"], 22);
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["genesis_sha256"], p["engine_genesis_sha256"]);
        assert_eq!(response["block_hash_hex"], p["tip_block_hash_hex"]);
        assert_eq!(
            response["permit_sha256"],
            hex::encode(independent_permit_sha256)
        );
        driver
    }
    /// Resume a complete A1 prefix under a separately approved finite window.
    /// No incomplete native signing duty, new identity or financial replay is admitted.
    pub fn with_a1_exact_prefix_continuation(
        binary: &Path,
        root: &Path,
        permit_path: &Path,
        independent_permit_sha: [u8; 32],
        executed_source: [u8; 20],
        remaining_work: Duration,
        writers: &[std::sync::Arc<cec_store::DurableWriter>],
    ) -> Self {
        use cec_core::pndr_dpos_b10_a1_binding as a1;
        use sha2::{Digest, Sha256};
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let read = |path: &Path, maximum: u64| {
            let f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .unwrap();
            let m = f.metadata().unwrap();
            assert!(
                m.is_file()
                    && m.mode() & 0o777 == 0o600
                    && m.nlink() == 1
                    && m.len() > 0
                    && m.len() <= maximum
            );
            assert_eq!(m.uid(), unsafe { libc::geteuid() });
            let mut bytes = Vec::new();
            f.take(maximum + 1).read_to_end(&mut bytes).unwrap();
            assert!(bytes.len() as u64 <= maximum);
            bytes
        };
        let digest = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
        let id = |v: &Value| -> [u8; 32] {
            hex::decode(v.as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        assert_eq!(root, Path::new(a1::RUN_ROOT).join("public"));
        assert_eq!(root.canonicalize().unwrap(), root);
        let parent = root.parent().unwrap();
        assert_eq!(permit_path.parent(), Some(parent));
        let suffix = permit_path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("continuation-exact-prefix-")
            .unwrap()
            .strip_suffix(".json")
            .unwrap();
        assert!(suffix.len() == 2 && suffix.bytes().all(|b| b.is_ascii_digit()));
        assert!((1..=16).contains(&suffix.parse::<u8>().unwrap()));
        assert_eq!(
            std::path::PathBuf::from(std::env::var_os("CEC_B10_A1_EXACT_PERMIT_PATH").unwrap()),
            permit_path
        );
        assert!(independent_permit_sha != [0; 32] && executed_source != [0; 20]);
        assert_eq!(
            std::env::var("CEC_B10_A1_EXACT_PERMIT_SHA256").unwrap(),
            hex::encode(independent_permit_sha)
        );
        assert_eq!(
            std::env::var("CEC_B10_A1_CONTINUATION_SOURCE_COMMIT").unwrap(),
            hex::encode(executed_source)
        );
        let raw = read(permit_path, 8192);
        assert_eq!(digest(&raw), hex::encode(independent_permit_sha));
        let p: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(serde_json::to_vec(&p).unwrap(), raw);
        let fields = [
            "schema",
            "run_root",
            "source_commit",
            "engine_genesis_sha256",
            "authorization_sha256",
            "original_execution_sha256",
            "owner_authority_sha256",
            "tip_block_hash_hex",
            "state_hash_hex",
            "local_profile_hex",
            "height",
            "known_originals",
            "known_originals_per_writer",
            "not_before_unix",
            "work_expires_unix",
            "expires_unix",
            "max_native_height",
            "max_fresh_work",
            "max_originals",
            "max_admission_markers",
            "max_handovers",
        ];
        assert_eq!(p.as_object().unwrap().len(), fields.len());
        assert!(fields.iter().all(|k| p.get(*k).is_some()));
        assert_eq!(p["schema"], "cec-dpos-b10-a1-exact-prefix-continuation-v1");
        assert_eq!(p["run_root"], a1::RUN_ROOT);
        assert_eq!(p["local_profile_hex"], hex::encode(a1::profile()));
        assert_eq!(p["source_commit"], hex::encode(executed_source));
        for k in [
            "engine_genesis_sha256",
            "authorization_sha256",
            "original_execution_sha256",
            "owner_authority_sha256",
            "tip_block_hash_hex",
            "state_hash_hex",
        ] {
            let text = p[k].as_str().unwrap();
            assert_eq!(text.len(), 64);
            assert!(
                id(&p[k]) != [0; 32]
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
        }
        for (k, v) in [
            ("max_native_height", 64),
            ("max_fresh_work", 2),
            ("max_originals", 12),
            ("max_admission_markers", 8),
            ("max_handovers", 8),
        ] {
            assert_eq!(p[k].as_u64(), Some(v));
        }
        let height = p["height"].as_u64().unwrap();
        assert!((1..=63).contains(&height));
        let known = p["known_originals"].as_u64().unwrap();
        assert!(known <= 12);
        let known_per_writer = p["known_originals_per_writer"].as_array().unwrap();
        assert_eq!(known_per_writer.len(), 4);
        let known_per_writer = known_per_writer
            .iter()
            .map(|v| v.as_u64().filter(|v| *v <= known).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(known_per_writer.iter().copied().max(), Some(known));
        let begin = p["not_before_unix"].as_u64().unwrap();
        let work = p["work_expires_unix"].as_u64().unwrap();
        let expires = p["expires_unix"].as_u64().unwrap();
        assert!(begin >= 1794790133 && work > begin && work - begin <= 1500);
        assert_eq!(expires.checked_sub(work), Some(300));
        assert!(begin <= now() && now() < work);
        let authority = read(
            &parent.join(format!("continuation-exact-prefix-authority-{suffix}.json")),
            8192,
        );
        assert_eq!(p["owner_authority_sha256"], digest(&authority));
        let g: Value = serde_json::from_slice(&authority).unwrap();
        assert_eq!(
            g["schema"],
            "cec-dpos-b10-a1-exact-prefix-execution-authority-v1"
        );
        assert_eq!(g["new_primary_authorized"], false);
        for k in [
            "run_root",
            "engine_genesis_sha256",
            "authorization_sha256",
            "original_execution_sha256",
            "not_before_unix",
            "work_expires_unix",
            "expires_unix",
            "max_native_height",
            "max_fresh_work",
            "max_originals",
            "max_admission_markers",
            "max_handovers",
        ] {
            assert_eq!(g[k], p[k]);
        }
        for (k, name) in [
            ("authorization_sha256", "authorization.json"),
            ("original_execution_sha256", "EXECUTION-STARTED.json"),
        ] {
            assert_eq!(p[k], digest(&read(&parent.join(name), 8192)));
        }
        assert_eq!(
            p["engine_genesis_sha256"],
            digest(&fs::read(root.join("engine-genesis.json")).unwrap())
        );
        let decisions = parent.join("driver-decisions");
        for directory in [parent, root, decisions.as_path()] {
            let m = fs::symlink_metadata(directory).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink() && m.mode() & 0o777 == 0o700);
            assert_eq!(m.uid(), unsafe { libc::geteuid() });
            assert_eq!(directory.canonicalize().unwrap(), directory);
        }
        let count = fs::read_dir(&decisions).unwrap().count();
        assert!(
            count >= 4 && count <= 1024 && count % 2 == 0,
            "incomplete native duty forbids A1 restoration"
        );
        let mut observed = 0u64;
        let mut tip = Value::Null;
        // Keep old permits immutable and resolve historical zero-sign restores
        // by their exact retained digest, never by the current selected source.
        let mut prior_permits = std::collections::BTreeMap::new();
        prior_permits.insert(hex::encode(independent_permit_sha), raw.clone());
        for number in 1..=16 {
            let path = parent.join(format!("continuation-exact-prefix-{number:02}.json"));
            if path != permit_path && path.try_exists().unwrap() {
                let bytes = read(&path, 8192);
                let hash = digest(&bytes);
                assert!(
                    prior_permits.insert(hash, bytes).is_none(),
                    "duplicate retained permit"
                );
            }
        }
        for sequence in 0..count / 2 {
            let request: Value = serde_json::from_slice(&read(
                &decisions.join(format!("{sequence:04}-request.json")),
                64 * 1024 * 1024,
            ))
            .unwrap();
            let response: Value = serde_json::from_slice(&read(
                &decisions.join(format!("{sequence:04}-response.json")),
                64 * 1024 * 1024,
            ))
            .unwrap();
            assert_eq!(request["op"], response["op"]);
            match request["op"].as_str().unwrap() {
                "init" => {
                    assert_eq!(sequence, 0);
                    assert_eq!(response["genesis_sha256"], p["engine_genesis_sha256"]);
                }
                "block" => {
                    observed += 1;
                    assert!(observed <= height);
                    assert_eq!(request["height"], observed);
                    assert_eq!(response["height"], observed);
                    tip = response["block_hash_hex"].clone();
                }
                "resume_b10_a1_h10_pre_financial"
                | "resume_b10_a1_h22_tail"
                | "resume_b10_a1_exact_prefix" => {
                    let (purpose, prior) = match request["op"].as_str().unwrap() {
                        "resume_b10_a1_h10_pre_financial" => {
                            assert_eq!(sequence, 11);
                            assert_eq!(observed, 10);
                            (
                                "same-b10-a1-retained-01-h10-pre-financial",
                                read(&parent.join("continuation-h10-01.json"), 8192),
                            )
                        }
                        "resume_b10_a1_h22_tail" => {
                            assert_eq!(sequence, 24);
                            assert_eq!(observed, 22);
                            (
                                "same-b10-a1-retained-01-h22-tail",
                                read(&parent.join("continuation-h22-01.json"), 8192),
                            )
                        }
                        _ => (
                            "same-a1-retained-01-complete-prefix",
                            prior_permits
                                .get(request["permit_sha256"].as_str().unwrap())
                                .unwrap()
                                .clone(),
                        ),
                    };
                    let prior: Value = serde_json::from_slice(&prior).unwrap();
                    assert_eq!(request["purpose"], purpose);
                    assert_eq!(request["source_commit"], prior["source_commit"]);
                    assert_eq!(
                        request["permit_sha256"],
                        digest(&serde_json::to_vec(&prior).unwrap())
                    );
                    assert_eq!(request["height"], observed);
                    assert_eq!(response["height"], observed);
                    assert_eq!(request["genesis_sha256"], p["engine_genesis_sha256"]);
                    assert_eq!(response["genesis_sha256"], request["genesis_sha256"]);
                    assert_eq!(request["tip_block_hash_hex"], tip);
                    assert_eq!(response["block_hash_hex"], tip);
                    assert_eq!(response["permit_sha256"], request["permit_sha256"]);
                    assert_eq!(response["new_signatures"], 0);
                }
                _ => panic!("unselected original native duty"),
            }
        }
        assert_eq!(observed, height);
        assert_eq!(tip, p["tip_block_hash_hex"]);
        assert_eq!(writers.len(), 4);
        let first = writers[0].snapshot().unwrap();
        assert!(first.descriptor().dpos_b10_retained_local());
        assert_eq!(first.height(), height);
        assert_eq!(first.state_hash(), id(&p["state_hash_hex"]));
        let expected = first
            .descriptor()
            .members()
            .iter()
            .map(|m| m.cec_public_key)
            .collect::<std::collections::BTreeSet<_>>();
        let mut actual = std::collections::BTreeSet::new();
        for (index, writer) in writers.iter().enumerate() {
            assert_eq!(std::sync::Arc::strong_count(writer), 1);
            assert!(actual.insert(writer.public_key().unwrap()));
            let state = writer.snapshot().unwrap();
            assert_eq!(state.height(), height);
            assert_eq!(state.state_hash(), first.state_hash());
            assert!(state.context() == first.context());
            let status = writer.financial_handover_status().unwrap();
            assert!(
                status.ready
                    && status.lifetime_known_originals
                        == usize::try_from(known_per_writer[index]).unwrap(),
                "writer {index} private original count differs from selected permit: {status:?}"
            );
            let cp = writer.checkpoint_record(height).unwrap().unwrap();
            assert!(cp.committed);
            assert_eq!(cp.engine_block_hash, id(&p["tip_block_hash_hex"]));
            assert_eq!(cp.state_hash, first.state_hash());
        }
        assert!(actual == expected);
        assert!(
            remaining_work > Duration::ZERO
                && remaining_work.subsec_nanos() == 0
                && remaining_work.as_secs() <= 1500
        );
        let budget = remaining_work
            .checked_add(Duration::from_secs(300))
            .unwrap()
            .as_secs()
            .min(expires.checked_sub(now()).unwrap());
        assert!(budget > 0 && now() < work);
        let mut driver = Self::spawn(binary, root, &format!("{budget}s"));
        driver.retained = Some((decisions, u64::try_from(count / 2).unwrap()));
        driver.a1_continuation_deadlines = Some((work, expires));
        let response=driver.call(json!({"op":"resume_b10_a1_exact_prefix","purpose":"same-a1-retained-01-complete-prefix","height":height,"genesis_sha256":p["engine_genesis_sha256"],"tip_block_hash_hex":p["tip_block_hash_hex"],"permit_sha256":hex::encode(independent_permit_sha),"source_commit":hex::encode(executed_source)}));
        assert_eq!(response["op"], "resume_b10_a1_exact_prefix");
        assert_eq!(response["height"], height);
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["genesis_sha256"], p["engine_genesis_sha256"]);
        assert_eq!(response["block_hash_hex"], p["tip_block_hash_hex"]);
        assert_eq!(
            response["permit_sha256"],
            hex::encode(independent_permit_sha)
        );
        driver
    }
    /// Reconcile only A1's original init, refused before public output or key
    /// loading. The caller owns the unchanged absolute primary deadline; this
    /// remaining duration grants no new signing duty or execution allowance.
    pub fn with_a1_zero_sign_init(binary: &Path, root: &Path, remaining: Duration) -> Self {
        assert!(remaining > Duration::ZERO && remaining <= Duration::from_secs(1500));
        let original = Self::a1_zero_sign_original(root);
        let request: Value = serde_json::from_slice(&original).unwrap();
        assert!(
            request["op"].as_str() == Some("init"),
            "A1 original is not init"
        );
        let app = hex::decode(request["app_state_hex"].as_str().unwrap()).unwrap();
        let wrapper: Value = serde_json::from_slice(&app).unwrap();
        assert!(wrapper["schema_version"].as_str() == Some("cec-engine-app-state-nam-v1"));
        let descriptor = hex::decode(wrapper["network_descriptor_hex"].as_str().unwrap()).unwrap();
        let descriptor: Value = serde_json::from_slice(&descriptor).unwrap();
        assert!(
            descriptor["schema_version"].as_str()
                == Some(cec_core::pndr_dpos_b10_a1_binding::DESCRIPTOR_SCHEMA)
        );
        assert!(
            descriptor["staking"]["local_profile_hex"].as_str()
                == Some(hex::encode(cec_core::pndr_dpos_b10_a1_binding::profile()).as_str())
        );
        let alarm = remaining.checked_add(Duration::from_secs(300)).unwrap();
        let mut driver = Self::spawn(binary, root, &format!("{}ns", alarm.as_nanos()));
        driver.retained = Some((root.parent().unwrap().join("driver-decisions"), 0));
        driver.reconciled_a1_zero_sign_request = true;
        driver
    }
    fn a1_zero_sign_original(root: &Path) -> Vec<u8> {
        use std::{
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        };
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b10_a1_binding::RUN_ROOT).join("public")
        );
        assert_eq!(root.canonicalize().unwrap(), root);
        let parent = root.parent().unwrap();
        let decisions = parent.join("driver-decisions");
        for directory in [parent, root, decisions.as_path()] {
            let metadata = fs::symlink_metadata(directory).unwrap();
            assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        }
        // Normal Go init requires an empty public directory. Even an empty
        // native blocks/custody directory forbids this narrowly selected path.
        assert!(
            fs::read_dir(root).unwrap().next().is_none(),
            "A1 public output forbids zero-sign init"
        );
        for name in ["engine", "native-init-result.json"] {
            assert!(
                matches!(fs::symlink_metadata(parent.join(name)), Err(error)
                if error.kind() == std::io::ErrorKind::NotFound),
                "A1 native state forbids zero-sign init"
            );
        }
        let mut entries = fs::read_dir(&decisions).unwrap();
        assert!(entries.next().unwrap().unwrap().file_name() == "0000-request.json");
        assert!(
            entries.next().is_none(),
            "A1 original duty is no longer response-free"
        );
        let path = decisions.join("0000-request.json");
        let named = fs::symlink_metadata(&path).unwrap();
        assert!(named.is_file() && !named.file_type().is_symlink());
        assert_eq!(named.uid(), unsafe { libc::geteuid() });
        assert_eq!(named.permissions().mode() & 0o777, 0o600);
        assert_eq!(named.nlink(), 1);
        const MAX_INIT_BYTES: u64 = 2 * 1024 * 1024;
        assert!(named.len() > 0 && named.len() <= MAX_INIT_BYTES);
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .unwrap();
        let opened = file.metadata().unwrap();
        assert!(
            opened.is_file()
                && opened.dev() == named.dev()
                && opened.ino() == named.ino()
                && opened.uid() == named.uid()
                && opened.nlink() == 1
                && opened.permissions().mode() & 0o777 == 0o600
                && opened.len() == named.len()
        );
        let mut original = Vec::with_capacity(named.len() as usize);
        file.take(MAX_INIT_BYTES + 1)
            .read_to_end(&mut original)
            .unwrap();
        assert!(original.len() as u64 == named.len());
        original
    }
    /// Sole B08 pre-init routing correction: the original Rust harness rejected
    /// Go CLI flags before reading stdin. Reuse its exact durable init request;
    /// any public output, response or changed diagnostics forbids this path.
    pub fn with_b08_original_preinit(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        request: &Value,
    ) -> (Self, Value) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let parent = root.parent().unwrap();
        let decisions = parent.join("driver-decisions");
        for path in [root, decisions.as_path()] {
            let m = fs::symlink_metadata(path).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink());
            assert_eq!(m.uid(), unsafe { libc::geteuid() });
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(
            fs::read_dir(root).unwrap().count(),
            0,
            "public output forbids zero-sign pre-init continuation"
        );
        assert_eq!(fs::read_dir(&decisions).unwrap().count(), 1);
        let retained = decisions.join("0000-request.json");
        let m = fs::symlink_metadata(&retained).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink());
        assert_eq!(m.uid(), unsafe { libc::geteuid() });
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
        assert_eq!(m.nlink(), 1);
        assert_eq!(request["op"], "init");
        let mut canonical = serde_json::to_vec(request).unwrap();
        canonical.push(b'\n');
        assert!(
            fs::read(retained).unwrap() == canonical,
            "original B08 pre-init request differs"
        );
        assert_eq!(
            fs::read(parent.join("fixture-stderr.log")).unwrap(),
            b"error: Unrecognized option: 't'\n"
        );
        assert!(
            fs::read(parent.join("fixture-stdout.log"))
                .unwrap()
                .is_empty()
        );
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        // The existing fsynced 0000-request is this operation's durable intent.
        // Failure after this send is uncertain; public-output/response checks
        // prohibit repeating this special correction after any actual init.
        let response = driver.call(request.clone());
        driver.retained = Some((decisions, 0));
        driver.retain(0, "response", &response);
        driver.retained.as_mut().unwrap().1 = 1;
        (driver, response)
    }
    /// Sole B08 missing-first-previous-authority correction. The Go owner
    /// independently reconstructs original height zero and replays only the
    /// exact diagnosed pre-signature guard before acknowledging this resume.
    pub fn with_b08_original_first_block(
        binary: &Path,
        root: &Path,
        timeout: Duration,
    ) -> (Self, Value) {
        use sha2::{Digest, Sha256};
        let component = root.parent().unwrap();
        assert_eq!(
            component,
            Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b08/component-upgrade-01"
            )
        );
        let decisions = component.join("driver-decisions");
        assert_eq!(fs::read_dir(&decisions).unwrap().count(), 3);
        let init: Value =
            serde_json::from_slice(&fs::read(decisions.join("0000-response.json")).unwrap())
                .unwrap();
        let refused = fs::read(decisions.join("0001-request.json")).unwrap();
        assert!(!decisions.join("0001-response.json").exists());
        assert!(fs::read_dir(root.join("blocks")).unwrap().next().is_none());
        let diagnostic = fs::read_to_string(component.join("fixture-stdout.log")).unwrap();
        assert_eq!(
            diagnostic.matches("S08_KEYED_AUTHORITY_REQUIRED").count(),
            1
        );
        let request = json!({"op":"resume_b08_original_first_block","purpose":"same-original-b08-first-block-before-signature", "genesis_sha256":init["genesis_sha256"],"refused_request_sha256":hex::encode(Sha256::digest(&refused))});
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 2));
        let response = driver.call(request.clone());
        assert_eq!(response["op"], request["op"]);
        assert_eq!(response["height"], 0);
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["genesis_sha256"], request["genesis_sha256"]);
        assert_eq!(
            response["refused_request_sha256"],
            request["refused_request_sha256"]
        );
        (driver, init)
    }
    pub fn block_b08_original_first(&mut self, request: BlockRequest<'_>) -> Value {
        let mut corrected = request.encode();
        let previous = corrected
            .as_object_mut()
            .unwrap()
            .remove("previous_validators")
            .expect("missing correction");
        assert_eq!(previous, corrected["current_validators"]);
        let (directory, _) = self.retained.as_ref().unwrap();
        let original: Value =
            serde_json::from_slice(&fs::read(directory.join("0001-request.json")).unwrap())
                .unwrap();
        assert!(
            corrected == original,
            "corrected first block changed original bytes beyond previous authority"
        );
        corrected["previous_validators"] = previous;
        self.call(corrected)
    }
    /// Resume the SAME B04 signed producer only at complete retained duties.
    /// The Go owner independently validates all original signed bytes and keys;
    /// incomplete signing requests never acquire authority from this collector.
    pub fn with_b04_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let decisions = root.parent().unwrap().join("driver-decisions");
        for directory in [root, decisions.as_path()] {
            let m = fs::symlink_metadata(directory).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink());
            assert_eq!(m.uid(), unsafe { libc::geteuid() });
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        let count = fs::read_dir(&decisions).unwrap().count();
        assert!(
            count >= 6 && count % 2 == 0,
            "incomplete original signing duty forbids restart"
        );
        let mut height = 0u64;
        let mut genesis = None;
        let mut tip = None;
        for sequence in 0..count / 2 {
            let read = |kind: &str| {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let m = fs::symlink_metadata(&path).unwrap();
                assert!(m.is_file() && !m.file_type().is_symlink() && m.len() <= 64 * 1024 * 1024);
                assert_eq!(m.uid(), unsafe { libc::geteuid() });
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
                serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap()
            };
            let request = read("request");
            let response = read("response");
            match request["op"].as_str().unwrap() {
                "init" => {
                    assert_eq!(sequence, 0);
                    assert_eq!(response["op"], "init");
                    genesis = Some(response["genesis_sha256"].clone());
                }
                "block" => {
                    height += 1;
                    assert_eq!(request["height"], height);
                    assert_eq!(response["height"], height);
                    tip = Some(response["block_hash_hex"].clone());
                }
                "resume_b04_exact_prefix" => {
                    assert_eq!(request["height"], height);
                    assert_eq!(response["new_signatures"], 0);
                    assert_eq!(response["block_hash_hex"], tip.clone().unwrap());
                }
                _ => panic!("unselected producer duty forbids B04 continuation"),
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, u64::try_from(count / 2).unwrap()));
        let response=driver.call(json!({"op":"resume_b04_exact_prefix","purpose":"same-b04-financial-01-complete-prefix","height":height,"genesis_sha256":genesis.unwrap(),"tip_block_hash_hex":tip.unwrap()}));
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["height"], height);
        driver
    }
    /// Restore only the selected P3 producer's complete original prefix. The
    /// worker authenticates custody and every retained signing decision before
    /// returning the same H0/tip, without issuing any new signature.
    pub fn with_b10_p3_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        Self::with_b10_supply_vesting_continuation(
            binary,
            root,
            timeout,
            cec_core::pndr_dpos_b10_p3_binding::RUN_ROOT,
            "resume_b10_p3_exact_prefix",
            "same-b10-p3-supply-vesting-01-complete-prefix",
            cec_core::pndr_dpos_b10_p3_binding::MAX_NATIVE_HEIGHT,
        )
    }
    /// The fresh F1 selection uses its own exact root and never adopts v1 custody.
    pub fn with_b10_p3_f1_retained_timeout(binary: &Path, root: &Path, timeout: Duration) -> Self {
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b10_p3_f1_binding::RUN_ROOT).join("public")
        );
        assert_eq!(root.canonicalize().unwrap(), root);
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0 && timeout.as_secs() <= 900);
        Self::with_retained_timeout(binary, root, timeout)
    }
    pub fn with_b10_p3_f1_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        Self::with_b10_supply_vesting_continuation(
            binary,
            root,
            timeout,
            cec_core::pndr_dpos_b10_p3_f1_binding::RUN_ROOT,
            "resume_b10_p3_f1_exact_prefix",
            "same-b10-p3-supply-vesting-02-f1-complete-prefix",
            cec_core::pndr_dpos_b10_p3_f1_binding::MAX_NATIVE_HEIGHT,
        )
    }
    /// Resume only the same P4 primary's complete original signing prefix.
    /// The producer authenticates every decision and returns the original tip
    /// without issuing a signature or changing retained custody.
    pub fn with_b10_p4_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        Self::with_b10_supply_vesting_continuation(
            binary,
            root,
            timeout,
            cec_core::pndr_dpos_b10_p4_binding::RUN_ROOT,
            "resume_b10_p4_exact_prefix",
            "same-b10-p4-conditional-01-complete-prefix",
            cec_core::pndr_dpos_b10_p4_binding::MAX_NATIVE_HEIGHT,
        )
    }
    /// Continue the exact fresh P5 primary; no replacement custody or signatures.
    pub fn with_b10_p5_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        Self::with_b10_supply_vesting_continuation(
            binary,
            root,
            timeout,
            cec_core::pndr_dpos_b10_p5_binding::RUN_ROOT,
            "resume_b10_p5_exact_prefix",
            "same-b10-p5-native-swap-01-complete-prefix",
            cec_core::pndr_dpos_b10_p5_binding::MAX_NATIVE_HEIGHT,
        )
    }
    /// Continue only the P6 primary's complete retained signing decisions.
    pub fn with_b10_p6_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        Self::with_b10_supply_vesting_continuation(
            binary,
            root,
            timeout,
            cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT,
            "resume_b10_p6_exact_prefix",
            "same-b10-p6-integrated-01-complete-prefix",
            cec_core::pndr_dpos_b10_p6_binding::MAX_NATIVE_HEIGHT,
        )
    }
    /// Fresh P7 custody stays in its sole declared primary.
    pub fn with_b10_p7(binary: &Path, root: &Path, timeout: Duration) -> Self {
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b10_p7_binding::RUN_ROOT).join("public")
        );
        Self::with_retained_timeout(binary, root, timeout)
    }
    pub fn with_b10_p7_retained_timeout(binary: &Path, root: &Path, timeout: Duration) -> Self {
        Self::with_b10_p7(binary, root, timeout)
    }
    /// Reconcile every original P7 signing decision before continuing that custody.
    pub fn with_b10_p7_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        Self::with_b10_supply_vesting_continuation(
            binary,
            root,
            timeout,
            cec_core::pndr_dpos_b10_p7_binding::RUN_ROOT,
            "resume_b10_p7_exact_prefix",
            "same-b10-p7-lifetime-01-complete-prefix",
            cec_core::pndr_dpos_b10_p7_binding::MAX_NATIVE_HEIGHT,
        )
    }
    fn with_b10_supply_vesting_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        run_root: &str,
        operation: &str,
        purpose: &str,
        max_height: u64,
    ) -> Self {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0 && timeout.as_secs() <= 900);
        assert_eq!(root, Path::new(run_root).join("public"));
        assert_eq!(root.canonicalize().unwrap(), root);
        let decisions = root.parent().unwrap().join("driver-decisions");
        for directory in [root, decisions.as_path()] {
            let metadata = fs::symlink_metadata(directory).unwrap();
            assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        }
        let count = fs::read_dir(&decisions).unwrap().count();
        assert!(
            count >= 2 && count % 2 == 0 && count <= 1024,
            "incomplete original signing duty forbids selected B10 restart"
        );
        let mut height = 0u64;
        let mut genesis = None;
        let mut tip = json!("");
        for sequence in 0..count / 2 {
            let read = |kind: &str| {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let metadata = fs::symlink_metadata(&path).unwrap();
                assert!(
                    metadata.is_file()
                        && !metadata.file_type().is_symlink()
                        && metadata.len() <= 64 * 1024 * 1024
                );
                assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
                assert_eq!(metadata.nlink(), 1);
                assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
                serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap()
            };
            let request = read("request");
            let response = read("response");
            assert_eq!(response["op"], request["op"]);
            match request["op"].as_str().unwrap() {
                "init" => {
                    assert_eq!(sequence, 0);
                    assert_eq!(response["genesis_sha256"].as_str().unwrap().len(), 64);
                    genesis = Some(response["genesis_sha256"].clone());
                }
                "block" => {
                    height += 1;
                    assert!(height <= max_height);
                    assert_eq!(request["height"], height);
                    assert_eq!(response["height"], height);
                    tip = response["block_hash_hex"].clone();
                }
                selected if selected == operation => {
                    assert_eq!(request["purpose"], purpose);
                    assert_eq!(request["height"], height);
                    assert_eq!(response["height"], height);
                    assert_eq!(request["genesis_sha256"], genesis.clone().unwrap());
                    assert_eq!(response["genesis_sha256"], genesis.clone().unwrap());
                    assert_eq!(request["tip_block_hash_hex"], tip);
                    assert_eq!(response["block_hash_hex"], tip);
                    assert_eq!(response["new_signatures"], 0);
                }
                _ => panic!("unselected producer duty forbids selected B10 continuation"),
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, u64::try_from(count / 2).unwrap()));
        let response = driver.call(json!({"op":operation,"purpose":purpose,
            "height":height,"genesis_sha256":genesis.unwrap(),"tip_block_hash_hex":tip}));
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["height"], height);
        driver
    }

    /// The handover-complete B04 tail needs only its authenticated surviving keys.
    /// Its independently frozen seedless projection retains all signing duties.
    pub fn with_b04_surviving_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        use std::os::unix::fs::PermissionsExt;
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let directory = root.parent().unwrap().join("surviving-driver-decisions");
        let m = fs::symlink_metadata(&directory).unwrap();
        assert!(m.is_dir() && !m.file_type().is_symlink());
        assert_eq!(m.permissions().mode() & 0o777, 0o700);
        let count = fs::read_dir(&directory).unwrap().count();
        assert!(count >= 78 && count % 2 == 0);
        let mut height = 0;
        let mut genesis = Value::Null;
        let mut tip = Value::Null;
        for sequence in 0..count / 2 {
            for kind in ["request", "response"] {
                let path = directory.join(format!("{sequence:04}-{kind}.json"));
                let m = fs::symlink_metadata(&path).unwrap();
                assert!(m.is_file() && !m.file_type().is_symlink() && m.len() <= 64 * 1024 * 1024);
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
                let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                if kind == "request" {
                    assert!(matches!(
                        value["op"].as_str(),
                        Some(
                            "init_public"
                                | "block"
                                | "resume_b04_exact_prefix"
                                | "resume_b04_surviving_prefix"
                        )
                    ));
                } else {
                    match value["op"].as_str().unwrap() {
                        "init" => genesis = value["genesis_sha256"].clone(),
                        "block" => {
                            height = value["height"].as_u64().unwrap();
                            tip = value["block_hash_hex"].clone();
                        }
                        "resume_b04_exact_prefix" | "resume_b04_surviving_prefix" => {
                            assert_eq!(value["new_signatures"], 0)
                        }
                        _ => panic!("unselected surviving signing duty"),
                    }
                }
            }
        }
        assert!(height >= 38);
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((directory, u64::try_from(count / 2).unwrap()));
        let response=driver.call(json!({"op":"resume_b04_surviving_prefix","purpose":"same-b04-financial-01-surviving-prefix","height":height,"genesis_sha256":genesis,"tip_block_hash_hex":tip}));
        assert_eq!(response["new_signatures"], 0);
        assert_eq!(response["height"], height);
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
    /// The B06 pre-initialization continuation owns the SAME complete original
    /// init/H1/H2 history. The new operation restores context without signing.
    pub fn with_b06_pre_init_continuation(binary: &Path, root: &Path, timeout: Duration) -> Self {
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("native/public")
        );
        Self::with_retained_continuation(binary, root, timeout)
    }
    /// Exact B06 initialized/pre-enrollment cut. The prior H2 restore signed
    /// nothing; its completed request and response remain part of the history.
    pub fn with_b06_pre_enrollment_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
    ) -> Self {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("native/public")
        );
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let decisions = root.parent().unwrap().join("driver-decisions");
        for directory in [root, decisions.as_path()] {
            let m = fs::symlink_metadata(directory).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink());
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(fs::read_dir(&decisions).unwrap().count(), 8);
        for (sequence, operation) in ["init", "block", "block", "resume_b06_f1_h2"]
            .into_iter()
            .enumerate()
        {
            for kind in ["request", "response"] {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let m = fs::symlink_metadata(&path).unwrap();
                assert!(m.is_file() && !m.file_type().is_symlink());
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
                let v: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                assert_eq!(v["op"], operation);
                if sequence == 3 && kind == "response" {
                    assert_eq!(v["new_signatures"], 0);
                    assert_eq!(v["height"], 2);
                }
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 4));
        driver
    }
    /// Exact B06 enrolled/pre-protection cut. Both prior H2 restores signed
    /// nothing; its completed request and response remain part of the history.
    pub fn with_b06_pre_protection_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
    ) -> Self {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("native/public")
        );
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let decisions = root.parent().unwrap().join("driver-decisions");
        for directory in [root, decisions.as_path()] {
            let m = fs::symlink_metadata(directory).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink());
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(fs::read_dir(&decisions).unwrap().count(), 10);
        for (sequence, operation) in [
            "init",
            "block",
            "block",
            "resume_b06_f1_h2",
            "resume_b06_f1_pre_enrollment_h2",
        ]
        .into_iter()
        .enumerate()
        {
            for kind in ["request", "response"] {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let m = fs::symlink_metadata(&path).unwrap();
                assert!(m.is_file() && !m.file_type().is_symlink());
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
                let v: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                assert_eq!(v["op"], operation);
                if sequence >= 3 && kind == "response" {
                    assert_eq!(v["new_signatures"], 0);
                    assert_eq!(v["height"], 2);
                }
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 5));
        driver
    }
    /// Exact B06 retained first-protection cut. Three prior H2 restores signed
    /// nothing; its completed request and response remain part of the history.
    pub fn with_b06_first_protection_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
    ) -> Self {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("native/public")
        );
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let decisions = root.parent().unwrap().join("driver-decisions");
        for directory in [root, decisions.as_path()] {
            let m = fs::symlink_metadata(directory).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink());
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(fs::read_dir(&decisions).unwrap().count(), 12);
        for (sequence, operation) in [
            "init",
            "block",
            "block",
            "resume_b06_f1_h2",
            "resume_b06_f1_pre_enrollment_h2",
            "resume_b06_f1_pre_protection_h2",
        ]
        .into_iter()
        .enumerate()
        {
            for kind in ["request", "response"] {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let m = fs::symlink_metadata(&path).unwrap();
                assert!(m.is_file() && !m.file_type().is_symlink());
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
                let v: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                assert_eq!(v["op"], operation);
                if sequence >= 3 && kind == "response" {
                    assert_eq!(v["new_signatures"], 0);
                    assert_eq!(v["height"], 2);
                }
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 6));
        driver
    }
    /// Exact B06 retained guarded-bootstrap cut. Four prior H2 restores signed
    /// nothing; its completed request and response remain part of the history.
    pub fn with_b06_guarded_bootstrap_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
    ) -> Self {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("native/public")
        );
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let decisions = root.parent().unwrap().join("driver-decisions");
        for directory in [root, decisions.as_path()] {
            let m = fs::symlink_metadata(directory).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink());
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(fs::read_dir(&decisions).unwrap().count(), 14);
        for (sequence, operation) in [
            "init",
            "block",
            "block",
            "resume_b06_f1_h2",
            "resume_b06_f1_pre_enrollment_h2",
            "resume_b06_f1_pre_protection_h2",
            "resume_b06_f1_first_protection_h2",
        ]
        .into_iter()
        .enumerate()
        {
            for kind in ["request", "response"] {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let m = fs::symlink_metadata(&path).unwrap();
                assert!(m.is_file() && !m.file_type().is_symlink());
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
                let v: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                assert_eq!(v["op"], operation);
                if sequence >= 3 && kind == "response" {
                    assert_eq!(v["new_signatures"], 0);
                    assert_eq!(v["height"], 2);
                }
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 7));
        driver
    }
    /// Exact B06 saved before-prepare H3 cut. Five prior H2 restores signed
    /// nothing; its completed request and response remain part of the history.
    pub fn with_b06_before_prepare_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
    ) -> Self {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("native/public")
        );
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let decisions = root.parent().unwrap().join("driver-decisions");
        for directory in [root, decisions.as_path()] {
            let m = fs::symlink_metadata(directory).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink());
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(fs::read_dir(&decisions).unwrap().count(), 18);
        for (sequence, operation) in [
            "init",
            "block",
            "block",
            "resume_b06_f1_h2",
            "resume_b06_f1_pre_enrollment_h2",
            "resume_b06_f1_pre_protection_h2",
            "resume_b06_f1_first_protection_h2",
            "resume_b06_f1_guarded_bootstrap_h2",
            "block",
        ]
        .into_iter()
        .enumerate()
        {
            for kind in ["request", "response"] {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let m = fs::symlink_metadata(&path).unwrap();
                assert!(m.is_file() && !m.file_type().is_symlink());
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
                let v: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                assert_eq!(v["op"], operation);
                if (3..=7).contains(&sequence) && kind == "response" {
                    assert_eq!(v["new_signatures"], 0);
                    assert_eq!(v["height"], 2);
                }
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        driver.retained = Some((decisions, 9));
        driver
    }
    /// Exact B06 stopped H5 after normal Prepare and queue-expiry. The sole
    /// next duty is a zero-sign rejoin; append is permitted only after that reply.
    pub fn with_b06_before_worker_completion_continuation(
        binary: &Path,
        root: &Path,
        timeout: Duration,
        reconcile_original_request: bool,
        after_history_collector: bool,
        before_submit_continuation: bool,
        after_unconsumed_submit10: bool,
        effectful_tail11: bool,
        reconcile_h11_request22: bool,
        completed_h13: bool,
    ) -> Self {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            root,
            Path::new(cec_core::pndr_dpos_b06_binding::RUN_ROOT).join("native/public")
        );
        assert!(timeout.as_secs() > 0 && timeout.subsec_nanos() == 0);
        let decisions = root.parent().unwrap().join("driver-decisions");
        for directory in [root, decisions.as_path()] {
            let m = fs::symlink_metadata(directory).unwrap();
            assert!(m.is_dir() && !m.file_type().is_symlink());
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(
            fs::read_dir(&decisions).unwrap().count(),
            if completed_h13 {
                assert!(
                    effectful_tail11
                        && !reconcile_h11_request22
                        && !reconcile_original_request
                        && !after_unconsumed_submit10
                );
                50
            } else if effectful_tail11 {
                44 + usize::from(reconcile_h11_request22)
            } else if after_unconsumed_submit10 {
                38
            } else if before_submit_continuation {
                34
            } else if after_history_collector {
                28
            } else {
                24 + usize::from(reconcile_original_request)
            }
        );
        let mut operations = vec![
            "init",
            "block",
            "block",
            "resume_b06_f1_h2",
            "resume_b06_f1_pre_enrollment_h2",
            "resume_b06_f1_pre_protection_h2",
            "resume_b06_f1_first_protection_h2",
            "resume_b06_f1_guarded_bootstrap_h2",
            "block",
            "resume_b06_f1_before_prepare_h3",
            "block",
            "block",
        ];
        if after_history_collector || before_submit_continuation {
            assert!(!reconcile_original_request);
            operations.extend(["resume_b06_f1_before_worker_completion_h5", "block"]);
        }
        if before_submit_continuation {
            operations.extend(["resume_b06_f1_after_history_collector_h6", "block", "block"]);
        }
        if after_unconsumed_submit10 || effectful_tail11 {
            assert!(before_submit_continuation);
            operations.extend(["resume_b06_f1_before_submit_continuation_h8", "block"]);
        }
        if effectful_tail11 {
            assert!(!after_unconsumed_submit10);
            operations.extend([
                "resume_b06_f1_before_submit_continuation_h9",
                "block",
                "block",
            ]);
        }
        if completed_h13 {
            operations.extend(["resume_b06_f1_effectful_tail_h11", "block", "block"]);
        }
        for (sequence, operation) in operations.into_iter().enumerate() {
            for kind in ["request", "response"] {
                let path = decisions.join(format!("{sequence:04}-{kind}.json"));
                let m = fs::symlink_metadata(&path).unwrap();
                assert!(m.is_file() && !m.file_type().is_symlink());
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
                let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                assert_eq!(value["op"], operation);
                if ((3..=7).contains(&sequence)
                    || sequence == 9
                    || sequence == 12
                    || sequence == 14
                    || sequence == 17
                    || sequence == 19
                    || sequence == 22)
                    && kind == "response"
                {
                    assert_eq!(value["new_signatures"], 0);
                    assert_eq!(
                        value["height"],
                        if sequence == 22 {
                            11
                        } else if sequence == 19 {
                            9
                        } else if sequence == 17 {
                            8
                        } else if sequence == 14 {
                            6
                        } else if sequence == 12 {
                            5
                        } else if sequence == 9 {
                            3
                        } else {
                            2
                        }
                    );
                }
                if [1, 2, 8, 10, 11, 13, 15, 16, 18, 20, 21, 23, 24].contains(&sequence) {
                    assert_eq!(
                        value["height"],
                        match sequence {
                            8 => 3,
                            10 => 4,
                            11 => 5,
                            13 => 6,
                            15 => 7,
                            16 => 8,
                            18 => 9,
                            20 => 10,
                            21 => 11,
                            23 => 12,
                            24 => 13,
                            n => n,
                        }
                    );
                }
            }
        }
        let mut driver = Self::spawn(binary, root, &format!("{}s", timeout.as_secs()));
        if reconcile_original_request {
            let path = decisions.join("0012-request.json");
            let m = fs::symlink_metadata(&path).unwrap();
            assert!(m.is_file() && !m.file_type().is_symlink());
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
            assert!(!decisions.join("0012-response.json").exists());
            let request: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            assert_eq!(request["op"], "resume_b06_f1_before_worker_completion_h5");
            assert_eq!(
                request["purpose"],
                "same-prepared-original-before-worker-completion"
            );
        }
        driver.retained = Some((
            decisions,
            if completed_h13 {
                25
            } else if effectful_tail11 {
                22
            } else if after_unconsumed_submit10 {
                19
            } else if before_submit_continuation {
                17
            } else if after_history_collector {
                14
            } else {
                12
            },
        ));
        if reconcile_h11_request22 {
            assert!(effectful_tail11 && !reconcile_original_request && !after_unconsumed_submit10);
            let decisions = &driver.retained.as_ref().unwrap().0;
            let path = decisions.join("0022-request.json");
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            assert!(!decisions.join("0022-response.json").exists());
            let pending: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(pending["op"], "resume_b06_f1_effectful_tail_h11");
            assert_eq!(
                pending["purpose"],
                "same-accepted-original09-after-tail12-height-fix"
            );
        }
        driver.reconciled_b06_h11_zero_sign_request = reconcile_h11_request22;
        driver.reconciled_b06_zero_sign_request = reconcile_original_request;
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
    /// Fresh B09 test-only producer; original requests and signing identities
    /// remain retained before each call, including a partial failed execution.
    pub fn with_participation_timeout(binary: &Path, root: &Path, timeout: Duration) -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let decisions = root.parent().unwrap().join("driver-decisions");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&decisions)
            .unwrap();
        let mut driver = Self::spawn_selected(
            binary,
            root,
            &format!("{}s", timeout.as_secs()),
            "^TestB09SignedParticipationFixture$",
        );
        driver.retained = Some((decisions, 0));
        driver
    }
    fn spawn(binary: &Path, root: &Path, timeout: &str) -> Self {
        Self::spawn_selected(binary, root, timeout, "^TestS07SignedEvidenceFixture$")
    }
    fn spawn_selected(binary: &Path, root: &Path, timeout: &str, selector: &str) -> Self {
        let mut child = Command::new(binary)
            .args(["-test.run", selector, "-test.v=true"])
            .arg(format!("-test.timeout={timeout}"))
            .env("CEC_S07_SIGNED_ROOT", root)
            .env("CEC_B09_SIGNED_ROOT", root)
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
            reconciled_a1_zero_sign_request: false,
            reconciled_a1_restore_request: None,
            reconciled_a6_restore_response: None,
            reconciled_a6_enrollment_block_request: None,
            a1_continuation_deadlines: None,
            reconciled_b06_zero_sign_request: false,
            reconciled_b06_h11_zero_sign_request: false,
        }
    }
    pub fn call(&mut self, request: Value) -> Value {
        if let Some((work, expires)) = self.a1_continuation_deadlines {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let deadline = match request["op"].as_str() {
                Some(
                    "finish"
                    | "resume_b10_a1_h10_pre_financial"
                    | "resume_b10_a1_h22_tail"
                    | "resume_b10_a1_exact_prefix"
                    | "resume_b10_a6_v6_h17"
                    | "resume_b10_a6_v6_h18_signed19"
                    | "resume_b10_a6_v6_h19_signed20"
                    | "resume_b10_a6_wide_h20"
                    | "resume_b10_a6_wide_h65_signed66"
                    | "resume_b10_a6_wide_h65_published_adopt"
                    | "resume_b10_a6_wide_h72_signed73"
                    | "resume_b10_a6_enrollment_h20_pending21"
                    | "resume_b10_a6_enrollment_h21_signed22",
                ) => expires,
                Some("block") => work,
                _ => panic!("unselected A1 continuation operation"),
            };
            assert!(now < deadline, "A1 continuation absolute deadline expired");
        }
        let sequence = self.retained.as_ref().map_or(0, |(_, sequence)| *sequence);
        if let Some(pending) = &self.reconciled_a6_enrollment_block_request {
            assert_eq!(
                self.retained.as_ref().unwrap().0,
                Path::new(cec_core::pndr_dpos_b10_a6_binding::ENROLLMENT_RUN_ROOT)
                    .join("driver-decisions")
            );
            assert_eq!(sequence, 21);
            assert_eq!(request["op"], "block");
            assert_eq!(request["height"], 21);
            let mut canonical = serde_json::to_vec(&request).unwrap();
            canonical.push(b'\n');
            assert_eq!(&canonical, pending, "changed original pending enrollment21");
        } else if let Some((pending_sequence, pending)) = &self.reconciled_a1_restore_request {
            assert_eq!(sequence, *pending_sequence);
            let operation = match pending_sequence {
                11 => "resume_b10_a1_h10_pre_financial",
                18 => {
                    assert_eq!(
                        self.retained.as_ref().unwrap().0,
                        Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_HISTORY_RUN_ROOT)
                            .join("driver-decisions")
                    );
                    "resume_b10_a6_v6_h17"
                }
                21 => {
                    if self.retained.as_ref().unwrap().0
                        == Path::new(cec_core::pndr_dpos_b10_a6_binding::WIDE_RUN_ROOT)
                            .join("driver-decisions")
                    {
                        "resume_b10_a6_wide_h20"
                    } else {
                        assert_eq!(
                            self.retained.as_ref().unwrap().0,
                            Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_HISTORY_RUN_ROOT)
                                .join("driver-decisions")
                        );
                        "resume_b10_a6_v6_h18_signed19"
                    }
                }
                23 => {
                    assert_eq!(
                        self.retained.as_ref().unwrap().0,
                        Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_HISTORY_RUN_ROOT)
                            .join("driver-decisions")
                    );
                    "resume_b10_a6_v6_h19_signed20"
                }
                68 => {
                    assert_eq!(
                        self.retained.as_ref().unwrap().0,
                        Path::new(cec_core::pndr_dpos_b10_a6_binding::WIDE_RUN_ROOT)
                            .join("driver-decisions")
                    );
                    "resume_b10_a6_wide_h65_signed66"
                }
                69 => {
                    assert_eq!(
                        self.retained.as_ref().unwrap().0,
                        Path::new(cec_core::pndr_dpos_b10_a6_binding::WIDE_RUN_ROOT)
                            .join("driver-decisions")
                    );
                    "resume_b10_a6_wide_h65_published_adopt"
                }
                77 => {
                    assert_eq!(
                        self.retained.as_ref().unwrap().0,
                        Path::new(cec_core::pndr_dpos_b10_a6_binding::WIDE_RUN_ROOT)
                            .join("driver-decisions")
                    );
                    "resume_b10_a6_wide_h72_signed73"
                }
                24 => "resume_b10_a1_h22_tail",
                _ => panic!("unselected A1 pending phase"),
            };
            assert!(self.a1_continuation_deadlines.is_some());
            assert!(
                !self.reconciled_a1_zero_sign_request
                    && !self.reconciled_b06_zero_sign_request
                    && !self.reconciled_b06_h11_zero_sign_request
            );
            assert_eq!(request["op"], operation);
            let mut canonical = serde_json::to_vec(&request).unwrap();
            canonical.push(b'\n');
            assert!(
                pending == &canonical,
                "different A1 pending restore request"
            );
            // This sole, already durable zero-sign duty skips create_new once.
        } else if self.reconciled_a1_zero_sign_request {
            assert!(
                !self.reconciled_b06_zero_sign_request
                    && !self.reconciled_b06_h11_zero_sign_request
            );
            assert_eq!(sequence, 0);
            assert!(
                request["op"].as_str() == Some("init"),
                "A1 reconciliation only admits init"
            );
            let (directory, _) = self.retained.as_ref().unwrap();
            assert_eq!(
                directory,
                &Path::new(cec_core::pndr_dpos_b10_a1_binding::RUN_ROOT).join("driver-decisions")
            );
            let root = directory.parent().unwrap().join("public");
            let original = Self::a1_zero_sign_original(&root);
            let mut canonical = serde_json::to_vec(&request).unwrap();
            canonical.push(b'\n');
            assert!(original == canonical, "A1 original init request differs");
            // Only this already-fsynced original intent skips create_new.
        } else if self.reconciled_b06_h11_zero_sign_request {
            // This sole retained request is read-only and originally failed
            // before its first response. Never generalize this to a signing op.
            assert!(!self.reconciled_b06_zero_sign_request);
            assert_eq!(sequence, 22);
            assert_eq!(request["op"], "resume_b06_f1_effectful_tail_h11");
            assert_eq!(
                request["purpose"],
                "same-accepted-original09-after-tail12-height-fix"
            );
            let (directory, _) = self.retained.as_ref().unwrap();
            assert!(!directory.join("0022-response.json").exists());
            let mut canonical = serde_json::to_vec(&request).unwrap();
            canonical.push(b'\n');
            assert_eq!(
                fs::read(directory.join("0022-request.json")).unwrap(),
                canonical
            );
        } else if self.reconciled_b06_zero_sign_request {
            // Only the failed H5 read-only zero-sign join may reuse an existing
            // intent. No signing operation or different sequence can use this.
            assert_eq!(sequence, 12);
            assert_eq!(request["op"], "resume_b06_f1_before_worker_completion_h5");
            assert_eq!(
                request["purpose"],
                "same-prepared-original-before-worker-completion"
            );
            let (directory, _) = self.retained.as_ref().unwrap();
            assert!(!directory.join("0012-response.json").exists());
            let mut canonical = serde_json::to_vec(&request).unwrap();
            canonical.push(b'\n');
            assert_eq!(
                fs::read(directory.join("0012-request.json")).unwrap(),
                canonical
            );
        } else {
            self.retain(sequence, "request", &request);
        }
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
                if let Some(original) = &self.reconciled_a6_restore_response {
                    assert!(matches!(
                        (sequence, request["op"].as_str()),
                        (18, Some("resume_b10_a6_v6_h17"))
                            | (21, Some("resume_b10_a6_v6_h18_signed19"))
                            | (21, Some("resume_b10_a6_wide_h20"))
                            | (68, Some("resume_b10_a6_wide_h65_signed66"))
                            | (69, Some("resume_b10_a6_wide_h65_published_adopt"))
                            | (77, Some("resume_b10_a6_wide_h72_signed73"))
                            | (23, Some("resume_b10_a6_v6_h19_signed20"))
                    ));
                    let mut canonical = serde_json::to_vec(&response).unwrap();
                    canonical.push(b'\n');
                    assert_eq!(
                        original, &canonical,
                        "different retained no-sign audit response"
                    );
                } else {
                    self.retain(sequence, "response", &response);
                }
                self.reconciled_a6_restore_response = None;
                self.reconciled_a6_enrollment_block_request = None;
                self.reconciled_a1_zero_sign_request = false;
                self.reconciled_a1_restore_request = None;
                self.reconciled_b06_zero_sign_request = false;
                self.reconciled_b06_h11_zero_sign_request = false;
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
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                let mut request = [0; 8192];
                let mut received = 0;
                let header_end = loop {
                    // TCP can split any part of the request, including the
                    // height. Parse only a complete bounded HTTP header.
                    if let Some(end) = request[..received]
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                    {
                        break end + 4;
                    }
                    assert!(received < request.len(), "fixture HTTP header exceeds 8KiB");
                    let remaining = deadline
                        .checked_duration_since(std::time::Instant::now())
                        .expect("fixture HTTP header timed out");
                    socket.set_read_timeout(Some(remaining)).unwrap();
                    let n = match socket.read(&mut request[received..]) {
                        Ok(n) => n,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) => panic!("fixture HTTP header read: {error}"),
                    };
                    assert!(n > 0, "fixture HTTP header ended before terminator");
                    received += n;
                };
                let line = std::str::from_utf8(&request[..header_end])
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap();
                let mut fields = line.split_whitespace();
                assert_eq!(fields.next(), Some("GET"));
                let path = fields.next().unwrap();
                assert!(matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")));
                assert!(fields.next().is_none());
                let selected = path.strip_prefix('/').unwrap();
                assert!(!selected.starts_with('/'));
                let (kind, query) = selected.split_once('?').unwrap();
                assert!(matches!(kind, "block" | "commit" | "validators"));
                let height_text = query
                    .split('&')
                    .find_map(|p| p.strip_prefix("height="))
                    .unwrap();
                let height: u64 = height_text.parse().unwrap();
                // This transport only exposes selected immutable files. The
                // native verifier and checked permit own protocol/run bounds.
                assert!(height > 0);
                assert_eq!(height.to_string(), height_text);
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

#[test]
fn public_rpc_reads_height66_without_protocol_authority() {
    use std::{
        io::{Read, Write},
        net::TcpStream,
        os::unix::fs::DirBuilderExt,
        time::{SystemTime, UNIX_EPOCH},
    };
    let directory = std::env::temp_dir().join(format!(
        "cec-public-rpc-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    fs::write(directory.join("block-66.json"), br#"{"transport_only":66}"#).unwrap();
    let rpc = PublicRpc::new(directory.clone());
    let get = |height: u64, fragmented: bool| {
        let mut socket = TcpStream::connect(rpc.address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        if fragmented {
            socket.write_all(b"GET /block?height=").unwrap();
            std::thread::sleep(Duration::from_millis(10));
            socket
                .write_all(format!("{height} HTTP/1.1\r\nHost: loc").as_bytes())
                .unwrap();
            std::thread::sleep(Duration::from_millis(10));
            socket
                .write_all(b"alhost\r\nConnection: close\r\n\r\n")
                .unwrap();
        } else {
            socket.write_all(format!("GET /block?height={height} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        }
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        serde_json::from_str::<Value>(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    assert_eq!(get(66, true)["result"]["transport_only"], 66);
    assert!(get(97, false).get("error").is_some());
    assert_eq!(get(66, true)["result"]["transport_only"], 66);
    drop(rpc);
    fs::remove_file(directory.join("block-66.json")).unwrap();
    fs::remove_dir(directory).unwrap();
}
