//! Closed W03 S07 composition. All financial verdicts come from the existing
//! owner actor, authenticated history and retained native outbox.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CoordinatorSelection {
    schema: String,
    root: PathBuf,
    provider_build_id: String,
    original_runtime_sha256: String,
    native_manifest_sha256: String,
    original_coordinator: PinnedFile,
    original_admission_deadline_ns: u128,
    coordinator: PinnedFile,
    continuation: Option<RetainedContinuation>,
}

/// Independently selected owner allowance; it never replaces original terms.
#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedContinuation {
    schema: String,
    root: PathBuf,
    original_deadline_sha256: String,
    original_runtime_sha256: String,
    native_manifest_sha256: String,
    original_admission_deadline_ns: u128,
    started_monotonic_ns: u128,
    deadline_monotonic_ns: u128,
    admission_deadline_monotonic_ns: u128,
    retained_fence_sha256: String,
    incoming_candidate_sha256: String,
}

fn continuation_bounds(value: &RetainedContinuation, now: u128, phase_end: u128) -> bool {
    value.started_monotonic_ns.checked_add(3_600_000_000_000) == Some(value.deadline_monotonic_ns)
        && value
            .admission_deadline_monotonic_ns
            .checked_add(600_000_000_000)
            == Some(value.deadline_monotonic_ns)
        && now >= value.started_monotonic_ns
        && now < value.admission_deadline_monotonic_ns
        && phase_end > now
        && phase_end <= value.admission_deadline_monotonic_ns
}

// Shared by coordinator startup and the inherited readiness trust boundary.
// Neither path reconstructs a Run or replaces the original context.
fn selected_coordinator(root: &Path, phase_end: u128) -> Check<Option<CoordinatorSelection>> {
    if let Some(path) = std::env::var_os("CEC_W03_S07_COORDINATOR_SELECTION") {
        let path = PathBuf::from(path);
        let raw = read(&path, 65536)?;
        let selection: CoordinatorSelection = ck(
            serde_json::from_slice(&raw),
            "W03_S07_COORDINATOR_SELECTION",
        )?;
        let runtime_raw = read(&root.join("runtime.json"), 65536)?;
        let runtime: Value = ck(serde_json::from_slice(&runtime_raw), "W03_S07_RUNTIME")?;
        let coordinator: PinnedFile = ck(
            serde_json::from_value(runtime["coordinator"].clone()),
            "W03_S07_ORIGINAL_COORDINATOR",
        )?;
        need(
            root == Path::new(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[1])
                && root.join("original-owner-offline.json").is_file()
                && std::env::var("CEC_W03_S07_DENIED").ok().as_deref() == Some("1")
                && selection.schema == "cec-wallet-w03-s07-coordinator-selection-v1"
                && selection.root.as_path() == root
                && hash(&selection.provider_build_id).is_ok()
                && path
                    == root.join(format!(
                        "s07-coordinator-selection-{}{}.json",
                        selection.provider_build_id,
                        if selection.continuation.is_some() {
                            "-continuation-01"
                        } else {
                            ""
                        }
                    ))
                && std::env::var("CEC_W03_S07_COORDINATOR_SELECTION_SHA256").ok()
                    == Some(hex::encode(Sha256::digest(&raw)))
                && selection.original_runtime_sha256 == hex::encode(Sha256::digest(&runtime_raw))
                && selection.native_manifest_sha256
                    == hex::encode(Sha256::digest(read(
                        &root.join("native/manifest.json"),
                        4 * 1024 * 1024,
                    )?))
                && selection.original_coordinator.path == coordinator.path
                && selection.original_coordinator.sha256_hex == coordinator.sha256_hex,
            "W03_S07_EXACT_COORDINATOR_SUCCESSOR_CONTEXT",
        )?;
        match &selection.continuation {
            Some(continuation) => {
                let path = PathBuf::from(
                    std::env::var_os("CEC_W03_S07_CONTINUATION")
                        .ok_or("W03_S07_CONTINUATION_SELECTION")?,
                );
                need(
                    path == root.join("retained-continuation-01.json"),
                    "W03_S07_CONTINUATION_EXACT_PATH",
                )?;
                let raw = read(&path, 65536)?;
                let selected: RetainedContinuation =
                    ck(serde_json::from_slice(&raw), "W03_S07_CONTINUATION_RECORD")?;
                let original = read(
                    &root
                        .parent()
                        .ok_or("W03_S07_CONTINUATION_ROOT")?
                        .join("live-deadline.json"),
                    65536,
                )?;
                let deadline: Value = ck(
                    serde_json::from_slice(&original),
                    "W03_S07_CONTINUATION_ORIGINAL_DEADLINE",
                )?;
                let original_end = deadline["deadline_monotonic_ns"]
                    .as_u64()
                    .ok_or("W03_S07_CONTINUATION_ORIGINAL_DEADLINE")?
                    as u128;
                let original_start = deadline["started_monotonic_ns"]
                    .as_u64()
                    .ok_or("W03_S07_CONTINUATION_ORIGINAL_DEADLINE")?
                    as u128;
                let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
                need(
                    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                        && clock.tv_sec >= 0
                        && clock.tv_nsec >= 0,
                    "W03_S07_CONTINUATION_CLOCK",
                )?;
                let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
                need(
                    std::env::var("CEC_W03_S07_CONTINUATION_SHA256").ok()
                        == Some(hex::encode(Sha256::digest(&raw)))
                        && &selected == continuation
                        && continuation.schema == "cec-wallet-w03-s07-retained-continuation-v1"
                        && continuation.root.as_path() == root
                        && continuation.original_deadline_sha256
                            == hex::encode(Sha256::digest(&original))
                        && deadline["schema"] == "cec-wallet-w03-s07-original-deadline-v1"
                        && original_start.checked_add(10_800_000_000_000) == Some(original_end)
                        && continuation
                            .original_admission_deadline_ns
                            .checked_add(600_000_000_000)
                            == Some(original_end)
                        && continuation.original_admission_deadline_ns
                            == selection.original_admission_deadline_ns
                        && continuation.original_runtime_sha256
                            == selection.original_runtime_sha256
                        && continuation.native_manifest_sha256 == selection.native_manifest_sha256
                        && continuation.retained_fence_sha256
                            == hex::encode(Sha256::digest(read(
                                &root.join("restored/p/same-pair-fence"),
                                8 * 1024 * 1024,
                            )?))
                        && hash(&continuation.incoming_candidate_sha256).is_ok()
                        && continuation_bounds(continuation, now, phase_end),
                    "W03_S07_EXACT_RETAINED_CONTINUATION",
                )?;
            }
            None => {
                need(
                    std::env::var_os("CEC_W03_S07_CONTINUATION").is_none()
                        && std::env::var_os("CEC_W03_S07_CONTINUATION_SHA256").is_none()
                        && phase_end <= selection.original_admission_deadline_ns,
                    "W03_S07_ORIGINAL_COORDINATOR_PARENT",
                )?;
            }
        }
        hash(&selection.coordinator.sha256_hex)?;
        let expected =
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256")
                .join(&selection.coordinator.sha256_hex);
        need(
            selection.coordinator.path == expected
                && ck(
                    std::fs::canonicalize(&expected),
                    "W03_S07_COORDINATOR_CANONICAL",
                )? == expected,
            "W03_S07_IMMUTABLE_COORDINATOR_SUCCESSOR",
        )?;
        return Ok(Some(selection));
    } else {
        need(
            std::env::var_os("CEC_W03_S07_CONTINUATION").is_none()
                && std::env::var_os("CEC_W03_S07_CONTINUATION_SHA256").is_none(),
            "W03_S07_CONTINUATION_REQUIRES_COORDINATOR_SELECTION",
        )?;
    }
    Ok(None)
}

fn continuation_readiness_bounds(
    marker: &Value,
    original: &Value,
    value: &RetainedContinuation,
    now: u128,
    end: u128,
    phase: u128,
) -> bool {
    marker["schema"] == "cec-wallet-w03-s07-device-loss-v1"
        && marker["original_owner_processes_stopped"] == true
        && marker["original_deadline"] == *original
        && continuation_bounds(value, now, phase)
        && now < end
        && end <= phase
}

pub(super) fn retained_readiness_parent(
    root: &Path,
    marker: &Value,
    now: u128,
    end: u128,
    phase: u128,
) -> Check<bool> {
    let selected =
        selected_coordinator(root, phase)?.ok_or("W03_S07_READINESS_CONTINUATION_SELECTION")?;
    let continuation = selected
        .continuation
        .ok_or("W03_S07_READINESS_CONTINUATION_REQUIRED")?;
    let original: Value = ck(
        serde_json::from_slice(&read(
            &root
                .parent()
                .ok_or("W03_S07_CONTINUATION_ROOT")?
                .join("live-deadline.json"),
            65536,
        )?),
        "W03_S07_CONTINUATION_ORIGINAL_DEADLINE",
    )?;
    Ok(continuation_readiness_bounds(
        marker,
        &original,
        &continuation,
        now,
        end,
        phase,
    ))
}

/// Scoped children share this phase's existing private PID/mount namespace.
/// Strict owner-peer checks stay in the maintained transport.
struct EmbeddedCoordinators {
    children: Vec<std::process::Child>,
}
impl EmbeddedCoordinators {
    fn stop(&mut self) -> Check {
        let mut good = true;
        for child in &mut self.children {
            match child.try_wait() {
                Ok(Some(_)) => continue,
                Ok(None) => {
                    // Child remains unreaped, so its PID cannot be reused here.
                    if unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) } != 0 {
                        good = false;
                    }
                }
                Err(_) => {
                    good = false;
                }
            }
        }
        let end = Instant::now() + Duration::from_secs(5);
        for child in &mut self.children {
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        good &= status.success();
                        break;
                    }
                    Ok(None) if Instant::now() < end => {
                        std::thread::sleep(Duration::from_millis(20))
                    }
                    _ => {
                        // Only this retained Child, after bounded SIGTERM wait.
                        good = false;
                        let _ = child.kill();
                        good &= child.wait().is_ok();
                        break;
                    }
                }
            }
        }
        self.children.clear();
        need(good, "W03_S07_EMBEDDED_COORDINATOR_STOP")
    }
}
impl Drop for EmbeddedCoordinators {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
fn embedded_roles(phase: &str) -> &'static [usize] {
    match phase {
        "restore-old-p"
        | "resume-old-p"
        | "resume-old-p-observer"
        | "resume-old-p-entropy"
        | "resume-old-p-publication"
        | "resume-old-p-deliveries"
        | "adopt-latest-p"
        | "observe-p"
        | "intake-final-p"
        | "observer-check" => &[0],
        "restore-q" | "onward-cut" | "onward-query" | "observe-q" | "intake-final-q" => &[1],
        "accounting" => &[0, 1],
        _ => &[],
    }
}
fn coordinator_transport_ready(endpoint: &Path, deadline: Instant) -> Check<bool> {
    match std::fs::symlink_metadata(endpoint) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("W03_S07_COORDINATOR_ENDPOINT".into()),
        Ok(_) => (),
    }
    let mut stream = match cec_abci::pndr_transport::connect_owner_nonblocking(endpoint) {
        Ok(stream) => stream,
        // The endpoint may appear just before its listener accepts. No request
        // was dispatched; only the bounded readiness loop may observe again.
        Err(cec_abci::pndr_publication::Error::Unavailable) => return Ok(false),
        Err(_) => return Err("W03_S07_COORDINATOR_OWNER_PEER".into()),
    };
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or("W03_S07_COORDINATOR_PARENT")?;
    let timeout = left.min(Duration::from_secs(5));
    ck(
        stream.set_read_timeout(Some(timeout)),
        "W03_S07_COORDINATOR_TIMEOUT",
    )?;
    ck(
        stream.set_write_timeout(Some(timeout)),
        "W03_S07_COORDINATOR_TIMEOUT",
    )?;
    let mut request = b"PNDR-NATIVE-COORD-v1\n".to_vec();
    request.push(25);
    request.extend(0u64.to_be_bytes());
    ck(
        stream.write_all(&request),
        "W03_S07_COORDINATOR_READINESS_WRITE",
    )?;
    ck(
        stream.shutdown(std::net::Shutdown::Write),
        "W03_S07_COORDINATOR_READINESS_WRITE",
    )?;
    let mut expected = b"PNDR-NATIVE-COORD-RESULT-v1\n".to_vec();
    expected.push(6);
    expected.extend(0u64.to_be_bytes());
    let mut response = vec![0; expected.len()];
    ck(
        stream.read_exact(&mut response),
        "W03_S07_COORDINATOR_READINESS_READ",
    )?;
    let mut extra = [0];
    need(
        response == expected
            && ck(stream.read(&mut extra), "W03_S07_COORDINATOR_READINESS_EOF")? == 0,
        "W03_S07_COORDINATOR_EXPECTED_DENIED",
    )?;
    Ok(true)
}
impl Run {
    /// Explicit same-run coordinator correction. Catalog clients retain the
    /// original executable authenticated by the protected native binding.
    fn w03_s07_provider(&self) -> Check<PinnedFile> {
        let mut coordinator: PinnedFile = ck(
            serde_json::from_value(self.input["coordinator"].clone()),
            "W03_S07_COORDINATOR_PIN",
        )?;
        need(
            coordinator.sha256_hex == self.role("provider")?.sha256_hex,
            "W03_S07_ORIGINAL_COORDINATOR",
        )?;
        let phase_end = if std::env::var_os("CEC_W03_S07_COORDINATOR_SELECTION").is_some() {
            std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
                .map_err(|_| "W03_S07_COORDINATOR_PARENT")?
                .parse::<u128>()
                .map_err(|_| "W03_S07_COORDINATOR_PARENT")?
        } else {
            0
        };
        if let Some(selection) = selected_coordinator(&self.root, phase_end)? {
            need(
                selection.original_coordinator.path == coordinator.path
                    && selection.original_coordinator.sha256_hex == coordinator.sha256_hex,
                "W03_S07_ORIGINAL_COORDINATOR",
            )?;
            coordinator = selection.coordinator;
        }
        Ok(coordinator)
    }
    fn w03_s07_embedded(&self, phase: &str, deadline: Instant) -> Check<EmbeddedCoordinators> {
        let roles = embedded_roles(phase);
        let mut owned = EmbeddedCoordinators {
            children: Vec::new(),
        };
        if roles.is_empty() || !self.root.join("original-owner-offline.json").exists() {
            return Ok(owned);
        }
        let coordinator = self.w03_s07_provider()?;
        let worker = ck(coordinator.worker(), "W03_S07_COORDINATOR_PIN")?;
        let archive = self.role("archive")?;
        for &n in roles {
            need(
                self.root
                    .join("imports")
                    .join(NAMES[n])
                    .join("originals")
                    .is_dir(),
                "W03_S07_IMPORTED_COORDINATOR_REQUIRED",
            )?;
            if n == 1 {
                need(
                    self.root.join("restored/p/latest-adopted.json").is_file(),
                    "W03_S07_LATEST_INTRODUCED_REQUIRED",
                )?;
            }
            let endpoint = self.root.join(NAMES[n]).join("c.sock");
            need(
                matches!(std::fs::symlink_metadata(&endpoint),
                Err(error) if error.kind()==std::io::ErrorKind::NotFound),
                "W03_S07_COORDINATOR_ENDPOINT_ALREADY_PRESENT",
            )?;
            let plan = self.root.join(format!("s07-services-3-{n}.plan"));
            let mut expected = b"PNDRW03STAGE\x01".to_vec();
            expected.push(3);
            for path in [&self.root, &self.root.join("clock"), &archive.path] {
                use std::os::unix::ffi::OsStrExt;
                let bytes = path.as_os_str().as_bytes();
                expected.extend(
                    u32::try_from(bytes.len())
                        .map_err(|_| "W03_S07_COORDINATOR_PLAN")?
                        .to_be_bytes(),
                );
                expected.extend(bytes);
            }
            expected.extend(hash(&archive.sha256_hex)?);
            expected.extend([1, n as u8]);
            need(
                read(&plan, 16384)? == expected,
                "W03_S07_EXACT_IMPORTED_COORDINATOR_PLAN",
            )?;
            let child = ck(
                std::process::Command::new(&worker.path)
                    .args([std::ffi::OsStr::new("--local-current"), plan.as_os_str()])
                    .env_clear()
                    .env("LANG", "C")
                    .env("LC_ALL", "C")
                    .env("RAYON_NUM_THREADS", "4")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::inherit())
                    .stderr(std::process::Stdio::inherit())
                    .spawn(),
                "W03_S07_EMBEDDED_COORDINATOR_START",
            )?;
            owned.children.push(child);
        }
        loop {
            need(Instant::now() < deadline, "W03_S07_COORDINATOR_PARENT")?;
            for child in &mut owned.children {
                need(
                    ck(child.try_wait(), "W03_S07_COORDINATOR_STATUS")?.is_none(),
                    "W03_S07_COORDINATOR_TERMINAL",
                )?;
            }
            let mut ready = true;
            for &n in roles {
                ready &= coordinator_transport_ready(
                    &self.root.join(NAMES[n]).join("c.sock"),
                    deadline,
                )?;
            }
            if ready {
                return Ok(owned);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn w03_s07_final_catalog_usage(&self) -> Check {
        let mut accounts = serde_json::Map::new();
        for n in 0..2 {
            let raw = ck(
                crate::pndr_send_protection::coordinator_request_for_capacity(
                    &self.root.join(NAMES[n]).join("c.sock"),
                    37,
                    &[],
                    cec_core::pndr_publication::Capacity::DposI5LocalV1,
                ),
                "W03_S07_FINAL_CATALOG_USAGE",
            )?;
            let tag = b"PNDRCURRENTPREFIX\x01";
            need(
                raw.len() == tag.len() + 32 + 8 + 16 * 8 && raw.starts_with(tag),
                "W03_S07_USAGE_EXACT_FRAME",
            )?;
            let mut at = tag.len();
            let pair = hex::encode(&raw[at..at + 32]);
            at += 32;
            let number = |at: &mut usize| -> u64 {
                let value =
                    u64::from_be_bytes(raw[*at..*at + 8].try_into().expect("bounded usage field"));
                *at += 8;
                value
            };
            let serial = number(&mut at);
            let mut namespaces = serde_json::Map::new();
            for name in ["sa", "ra", "sb", "rb"] {
                namespaces.insert(
                    name.into(),
                    json!({"events":number(&mut at),"objects":number(&mut at),
                    "protected_sets":number(&mut at),"object_bytes":number(&mut at)}),
                );
            }
            accounts.insert(
                NAMES[n].into(),
                json!({"pair":pair,"publication_serial":serial,"namespaces":namespaces}),
            );
        }
        save(
            &self.root.join("results/catalog-usage-final.json"),
            &json!({"accounts":accounts,"scope":"fresh catalog diagnostic; not chain inclusion"}),
        )
    }
}

fn record(path: &Path) -> Check<Value> {
    ck(
        serde_json::from_slice(&read(path, 1_048_576)?),
        "W03_S07_RECORD",
    )
}
fn command_id(value: &Value) -> Check<[u8; 16]> {
    ck(
        hex::decode(value["command"].as_str().ok_or("W03_S07_COMMAND")?),
        "W03_S07_COMMAND",
    )?
    .try_into()
    .map_err(|_| "W03_S07_COMMAND".into())
}
fn exact_terms(label: &str) -> Check<(usize, usize, u64)> {
    match label {
        "incoming" => Ok((0, 1, 37)),
        "onward" => Ok((1, 0, 35)),
        _ => Err("W03_S07_PAYMENT_SCOPE".into()),
    }
}
fn selected_mixed_terms(label: &str) -> Check<(usize, usize, u64)> {
    if label == "replacement" {
        Ok((0, 1, 37))
    } else {
        exact_terms(label)
    }
}
impl Run {
    pub(super) fn w03_s07_journey(&self) -> bool {
        cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS
            .iter()
            .any(|r| self.root == Path::new(r))
    }
    pub(super) fn w03_s07_restored_selected(&self, n: usize) -> bool {
        self.w03_s07_journey() && n < 2 && self.root.join("original-owner-offline.json").exists()
    }
    fn w03_s07_scope(&self) -> Check {
        need(self.w03_s07_journey(), "W03_S07_EXACT_ROOT")?;
        need(
            self.genesis
                .ledger()
                .staking()
                .ok_or("W03_S07_STAKING")?
                .config()
                .epoch_blocks()
                == 5,
            "W03_S07_ACTUAL_FIVE_BLOCK_EPOCH",
        )?;
        need(
            self.genesis
                .ledger()
                .registry()
                .tokens()
                .contains_key(&[1; 32]),
            "W03_S07_TOKEN",
        )
    }
    fn w03_s07_profile(&self) -> Check {
        self.w03_s07_scope()?;
        let c = self.genesis.ledger().context();
        save(
            &self.root.join("results/w03-s07-profile.json"),
            &json!({"status":"PASS",
            "profile":"DposS06Local","epoch_blocks":5,"network":hex::encode(c.network),
            "configuration":hex::encode(c.config),"proof_profile":hex::encode(c.profile),
            "genesis":hex::encode(self.genesis.ledger().genesis_hash()),
            "engine_genesis_sha256":hex::encode(self.genesis.engine_sha256()),
            "capacity_profile":hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity())}),
        )
    }
    fn selected_mixed_legs(&self, label: &str) -> Check<Vec<api::PaymentLeg>> {
        let (_, recipient, amount) = selected_mixed_terms(label)?;
        let root = self.card(recipient, false)?.0;
        Ok([[0; 32], [1; 32]]
            .into_iter()
            .map(|asset| api::PaymentLeg {
                root_hex: root.clone(),
                asset_hex: hex::encode(asset),
                amount,
            })
            .collect())
    }
    /// Keep immutable candidate/proof/input evidence separate from evolving
    /// finality and completion. A stopped actor owns no database here.
    fn capture_selected_mixed(&self, label: &str, target: u64, suffix: &str) -> Check {
        let (sender, _, _) = selected_mixed_terms(label)?;
        let approval = record(&self.root.join(format!("requests/{label}-approval.json")))?;
        let command = command_id(&approval)?;
        let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
        let op = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "W03_S07_WORKFLOW",
        )?
        .ok_or("W03_S07_WORKFLOW")?;
        let native = op.native_command;
        let outbox = ck(owner.wallet.store.pndr_outbox(&native), "W03_S07_OUTBOX")?
            .ok_or("W03_S07_OUTBOX")?;
        let request = ck(
            owner.wallet.store.pndr_send_request(&native),
            "W03_S07_REQUEST",
        )?
        .ok_or("W03_S07_REQUEST")?;
        let intent = ck(owner.wallet.store.intent_data(&native), "W03_S07_INTENT")?;
        let frames = ck(owner.wallet.store.pndr_frames(&native), "W03_S07_FRAMES")?
            .ok_or("W03_S07_FRAMES")?;
        need(
            outbox.outputs.len() == 4 && frames.len() == 4 && request.fee == 1,
            "W03_S07_MIXED_OUTPUTS",
        )?;
        need(
            ck(
                owner.wallet.pndr_owner_proof_dispatched(native),
                "W03_S07_DISPATCH",
            )?,
            "W03_S07_REAL_DISPATCH",
        )?;
        need(
            ck(
                owner.wallet.store.pndr_workflow_initial_protection(&native),
                "W03_S07_PROTECTION",
            )?,
            "W03_S07_FULL_INITIAL_PROTECTION",
        )?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&outbox.bytes),
            "W03_S07_CANDIDATE",
        )?;
        need(!candidate.proof.is_empty(), "W03_S07_REAL_PROOF")?;
        let descriptor = self.genesis.ledger().descriptor();
        let verifier = ck(
            cec_nam::proof::Verifier::new(
                descriptor.nam_context().clone(),
                descriptor.nam_artifacts(),
            ),
            "W03_S07_VERIFIER",
        )?;
        let checked = ck(verifier.verify(&outbox.bytes), "W03_S07_REAL_PROOF_VERIFY")?;
        need(
            checked.identity() == outbox.tx && checked.body().fee == 1,
            "W03_S07_CANDIDATE_BINDING",
        )?;
        let outputs=outbox.outputs.iter().map(|o| {
            let p=ck(cec_nam::private::Payload::decode(&o.payload),"W03_S07_PAYLOAD")?;
            Ok(json!({"index":p.output_index,"commitment":hex::encode(ck(p.opening.commitment(),"W03_S07_COMMITMENT")?.bytes()),
                "asset":hex::encode(p.opening.asset),"amount":p.opening.amount.to_string(),"role":o.role,"leg":o.leg}))
        }).collect::<Check<Vec<_>>>()?;
        let data = json!({"command":hex::encode(command),"native_command":hex::encode(native),"transaction":hex::encode(outbox.tx),
            "candidate_sha256":hex::encode(Sha256::digest(&outbox.bytes)),"proof_sha256":hex::encode(Sha256::digest(&candidate.proof)),
            "send_request_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&request),"W03_S07_REQUEST_ENCODING")?)),
            "intent_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&intent),"W03_S07_INTENT_ENCODING")?)),
            "inputs":intent.inputs.iter().map(hex::encode).collect::<Vec<_>>(),"fee":request.fee,
            "changes":request.changes.iter().map(|(a,n)|json!({"asset":hex::encode(a),"amount":n.to_string()})).collect::<Vec<_>>(),
            "outputs":outputs,"frames_sha256":frames.iter().map(|f|hex::encode(Sha256::digest(&f.note))).collect::<Vec<_>>(),
            "initial_protection":true});
        let baseline = self
            .root
            .join(format!("results/{label}-uncertain-retained.json"));
        if suffix != "uncertain" && (label != "incoming" || baseline.exists()) {
            need(
                data == record(&baseline)?,
                "W03_S07_EXACT_PROOF_CANDIDATE_INPUTS_REOPEN",
            )?;
        }
        save(
            &self
                .root
                .join(format!("results/{label}-{suffix}-retained.json")),
            &data,
        )
    }
    fn w03_s07_payment(&self, label: &str, target: u64, cut: bool, query_first: bool) -> Check {
        self.w03_s07_scope()?;
        let (sender, _, _) = exact_terms(label)?;
        need(
            (label == "incoming" && !cut && !self.w03_s07_restored_selected(sender))
                || (label == "onward"
                    && self.w03_s07_restored_selected(sender)
                    && (cut != query_first)),
            "W03_S07_PAYMENT_STAGE",
        )?;
        self.selected_mixed_payment(label, target, cut, query_first)
    }
    /// Shared native mechanics. Each caller retains its closed root/terms gate;
    /// this adapter never turns a new label into financial authority.
    pub(super) fn selected_mixed_payment(
        &self,
        label: &str,
        target: u64,
        cut: bool,
        query_first: bool,
    ) -> Check {
        if label == "replacement" {
            self.w03_s08_scope()?;
            need(cut != query_first, "W03_S08_ONE_CUT_THEN_QUERY")?;
        } else {
            self.w03_s07_scope()?;
            need(
                matches!(label, "incoming" | "onward"),
                "W03_S07_PAYMENT_SCOPE",
            )?;
        }
        let (sender, _, amount) = selected_mixed_terms(label)?;
        let legs = self.selected_mixed_legs(label)?;
        let approval = self.root.join(format!("requests/{label}-approval.json"));
        need(
            approval.exists() == query_first,
            "W03_S07_EXACT_ONE_APPROVAL",
        )?;
        let phase_deadline = fees::phase_deadline()?;
        let phase_ns = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
            .map_err(|_| "W03_S07_ORIGINAL_PARENT")?
            .parse::<u128>()
            .map_err(|_| "W03_S07_ORIGINAL_PARENT")?;
        let ready_ns = std::env::var("CEC_NAM_NATIVE_READY_DEADLINE_NS")
            .map_err(|_| "W03_S07_ORIGINAL_PARENT")?
            .parse::<u128>()
            .map_err(|_| "W03_S07_ORIGINAL_PARENT")?;
        need(ready_ns <= phase_ns, "W03_S07_UNCHANGED_NATIVE_PARENT")?;
        // Scheduling only: the inherited controller performs the maintained
        // authenticated handover at the actual write gate. Every ordinary
        // provider/currentness/native authorization check still runs afterward.
        let (ready_deadline, ready) =
            native_ready_handoff()?.ok_or("W03_S07_NATIVE_READY_REQUIRED")?;
        let deadline = phase_deadline.min(ready_deadline);
        if query_first {
            // Preserve the actual protected candidate before the actor can
            // query or continue it. Opening cannot create a replacement proof.
            if label == "incoming" {
                self.capture_selected_mixed(label, target, "uncertain")?;
            } else {
                need(
                    self.root
                        .join(format!("results/{label}-uncertain-retained.json"))
                        .is_file(),
                    "W03_S07_ORIGINAL_CUT_BASELINE_REQUIRED",
                )?;
            }
        }
        let cut_seen = Arc::new(AtomicBool::new(false));
        let response: Option<NativeResponseHook> = if cut {
            let marker = self
                .root
                .join(format!("results/{label}-actual-response-cut.json"));
            let seen = cut_seen.clone();
            Some(Arc::new(move |reply| {
                if seen.swap(true, Ordering::SeqCst) {
                    return Err(cec_api::Code::Unavailable);
                }
                save(&marker,&json!({"status":"ACTUAL_QUEUE_REPLY_SUPPRESSED",
                    "response_sha256":hex::encode(Sha256::digest(serde_json::to_vec(reply).map_err(|_|cec_api::Code::Unavailable)?)),
                    "client_result":"UNKNOWN","possible_native_publication":true})).map_err(|_|cec_api::Code::Unavailable)?;
                Err(cec_api::Code::Unavailable)
            }))
        } else {
            None
        };
        let actor_label = self.unused_label(&format!(
            "{}-{label}-{}",
            if label == "replacement" {
                "w03-s08"
            } else {
                "w03-s07"
            },
            if query_first {
                "query"
            } else if cut {
                "cut"
            } else {
                "send"
            }
        ))?;
        let mut continuation = false;
        self.actor_until_with_recovery(sender,target,true,&actor_label,Some(deadline),Some(ready),None,response,|client,actor| {
            let mut replacement = None;
            let retained=if query_first {
                let saved=record(&approval)?;
                let original=ck(client.load(saved["local_request_id"].as_str().ok_or("W03_S07_LOCAL_REQUEST")?),"W03_S07_LOAD_ORIGINAL")?;
                need(original.command_id()==saved["command"].as_str() && Some(original.request_sha256_hex())==saved["request_sha256"].as_str(),"W03_S07_EXACT_RETAINED_APPROVAL")?;
                if label == "replacement" {
                    let selected=self.w03_s08_load(client,original.local_request_id())?;
                    need(selected.original().request_sha256_hex()==original.request_sha256_hex(),"W03_S08_EXACT_ORIGINAL_BINDING")?;
                    replacement=Some(selected);
                }
                original
            }else{
                // Establish selected public receiving policies through ordinary
                // contact verification. No private original-device input is
                // needed by a restored sender.
                let recipient=selected_mixed_terms(label)?.1;
                for (who,change) in [(sender,false),(sender,true),(recipient,false)] {
                    let (root_hex,raw)=self.card(who,change)?;
                    let verify=Command::VerifyContact{root_hex:root_hex.clone(),label:"W03 S07 selected receiving policy".into(),history_b64:vec![cec_api::encode(&raw)]};
                    let mut answer=client.contact_payment(verify);
                    while matches!(answer,Err(ClientError::UnknownQueryOriginal|ClientError::Deferred)) {
                        need(!actor.is_finished() && Instant::now()<deadline,"W03_S07_CONTACT_PARENT")?;
                        std::thread::sleep(Duration::from_millis(100));
                        answer=client.contact_payment(Command::Contact{root_hex:root_hex.clone()});
                    }
                    let answer=ck(answer,"W03_S07_CONTACT")?;
                    need(answer.valid_for(&Command::Contact{root_hex}),"W03_S07_EXACT_CONTACT")?;
                }
                let query=Command::Quote{legs:legs.clone(),fee:1,memo:"W03 S07 original mixed payment".into(),request_id:None};
                let reply=loop{
                    need(!actor.is_finished() && Instant::now()<deadline,"W03_S07_QUOTE_PARENT")?;
                    match client.contact_payment(query.clone()) {
                        Ok(reply)=>break reply,
                        Err(ClientError::UnknownQueryOriginal|ClientError::Deferred)=>std::thread::sleep(Duration::from_millis(100)),
                        Err(_)=>return Err("W03_S07_QUOTE".into()),
                    }
                };
                need(reply.valid_for(&query),"W03_S07_WHOLE_QUOTE")?;
                let Response::Quote{quote}=reply else{return Err("W03_S07_QUOTE_RESPONSE".into())};
                need(quote.payments()==legs && quote.fee==1,"W03_S07_QUOTE_TERMS")?;
                let command=ck(client.new_contact_command_id(),"W03_S07_COMMAND")?;
                let original=if label == "replacement" {
                    let selected=self.w03_s08_retain(client,command.clone(),quote)?;
                    let original=ck(client.load(selected.original().local_request_id()),"W03_S08_RETAINED_APPROVAL_READBACK")?;
                    replacement=Some(selected);
                    original
                } else {ck(client.retain_contact_confirmation(command.clone(),quote),"W03_S07_RETAIN")?};
                save(&approval,&json!({"command":command,"local_request_id":original.local_request_id(),
                    "request_sha256":original.request_sha256_hex(),"legs":legs,"fee":1}))?;
                let delivery=if let Some(selected)=replacement.as_ref() {selected.deliver_or_query(client)} else {client.deliver_once(&original)};
                match delivery {
                    Ok(reply)=>need(matches!(reply.status,ResponseStatus::Accepted|ResponseStatus::Observed|ResponseStatus::Unknown|ResponseStatus::Deferred),"W03_S07_ADMISSION")?,
                    Err(ClientError::UnknownQueryOriginal|ClientError::Deferred)=>(),
                    Err(_)=>return Err("W03_S07_DELIVERY".into()),
                }
                original
            };
            loop {
                if cut_seen.load(Ordering::SeqCst) {return Ok(())}
                need(!actor.is_finished() && Instant::now()<deadline,"W03_S07_QUERY_PARENT")?;
                let queried=if let Some(selected)=replacement.as_ref() {selected.query_original(client)} else {client.query_original(&retained)};
                let reply=match queried {
                    Ok(reply)=>reply,
                    Err(ClientError::UnknownQueryOriginal|ClientError::Deferred)=>{std::thread::sleep(Duration::from_millis(100));continue},
                    Err(_)=>return Err("W03_S07_ORIGINAL_QUERY".into()),
                };
                if query_first {
                    if let Some(selected)=replacement.as_ref() {
                        // An unknown/refused/guarded display never identifies
                        // an accepted replacement, even if a node hint exists.
                        if reply.status!=ResponseStatus::Observed || reply.error_code.is_some() {
                            std::thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                        let original=Command::Confirm {command_id:retained.local_request_id().into(),quote:selected.approved_quote().clone()};
                        need(reply.contact_payment.as_ref().is_some_and(|r|r.valid_for(&original)),"W03_S08_EXACT_ACCEPTED_ORIGINAL_QUERY")?;
                    }
                }
                if let Some(Response::Operation{operation})=&reply.contact_payment {
                    need(operation.valid() && operation.command_id.as_deref()==retained.command_id()
                        && operation.legs==legs && operation.fee==Some(1),"W03_S07_WHOLE_ORIGINAL_OPERATION")?;
                    if query_first && !self.root.join(format!("results/{label}-first-query.json")).exists() {
                        save(&self.root.join(format!("results/{label}-first-query.json")),&json!({"request_sha256":retained.request_sha256_hex(),"operation":operation}))?;
                    }
                    if let Some(tx)=operation.transaction_id_hex.as_ref() {
                        let address=ck(self.manifest["validators"][1]["api_address"].as_str().ok_or("W03_S07_NATIVE_API")?.parse(),"W03_S07_NATIVE_API")?;
                        let timeout=Duration::from_secs(3).min(deadline.saturating_duration_since(Instant::now()));
                        if cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus{tx_id_hex:tx.clone()},65536,timeout)
                            .is_ok_and(|r|r.into_result().is_ok_and(|v|v["status"]=="CHECKPOINTED")) {
                            save(&self.root.join(format!("results/{label}.json")),&json!({"transaction":tx,"approval":approval,"amount":amount,"fee":1,
                                "scope":"node_hint_authenticated_receipt_follows","query_first":query_first,"continued_original":continuation}))?;
                            return Ok(())
                        }
                    }
                    // Outgoing activity is a Cached display by contract. After
                    // the exact original query, Continue revalidates immutable
                    // operation state and reacquires fresh provider/native
                    // authority; the display itself grants none. Guarded or
                    // unknown query/transport results never enter this branch.
                    if query_first && !continuation && reply.status==ResponseStatus::Observed
                        && operation.freshness==api::Freshness::Cached
                        && operation.initial_protection==api::InitialProtection::Established
                        && operation.financial==api::FinancialState::OutcomeUncertain {
                        continuation=true;
                        let resumed=if let Some(selected)=replacement.as_ref() {selected.continue_original_after(client,&reply)} else {client.continue_original_contact_payment(&retained)};
                        match resumed {
                            Ok(_) | Err(ClientError::UnknownQueryOriginal|ClientError::Deferred)=>(),
                            Err(_)=>return Err("W03_S07_CONTINUE_EXACT_ORIGINAL".into()),
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })?;
        if cut {
            need(
                cut_seen.load(Ordering::SeqCst),
                "W03_S07_ACTUAL_RESPONSE_CUT",
            )?;
        }
        if query_first {
            let report = record(&self.root.join(format!("{actor_label}-actor.json")))?;
            need(
                report["proof_jobs_started"] == 0,
                "W03_S07_REOPEN_NO_SECOND_PROOF",
            )?;
        }
        self.capture_selected_mixed(
            label,
            target,
            if cut {
                "uncertain"
            } else if query_first && label != "incoming" {
                "reopened"
            } else {
                "submitted"
            },
        )
    }
    fn w03_s07_initial(&self, target: u64) -> Check {
        self.w03_s07_scope()?;
        for (n, cec, nam) in [(0, 1000u128, 700u128), (1, 30, 0)] {
            self.snapshot(n, target, &format!("w03-s07-initial-{n}"))?;
            let row = record(&self.root.join(format!("w03-s07-initial-{n}-snapshot.json")))?;
            for (asset, expected) in [([0; 32], cec), ([1; 32], nam)] {
                need(
                    row["balances"][hex::encode(asset)]
                        .as_str()
                        .unwrap_or("0")
                        .parse::<u128>()
                        .ok()
                        == Some(expected),
                    "W03_S07_ACTUAL_INITIAL_BALANCE",
                )?;
            }
        }
        Ok(())
    }
    fn w03_s07_accounting(&self, target: u64) -> Check {
        self.w03_s07_scope()?;
        let incoming = record(&self.root.join("results/incoming-submitted-retained.json"))?;
        let onward = record(&self.root.join("results/onward-reopened-retained.json"))?;
        need(
            incoming["transaction"] != onward["transaction"],
            "W03_S07_DISTINCT_PAYMENTS",
        )?;
        let mut current = self.published(0, &self.config(0, target, false)?)?;
        let descriptor = self.genesis.ledger().descriptor();
        let verifier = ck(
            cec_nam::proof::Verifier::new(
                descriptor.nam_context().clone(),
                descriptor.nam_artifacts(),
            ),
            "W03_S07_ACCOUNTING_VERIFIER",
        )?;
        let mut payments = Vec::new();
        let mut cumulative_fees = 0u128;
        let mut onward_nullifiers = Vec::new();
        need(
            current.view.height() == target && current.view.payment_count() == 2,
            "W03_S07_EXACT_TWO_NATIVE_PAYMENTS",
        )?;
        for retained in [&incoming, &onward] {
            let tx = hash(
                retained["transaction"]
                    .as_str()
                    .ok_or("W03_S07_TRANSACTION")?,
            )?;
            let mut found = None;
            for i in 0..current.view.payment_count() {
                let row = ck(current.view.payment(i), "W03_S07_SIGNED_PAYMENT")?;
                if row.tx != tx {
                    continue;
                }
                need(found.is_none(), "W03_S07_UNIQUE_TRANSACTION")?;
                let checked = ck(verifier.verify(&row.payment), "W03_S07_SIGNED_REAL_PROOF")?;
                need(
                    checked.identity() == tx
                        && checked.body().fee == 1
                        && row.height < target
                        && matches!(&checked.body().kind, cec_nam::operation::Kind::Transfer)
                        && ck(current.view.applied(&tx), "W03_S07_APPLIED")?
                            == Some((row.height, row.index)),
                    "W03_S07_SIGNED_INCLUSION_SUCCESSOR",
                )?;
                cumulative_fees = cumulative_fees
                    .checked_add(u128::from(checked.body().fee))
                    .ok_or("W03_S07_FEE_OVERFLOW")?;
                let nullifiers = checked
                    .body()
                    .nullifiers
                    .iter()
                    .map(|n| hex::encode(n.bytes()))
                    .collect::<Vec<_>>();
                let mut actual = nullifiers.clone();
                actual.sort();
                let mut intended = retained["inputs"]
                    .as_array()
                    .ok_or("W03_S07_INPUTS")?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| "W03_S07_INPUTS".to_owned())
                    })
                    .collect::<Check<Vec<_>>>()?;
                intended.sort();
                need(intended == actual, "W03_S07_REAL_PROOF_INPUTS")?;
                if retained["transaction"] == onward["transaction"] {
                    onward_nullifiers = nullifiers.clone();
                }
                found = Some(
                    json!({"transaction":hex::encode(tx),"inclusion_height":row.height,"index":row.index,"signed_successor":target,"fee":1,"inputs":nullifiers}),
                );
            }
            payments.push(found.ok_or("W03_S07_PAYMENT_NOT_AUTHENTICATED")?);
        }
        let state_hash = hex::encode(current.view.state_hash());
        let fee_holding = ck(current.view.collected_fees(), "W03_S07_FEE_HOLDING")?;
        let staking =
            ck(current.view.staking(), "W03_S07_FEE_FUNDING")?.ok_or("W03_S07_STAKING_REQUIRED")?;
        // DPoS distributes fees into authenticated block funding. The current
        // holding is not a cumulative counter; join it to proof-derived fees.
        need(
            cumulative_fees == 2
                && fee_holding == 0
                && staking.height() == target
                && staking.funded_fee_atoms() == cumulative_fees,
            "W03_S07_EXACT_TWO_FEES",
        )?;
        // This fully verified owner already holds P at the common cut.
        self.snapshot_with_owner(0, target, "w03-s07-final-0", &mut current)?;
        drop(current);
        let mut accounts = Vec::new();
        let mut used_later_assets = Vec::new();
        for (n, cec, nam) in [(0, 997u128, 698u128), (1, 31, 2)] {
            let label = format!("w03-s07-final-{n}");
            if n == 1 {
                self.snapshot(n, target, &label)?;
            }
            let row = record(&self.root.join(format!("{label}-snapshot.json")))?;
            need(
                row["height"] == target && row["state_hash"] == state_hash,
                "W03_S07_COMMON_VERIFIED_CUT",
            )?;
            for (asset, expected) in [([0; 32], cec), ([1; 32], nam)] {
                need(
                    row["balances"][hex::encode(asset)]
                        .as_str()
                        .unwrap_or("0")
                        .parse::<u128>()
                        .ok()
                        == Some(expected),
                    "W03_S07_ACTUAL_FINAL_BALANCE",
                )?;
            }
            let notes = row["notes"].as_array().ok_or("W03_S07_FINAL_NOTES")?;
            if n == 1 {
                for note in notes {
                    if note["origin"] == incoming["transaction"]
                        && onward_nullifiers.iter().any(|nf| note["nullifier"] == *nf)
                    {
                        need(
                            note["amount"] == "37" && note["spent"] == true,
                            "W03_S07_RECOVERED_LATER_INPUT_SPENT",
                        )?;
                        used_later_assets
                            .push(note["asset"].as_str().ok_or("W03_S07_ASSET")?.to_owned());
                    }
                }
            }
            let outputs = notes
                .iter()
                .filter(|note| note["origin"] == onward["transaction"])
                .collect::<Vec<_>>();
            need(
                outputs.len() == 2 && outputs.iter().all(|note| note["eligible"] == true),
                "W03_S07_ACTUAL_RECIPIENT_CHANGE_SPENDABLE",
            )?;
            if n == 0 {
                need(
                    outputs.iter().all(|note| note["amount"] == "35"),
                    "W03_S07_RECIPIENT_MIXED_AMOUNTS",
                )?;
            }
            accounts.push(row);
        }
        used_later_assets.sort();
        let mut required = vec![hex::encode([0; 32]), hex::encode([1; 32])];
        required.sort();
        need(
            used_later_assets == required,
            "W03_S07_BOTH_RECOVERED_LATER_ASSET_INPUTS",
        )?;
        save(
            &self.root.join("results/w03-s07-accounting.json"),
            &json!({"status":"PASS","height":target,"state_hash":state_hash,
            "payments":payments,"cumulative_cec_fees":cumulative_fees,"current_cec_fee_holding":fee_holding,
            "funded_cec_fees":staking.funded_fee_atoms(),"actual_onward_inputs":onward["inputs"],"actual_onward_changes":onward["changes"],
            "recovered_later_input_assets":used_later_assets,"accounts":accounts}),
        )
    }
}

#[test]
fn retained_continuation_bounds() {
    let mut value = RetainedContinuation {
        schema: "cec-wallet-w03-s07-retained-continuation-v1".into(),
        root: PathBuf::new(),
        original_deadline_sha256: String::new(),
        original_runtime_sha256: String::new(),
        native_manifest_sha256: String::new(),
        original_admission_deadline_ns: 10,
        started_monotonic_ns: 100,
        deadline_monotonic_ns: 3_600_000_000_100,
        admission_deadline_monotonic_ns: 3_000_000_000_100,
        retained_fence_sha256: String::new(),
        incoming_candidate_sha256: String::new(),
    };
    assert!(continuation_bounds(
        &value,
        101,
        value.admission_deadline_monotonic_ns
    ));
    assert!(!continuation_bounds(&value, 99, 200));
    assert!(!continuation_bounds(
        &value,
        value.admission_deadline_monotonic_ns,
        value.admission_deadline_monotonic_ns
    ));
    assert!(!continuation_bounds(
        &value,
        101,
        value.admission_deadline_monotonic_ns + 1
    ));
    let original = json!({"schema":"cec-wallet-w03-s07-original-deadline-v1",
        "started_monotonic_ns":1,"deadline_monotonic_ns":10_800_000_000_001u64});
    let marker = json!({"schema":"cec-wallet-w03-s07-device-loss-v1",
        "original_owner_processes_stopped":true,"original_deadline":original});
    assert!(continuation_readiness_bounds(
        &marker, &original, &value, 101, 200, 300
    ));
    assert!(!continuation_readiness_bounds(
        &marker, &original, &value, 101, 301, 300
    ));
    assert!(!continuation_readiness_bounds(
        &marker, &original, &value, 200, 200, 300
    ));
    assert!(!continuation_readiness_bounds(
        &marker,
        &json!({}),
        &value,
        101,
        200,
        300
    ));
    let mut bad = marker.clone();
    bad["original_owner_processes_stopped"] = json!(false);
    assert!(!continuation_readiness_bounds(
        &bad, &original, &value, 101, 200, 300
    ));
    value.deadline_monotonic_ns += 1;
    assert!(!continuation_bounds(&value, 101, 200));
    value.deadline_monotonic_ns -= 1;
    value.admission_deadline_monotonic_ns += 1;
    assert!(!continuation_bounds(&value, 101, 200));
    value.started_monotonic_ns = u128::MAX;
    assert!(!continuation_bounds(&value, 101, 200));
}

#[test]
fn compiled_profile() {
    // Pure constants from the selected executable, no root/identity allocation.
    assert_ne!(
        cec_core::pndr_s28_capacity::DposS06Local::identity(),
        [0; 32]
    );
    assert_ne!(cec_nam::dpos::Artifacts::profile(), [0; 32]);
    let monetary = cec_nam::proof::Artifacts::derive().expect("COMPILED_MONETARY_PROFILE");
    println!(
        "W03_S07_COMPILED_PROFILE capacity={} dpos={} monetary={} monetary_source={}",
        hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity()),
        hex::encode(cec_nam::dpos::Artifacts::profile()),
        hex::encode(monetary.identity()),
        hex::encode(monetary.source_identity())
    );
}
#[test]
#[ignore = "dummy peer server child for the disposable S07 private-PID probe only"]
fn embedded_peer_probe_server() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let path = PathBuf::from(std::env::var_os("CEC_W03_S07_DUMMY_SOCKET").expect("dummy socket"));
    setup::private_directory(path.parent().expect("private parent")).expect("private parent");
    assert!(!path.exists());
    let listener = UnixListener::bind(&path).expect("fresh owned socket");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (mut stream, _) = listener.accept().expect("owned parent probe");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut expected = b"PNDR-NATIVE-COORD-v1\n".to_vec();
    expected.push(25);
    expected.extend(0u64.to_be_bytes());
    let mut request = vec![0; expected.len()];
    stream.read_exact(&mut request).unwrap();
    assert_eq!(request, expected);
    let mut extra = [0];
    assert_eq!(stream.read(&mut extra).unwrap(), 0);
    let mut reply = b"PNDR-NATIVE-COORD-RESULT-v1\n".to_vec();
    reply.push(6);
    reply.extend(0u64.to_be_bytes());
    stream.write_all(&reply).unwrap();
    drop(stream);
    drop(listener);
    std::fs::remove_file(path).expect("remove own disposable socket");
}
#[test]
#[ignore = "disposable private-PID bwrap with dummy host socket; no wallet or services"]
fn embedded_coordinator_peer_probe() {
    let directory = PathBuf::from(
        std::env::var_os("CEC_W03_S07_PEER_PROBE_DIR").expect("private probe directory"),
    );
    setup::private_directory(&directory).expect("private probe directory");
    let host =
        PathBuf::from(std::env::var_os("CEC_W03_S07_HOST_SOCKET").expect("dummy host socket"));
    assert!(
        matches!(
            cec_abci::pndr_transport::connect_owner_nonblocking(&host),
            Err(cec_abci::pndr_publication::Error::Permissions)
        ),
        "hidden host peer must remain refused"
    );
    let host_pid = std::env::var("CEC_W03_S07_HOST_PID").expect("host process ID");
    assert!(host_pid.bytes().all(|b| b.is_ascii_digit()));
    assert!(
        !Path::new("/proc").join(host_pid).join("root").exists(),
        "host process root unavailable"
    );
    let endpoint = directory.join("inside.sock");
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "nam_payments_native::wallet_w03_s07::embedded_peer_probe_server",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env("CEC_W03_S07_DUMMY_SOCKET", &endpoint)
        .stdin(std::process::Stdio::null())
        .spawn()
        .expect("same-namespace dummy child");
    let mut owned = EmbeddedCoordinators {
        children: vec![child],
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "bounded dummy readiness");
        if coordinator_transport_ready(&endpoint, deadline).expect("strict transport") {
            break;
        }
        assert!(owned.children[0].try_wait().unwrap().is_none());
        std::thread::sleep(Duration::from_millis(10));
    }
    loop {
        if let Some(status) = owned.children[0].try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "bounded dummy reap");
        std::thread::sleep(Duration::from_millis(10));
    }
    owned.children.clear();
}

#[test]
fn closed_payment_terms() {
    assert_eq!(exact_terms("incoming").unwrap(), (0, 1, 37));
    assert_eq!(exact_terms("onward").unwrap(), (1, 0, 35));
    for label in [
        "incoming2",
        "later-spend",
        "onward-retry",
        "replacement",
        "",
    ] {
        assert!(exact_terms(label).is_err());
    }
}
#[test]
#[ignore = "exact fresh S07 controller, package custody, providers and authenticated history required"]
fn native_w03_s07_phase() {
    let result = (|| -> Check {
        // The selected profile/history loaders can launch helpers. Retain the
        // controller channel only in this owner, never those exec descendants.
        if let Some(raw) = std::env::var_os("CEC_NAM_NATIVE_READY_FD") {
            let raw = raw.to_str().ok_or("NATIVE_READY_FD")?;
            native_ready_fd_cloexec(raw.parse().map_err(|_| "NATIVE_READY_FD")?)?;
        }
        let root = PathBuf::from(std::env::var_os("CEC_DPOS_S06_ROOT").ok_or("W03_S07_ROOT")?);
        need(
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS
                .iter()
                .any(|r| root == Path::new(r)),
            "W03_S07_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_DPOS_S06_PHASE").map_err(|_| "W03_S07_PHASE")?;
        let deadline = fees::phase_deadline()?;
        let _scope = cec_abci::pndr_transport::request_deadline_scope(deadline);
        if phase == "identity" {
            return dpos_s06::identity(&root);
        }
        let run = Run::load()?;
        run.w03_s07_scope()?;
        let target = std::env::var("CEC_DPOS_S06_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "W03_S07_HEIGHT")?;
        let mut embedded = run.w03_s07_embedded(&phase, deadline)?;
        let outcome = match phase.as_str() {
            "w03-s07-profile" => run.w03_s07_profile(),
            "create-p" => run.w03_staged_create(0),
            "create-q" => run.w03_staged_create(1),
            "protect-p" => run.w03_staged_protect(0),
            "protect-q" => run.w03_staged_protect(1),
            "capture-old"
            | "capture-latest"
            | "import-old-p"
            | "import-latest-q"
            | "restore-old-p"
            | "resume-old-p"
            | "resume-old-p-observer"
            | "resume-old-p-entropy"
            | "resume-old-p-publication"
            | "resume-old-p-deliveries"
            | "adopt-latest-p"
            | "restore-q" => run.w03_s07_package_phase(&phase, target),
            "observer-check" => {
                let scratch = run.root.join("recovery-checks/observer-check-01");
                need(
                    matches!(std::fs::symlink_metadata(&scratch),
                    Err(error) if error.kind()==std::io::ErrorKind::NotFound),
                    "W03_S07_OBSERVER_FRESH_SCRATCH_REQUIRED",
                )?;
                let verifier = run.role("verifier")?;
                let verifier = ArchiveWorkerPin {
                    path: verifier.path,
                    sha256: hash(&verifier.sha256_hex)?,
                };
                ck(
                    crate::pndr_owner_restore::diagnose_w03_observer(
                        &run.root.join("p/c.sock"),
                        verifier,
                        &scratch,
                    ),
                    "W03_S07_OBSERVER_CHECK",
                )
            }
            "initial" => run.w03_s07_initial(target),
            "incoming" => run.w03_s07_payment("incoming", target, false, false),
            "incoming-query" => run.w03_s07_payment("incoming", target, false, true),
            "onward-cut" => run.w03_s07_payment("onward", target, true, false),
            "onward-query" => run.w03_s07_payment("onward", target, false, true),
            "observe-p" => run.observe(0, target, "w03-s07-observe-p"),
            "observe-q" => run.observe(1, target, "w03-s07-observe-q"),
            "intake-final-p" => run.observe_actor(0, target, "w03-s07-intake-final-p"),
            "intake-final-q" => run.observe_actor(1, target, "w03-s07-intake-final-q"),
            "accounting" => run
                .w03_s07_accounting(target)
                .and_then(|()| run.w03_s07_final_catalog_usage()),
            _ => Err("W03_S07_PHASE_SCOPE".into()),
        };
        let stopped = embedded.stop();
        outcome?;
        stopped
    })();
    if let Err(class) = &result {
        eprintln!("W03_S07_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "W03_S07_PHASE_FAILED");
    println!("W03_S07_PHASE_PASS");
}
