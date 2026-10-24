//! One explicit S23 process selector. Controller inputs describe local paths and
//! pinned executable roles; all remote authority is opened from the original
//! owner carrier. No controller transaction, checkpoint or latest head is input.
use crate::{
    WalletError,
    pndr_envelope::PinnedWorker,
    pndr_s17_fixture::{
        Check, Fixture, Receiver, need, new_dir, private_dir, read_private, write_private_new,
    },
    pndr_s18_local_network::{
        Adapter, PreparedSender, SignedSender, complete_probe_work, fresh_cold_replay_path,
        invoke_pinned_worker, retain_exact, retained_worker_capture,
    },
    pndr_s19_recovery::{self as recovery, Run},
    pndr_send_contact::CheckedReceivingPolicy,
    pndr_send_protection::{self as protect, ProtectionSource},
    private_network::{CheckedSelection, Selection},
    wallet_store::{
        EventData, HistoryItem, HistoryKind, WalletStore, pndr_recovery::PinnedArchiveWorker,
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    joint_head::{Context as JointContext, OpenedJointHead},
    pndr_publication::{Error as PublicationError, FailureStage},
};
use cec_api::private_transport::{
    AllowedOperation, AuthenticatedRoute, PrivateEndpoint, PrivateTorConfig,
};
use cec_core::{
    pndr_private_routes::{self as routes, RouteRole},
    pndr_publication::{Capacity, NativeBinding, PUBLISH, Pair},
};
use cec_crypto::pndr_nd1::{Context, Purpose};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
const SCOPE: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01";
const RESCUE_SCOPE: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01";
const SELECTED_HISTORY_FAILURE: &str = "/media/echo/WD4TB1/privacy_coin/cec-support/programs/CEC-PNDR/conformance/s23/rescue-completion-exact-history-reopen-failure-08.json";
const SELECTED_HISTORY3_FAILURE: &str = "/media/echo/WD4TB1/privacy_coin/cec-support/programs/CEC-PNDR/conformance/s23/rescue-completion-discovery-failure-09.json";
const SELECTED_HISTORY4_FAILURE: &str = "/media/echo/WD4TB1/privacy_coin/cec-support/programs/CEC-PNDR/conformance/s23/rescue-completion-scope-discovery-failure-10.json";
#[path = "pndr_s23_gated_completion.rs"]
mod gated_completion;
const CAPACITY: Capacity = Capacity::S18LabV1;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Role {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    root: PathBuf,
    lab_run: PathBuf,
    source: PathBuf,
    cases: PathBuf,
    providers: PathBuf,
    factors: PathBuf,
    blocks: PathBuf,
    engine_genesis: PathBuf,
    engine_sha256_hex: String,
    config_sha256_hex: String,
    clock: PathBuf,
    coordinator: PathBuf,
    carrier: PathBuf,
    cold_destination: PathBuf,
    #[serde(default)]
    flow_work: Option<PathBuf>,
    #[serde(default)]
    completion_work: Option<PathBuf>,
    #[serde(default)]
    completion_index: Option<u32>,
    #[serde(default)]
    exact_history_resume: Option<ExactHistoryResume>,
    #[serde(default)]
    pending_history_resume: Option<ExactHistoryResume>,
    #[serde(default)]
    selected_history_resume: Option<SelectedHistoryResume>,
    #[serde(default)]
    selected4_completion: bool,
    #[serde(default)]
    gated_completion: Option<gated_completion::Admission>,
    #[serde(default)]
    selected_completion_tail: bool,
    /// Exact public corpus is fetched through the checked route into a fresh
    /// recovery destination. This flag never changes strict native verification.
    #[serde(default)]
    selected_exact_public_history: bool,
    #[serde(default)]
    bootstrap_retained: Option<RetainedBootstrap>,
    #[serde(default)]
    archive_audit_evidence: Option<PathBuf>,
    #[serde(default)]
    outage_inspection_evidence: Option<PathBuf>,
    roles: BTreeMap<String, Role>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedBootstrap {
    certificate: PathBuf,
    evidence: PathBuf,
    #[serde(default)]
    expected_pin_sha256: Option<String>,
    #[serde(default)]
    financial_projection_sha256: Option<String>,
    #[serde(default)]
    upload_manifest_sha256: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExactHistoryResume {
    directory: PathBuf,
    statement_sha256: String,
    descriptor_sha256: String,
    archive_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectedHistoryResume {
    directory: PathBuf,
    statement_sha256: String,
    descriptor_sha256: String,
    archive_sha256: String,
    committed_sha256: String,
    predecessor_failure: PathBuf,
    predecessor_failure_sha256: String,
}
// Only these independently frozen installed successors are admitted. No caller
// ordinal or filesystem discovery can select a newer wallet publication.
fn selected_history_ordinal(root: &Path, candidate: &SelectedHistoryResume) -> Check<u32> {
    if candidate.directory == root.join("p/send/native-2") {
        Ok(2)
    } else if candidate.directory == root.join("p/send/native-3") {
        Ok(3)
    } else if candidate.directory == root.join("p/send/native-4") {
        Ok(4)
    } else {
        Err("S23_SELECTED_HISTORY_LAYOUT")
    }
}
fn selected_history_resume_layout(
    root: &Path,
    providers: &Path,
    index: Option<u32>,
    retained: bool,
    phase: &str,
    candidate: &SelectedHistoryResume,
) -> Check {
    selected_history_resume_layout_mode(root, providers, index, retained, phase, candidate, false)
}
fn selected_history_resume_layout_mode(
    root: &Path,
    providers: &Path,
    index: Option<u32>,
    retained: bool,
    phase: &str,
    candidate: &SelectedHistoryResume,
    selected4_completion: bool,
) -> Check {
    let ordinal = selected_history_ordinal(root, candidate)?;
    need(
        !selected4_completion || (ordinal == 4 && phase == "complete_retained_submission"),
        "S23_SELECTED4_COMPLETION_PHASE",
    )?;
    let (minimum_index, failure) = if ordinal == 2 {
        (8, SELECTED_HISTORY_FAILURE)
    } else if ordinal == 3 {
        (9, SELECTED_HISTORY3_FAILURE)
    } else {
        (10, SELECTED_HISTORY4_FAILURE)
    };
    let phase_allowed = if ordinal == 4 {
        matches!(
            phase,
            "verify_selected_history_candidate"
                | "verify_selected_history_candidate_r09"
                | "probe_selected_history_scope"
        ) || (selected4_completion && phase == "complete_retained_submission")
    } else {
        matches!(
            phase,
            "complete_retained_submission" | "verify_selected_history_candidate"
        )
    };
    need(
        root == Path::new(RESCUE_SCOPE)
            && providers == root.join("p")
            && index.is_some_and(|index| index > minimum_index)
            && retained
            && phase_allowed
            && candidate.predecessor_failure == Path::new(failure),
        "S23_SELECTED_HISTORY_LAYOUT",
    )?;
    for pin in [
        &candidate.statement_sha256,
        &candidate.descriptor_sha256,
        &candidate.archive_sha256,
        &candidate.committed_sha256,
        &candidate.predecessor_failure_sha256,
    ] {
        id(pin)?;
    }
    Ok(())
}
fn selected_history_failure(value: &serde_json::Value) -> Check {
    need(
        value["schema"] == "cec-pndr-s23-exact-history-reopen-failure-v1"
            && value["status"] == "FAIL"
            && value["continuation_index"] == 8
            && value["runtime_revision"] == 5
            && value["exact_stage"] == "S23_EXACT_HISTORY_REOPEN_AUTHORITY"
            && value["exact_candidate_committed_file_present"] == true
            && [
                "authenticated-receipt",
                "complete",
                "reconciliation.json",
                "retry-attempted",
                "retry-response.json",
            ]
            .iter()
            .all(|key| value["payment_markers"][*key] == false),
        "S23_SELECTED_HISTORY_PREDECESSOR",
    )
}
fn selected_history3_failure(value: &serde_json::Value) -> Check {
    need(
        value["schema"] == "cec-pndr-s23-post-reconciliation-discovery-failure-v1"
            && value["status"] == "FAIL"
            && value["continuation_index"] == 9
            && value["runtime_revision"] == 6
            && value["exact_stage"] == "S19_ORIGINAL_DISCOVERY"
            && value["selected2_authority_activation"] == "PASS_ACTUAL_MARKER"
            && value["normal_next_history_certificate_present"] == true
            && value["normal_next_history_statement_present"] == true
            && value["reconciliation"]["history_authenticated"] == true
            && value["reconciliation"]["exact_payment_applied"] == false
            && value["reconciliation"]["submission_attempted"] == false
            && value["payment_markers"]["reconciliation.json"] == true
            && [
                "authenticated-receipt",
                "complete",
                "retry-attempted",
                "retry-response.json",
            ]
            .iter()
            .all(|key| value["payment_markers"][*key] == false),
        "S23_SELECTED_HISTORY_PREDECESSOR",
    )
}
fn selected_history4_failure(value: &serde_json::Value) -> Check {
    need(
        value["schema"] == "cec-pndr-s23-post-reconciliation-scope-discovery-failure-v1"
            && value["status"] == "FAIL"
            && value["continuation_index"] == 10
            && value["runtime_revision"] == 7
            && value["exact_stage"] == "S19_SCOPE_DISCOVERY"
            && value["normal_next_history_certificate_present"] == true
            && value["normal_next_history_statement_present"] == true
            && value["reconciliation"]["history_authenticated"] == true
            && value["reconciliation"]["exact_payment_applied"] == false
            && value["reconciliation"]["submission_attempted"] == false
            && value["payment_markers"]["reconciliation.json"] == true
            && [
                "authenticated-receipt",
                "complete",
                "retry-attempted",
                "retry-response.json",
            ]
            .iter()
            .all(|key| value["payment_markers"][*key] == false),
        "S23_SELECTED_HISTORY_PREDECESSOR",
    )
}
fn history_resume_modes(exact: bool, selected: bool) -> Check {
    need(!(exact && selected), "S23_HISTORY_RESUME_MODE_CONFLICT")
}
fn read_selected_history_failure(candidate: &SelectedHistoryResume) -> Check {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&candidate.predecessor_failure)
        .map_err(|_| "S23_SELECTED_HISTORY_PREDECESSOR")?;
    let m = file
        .metadata()
        .map_err(|_| "S23_SELECTED_HISTORY_PREDECESSOR")?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && matches!(m.mode() & 0o7777, 0o400 | 0o600 | 0o644)
            && m.len() <= 16384,
        "S23_SELECTED_HISTORY_PREDECESSOR",
    )?;
    let mut raw = Vec::new();
    file.take(16385)
        .read_to_end(&mut raw)
        .map_err(|_| "S23_SELECTED_HISTORY_PREDECESSOR")?;
    need(
        raw.len() <= 16384 && digest(&raw) == id(&candidate.predecessor_failure_sha256)?,
        "S23_SELECTED_HISTORY_PREDECESSOR",
    )?;
    let value = serde_json::from_slice(&raw).map_err(|_| "S23_SELECTED_HISTORY_PREDECESSOR")?;
    match selected_history_ordinal(Path::new(RESCUE_SCOPE), candidate)? {
        2 => selected_history_failure(&value),
        3 => selected_history3_failure(&value),
        4 => selected_history4_failure(&value),
        _ => Err("S23_SELECTED_HISTORY_LAYOUT"),
    }
}
fn exact_history_resume_layout(
    root: &Path,
    providers: &Path,
    completion: bool,
    phase: &str,
    candidate: &ExactHistoryResume,
) -> Check {
    need(
        root == Path::new(RESCUE_SCOPE)
            && providers == root.join("p")
            && completion
            && matches!(
                phase,
                "complete_retained_submission" | "verify_retained_history_candidate"
            )
            && candidate.directory == root.join("p/send/native-2"),
        "S23_EXACT_HISTORY_RESUME_LAYOUT",
    )?;
    id(&candidate.statement_sha256)?;
    id(&candidate.descriptor_sha256)?;
    id(&candidate.archive_sha256)?;
    Ok(())
}
fn id(raw: &str) -> Check<[u8; 32]> {
    hex::decode(raw)
        .map_err(|_| "S23_PIN")?
        .try_into()
        .map_err(|_| "S23_PIN")
}
fn scoped(p: &Path) -> Check {
    need(
        p.is_absolute()
            && p.starts_with(SCOPE)
            && !p.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            }),
        "S23_SCOPE",
    )
}
fn selected_flow_work(root: &Path, providers: &Path, selected: Option<&Path>) -> Check<PathBuf> {
    match selected {
        None => Ok(root.join("s23-flow")),
        Some(work) => {
            scoped(work)?;
            if root == Path::new(RESCUE_SCOPE) {
                need(
                    (work == root.join("s23-flow-15")
                        || work == root.join("s23-flow-16")
                        || work == root.join("s23-flow-17"))
                        && providers == root.join("p"),
                    "S23_FRESH_FLOW_WORK",
                )?;
                return Ok(work.to_path_buf());
            }
            need(
                (work == root.join("s23-flow-03")
                    || work == root.join("s23-flow-04")
                    || work == root.join("s23-flow-05")
                    || work == root.join("s23-flow-06")
                    || work == root.join("s23-flow-07")
                    || work == root.join("s23-flow-09")
                    || work == root.join("s23-flow-11")
                    || work == root.join("s23-flow-12")
                    || work == root.join("s23-flow-13")
                    || work == root.join("s23-flow-14"))
                    && providers == root.join("p2"),
                "S23_RETAINED_FLOW_WORK",
            )?;
            Ok(work.to_path_buf())
        }
    }
}
fn completion_layout(root: &Path, work: Option<&Path>, index: Option<u32>) -> Check {
    match (work, index) {
        (None, None) => Ok(()),
        (Some(work), Some(index)) => {
            scoped(work)?;
            need(
                root == Path::new(RESCUE_SCOPE)
                    && index >= 3
                    && work == root.join(format!("s23-completion-{index:02}")),
                "S23_COMPLETION_LAYOUT",
            )
        }
        _ => Err("S23_COMPLETION_LAYOUT"),
    }
}
fn retained_bootstrap_layout(
    root: &Path,
    providers: &Path,
    work: Option<&Path>,
    retained: Option<&RetainedBootstrap>,
) -> Check {
    if root == Path::new(RESCUE_SCOPE) {
        need(
            (work == Some(root.join("s23-flow-16").as_path())
                || work == Some(root.join("s23-flow-17").as_path()))
                == retained.is_some(),
            "S23_RESCUE_RETAINED_MODE",
        )?;
        if let Some(r) = retained {
            need(
                providers == root.join("p")
                    && r.certificate == root.join("p/send/native-1/committed")
                    && ((work == Some(root.join("s23-flow-16").as_path())
                        && r.evidence == root.join("control/rescue-retained-01"))
                        || (work == Some(root.join("s23-flow-17").as_path())
                            && r.evidence == root.join("control/rescue-retained-02"))),
                "S23_RESCUE_RETAINED_LAYOUT",
            )?;
            for hash in [
                &r.expected_pin_sha256,
                &r.financial_projection_sha256,
                &r.upload_manifest_sha256,
            ]
            .into_iter()
            .flatten()
            {
                id(hash)?;
            }
        }
        return Ok(());
    }
    let selected = work == Some(root.join("s23-flow-07").as_path())
        || work == Some(root.join("s23-flow-09").as_path())
        || work == Some(root.join("s23-flow-11").as_path())
        || work == Some(root.join("s23-flow-12").as_path())
        || work == Some(root.join("s23-flow-13").as_path())
        || work == Some(root.join("s23-flow-14").as_path());
    need(
        selected == retained.is_some(),
        "S23_RETAINED_BOOTSTRAP_MODE",
    )?;
    if let Some(r) = retained {
        need(
            r.upload_manifest_sha256.is_none(),
            "S23_RETAINED_UPLOAD_MANIFEST_SCOPE",
        )?;
        need(
            providers == root.join("p2")
                && r.certificate == root.join("p2/send/native-1/committed")
                && r.evidence == root.join("control/bootstrap-retained-07"),
            "S23_RETAINED_BOOTSTRAP_LAYOUT",
        )?;
        for hash in [&r.expected_pin_sha256, &r.financial_projection_sha256]
            .into_iter()
            .flatten()
        {
            id(hash)?;
        }
    }
    Ok(())
}
fn archive_audit_layout(root: &Path, work: Option<&Path>, evidence: Option<&Path>) -> Check {
    if let Some(evidence) = evidence {
        need(
            (work == Some(root.join("s23-flow-09").as_path())
                && evidence == root.join("control/bootstrap-archive-audit-09"))
                || (work == Some(root.join("s23-flow-11").as_path())
                    && evidence == root.join("control/bootstrap-archive-audit-11")),
            "S23_ARCHIVE_AUDIT_LAYOUT",
        )?;
    }
    Ok(())
}
fn outage_inspection_layout(root: &Path, work: Option<&Path>, evidence: Option<&Path>) -> Check {
    if let Some(evidence) = evidence {
        need(
            (work == Some(root.join("s23-flow-12").as_path())
                && evidence == root.join("control/outage-pending-12"))
                || (work == Some(root.join("s23-flow-13").as_path())
                    && evidence == root.join("control/outage-pending-13"))
                || (work == Some(root.join("s23-flow-14").as_path())
                    && evidence == root.join("control/outage-pending-14")),
            "S23_OUTAGE_INSPECTION_LAYOUT",
        )?;
    }
    Ok(())
}
fn retained_upload_only(root: &Path, work: &Path) -> bool {
    work == root.join("s23-flow-13")
        || work == root.join("s23-flow-14")
        || (root == Path::new(RESCUE_SCOPE)
            && (work == root.join("s23-flow-15") || work == root.join("s23-flow-16")))
}
fn now() -> Check<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| "S23_CLOCK")
}
fn blob(out: &mut Vec<u8>, raw: &[u8]) {
    out.extend((raw.len() as u32).to_be_bytes());
    out.extend(raw)
}
fn marker(root: &Path, name: &str) -> Check {
    if let Some(deadline) = protect::coordinator_parent_deadline() {
        need(Instant::now() < deadline, "S23_SCENARIO_DEADLINE")?;
    }
    write_private_new(&root.join(name), b"S23_PHASE_COMPLETE\n")
}
fn monotonic_deadline(
    deadline_ns: u64,
    sampled_ns: u64,
    before_sample: Instant,
    maximum: Duration,
) -> Check<Instant> {
    let left = deadline_ns
        .checked_sub(sampled_ns)
        .filter(|left| *left > 0)
        .ok_or("S23_SCENARIO_DEADLINE")?;
    need(
        u128::from(left) <= maximum.as_nanos(),
        "S23_SCENARIO_DEADLINE_BOUND",
    )?;
    before_sample
        .checked_add(Duration::from_nanos(left))
        .ok_or("S23_SCENARIO_DEADLINE")
}
fn wait(p: &Path) -> Check {
    scoped(p)?;
    // The retained isolated Tor can require a natural descriptor-period change
    // after restart. This is an orchestration wait, not an RPC/server deadline
    // or permission to regenerate, release, or forget a pending operation.
    // The selected controller may spend its remaining original budget preparing
    // Tor. A separate child wait must not expire before that allowed work.
    let end = protect::coordinator_parent_deadline()
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(1800));
    loop {
        need(Instant::now() < end, "S23_PHASE_TIMEOUT")?;
        if p.try_exists().map_err(|_| "S23_WAIT")? {
            break;
        }
        std::thread::sleep(
            Duration::from_millis(25).min(end.saturating_duration_since(Instant::now())),
        );
    }
    Ok(())
}
impl Config {
    fn pending_history_resume_layout(&self, phase: &str) -> Check<bool> {
        let Some(candidate) = &self.pending_history_resume else {
            return Ok(false);
        };
        need(
            self.root == Path::new(RESCUE_SCOPE)
                && self.providers == self.root.join("p")
                && self.lab_run == self.root.join("n")
                && self.coordinator == self.root.join("p/c.sock")
                && phase == "complete_retained_submission"
                && self.selected4_completion
                && !self.selected_completion_tail
                && self.exact_history_resume.is_none()
                && self.bootstrap_retained.is_some()
                && self.completion_work.is_some()
                && self.completion_index.is_some()
                && self
                    .selected_history_resume
                    .as_ref()
                    .is_some_and(|selected| {
                        selected.directory == self.root.join("p/send/native-4")
                    })
                && candidate.directory == self.root.join("p/send/native-5"),
            "S23_PENDING_HISTORY_LAYOUT",
        )?;
        completion_layout(
            &self.root,
            self.completion_work.as_deref(),
            self.completion_index,
        )?;
        for hash in [
            &candidate.statement_sha256,
            &candidate.descriptor_sha256,
            &candidate.archive_sha256,
        ] {
            id(hash)?;
        }
        Ok(true)
    }
    fn pending_history_resume_mode(&self) -> Check<bool> {
        if self.pending_history_resume.is_none() {
            return Ok(false);
        }
        self.pending_history_resume_layout(
            &std::env::var("CEC_PNDR_S23_PHASE").map_err(|_| "S23_PHASE")?,
        )
    }
    fn selected_completion_tail_layout(&self, phase: &str) -> Check<bool> {
        if !self.selected_completion_tail {
            return Ok(false);
        }
        let cold = phase == "cold";
        let cold_leaf = if self.selected_exact_public_history {
            "r22"
        } else {
            "r"
        };
        need(
            !self.selected_exact_public_history || cold,
            "S23_EXACT_HISTORY_COLD_ONLY",
        )?;
        need(
            matches!(phase, "receive" | "cold")
                && self.root == Path::new(RESCUE_SCOPE)
                && self.providers == self.root.join("p")
                && self.lab_run == self.root.join("n")
                && self.coordinator == self.root.join(if cold { "s/c.sock" } else { "p/c.sock" })
                && self.cases == self.root.join(if cold { cold_leaf } else { "devices" })
                && self.blocks
                    == if cold {
                        self.root.join(cold_leaf).join("wallet-blocks")
                    } else {
                        self.root.join("public/wallet-blocks")
                    }
                && !self.selected4_completion
                && self.exact_history_resume.is_none()
                && self.pending_history_resume.is_none()
                && self.selected_history_resume.is_none()
                && self.completion_work.is_none()
                && self.completion_index.is_none()
                && self.bootstrap_retained.is_none()
                && self.flow_work.is_none(),
            "S23_SELECTED_COMPLETION_TAIL_LAYOUT",
        )?;
        Ok(true)
    }
    fn selected_completion_tail_mode(&self) -> Check<bool> {
        if !self.selected_completion_tail {
            return Ok(false);
        }
        self.selected_completion_tail_layout(
            &std::env::var("CEC_PNDR_S23_PHASE").map_err(|_| "S23_PHASE")?,
        )
    }
    fn selected4_completion_mode(&self) -> Check<bool> {
        if !self.selected4_completion {
            return Ok(false);
        }
        let candidate = self
            .selected_history_resume
            .as_ref()
            .ok_or("S23_SELECTED_HISTORY_REQUIRED")?;
        let phase = std::env::var("CEC_PNDR_S23_PHASE").map_err(|_| "S23_PHASE")?;
        selected_history_resume_layout_mode(
            &self.root,
            &self.providers,
            self.completion_index,
            self.completion_work.is_some() && rescue_retained_complete(self),
            &phase,
            candidate,
            true,
        )?;
        need(
            self.lab_run == self.root.join("n")
                && self.coordinator == self.root.join("p/c.sock")
                && self.bootstrap_retained.is_some(),
            "S23_SELECTED4_COMPLETION_LAYOUT",
        )?;
        completion_layout(
            &self.root,
            self.completion_work.as_deref(),
            self.completion_index,
        )?;
        Ok(true)
    }
    fn selected_deadline(&self, maximum_seconds: u64) -> Check<Option<Instant>> {
        if self.root != Path::new(RESCUE_SCOPE) {
            return Ok(None);
        }
        let end = std::env::var("CEC_PNDR_S23_SCENARIO_DEADLINE_NS")
            .map_err(|_| "S23_SCENARIO_DEADLINE_REQUIRED")?
            .parse::<u64>()
            .map_err(|_| "S23_SCENARIO_DEADLINE")?;
        // Instant is sampled first, so conversion can only shorten the parent's
        // CLOCK_MONOTONIC end. Process startup never grants another duration.
        let before_sample = Instant::now();
        let sampled = crate::bench_events::monotonic_ns().ok_or("S23_MONOTONIC_CLOCK")?;
        let deadline = monotonic_deadline(
            end,
            sampled,
            before_sample,
            Duration::from_secs(maximum_seconds),
        )?;
        Ok(Some(
            protect::coordinator_parent_deadline().map_or(deadline, |parent| parent.min(deadline)),
        ))
    }
    fn logical_now(&self) -> Check<u64> {
        let value = u64::from_be_bytes(
            read_private(&self.clock, 8)?
                .as_slice()
                .try_into()
                .map_err(|_| "S23_LOGICAL_CLOCK")?,
        );
        need(value != 0, "S23_LOGICAL_CLOCK")?;
        Ok(value)
    }
    fn load() -> Check<Self> {
        let path = PathBuf::from(std::env::var_os("CEC_PNDR_S23_CONFIG").ok_or("S23_CONFIG")?);
        scoped(&path)?;
        let c: Self =
            serde_json::from_slice(&read_private(&path, 32768)?).map_err(|_| "S23_CONFIG")?;
        c.preflight()?;
        Ok(c)
    }
    fn role(&self, name: &str) -> Check<(&Path, [u8; 32])> {
        let r = self.roles.get(name).ok_or("S23_ROLE")?;
        Ok((&r.path, id(&r.sha256)?))
    }
    fn preflight(&self) -> Check {
        need(self.schema == "cec-pndr-s23-adapter-v1", "S23_SCHEMA")?;
        need(
            !self.selected_exact_public_history || self.selected_completion_tail,
            "S23_EXACT_HISTORY_SELECTED_TAIL_REQUIRED",
        )?;
        for p in [
            &self.root,
            &self.lab_run,
            &self.source,
            &self.cases,
            &self.providers,
            &self.factors,
            &self.blocks,
            &self.engine_genesis,
            &self.clock,
            &self.coordinator,
            &self.carrier,
            &self.cold_destination,
        ] {
            scoped(p)?;
        }
        need(
            (self.root == Path::new(SCOPE) || self.root == Path::new(RESCUE_SCOPE))
                && ((self.providers == self.root.join("p")
                    || self.providers == self.root.join("p2"))
                    || (std::env::var("CEC_PNDR_S23_PHASE").ok().as_deref() == Some("contacts")
                        && (self.providers == self.root.join("contact-public")
                            || self.providers == self.root.join("contact-public2"))))
                && self.factors == self.root.join("originals")
                && self.cold_destination
                    == self.root.join(if self.selected_exact_public_history {
                        "r22"
                    } else {
                        "r"
                    })
                && self.carrier.starts_with(&self.factors),
            "S23_LAYOUT",
        )?;
        completion_layout(
            &self.root,
            self.completion_work.as_deref(),
            self.completion_index,
        )?;
        history_resume_modes(
            self.exact_history_resume.is_some(),
            self.selected_history_resume.is_some(),
        )?;
        gated_completion::preflight(self)?;
        self.selected4_completion_mode()?;
        self.pending_history_resume_mode()?;
        self.selected_completion_tail_mode()?;
        if let Some(candidate) = &self.selected_history_resume {
            selected_history_resume_layout_mode(
                &self.root,
                &self.providers,
                self.completion_index,
                self.completion_work.is_some() && rescue_retained_complete(self),
                &std::env::var("CEC_PNDR_S23_PHASE").map_err(|_| "S23_PHASE")?,
                candidate,
                self.selected4_completion,
            )?;
            read_selected_history_failure(candidate)?;
        }
        if std::env::var("CEC_PNDR_S23_PHASE").ok().as_deref()
            == Some("verify_selected_history_candidate_r09")
        {
            selected_history_audit_path(self, true)?;
        }
        if let Some(candidate) = &self.exact_history_resume {
            exact_history_resume_layout(
                &self.root,
                &self.providers,
                self.completion_work.is_some()
                    && self.completion_index.is_some()
                    && rescue_retained_complete(self),
                &std::env::var("CEC_PNDR_S23_PHASE").map_err(|_| "S23_PHASE")?,
                candidate,
            )?;
        }
        if self.completion_work.is_some() {
            need(
                rescue_retained_complete(self) && self.bootstrap_retained.is_some(),
                "S23_COMPLETION_RETAINED_MODE",
            )?;
        }
        selected_flow_work(&self.root, &self.providers, self.flow_work.as_deref())?;
        retained_bootstrap_layout(
            &self.root,
            &self.providers,
            self.flow_work.as_deref(),
            self.bootstrap_retained.as_ref(),
        )?;
        if self.root == Path::new(RESCUE_SCOPE) && self.bootstrap_retained.is_some() {
            need(
                (rescue_retained(self) || rescue_retained_complete(self))
                    && (self.coordinator.as_os_str() == self.root.join("p/c.sock").as_os_str()
                        || (rescue_retained_complete(self)
                            && ((std::env::var("CEC_PNDR_S23_PHASE").ok().as_deref()
                                == Some("probe_bootstrap_retained_complete")
                                && complete_probe_work(&self.root, &self.coordinator).is_ok())
                                || (std::env::var("CEC_PNDR_S23_PHASE").ok().as_deref()
                                    == Some("probe_selected_history_scope")
                                    && self.coordinator.as_os_str()
                                        == self.root.join("j3/c.sock").as_os_str()))))
                    && self.carrier == self.root.join("originals/transport.carrier")
                    && self.lab_run == self.root.join("n")
                    && self.clock == self.root.join("clock"),
                "S23_RESCUE_RETAINED_LAYOUT",
            )?;
        }
        archive_audit_layout(
            &self.root,
            self.flow_work.as_deref(),
            self.archive_audit_evidence.as_deref(),
        )?;
        outage_inspection_layout(
            &self.root,
            self.flow_work.as_deref(),
            self.outage_inspection_evidence.as_deref(),
        )?;
        id(&self.engine_sha256_hex)?;
        id(&self.config_sha256_hex)?;
        let names = [
            "history_helper",
            "envelope_worker",
            "archive_worker",
            "archive_verifier",
            "seal_worker",
            "provider_worker",
            "enrollment_worker",
        ];
        need(self.roles.len() == names.len(), "S23_ROLE_COUNT")?;
        for name in names {
            let (p, pin) = self.role(name)?;
            need(p.is_absolute(), "S23_ROLE_PATH")?;
            let meta = fs::symlink_metadata(p).map_err(|_| "S23_ROLE_METADATA")?;
            need(
                meta.is_file() && !meta.file_type().is_symlink(),
                "S23_ROLE_TYPE",
            )?;
            let bytes = fs::read(p).map_err(|_| "S23_ROLE_READ")?;
            need(
                <[u8; 32]>::from(Sha256::digest(&bytes)) == pin,
                "S23_ROLE_PIN",
            )?;
        }
        Ok(())
    }
    fn aliases(&self) -> Check {
        for (name, env) in [
            ("seal_worker", "CEC_PNDR_S18_SEAL_WORKER"),
            ("archive_verifier", "CEC_PNDR_S18_ARCHIVE_VERIFIER"),
            ("provider_worker", "CEC_PNDR_S18_PROVIDER_WORKER"),
        ] {
            let (p, pin) = self.role(name)?;
            need(
                std::env::var_os(env).map(PathBuf::from).as_deref() == Some(p)
                    && std::env::var(format!("{env}_SHA256"))
                        .ok()
                        .and_then(|s| id(&s).ok())
                        == Some(pin),
                "S23_ROLE_ALIAS",
            )?;
        }
        need(
            std::env::var_os("CEC_PNDR_S18_CLOCK").map(PathBuf::from) == Some(self.clock.clone()),
            "S23_CLOCK_ALIAS",
        )
    }
    fn adapter(&self, cold: bool) -> Check<Adapter> {
        self.aliases()?;
        let (helper, _) = self.role("history_helper")?;
        let bytes = read_private(&self.engine_genesis, 32 * 1024 * 1024)?;
        need(
            <[u8; 32]>::from(Sha256::digest(&bytes)) == id(&self.engine_sha256_hex)?,
            "S23_ENGINE_PIN",
        )?;
        let genesis = ApplicationGenesis::load_pndr_evaluation(
            helper,
            &self.engine_genesis,
            id(&self.engine_sha256_hex)?,
            id(&self.config_sha256_hex)?,
            cec_crypto::ProfileArtifacts::embedded(),
        )
        .map_err(|_| "S23_AUTHENTIC_GENESIS")?;
        let (worker, hash) = self.role("envelope_worker")?;
        let (archive, archive_hash) = self.role("archive_worker")?;
        Ok(Adapter {
            f: Fixture {
                source: self.source.clone(),
                cases: if cold {
                    self.cold_destination.clone()
                } else {
                    self.cases.clone()
                },
                helper: helper.to_path_buf(),
                genesis,
                worker: PinnedWorker::pin(worker, hash).map_err(|_| "S23_ENVELOPE_PIN")?,
            },
            lab: self.lab_run.clone(),
            providers: self.providers.clone(),
            blocks: self.blocks.clone(),
            engine: self.engine_genesis.clone(),
            archive: PinnedArchiveWorker::pin(archive, archive_hash)
                .map_err(|_| "S23_ARCHIVE_PIN")?,
            initial_height: 0,
            factors: Some(self.factors.clone()),
        })
    }
    fn open_original(
        &self,
        work: &Path,
        genesis: &ApplicationGenesis,
        owner: usize,
    ) -> Check<Bootstrap> {
        let output = work.join("original-payload");
        let mut request = b"PNDRS23E\x01".to_vec();
        request.push(2);
        for p in [
            self.factors.join(format!("owner-{owner}/original")),
            self.factors
                .join(format!("owner-{owner}/original-recovery-backend")),
            self.carrier.clone(),
            output.clone(),
        ] {
            blob(&mut request, p.to_str().ok_or("S23_PATH")?.as_bytes());
        }
        let plan = work.join("open-original.plan");
        if (self.selected4_completion || self.selected_completion_tail)
            && plan.try_exists().map_err(|_| "S23_REENTRY_METADATA")?
        {
            need(
                read_private(&plan, request.len())?.as_slice() == request,
                "S23_REENTRY_ORIGINAL_REQUEST",
            )?;
            retained_worker_capture(work, b"S23_ENROLL PASS\n")?;
        } else {
            write_private_new(&plan, &request)?;
            let (p, h) = self.role("enrollment_worker")?;
            invoke_pinned_worker(p, h, &plan, work, b"S23_ENROLL PASS\n")?;
        }
        let raw = read_private(&output, 32595)?;
        let mut b = if owner == 2 {
            Bootstrap::parse_recipient(&raw)?
        } else {
            Bootstrap::parse(&raw)?
        };
        b.authority_floor = Some(work.join("authority-floor"));
        self.check_original(&b, genesis, owner)?;
        Ok(b)
    }
    fn check_original(&self, b: &Bootstrap, genesis: &ApplicationGenesis, owner: usize) -> Check {
        need(
            b.engine == genesis.engine_sha256()
                && b.pair.original[..32] == genesis.ledger().context().network
                && b.pair.original[32..64] == genesis.ledger().context().config
                && b.pair.original[64..96] == genesis.ledger().context().profile
                && b.pair.original[96..128] == genesis.ledger().genesis_hash(),
            "S23_ORIGINAL_NATIVE_CONTEXT",
        )?;
        need(
            read_private(&self.factors.join(format!("owner-{owner}/original")), 160)?.as_slice()
                == b.owner_original,
            "S23_INDEPENDENT_ORIGINAL",
        )?;
        need(
            b.binding.context == crate::private_network::context_identity(genesis),
            "S23_ORIGINAL_ROUTE_CONTEXT",
        )?;
        Ok(())
    }
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or("S23_WIRE")?;
        let raw = self.raw.get(self.at..end).ok_or("S23_WIRE")?;
        self.at = end;
        Ok(raw)
    }
    fn array<const N: usize>(&mut self) -> Check<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| "S23_WIRE")
    }
    fn byte(&mut self) -> Check<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn blob(&mut self, max: usize) -> Check<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        need(n <= max, "S23_BOUND")?;
        self.take(n)
    }
    fn short(&mut self, max: usize) -> Check<&'a [u8]> {
        let n = u16::from_be_bytes(self.array()?) as usize;
        need(n <= max, "S23_BOUND")?;
        self.take(n)
    }
    fn end(&self) -> Check {
        need(self.at == self.raw.len(), "S23_TRAILING")
    }
}
struct Bootstrap {
    engine: [u8; 32],
    native: [u8; 32],
    roots: [[u8; 32]; 2],
    generations: [u64; 2],
    pair: Pair,
    owner_original: [u8; 160],
    binding: routes::Binding,
    manifest: Vec<u8>,
    digest: [u8; 32],
    socks: PathBuf,
    handshake: u32,
    enrollment: Zeroizing<Vec<u8>>,
    recipient_original: Zeroizing<Vec<u8>>,
    directory: Vec<u8>,
    authority_floor: Option<PathBuf>,
}
impl Bootstrap {
    fn contact(
        &self,
        g: &ApplicationGenesis,
        index: usize,
        raw: &[u8],
        logical_now: u64,
    ) -> Check<CheckedReceivingPolicy> {
        need(index < 2, "S23_CONTACT_INDEX")?;
        let c = g.ledger().context();
        let context = Context::new(
            c.network,
            c.config,
            c.profile,
            g.ledger().genesis_hash(),
            Purpose::Note,
            if index == 0 { 2 } else { 1 },
            self.generations[index],
        )
        .map_err(|_| "S23_CONTACT_CONTEXT")?;
        let policy = CheckedReceivingPolicy::verify(raw, self.roots[index], &context, logical_now)
            .map_err(|_| "S23_REMOTE_CONTACT_VERIFY")?;
        let (_, recipient_refs, sender_refs) =
            protect::enrollment_context(&self.enrollment).map_err(|_| "S23_CONTACT_ENROLLMENT")?;
        let expected = if index == 0 {
            sender_refs
        } else {
            recipient_refs
        };
        need(
            policy.directory_root() == expected.directory
                && policy.arrangement_root() == expected.arrangement
                && policy.policy_commitment() == expected.policy,
            "S23_CONTACT_ORIGINAL_SERVICE_BINDING",
        )?;
        Ok(policy)
    }
    fn parse(raw: &[u8]) -> Check<Self> {
        let mut r = Reader::new(raw);
        need(r.take(9)? == b"PNDRS23B\x01", "S23_BOOTSTRAP")?;
        let engine = r.array()?;
        let native = r.array()?;
        let roots = [r.array()?, r.array()?];
        let generations = [
            u64::from_be_bytes(r.array()?),
            u64::from_be_bytes(r.array()?),
        ];
        need(generations == [1, 1], "S23_CONTACT_GENERATION")?;
        let kit = r.blob(16384)?;
        let (pair, enrollment, recipient_original, services) = original_info(kit)?;
        let mut configs = Vec::new();
        for _ in 0..4 {
            configs.push(Gateway::parse(r.blob(4096)?)?)
        }
        let directory = r.blob(4096)?.to_vec();
        r.end()?;
        let first = &configs[0];
        cec_core::pndr_directory::DirectoryTrust::from_retained(
            first.binding.network,
            first.binding.directory_key,
            &directory,
        )
        .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        need(directory.len() >= 64, "S23_DIRECTORY_BOUND")?;
        let roster = cec_core::pndr_directory::Roster::parse(&directory[..directory.len() - 64])
            .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        let active_keys = directory_provider_keys(
            [services[0].1, services[2].1],
            [services[1].1, services[3].1],
        )?;
        for (slot, descriptor) in roster.services.iter().take(2).enumerate() {
            need(
                descriptor.public_key == active_keys[slot]
                    && descriptor.endpoint == ["provider-sa", "provider-sb"][slot],
                "S23_DIRECTORY_ORIGINAL_ASSOCIATION",
            )?;
        }
        let mut h = Sha256::new();
        h.update(b"CEC-PNDR-S23-ORIGINAL-SERVICE-KIT-v1\0");
        h.update((kit.len() as u32).to_be_bytes());
        h.update(kit);
        need(
            first.binding.enrollment == <[u8; 32]>::from(h.finalize()),
            "S23_KIT_BINDING",
        )?;
        for (i, c) in configs.iter().enumerate() {
            need(
                c.binding == first.binding
                    && c.manifest == first.manifest
                    && c.digest == first.digest
                    && c.socks == first.socks
                    && c.alias == ["provider-sa", "provider-ra", "provider-sb", "provider-rb"][i]
                    && c.service == services[i].1
                    && c.listen == services[i].0,
                "S23_GATEWAY_ORIGINAL",
            )?;
        }
        need(
            routes::signed_digest(&first.manifest).map_err(|_| "S23_MANIFEST")? == first.digest,
            "S23_MANIFEST_DIGEST",
        )?;
        // Authenticate historical original DATA without supplying a synthetic
        // freshness time or minting an application capability.
        let trust = routes::Trust::from_retained(first.binding.clone(), &first.manifest)
            .map_err(|_| "S23_ORIGINAL_MANIFEST")?;
        let raw = trust.retained_bytes().ok_or("S23_ORIGINAL_MANIFEST")?;
        let verified =
            routes::Manifest::parse(&raw[..raw.len() - 64]).map_err(|_| "S23_ORIGINAL_MANIFEST")?;
        need(verified.sequence == 1, "S23_ORIGINAL_SEQUENCE")?;
        for (role, key, alias, op) in [
            (RouteRole::Submission, native, "native-submit", 9),
            (RouteRole::PublicHistory, native, "native-history", 18),
            (
                RouteRole::Directory,
                first.binding.directory_key,
                "service-directory",
                3,
            ),
            (
                RouteRole::ReceivingBundle,
                first.binding.directory_key,
                "receiving-bundle",
                1,
            ),
        ] {
            need(
                verified.routes.iter().any(|route| {
                    route.role == role
                        && route.service_key == key
                        && route.alias == alias
                        && route.allows(op)
                }),
                "S23_ORIGINAL_ROLE",
            )?;
        }
        Ok(Self {
            engine,
            native,
            roots,
            generations,
            owner_original: pair.original,
            pair,
            binding: first.binding.clone(),
            manifest: first.manifest.clone(),
            digest: first.digest,
            socks: first.socks.clone(),
            handshake: first.handshake,
            enrollment: Zeroizing::new(enrollment),
            recipient_original: Zeroizing::new(recipient_original),
            directory,
            authority_floor: None,
        })
    }
    fn parse_recipient(raw: &[u8]) -> Check<Self> {
        let mut r = Reader::new(raw);
        need(r.take(9)? == b"PNDRS23R\x01", "S23_RECIPIENT_BOOTSTRAP")?;
        let engine = r.array()?;
        let native = r.array()?;
        let roots = [r.array()?, r.array()?];
        let generations = [
            u64::from_be_bytes(r.array()?),
            u64::from_be_bytes(r.array()?),
        ];
        need(generations == [1, 1], "S23_CONTACT_GENERATION")?;
        let binding = routes::Binding::new(r.array()?, r.array()?, r.array()?, r.array()?)
            .map_err(|_| "S23_RECIPIENT_BINDING")?;
        let digest = r.array()?;
        let socks = PathBuf::from(std::str::from_utf8(r.short(107)?).map_err(|_| "S23_SOCKS")?);
        need(socks.is_absolute(), "S23_SOCKS")?;
        let handshake = u32::from_be_bytes(r.array()?);
        need((1..=120000).contains(&handshake), "S23_TIMEOUT")?;
        let manifest = r.blob(8192)?.to_vec();
        let enrollment = Zeroizing::new(r.blob(16384)?.to_vec());
        let recipient_original = Zeroizing::new(r.blob(4096)?.to_vec());
        let directory = r.blob(4096)?.to_vec();
        r.end()?;
        let pair = protect::enrollment_context(&enrollment)
            .map_err(|_| "S23_RECIPIENT_ENROLLMENT")?
            .0;
        let mut e = Reader::new(&enrollment);
        need(e.take(10)? == b"PNDRS17EN\x01", "S23_RECIPIENT_ENROLLMENT")?;
        let enrolled_sender =
            Pair::parse_for_capacity(e.blob(4096)?, CAPACITY).map_err(|_| "S23_PAIR")?;
        let recipient =
            Pair::parse_for_capacity(e.blob(4096)?, CAPACITY).map_err(|_| "S23_PAIR")?;
        need(
            enrolled_sender == pair
                && pair.original[..128] == recipient.original[..128]
                && pair.original != recipient.original,
            "S23_RECIPIENT_PAIR",
        )?;
        let rows = e.take(4 * 296)?;
        e.end()?;
        let mut readkit = Reader::new(&recipient_original);
        need(
            readkit.take(10)? == b"PNDRS17RK\x01",
            "S23_RECIPIENT_READKIT",
        )?;
        for domain in 0..2 {
            let endpoint = PathBuf::from(
                std::str::from_utf8(readkit.blob(100)?).map_err(|_| "S23_RECIPIENT_PATH")?,
            );
            scoped(&endpoint)?;
            let (key, row, _) = catalog(
                &mut readkit,
                &recipient,
                domain,
                rows[domain * 592 + 96..domain * 592 + 128]
                    .try_into()
                    .map_err(|_| "S23_RECIPIENT_ROW")?,
            )?;
            need(
                key == recipient.domains[domain].key
                    && row == rows[domain * 592..domain * 592 + 296],
                "S23_RECIPIENT_SCOPE",
            )?;
        }
        readkit.end()?;
        need(
            routes::signed_digest(&manifest).map_err(|_| "S23_MANIFEST")? == digest,
            "S23_MANIFEST_DIGEST",
        )?;
        let trust = routes::Trust::from_retained(binding.clone(), &manifest)
            .map_err(|_| "S23_ORIGINAL_MANIFEST")?;
        let raw = trust.retained_bytes().ok_or("S23_ORIGINAL_MANIFEST")?;
        let verified =
            routes::Manifest::parse(&raw[..raw.len() - 64]).map_err(|_| "S23_ORIGINAL_MANIFEST")?;
        need(verified.sequence == 1, "S23_ORIGINAL_SEQUENCE")?;
        for (role, key, alias, op) in [
            (RouteRole::Submission, native, "native-submit", 9),
            (RouteRole::PublicHistory, native, "native-history", 18),
            (
                RouteRole::Directory,
                binding.directory_key,
                "service-directory",
                3,
            ),
            (
                RouteRole::ReceivingBundle,
                binding.directory_key,
                "receiving-bundle",
                1,
            ),
        ] {
            need(
                verified.routes.iter().any(|route| {
                    route.role == role
                        && route.service_key == key
                        && route.alias == alias
                        && route.allows(op)
                }),
                "S23_ORIGINAL_ROLE",
            )?;
        }
        cec_core::pndr_directory::DirectoryTrust::from_retained(
            binding.network,
            binding.directory_key,
            &directory,
        )
        .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        need(directory.len() >= 64, "S23_DIRECTORY_BOUND")?;
        let roster = cec_core::pndr_directory::Roster::parse(&directory[..directory.len() - 64])
            .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        let provider_keys = directory_provider_keys(
            [pair.domains[0].key, pair.domains[1].key],
            [recipient.domains[0].key, recipient.domains[1].key],
        )?;
        for (slot, descriptor) in roster.services.iter().take(2).enumerate() {
            need(
                descriptor.public_key == provider_keys[slot]
                    && descriptor.endpoint == ["provider-sa", "provider-sb"][slot],
                "S23_DIRECTORY_ORIGINAL_ASSOCIATION",
            )?;
        }
        Ok(Self {
            engine,
            native,
            roots,
            generations,
            pair,
            owner_original: recipient.original,
            binding,
            manifest,
            digest,
            socks,
            handshake,
            enrollment,
            recipient_original,
            directory,
            authority_floor: None,
        })
    }
    fn authority(&self) -> Check<cec_core::pndr_authority_renewal::Bundle> {
        crate::private_network::resolve_authority(
            &self.binding,
            &self.manifest,
            &self.directory,
            &self.socks,
            Duration::from_millis(u64::from(self.handshake)),
            self.authority_floor
                .as_deref()
                .ok_or("S23_AUTHORITY_FLOOR")?,
        )
        .map_err(|_| "S23_AUTHORITY_RENEWAL")
    }
    fn selection(&self, g: &ApplicationGenesis) -> Check<Arc<CheckedSelection>> {
        let mut config = serde_json::json!({"policy":"PrivateTorV1","binding":{"network_id_hex":hex::encode(self.binding.network),"context_id_hex":hex::encode(self.binding.context),"enrollment_id_hex":hex::encode(self.binding.enrollment),"directory_key_hex":hex::encode(self.binding.directory_key)},"original_manifest_b64":cec_api::encode(&self.manifest),"original_manifest_digest_hex":hex::encode(self.digest),"submission":{"service_key_hex":hex::encode(self.native),"alias":"native-submit"},"public_history":{"service_key_hex":hex::encode(self.native),"alias":"native-history"},"socks_socket":self.socks,"connect_timeout_ms":self.handshake,"renewal":{"original_directory_b64":cec_api::encode(&self.directory),"retained_floor":self.authority_floor}});
        if self.authority_floor.is_none() {
            config
                .as_object_mut()
                .ok_or("S23_SELECTION")?
                .remove("renewal");
        }
        let selection: Selection = serde_json::from_value(config).map_err(|_| "S23_SELECTION")?;
        Ok(Arc::new(
            selection
                .check_retained(g)
                .map_err(|_| "S23_SELECTED_NATIVE")?,
        ))
    }
    fn get(
        &self,
        role: RouteRole,
        alias: &str,
        op: u16,
        label: &str,
        path: &str,
    ) -> Check<Vec<u8>> {
        let authority = self.authority()?;
        let current = authority.terminal().map_err(|_| "S23_AUTHORITY")?;
        let mut trust = routes::Trust::from_retained(self.binding.clone(), current)
            .map_err(|_| "S23_BINDING")?;
        let verified = trust
            .verify(current, now()?)
            .map_err(|_| "S23_ROUTE_TRUST")?;
        let route = verified
            .route(role, &self.binding.directory_key, alias, op, now()?)
            .map_err(|_| "S23_BOOTSTRAP_ROUTE")?;
        let selected = AuthenticatedRoute::new(
            self.binding.context,
            route.service_key,
            "public-bootstrap",
            &route.onion,
            route.port,
            vec![AllowedOperation::new(label, path).map_err(|_| "S23_OPERATION")?],
        )
        .map_err(|_| "S23_ENDPOINT")?;
        let endpoint = PrivateEndpoint::checked(
            selected,
            &self.binding.context,
            &route.service_key,
            "public-bootstrap",
            label,
            path,
        )
        .map_err(|_| "S23_ENDPOINT")?;
        let socks = PrivateTorConfig::new(
            &self.socks,
            Duration::from_millis(u64::from(self.handshake)),
        )
        .map_err(|_| "S23_SOCKS")?;
        if let Some(deadline) = protect::coordinator_parent_deadline() {
            need(
                deadline
                    .checked_duration_since(Instant::now())
                    .is_some_and(|remaining| {
                        remaining >= socks.handshake_timeout() + Duration::from_secs(30)
                    }),
                "S23_BOOTSTRAP_PHASE_DEADLINE",
            )?;
        }
        cec_api::http::blocking_get_private_bytes(&socks, &endpoint, 8192, Duration::from_secs(30))
            .map_err(|_| "S23_BOOTSTRAP_FETCH")
    }
    fn contacts(
        &self,
        g: &ApplicationGenesis,
        logical_now: u64,
    ) -> Check<(CheckedReceivingPolicy, CheckedReceivingPolicy)> {
        let directory = self.authority()?.directory;
        let mut trust = cec_core::pndr_directory::DirectoryTrust::from_retained(
            self.binding.network,
            self.binding.directory_key,
            &self.directory,
        )
        .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        let verified = trust
            .verify(&directory, now()?)
            .map_err(|_| "S23_DIRECTORY_VERIFY")?;
        // All four directory eligibility records remain pinned. Only A/B are
        // selected: each owns sender/recipient namespace endpoints. C/D are real
        // unselected standby enrollments, with no route or availability claim.
        // Directory refresh cannot replace any original identity or route pin.
        let original =
            cec_core::pndr_directory::Roster::parse(&self.directory[..self.directory.len() - 64])
                .map_err(|_| "S23_DIRECTORY_ORIGINAL")?;
        for (actual, expected) in verified.descriptors().iter().zip(&original.services) {
            need(
                actual.slot == expected.slot
                    && actual.service == expected.service
                    && actual.public_key == expected.public_key
                    && actual.endpoint == expected.endpoint
                    && actual.failure_domain == expected.failure_domain,
                "S23_DIRECTORY_SERVICE_PINS",
            )?;
        }
        let mut checked = Vec::new();
        for (i, label, path) in [
            (
                0,
                "receiving-bundle-sender",
                "/pndr/receiving-bundle-sender",
            ),
            (
                1,
                "receiving-bundle-recipient",
                "/pndr/receiving-bundle-recipient",
            ),
        ] {
            let raw = self.get(
                RouteRole::ReceivingBundle,
                "receiving-bundle",
                (i + 1) as u16,
                label,
                path,
            )?;
            checked.push(self.contact(g, i, &raw, logical_now)?);
        }
        let recipient = checked.pop().ok_or("S23_CONTACT")?;
        let sender = checked.pop().ok_or("S23_CONTACT")?;
        Ok((recipient, sender))
    }
}
/// The unchanged directory lists distinct services, not namespaces. Active
/// A/B each authenticate both original owner scopes; C/D are unselected standbys.
fn directory_provider_keys(
    sender: [[u8; 32]; 2],
    recipient: [[u8; 32]; 2],
) -> Check<[[u8; 32]; 2]> {
    need(
        sender == recipient && sender[0] != sender[1] && !sender.contains(&[0; 32]),
        "S23_DIRECTORY_ACTIVE_IDENTITIES",
    )?;
    Ok(sender)
}

#[test]
fn directory_preserves_two_active_service_identities_across_owner_scopes() {
    let active = [[1; 32], [2; 32]];
    assert_eq!(directory_provider_keys(active, active).unwrap(), active);
    assert!(directory_provider_keys(active, [[3; 32], [4; 32]]).is_err());
    assert!(directory_provider_keys(active, [[2; 32], [1; 32]]).is_err());
    assert!(directory_provider_keys([[1; 32]; 2], [[1; 32]; 2]).is_err());
}
struct Gateway {
    binding: routes::Binding,
    digest: [u8; 32],
    service: [u8; 32],
    alias: String,
    socks: PathBuf,
    listen: PathBuf,
    handshake: u32,
    manifest: Vec<u8>,
}
impl Gateway {
    fn parse(raw: &[u8]) -> Check<Self> {
        let mut r = Reader::new(raw);
        need(
            r.take(9)? == b"PNDRS23G\x01" && r.byte()? == 1,
            "S23_GATEWAY",
        )?;
        let binding = routes::Binding::new(r.array()?, r.array()?, r.array()?, r.array()?)
            .map_err(|_| "S23_GATEWAY_BINDING")?;
        let digest = r.array()?;
        let service = r.array()?;
        let n = usize::from(r.byte()?);
        need(n <= 32, "S23_ALIAS")?;
        let alias = std::str::from_utf8(r.take(n)?)
            .map_err(|_| "S23_ALIAS")?
            .to_owned();
        let socks = PathBuf::from(std::str::from_utf8(r.short(107)?).map_err(|_| "S23_SOCKS")?);
        let listen =
            PathBuf::from(std::str::from_utf8(r.short(107)?).map_err(|_| "S23_GATEWAY_PATH")?);
        scoped(&listen)?;
        need(
            socks.is_absolute() && r.byte()? == 1,
            "S23_GATEWAY_CAPACITY",
        )?;
        let handshake = u32::from_be_bytes(r.array()?);
        need((1..=120000).contains(&handshake), "S23_TIMEOUT")?;
        for _ in 0..3 {
            need(u32::from_be_bytes(r.array()?) > 0, "S23_GATEWAY_BUDGET")?;
        }
        let manifest = r.short(8192)?.to_vec();
        r.end()?;
        Ok(Self {
            binding,
            digest,
            service,
            alias,
            socks,
            listen,
            handshake,
            manifest,
        })
    }
}
fn original_info(raw: &[u8]) -> Check<(Pair, Vec<u8>, Vec<u8>, [(PathBuf, [u8; 32]); 4])> {
    let mut r = Reader::new(raw);
    need(r.take(10)? == b"PNDRS19SK\x01", "S23_KIT")?;
    let sender = Pair::parse_for_capacity(r.blob(4096)?, CAPACITY).map_err(|_| "S23_PAIR")?;
    let recipient = Pair::parse_for_capacity(r.blob(4096)?, CAPACITY).map_err(|_| "S23_PAIR")?;
    need(
        sender.original[..128] == recipient.original[..128]
            && sender.original != recipient.original,
        "S23_PAIR_CONTEXT",
    )?;
    let mut enrollment = b"PNDRS17EN\x01".to_vec();
    blob(&mut enrollment, &sender.encode().map_err(|_| "S23_PAIR")?);
    blob(
        &mut enrollment,
        &recipient.encode().map_err(|_| "S23_PAIR")?,
    );
    let mut recipient_original = b"PNDRS17RK\x01".to_vec();
    let mut services = Vec::new();
    for slot in 0..2 {
        let domain = r.array()?;
        let p = PathBuf::from(std::str::from_utf8(r.blob(100)?).map_err(|_| "S23_KIT_PATH")?);
        scoped(&p)?;
        let (key, sender_row, _) = catalog(&mut r, &sender, slot, domain)?;
        services.push((p, key));
        r.take(444 + 2 * 370)?;
        need(r.byte()? == 3, "S23_KIT_PUTS")?;
        r.take(3 * 226)?;
        let n = usize::from(r.byte()?);
        need((1..=16).contains(&n), "S23_KIT_CREDITS")?;
        r.take(n * 338)?;
        let p = PathBuf::from(std::str::from_utf8(r.blob(100)?).map_err(|_| "S23_KIT_PATH")?);
        scoped(&p)?;
        let (key, recipient_row, raw_catalog) = catalog(&mut r, &recipient, slot, domain)?;
        services.push((p.clone(), key));
        blob(
            &mut recipient_original,
            p.to_str().ok_or("S23_PATH")?.as_bytes(),
        );
        recipient_original.extend(raw_catalog.as_slice());
        r.take(226 + 2 * 338)?;
        enrollment.extend(recipient_row);
        enrollment.extend(sender_row);
    }
    r.end()?;
    let pair = protect::enrollment_context(&enrollment)
        .map_err(|_| "S23_PROJECTED_ENROLLMENT")?
        .0;
    need(pair == sender, "S23_PROJECTED_PAIR")?;
    Ok((
        sender,
        enrollment,
        recipient_original,
        services.try_into().map_err(|_| "S23_SERVICES")?,
    ))
}
fn catalog(
    r: &mut Reader<'_>,
    pair: &Pair,
    slot: usize,
    domain: [u8; 32],
) -> Check<([u8; 32], Vec<u8>, Zeroizing<Vec<u8>>)> {
    let start = r.at;
    let network = r.array::<32>()?;
    let key = r.array::<32>()?;
    need(
        network == pair.original[..32] && key == pair.domains[slot].key,
        "S23_CATALOG_PIN",
    )?;
    let namespace = r.array::<32>()?;
    let catalog = r.array::<32>()?;
    let config = r.array::<32>()?;
    let account = r.array::<32>()?;
    let policy = r.array::<32>()?;
    let max = r.array::<8>()?;
    r.take(8 + 243 + 226)?;
    let mut row = Vec::new();
    for id in [
        network,
        pair.domains[slot].service,
        key,
        domain,
        namespace,
        account,
        policy,
        catalog,
        config,
    ] {
        row.extend(id)
    }
    row.extend(max);
    Ok((key, row, Zeroizing::new(r.raw[start..r.at].to_vec())))
}
fn download(adapter: &Adapter, selection: &Arc<CheckedSelection>, after: u64) -> Check<u64> {
    download_until(
        adapter,
        selection,
        after,
        protect::coordinator_parent_deadline()
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(900)),
    )
}
fn capped_history_deadline(started: Instant, caller_deadline: Instant) -> Instant {
    snapshot_history_deadline(started, caller_deadline, false)
}
fn snapshot_history_deadline(
    started: Instant,
    caller_deadline: Instant,
    selected_phase: bool,
) -> Instant {
    let capped = if selected_phase {
        caller_deadline
    } else {
        caller_deadline.min(started + Duration::from_secs(900))
    };
    protect::coordinator_parent_deadline().map_or(capped, |parent| parent.min(capped))
}
fn download_until(
    adapter: &Adapter,
    selection: &Arc<CheckedSelection>,
    after: u64,
    caller_deadline: Instant,
) -> Check<u64> {
    download_snapshot_until(
        adapter,
        selection,
        after,
        capped_history_deadline(Instant::now(), caller_deadline),
    )
}
fn download_selected_phase_until(
    adapter: &Adapter,
    selection: &Arc<CheckedSelection>,
    after: u64,
    phase_deadline: Instant,
) -> Check<u64> {
    // Only validated revision09 inclusion/tail callers select this path. Reuse
    // their original finite end; do not start another local duration or budget.
    download_snapshot_until(
        adapter,
        selection,
        after,
        snapshot_history_deadline(Instant::now(), phase_deadline, true),
    )
}
fn download_snapshot_until(
    adapter: &Adapter,
    selection: &Arc<CheckedSelection>,
    after: u64,
    deadline: Instant,
) -> Check<u64> {
    // This test-only S23 flow selects bounded batched public reads and reuses
    // interrupted cache pairs only as DATA. Every caller still performs its
    // ordinary native verification before accepting or applying public state.
    crate::runtime_history::download_s23_snapshot(
        &crate::runtime_history::HistoryConfig {
            address: "127.0.0.1:1".parse().map_err(|_| "S23_ADDRESS")?,
            private_network: Some(selection.clone()),
            cache: adapter.blocks.clone(),
            request_timeout: Duration::from_secs(30),
        },
        after,
        Arc::new(AtomicBool::new(false)),
        deadline,
    )
    .map_err(|failure| {
        eprintln!("{}", history_failure_diagnostic(&failure));
        "S23_PRIVATE_HISTORY_FETCH"
    })
}
fn history_failure_diagnostic(failure: &crate::runtime_history::HistoryFailure) -> String {
    use crate::runtime_history::HistoryError;
    // Closed typed labels and numeric work only, through the maintained private
    // capture. Never format a raw error, endpoint, key, path or response payload.
    let class = match failure.error {
        HistoryError::Configuration => "CONFIGURATION",
        HistoryError::Permissions => "PERMISSIONS",
        HistoryError::Busy => "BUSY",
        HistoryError::ApiBusy => "API_BUSY",
        HistoryError::ApiRefused => "API_REFUSED",
        HistoryError::Unavailable => "UNAVAILABLE",
        HistoryError::Evidence => "EVIDENCE",
        HistoryError::Cancelled => "CANCELLED",
        HistoryError::Deadline => "DEADLINE",
        HistoryError::Io => "IO",
        HistoryError::Counter => "COUNTER",
    };
    let code = |value: Option<u16>| match value {
        Some(number) => number.to_string(),
        None => "NONE".to_owned(),
    };
    let w = &failure.work;
    format!(
        "S23_PRIVATE_HISTORY_FAILURE class={class} requests_attempted={} api_busy_responses={} busy_read_retries={} last_api_error_code={} last_transport_error_code={} response_json_bytes={} binary_response_body_bytes={} binary_responses={} legacy_json_responses={} block_bytes_downloaded={} commit_bytes_downloaded={} files_written={} bytes_written={} file_sync_attempts={} directory_sync_attempts={}",
        w.requests_attempted,
        w.api_busy_responses,
        w.busy_read_retries,
        code(w.last_api_error_code),
        code(w.last_transport_error_code),
        w.response_json_bytes,
        w.binary_response_body_bytes,
        w.binary_responses,
        w.legacy_json_responses,
        w.block_bytes_downloaded,
        w.commit_bytes_downloaded,
        w.files_written,
        w.bytes_written,
        w.file_sync_attempts,
        w.directory_sync_attempts,
    )
}
fn require_original_files(adapter: &Adapter, b: &Bootstrap) -> Check {
    need(
        read_private(&adapter.hop(0).join("enrollment"), 16384)?.as_slice()
            == b.enrollment.as_slice(),
        "S23_LOCAL_ENROLLMENT_ORIGINAL",
    )?;
    need(
        read_private(&adapter.hop(0).join("recipient-original"), 16384)?.as_slice()
            == b.recipient_original.as_slice(),
        "S23_RECIPIENT_ORIGINAL",
    )
}
fn open_guarded_store(adapter: &Adapter, root: &Path, wallet: [u8; 32]) -> Check<WalletStore> {
    let c = adapter.f.genesis.ledger().context();
    let indexed = root.join("wallet/indexed-objects-v2");
    let head = OpenedJointHead::open_guarded(
        &root.join("keyring"),
        &indexed.join("objects"),
        JointContext {
            network: c.network,
            config: c.config,
            profile: c.profile,
            genesis: adapter.f.genesis.ledger().genesis_hash(),
        },
        wallet,
    )
    .map_err(|_| "S23_OUTAGE_GUARDED_REOPEN")?;
    WalletStore::open_joint(&indexed, head).map_err(|_| "S23_OUTAGE_STORE")
}
fn reopen_guarded(adapter: &Adapter, root: PathBuf, wallet: [u8; 32]) -> Check<Receiver> {
    let store = open_guarded_store(adapter, &root, wallet)?;
    let view = VerifiedIncremental::restore(
        &adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_OUTAGE_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "S23_OUTAGE_VIEW")?;
    Ok(Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root,
    })
}

/// Explicit caller-authenticated private-publication recovery only. Unlike the
/// guarded opener, this can finish the exact retained owner intent on open.
fn reopen_publication(
    adapter: &Adapter,
    root: PathBuf,
    wallet: [u8; 32],
    authority: Arc<cec_abci::pndr_publication::Authority>,
) -> Check<Receiver> {
    let c = adapter.f.genesis.ledger().context();
    let indexed = root.join("wallet/indexed-objects-v2");
    let head = OpenedJointHead::open_publication(
        &root.join("keyring"),
        &indexed.join("objects"),
        JointContext {
            network: c.network,
            config: c.config,
            profile: c.profile,
            genesis: adapter.f.genesis.ledger().genesis_hash(),
        },
        wallet,
        authority,
    )
    .map_err(|_| "S23_PRIVATE_RESUME_ENROLLED_OPEN")?;
    let store = WalletStore::open_joint(&indexed, head).map_err(|_| "S23_PRIVATE_RESUME_STORE")?;
    let view = VerifiedIncremental::restore(
        &adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_PRIVATE_RESUME_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "S23_PRIVATE_RESUME_VIEW")?;
    Ok(Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root,
    })
}

/// Private admission DATA only. Neither this file nor its hashes grant a writer;
/// the original publication authority must still challenge both domains.
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BootstrapPin {
    schema: String,
    wallet: [u8; 32],
    pair: [u8; 32],
    generation: u64,
    session: [u8; 32],
    head: [u8; 32],
    private_manifest: [u8; 32],
    public_record: [u8; 32],
    native_command: [u8; 32],
    replay_height: u64,
    wallet_generation: u64,
    archive_sha256: [u8; 32],
    archive_length: u64,
    certificate_sha256: [u8; 32],
    original_payload_sha256: [u8; 32],
    carrier_sha256: [u8; 32],
    selection_sha256: [u8; 32],
    command: [u8; 32],
    tx: [u8; 32],
    candidate: [u8; 32],
    local_state: [u8; 32],
    projection_sha256: [u8; 32],
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RescueDeliveryObject {
    scope: u8,
    slot: u8,
    role: u8,
    length: u32,
    sha256: String,
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RescueNativeObject {
    kind: u8,
    length: u32,
    sha256: String,
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RescueUploadManifest {
    schema: String,
    pin_sha256: String,
    projection_sha256: String,
    command: String,
    tx: String,
    candidate: String,
    local_state: String,
    certificate_sha256: String,
    archive_sha256: String,
    delivery: Vec<RescueDeliveryObject>,
    native: Vec<RescueNativeObject>,
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RescueCorpusBinding {
    schema: String,
    original_capture: String,
    legacy_parent_capture: String,
    original_corpus_comparison: bool,
    diagnostic_capture: String,
    canonical_sha256: String,
}
fn rescue_retained(c: &Config) -> bool {
    c.root == Path::new(RESCUE_SCOPE)
        && c.cases == c.root.join("devices")
        && c.providers == c.root.join("p")
        && c.flow_work.as_deref() == Some(c.root.join("s23-flow-16").as_path())
}
fn rescue_retained_complete(c: &Config) -> bool {
    c.root == Path::new(RESCUE_SCOPE)
        && c.cases == c.root.join("devices")
        && c.providers == c.root.join("p")
        && c.flow_work.as_deref() == Some(c.root.join("s23-flow-17").as_path())
}
fn rescue_corpus_binding(
    adapter: &Adapter,
    store: &mut WalletStore,
    command: [u8; 32],
) -> Check<RescueCorpusBinding> {
    adapter.require_rescue_sender_corpus_absent()?;
    Ok(RescueCorpusBinding {
        schema: "cec-pndr-s23-rescue-corpus-binding-v1".into(),
        original_capture: "ABSENT_AT_OWNER_PATH".into(),
        // The legacy parent is synthetic in the worker's positive-list mount.
        // The controller must separately check the exact host leaf is absent.
        legacy_parent_capture: "CONTROLLER_FIXED_LEAF_ABSENCE_CHECK_REQUIRED".into(),
        original_corpus_comparison: false,
        diagnostic_capture: "NOT_CREATED".into(),
        canonical_sha256: hex::encode(adapter.rescue_sender_corpus_hash(store, command)?),
    })
}
fn rescue_upload_manifest(
    adapter: &Adapter,
    store: &mut WalletStore,
    pin: &BootstrapPin,
    pin_raw: &[u8],
    projection: &[u8],
) -> Check<RescueUploadManifest> {
    let request = store
        .pndr_send_request(&pin.command)
        .map_err(|_| "S23_RESCUE_UPLOAD_REQUEST")?
        .ok_or("S23_RESCUE_UPLOAD_REQUEST")?;
    let frames = store
        .pndr_frames(&pin.command)
        .map_err(|_| "S23_RESCUE_UPLOAD_FRAMES")?
        .ok_or("S23_RESCUE_UPLOAD_FRAMES")?;
    need(frames.len() == 2, "S23_RESCUE_UPLOAD_FRAMES")?;
    let mut delivery = Vec::new();
    for (scope, owner, role, locator) in [
        (0u8, 2usize, 1usize, request.recipient_recovery_locator),
        (1u8, 1usize, 2usize, request.sender_recovery_locator),
    ] {
        let key = read_private(
            &adapter.owner(owner).join(format!("role-{role}/key.cipher")),
            65536,
        )?;
        need(digest(&key) == locator, "S23_RESCUE_UPLOAD_ORIGINAL_KEY")?;
        for (slot, bytes) in [
            key.as_slice(),
            frames[usize::from(scope)].note.as_slice(),
            frames[usize::from(scope)].reference.as_slice(),
        ]
        .into_iter()
        .enumerate()
        {
            delivery.push(RescueDeliveryObject {
                scope,
                slot: slot as u8,
                role: slot as u8,
                length: u32::try_from(bytes.len()).map_err(|_| "S23_RESCUE_UPLOAD_LENGTH")?,
                sha256: hex::encode(digest(bytes)),
            });
        }
    }
    let native_root = adapter.hop(0).join("send/native-1");
    let certificate_raw = read_private(&native_root.join("committed"), 128 * 1024)?;
    need(
        digest(&certificate_raw) == pin.certificate_sha256,
        "S23_RESCUE_UPLOAD_CERTIFICATE",
    )?;
    let enrollment = read_private(&adapter.hop(0).join("enrollment"), 16384)?;
    let (pair, _, _) =
        protect::enrollment_context(&enrollment).map_err(|_| "S23_RESCUE_UPLOAD_PAIR")?;
    need(
        pair.identity().map_err(|_| "S23_RESCUE_UPLOAD_PAIR")? == pin.pair,
        "S23_RESCUE_UPLOAD_PAIR",
    )?;
    let committed = recovery::committed(&certificate_raw, &pair)?;
    let statement = committed.statement();
    let archive = read_private(&native_root.join("archive"), 1_300_000)?;
    need(
        digest(&archive) == pin.archive_sha256
            && archive.len() as u64 == pin.archive_length
            && statement.native.archive_digest == pin.archive_sha256
            && statement.native.archive_length == pin.archive_length,
        "S23_RESCUE_UPLOAD_ARCHIVE",
    )?;
    let capsule = read_private(&native_root.join("capsule"), 5623)?;
    let stream = read_private(&native_root.join("stream"), 1_500_000)?;
    let control = read_private(&native_root.join("control"), 65536)?;
    need(
        !capsule.is_empty() && !stream.is_empty() && !control.is_empty(),
        "S23_RESCUE_UPLOAD_NATIVE",
    )?;
    let mut copies = vec![(0u8, capsule.as_slice())];
    copies.extend(stream.chunks(65536).map(|bytes| (1u8, bytes)));
    copies.push((2u8, control.as_slice()));
    for (domain, closure) in statement.closure.iter().enumerate() {
        need(
            closure.members.len() == copies.len()
                && closure.root == closure.members[0]
                && closure.members.last() == Some(&statement.intents[domain]),
            "S23_RESCUE_UPLOAD_CLOSURE",
        )?;
        for (member, (_, bytes)) in closure.members.iter().zip(&copies) {
            need(
                u32::from_be_bytes(
                    member[32..36]
                        .try_into()
                        .map_err(|_| "S23_RESCUE_UPLOAD_ASSOCIATION")?,
                ) as usize
                    == bytes.len()
                    && member[36..68] == digest(bytes),
                "S23_RESCUE_UPLOAD_ASSOCIATION",
            )?;
        }
    }
    let native = copies
        .iter()
        .map(|(kind, bytes)| {
            Ok(RescueNativeObject {
                kind: *kind,
                length: u32::try_from(bytes.len()).map_err(|_| "S23_RESCUE_UPLOAD_LENGTH")?,
                sha256: hex::encode(digest(bytes)),
            })
        })
        .collect::<Check<Vec<_>>>()?;
    Ok(RescueUploadManifest {
        schema: "cec-pndr-s23-rescue-upload-manifest-v1".into(),
        pin_sha256: hex::encode(digest(pin_raw)),
        projection_sha256: hex::encode(digest(projection)),
        command: hex::encode(pin.command),
        tx: hex::encode(pin.tx),
        candidate: hex::encode(pin.candidate),
        local_state: hex::encode(pin.local_state),
        certificate_sha256: hex::encode(pin.certificate_sha256),
        archive_sha256: hex::encode(pin.archive_sha256),
        delivery,
        native,
    })
}
fn rescue_upload_manifest_bytes(manifest: &RescueUploadManifest) -> Check<Vec<u8>> {
    let mut raw = b"PNDRS23UP\x01".to_vec();
    for value in [
        &manifest.pin_sha256,
        &manifest.projection_sha256,
        &manifest.command,
        &manifest.tx,
        &manifest.candidate,
        &manifest.local_state,
        &manifest.certificate_sha256,
        &manifest.archive_sha256,
    ] {
        raw.extend(id(value)?);
    }
    need(
        manifest.delivery.len() == 6,
        "S23_RESCUE_UPLOAD_MANIFEST_SHAPE",
    )?;
    raw.push(6);
    for (index, object) in manifest.delivery.iter().enumerate() {
        need(
            object.scope == (index / 3) as u8
                && object.slot == (index % 3) as u8
                && object.role == object.slot
                && object.length > 0,
            "S23_RESCUE_UPLOAD_MANIFEST_SHAPE",
        )?;
        raw.extend([object.scope, object.slot, object.role]);
        raw.extend(object.length.to_be_bytes());
        raw.extend(id(&object.sha256)?);
    }
    need(
        (3..=25).contains(&manifest.native.len()),
        "S23_RESCUE_UPLOAD_NATIVE_BOUND",
    )?;
    raw.push(u8::try_from(manifest.native.len()).map_err(|_| "S23_RESCUE_UPLOAD_NATIVE_BOUND")?);
    for (index, object) in manifest.native.iter().enumerate() {
        let expected_kind = if index == 0 {
            0
        } else if index + 1 == manifest.native.len() {
            2
        } else {
            1
        };
        need(
            object.kind == expected_kind
                && object.length > 0
                && object.length <= if index == 0 { 5623 } else { 65536 },
            "S23_RESCUE_UPLOAD_NATIVE_SHAPE",
        )?;
        if index > 0 && index + 2 < manifest.native.len() {
            need(object.length == 65536, "S23_RESCUE_UPLOAD_NATIVE_SHAPE")?;
        }
        raw.push(object.kind);
        raw.extend(object.length.to_be_bytes());
        raw.extend(id(&object.sha256)?);
    }
    Ok(raw)
}
fn unchanged_retained_projection(actual: &[u8], expected: &[u8]) -> Check {
    need(actual == expected, "S23_RETAINED_PROJECTION_CHANGED")
}
fn admitted_rescue_diagnostics(
    c: &Config,
    adapter: &Adapter,
    store: &mut WalletStore,
    pin: &BootstrapPin,
    projection: &[u8],
) -> Check<RescueCorpusBinding> {
    need(rescue_retained(c), "S23_RESCUE_RETAINED_LAYOUT")?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let pin_raw = read_private(&retained.evidence.join("expected-pin.json"), 32768)?;
    let expected_manifest = read_private(&retained.evidence.join("upload-manifest.bin"), 32768)?;
    let actual_manifest = rescue_upload_manifest(adapter, store, pin, &pin_raw, projection)?;
    need(
        rescue_upload_manifest_bytes(&actual_manifest)?.as_slice() == expected_manifest.as_slice(),
        "S23_RESCUE_UPLOAD_MANIFEST_CHANGED",
    )?;
    let binding_raw = read_private(&retained.evidence.join("corpus-binding.json"), 4096)?;
    let binding = rescue_corpus_binding(adapter, store, pin.command)?;
    need(
        serde_json::to_vec(&binding)
            .map_err(|_| "S23_RESCUE_CORPUS_ENCODE")?
            .as_slice()
            == binding_raw.as_slice(),
        "S23_RESCUE_CORPUS_BINDING_CHANGED",
    )?;
    Ok(binding)
}
fn retained_lock_binding(
    original: [u8; 32],
    current_child: Option<[u8; 32]>,
    tx: [u8; 32],
) -> Check {
    need(
        original == tx && current_child.is_none(),
        "S23_RETAINED_LOCK_BINDING",
    )
}
fn admitted_upload_manifest(retained: &RetainedBootstrap, raw: &[u8]) -> Check {
    need(
        digest(raw)
            == id(retained
                .upload_manifest_sha256
                .as_deref()
                .ok_or("S23_RESCUE_UPLOAD_PIN_REQUIRED")?)?,
        "S23_RESCUE_UPLOAD_PIN_CHANGED",
    )
}
fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn retained_binding(actual: &NativeBinding, expected: &NativeBinding) -> Check {
    need(actual == expected, "S23_RETAINED_NATIVE_BINDING")
}
fn retained_evidence_hashes(r: &RetainedBootstrap, pin: &[u8], projection: &[u8]) -> Check {
    need(
        digest(pin)
            == id(r
                .expected_pin_sha256
                .as_deref()
                .ok_or("S23_RETAINED_PIN_HASH_REQUIRED")?)?
            && digest(projection)
                == id(r
                    .financial_projection_sha256
                    .as_deref()
                    .ok_or("S23_RETAINED_PROJECTION_HASH_REQUIRED")?)?,
        "S23_RETAINED_INSPECTION_HASH_CHANGED",
    )
}
fn retained_snapshot(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    opened_payload: &Path,
) -> Check<(WalletStore, BootstrapPin, Zeroizing<Vec<u8>>)> {
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let root = adapter.owner(1);
    let wallet = read_private(&root.join("keyring/llwr-wallet-id"), 32)?
        .as_slice()
        .try_into()
        .map_err(|_| "S23_RETAINED_WALLET")?;
    let mut store = open_guarded_store(adapter, &root, wallet)?;
    // Restore only the existing authenticated public pages. Under inspection
    // these directories are mounted read-only; missing pages fail, never fetch.
    let mut view = VerifiedIncremental::restore(
        &adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_RETAINED_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "S23_RETAINED_VIEW")?;
    need(
        view.selection_hash()
            == store
                .joint_head()
                .map_err(|_| "S23_RETAINED_HEAD")?
                .selection_hash()
                .map_err(|_| "S23_RETAINED_HEAD")?,
        "S23_RETAINED_VIEW_HEAD",
    )?;
    let metadata = store.metadata().map_err(|_| "S23_RETAINED_METADATA")?;
    need(
        metadata.operation_count == 1 && metadata.intent_count == 1 && metadata.event_count <= 256,
        "S23_RETAINED_SINGLE_OPERATION",
    )?;
    // With an existing intent this method can only compare the immutable pin;
    // it cannot install a missing pin or mutate the guarded store.
    store
        .private_transport_pin(Some(selection.durable_pin()))
        .map_err(|_| "S23_RETAINED_TRANSPORT_PIN")?;
    let commands = store
        .pndr_send_commands(2)
        .map_err(|_| "S23_RETAINED_COMMANDS")?;
    need(commands.len() == 1, "S23_RETAINED_ONE_COMMAND")?;
    let command = commands[0];
    let request = store
        .pndr_send_request(&command)
        .map_err(|_| "S23_RETAINED_REQUEST")?
        .ok_or("S23_RETAINED_REQUEST")?;
    let intent = store
        .intent_data(&command)
        .map_err(|_| "S23_RETAINED_INTENT")?;
    let outbox = store
        .pndr_outbox(&command)
        .map_err(|_| "S23_RETAINED_OUTBOX")?
        .ok_or("S23_RETAINED_OUTBOX")?;
    let frames = store
        .pndr_frames(&command)
        .map_err(|_| "S23_RETAINED_FRAMES")?
        .ok_or("S23_RETAINED_FRAMES")?;
    store
        .audit_pndr_send()
        .map_err(|_| "S23_RETAINED_SEND_AUDIT")?;
    need(
        request.command == command
            && intent.id == command
            && intent.original.is_none()
            && request.amount == 500
            && intent.amount == request.amount
            && request.fee == adapter.f.genesis.ledger().descriptor().fee()
            && frames.len() == 2
            && intent.change > 0,
        "S23_RETAINED_SEND_SHAPE",
    )?;
    let parsed =
        cec_crypto::pndr_public::parse(&outbox.bytes).map_err(|_| "S23_RETAINED_PAYMENT_PARSE")?;
    need(
        parsed.effects.anchor == intent.anchor
            && view
                .accepted_root(&intent.anchor)
                .map_err(|_| "S23_RETAINED_PAYMENT_ROOT")?,
        "S23_RETAINED_PAYMENT_ROOT",
    )?;
    let context = view.context();
    let payment = adapter
        .f
        .genesis
        .crypto()
        .verify_checked_payment(
            &outbox.bytes,
            &cec_crypto::PaymentContext {
                network_id: context.network,
                config_hash: context.config,
                profile_id: context.profile,
                fee: request.fee,
            },
            &view.genesis_hash(),
            &[intent.anchor],
            view.network_descriptor().payment_profile(),
        )
        .map_err(|_| "S23_RETAINED_PAYMENT_VERIFY")?;
    need(
        payment.kind() == cec_crypto::PaymentKind::Ordinary
            && *payment.tx_id() == outbox.tx
            && intent
                .inputs
                .iter()
                .all(|nf| payment.nullifiers().contains(nf))
            && view
                .applied(&outbox.tx)
                .map_err(|_| "S23_RETAINED_PAYMENT_HISTORY")?
                .is_none(),
        "S23_RETAINED_PAYMENT_BINDING",
    )?;
    for nf in &intent.inputs {
        need(
            view.spend(nf)
                .map_err(|_| "S23_RETAINED_INPUT_HISTORY")?
                .is_none()
                && view
                    .sealed_by(nf)
                    .map_err(|_| "S23_RETAINED_INPUT_HISTORY")?
                    .is_none(),
            "S23_RETAINED_INPUT_HISTORY",
        )?;
    }
    // Revalidate original signed policies locally at their retained creation
    // time. Do not fetch contacts or create replacement policy/encryption here.
    for (raw, context, root, role, generation) in [
        (
            &request.sender_policy,
            &request.change_context,
            b.roots[0],
            2,
            b.generations[0],
        ),
        (
            &request.recipient_policy,
            &request.recipient_context,
            b.roots[1],
            1,
            b.generations[1],
        ),
    ] {
        let expected = Context::new(
            b.owner_original[..32]
                .try_into()
                .map_err(|_| "S23_RETAINED_CONTEXT")?,
            b.owner_original[32..64]
                .try_into()
                .map_err(|_| "S23_RETAINED_CONTEXT")?,
            b.owner_original[64..96]
                .try_into()
                .map_err(|_| "S23_RETAINED_CONTEXT")?,
            b.owner_original[96..128]
                .try_into()
                .map_err(|_| "S23_RETAINED_CONTEXT")?,
            Purpose::Note,
            role,
            generation,
        )
        .map_err(|_| "S23_RETAINED_CONTEXT")?;
        need(
            Context::decode(context).map_err(|_| "S23_RETAINED_CONTEXT")? == expected,
            "S23_RETAINED_CONTEXT",
        )?;
        CheckedReceivingPolicy::verify(raw, root, &expected, request.checked_at)
            .map_err(|_| "S23_RETAINED_POLICY")?;
    }
    let operations = store
        .history(HistoryKind::Operations, None, 2)
        .map_err(|_| "S23_RETAINED_OPERATIONS")?;
    need(
        operations.items.len() == 1 && operations.next.is_none(),
        "S23_RETAINED_OPERATIONS",
    )?;
    match &operations.items[0] {
        HistoryItem::Operation(op)
            if op.tx == outbox.tx
                && op.original.is_none()
                && op.owned_real_inputs == intent.inputs =>
        {
            ()
        }
        _ => return Err("S23_RETAINED_OPERATION_BINDING"),
    }
    let mut cursor = None;
    let mut seen = 0;
    let mut proved = 0;
    loop {
        let page = store
            .history(HistoryKind::Events, cursor.as_ref(), 32)
            .map_err(|_| "S23_RETAINED_EVENTS")?;
        seen += page.items.len();
        need(seen <= 256, "S23_RETAINED_EVENTS_BOUND")?;
        for item in page.items {
            match item {
                HistoryItem::Event(event) => {
                    if let EventData::IntentProved { intent, tx } = event.data {
                        need(
                            intent == command && tx == outbox.tx,
                            "S23_RETAINED_PROVED_BINDING",
                        )?;
                        proved += 1;
                    }
                }
                _ => return Err("S23_RETAINED_EVENT_KIND"),
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    need(proved == 1, "S23_RETAINED_ONE_PROOF")?;
    let mut locks = Vec::new();
    for nf in &intent.inputs {
        let lock = store
            .lock_data(nf)
            .map_err(|_| "S23_RETAINED_LOCK")?
            .ok_or("S23_RETAINED_LOCK")?;
        retained_lock_binding(lock.original, lock.current_child, outbox.tx)?;
        locks.push((*nf, lock));
    }
    let financial = store
        .financial_metadata_bytes()
        .map_err(|_| "S23_RETAINED_FINANCIAL")?;
    let projection = Zeroizing::new(
        serde_json::to_vec(&(
            store.generation(),
            &request,
            &intent,
            &outbox,
            &frames,
            &locks,
            financial.as_slice(),
        ))
        .map_err(|_| "S23_RETAINED_PROJECTION")?,
    );
    let archive = read_private(&root.join("initial-native.archive"), 1_300_000)?;
    let certificate = read_private(&retained.certificate, 128 * 1024)?;
    let committed = recovery::committed(&certificate, &b.pair)?;
    let statement = committed.statement();
    let writer = read_private(&adapter.hop(0).join("writer-context"), 40)?;
    need(writer.len() == 40, "S23_RETAINED_WRITER")?;
    let generation = u64::from_be_bytes(writer[..8].try_into().map_err(|_| "S23_RETAINED_WRITER")?);
    let session = writer[8..].try_into().map_err(|_| "S23_RETAINED_WRITER")?;
    need(
        statement.kind == PUBLISH
            && generation == 1
            && statement.generation == generation
            && statement.session == session,
        "S23_RETAINED_BOOTSTRAP_EPOCH",
    )?;
    let head = store.joint_head().map_err(|_| "S23_RETAINED_HEAD")?;
    let private_manifest = head
        .private_manifest_hash()
        .map_err(|_| "S23_RETAINED_HEAD")?;
    let public_record = head.public_record_hash().map_err(|_| "S23_RETAINED_HEAD")?;
    let mut native_command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    native_command.extend([0; 32]);
    native_command.extend(private_manifest);
    native_command.extend(public_record);
    native_command.push(3);
    let expected = NativeBinding {
        parent: [0; 32],
        head: head.selection_hash().map_err(|_| "S23_RETAINED_HEAD")?,
        private_manifest,
        public_record,
        command: digest(&native_command),
        command_kind: 3,
        archive_digest: digest(&archive),
        archive_length: archive.len() as u64,
    };
    retained_binding(&statement.native, &expected)?;
    let pin = BootstrapPin {
        schema: "cec-pndr-s23-retained-bootstrap-v1".into(),
        wallet,
        pair: b.pair.identity().map_err(|_| "S23_RETAINED_PAIR")?,
        generation,
        session,
        head: expected.head,
        private_manifest,
        public_record,
        native_command: expected.command,
        replay_height: head.replay_height().map_err(|_| "S23_RETAINED_HEAD")?,
        wallet_generation: store.generation(),
        archive_sha256: expected.archive_digest,
        archive_length: expected.archive_length,
        certificate_sha256: digest(&certificate),
        original_payload_sha256: digest(&read_private(opened_payload, 32595)?),
        carrier_sha256: digest(&read_private(&c.carrier, 65536)?),
        selection_sha256: digest(selection.durable_pin()),
        command,
        tx: outbox.tx,
        candidate: digest(&outbox.bytes),
        local_state: store
            .pndr_send_local_state(&command)
            .map_err(|_| "S23_RETAINED_LOCAL_STATE")?,
        projection_sha256: digest(&projection),
    };
    Ok((store, pin, projection))
}
fn inspect_bootstrap_retained(c: &Config) -> Check {
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    need(
        retained.expected_pin_sha256.is_none()
            && retained.financial_projection_sha256.is_none()
            && retained.upload_manifest_sha256.is_none(),
        "S23_RETAINED_INSPECTION_FRESH",
    )?;
    phase_work(&retained.evidence)?;
    let adapter = c.adapter(false)?;
    let b = c.open_original(&retained.evidence, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    let (mut store, pin, projection) = retained_snapshot(
        c,
        &adapter,
        &b,
        &selection,
        &retained.evidence.join("original-payload"),
    )?;
    let pin_raw = serde_json::to_vec(&pin).map_err(|_| "S23_RETAINED_PIN_ENCODE")?;
    if rescue_retained(c) {
        let corpus = rescue_corpus_binding(&adapter, &mut store, pin.command)?;
        let upload = rescue_upload_manifest(&adapter, &mut store, &pin, &pin_raw, &projection)?;
        write_private_new(
            &retained.evidence.join("corpus-binding.json"),
            &serde_json::to_vec(&corpus).map_err(|_| "S23_RESCUE_CORPUS_ENCODE")?,
        )?;
        write_private_new(
            &retained.evidence.join("upload-manifest.json"),
            &serde_json::to_vec(&upload).map_err(|_| "S23_RESCUE_UPLOAD_ENCODE")?,
        )?;
        write_private_new(
            &retained.evidence.join("upload-manifest.bin"),
            &rescue_upload_manifest_bytes(&upload)?,
        )?;
    }
    write_private_new(
        &retained.evidence.join("financial-projection.json"),
        &projection,
    )?;
    write_private_new(&retained.evidence.join("expected-pin.json"), &pin_raw)?;
    drop(store);
    if rescue_retained(c) {
        let (after_store, after_pin, after_projection) = retained_snapshot(
            c,
            &adapter,
            &b,
            &selection,
            &retained.evidence.join("original-payload"),
        )?;
        need(pin == after_pin, "S23_RESCUE_INSPECTION_PIN_CHANGED")?;
        unchanged_retained_projection(&after_projection, &projection)?;
        drop(after_store);
        println!(
            "S23_RESCUE_RETAINED_INSPECTION PASS original_corpus=ABSENT_AT_OWNER_PATH diagnostic_capture=NOT_CREATED upload_objects=6 wallet_unchanged=true current_authority=NOT_CHECKED activation=NOT_RUN"
        );
    }
    println!(
        "S23_RETAINED_BOOTSTRAP_INSPECTION PASS commands=1 operations=1 signed_outboxes=1 sealed_outputs=2 current_authority=NOT_CHECKED activation=NOT_RUN"
    );
    Ok(())
}
fn admitted_retained_snapshot(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    opened_payload: &Path,
) -> Check<(WalletStore, BootstrapPin, Zeroizing<Vec<u8>>)> {
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let expected_bytes = read_private(&retained.evidence.join("expected-pin.json"), 32768)?;
    let expected_projection = read_private(
        &retained.evidence.join("financial-projection.json"),
        2 * 1024 * 1024,
    )?;
    retained_evidence_hashes(retained, &expected_bytes, &expected_projection)?;
    let expected: BootstrapPin =
        serde_json::from_slice(&expected_bytes).map_err(|_| "S23_RETAINED_PIN_DECODE")?;
    let (store, pin, projection) = retained_snapshot(c, adapter, b, selection, opened_payload)?;
    need(pin == expected, "S23_RETAINED_PIN_CHANGED")?;
    unchanged_retained_projection(&projection, &expected_projection)?;
    if rescue_retained(c) || rescue_retained_complete(c) {
        let manifest = read_private(&retained.evidence.join("upload-manifest.bin"), 32768)?;
        admitted_upload_manifest(retained, &manifest)?;
    }
    Ok((store, pin, projection))
}
fn verify_bootstrap_retained(c: &Config) -> Check {
    need(rescue_retained(c), "S23_RESCUE_RETAINED_LAYOUT")?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let adapter = c.adapter(false)?;
    let payload = retained.evidence.join("original-payload");
    let bootstrap = Bootstrap::parse(&read_private(&payload, 32595)?)?;
    c.check_original(&bootstrap, &adapter.f.genesis, 1)?;
    require_original_files(&adapter, &bootstrap)?;
    let selection = bootstrap.selection(&adapter.f.genesis)?;
    let (mut store, pin, projection) =
        admitted_retained_snapshot(c, &adapter, &bootstrap, &selection, &payload)?;
    admitted_rescue_diagnostics(c, &adapter, &mut store, &pin, &projection)?;
    drop(store);
    println!(
        "S23_RESCUE_RETAINED_VERIFY PASS wallet_unchanged=true exact_candidate=true original_corpus=ABSENT_AT_OWNER_PATH diagnostic_capture=NOT_CREATED current_authority=NOT_CHECKED activation=NOT_RUN"
    );
    Ok(())
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RescueCorpusProvenance {
    schema: String,
    original_capture: String,
    legacy_parent_capture: String,
    original_corpus_comparison: bool,
    diagnostic_capture: String,
    canonical_sha256: String,
    wallet_financial_state_unchanged: bool,
}
fn complete_corpus_provenance(
    binding: &RescueCorpusBinding,
    reused: bool,
) -> RescueCorpusProvenance {
    RescueCorpusProvenance {
        schema: "cec-pndr-s23-rescue-corpus-provenance-v1".into(),
        original_capture: "ABSENT_AT_OWNER_PATH".into(),
        legacy_parent_capture: "CONTROLLER_FIXED_LEAF_ABSENCE_CHECK_REQUIRED".into(),
        original_corpus_comparison: false,
        diagnostic_capture: if reused {
            "REUSED_EXACT_DIAGNOSTIC_FROM_CONTINUATION_01"
        } else {
            "NEW_FROM_RETAINED_SIGNED_STATE"
        }
        .into(),
        canonical_sha256: binding.canonical_sha256.clone(),
        wallet_financial_state_unchanged: true,
    }
}
fn complete_retained_diagnostics(
    c: &Config,
    adapter: &Adapter,
    store: &mut WalletStore,
    pin: &BootstrapPin,
    projection: &[u8],
    saved: bool,
) -> Check<RescueCorpusBinding> {
    need(rescue_retained_complete(c), "S23_COMPLETE_RETAINED_LAYOUT")?;
    let previous = c.root.join("control/rescue-retained-01");
    let old_pin = read_private(&previous.join("expected-pin.json"), 32768)?;
    need(
        serde_json::to_vec(pin)
            .map_err(|_| "S23_RETAINED_PIN_ENCODE")?
            .as_slice()
            == old_pin.as_slice(),
        "S23_COMPLETE_ORIGINAL_PIN_CHANGED",
    )?;
    unchanged_retained_projection(
        projection,
        &read_private(&previous.join("financial-projection.json"), 2 * 1024 * 1024)?,
    )?;
    unchanged_retained_projection(
        projection,
        &read_private(
            &c.root.join("s23-flow-16/signed-projection.json"),
            2 * 1024 * 1024,
        )?,
    )?;
    let manifest_raw = read_private(&previous.join("upload-manifest.bin"), 32768)?;
    let manifest = rescue_upload_manifest(adapter, store, pin, &old_pin, projection)?;
    need(
        rescue_upload_manifest_bytes(&manifest)?.as_slice() == manifest_raw.as_slice(),
        "S23_COMPLETE_MANIFEST_CHANGED",
    )?;
    let binding_raw = read_private(&previous.join("corpus-binding.json"), 4096)?;
    let binding: RescueCorpusBinding =
        serde_json::from_slice(&binding_raw).map_err(|_| "S23_COMPLETE_CORPUS_BINDING")?;
    need(
        binding.schema == "cec-pndr-s23-rescue-corpus-binding-v1"
            && binding.original_capture == "ABSENT_AT_OWNER_PATH"
            && binding.legacy_parent_capture == "CONTROLLER_FIXED_LEAF_ABSENCE_CHECK_REQUIRED"
            && !binding.original_corpus_comparison
            && binding.diagnostic_capture == "NOT_CREATED",
        "S23_COMPLETE_CORPUS_BINDING",
    )?;
    adapter.require_rescue_existing_diagnostic(
        store,
        pin.command,
        id(&binding.canonical_sha256)?,
    )?;
    let provenance_raw = read_private(&c.root.join("s23-flow-16/corpus-provenance.json"), 8192)?;
    let provenance: RescueCorpusProvenance =
        serde_json::from_slice(&provenance_raw).map_err(|_| "S23_COMPLETE_CORPUS_PROVENANCE")?;
    need(
        provenance == complete_corpus_provenance(&binding, false),
        "S23_COMPLETE_CORPUS_PROVENANCE",
    )?;
    if saved {
        let retained = c
            .bootstrap_retained
            .as_ref()
            .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
        need(
            read_private(&retained.evidence.join("corpus-binding.json"), 4096)?.as_slice()
                == binding_raw.as_slice(),
            "S23_COMPLETE_CORPUS_BINDING_CHANGED",
        )?;
        let expected = complete_reuse_binding(
            &old_pin,
            projection,
            &manifest_raw,
            &binding_raw,
            &provenance_raw,
            &binding,
        )?;
        need(
            read_private(&retained.evidence.join("corpus-reuse-binding.json"), 8192)?.as_slice()
                == expected.as_slice(),
            "S23_COMPLETE_REUSE_BINDING_CHANGED",
        )?;
    }
    Ok(binding)
}
fn complete_reuse_binding(
    pin: &[u8],
    projection: &[u8],
    manifest: &[u8],
    corpus: &[u8],
    provenance: &[u8],
    binding: &RescueCorpusBinding,
) -> Check<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "schema":"cec-pndr-s23-rescue-corpus-reuse-binding-v1",
        "diagnostic_capture":"REUSED_EXACT_DIAGNOSTIC_FROM_CONTINUATION_01",
        "original_corpus_comparison":false,
        "canonical_sha256":binding.canonical_sha256,
        "prior_pin_sha256":hex::encode(digest(pin)),
        "prior_signed_projection_sha256":hex::encode(digest(projection)),
        "prior_upload_manifest_sha256":hex::encode(digest(manifest)),
        "prior_corpus_binding_sha256":hex::encode(digest(corpus)),
        "prior_provenance_sha256":hex::encode(digest(provenance))
    }))
    .map_err(|_| "S23_COMPLETE_REUSE_ENCODE")
}
fn inspect_bootstrap_retained_complete(c: &Config) -> Check {
    need(rescue_retained_complete(c), "S23_COMPLETE_RETAINED_LAYOUT")?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    need(
        retained.expected_pin_sha256.is_none()
            && retained.financial_projection_sha256.is_none()
            && retained.upload_manifest_sha256.is_none(),
        "S23_RETAINED_INSPECTION_FRESH",
    )?;
    phase_work(&retained.evidence)?;
    let adapter = c.adapter(false)?;
    let bootstrap = c.open_original(&retained.evidence, &adapter.f.genesis, 1)?;
    let selection = bootstrap.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &bootstrap)?;
    let payload = retained.evidence.join("original-payload");
    let previous = c.root.join("control/rescue-retained-01");
    need(
        read_private(&payload, 32595)?.as_slice()
            == read_private(&previous.join("original-payload"), 32595)?.as_slice(),
        "S23_COMPLETE_ORIGINAL_PAYLOAD_CHANGED",
    )?;
    let (mut store, pin, projection) =
        retained_snapshot(c, &adapter, &bootstrap, &selection, &payload)?;
    let binding = complete_retained_diagnostics(c, &adapter, &mut store, &pin, &projection, false)?;
    let pin_raw = read_private(&previous.join("expected-pin.json"), 32768)?;
    let manifest_raw = read_private(&previous.join("upload-manifest.bin"), 32768)?;
    let binding_raw = read_private(&previous.join("corpus-binding.json"), 4096)?;
    let provenance_raw = read_private(&c.root.join("s23-flow-16/corpus-provenance.json"), 8192)?;
    let manifest = rescue_upload_manifest(&adapter, &mut store, &pin, &pin_raw, &projection)?;
    write_private_new(&retained.evidence.join("expected-pin.json"), &pin_raw)?;
    write_private_new(
        &retained.evidence.join("financial-projection.json"),
        &projection,
    )?;
    write_private_new(
        &retained.evidence.join("upload-manifest.bin"),
        &manifest_raw,
    )?;
    write_private_new(
        &retained.evidence.join("upload-manifest.json"),
        &serde_json::to_vec(&manifest).map_err(|_| "S23_RESCUE_UPLOAD_ENCODE")?,
    )?;
    write_private_new(&retained.evidence.join("corpus-binding.json"), &binding_raw)?;
    write_private_new(
        &retained.evidence.join("corpus-reuse-binding.json"),
        &complete_reuse_binding(
            &pin_raw,
            &projection,
            &manifest_raw,
            &binding_raw,
            &provenance_raw,
            &binding,
        )?,
    )?;
    drop(store);
    let (mut after_store, after_pin, after) =
        retained_snapshot(c, &adapter, &bootstrap, &selection, &payload)?;
    need(pin == after_pin, "S23_COMPLETE_PIN_CHANGED")?;
    unchanged_retained_projection(&after, &projection)?;
    complete_retained_diagnostics(c, &adapter, &mut after_store, &after_pin, &after, true)?;
    println!(
        "S23_RESCUE_COMPLETE_RETAINED_INSPECTION PASS wallet_unchanged=true diagnostic_capture=REUSED_EXACT_DIAGNOSTIC_FROM_CONTINUATION_01 current_authority=NOT_CHECKED activation=NOT_RUN"
    );
    Ok(())
}
fn verify_bootstrap_retained_complete(c: &Config) -> Check {
    need(rescue_retained_complete(c), "S23_COMPLETE_RETAINED_LAYOUT")?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let adapter = c.adapter(false)?;
    let payload = retained.evidence.join("original-payload");
    let bootstrap = Bootstrap::parse(&read_private(&payload, 32595)?)?;
    c.check_original(&bootstrap, &adapter.f.genesis, 1)?;
    require_original_files(&adapter, &bootstrap)?;
    let selection = bootstrap.selection(&adapter.f.genesis)?;
    let (mut store, pin, projection) =
        admitted_retained_snapshot(c, &adapter, &bootstrap, &selection, &payload)?;
    complete_retained_diagnostics(c, &adapter, &mut store, &pin, &projection, true)?;
    println!(
        "S23_RESCUE_COMPLETE_RETAINED_VERIFY PASS wallet_unchanged=true diagnostic_capture=REUSED_EXACT_DIAGNOSTIC_FROM_CONTINUATION_01 current_authority=NOT_CHECKED activation=NOT_RUN"
    );
    Ok(())
}

fn read_history_resume_pin(
    candidate: &ExactHistoryResume,
    leaf: &str,
    maximum: usize,
    expected: &str,
) -> Check<Zeroizing<Vec<u8>>> {
    let raw = read_private(&candidate.directory.join(leaf), maximum)?;
    need(digest(&raw) == id(expected)?, "S23_EXACT_HISTORY_PIN")?;
    Ok(raw)
}
fn exact_history_statement_matches(
    statement: &cec_core::pndr_publication::Statement,
    pair: [u8; 32],
    source: [u8; 32],
) -> Check {
    need(
        statement.kind == PUBLISH
            && statement.pair == pair
            && statement.native.command_kind == 2
            && statement.native.parent == source,
        "S23_EXACT_HISTORY_STATEMENT",
    )
}
fn exact_retained_history_candidate(
    c: &Config,
    adapter: &Adapter,
    bootstrap: &Bootstrap,
    store: &mut WalletStore,
    work: &Path,
) -> Check<crate::indexed_store::RetainedHistoryCandidate> {
    let candidate = c
        .exact_history_resume
        .as_ref()
        .ok_or("S23_EXACT_HISTORY_REQUIRED")?;
    retained_history_candidate(c, adapter, bootstrap, store, work, candidate, false)
}
fn retained_history_candidate(
    c: &Config,
    adapter: &Adapter,
    bootstrap: &Bootstrap,
    store: &mut WalletStore,
    work: &Path,
    candidate: &ExactHistoryResume,
    pending: bool,
) -> Check<crate::indexed_store::RetainedHistoryCandidate> {
    let read_pinned =
        |leaf, maximum, expected| read_history_resume_pin(candidate, leaf, maximum, expected);
    let raw = read_pinned(
        "statement",
        bootstrap.pair.capacity.max_statement(),
        &candidate.statement_sha256,
    )?;
    let statement =
        cec_core::pndr_publication::Statement::parse_for_capacity(&raw, bootstrap.pair.capacity)
            .map_err(|_| "S23_EXACT_HISTORY_STATEMENT")?;
    exact_history_statement_matches(
        &statement,
        bootstrap
            .pair
            .identity()
            .map_err(|_| "S23_EXACT_HISTORY_PAIR")?,
        store
            .joint_head()
            .map_err(|_| "S23_EXACT_HISTORY_SOURCE")?
            .selection_hash()
            .map_err(|_| "S23_EXACT_HISTORY_SOURCE")?,
    )?;
    if pending {
        let raw = if let Some(gated) = &c.gated_completion {
            gated_completion::preflight(c)?;
            need(
                gated.pending.as_ref().is_some_and(|p| {
                    p.directory == candidate.directory
                        && p.statement_sha256 == candidate.statement_sha256
                        && p.descriptor_sha256 == candidate.descriptor_sha256
                        && p.archive_sha256 == candidate.archive_sha256
                }),
                "S23_GATED_PENDING_BINDING",
            )?;
            let raw = read_private(
                &gated.selected.directory.join("committed"),
                bootstrap.pair.capacity.max_body(),
            )?;
            need(
                digest(&raw) == id(&gated.selected_committed_sha256)?,
                "S23_GATED_SELECTED_CERTIFICATE",
            )?;
            raw
        } else {
            need(
                c.pending_history_resume_mode()?,
                "S23_PENDING_HISTORY_LAYOUT",
            )?;
            let selected = c
                .selected_history_resume
                .as_ref()
                .ok_or("S23_SELECTED_HISTORY_REQUIRED")?;
            let raw = read_private(
                &selected.directory.join("committed"),
                bootstrap.pair.capacity.max_body(),
            )?;
            need(
                digest(&raw) == id(&selected.committed_sha256)?,
                "S23_PENDING_HISTORY_PARENT",
            )?;
            raw
        };
        // Every DATA route must still describe the exact current writer. A
        // provider-advanced/local-old case is never repaired by this path.
        store
            .check_native_writable()
            .map_err(|_| "S23_PENDING_HISTORY_CURRENT_WRITER")?;
        let original_parent = recovery::committed(&raw, &bootstrap.pair)?;
        let saved_parent = recovery::committed(
            &read_private(
                &candidate.directory.join("parent-committed"),
                bootstrap.pair.capacity.max_body(),
            )?,
            &bootstrap.pair,
        )?;
        need(
            original_parent.statement() == saved_parent.statement()
                && statement.native.parent == original_parent.statement().native.head
                && statement.generation == original_parent.statement().generation
                && statement.session == original_parent.statement().session,
            "S23_PENDING_HISTORY_PARENT",
        )?;
    }
    let descriptor = read_pinned("descriptor", 24576, &candidate.descriptor_sha256)?;
    let archive = read_pinned("archive", 4 * 1024 * 1024, &candidate.archive_sha256)?;
    need(
        digest(&archive) == statement.native.archive_digest
            && archive.len() as u64 == statement.native.archive_length,
        "S23_EXACT_HISTORY_ARCHIVE",
    )?;
    let original = crate::wallet_store::pndr_recovery::Original(bootstrap.pair.original);
    let backend = c.root.join("originals/owner-1/original-recovery-backend");
    let control = read_private(&candidate.directory.join("control"), 65536)?;
    let opened = adapter
        .archive
        .open_owner_record_for_capacity(
            &original,
            &backend,
            &control,
            work,
            bootstrap.pair.capacity,
        )
        .map_err(|_| "S23_EXACT_HISTORY_OWNER_CONTROL")?;
    let intent =
        cec_core::pndr_publication::Intent::parse_for_capacity(&opened, bootstrap.pair.capacity)
            .map_err(|_| "S23_EXACT_HISTORY_OWNER_CONTROL")?;
    let finished = intent
        .finish(statement.intents)
        .map_err(|_| "S23_EXACT_HISTORY_OWNER_CONTROL")?;
    need(
        finished
            .encode()
            .map_err(|_| "S23_EXACT_HISTORY_OWNER_CONTROL")?
            .as_slice()
            == raw.as_slice(),
        "S23_EXACT_HISTORY_OWNER_CONTROL",
    )?;
    let capsule = read_private(&candidate.directory.join("capsule"), 5623)?;
    let stream = read_private(&candidate.directory.join("stream"), 1_500_000)?;
    let parts = stream.chunks(65536).map(<[u8]>::to_vec).collect::<Vec<_>>();
    let quarantine = work.join("quarantine");
    let recover = if selected_phase_reentry(&quarantine, pending)? {
        PinnedArchiveWorker::resume_existing_sender_archive
    } else {
        PinnedArchiveWorker::recover_existing_sender_archive
    };
    let guarded = recover(
        &adapter.archive,
        &original,
        &backend,
        &capsule,
        &parts,
        work,
        &quarantine,
    )
    .map_err(|_| "S23_EXACT_HISTORY_OWNER_ARCHIVE")?;
    guarded
        .retained_history_candidate(
            store,
            &original,
            &descriptor,
            &candidate.directory.join("archive"),
            statement.native,
        )
        .map_err(|_| "S23_EXACT_HISTORY_CANDIDATE")
}

fn verify_retained_history_candidate(c: &Config) -> Check {
    need(
        c.exact_history_resume.is_some() && rescue_retained_complete(c),
        "S23_EXACT_HISTORY_REQUIRED",
    )?;
    let index = c.completion_index.ok_or("S23_COMPLETION_INDEX")?;
    let work = c
        .root
        .join(format!("s23-completion-candidate-audit-{index:02}"));
    phase_work(&work)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let adapter = c.adapter(false)?;
    let payload = retained.evidence.join("original-payload");
    let bootstrap = Bootstrap::parse(&read_private(&payload, 32595)?)?;
    c.check_original(&bootstrap, &adapter.f.genesis, 1)?;
    require_original_files(&adapter, &bootstrap)?;
    let selection = bootstrap.selection(&adapter.f.genesis)?;
    let (mut store, pin, before) =
        admitted_retained_snapshot(c, &adapter, &bootstrap, &selection, &payload)?;
    let target = exact_retained_history_candidate(c, &adapter, &bootstrap, &mut store, &work)?;
    drop(target);
    drop(store);
    let (store, after_pin, after) =
        admitted_retained_snapshot(c, &adapter, &bootstrap, &selection, &payload)?;
    need(
        pin == after_pin && before.as_slice() == after.as_slice(),
        "S23_EXACT_HISTORY_AUDIT_CHANGED",
    )?;
    drop(store);
    write_private_new(
        &work.join("data-only.json"),
        &serde_json::to_vec(&serde_json::json!({
            "schema":"cec-pndr-s23-retained-history-candidate-data-audit-v1", "status":"PASS",
            "candidate_data_authenticated":true, "original_snapshot_unchanged":true,
            "current_authority":"NOT_CHECKED", "genuine_replay":"NOT_RUN",
            "private_effects_equality":"NOT_RUN", "publication":"NOT_RUN"
        }))
        .map_err(|_| "S23_EXACT_HISTORY_AUDIT_ENCODE")?,
    )?;
    println!("S23_EXACT_RETAINED_HISTORY_DATA_ONLY PASS");
    Ok(())
}

fn selected_binding_matches(
    actual_head: [u8; 32],
    actual_private: [u8; 32],
    actual_public: [u8; 32],
    original_parent: [u8; 32],
    binding: &NativeBinding,
) -> Check {
    need(
        binding.command_kind == 2
            && binding.parent == original_parent
            && actual_head == binding.head
            && actual_private == binding.private_manifest
            && actual_public == binding.public_record,
        "S23_SELECTED_HISTORY_BINDING",
    )
}

fn selected_history3_chain(
    pair: &Pair,
    original: &cec_core::pndr_publication::Committed,
    middle: &cec_core::pndr_publication::Committed,
    selected: &cec_core::pndr_publication::Committed,
) -> Check {
    let a = original.statement();
    let b = middle.statement();
    let c = selected.statement();
    need(
        a.kind == PUBLISH
            && a.native.command_kind == 3
            && a.native.parent == [0; 32]
            && b.kind == PUBLISH
            && b.native.command_kind == 2
            && b.native.parent == a.native.head
            && c.kind == PUBLISH
            && c.native.command_kind == 2
            && c.native.parent == b.native.head
            && a.native.head != b.native.head
            && b.native.head != c.native.head
            && a.native.head != c.native.head
            && a.generation == b.generation
            && b.generation == c.generation
            && a.session == b.session
            && b.session == c.session,
        "S23_SELECTED_HISTORY_CHAIN",
    )?;
    // Each certificate is already fully verified. Require their signed cuts to
    // form exactly one contiguous original history, not three unrelated commits.
    for domain in 0..2 {
        let mut cut = pair.identity().map_err(|_| "S23_SELECTED_HISTORY_CHAIN")?;
        let mut revision = 0;
        for certificate in [original, middle, selected] {
            for record in certificate.records() {
                let fields = record.fields();
                if usize::from(fields.domain) == domain {
                    need(
                        fields.revision == revision + 1 && fields.previous == cut,
                        "S23_SELECTED_HISTORY_CHAIN",
                    )?;
                    revision = fields.revision;
                    cut = record.identity();
                }
            }
        }
    }
    Ok(())
}

fn selected_history4_chain(
    pair: &Pair,
    original: &cec_core::pndr_publication::Committed,
    second: &cec_core::pndr_publication::Committed,
    third: &cec_core::pndr_publication::Committed,
    fourth: &cec_core::pndr_publication::Committed,
) -> Check {
    selected_history3_chain(pair, original, second, third)?;
    let a = third.statement();
    let b = fourth.statement();
    need(
        b.kind == PUBLISH
            && b.native.command_kind == 2
            && b.native.parent == a.native.head
            && b.generation == a.generation
            && b.session == a.session
            && [original, second, third]
                .iter()
                .all(|entry| entry.statement().native.head != b.native.head),
        "S23_SELECTED_HISTORY_CHAIN",
    )?;
    for domain in 0..2 {
        let floors = recovery::floors(third)?;
        let mut revision = floors[domain].revision;
        let mut cut = floors[domain].cut;
        for record in fourth.records() {
            let fields = record.fields();
            if usize::from(fields.domain) == domain {
                need(
                    fields.revision == revision + 1 && fields.previous == cut,
                    "S23_SELECTED_HISTORY_CHAIN",
                )?;
                revision = fields.revision;
                cut = record.identity();
            }
        }
    }
    Ok(())
}

fn selected_history_snapshot(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    work: &Path,
) -> Check<(Receiver, BootstrapPin, Zeroizing<Vec<u8>>)> {
    let candidate = c
        .selected_history_resume
        .as_ref()
        .ok_or("S23_SELECTED_HISTORY_REQUIRED")?;
    let ordinal = selected_history_ordinal(&c.root, candidate)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let pin_raw = read_private(&retained.evidence.join("expected-pin.json"), 32768)?;
    let original_projection = read_private(
        &retained.evidence.join("financial-projection.json"),
        2 * 1024 * 1024,
    )?;
    retained_evidence_hashes(retained, &pin_raw, &original_projection)?;
    let pin: BootstrapPin =
        serde_json::from_slice(&pin_raw).map_err(|_| "S23_SELECTED_HISTORY_ORIGINAL_PIN")?;
    need(
        pin.schema == "cec-pndr-s23-retained-bootstrap-v1"
            && pin.pair
                == b.pair
                    .identity()
                    .map_err(|_| "S23_SELECTED_HISTORY_ORIGINAL_PIN")?
            && pin.generation == 1
            && pin.wallet.as_slice() == &b.pair.original[128..]
            && pin.original_payload_sha256
                == digest(&read_private(
                    &retained.evidence.join("original-payload"),
                    32595,
                )?)
            && pin.carrier_sha256 == digest(&read_private(&c.carrier, 65536)?)
            && pin.selection_sha256 == digest(selection.durable_pin())
            && pin.projection_sha256 == digest(&original_projection),
        "S23_SELECTED_HISTORY_ORIGINAL_PIN",
    )?;
    let read_pinned = |leaf: &str, max: usize, expected: &str| -> Check<Zeroizing<Vec<u8>>> {
        let raw = read_private(&candidate.directory.join(leaf), max)?;
        need(digest(&raw) == id(expected)?, "S23_SELECTED_HISTORY_PIN")?;
        Ok(raw)
    };
    let statement_raw = read_pinned(
        "statement",
        b.pair.capacity.max_statement(),
        &candidate.statement_sha256,
    )?;
    let committed_raw = read_pinned(
        "committed",
        b.pair.capacity.max_body(),
        &candidate.committed_sha256,
    )?;
    let certificate = recovery::committed(&committed_raw, &b.pair)?;
    let statement = certificate.statement();
    need(
        statement
            .encode()
            .map_err(|_| "S23_SELECTED_HISTORY_CERTIFICATE")?
            .as_slice()
            == statement_raw.as_slice()
            && statement.kind == PUBLISH
            && statement.generation == pin.generation
            && statement.session == pin.session,
        "S23_SELECTED_HISTORY_CERTIFICATE",
    )?;
    let original_cert_raw = read_private(&retained.certificate, b.pair.capacity.max_body())?;
    need(
        digest(&original_cert_raw) == pin.certificate_sha256,
        "S23_SELECTED_HISTORY_ORIGINAL_CERTIFICATE",
    )?;
    let original_cert = recovery::committed(&original_cert_raw, &b.pair)?;
    let old = original_cert.statement();
    need(
        old.kind == PUBLISH
            && old.native.command_kind == 3
            && old.native.parent == [0; 32]
            && old.generation == pin.generation
            && old.session == pin.session
            && old.native.head == pin.head
            && old.native.private_manifest == pin.private_manifest
            && old.native.public_record == pin.public_record
            && old.native.command == pin.native_command
            && old.native.archive_digest == pin.archive_sha256
            && old.native.archive_length == pin.archive_length,
        "S23_SELECTED_HISTORY_ORIGINAL_CERTIFICATE",
    )?;
    let middle = if ordinal >= 3 {
        let raw = read_private(
            &c.root.join("p/send/native-2/committed"),
            b.pair.capacity.max_body(),
        )?;
        let certificate2 = recovery::committed(&raw, &b.pair)?;
        if ordinal == 3 {
            selected_history3_chain(&b.pair, &original_cert, &certificate2, &certificate)?;
        }
        Some(certificate2)
    } else {
        None
    };
    let third = if ordinal == 4 {
        let raw = read_private(
            &c.root.join("p/send/native-3/committed"),
            b.pair.capacity.max_body(),
        )?;
        let certificate3 = recovery::committed(&raw, &b.pair)?;
        selected_history4_chain(
            &b.pair,
            &original_cert,
            middle.as_ref().ok_or("S23_SELECTED_HISTORY_CHAIN")?,
            &certificate3,
            &certificate,
        )?;
        Some(certificate3)
    } else {
        None
    };
    let immediate_parent = third
        .as_ref()
        .or(middle.as_ref())
        .map_or(pin.head, |entry| entry.statement().native.head);
    let root = adapter.owner(1);
    let wallet = read_private(&root.join("keyring/llwr-wallet-id"), 32)?;
    need(
        wallet.as_slice() == pin.wallet.as_slice(),
        "S23_SELECTED_HISTORY_WALLET",
    )?;
    let mut receiver = reopen_guarded(adapter, root, pin.wallet)?;
    let head = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S23_SELECTED_HISTORY_HEAD")?;
    selected_binding_matches(
        head.selection_hash()
            .map_err(|_| "S23_SELECTED_HISTORY_HEAD")?,
        head.private_manifest_hash()
            .map_err(|_| "S23_SELECTED_HISTORY_HEAD")?,
        head.public_record_hash()
            .map_err(|_| "S23_SELECTED_HISTORY_HEAD")?,
        immediate_parent,
        &statement.native,
    )?;
    if let Some(middle) = &middle {
        let binding = &middle.statement().native;
        let (bytes, private, objects) = head
            .retained_private_backup(binding.head)
            .map_err(|_| "S23_SELECTED_HISTORY_INTERMEDIATE_PARENT")?;
        need(
            digest(&bytes) == binding.head
                && private.source_selection_sha == pin.head
                && private.generation
                    == pin
                        .wallet_generation
                        .checked_add(1)
                        .ok_or("S23_SELECTED_HISTORY_INTERMEDIATE_PARENT")?
                && private.manifest_cipher_sha == binding.private_manifest
                && objects
                    .iter()
                    .any(|(hash, _)| *hash == binding.public_record),
            "S23_SELECTED_HISTORY_INTERMEDIATE_PARENT",
        )?;
    }
    if let Some(third) = &third {
        let binding = &third.statement().native;
        let previous = middle
            .as_ref()
            .ok_or("S23_SELECTED_HISTORY_INTERMEDIATE_PARENT")?;
        let (bytes, private, objects) = head
            .retained_private_backup(binding.head)
            .map_err(|_| "S23_SELECTED_HISTORY_INTERMEDIATE_PARENT")?;
        need(
            digest(&bytes) == binding.head
                && private.source_selection_sha == previous.statement().native.head
                && private.generation
                    == pin
                        .wallet_generation
                        .checked_add(2)
                        .ok_or("S23_SELECTED_HISTORY_INTERMEDIATE_PARENT")?
                && private.manifest_cipher_sha == binding.private_manifest
                && objects
                    .iter()
                    .any(|(hash, _)| *hash == binding.public_record),
            "S23_SELECTED_HISTORY_INTERMEDIATE_PARENT",
        )?;
    }
    need(
        statement.native.head != pin.head
            && statement.native.public_record != pin.public_record
            && receiver.view.height() > pin.replay_height,
        "S23_SELECTED_HISTORY_ADVANCE",
    )?;
    let (parent_bytes, parent_private, _) = head
        .retained_private_backup(pin.head)
        .map_err(|_| "S23_SELECTED_HISTORY_ORIGINAL_PARENT")?;
    need(
        digest(&parent_bytes) == pin.head
            && parent_private.generation == pin.wallet_generation
            && parent_private.manifest_cipher_sha == pin.private_manifest
            && receiver.view.selection_hash() == statement.native.head,
        "S23_SELECTED_HISTORY_ORIGINAL_PARENT",
    )?;
    receiver
        .wallet
        .store
        .private_transport_pin(Some(selection.durable_pin()))
        .map_err(|_| "S23_SELECTED_HISTORY_TRANSPORT_PIN")?;
    let (parent_projection, before_pending) =
        crate::wallet_store::pndr_recovery::retained_parent_projections(
            &mut receiver.wallet.store,
            pin.head,
            pin.wallet_generation,
            pin.archive_sha256,
            pin.archive_length,
            pin.command,
        )
        .map_err(|_| "S23_SELECTED_HISTORY_ORIGINAL_PARENT")?;
    unchanged_retained_projection(&parent_projection, &original_projection)?;
    let after_pending = crate::wallet_store::pndr_recovery::retained_pending_projection(
        &mut receiver.wallet.store,
        pin.command,
    )
    .map_err(|_| "S23_SELECTED_HISTORY_PENDING")?;
    need(
        before_pending.as_slice() == after_pending.as_slice(),
        "S23_SELECTED_HISTORY_PENDING_CHANGED",
    )?;
    let commands = receiver
        .wallet
        .store
        .pndr_send_commands(2)
        .map_err(|_| "S23_SELECTED_HISTORY_COMMANDS")?;
    need(commands == [pin.command], "S23_SELECTED_HISTORY_COMMANDS")?;
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&pin.command)
        .map_err(|_| "S23_SELECTED_HISTORY_OUTBOX")?
        .ok_or("S23_SELECTED_HISTORY_OUTBOX")?;
    need(outbox.tx == pin.tx, "S23_SELECTED_HISTORY_OUTBOX")?;
    // A newer authenticated checkpoint may already observe this payment. Do not
    // require old absent-payment/unspent-history predicates or release locks.
    let descriptor = read_pinned("descriptor", 24576, &candidate.descriptor_sha256)?;
    let archive = read_pinned("archive", 4 * 1024 * 1024, &candidate.archive_sha256)?;
    need(
        digest(&archive) == statement.native.archive_digest
            && archive.len() as u64 == statement.native.archive_length,
        "S23_SELECTED_HISTORY_ARCHIVE",
    )?;
    let original = crate::wallet_store::pndr_recovery::Original(b.pair.original);
    let backend = c.root.join("originals/owner-1/original-recovery-backend");
    let control = read_private(&candidate.directory.join("control"), 65536)?;
    let opened = adapter
        .archive
        .open_owner_record_for_capacity(&original, &backend, &control, work, b.pair.capacity)
        .map_err(|_| "S23_SELECTED_HISTORY_OWNER_CONTROL")?;
    let intent = cec_core::pndr_publication::Intent::parse_for_capacity(&opened, b.pair.capacity)
        .map_err(|_| "S23_SELECTED_HISTORY_OWNER_CONTROL")?;
    need(
        intent
            .finish(statement.intents)
            .map_err(|_| "S23_SELECTED_HISTORY_OWNER_CONTROL")?
            .encode()
            .map_err(|_| "S23_SELECTED_HISTORY_OWNER_CONTROL")?
            .as_slice()
            == statement_raw.as_slice(),
        "S23_SELECTED_HISTORY_OWNER_CONTROL",
    )?;
    let capsule = read_private(&candidate.directory.join("capsule"), 5623)?;
    let stream = read_private(&candidate.directory.join("stream"), 1_500_000)?;
    let parts = stream.chunks(65536).map(<[u8]>::to_vec).collect::<Vec<_>>();
    // A prior pre-projection stop may already have imported this exact DATA.
    // Reauthenticate original ciphertext on either path; an existing quarantine
    // must pass the checked reopen, never a fresh import or a reset.
    let quarantine = work.join("quarantine");
    let recover = if selected_phase_reentry(&quarantine, c.selected4_completion_mode()?)? {
        PinnedArchiveWorker::resume_existing_sender_archive
    } else {
        PinnedArchiveWorker::recover_existing_sender_archive
    };
    let recovered = recover(
        &adapter.archive,
        &original,
        &backend,
        &capsule,
        &parts,
        work,
        &quarantine,
    )
    .map_err(|_| "S23_SELECTED_HISTORY_OWNER_ARCHIVE")?;
    recovered
        .audit_selected_history_candidate(
            &mut receiver.wallet.store,
            &original,
            &descriptor,
            &candidate.directory.join("archive"),
            &statement.native,
        )
        .map_err(|_| "S23_SELECTED_HISTORY_IMAGE")?;
    let projection = crate::wallet_store::pndr_recovery::retained_signed_projection(
        &mut receiver.wallet.store,
        pin.command,
    )
    .map_err(|_| "S23_SELECTED_HISTORY_PROJECTION")?;
    Ok((receiver, pin, projection))
}

fn verify_selected_history_candidate(c: &Config) -> Check {
    verify_selected_history_candidate_mode(c, false)
}
fn verify_selected_history_candidate_r09(c: &Config) -> Check {
    verify_selected_history_candidate_mode(c, true)
}
fn selected_history_audit_path(c: &Config, revision09: bool) -> Check<PathBuf> {
    let index = c.completion_index.ok_or("S23_COMPLETION_INDEX")?;
    if revision09 {
        let candidate = c
            .selected_history_resume
            .as_ref()
            .ok_or("S23_SELECTED_HISTORY_REQUIRED")?;
        selected_history_resume_layout(
            &c.root,
            &c.providers,
            Some(index),
            c.completion_work.is_some() && rescue_retained_complete(c),
            "verify_selected_history_candidate_r09",
            candidate,
        )?;
        need(
            selected_history_ordinal(&c.root, candidate)? == 4
                && c.lab_run == c.root.join("n")
                && c.coordinator == c.root.join("p/c.sock")
                && c.bootstrap_retained.is_some()
                && !c.selected4_completion
                && !c.selected_completion_tail,
            "S23_SELECTED09_DATA_AUDIT_LAYOUT",
        )?;
        completion_layout(&c.root, c.completion_work.as_deref(), Some(index))?;
    }
    Ok(c.root.join(format!(
        "s23-completion-selected-audit-{index:02}{}",
        if revision09 { "-r09" } else { "" }
    )))
}
fn verify_selected_history_candidate_mode(c: &Config, revision09: bool) -> Check {
    let work = selected_history_audit_path(c, revision09)?;
    phase_work(&work)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let adapter = c.adapter(false)?;
    let payload = retained.evidence.join("original-payload");
    let b = Bootstrap::parse(&read_private(&payload, 32595)?)?;
    c.check_original(&b, &adapter.f.genesis, 1)?;
    require_original_files(&adapter, &b)?;
    let selection = b.selection(&adapter.f.genesis)?;
    let (receiver, _, _) = selected_history_snapshot(c, &adapter, &b, &selection, &work)?;
    drop(receiver);
    write_private_new(&work.join("data-only.json"), &serde_json::to_vec(&serde_json::json!({
        "schema":"cec-pndr-s23-selected-history-candidate-data-audit-v1", "status":"PASS", "selected_candidate":selected_history_ordinal(&c.root, c.selected_history_resume.as_ref().ok_or("S23_SELECTED_HISTORY_REQUIRED")?)?,
        "local_selected_binding":true, "installed_wallet_read_only":true, "original_parent_preserved":true,
        "original_pending_bytes_preserved":true, "owner_archive_authenticated":true,
        "complete_private_image_equal":true, "restored_selected_view":true, "publication_certificate_verified":true,
        "current_authority":"NOT_CHECKED", "activation":"NOT_RUN", "publication":"NOT_RUN", "payment_reconciliation":"NOT_RUN"
    })).map_err(|_| "S23_SELECTED_HISTORY_AUDIT_ENCODE")?)?;
    println!("S23_SELECTED_RETAINED_HISTORY_DATA_ONLY PASS");
    Ok(())
}
// Diagnostic transport only. The preceding separately closed DATA audit is
// required; no wallet/keyring, archive worker or Authority is opened here.
fn probe_selected_history_scope(c: &Config) -> Check {
    let _scope = c
        .selected_deadline(1800)?
        .map(protect::coordinator_request_scope);
    let candidate = c
        .selected_history_resume
        .as_ref()
        .ok_or("S23_SELECTED_HISTORY_REQUIRED")?;
    need(
        selected_history_ordinal(&c.root, candidate)? == 4
            && c.coordinator.as_os_str() == c.root.join("j3/c.sock").as_os_str(),
        "S23_SCOPE_PROBE_LAYOUT",
    )?;
    let index = c.completion_index.ok_or("S23_COMPLETION_INDEX")?;
    let audit = read_private(
        &c.root.join(format!(
            "s23-completion-selected-audit-{index:02}/data-only.json"
        )),
        131072,
    )?;
    let data: serde_json::Value =
        serde_json::from_slice(&audit).map_err(|_| "S23_SCOPE_PROBE_DATA_AUDIT")?;
    need(
        data["schema"] == "cec-pndr-s23-selected-history-candidate-data-audit-v1"
            && data["status"] == "PASS"
            && data["selected_candidate"] == 4
            && [
                "local_selected_binding",
                "installed_wallet_read_only",
                "original_parent_preserved",
                "original_pending_bytes_preserved",
                "owner_archive_authenticated",
                "complete_private_image_equal",
                "restored_selected_view",
                "publication_certificate_verified",
            ]
            .iter()
            .all(|key| data[*key] == true)
            && data["current_authority"] == "NOT_CHECKED"
            && data["activation"] == "NOT_RUN"
            && data["publication"] == "NOT_RUN"
            && data["payment_reconciliation"] == "NOT_RUN",
        "S23_SCOPE_PROBE_DATA_AUDIT",
    )?;
    let work = c.root.join("s23-completion-scope-probe-01");
    phase_work(&work)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let payload = read_private(&retained.evidence.join("original-payload"), 32595)?;
    let b = Bootstrap::parse(&payload)?;
    let pin_raw = read_private(&retained.evidence.join("expected-pin.json"), 32768)?;
    let projection = read_private(
        &retained.evidence.join("financial-projection.json"),
        2 * 1024 * 1024,
    )?;
    retained_evidence_hashes(retained, &pin_raw, &projection)?;
    let pin: BootstrapPin =
        serde_json::from_slice(&pin_raw).map_err(|_| "S23_SCOPE_PROBE_ORIGINAL_PIN")?;
    let raw = read_private(&retained.certificate, b.pair.capacity.max_body())?;
    need(
        pin.original_payload_sha256 == digest(&payload)
            && pin.certificate_sha256 == digest(&raw)
            && pin.pair
                == b.pair
                    .identity()
                    .map_err(|_| "S23_SCOPE_PROBE_ORIGINAL_PIN")?,
        "S23_SCOPE_PROBE_ORIGINAL_PIN",
    )?;
    let original = recovery::committed(&raw, &b.pair)?;
    let second = recovery::committed(
        &read_private(
            &c.root.join("p/send/native-2/committed"),
            b.pair.capacity.max_body(),
        )?,
        &b.pair,
    )?;
    let third = recovery::committed(
        &read_private(
            &c.root.join("p/send/native-3/committed"),
            b.pair.capacity.max_body(),
        )?,
        &b.pair,
    )?;
    let raw = read_private(
        &candidate.directory.join("committed"),
        b.pair.capacity.max_body(),
    )?;
    need(
        digest(&raw) == id(&candidate.committed_sha256)?,
        "S23_SCOPE_PROBE_SELECTED_PIN",
    )?;
    let selected = recovery::committed(&raw, &b.pair)?;
    let statement = selected
        .statement()
        .encode()
        .map_err(|_| "S23_SCOPE_PROBE_SELECTED_PIN")?;
    need(
        digest(&statement) == id(&candidate.statement_sha256)?,
        "S23_SCOPE_PROBE_SELECTED_PIN",
    )?;
    selected_history4_chain(&b.pair, &original, &second, &third, &selected)?;
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    let identity = |entry: &cec_core::pndr_publication::Committed| {
        entry
            .statement()
            .identity()
            .map_err(|_| "S23_SCOPE_PROBE_CURRENT")
    };
    need(
        identity(&discovered.current)? == identity(&selected)?
            && discovered.history.len() == 4
            && [&original, &second, &third, &selected]
                .iter()
                .all(|expected| {
                    discovered
                        .history
                        .iter()
                        .any(|entry| identity(entry).ok() == identity(expected).ok())
                }),
        "S23_SCOPE_PROBE_CURRENT",
    )?;
    let challenges = [[1u8; 32], [2; 32], [3; 32], [4; 32]].concat();
    write_private_new(&work.join("request"), &challenges)?;
    let response =
        protect::coordinator_request_for_capacity(&c.coordinator, 21, &challenges, b.pair.capacity);
    if let Ok(raw) = &response {
        write_private_new(&work.join("response"), raw)?;
    }
    write_private_new(&work.join("transport.json"), &serde_json::to_vec(&serde_json::json!({
        "schema":"cec-pndr-s23-selected4-scope-transport-v1", "status":if response.is_ok(){"PASS"}else{"FAIL"},
        "selected_candidate":4,"history_discovery_authenticated":true,"op21_response_received":response.is_ok(),
        "protection_authority":"NOT_RUN","wallet_activation":"NOT_RUN","payment_submission":"NOT_RUN"
    })).map_err(|_| "S23_SCOPE_PROBE_ENCODE")?)?;
    response.map_err(|_| "S23_SCOPE_PROBE_REQUEST")?;
    println!("S23_SELECTED4_SCOPE_TRANSPORT_PASS");
    Ok(())
}

fn refresh_complete_twice<T>(mut refresh: impl FnMut() -> Check<T>) -> Check {
    let _first = refresh().map_err(|_| "S23_COMPLETE_PROBE_FIRST_REFRESH")?;
    let _second = refresh().map_err(|_| "S23_COMPLETE_PROBE_SECOND_REFRESH")?;
    Ok(())
}
fn probe_bootstrap_retained_complete(c: &Config) -> Check {
    need(rescue_retained_complete(c), "S23_COMPLETE_PROBE_LAYOUT")?;
    let work = complete_probe_work(&c.root, &c.coordinator)?;
    let _deadline = c
        .selected_deadline(3300)?
        .map(protect::coordinator_request_scope);
    phase_work(&work)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let adapter = c.adapter(false)?;
    let payload = retained.evidence.join("original-payload");
    let bootstrap = Bootstrap::parse(&read_private(&payload, 32595)?)?;
    c.check_original(&bootstrap, &adapter.f.genesis, 1)?;
    require_original_files(&adapter, &bootstrap)?;
    let selection = bootstrap.selection(&adapter.f.genesis)?;
    let (mut store, pin, before) =
        admitted_retained_snapshot(c, &adapter, &bootstrap, &selection, &payload)?;
    let binding = complete_retained_diagnostics(c, &adapter, &mut store, &pin, &before, true)?;
    let discovered = recovery::discover(&c.coordinator, &bootstrap.pair)?;
    let certificate = recovery::committed(
        &read_private(&retained.certificate, 128 * 1024)?,
        &bootstrap.pair,
    )?;
    need(
        discovered
            .current
            .statement()
            .identity()
            .map_err(|_| "S23_COMPLETE_PROBE_CURRENT")?
            == certificate
                .statement()
                .identity()
                .map_err(|_| "S23_COMPLETE_PROBE_CURRENT")?,
        "S23_COMPLETE_PROBE_CURRENT_CHANGED",
    )?;
    let ordered = recovery::selected_archive_objects(
        &discovered.current,
        &discovered.history,
        &discovered.providers,
    )?;
    let root = adapter.owner(1);
    let view = VerifiedIncremental::restore(
        &adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_RETAINED_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "S23_RETAINED_VIEW")?;
    let receiver = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root,
    };
    let mut prepared = adapter.existing_complete_sender_protection(
        SignedSender {
            receiver,
            command: pin.command,
        },
        &ordered,
        &c.root.join("s23-flow-17"),
        &c.coordinator,
        &work,
    )?;
    // Each refresh executes the real decode/challenge/catalog/floor checks and
    // CheckedProtection::verify. A second failure can never inherit the first.
    refresh_complete_twice(|| {
        prepared
            .source
            .refresh()
            .map_err(|_| "S23_COMPLETE_PROBE_REFRESH")
    })?;
    let after = recovery::financial_projection(&mut prepared.receiver, pin.command)?;
    unchanged_retained_projection(&after, &before)?;
    adapter.require_rescue_existing_diagnostic(
        &mut prepared.receiver.wallet.store,
        pin.command,
        id(&binding.canonical_sha256)?,
    )?;
    write_private_new(&work.join("financial-projection-before.json"), &before)?;
    write_private_new(&work.join("financial-projection-after.json"), &after)?;
    drop(prepared);
    // Reopen under the same guarded read-only snapshot contract after all
    // archive worker and challenged-evidence activity has finished.
    let (mut store, after_pin, after_projection) =
        admitted_retained_snapshot(c, &adapter, &bootstrap, &selection, &payload)?;
    need(after_pin == pin, "S23_COMPLETE_PROBE_PIN_CHANGED")?;
    unchanged_retained_projection(&after_projection, &before)?;
    complete_retained_diagnostics(c, &adapter, &mut store, &pin, &after_projection, true)?;
    write_private_new(
        &work.join("result.json"),
        &serde_json::to_vec(&serde_json::json!({
            "schema":"cec-pndr-s23-rescue-complete-protection-probe-v1", "status":"PASS",
            "checked_protection_refreshes":2, "namespaces_per_refresh":4,
            "wallet_financial_state_unchanged":true, "existing_corpus_unchanged":true,
            "diagnostic_capture":"REUSED_EXACT_DIAGNOSTIC_FROM_CONTINUATION_01",
            "upload_operations":0, "native_authority_activations":0, "financial_releases":0,
            "pin_sha256":retained.expected_pin_sha256,
            "projection_sha256":retained.financial_projection_sha256,
            "upload_manifest_sha256":retained.upload_manifest_sha256,
            "canonical_corpus_sha256":binding.canonical_sha256
        }))
        .map_err(|_| "S23_COMPLETE_PROBE_ENCODE")?,
    )?;
    marker(&work, "complete")?;
    println!(
        "S23_RESCUE_COMPLETE_PROTECTION_PROBE PASS checked_refreshes=2 namespaces_per_refresh=4 wallet_unchanged=true existing_corpus_unchanged=true upload_operations=0 native_authority_activations=0 financial_releases=0"
    );
    Ok(())
}
fn inspect_outage_pending(c: &Config) -> Check {
    let evidence = c
        .outage_inspection_evidence
        .as_ref()
        .ok_or("S23_OUTAGE_INSPECTION_EVIDENCE")?;
    phase_work(evidence)?;
    let adapter = c.adapter(false)?;
    let b = c.open_original(evidence, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    let payload = evidence.join("original-payload");
    // Guarded local DATA reads deliberately have no current provider authority.
    // The complete signed operation, old pin and every projection byte are
    // independently rechecked; no comparison field is omitted or normalized.
    let (mut store, pin, before) =
        admitted_retained_snapshot(c, &adapter, &b, &selection, &payload)?;
    let corpus = adapter.audit_retained_sender_corpus(&mut store, pin.command)?;
    write_private_new(&evidence.join("financial-projection-before.json"), &before)?;
    drop(store);
    let (mut store, after_pin, after) =
        admitted_retained_snapshot(c, &adapter, &b, &selection, &payload)?;
    need(
        pin == after_pin && before.as_slice() == after.as_slice(),
        "S23_OUTAGE_INSPECTION_CHANGED",
    )?;
    need(
        adapter.audit_retained_sender_corpus(&mut store, pin.command)? == corpus,
        "S23_OUTAGE_CORPUS_CHANGED",
    )?;
    write_private_new(&evidence.join("financial-projection-after.json"), &after)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let report = serde_json::json!({
        "schema":"cec-pndr-s23-outage-pending-inspection-v1", "status":"PASS",
        "wallet_unchanged":true, "exact_original_pending":true,
        "sender_corpus_existing":true, "sender_corpus_canonical_equal":true, "sender_corpus_unchanged":true,
        "bootstrap_pin_sha256":retained.expected_pin_sha256,
        "financial_projection_sha256":retained.financial_projection_sha256,
        "sender_corpus_sha256":hex::encode(corpus),
        "current_authority":"NOT_CHECKED", "activation":"NOT_RUN", "possible_exposure":"RETAINED_UNKNOWN"
    });
    write_private_new(
        &evidence.join("outage-pending.json"),
        &serde_json::to_vec(&report).map_err(|_| "S23_OUTAGE_INSPECTION_ENCODE")?,
    )?;
    drop(store);
    println!(
        "S23_OUTAGE_PENDING_INSPECTION PASS wallet_unchanged=true exact_original_pending=true sender_corpus_existing=true sender_corpus_canonical_equal=true sender_corpus_unchanged=true current_authority=NOT_CHECKED activation=NOT_RUN possible_exposure=RETAINED_UNKNOWN"
    );
    Ok(())
}
/// Close every enrolled writer/read lease before acquiring the guarded local
/// reader. In particular, never query an enrolled projection during an outage.
fn guarded_outage_compare<H, G>(
    enrolled: H,
    reopen: impl FnOnce() -> Check<G>,
    compare: impl FnOnce(&mut G) -> Check,
) -> Check<G> {
    drop(enrolled);
    let mut guarded = reopen()?;
    compare(&mut guarded)?;
    Ok(guarded)
}
/// Offline lookup DATA from exactly the retained signed closure, deliberately
/// stored in digest order like discovery. Only selected_archive_objects chooses
/// stream order; no sorting of ciphertext can determine that order.
fn retained_archive_lookup(
    statement: &cec_core::pndr_publication::Statement,
    capsule: Vec<u8>,
    stream: &[u8],
    control: Vec<u8>,
) -> Check<[recovery::Objects; 2]> {
    need(!stream.is_empty(), "S23_ARCHIVE_STREAM_EMPTY")?;
    let mut blobs = vec![capsule];
    blobs.extend(stream.chunks(65536).map(<[u8]>::to_vec));
    blobs.push(control);
    let mut providers: [recovery::Objects; 2] = [vec![], vec![]];
    for domain in 0..2 {
        let closure = &statement.closure[domain];
        need(
            closure.members.len() == blobs.len()
                && closure.members.first() == Some(&closure.root)
                && closure.members.last() == Some(&statement.intents[domain]),
            "S23_ARCHIVE_CLOSURE_SHAPE",
        )?;
        for (association, bytes) in closure.members.iter().zip(&blobs) {
            need(
                u32::from_be_bytes(
                    association[32..36]
                        .try_into()
                        .map_err(|_| "S23_ARCHIVE_ASSOCIATION")?,
                ) as usize
                    == bytes.len()
                    && association[36..68] == digest(bytes),
                "S23_ARCHIVE_ASSOCIATION",
            )?;
            providers[domain].push((*association, bytes.clone()));
        }
        providers[domain].sort_by_key(|(_, bytes)| digest(bytes));
    }
    Ok(providers)
}
fn inspect_archive(c: &Config) -> Check {
    let evidence = c
        .archive_audit_evidence
        .as_ref()
        .ok_or("S23_ARCHIVE_AUDIT_EVIDENCE")?;
    phase_work(evidence)?;
    let adapter = c.adapter(false)?;
    let b = c.open_original(evidence, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    let payload = evidence.join("original-payload");
    let (mut store, pin, before) =
        admitted_retained_snapshot(c, &adapter, &b, &selection, &payload)?;
    let corpus = if evidence == &c.root.join("control/bootstrap-archive-audit-11") {
        Some(adapter.audit_retained_sender_corpus(&mut store, pin.command)?)
    } else {
        None
    };
    write_private_new(&evidence.join("financial-projection-before.json"), &before)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let certificate =
        recovery::committed(&read_private(&retained.certificate, 128 * 1024)?, &b.pair)?;
    let native = retained
        .certificate
        .parent()
        .ok_or("S23_ARCHIVE_INPUT_LAYOUT")?;
    let capsule = read_private(&native.join("capsule"), 5623)?;
    let stream = read_private(&native.join("stream"), 1_500_000)?;
    let control = read_private(&native.join("control"), 65536)?;
    let providers = retained_archive_lookup(
        certificate.statement(),
        capsule.to_vec(),
        &stream,
        control.to_vec(),
    )?;
    let ordered = recovery::selected_archive_objects(&certificate, &[], &providers)?;
    need(
        ordered[1..].concat().as_slice() == stream.as_slice(),
        "S23_ARCHIVE_EXACT_ORDER",
    )?;
    let _checked = adapter
        .archive
        .audit_existing_sender_archive(
            &mut store,
            &adapter.original(1)?,
            &adapter.backend(1),
            pin.command,
            &ordered[0],
            &ordered[1..],
            evidence,
        )
        .map_err(|error| {
            eprintln!("S23_ARCHIVE_AUDIT_ERROR {error}");
            "S23_RETAINED_ARCHIVE_AUDIT"
        })?;
    drop(store);
    let (mut store, after_pin, after) =
        admitted_retained_snapshot(c, &adapter, &b, &selection, &payload)?;
    need(
        pin == after_pin && before.as_slice() == after.as_slice(),
        "S23_ARCHIVE_WALLET_CHANGED",
    )?;
    if let Some(expected) = corpus {
        need(
            adapter.audit_retained_sender_corpus(&mut store, pin.command)? == expected,
            "S23_ARCHIVE_CORPUS_CHANGED",
        )?;
    }
    write_private_new(&evidence.join("financial-projection-after.json"), &after)?;
    let mut report = serde_json::json!({
        "schema":"cec-pndr-s23-retained-archive-audit-v1", "status":"PASS",
        "ordered_archive":true, "wallet_unchanged":true,
        "bootstrap_pin_sha256":retained.expected_pin_sha256,
        "financial_projection_sha256":retained.financial_projection_sha256,
        "archive_objects":ordered.len(), "stream_chunks":ordered.len()-1, "stream_bytes":stream.len(),
        "current_authority":"NOT_CHECKED", "activation":"NOT_RUN"
    });
    if let Some(hash) = corpus {
        report["sender_corpus_existing"] = true.into();
        report["sender_corpus_canonical_equal"] = true.into();
        report["sender_corpus_unchanged"] = true.into();
        report["sender_corpus_sha256"] = hex::encode(hash).into();
    }
    write_private_new(
        &evidence.join("archive-audit.json"),
        &serde_json::to_vec(&report).map_err(|_| "S23_ARCHIVE_AUDIT_ENCODE")?,
    )?;
    drop(store);
    if corpus.is_some() {
        println!(
            "S23_RETAINED_SENDER_CORPUS_INSPECTION PASS existing=true canonical_equal=true unchanged=true"
        );
    }
    println!(
        "S23_RETAINED_ARCHIVE_INSPECTION PASS ordered_archive=true wallet_unchanged=true current_authority=NOT_CHECKED activation=NOT_RUN"
    );
    Ok(())
}
struct OpenedRetainedSender {
    signed: SignedSender,
    native: Arc<cec_abci::pndr_publication::Authority>,
    ordered_archive: Vec<Vec<u8>>,
    projection: Zeroizing<Vec<u8>>,
    pending_history_installed: bool,
}
fn open_retained_sender(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    work: &Path,
) -> Check<OpenedRetainedSender> {
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let (store, pin, projection) =
        admitted_retained_snapshot(c, adapter, b, selection, &work.join("original-payload"))?;
    let root = adapter.owner(1);
    let view = VerifiedIncremental::restore(
        &adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_RETAINED_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "S23_RETAINED_VIEW")?;
    let mut receiver = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root,
    };
    if rescue_retained_complete(c) {
        let binding = complete_retained_diagnostics(
            c,
            adapter,
            &mut receiver.wallet.store,
            &pin,
            &projection,
            true,
        )?;
        unchanged_retained_projection(
            &recovery::financial_projection(&mut receiver, pin.command)?,
            &projection,
        )?;
        write_private_new(
            &work.join("corpus-provenance.json"),
            &serde_json::to_vec(&complete_corpus_provenance(&binding, true))
                .map_err(|_| "S23_COMPLETE_PROVENANCE_ENCODE")?,
        )?;
        println!(
            "S23_RESCUE_CORPUS_DIAGNOSTIC_REUSED PASS original_comparison=false diagnostic_capture=REUSED_EXACT_DIAGNOSTIC_FROM_CONTINUATION_01"
        );
    } else if rescue_retained(c) {
        let binding =
            admitted_rescue_diagnostics(c, adapter, &mut receiver.wallet.store, &pin, &projection)?;
        unchanged_retained_projection(
            &recovery::financial_projection(&mut receiver, pin.command)?,
            &projection,
        )?;
        adapter.capture_rescue_continuation_corpus(
            &mut receiver.wallet.store,
            pin.command,
            id(&binding.canonical_sha256)?,
        )?;
        unchanged_retained_projection(
            &recovery::financial_projection(&mut receiver, pin.command)?,
            &projection,
        )?;
        write_private_new(
            &work.join("corpus-provenance.json"),
            &serde_json::to_vec(&serde_json::json!({
                "schema":"cec-pndr-s23-rescue-corpus-provenance-v1",
                "original_capture":"ABSENT_AT_OWNER_PATH",
                "legacy_parent_capture":"CONTROLLER_FIXED_LEAF_ABSENCE_CHECK_REQUIRED",
                "original_corpus_comparison":false,
                "diagnostic_capture":"NEW_FROM_RETAINED_SIGNED_STATE",
                "canonical_sha256":binding.canonical_sha256,
                "wallet_financial_state_unchanged":true
            }))
            .map_err(|_| "S23_RESCUE_CORPUS_ENCODE")?,
        )?;
        println!(
            "S23_RESCUE_CORPUS_DIAGNOSTIC PASS original_capture=ABSENT_AT_OWNER_PATH original_comparison=false diagnostic_capture=NEW_FROM_RETAINED_SIGNED_STATE legacy_host_absence=CONTROLLER_CHECK_REQUIRED"
        );
    }
    // First remote observation, after the frozen admission and new diagnostic.
    // Offline inspection never constructs or activates an Authority.
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    let certificate =
        recovery::committed(&read_private(&retained.certificate, 128 * 1024)?, &b.pair)?;
    need(
        discovered
            .current
            .statement()
            .identity()
            .map_err(|_| "S23_RETAINED_CURRENT")?
            == certificate
                .statement()
                .identity()
                .map_err(|_| "S23_RETAINED_CURRENT")?,
        "S23_RETAINED_CURRENT_CHANGED",
    )?;
    let ordered_archive = recovery::selected_archive_objects(
        &discovered.current,
        &discovered.history,
        &discovered.providers,
    )?;
    let verifier_root = work.join("retained-bootstrap-verifier");
    new_dir(&verifier_root)?;
    let (path, hash) = c.role("archive_verifier")?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(path, hash, &verifier_root, 60)
            .map_err(|_| "S23_RETAINED_VERIFIER")?,
    );
    let native = Arc::new(
        cec_abci::pndr_publication::Authority::connect(
            b.pair.clone(),
            pin.generation,
            pin.session,
            recovery::floors(&discovered.current)?,
            Arc::new(
                cec_abci::pndr_transport::UnixTransport::new_for_capacity(
                    &c.coordinator,
                    b.pair.capacity,
                )
                .map_err(|_| "S23_RETAINED_TRANSPORT")?,
            ),
            verifier,
        )
        .map_err(|_| "S23_RETAINED_AUTHORITY")?,
    );
    // Prospective observation only; unavailable diagnostics never change the
    // original activation result or grant authority after a refused guard.
    let diagnostic = native.diagnostic_position().ok();
    receiver
        .wallet
        .store
        .activate_private_reopen(native.clone(), &receiver.view)
        .map_err(|error| {
            let observed = match diagnostic {
                None => SubmitNativeDiagnostic::Unavailable,
                Some(position) => match native.diagnostic_failure_since(position) {
                    Ok(None) => SubmitNativeDiagnostic::None,
                    Ok(Some(failure)) => {
                        SubmitNativeDiagnostic::ExactOne(failure.stage(), failure.error())
                    }
                    Err(_) => SubmitNativeDiagnostic::UnavailableOrAmbiguous,
                },
            };
            eprintln!("{}", private_activation_diagnostic(&error, observed));
            "S23_RETAINED_ACTIVATION"
        })?;
    need(
        recovery::financial_projection(&mut receiver, pin.command)?.as_slice()
            == projection.as_slice(),
        "S23_RETAINED_ACTIVATION_CHANGED",
    )?;
    let signed = SignedSender {
        receiver,
        command: pin.command,
    };
    Ok(OpenedRetainedSender {
        signed,
        native,
        ordered_archive,
        projection,
        pending_history_installed: false,
    })
}

fn activate_selected_sender(
    receiver: &mut Receiver,
    native: &Arc<cec_abci::pndr_publication::Authority>,
    failure: &'static str,
) -> Check {
    let diagnostic = native.diagnostic_position().ok();
    receiver
        .wallet
        .store
        .activate_private_reopen(native.clone(), &receiver.view)
        .map_err(|error| {
            let observed = match diagnostic {
                None => SubmitNativeDiagnostic::Unavailable,
                Some(position) => match native.diagnostic_failure_since(position) {
                    Ok(None) => SubmitNativeDiagnostic::None,
                    Ok(Some(failure)) => {
                        SubmitNativeDiagnostic::ExactOne(failure.stage(), failure.error())
                    }
                    Err(_) => SubmitNativeDiagnostic::UnavailableOrAmbiguous,
                },
            };
            eprintln!("{}", private_activation_diagnostic(&error, observed));
            failure
        })
}

fn open_selected_retained_sender(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    work: &Path,
) -> Check<OpenedRetainedSender> {
    let audit = work.join("selected-history-admission");
    selected_phase_work(&audit, c.selected4_completion_mode()?)?;
    let (mut receiver, pin, projection) =
        selected_history_snapshot(c, adapter, b, selection, &audit)?;
    let candidate = c
        .selected_history_resume
        .as_ref()
        .ok_or("S23_SELECTED_HISTORY_REQUIRED")?;
    let bytes = read_private(
        &candidate.directory.join("committed"),
        b.pair.capacity.max_body(),
    )?;
    need(
        digest(&bytes) == id(&candidate.committed_sha256)?,
        "S23_SELECTED_HISTORY_CERTIFICATE",
    )?;
    let certificate = recovery::committed(&bytes, &b.pair)?;
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let original = recovery::committed(
        &read_private(&retained.certificate, b.pair.capacity.max_body())?,
        &b.pair,
    )?;
    let id = |certificate: &cec_core::pndr_publication::Committed| {
        certificate
            .statement()
            .identity()
            .map_err(|_| "S23_SELECTED_HISTORY_CERTIFICATE")
    };
    let old_id = id(&original)?;
    let selected_id = id(&certificate)?;
    let ordinal = selected_history_ordinal(&c.root, candidate)?;
    need(
        ordinal == 2 || ordinal == 3 || (ordinal == 4 && c.selected4_completion_mode()?),
        "S23_SELECTED_HISTORY_LIVE4_NOT_AUTHORIZED",
    )?;
    let middle_ids = if ordinal >= 3 {
        let middle = recovery::committed(
            &read_private(
                &c.root.join("p/send/native-2/committed"),
                b.pair.capacity.max_body(),
            )?,
            &b.pair,
        )?;
        if ordinal == 4 {
            let third = recovery::committed(
                &read_private(
                    &c.root.join("p/send/native-3/committed"),
                    b.pair.capacity.max_body(),
                )?,
                &b.pair,
            )?;
            selected_history4_chain(&b.pair, &original, &middle, &third, &certificate)?;
            vec![id(&middle)?, id(&third)?]
        } else {
            selected_history3_chain(&b.pair, &original, &middle, &certificate)?;
            vec![id(&middle)?]
        }
    } else {
        vec![]
    };
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    need(
        id(&discovered.current)? == selected_id
            && discovered.history.len() == ordinal as usize
            && middle_ids.iter().all(|middle| {
                discovered
                    .history
                    .iter()
                    .any(|entry| id(entry).ok() == Some(*middle))
            })
            && discovered
                .history
                .iter()
                .any(|entry| id(entry).ok() == Some(old_id))
            && discovered
                .history
                .iter()
                .any(|entry| id(entry).ok() == Some(selected_id)),
        "S23_SELECTED_HISTORY_CURRENT",
    )?;
    let verifier_root = work.join("selected-history-verifier");
    selected_phase_work(&verifier_root, c.selected4_completion_mode()?)?;
    let (path, hash) = c.role("archive_verifier")?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(path, hash, &verifier_root, 60)
            .map_err(|_| "S23_SELECTED_HISTORY_VERIFIER")?,
    );
    let native = Arc::new(
        cec_abci::pndr_publication::Authority::connect(
            b.pair.clone(),
            pin.generation,
            pin.session,
            recovery::floors(&discovered.current)?,
            Arc::new(
                cec_abci::pndr_transport::UnixTransport::new_for_capacity(
                    &c.coordinator,
                    b.pair.capacity,
                )
                .map_err(|_| "S23_SELECTED_HISTORY_TRANSPORT")?,
            ),
            verifier,
        )
        .map_err(|_| "S23_SELECTED_HISTORY_AUTHORITY")?,
    );
    let projection_selection = receiver.view.selection_hash();
    let projection_generation = receiver.wallet.store.generation();
    activate_selected_sender(
        &mut receiver,
        &native,
        "S23_SELECTED_HISTORY_REOPEN_AUTHORITY",
    )?;
    let diagnostic = native.diagnostic_position().ok();
    let after = crate::wallet_store::pndr_recovery::selected_signed_projection_diagnosed(
        &mut receiver.wallet.store,
        projection_selection,
        projection_generation,
        pin.command,
    )
    .map_err(|(access, error)| {
        let observed = match diagnostic {
            None => SubmitNativeDiagnostic::Unavailable,
            Some(position) => match native.diagnostic_failure_since(position) {
                Ok(None) => SubmitNativeDiagnostic::None,
                Ok(Some(failure)) => {
                    SubmitNativeDiagnostic::ExactOne(failure.stage(), failure.error())
                }
                Err(_) => SubmitNativeDiagnostic::UnavailableOrAmbiguous,
            },
        };
        eprintln!(
            "S23_PRIVATE_PROJECTION_DIAGNOSTIC access={access} {}",
            private_native_diagnostic_fields(&error, observed)
        );
        "S23_SELECTED_HISTORY_ACTIVATION_PROJECTION"
    })?;
    need(
        after.as_slice() == projection.as_slice(),
        "S23_SELECTED_HISTORY_ACTIVATION_CHANGED",
    )?;
    let ordered_archive = recovery::selected_archive_objects(
        &discovered.current,
        &discovered.history,
        &discovered.providers,
    )?;
    if ordinal == 2 {
        println!(
            "S23_SELECTED_RETAINED_HISTORY_RESUMED PASS exact_selected_candidate=true native_publication_repeated=false current_history=NOT_YET_RECONCILED"
        );
    } else if ordinal == 3 {
        println!(
            "S23_SELECTED_RETAINED_HISTORY_RESUMED PASS exact_selected_candidate=true native_publication_repeated=false current_history=NOT_YET_RECONCILED selected_candidate=3"
        );
    } else {
        println!(
            "S23_SELECTED_RETAINED_HISTORY_RESUMED PASS exact_selected_candidate=true native_publication_repeated=false current_history=NOT_YET_RECONCILED selected_candidate=4"
        );
    }
    Ok(OpenedRetainedSender {
        signed: SignedSender {
            receiver,
            command: pin.command,
        },
        native,
        ordered_archive,
        projection,
        pending_history_installed: false,
    })
}
fn resume_bootstrap_sender(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    work: &Path,
) -> Check<PreparedSender> {
    let OpenedRetainedSender {
        signed,
        native,
        ordered_archive,
        projection,
        ..
    } = open_retained_sender(c, adapter, b, selection, work)?;
    let command = signed.command;
    let mut prepared = if rescue_retained_complete(c) {
        let mut existing = adapter.existing_complete_sender_protection(
            signed,
            &ordered_archive,
            work,
            &c.coordinator,
            work,
        )?;
        existing
            .source
            .refresh()
            .map_err(|_| "S18_COMPLETE_PROTECTION")?;
        PreparedSender {
            receiver: existing.receiver,
            command: existing.command,
            native,
            archive: existing.archive,
            source: existing.source,
        }
    } else if retained_upload_only(&c.root, work) {
        adapter.protect_retained_signed_sender_upload_only(0, signed, native, &ordered_archive)?
    } else {
        adapter.protect_retained_signed_sender(0, signed, native, &ordered_archive)?
    };
    need(
        recovery::financial_projection(&mut prepared.receiver, command)?.as_slice()
            == projection.as_slice(),
        "S23_RETAINED_PROTECTION_CHANGED",
    )?;
    println!(
        "S23_RETAINED_BOOTSTRAP_RESUME PASS exact_candidate=true proof_regenerated=false bootstrap_repeated=false"
    );
    Ok(prepared)
}
/// Existing leaves are evidence, not completed admission. Callers repeat every
/// original pin, selected head, ciphertext/archive and currentness check. Only
/// selected4's exact completion mode can reuse nonempty phase directories.
fn selected_phase_reentry(path: &Path, allowed: bool) -> Check<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            need(allowed, "S23_SELECTED_PHASE_REENTRY")?;
            private_dir(path)?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("S23_REENTRY_METADATA"),
    }
}
fn selected_phase_work(path: &Path, allowed: bool) -> Check {
    if selected_phase_reentry(path, allowed)? {
        Ok(())
    } else {
        new_dir(path)
    }
}
fn phase_work(path: &Path) -> Check {
    if path.try_exists().map_err(|_| "S23_WORK_METADATA")? {
        private_dir(path)?;
        need(
            fs::read_dir(path)
                .map_err(|_| "S23_WORK_DIRECTORY")?
                .next()
                .is_none(),
            "S23_WORK_EMPTY",
        )
    } else {
        new_dir(path)
    }
}
#[derive(Clone, Copy)]
enum SubmitNativeDiagnostic {
    None,
    Unavailable,
    UnavailableOrAmbiguous,
    ExactOne(FailureStage, PublicationError),
}
fn submit_wallet_error_class(error: &WalletError) -> &'static str {
    match error {
        WalletError::Address => "ADDRESS",
        WalletError::Network => "NETWORK",
        WalletError::Artifact => "ARTIFACT",
        WalletError::NotSynchronized => "NOT_SYNCHRONIZED",
        WalletError::History => "HISTORY",
        WalletError::Receipt => "RECEIPT",
        WalletError::Request => "REQUEST",
        WalletError::Crypto => "CRYPTO",
        WalletError::Note => "NOTE",
        WalletError::Insufficient => "INSUFFICIENT",
        WalletError::Consolidation => "CONSOLIDATION",
        WalletError::Arithmetic => "ARITHMETIC",
        WalletError::Limit => "LIMIT",
        WalletError::Io => "IO",
        WalletError::Permissions => "PERMISSIONS",
        WalletError::Busy => "BUSY",
        WalletError::Encryption => "ENCRYPTION",
        WalletError::JournalRollback => "JOURNAL_ROLLBACK",
        WalletError::PersistenceUncertain => "PERSISTENCE_UNCERTAIN",
        WalletError::Entropy => "ENTROPY",
        WalletError::UnknownOperation => "UNKNOWN_OPERATION",
        WalletError::RecoveryGuarded => "RECOVERY_GUARDED",
        WalletError::TerminalOperation => "TERMINAL_OPERATION",
    }
}
fn submit_native_stage_class(stage: FailureStage) -> &'static str {
    match stage {
        FailureStage::Current => "CURRENT",
        FailureStage::Publish => "PUBLISH",
        FailureStage::BeforeMaterialize => "BEFORE_MATERIALIZE",
        FailureStage::AfterMaterialize => "AFTER_MATERIALIZE",
        FailureStage::Activate => "ACTIVATE",
        FailureStage::Open => "OPEN",
    }
}
fn submit_native_error_class(error: PublicationError) -> &'static str {
    match error {
        PublicationError::Unavailable => "UNAVAILABLE",
        PublicationError::Guarded => "GUARDED",
        PublicationError::Stale => "STALE",
        PublicationError::Fork => "FORK",
        PublicationError::Protocol => "PROTOCOL",
        PublicationError::Permissions => "PERMISSIONS",
        PublicationError::Io => "IO",
        PublicationError::UnknownDecision => "UNKNOWN_DECISION",
        PublicationError::Historical => "HISTORICAL",
    }
}
// Only payloadless typed classes enter this formatter. A native receipt's head,
// candidate, sequence and raw errors are deliberately outside its interface.
// An observed boundary failure is not an assertion about its root cause.
fn private_native_diagnostic_fields(error: &WalletError, native: SubmitNativeDiagnostic) -> String {
    let (receipt, stage, class) = match native {
        SubmitNativeDiagnostic::None => ("NONE", "NONE", "NONE"),
        SubmitNativeDiagnostic::Unavailable => ("UNAVAILABLE", "NONE", "NONE"),
        SubmitNativeDiagnostic::UnavailableOrAmbiguous => {
            ("UNAVAILABLE_OR_AMBIGUOUS", "NONE", "NONE")
        }
        SubmitNativeDiagnostic::ExactOne(stage, error) => (
            "EXACT_ONE",
            submit_native_stage_class(stage),
            submit_native_error_class(error),
        ),
    };
    format!(
        "wallet_class={} native_receipt={receipt} native_stage={stage} native_class={class}",
        submit_wallet_error_class(error)
    )
}
fn private_submit_diagnostic(error: &WalletError, native: SubmitNativeDiagnostic) -> String {
    format!(
        "S23_PRIVATE_SUBMIT_DIAGNOSTIC {}",
        private_native_diagnostic_fields(error, native)
    )
}
fn private_activation_diagnostic(error: &WalletError, native: SubmitNativeDiagnostic) -> String {
    format!(
        "S23_PRIVATE_ACTIVATION_DIAGNOSTIC {}",
        private_native_diagnostic_fields(error, native)
    )
}
fn map_private_submit_result<T>(
    result: crate::Result<T>,
    native_diagnostic: impl FnOnce() -> SubmitNativeDiagnostic,
    emit: impl FnOnce(String),
) -> Check<T> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            emit(private_submit_diagnostic(&error, native_diagnostic()));
            Err("S23_EXACT_PRIVATE_SUBMIT")
        }
    }
}
fn flow(c: &Config) -> Check {
    need(
        c.completion_work.is_none() && c.completion_index.is_none(),
        "S23_COMPLETION_PHASE_REQUIRED",
    )?;
    let _deadline_scope = c
        .selected_deadline(3300)?
        .map(protect::coordinator_request_scope);
    let work = selected_flow_work(&c.root, &c.providers, c.flow_work.as_deref())?;
    phase_work(&work)?;
    let adapter = c.adapter(false)?;
    need(
        c.coordinator == adapter.hop(0).join("c.sock"),
        "S23_COORDINATOR_LAYOUT",
    )?;
    let b = c.open_original(&work, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    let prepared = if c.bootstrap_retained.is_some() {
        resume_bootstrap_sender(c, &adapter, &b, &selection, &work)?
    } else {
        {
            let mut sender = adapter.open(1)?;
            sender
                .wallet
                .store
                .private_transport_pin(Some(selection.durable_pin()))
                .map_err(|_| "S23_SENDER_PIN")?;
            sender
                .wallet
                .refresh_view(&mut sender.view)
                .map_err(|_| "S23_SENDER_PIN_VIEW")?;
        }
        let (recipient, sender) = b.contacts(&adapter.f.genesis, c.logical_now()?)?;
        let tip = download(&adapter, &selection, 0)?;
        {
            let mut r = adapter.open(1)?;
            if tip > r.view.height() {
                adapter.advance(&mut r, tip)?;
            }
        }
        let signed = adapter.prepare_sender_signed(0, &recipient, &sender, Some(&selection))?;
        if c.root == Path::new(RESCUE_SCOPE) && work == c.root.join("s23-flow-15") {
            adapter.protect_fresh_private_signed_sender_upload_only(0, signed, &work)?
        } else {
            adapter.protect_signed_sender(0, signed)?
        }
    };
    let PreparedSender {
        mut receiver,
        command,
        native,
        archive,
        mut source,
    } = prepared;
    let before = recovery::financial_projection(&mut receiver, command)?;
    write_private_new(&work.join("signed-projection.json"), &before)?;
    let wallet = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S23_WALLET")?
        .wallet_identity()
        .map_err(|_| "S23_WALLET")?;
    let (_, generation, session) = native
        .escape_context(receiver.view.selection_hash())
        .map_err(|_| "S23_CURRENT_WRITER")?;
    let checked = source.refresh().map_err(|_| "S23_CURRENT_PROTECTION")?;
    marker(&work, "signed-ready")?;
    wait(&work.join("tor-down"))?;
    need(
        selection
            .post(&cec_api::Request::GetHealth, 8192, Duration::from_secs(5))
            .is_err(),
        "S23_ACTUAL_TOR_OUTAGE",
    )?;
    let outage = receiver.wallet.pndr_submit_private(
        &mut receiver.view,
        &adapter.f.genesis,
        command,
        &checked,
        &archive,
        &native,
        &selection,
        1024 * 1024,
        Duration::from_secs(5),
    );
    match outage {
        Err(error) => eprintln!("S23_OUTAGE_SUBMIT_REFUSED {error}"),
        Ok(_) => return Err("S23_OUTAGE_WAITING_REQUIRED"),
    }
    let root = receiver.root.clone();
    let mut receiver = guarded_outage_compare(
        (source, archive, native, receiver),
        || reopen_guarded(&adapter, root, wallet),
        |receiver| {
            receiver
                .wallet
                .store
                .private_transport_pin(Some(selection.durable_pin()))
                .map_err(|_| "S23_REOPEN_PIN")?;
            need(
                recovery::financial_projection(receiver, command)?.as_slice() == before.as_slice(),
                "S23_REOPEN_EXACT_PENDING",
            )
        },
    )?;
    marker(&work, "outage-reopened")?;
    wait(&work.join("tor-restored"))?;
    let enrollment = work.join("original-enrollment");
    write_private_new(&enrollment, &b.enrollment)?;
    let run = Run::private_transport(c.root.clone(), adapter, enrollment, c.clock.clone());
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    let native = run.authority(
        b.pair.clone(),
        generation,
        session,
        recovery::floors(&discovered.current)?,
        &c.coordinator,
        "s23-returning-verifier",
    )?;
    receiver
        .wallet
        .store
        .activate_private_reopen(native.clone(), &receiver.view)
        .map_err(|_| "S23_SAME_LEASE_ACTIVATION")?;
    let (archive, mut source) = recovery::protection(
        &run,
        &mut receiver,
        command,
        &c.coordinator,
        &b.pair,
        &discovered,
    )?;
    let checked = source.refresh().map_err(|_| "S23_RESUMED_PROTECTION")?;
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S23_OUTBOX")?
        .ok_or("S23_OUTBOX")?;
    let tx = outbox.tx;
    // Prospective, in-memory observation only. Diagnostic unavailability never
    // prevents or replaces the exact submission and cannot recover old errors.
    let diagnostic = native.diagnostic_position().ok();
    let response = receiver.wallet.pndr_submit_private(
        &mut receiver.view,
        &run.adapter.f.genesis,
        command,
        &checked,
        &archive,
        &native,
        &selection,
        1024 * 1024,
        Duration::from_secs(30),
    );
    let response = map_private_submit_result(
        response,
        || match diagnostic {
            None => SubmitNativeDiagnostic::Unavailable,
            Some(position) => match native.diagnostic_failure_since(position) {
                Ok(None) => SubmitNativeDiagnostic::None,
                Ok(Some(failure)) => {
                    SubmitNativeDiagnostic::ExactOne(failure.stage(), failure.error())
                }
                // The API deliberately combines unavailable and ambiguous
                // observations; neither permits attribution to one boundary.
                Err(_) => SubmitNativeDiagnostic::UnavailableOrAmbiguous,
            },
        },
        |line| eprintln!("{line}"),
    )?;
    need(response.ok, "S23_NATIVE_SUBMIT_HINT")?;
    marker(&work, "submitted")?;
    wait_private_inclusion(&run, &selection, &mut receiver, tx, true)?;
    finish_private_inclusion(&run, &selection, &mut receiver, command, &work, false)
}
fn wait_private_inclusion(
    run: &Run,
    selection: &Arc<CheckedSelection>,
    receiver: &mut Receiver,
    tx: [u8; 32],
    require_status_hint: bool,
) -> Check {
    // Responses remain hints; only the maintained native replay proves inclusion.
    let end = protect::coordinator_parent_deadline().map_or_else(
        || Instant::now() + Duration::from_secs(240),
        |parent| parent.min(Instant::now() + Duration::from_secs(240)),
    );
    loop {
        need(Instant::now() < end, "S23_INCLUSION_TIMEOUT")?;
        if require_status_hint {
            let hint = selection
                .post_until(
                    &cec_api::Request::GetPaymentStatus {
                        tx_id_hex: hex::encode(tx),
                    },
                    1024 * 1024,
                    Duration::from_secs(30),
                    end,
                )
                .and_then(cec_api::Response::into_result)
                .map_err(|_| "S23_PRIVATE_STATUS")?;
            need(
                hint["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str()),
                "S23_PRIVATE_STATUS_ASSOCIATION",
            )?;
        }
        let tip = download_until(&run.adapter, selection, receiver.view.height(), end)?;
        if tip > receiver.view.height() {
            run.adapter.advance(receiver, tip)?;
        }
        if receiver
            .view
            .applied(&tx)
            .map_err(|_| "S23_AUTHENTIC_APPLIED")?
            .is_some()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
fn inclusion_deadline(started: Instant, parent: Instant, selected4_completion: bool) -> Instant {
    parent.min(started + Duration::from_secs(if selected4_completion { 3600 } else { 240 }))
}
fn completion_parent_seconds(selected4_completion: bool) -> u64 {
    if selected4_completion { 21600 } else { 3300 }
}
fn completion_tail_seconds(cold: bool, selected_tail: bool) -> u64 {
    match (cold, selected_tail) {
        (false, false) => 1200,
        (false, true) => 3600,
        (true, false) => 1800,
        (true, true) => 7200,
    }
}
fn wait_selected4_inclusion(
    run: &Run,
    selection: &Arc<CheckedSelection>,
    receiver: &mut Receiver,
    tx: [u8; 32],
    end: Instant,
) -> Check {
    if receiver
        .view
        .applied(&tx)
        .map_err(|_| "S23_AUTHENTIC_APPLIED")?
        .is_some()
    {
        return Ok(());
    }
    // Keep this same finite scope alive through replay AND publication. A
    // downloaded prefix without this payment is DATA, never a head to install.
    let _scope = protect::coordinator_request_scope(end);
    loop {
        need(Instant::now() < end, "S23_INCLUSION_TIMEOUT")?;
        let tip =
            download_selected_phase_until(&run.adapter, selection, receiver.view.height(), end)?;
        need(
            tip >= receiver.view.height(),
            "S23_COMPLETION_HISTORY_REWIND",
        )?;
        let pages = receiver.root.join("public-pages");
        let genesis = &run.adapter.f.genesis;
        let replay_timing = crate::indexed_store::HistoryTiming::new("INCLUSION_REPLAY");
        let mut completed = cec_abci::incremental::begin_suffix(
            genesis,
            receiver
                .wallet
                .store
                .joint_head()
                .map_err(|_| "S23_INCLUSION_HEAD")?,
            &pages,
        )
        .and_then(|builder| {
            builder.replay_with_cancel(
                genesis,
                &pages,
                &run.adapter.f.helper,
                &run.adapter.engine,
                &run.adapter.blocks,
                tip,
                Arc::new(AtomicBool::new(false)),
                end,
            )
        })
        .map_err(|_| "S23_INCLUSION_REPLAY")?;
        drop(replay_timing);
        need(Instant::now() < end, "S23_INCLUSION_TIMEOUT")?;
        if completed
            .applied(&tx)
            .map_err(|_| "S23_AUTHENTIC_APPLIED")?
            .is_some()
        {
            // Consume precisely the observer completion inspected above once.
            receiver.view = crate::pndr_import_history::advance_completed(
                &mut receiver.wallet,
                genesis,
                completed,
                &pages,
            )
            .map_err(|_| "S23_INCLUSION_INSTALL")?;
            need(Instant::now() < end, "S23_INCLUSION_TIMEOUT")?;
            return Ok(());
        }
        drop(completed);
        std::thread::sleep(
            Duration::from_millis(100).min(end.saturating_duration_since(Instant::now())),
        );
    }
}
/// The real receipt-storage boundary, shared with the compact genuine fixture.
/// Retained bytes undergo exactly the same profile-selected authentication and
/// native payment/inclusion checks as a newly fetched artifact.
pub(crate) fn authenticated_private_inclusion(
    receiver: &mut Receiver,
    command: [u8; 32],
    crypto: &cec_crypto::NativeCrypto,
    receipt_bytes: &[u8],
) -> Check<crate::wallet_v2::CheckedInclusion> {
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S23_OUTBOX")?
        .ok_or("S23_OUTBOX")?;
    let included = receiver
        .wallet
        .pndr_inspect_inclusion(&mut receiver.view, crypto, command)
        .map_err(|_| "S23_NATIVE_INCLUSION")?;
    let descriptor = receiver.view.network_descriptor();
    let receipt = cec_core::certificate::Receipt::decode_selected(
        receipt_bytes,
        &receiver.view.context(),
        descriptor.roster(),
        descriptor.limits().max_transaction_bytes,
        descriptor.receipt_profile(),
    )
    .map_err(|_| "S23_PRIVATE_RECEIPT_AUTHENTICATION")?;
    need(
        receipt.payment == outbox.bytes.as_slice()
            && receipt.reserve.tx_id() == outbox.tx
            && receipt.publish.tx_id() == outbox.tx,
        "S23_PRIVATE_RECEIPT_EXACT_PAYMENT",
    )?;
    Ok(included)
}

fn finish_private_inclusion(
    run: &Run,
    selection: &Arc<CheckedSelection>,
    receiver: &mut Receiver,
    command: [u8; 32],
    work: &Path,
    atomic_completion: bool,
) -> Check {
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S23_OUTBOX")?
        .ok_or("S23_OUTBOX")?;
    let tx = outbox.tx;
    let request = cec_api::Request::GetArtifact {
        tx_id_hex: hex::encode(tx),
        kind: cec_api::ArtifactKind::Receipt,
    };
    let receipt_path = work.join("authenticated-receipt");
    let receipt_bytes = if atomic_completion
        && receipt_path
            .try_exists()
            .map_err(|_| "S23_REENTRY_METADATA")?
    {
        read_private(&receipt_path, 1024 * 1024)?
    } else {
        let artifact = match protect::coordinator_parent_deadline() {
            Some(deadline) => {
                selection.post_until(&request, 1024 * 1024, Duration::from_secs(30), deadline)
            }
            None => selection.post(&request, 1024 * 1024, Duration::from_secs(30)),
        }
        .and_then(cec_api::Response::into_result)
        .map_err(|_| "S23_PRIVATE_RECEIPT_FETCH")?;
        need(
            artifact.as_object().is_some_and(|fields| fields.len() == 3)
                && artifact["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str())
                && artifact["kind"].as_str() == Some("receipt"),
            "S23_PRIVATE_RECEIPT_ASSOCIATION",
        )?;
        Zeroizing::new(
            cec_api::decode(
                artifact["artifact_b64"]
                    .as_str()
                    .ok_or("S23_PRIVATE_RECEIPT_BODY")?,
                1024 * 1024,
            )
            .map_err(|_| "S23_PRIVATE_RECEIPT_BODY")?,
        )
    };
    let included = authenticated_private_inclusion(
        receiver,
        command,
        &run.adapter.f.genesis.crypto(),
        &receipt_bytes,
    )?;
    if atomic_completion {
        retain_exact(&receipt_path, &receipt_bytes)?;
    } else {
        write_private_new(&receipt_path, &receipt_bytes)?;
    }
    if atomic_completion {
        let (sequence, nf) = receiver
            .wallet
            .pndr_complete_sender_change_atomic(
                &mut receiver.view,
                included,
                command,
                b"s18-original-sender-change",
                0,
                &run.adapter.f.worker,
                &run.adapter.f.genesis.crypto(),
            )
            .map_err(|_| "S23_ATOMIC_SENDER_CHANGE")?;
        need(
            protect::coordinator_parent_deadline().is_some_and(|end| Instant::now() < end),
            "S23_INCLUSION_TIMEOUT",
        )?;
        selected4_change_accounting(run, receiver, command, sequence, nf)?;
    } else {
        receiver
            .wallet
            .apply_inclusion(included)
            .map_err(|_| "S23_TERMINAL_PERSISTENCE")?;
        receiver
            .wallet
            .refresh_view(&mut receiver.view)
            .map_err(|_| "S23_TERMINAL_REFRESH")?;
        run.adapter
            .finish_sender_change_enrolled(receiver, 0, command, 0)?;
    }
    if atomic_completion {
        finish_atomic_completion_evidence(receiver, command, work)
    } else {
        write_private_new(
            &work.join("financial-projection.json"),
            &recovery::financial_projection(receiver, command)?,
        )?;
        marker(&work, "complete")
    }
}

fn finish_atomic_completion_evidence(
    receiver: &mut Receiver,
    command: [u8; 32],
    work: &Path,
) -> Check {
    retain_exact(
        &work.join("financial-projection.json"),
        &recovery::terminal_financial_projection(receiver, command)?,
    )?;
    need(
        protect::coordinator_parent_deadline().is_some_and(|end| Instant::now() < end),
        "S23_INCLUSION_TIMEOUT",
    )?;
    retain_exact(&work.join("complete"), b"S23_PHASE_COMPLETE\n")
}
fn selected4_change_accounting(
    run: &Run,
    receiver: &mut Receiver,
    command: [u8; 32],
    sequence: u64,
    nf: [u8; 32],
) -> Check {
    // Read-only accounting after the atomic API's single commit and refresh.
    // Do not re-enter intake, retirement, or another release guard here.
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S23_CHANGE_OUTBOX")?
        .ok_or("S23_CHANGE_OUTBOX")?;
    let intent = receiver
        .wallet
        .store
        .intent_data(&command)
        .map_err(|_| "S23_CHANGE_INTENT")?;
    let delivery = receiver
        .wallet
        .store
        .pndr_delivery_state(sequence)
        .map_err(|_| "S23_CHANGE_STATE")?;
    let note = receiver
        .wallet
        .store
        .note_data(&nf)
        .map_err(|_| "S23_CHANGE_NOTE")?
        .ok_or("S23_CHANGE_NOTE")?;
    need(
        sequence == 1
            && intent.original.is_none()
            && receiver
                .wallet
                .store
                .state_data(&outbox.tx)
                .map_err(|_| "S23_CHANGE_PAYMENT_STATE")?
                .is_some_and(|state| {
                    state.state == crate::wallet_store::CurrentState::Checkpointed
                })
            && receiver
                .view
                .applied(&outbox.tx)
                .map_err(|_| "S23_CHANGE_APPLIED")?
                .is_some()
            && delivery.disposition
                == crate::wallet_store::pndr_import::ImportDisposition::Imported
            && delivery.nullifier == Some(nf)
            && note.origin == outbox.tx
            && note.internal
            && note.value == intent.change,
        "S23_EXACT_NATIVE_CHANGE",
    )?;
    receiver
        .wallet
        .pndr_eligible(&mut receiver.view, nf)
        .map_err(|_| "S23_CHANGE_SPENDABILITY")?;
    for input in &intent.inputs {
        need(
            receiver
                .view
                .spend(input)
                .map_err(|_| "S23_CHANGE_SPENT_INPUT")?
                == Some(outbox.tx),
            "S23_ALL_INPUTS_CONSUMED",
        )?;
    }
    let payment =
        cec_crypto::pndr_public::parse(&outbox.bytes).map_err(|_| "S23_ACCOUNTING_PARSE")?;
    need(
        payment.effects.balance == run.adapter.f.genesis.ledger().descriptor().fee() as i64,
        "S23_ACTUAL_NETWORK_FEE",
    )?;
    let accounting = serde_json::to_vec(&serde_json::json!({
        "schema":"cec-pndr-s18-wallet-accounting-v1","recipient_credit_matches":true,
        "change_value_matches":true,"fee_matches":true,"input_count":intent.inputs.len(),
        "all_inputs_checkpoint_spent":true,"change_native_eligible":true
    }))
    .map_err(|_| "S23_ACCOUNTING_ENCODE")?;
    for (path, bytes) in [
        (
            run.adapter.hop(0).join("wallet-accounting.json"),
            accounting.as_slice(),
        ),
        (
            run.adapter.hop(0).join("sender-complete"),
            b"S18_SENDER_COMPLETE\n".as_slice(),
        ),
    ] {
        if path.try_exists().map_err(|_| "S23_COMPLETION_METADATA")? {
            need(
                read_private(&path, 4096)?.as_slice() == bytes,
                "S23_COMPLETION_CONFLICT",
            )?;
        } else {
            write_private_new(&path, bytes)?;
        }
    }
    Ok(())
}
fn completion_status_hint(
    hint: cec_api::Result<serde_json::Value>,
    tx: [u8; 32],
) -> (&'static str, Option<u16>) {
    match hint {
        Ok(value) if value["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str()) => {
            ("ASSOCIATED", None)
        }
        Ok(_) => ("ASSOCIATION_FAILED", None),
        Err(error) => ("API_ERROR", Some(error as u16)),
    }
}

fn validate_saved_reconciliation(path: &Path, height: u64, applied: bool) -> Check {
    let previous: serde_json::Value = serde_json::from_slice(&read_private(path, 8192)?)
        .map_err(|_| "S23_REENTRY_RECONCILIATION")?;
    need(
        previous["schema"] == "cec-pndr-s23-submit-reconciliation-v1"
            && previous["history_authenticated"] == true
            && previous["observed_height"]
                .as_u64()
                .is_some_and(|saved| saved >= 1 && saved <= height)
            && previous["exact_payment_applied"]
                .as_bool()
                .is_some_and(|saved| !saved || applied)
            && previous["prior_exposure"] == "UNKNOWN"
            && previous["submission_attempted"] == false,
        "S23_REENTRY_RECONCILIATION",
    )
}

fn completion_descendant(
    current: &NativeBinding,
    history: &[cec_core::pndr_publication::Committed],
    ancestor: &NativeBinding,
) -> Check {
    let mut cursor = current.clone();
    let mut seen = Vec::new();
    for _ in 0..=16 {
        if cursor.head == ancestor.head {
            return need(cursor == *ancestor, "S23_REENTRY_ANCESTOR_BINDING");
        }
        need(
            matches!(cursor.command_kind, 1 | 2) && !seen.contains(&cursor.head),
            "S23_REENTRY_NATIVE_CHAIN",
        )?;
        seen.push(cursor.head);
        let mut parent = None;
        for certificate in history {
            let statement = certificate.statement();
            if statement.kind == PUBLISH && statement.native.head == cursor.parent {
                if let Some(previous) = &parent {
                    need(previous == &statement.native, "S23_REENTRY_NATIVE_FORK")?;
                }
                parent = Some(statement.native.clone());
            }
        }
        cursor = parent.ok_or("S23_REENTRY_NATIVE_PARENT")?;
    }
    Err("S23_REENTRY_NATIVE_CHAIN")
}

fn pending_history_installed_binding(
    statement: &cec_core::pndr_publication::Statement,
    committed: &cec_core::pndr_publication::Committed,
    current: &cec_core::pndr_publication::Statement,
    history: &[cec_core::pndr_publication::Committed],
) -> Check {
    need(
        committed.statement() == statement
            && current.kind == PUBLISH
            && current.generation == statement.generation
            && current.session == statement.session
            && history.iter().any(|entry| entry.statement() == statement),
        "S23_PENDING_HISTORY_INSTALLED_CERTIFICATE",
    )?;
    completion_descendant(&current.native, history, &statement.native)
}

fn pending_history_already_installed(
    c: &Config,
    b: &Bootstrap,
    original_parent: &cec_core::pndr_publication::Committed,
    current: &cec_core::pndr_publication::Statement,
    history: &[cec_core::pndr_publication::Committed],
) -> Check<bool> {
    let Some(candidate) = &c.pending_history_resume else {
        return Ok(false);
    };
    if current.native.head == original_parent.statement().native.head {
        return Ok(false);
    }
    need(
        c.pending_history_resume_mode()?,
        "S23_PENDING_HISTORY_LAYOUT",
    )?;
    let raw = read_history_resume_pin(
        candidate,
        "statement",
        b.pair.capacity.max_statement(),
        &candidate.statement_sha256,
    )?;
    let statement =
        cec_core::pndr_publication::Statement::parse_for_capacity(&raw, b.pair.capacity)
            .map_err(|_| "S23_EXACT_HISTORY_STATEMENT")?;
    exact_history_statement_matches(
        &statement,
        b.pair.identity().map_err(|_| "S23_EXACT_HISTORY_PAIR")?,
        original_parent.statement().native.head,
    )?;
    let descriptor =
        read_history_resume_pin(candidate, "descriptor", 24576, &candidate.descriptor_sha256)?;
    let archive = read_history_resume_pin(
        candidate,
        "archive",
        4 * 1024 * 1024,
        &candidate.archive_sha256,
    )?;
    need(
        !descriptor.is_empty()
            && digest(&archive) == statement.native.archive_digest
            && archive.len() as u64 == statement.native.archive_length
            && read_private(&candidate.directory.join("native-binding"), 201)?.as_slice()
                == statement.native.encode()
            && statement.generation == original_parent.statement().generation
            && statement.session == original_parent.statement().session,
        "S23_PENDING_HISTORY_PARENT",
    )?;
    let saved_parent = recovery::committed(
        &read_private(
            &candidate.directory.join("parent-committed"),
            b.pair.capacity.max_body(),
        )?,
        &b.pair,
    )?;
    need(
        saved_parent.statement() == original_parent.statement(),
        "S23_PENDING_HISTORY_PARENT",
    )?;
    let committed = recovery::committed(
        &read_private(
            &candidate.directory.join("committed"),
            b.pair.capacity.max_body(),
        )?,
        &b.pair,
    )?;
    pending_history_installed_binding(&statement, &committed, current, history)?;
    Ok(true)
}

/// Reopen a selected completion's actual committed successor. This path never
/// reinstalls the native4 snapshot or derives a current writer from old DATA.
fn open_progressed_completion_sender(
    c: &Config,
    adapter: &Adapter,
    b: &Bootstrap,
    selection: &CheckedSelection,
    work: &Path,
) -> Check<Option<OpenedRetainedSender>> {
    let retained = c
        .bootstrap_retained
        .as_ref()
        .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
    let pin_raw = read_private(&retained.evidence.join("expected-pin.json"), 32768)?;
    let original_projection = read_private(
        &retained.evidence.join("financial-projection.json"),
        2 * 1024 * 1024,
    )?;
    retained_evidence_hashes(retained, &pin_raw, &original_projection)?;
    let pin: BootstrapPin = serde_json::from_slice(&pin_raw).map_err(|_| "S23_REENTRY_PIN")?;
    need(
        pin.schema == "cec-pndr-s23-retained-bootstrap-v1"
            && pin.pair == b.pair.identity().map_err(|_| "S23_REENTRY_PIN")?
            && pin.generation == 1
            && pin.wallet.as_slice() == &b.pair.original[128..]
            && pin.original_payload_sha256
                == digest(&read_private(
                    &retained.evidence.join("original-payload"),
                    32595,
                )?)
            && pin.carrier_sha256 == digest(&read_private(&c.carrier, 65536)?)
            && pin.selection_sha256 == digest(selection.durable_pin())
            && pin.projection_sha256 == digest(&original_projection),
        "S23_REENTRY_PIN",
    )?;
    let candidate = c
        .selected_history_resume
        .as_ref()
        .ok_or("S23_SELECTED_HISTORY_REQUIRED")?;
    need(
        selected_history_ordinal(&c.root, candidate)? == 4,
        "S23_REENTRY_SELECTED4",
    )?;
    let candidate_raw = read_private(
        &candidate.directory.join("committed"),
        b.pair.capacity.max_body(),
    )?;
    need(
        digest(&candidate_raw) == id(&candidate.committed_sha256)?,
        "S23_REENTRY_SELECTED4",
    )?;
    let candidate_cert = recovery::committed(&candidate_raw, &b.pair)?;
    let mut receiver = reopen_guarded(adapter, adapter.owner(1), pin.wallet)?;
    let selected_head = receiver.view.selection_hash();
    let saved_projection = work.join("signed-projection.json");
    if selected_head == candidate_cert.statement().native.head
        && !saved_projection
            .try_exists()
            .map_err(|_| "S23_REENTRY_METADATA")?
    {
        return Ok(None);
    }
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    let selected = discovered.current.statement();
    let original_cert_raw = read_private(&retained.certificate, b.pair.capacity.max_body())?;
    need(
        digest(&original_cert_raw) == pin.certificate_sha256,
        "S23_REENTRY_ORIGINAL_CERTIFICATE",
    )?;
    let original_cert = recovery::committed(&original_cert_raw, &b.pair)?;
    let second = recovery::committed(
        &read_private(
            &c.root.join("p/send/native-2/committed"),
            b.pair.capacity.max_body(),
        )?,
        &b.pair,
    )?;
    let third = recovery::committed(
        &read_private(
            &c.root.join("p/send/native-3/committed"),
            b.pair.capacity.max_body(),
        )?,
        &b.pair,
    )?;
    selected_history4_chain(&b.pair, &original_cert, &second, &third, &candidate_cert)?;
    need(
        selected.kind == PUBLISH
            && selected.generation == pin.generation
            && selected.session == pin.session
            && discovered
                .history
                .iter()
                .any(|entry| entry.statement() == original_cert.statement())
            && discovered
                .history
                .iter()
                .any(|entry| entry.statement() == candidate_cert.statement()),
        "S23_REENTRY_CURRENT_HISTORY",
    )?;
    completion_descendant(
        &selected.native,
        &discovered.history,
        &candidate_cert.statement().native,
    )?;
    let wallet_generation = receiver.wallet.store.generation();
    let head = receiver
        .wallet
        .store
        .joint_head()
        .map_err(|_| "S23_REENTRY_HEAD")?;
    let private = head.private_selection().map_err(|_| "S23_REENTRY_HEAD")?;
    let mut native_command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    native_command.extend(selected.native.parent);
    native_command.extend(selected.native.private_manifest);
    native_command.extend(selected.native.public_record);
    native_command.push(selected.native.command_kind);
    need(
        selected_head == selected.native.head
            && private.manifest_cipher_sha == selected.native.private_manifest
            && private.source_selection_sha == selected.native.parent
            && head.public_record_hash().map_err(|_| "S23_REENTRY_HEAD")?
                == selected.native.public_record
            && digest(&native_command) == selected.native.command,
        "S23_REENTRY_LOCAL_CURRENT_BINDING",
    )?;
    let projection = if saved_projection
        .try_exists()
        .map_err(|_| "S23_REENTRY_METADATA")?
    {
        read_private(&saved_projection, 2 * 1024 * 1024)?
    } else {
        original_projection.clone()
    };
    let original: serde_json::Value =
        serde_json::from_slice(&original_projection).map_err(|_| "S23_REENTRY_PROJECTION")?;
    let saved: serde_json::Value =
        serde_json::from_slice(&projection).map_err(|_| "S23_REENTRY_PROJECTION")?;
    let original = original
        .as_array()
        .filter(|rows| rows.len() == 7)
        .ok_or("S23_REENTRY_PROJECTION")?;
    let saved = saved
        .as_array()
        .filter(|rows| rows.len() == 7)
        .ok_or("S23_REENTRY_PROJECTION")?;
    need(
        original[1..6] == saved[1..6],
        "S23_REENTRY_SIGNED_OBLIGATION",
    )?;
    let store = &mut receiver.wallet.store;
    let request = store
        .pndr_send_request(&pin.command)
        .map_err(|_| "S23_REENTRY_REQUEST")?
        .ok_or("S23_REENTRY_REQUEST")?;
    let intent = store
        .intent_data(&pin.command)
        .map_err(|_| "S23_REENTRY_INTENT")?;
    let outbox = store
        .pndr_outbox(&pin.command)
        .map_err(|_| "S23_REENTRY_OUTBOX")?
        .ok_or("S23_REENTRY_OUTBOX")?;
    let frames = store
        .pndr_frames(&pin.command)
        .map_err(|_| "S23_REENTRY_FRAMES")?
        .ok_or("S23_REENTRY_FRAMES")?;
    let immutable = serde_json::to_value((request, intent, &outbox, frames))
        .map_err(|_| "S23_REENTRY_PROJECTION")?;
    need(
        immutable
            .as_array()
            .is_some_and(|rows| rows.as_slice() == &original[1..5])
            && outbox.tx == pin.tx,
        "S23_REENTRY_IMMUTABLE_PAYMENT",
    )?;
    let terminal = store
        .state_data(&outbox.tx)
        .map_err(|_| "S23_REENTRY_STATE")?
        .is_some_and(|state| state.state == crate::wallet_store::CurrentState::Checkpointed);
    let before = if terminal {
        recovery::terminal_financial_projection(&mut receiver, pin.command)?
    } else {
        crate::wallet_store::pndr_recovery::selected_signed_projection_diagnosed(
            &mut receiver.wallet.store,
            selected_head,
            wallet_generation,
            pin.command,
        )
        .map_err(|_| "S23_REENTRY_SIGNED_PROJECTION")?
    };
    if !terminal {
        let pending: serde_json::Value =
            serde_json::from_slice(&before).map_err(|_| "S23_REENTRY_PROJECTION")?;
        need(
            pending
                .as_array()
                .is_some_and(|rows| rows.len() == 7 && rows[1..6] == saved[1..6]),
            "S23_REENTRY_PENDING_OBLIGATION",
        )?;
    }
    let verifier_root = work.join("progressed-verifier");
    if verifier_root
        .try_exists()
        .map_err(|_| "S23_REENTRY_METADATA")?
    {
        private_dir(&verifier_root)?;
    } else {
        new_dir(&verifier_root)?;
    }
    let (path, hash) = c.role("archive_verifier")?;
    let native = Arc::new(
        cec_abci::pndr_publication::Authority::connect(
            b.pair.clone(),
            pin.generation,
            pin.session,
            recovery::floors(&discovered.current)?,
            Arc::new(
                cec_abci::pndr_transport::UnixTransport::new_for_capacity(
                    &c.coordinator,
                    b.pair.capacity,
                )
                .map_err(|_| "S23_REENTRY_TRANSPORT")?,
            ),
            Arc::new(
                cec_abci::pndr_archive::Verifier::pin(path, hash, &verifier_root, 60)
                    .map_err(|_| "S23_REENTRY_VERIFIER")?,
            ),
        )
        .map_err(|_| "S23_REENTRY_AUTHORITY")?,
    );
    activate_selected_sender(&mut receiver, &native, "S23_REENTRY_ACTIVATION")?;
    let after = if terminal {
        recovery::terminal_financial_projection(&mut receiver, pin.command)?
    } else {
        crate::wallet_store::pndr_recovery::selected_signed_projection_diagnosed(
            &mut receiver.wallet.store,
            selected_head,
            wallet_generation,
            pin.command,
        )
        .map_err(|_| "S23_REENTRY_SIGNED_PROJECTION")?
    };
    need(
        before.as_slice() == after.as_slice(),
        "S23_REENTRY_ACTIVATION_CHANGED",
    )?;
    // Only after the ordinary local/current/activation and payment checks have
    // succeeded may a same-config continuation skip already consumed native5
    // DATA. Exact signed ancestry, not a completion marker, establishes this.
    let pending_history_installed =
        pending_history_already_installed(c, b, &candidate_cert, selected, &discovered.history)?;
    if pending_history_installed {
        receiver
            .wallet
            .store
            .check_native_writable()
            .map_err(|_| "S23_PENDING_HISTORY_CURRENT_WRITER")?;
    }
    Ok(Some(OpenedRetainedSender {
        signed: SignedSender {
            receiver,
            command: pin.command,
        },
        native,
        ordered_archive: vec![],
        projection,
        pending_history_installed,
    }))
}

fn initial_completion_history_tip(
    verified_pending_cut: bool,
    verified_height: u64,
    fetch: impl FnOnce() -> Check<u64>,
) -> Check<u64> {
    if verified_pending_cut {
        Ok(verified_height)
    } else {
        fetch()
    }
}
fn complete_retained_submission(c: &Config) -> Check {
    if c.gated_completion.is_some() {
        return gated_completion::complete(c);
    }
    let atomic_completion = c.selected4_completion_mode()?;
    let pending_history = c.pending_history_resume_mode()?;
    let _deadline_scope = c
        .selected_deadline(completion_parent_seconds(atomic_completion))?
        .map(protect::coordinator_request_scope);
    need(rescue_retained_complete(c), "S23_COMPLETION_RETAINED_MODE")?;
    let work = c
        .completion_work
        .as_deref()
        .ok_or("S23_COMPLETION_WORK_REQUIRED")?;
    completion_layout(&c.root, Some(work), c.completion_index)?;
    // A partial output is evidence, never authority to repeat a possibly exposed
    // retry. Installed successor admission is explicit and cannot fall back to
    // the historical original snapshot or a repeated candidate publication.
    if atomic_completion && work.try_exists().map_err(|_| "S23_REENTRY_METADATA")? {
        private_dir(work)?;
    } else {
        phase_work(work)?;
    }
    let adapter = c.adapter(false)?;
    need(
        c.coordinator == adapter.hop(0).join("c.sock"),
        "S23_COORDINATOR_LAYOUT",
    )?;
    let b = c.open_original(work, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    let OpenedRetainedSender {
        signed,
        native,
        projection,
        pending_history_installed,
        ..
    } = if atomic_completion {
        match open_progressed_completion_sender(c, &adapter, &b, &selection, work)? {
            Some(opened) => opened,
            None => open_selected_retained_sender(c, &adapter, &b, &selection, work)?,
        }
    } else if c.selected_history_resume.is_some() {
        open_selected_retained_sender(c, &adapter, &b, &selection, work)?
    } else {
        open_retained_sender(c, &adapter, &b, &selection, work)?
    };
    let SignedSender {
        mut receiver,
        command,
    } = signed;
    if atomic_completion {
        retain_exact(&work.join("signed-projection.json"), &projection)?;
    } else {
        write_private_new(&work.join("signed-projection.json"), &projection)?;
    }
    let enrollment = work.join("original-enrollment");
    if atomic_completion {
        retain_exact(&enrollment, &b.enrollment)?;
    } else {
        write_private_new(&enrollment, &b.enrollment)?;
    }
    let run = Run::private_transport(c.root.clone(), adapter, enrollment, c.clock.clone());
    let outbox = receiver
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "S23_OUTBOX")?
        .ok_or("S23_OUTBOX")?;
    let tx = outbox.tx;
    let deadline =
        protect::coordinator_parent_deadline().ok_or("S23_SCENARIO_DEADLINE_REQUIRED")?;
    let mut verified_pending_cut = pending_history_installed;
    if c.exact_history_resume.is_some() || (pending_history && !pending_history_installed) {
        let audit = work.join(if pending_history {
            "pending-history-resume-native5"
        } else {
            "retained-history-resume"
        });
        selected_phase_work(&audit, pending_history)?;
        let target = if pending_history {
            retained_history_candidate(
                c,
                &run.adapter,
                &b,
                &mut receiver.wallet.store,
                &audit,
                c.pending_history_resume
                    .as_ref()
                    .ok_or("S23_PENDING_HISTORY_REQUIRED")?,
                true,
            )?
        } else {
            exact_retained_history_candidate(
                c,
                &run.adapter,
                &b,
                &mut receiver.wallet.store,
                &audit,
            )?
        };
        // The retained checkpoint is a verification target, never a latest-tip
        // claim. Existing cached block/commit DATA must pass the ordinary native
        // observer and evaluator; a missing prefix fails without publication.
        let pages = receiver.root.join("public-pages");
        receiver.view = crate::pndr_import_history::resume_retained_history(
            &mut receiver.wallet,
            &run.adapter.f.genesis,
            &crate::pndr_import_history::HistoryPaths {
                helper: &run.adapter.f.helper,
                engine_genesis: &run.adapter.engine,
                blocks: &run.adapter.blocks,
                pages: &pages,
            },
            target,
            deadline,
        )
        .map_err(|_| "S23_EXACT_HISTORY_REPLAY_OR_INSTALL")?;
        let root = receiver.root.clone();
        let wallet = receiver
            .wallet
            .store
            .joint_head()
            .map_err(|_| "S23_EXACT_HISTORY_HEAD")?
            .wallet_identity()
            .map_err(|_| "S23_EXACT_HISTORY_WALLET")?;
        drop(receiver);
        receiver = reopen_guarded(&run.adapter, root, wallet)?;
        activate_selected_sender(&mut receiver, &native, "S23_EXACT_HISTORY_REOPEN_AUTHORITY")?;
        let retained = receiver
            .wallet
            .store
            .pndr_outbox(&command)
            .map_err(|_| "S23_EXACT_HISTORY_OUTBOX")?
            .ok_or("S23_EXACT_HISTORY_OUTBOX")?;
        need(
            retained.tx == tx && retained.bytes == outbox.bytes,
            "S23_EXACT_HISTORY_PAYMENT_CHANGED",
        )?;
        verified_pending_cut |= pending_history;
        println!(
            "S23_EXACT_RETAINED_HISTORY_RESUMED PASS exact_candidate=true genuine_history=true all_private_rows_equal=true metadata_equal=true checkpoint_latest=NOT_CLAIMED"
        );
    }
    // A01 observes the actual selected status route even when history will
    // prove this payment terminal. A hint failure cannot block reconciliation.
    let (status_hint, status_api_code) = completion_status_hint(
        selection
            .post_until(
                &cec_api::Request::GetPaymentStatus {
                    tx_id_hex: hex::encode(tx),
                },
                1024 * 1024,
                Duration::from_secs(30),
                deadline,
            )
            .and_then(cec_api::Response::into_result),
        tx,
    );
    let terminal = receiver
        .wallet
        .store
        .state_data(&tx)
        .map_err(|_| "S23_CHANGE_PAYMENT_STATE")?
        .is_some_and(|state| state.state == crate::wallet_store::CurrentState::Checkpointed);
    if atomic_completion && terminal {
        // The genuine selected history and exact current writer were restored
        // above. Revalidate completion, without another observation install,
        // release, credit/fee debit, or provider publication.
        let path = work.join("reconciliation.json");
        if path.try_exists().map_err(|_| "S23_REENTRY_METADATA")? {
            validate_saved_reconciliation(&path, receiver.view.height(), true)?;
        } else {
            write_private_new(&path, &serde_json::to_vec(&serde_json::json!({
                "schema":"cec-pndr-s23-submit-reconciliation-v1","history_authenticated":true,
                "observed_height":receiver.view.height(),"exact_payment_applied":true,
                "prior_exposure":"UNKNOWN","submission_attempted":false,
                "status_hint":status_hint,"status_api_code":status_api_code.map_or_else(|| "UNKNOWN".to_owned(), |code| code.to_string())
            })).map_err(|_| "S23_COMPLETION_RECONCILIATION_ENCODE")?)?;
        }
        return finish_private_inclusion(&run, &selection, &mut receiver, command, work, true);
    }
    // The exact native5 replay already completed this initial finite history
    // advance. Chasing another tip here would create a redundant publication;
    // the later inclusion boundary retains its independent genuine observation.
    let tip = initial_completion_history_tip(verified_pending_cut, receiver.view.height(), || {
        download_until(&run.adapter, &selection, receiver.view.height(), deadline)
    })?;
    need(
        tip >= receiver.view.height(),
        "S23_COMPLETION_HISTORY_REWIND",
    )?;
    if tip > receiver.view.height() {
        run.adapter.advance(&mut receiver, tip)?;
    }
    let applied = receiver
        .view
        .applied(&tx)
        .map_err(|_| "S23_AUTHENTIC_APPLIED")?
        .is_some();
    let reconciliation_path = work.join("reconciliation.json");
    let retained_reconciliation = atomic_completion
        && reconciliation_path
            .try_exists()
            .map_err(|_| "S23_REENTRY_METADATA")?;
    if retained_reconciliation {
        validate_saved_reconciliation(&reconciliation_path, receiver.view.height(), applied)?;
    } else {
        write_private_new(
        &work.join("reconciliation.json"),
        &serde_json::to_vec(&serde_json::json!({
            "schema":"cec-pndr-s23-submit-reconciliation-v1",
            "history_authenticated":true,
            "observed_height":receiver.view.height(),
            "exact_payment_applied":applied,
            "prior_exposure":"UNKNOWN",
            "submission_attempted":false,
            "status_hint":status_hint,
            "status_api_code":status_api_code.map_or_else(|| "UNKNOWN".to_owned(), |code| code.to_string())
        }))
        .map_err(|_| "S23_COMPLETION_RECONCILIATION_ENCODE")?,
    )?;
    }
    let prior_retry = atomic_completion
        && work
            .join("retry-attempted")
            .try_exists()
            .map_err(|_| "S23_REENTRY_METADATA")?;
    if prior_retry {
        need(
            read_private(&work.join("retry-attempted"), 128)?.as_slice() == b"S23_PHASE_COMPLETE\n",
            "S23_REENTRY_RETRY_INTENT",
        )?;
        // A missing response remains uncertainty. Poll authentic inclusion;
        // neither regenerate bytes nor submit a second time after interruption.
    }
    if !applied && !prior_retry {
        // A finite prefix is no proof of non-exposure. The ordinary wallet
        // entry point rechecks locks, current fencing and fresh protection for
        // these exact retained bytes; no replacement candidate is constructed.
        let discovered = recovery::discover(&c.coordinator, &b.pair)?;
        native
            .escape_context(receiver.view.selection_hash())
            .map_err(|_| "S23_CURRENT_WRITER")?;
        let (archive, mut source) = recovery::protection(
            &run,
            &mut receiver,
            command,
            &c.coordinator,
            &b.pair,
            &discovered,
        )?;
        let checked = source.refresh().map_err(|_| "S23_RESUMED_PROTECTION")?;
        let current = receiver
            .wallet
            .store
            .pndr_outbox(&command)
            .map_err(|_| "S23_OUTBOX")?
            .ok_or("S23_OUTBOX")?;
        need(
            current.tx == tx && current.bytes == outbox.bytes,
            "S23_COMPLETION_EXACT_RETRY",
        )?;
        marker(work, "retry-attempted")?;
        let diagnostic = native.diagnostic_position().ok();
        let result = receiver.wallet.pndr_submit_private(
            &mut receiver.view,
            &run.adapter.f.genesis,
            command,
            &checked,
            &archive,
            &native,
            &selection,
            1024 * 1024,
            Duration::from_secs(30),
        );
        let response = map_private_submit_result(
            result,
            || match diagnostic {
                None => SubmitNativeDiagnostic::Unavailable,
                Some(position) => match native.diagnostic_failure_since(position) {
                    Ok(None) => SubmitNativeDiagnostic::None,
                    Ok(Some(failure)) => {
                        SubmitNativeDiagnostic::ExactOne(failure.stage(), failure.error())
                    }
                    Err(_) => SubmitNativeDiagnostic::UnavailableOrAmbiguous,
                },
            },
            |line| eprintln!("{line}"),
        );
        write_private_new(
            &work.join("retry-response.json"),
            &serde_json::to_vec(&serde_json::json!({
                "schema":"cec-pndr-s23-same-byte-retry-response-v1",
                "attempts":1,
                "response":match &response { Ok(value) if value.ok => "OK_HINT", Ok(_) => "REFUSED_HINT", Err(_) => "ERROR_OR_AMBIGUOUS" },
                "inclusion":"NOT_YET_VERIFIED"
            })).map_err(|_| "S23_COMPLETION_RESPONSE_ENCODE")?,
        )?;
        // Reconcile even when the application response failed. No lower layer
        // repeats bytes, and a terminal operation never requires another submit.
        if !atomic_completion {
            wait_private_inclusion(&run, &selection, &mut receiver, tx, false)?;
        }
    }
    if atomic_completion {
        let end = inclusion_deadline(Instant::now(), deadline, true);
        // The unchanged parent bounds this entire final phase, including the
        // replay install, authenticated receipt and atomic sender completion.
        let _inclusion_scope = protect::coordinator_request_scope(end);
        wait_selected4_inclusion(&run, &selection, &mut receiver, tx, end)?;
        finish_private_inclusion(&run, &selection, &mut receiver, command, work, true)?;
        need(Instant::now() < end, "S23_INCLUSION_TIMEOUT")
    } else {
        finish_private_inclusion(&run, &selection, &mut receiver, command, work, false)
    }
}
fn receive(c: &Config) -> Check {
    let selected_tail = c.selected_completion_tail_mode()?;
    let phase_deadline = c.selected_deadline(completion_tail_seconds(false, selected_tail))?;
    let _deadline_scope = phase_deadline.map(protect::coordinator_request_scope);
    let work = c.root.join("s23-receive");
    if selected_tail && work.try_exists().map_err(|_| "S23_REENTRY_METADATA")? {
        private_dir(&work)?;
    } else {
        phase_work(&work)?;
    }
    let adapter = c.adapter(false)?;
    let b = c.open_original(&work, &adapter.f.genesis, 2)?;
    let selection = b.selection(&adapter.f.genesis)?;
    require_original_files(&adapter, &b)?;
    {
        let mut r = adapter.open(2)?;
        r.wallet
            .store
            .private_transport_pin(Some(selection.durable_pin()))
            .map_err(|_| "S23_RECIPIENT_PIN")?;
    }
    b.contacts(&adapter.f.genesis, c.logical_now()?)?;
    let final_height = adapter.hop(0).join("final-height");
    let tip = if selected_tail
        && final_height
            .try_exists()
            .map_err(|_| "S23_REENTRY_METADATA")?
    {
        u64::from_be_bytes(
            read_private(&final_height, 8)?
                .as_slice()
                .try_into()
                .map_err(|_| "S18_FINAL_HEIGHT")?,
        )
    } else if selected_tail {
        download_selected_phase_until(
            &adapter,
            &selection,
            0,
            phase_deadline.ok_or("S23_SCENARIO_DEADLINE_REQUIRED")?,
        )?
    } else {
        download(&adapter, &selection, 0)?
    };
    // This observed height is immediately consumed only by the maintained native
    // verifier. It is never a controller-supplied payment or checkpoint answer.
    if selected_tail {
        retain_exact(&final_height, &tip.to_be_bytes())?;
    } else {
        write_private_new(&final_height, &tip.to_be_bytes())?;
    }
    adapter.receive_private(0, selected_tail)?;
    if selected_tail {
        need(
            phase_deadline.is_some_and(|end| Instant::now() < end),
            "S23_SCENARIO_DEADLINE",
        )?;
        retain_exact(&work.join("complete"), b"S23_PHASE_COMPLETE\n")
    } else {
        marker(&work, "complete")
    }
}
/// Original signed DATA only: no wallet scan, carrier opening, provider query,
/// key loading or current writer acquisition participates in this check.
fn validity(c: &Config) -> Check {
    need(
        c.root == Path::new(RESCUE_SCOPE) && c.providers == c.root.join("p"),
        "S23_VALIDITY_SELECTED_ROOT",
    )?;
    let adapter = c.adapter(false)?;
    let bootstrap = Bootstrap::parse(&read_private(&c.providers.join("original-payload"), 32595)?)?;
    c.check_original(&bootstrap, &adapter.f.genesis, 1)?;
    let logical_now = c.logical_now()?;
    let mut minimum_until = u64::MAX;
    for (index, name) in ["sender-contact", "recipient-contact"]
        .into_iter()
        .enumerate()
    {
        let root = c.providers.join(name);
        need(
            read_private(&root.join("independent-root.bin"), 32)?.as_slice()
                == bootstrap.roots[index],
            "S23_VALIDITY_ORIGINAL_CONTACT_ROOT",
        )?;
        let policy = bootstrap.contact(
            &adapter.f.genesis,
            index,
            &read_private(&root.join("signed-original-bundle.bin"), 8192)?,
            logical_now,
        )?;
        minimum_until = minimum_until.min(policy.valid_until());
    }
    need(
        c.logical_now()? == logical_now,
        "S23_VALIDITY_CLOCK_CHANGED",
    )?;
    let remaining = minimum_until
        .checked_sub(logical_now)
        .filter(|left| *left > 0)
        .ok_or("S23_VALIDITY_CONTACT_EXPIRED")?;
    // These are logical funding-clock ticks. They are never seconds of wall
    // route validity, service-policy funding proof, or permission to advance it.
    println!(
        "S23_LOGICAL_CONTACT_VALIDITY PASS contacts=2 logical_now={logical_now} minimum_valid_until={minimum_until} minimum_remaining_ticks={remaining}"
    );
    Ok(())
}
fn cold_phase_authority(
    run: &Run,
    resume: bool,
    pair: Pair,
    generation: u64,
    session: [u8; 32],
    floors: [cec_abci::pndr_publication::Floor; 2],
    endpoint: &Path,
    name: &str,
) -> Check<Arc<cec_abci::pndr_publication::Authority>> {
    let root = run.adapter.f.cases.join(name);
    if !resume || !root.try_exists().map_err(|_| "S23_REENTRY_METADATA")? {
        return run.authority(pair, generation, session, floors, endpoint, name);
    }
    private_dir(&root)?;
    let path = std::env::var_os("CEC_PNDR_S18_ARCHIVE_VERIFIER")
        .map(PathBuf::from)
        .ok_or("S23_VERIFIER")?;
    let hash =
        id(&std::env::var("CEC_PNDR_S18_ARCHIVE_VERIFIER_SHA256").map_err(|_| "S23_VERIFIER")?)?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(&path, hash, &root, 60)
            .map_err(|_| "S23_REENTRY_VERIFIER")?,
    );
    let transport = Arc::new(
        cec_abci::pndr_transport::UnixTransport::new_for_capacity(endpoint, pair.capacity)
            .map_err(|_| "S23_REENTRY_TRANSPORT")?,
    );
    Ok(Arc::new(
        cec_abci::pndr_publication::Authority::connect(
            pair, generation, session, floors, transport, verifier,
        )
        .map_err(|_| "S23_REENTRY_AUTHORITY")?,
    ))
}

fn cold(c: &Config) -> Check {
    let selected_tail = c.selected_completion_tail_mode()?;
    let deadline = if let Some(deadline) =
        c.selected_deadline(completion_tail_seconds(true, selected_tail))?
    {
        deadline
    } else {
        match std::env::var("CEC_PNDR_S23_REMAINING_MS") {
            Ok(value) => {
                let millis = value.parse::<u64>().map_err(|_| "S23_COLD_DEADLINE")?;
                need((1..=1_800_000).contains(&millis), "S23_COLD_DEADLINE")?;
                Instant::now() + Duration::from_millis(millis)
            }
            Err(_) => {
                need(
                    c.root != Path::new(RESCUE_SCOPE),
                    "S23_COLD_DEADLINE_REQUIRED",
                )?;
                Instant::now() + Duration::from_secs(1800)
            }
        }
    };
    let _deadline_scope = protect::coordinator_request_scope(deadline);
    private_dir(&c.cold_destination)?;
    need(
        selected_tail
            || fs::read_dir(&c.cold_destination)
                .map_err(|_| "S23_COLD_DESTINATION")?
                .next()
                .is_none(),
        "S23_COLD_EMPTY",
    )?;
    need(
        c.blocks == c.cold_destination.join("wallet-blocks"),
        "S23_COLD_PRIVATE_CACHE",
    )?;
    if selected_tail && c.blocks.try_exists().map_err(|_| "S23_REENTRY_METADATA")? {
        private_dir(&c.blocks)?;
    } else {
        new_dir(&c.blocks)?;
    }
    let adapter = c.adapter(true)?;
    let work = c.cold_destination.join("original-open");
    if selected_tail && work.try_exists().map_err(|_| "S23_REENTRY_METADATA")? {
        private_dir(&work)?;
    } else {
        new_dir(&work)?;
    }
    let b = c.open_original(&work, &adapter.f.genesis, 1)?;
    let selection = b.selection(&adapter.f.genesis)?;
    b.contacts(&adapter.f.genesis, c.logical_now()?)?;
    let enrollment = work.join("original-enrollment");
    if selected_tail {
        retain_exact(&enrollment, &b.enrollment)?;
    } else {
        write_private_new(&enrollment, &b.enrollment)?;
    }
    let run = Run::private_transport(c.root.clone(), adapter, enrollment, c.clock.clone());
    let discovered = recovery::discover(&c.coordinator, &b.pair)?;
    let (generation, session) = recovery::epoch(&discovered.current)?;
    let observer = cold_phase_authority(
        &run,
        selected_tail,
        b.pair.clone(),
        generation,
        session,
        recovery::floors(&discovered.current)?,
        &c.coordinator,
        "s23-cold-observer",
    )?;
    observer
        .verify_existing(discovered.current.statement().native.head)
        .map_err(|_| "S23_COLD_CURRENT")?;
    let existing_quarantine = selected_tail
        && c.cold_destination
            .join("quarantine")
            .try_exists()
            .map_err(|_| "S23_REENTRY_METADATA")?;
    let recover = if existing_quarantine {
        PinnedArchiveWorker::resume_discovered_sender_archive
    } else {
        PinnedArchiveWorker::recover_discovered_sender_archive
    };
    let mut guarded = recover(
        &run.adapter.archive,
        &run.original()?,
        &run.backend()?,
        &b.pair,
        &discovered.current,
        &discovered.history,
        [&discovered.providers[0], &discovered.providers[1]],
        &c.cold_destination,
        &c.cold_destination.join("quarantine"),
    )
    .map_err(|_| "S23_ORIGINAL_ONLY_RECOVERY")?;
    let commands = guarded
        .pndr_sender_commands(2)
        .map_err(|_| "S23_RECOVERED_COMMANDS")?;
    need(commands.len() == 1, "S23_ONE_RECOVERED_COMMAND")?;
    let command = commands[0];
    drop(observer);
    let public_pages = if selected_tail {
        fresh_cold_replay_path(&c.cold_destination)?
    } else {
        c.cold_destination.join("public-pages")
    };
    if selected_tail {
        download_selected_phase_until(&run.adapter, &selection, 0, deadline)?;
    } else {
        download_until(&run.adapter, &selection, 0, deadline)?;
    }
    let bound = guarded
        .verify_history(
            &run.adapter.f.genesis,
            &public_pages,
            &run.adapter.f.helper,
            &run.adapter.engine,
            &run.adapter.blocks,
            Arc::new(AtomicBool::new(false)),
            deadline
                .min(Instant::now() + Duration::from_secs(if selected_tail { 1800 } else { 180 })),
        )
        .map_err(|_| "S23_COLD_AUTHENTIC_HISTORY")?;
    let fresh_fence;
    let fence = if selected_tail
        && discovered.current.statement().kind == cec_core::pndr_publication::FENCE
    {
        &discovered.current
    } else {
        let raw = protect::coordinator_request_for_capacity(&c.coordinator, 33, &[], CAPACITY)
            .map_err(|_| "S23_COLD_FENCE")?;
        fresh_fence = recovery::committed(&raw, &b.pair)?;
        &fresh_fence
    };
    let before = discovered.current.statement();
    let after = fence.statement();
    let mut expected = before.native.clone();
    expected.parent = expected.head;
    need(
        after.kind == cec_core::pndr_publication::FENCE
            && after.native == expected
            && ((after.generation == generation && after.session == session)
                || (before.kind == cec_core::pndr_publication::FENCE && before == after)),
        "S23_COLD_EXACT_FENCE",
    )?;
    for domain in 0..2 {
        need(
            before.closure[domain]
                .members
                .iter()
                .all(|v| after.closure[domain].members.contains(v))
                && before.closure[domain]
                    .sets
                    .iter()
                    .all(|v| after.closure[domain].sets.contains(v)),
            "S23_COLD_COMPLETE_CLOSURE",
        )?;
    }
    let (generation, session) = recovery::epoch(&fence)?;
    let native = cold_phase_authority(
        &run,
        selected_tail,
        b.pair.clone(),
        generation,
        session,
        recovery::floors(&fence)?,
        &c.coordinator,
        "s23-cold-writer",
    )?;
    native
        .verify_existing(after.native.head)
        .map_err(|_| "S23_COLD_WRITER")?;
    let (mut store, view) = bound
        .into_authorized(native.clone(), &run.adapter.f.genesis, &public_pages)
        .map_err(|_| "S23_COLD_ACTIVATION")?;
    store
        .private_transport_pin(Some(selection.durable_pin()))
        .map_err(|_| "S23_COLD_RETAINED_PIN")?;
    let wallet = store
        .joint_head()
        .map_err(|_| "S23_COLD_HEAD")?
        .wallet_identity()
        .map_err(|_| "S23_COLD_WALLET")?;
    let mut r = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root: c.cold_destination.clone(),
    };
    if selected_tail {
        retain_exact(
            &c.cold_destination.join("financial-projection.json"),
            &recovery::terminal_financial_projection(&mut r, command)?,
        )?;
    } else {
        write_private_new(
            &c.cold_destination.join("financial-projection.json"),
            &recovery::financial_projection(&mut r, command)?,
        )?;
    }
    drop(r);
    // Reopen the imported store and verify the immutable transport row survived
    // the original archive, activation and actual disk reopen.
    let context = run.adapter.f.genesis.ledger().context();
    let q = c.cold_destination.join("quarantine");
    let head = OpenedJointHead::open_publication(
        &q.join("keyring"),
        &q.join("data/objects"),
        JointContext {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: run.adapter.f.genesis.ledger().genesis_hash(),
        },
        wallet,
        native,
    )
    .map_err(|_| "S23_COLD_DISK_REOPEN")?;
    let mut store =
        WalletStore::open_joint(&q.join("data"), head).map_err(|_| "S23_COLD_DISK_STORE")?;
    store
        .private_transport_pin(Some(selection.durable_pin()))
        .map_err(|_| "S23_COLD_DISK_PIN")?;
    let view = VerifiedIncremental::restore(
        &run.adapter.f.genesis,
        store.joint_head().map_err(|_| "S23_COLD_DISK_HEAD")?,
        &public_pages,
    )
    .map_err(|_| "S23_COLD_DISK_VIEW")?;
    let mut reopened = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root: c.cold_destination.clone(),
    };
    need(
        (if selected_tail {
            recovery::terminal_financial_projection(&mut reopened, command)?
        } else {
            recovery::financial_projection(&mut reopened, command)?
        })
        .as_slice()
            == read_private(
                &c.cold_destination.join("financial-projection.json"),
                2 * 1024 * 1024,
            )?
            .as_slice(),
        "S23_COLD_REOPEN_EXACT",
    )?;
    need(Instant::now() < deadline, "S23_COLD_DEADLINE")?;
    if selected_tail {
        retain_exact(
            &c.cold_destination.join("complete"),
            b"S23_PHASE_COMPLETE\n",
        )
    } else {
        marker(&c.cold_destination, "complete")
    }
}
#[test]
fn private_submit_diagnostic_wallet_classes_are_closed() {
    let formatter: fn(&WalletError, SubmitNativeDiagnostic) -> String = private_submit_diagnostic;
    for (error, class) in [
        (WalletError::Address, "ADDRESS"),
        (WalletError::Network, "NETWORK"),
        (WalletError::Artifact, "ARTIFACT"),
        (WalletError::NotSynchronized, "NOT_SYNCHRONIZED"),
        (WalletError::History, "HISTORY"),
        (WalletError::Receipt, "RECEIPT"),
        (WalletError::Request, "REQUEST"),
        (WalletError::Crypto, "CRYPTO"),
        (WalletError::Note, "NOTE"),
        (WalletError::Insufficient, "INSUFFICIENT"),
        (WalletError::Consolidation, "CONSOLIDATION"),
        (WalletError::Arithmetic, "ARITHMETIC"),
        (WalletError::Limit, "LIMIT"),
        (WalletError::Io, "IO"),
        (WalletError::Permissions, "PERMISSIONS"),
        (WalletError::Busy, "BUSY"),
        (WalletError::Encryption, "ENCRYPTION"),
        (WalletError::JournalRollback, "JOURNAL_ROLLBACK"),
        (WalletError::PersistenceUncertain, "PERSISTENCE_UNCERTAIN"),
        (WalletError::Entropy, "ENTROPY"),
        (WalletError::UnknownOperation, "UNKNOWN_OPERATION"),
        (WalletError::RecoveryGuarded, "RECOVERY_GUARDED"),
        (WalletError::TerminalOperation, "TERMINAL_OPERATION"),
    ] {
        assert_eq!(
            formatter(&error, SubmitNativeDiagnostic::None),
            format!(
                "S23_PRIVATE_SUBMIT_DIAGNOSTIC wallet_class={class} native_receipt=NONE native_stage=NONE native_class=NONE"
            )
        );
    }
}
#[test]
fn private_submit_diagnostic_native_classes_and_unavailable_observations_are_closed() {
    assert_eq!(
        private_activation_diagnostic(
            &WalletError::History,
            SubmitNativeDiagnostic::ExactOne(FailureStage::Activate, PublicationError::Stale)
        ),
        "S23_PRIVATE_ACTIVATION_DIAGNOSTIC wallet_class=HISTORY native_receipt=EXACT_ONE native_stage=ACTIVATE native_class=STALE"
    );
    for (native, receipt) in [
        (SubmitNativeDiagnostic::None, "NONE"),
        (SubmitNativeDiagnostic::Unavailable, "UNAVAILABLE"),
        (
            SubmitNativeDiagnostic::UnavailableOrAmbiguous,
            "UNAVAILABLE_OR_AMBIGUOUS",
        ),
    ] {
        assert_eq!(
            private_submit_diagnostic(&WalletError::Io, native),
            format!(
                "S23_PRIVATE_SUBMIT_DIAGNOSTIC wallet_class=IO native_receipt={receipt} native_stage=NONE native_class=NONE"
            )
        );
    }
    for (stage, stage_class) in [
        (FailureStage::Current, "CURRENT"),
        (FailureStage::Publish, "PUBLISH"),
        (FailureStage::BeforeMaterialize, "BEFORE_MATERIALIZE"),
        (FailureStage::AfterMaterialize, "AFTER_MATERIALIZE"),
        (FailureStage::Activate, "ACTIVATE"),
        (FailureStage::Open, "OPEN"),
    ] {
        for (error, error_class) in [
            (PublicationError::Unavailable, "UNAVAILABLE"),
            (PublicationError::Guarded, "GUARDED"),
            (PublicationError::Stale, "STALE"),
            (PublicationError::Fork, "FORK"),
            (PublicationError::Protocol, "PROTOCOL"),
            (PublicationError::Permissions, "PERMISSIONS"),
            (PublicationError::Io, "IO"),
            (PublicationError::UnknownDecision, "UNKNOWN_DECISION"),
            (PublicationError::Historical, "HISTORICAL"),
        ] {
            assert_eq!(
                private_submit_diagnostic(
                    &WalletError::RecoveryGuarded,
                    SubmitNativeDiagnostic::ExactOne(stage, error),
                ),
                format!(
                    "S23_PRIVATE_SUBMIT_DIAGNOSTIC wallet_class=RECOVERY_GUARDED native_receipt=EXACT_ONE native_stage={stage_class} native_class={error_class}"
                )
            );
        }
    }
}
#[test]
fn private_submit_diagnostic_preserves_original_result_without_extra_work() {
    use std::cell::Cell;
    enum FakeResponse {
        Accepted,
    }
    let diagnostic_calls = Cell::new(0);
    let emit_calls = Cell::new(0);
    let result = map_private_submit_result(
        Ok(FakeResponse::Accepted),
        || {
            diagnostic_calls.set(diagnostic_calls.get() + 1);
            SubmitNativeDiagnostic::Unavailable
        },
        |_| emit_calls.set(emit_calls.get() + 1),
    );
    assert!(matches!(result, Ok(FakeResponse::Accepted)));
    assert_eq!((diagnostic_calls.get(), emit_calls.get()), (0, 0));
    for native in [
        SubmitNativeDiagnostic::None,
        SubmitNativeDiagnostic::Unavailable,
        SubmitNativeDiagnostic::UnavailableOrAmbiguous,
        SubmitNativeDiagnostic::ExactOne(FailureStage::Current, PublicationError::Stale),
    ] {
        let mut emitted = None;
        let result = map_private_submit_result::<FakeResponse>(
            Err(WalletError::RecoveryGuarded),
            || {
                diagnostic_calls.set(diagnostic_calls.get() + 1);
                native
            },
            |line| {
                emit_calls.set(emit_calls.get() + 1);
                emitted = Some(line);
            },
        );
        assert!(matches!(result, Err("S23_EXACT_PRIVATE_SUBMIT")));
        assert_eq!(
            emitted,
            Some(private_submit_diagnostic(
                &WalletError::RecoveryGuarded,
                native
            ))
        );
    }
    assert_eq!((diagnostic_calls.get(), emit_calls.get()), (4, 4));
}
#[test]
fn absolute_scenario_deadline_survives_startup_without_renewing_budget() {
    let sampled = Instant::now();
    let clock = 1_000_000_000_000u64;
    let end = clock + 90_000_000_000;
    let first = monotonic_deadline(end, clock, sampled, Duration::from_secs(3300)).unwrap();
    let after_startup = monotonic_deadline(
        end,
        clock + 30_000_000_000,
        sampled + Duration::from_secs(30),
        Duration::from_secs(3300),
    )
    .unwrap();
    assert_eq!(first, sampled + Duration::from_secs(90));
    assert_eq!(after_startup, first);
    assert!(monotonic_deadline(end, end, sampled, Duration::from_secs(3300)).is_err());
    assert!(monotonic_deadline(end, end + 1, sampled, Duration::from_secs(3300)).is_err());
    assert!(monotonic_deadline(end, clock, sampled, Duration::from_secs(80)).is_err());
}
#[test]
fn history_download_preserves_whole_scenario_deadline_scope() {
    let started = Instant::now();
    let scenario_end = started + Duration::from_secs(60);
    let _scope = protect::coordinator_request_scope(scenario_end);
    assert_eq!(
        capped_history_deadline(started, started + Duration::from_secs(1200)),
        scenario_end
    );
    assert_eq!(
        capped_history_deadline(
            started + Duration::from_secs(45),
            started + Duration::from_secs(1200)
        ),
        scenario_end
    );
}
#[test]
fn history_download_preserves_shorter_inclusion_deadline() {
    let started = Instant::now();
    let inclusion_end = started + Duration::from_secs(240);
    assert_eq!(
        capped_history_deadline(started, inclusion_end),
        inclusion_end
    );
    assert_eq!(
        capped_history_deadline(started, started + Duration::from_secs(1800)),
        started + Duration::from_secs(900)
    );
    let expired = started - Duration::from_nanos(1);
    assert_eq!(capped_history_deadline(started, expired), expired);
}
#[test]
fn selected09_snapshot_download_keeps_original_phase_end_without_rearming() {
    let started = Instant::now();
    let phase_end = started + Duration::from_secs(3600);
    assert_eq!(
        snapshot_history_deadline(started, phase_end, true),
        phase_end
    );
    assert_eq!(
        snapshot_history_deadline(started + Duration::from_secs(1500), phase_end, true),
        phase_end
    );
    assert_eq!(
        snapshot_history_deadline(started, phase_end, false),
        started + Duration::from_secs(900)
    );
    let earlier_parent = started + Duration::from_secs(1800);
    let _scope = protect::coordinator_request_scope(earlier_parent);
    assert_eq!(
        snapshot_history_deadline(started, phase_end, true),
        earlier_parent
    );
    assert_eq!(
        snapshot_history_deadline(started + Duration::from_secs(1600), phase_end, true),
        earlier_parent
    );
    assert_eq!(
        snapshot_history_deadline(started, phase_end, false),
        started + Duration::from_secs(900)
    );
    let expired = started - Duration::from_nanos(1);
    assert_eq!(snapshot_history_deadline(started, expired, true), expired);
}
#[test]
fn retained_outage_handoff_drops_all_old_leases_before_guarded_compare() {
    use std::{
        io::{Read, Write},
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join("writer.lock"));
            let _ = fs::remove_dir(&self.0);
        }
    }
    let root = Scratch(PathBuf::from(format!(
        "/tmp/cec-outage-handoff-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let path = root.0.join("writer.lock");
    let mut old = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    old.write_all(b"public-component-pending-state").unwrap();
    old.try_lock().unwrap();
    let first = Arc::new(old);
    let second = first.clone(); // Model the writer and protected-view leases.
    let probe = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert!(probe.try_lock().is_err());
    drop(probe);
    let guarded = guarded_outage_compare(
        (first, second),
        || {
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|_| "COMPONENT_OPEN")?;
            file.try_lock()
                .map_err(|_| "COMPONENT_OLD_LEASE_STILL_HELD")?;
            Ok(file)
        },
        |file| {
            let mut pending = vec![];
            file.read_to_end(&mut pending)
                .map_err(|_| "COMPONENT_READ")?;
            assert_eq!(pending, b"public-component-pending-state");
            let other = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            assert!(other.try_lock().is_err()); // Compare owns the new sole lease.
            Ok(())
        },
    )
    .unwrap();
    drop(guarded);
}
#[test]
fn private_resume_work_accepts_only_empty_private_precreated_child() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = std::env::temp_dir().join(format!(
        "cec-s23-private-work-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    new_dir(&root).unwrap();
    let work = root.join("wallet-completion");
    new_dir(&work).unwrap(); // Controller precreates only the mounted child.
    let inode = fs::symlink_metadata(&work).unwrap().ino();
    phase_work(&work).unwrap();
    assert_eq!(fs::symlink_metadata(&work).unwrap().ino(), inode);
    write_private_new(&work.join("retained-failure"), b"preserve").unwrap();
    assert_eq!(phase_work(&work), Err("S23_WORK_EMPTY"));
    assert_eq!(
        read_private(&work.join("retained-failure"), 8)
            .unwrap()
            .as_slice(),
        b"preserve"
    );
    let empty = root.join("wrong-mode");
    new_dir(&empty).unwrap();
    fs::set_permissions(&empty, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(phase_work(&empty).is_err());
    let link = root.join("link");
    symlink(&work, &link).unwrap();
    assert!(phase_work(&link).is_err());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn selected4_preprojection_reentry_preserves_existing_phase_data() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = std::env::temp_dir().join(format!(
        "cec-s23-selected-phase-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    new_dir(&root).unwrap();
    // Exercise the same directory boundary used by open_selected_retained_sender
    // twice with nonempty prior evidence and no saved signed projection. This
    // does not create a wallet or certify quarantine contents/current authority.
    for name in ["selected-history-admission", "selected-history-verifier"] {
        let phase = root.join(name);
        selected_phase_work(&phase, false).unwrap();
        let capture = phase.join("retained-capture");
        write_private_new(&capture, b"exact prior attempt DATA").unwrap();
        let directory_inode = fs::symlink_metadata(&phase).unwrap().ino();
        let capture_inode = fs::symlink_metadata(&capture).unwrap().ino();
        for _ in 0..2 {
            selected_phase_work(&phase, true).unwrap();
            assert_eq!(fs::symlink_metadata(&phase).unwrap().ino(), directory_inode);
            assert_eq!(fs::symlink_metadata(&capture).unwrap().ino(), capture_inode);
            assert_eq!(
                read_private(&capture, 100).unwrap().as_slice(),
                b"exact prior attempt DATA"
            );
        }
        assert!(selected_phase_work(&phase, false).is_err());
    }
    let quarantine = root.join("selected-history-admission/quarantine");
    assert!(!selected_phase_reentry(&quarantine, true).unwrap());
    new_dir(&quarantine).unwrap();
    // Even an incomplete existing directory selects checked reopen, whose
    // descriptor/store audit must refuse partial DATA; never exclusive import.
    assert!(selected_phase_reentry(&quarantine, true).unwrap());
    assert!(selected_phase_reentry(&quarantine, false).is_err());
    assert!(fs::read_dir(&quarantine).unwrap().next().is_none());
    let file = root.join("file");
    write_private_new(&file, b"inert").unwrap();
    assert!(selected_phase_work(&file, true).is_err());
    let link = root.join("link");
    symlink(&quarantine, &link).unwrap();
    assert!(selected_phase_work(&link, true).is_err());
    let dangling = root.join("dangling");
    symlink(root.join("absent"), &dangling).unwrap();
    assert!(selected_phase_work(&dangling, true).is_err());
    fs::set_permissions(&quarantine, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(selected_phase_reentry(&quarantine, true).is_err());
    assert!(!root.join("signed-projection.json").exists());
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn retained_flow_workspace_is_exact_and_default_is_unchanged() {
    let root = Path::new(SCOPE);
    let providers = root.join("p2");
    assert_eq!(
        selected_flow_work(root, &providers, None).unwrap(),
        root.join("s23-flow")
    );
    for name in [
        "s23-flow-03",
        "s23-flow-04",
        "s23-flow-05",
        "s23-flow-06",
        "s23-flow-07",
        "s23-flow-09",
        "s23-flow-11",
        "s23-flow-12",
        "s23-flow-13",
        "s23-flow-14",
    ] {
        let work = root.join(name);
        assert_eq!(
            selected_flow_work(root, &providers, Some(&work)).unwrap(),
            work
        );
        for other in ["p", "p3"] {
            assert!(selected_flow_work(root, &root.join(other), Some(&work)).is_err());
        }
    }
    for work in [
        root.join("s23-flow"),
        root.join("s23-flow-02"),
        root.join("s23-flow-08"),
        root.join("s23-flow-15"),
        root.join("s23-flow-14/extra"),
        root.join("s23-flow-06/extra"),
        root.join("s23-flow-05/extra"),
        root.join("s23-flow-04/extra"),
        root.join("r"),
        root.join("../s23-flow-03"),
    ] {
        assert!(selected_flow_work(root, &providers, Some(&work)).is_err());
    }
}
#[test]
fn fresh_rescue_flow_requires_exact_root_provider_and_upload_ack_mode() {
    let root = Path::new(RESCUE_SCOPE);
    let work = root.join("s23-flow-15");
    assert_eq!(
        selected_flow_work(root, &root.join("p"), Some(&work)).unwrap(),
        work
    );
    assert!(retained_bootstrap_layout(root, &root.join("p"), Some(&work), None).is_ok());
    assert!(retained_upload_only(root, &work));
    for provider in ["p2", "p3"] {
        assert!(selected_flow_work(root, &root.join(provider), Some(&work)).is_err());
    }
    for name in ["s23-flow", "s23-flow-14", "s23-flow-15/extra"] {
        assert!(selected_flow_work(root, &root.join("p"), Some(&root.join(name))).is_err());
    }
    assert!(!retained_upload_only(
        Path::new(SCOPE),
        &Path::new(SCOPE).join("s23-flow-15")
    ));
}
#[test]
fn rescue_retained_flow_and_three_frozen_bindings_are_exact() {
    let root = Path::new(RESCUE_SCOPE);
    let work = root.join("s23-flow-16");
    let mut retained = RetainedBootstrap {
        certificate: root.join("p/send/native-1/committed"),
        evidence: root.join("control/rescue-retained-01"),
        expected_pin_sha256: Some(hex::encode(digest(b"component-pin"))),
        financial_projection_sha256: Some(hex::encode(digest(b"component-projection"))),
        upload_manifest_sha256: Some(hex::encode(digest(b"component-manifest"))),
    };
    assert_eq!(
        selected_flow_work(root, &root.join("p"), Some(&work)).unwrap(),
        work
    );
    assert!(retained_bootstrap_layout(root, &root.join("p"), Some(&work), Some(&retained)).is_ok());
    assert!(retained_bootstrap_layout(root, &root.join("p"), Some(&work), None).is_err());
    assert!(
        retained_bootstrap_layout(root, &root.join("p2"), Some(&work), Some(&retained)).is_err()
    );
    assert!(
        retained_bootstrap_layout(
            root,
            &root.join("p"),
            Some(&root.join("s23-flow-15")),
            Some(&retained)
        )
        .is_err()
    );
    assert!(retained_upload_only(root, &work));
    retained_evidence_hashes(&retained, b"component-pin", b"component-projection").unwrap();
    admitted_upload_manifest(&retained, b"component-manifest").unwrap();
    assert!(admitted_upload_manifest(&retained, b"changed-manifest").is_err());
    retained.upload_manifest_sha256 = None;
    assert!(admitted_upload_manifest(&retained, b"component-manifest").is_err());
    retained.certificate = root.join("p2/send/native-1/committed");
    assert!(
        retained_bootstrap_layout(root, &root.join("p"), Some(&work), Some(&retained)).is_err()
    );
}
#[test]
fn rescue_complete_flow_requires_second_evidence_and_never_selects_upload_mode() {
    let root = Path::new(RESCUE_SCOPE);
    let work = root.join("s23-flow-17");
    let mut retained = RetainedBootstrap {
        certificate: root.join("p/send/native-1/committed"),
        evidence: root.join("control/rescue-retained-02"),
        expected_pin_sha256: Some(hex::encode(digest(b"same-original-pin"))),
        financial_projection_sha256: Some(hex::encode(digest(b"same-original-projection"))),
        upload_manifest_sha256: Some(hex::encode(digest(b"same-original-manifest"))),
    };
    assert_eq!(
        selected_flow_work(root, &root.join("p"), Some(&work)).unwrap(),
        work
    );
    assert!(retained_bootstrap_layout(root, &root.join("p"), Some(&work), Some(&retained)).is_ok());
    assert!(retained_bootstrap_layout(root, &root.join("p"), Some(&work), None).is_err());
    assert!(!retained_upload_only(root, &work));
    retained.evidence = root.join("control/rescue-retained-01");
    assert!(
        retained_bootstrap_layout(root, &root.join("p"), Some(&work), Some(&retained)).is_err()
    );
    retained.evidence = root.join("control/rescue-retained-02");
    assert!(
        retained_bootstrap_layout(
            root,
            &root.join("p"),
            Some(&root.join("s23-flow-16")),
            Some(&retained)
        )
        .is_err()
    );
    assert!(selected_flow_work(root, &root.join("p2"), Some(&work)).is_err());
}
#[test]
fn completion_status_hint_requires_exact_association_and_retains_refusal() {
    let tx = [7u8; 32];
    assert_eq!(
        completion_status_hint(Ok(serde_json::json!({"tx_id_hex":hex::encode(tx)})), tx,),
        ("ASSOCIATED", None)
    );
    assert_eq!(
        completion_status_hint(
            Ok(serde_json::json!({"tx_id_hex":hex::encode([8u8; 32])})),
            tx,
        ),
        ("ASSOCIATION_FAILED", None)
    );
    assert_eq!(
        completion_status_hint(Err(cec_api::Code::Unavailable), tx),
        ("API_ERROR", Some(19))
    );
}
#[test]
fn completion_workspace_requires_explicit_index_and_exact_rescue_root() {
    let root = Path::new(RESCUE_SCOPE);
    for index in [3, 4, 12] {
        let work = root.join(format!("s23-completion-{index:02}"));
        assert!(completion_layout(root, Some(&work), Some(index)).is_ok());
        assert!(completion_layout(root, Some(&work), Some(index + 1)).is_err());
        assert!(completion_layout(root, Some(&work), None).is_err());
        assert!(completion_layout(Path::new(SCOPE), Some(&work), Some(index)).is_err());
    }
    assert!(completion_layout(root, None, None).is_ok());
    assert!(completion_layout(root, None, Some(3)).is_err());
    assert!(completion_layout(root, Some(&root.join("s23-completion-02")), Some(2)).is_err());
    assert!(completion_layout(root, Some(&root.join("s23-completion-3")), Some(3)).is_err());
    assert!(completion_layout(root, Some(&root.join("s23-completion-03/extra")), Some(3)).is_err());
}
#[test]
fn pending_history_resume_reuses_verified_cut_without_new_tip_fetch() {
    let calls = std::cell::Cell::new(0);
    assert_eq!(
        initial_completion_history_tip(true, 42, || {
            calls.set(calls.get() + 1);
            Err("UNEXPECTED_NEW_TIP_FETCH")
        })
        .unwrap(),
        42
    );
    assert_eq!(calls.get(), 0);
    assert_eq!(
        initial_completion_history_tip(false, 42, || {
            calls.set(calls.get() + 1);
            Ok(43)
        })
        .unwrap(),
        43
    );
    assert_eq!(calls.get(), 1);
}
#[test]
fn pending_history_resume_is_native5_selected4_companion_only() {
    let root = Path::new(RESCUE_SCOPE);
    let candidate = serde_json::json!({"directory":root.join("p/send/native-5"),
        "statement_sha256":"66".repeat(32), "descriptor_sha256":"77".repeat(32),
        "archive_sha256":"88".repeat(32)});
    let value = serde_json::json!({
        "schema":"cec-pndr-s23-adapter-v1", "root":root, "lab_run":root.join("n"),
        "source":root.join("public"), "cases":root.join("devices"), "providers":root.join("p"),
        "factors":root.join("originals"), "blocks":root.join("public/wallet-blocks"),
        "engine_genesis":root.join("public/engine-genesis.json"), "engine_sha256_hex":"11".repeat(32),
        "config_sha256_hex":"22".repeat(32), "clock":root.join("clock"), "coordinator":root.join("p/c.sock"),
        "carrier":root.join("originals/transport.carrier"), "cold_destination":root.join("r"), "roles":{},
        "flow_work":root.join("s23-flow-17"), "completion_work":root.join("s23-completion-12"), "completion_index":12,
        "bootstrap_retained":{"certificate":root.join("p/send/native-1/committed"), "evidence":root.join("control/rescue-retained-02")},
        "selected_history_resume":{"directory":root.join("p/send/native-4"), "statement_sha256":"11".repeat(32),
            "descriptor_sha256":"22".repeat(32), "archive_sha256":"33".repeat(32), "committed_sha256":"44".repeat(32),
            "predecessor_failure":SELECTED_HISTORY4_FAILURE, "predecessor_failure_sha256":"55".repeat(32)},
        "selected4_completion":true, "pending_history_resume":candidate
    });
    let config: Config = serde_json::from_value(value.clone()).unwrap();
    assert!(
        config
            .pending_history_resume_layout("complete_retained_submission")
            .unwrap()
    );
    for phase in [
        "preflight",
        "receive",
        "cold",
        "verify_retained_history_candidate",
    ] {
        assert!(config.pending_history_resume_layout(phase).is_err());
    }
    for (key, input) in [
        ("selected4_completion", serde_json::json!(false)),
        ("selected_completion_tail", serde_json::json!(true)),
        ("selected_history_resume", serde_json::Value::Null),
        ("providers", serde_json::json!(root.join("p2"))),
        ("exact_history_resume", candidate.clone()),
    ] {
        let mut changed = value.clone();
        changed[key] = input;
        let config: Config = serde_json::from_value(changed).unwrap();
        assert!(
            config
                .pending_history_resume_layout("complete_retained_submission")
                .is_err(),
            "{key}"
        );
    }
    let mut changed = value.clone();
    changed["pending_history_resume"]["directory"] =
        serde_json::json!(root.join("p/send/native-6"));
    let config: Config = serde_json::from_value(changed).unwrap();
    assert!(
        config
            .pending_history_resume_layout("complete_retained_submission")
            .is_err()
    );
    for key in ["statement_sha256", "descriptor_sha256", "archive_sha256"] {
        let mut changed = value.clone();
        changed["pending_history_resume"][key] = serde_json::json!("invalid");
        let config: Config = serde_json::from_value(changed).unwrap();
        assert!(
            config
                .pending_history_resume_layout("complete_retained_submission")
                .is_err()
        );
    }
    let mut historical = value;
    historical
        .as_object_mut()
        .unwrap()
        .remove("pending_history_resume");
    let config: Config = serde_json::from_value(historical).unwrap();
    assert!(
        !config
            .pending_history_resume_layout("complete_retained_submission")
            .unwrap()
    );
}
#[test]
fn pending_history_resume_pin_reader_preserves_exact_data_and_refuses_changed_pins() {
    let root = std::env::temp_dir().join(format!(
        "cec-history-pin-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    new_dir(&root).unwrap();
    let candidate = ExactHistoryResume {
        directory: root.clone(),
        statement_sha256: hex::encode(digest(b"statement")),
        descriptor_sha256: hex::encode(digest(b"descriptor")),
        archive_sha256: hex::encode(digest(b"archive")),
    };
    for (leaf, pin) in [
        ("statement", &candidate.statement_sha256),
        ("descriptor", &candidate.descriptor_sha256),
        ("archive", &candidate.archive_sha256),
    ] {
        let path = root.join(leaf);
        write_private_new(&path, leaf.as_bytes()).unwrap();
        let inode = fs::symlink_metadata(&path).unwrap().ino();
        for _ in 0..2 {
            assert_eq!(
                read_history_resume_pin(&candidate, leaf, 100, pin)
                    .unwrap()
                    .as_slice(),
                leaf.as_bytes()
            );
        }
        assert_eq!(
            read_history_resume_pin(&candidate, leaf, 100, &"00".repeat(32)).unwrap_err(),
            "S23_EXACT_HISTORY_PIN"
        );
        assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), inode);
        assert_eq!(
            read_private(&path, 100).unwrap().as_slice(),
            leaf.as_bytes()
        );
    }
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn exact_history_statement_rejects_changed_parent_pair_and_kind() {
    use cec_core::pndr_publication::{Closure, Statement};
    let mut statement = Statement {
        capacity: CAPACITY,
        pair: [1; 32],
        request: [2; 32],
        kind: PUBLISH,
        generation: 1,
        session: [3; 32],
        native: NativeBinding {
            parent: [4; 32],
            head: [5; 32],
            private_manifest: [6; 32],
            public_record: [7; 32],
            command: [8; 32],
            command_kind: 2,
            archive_digest: [9; 32],
            archive_length: 1,
        },
        intents: [[0; 140]; 2],
        closure: std::array::from_fn(|_| Closure {
            root: [0; 140],
            members: vec![],
            sets: vec![],
        }),
        expected: [[0; 112]; 2],
        next_session: [0; 32],
        next_grants: [[0; 32]; 2],
    };
    exact_history_statement_matches(&statement, [1; 32], [4; 32]).unwrap();
    assert!(exact_history_statement_matches(&statement, [2; 32], [4; 32]).is_err());
    assert!(exact_history_statement_matches(&statement, [1; 32], [5; 32]).is_err());
    statement.native.command_kind = 1;
    assert!(exact_history_statement_matches(&statement, [1; 32], [4; 32]).is_err());
    statement.native.command_kind = 2;
    statement.kind = cec_core::pndr_publication::FENCE;
    assert!(exact_history_statement_matches(&statement, [1; 32], [4; 32]).is_err());
}
#[test]
fn exact_history_resume_config_is_fixed_native2_and_submit_or_data_audit_only() {
    let root = Path::new(RESCUE_SCOPE);
    let mut candidate = ExactHistoryResume {
        directory: root.join("p/send/native-2"),
        statement_sha256: "11".repeat(32),
        descriptor_sha256: "22".repeat(32),
        archive_sha256: "33".repeat(32),
    };
    for phase in [
        "complete_retained_submission",
        "verify_retained_history_candidate",
    ] {
        exact_history_resume_layout(root, &root.join("p"), true, phase, &candidate).unwrap();
    }
    for phase in [
        "cold",
        "receive",
        "preflight",
        "verify_bootstrap_retained_complete",
        "flow",
    ] {
        assert!(
            exact_history_resume_layout(root, &root.join("p"), true, phase, &candidate).is_err()
        );
    }
    assert!(
        exact_history_resume_layout(
            root,
            &root.join("p2"),
            true,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
    assert!(
        exact_history_resume_layout(
            root,
            &root.join("p"),
            false,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
    candidate.directory = root.join("p/send/native-3");
    assert!(
        exact_history_resume_layout(
            root,
            &root.join("p"),
            true,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
    candidate.directory = root.join("p/send/native-2");
    candidate.archive_sha256 = "not-a-hash".into();
    assert!(
        exact_history_resume_layout(
            root,
            &root.join("p"),
            true,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
}
#[test]
fn exact_history_resume_config_rejects_checkpoint_and_unknown_authority_fields() {
    let value = serde_json::json!({
        "directory":Path::new(RESCUE_SCOPE).join("p/send/native-2"),
        "statement_sha256":"11".repeat(32), "descriptor_sha256":"22".repeat(32),
        "archive_sha256":"33".repeat(32), "height":123
    });
    assert!(serde_json::from_value::<ExactHistoryResume>(value).is_err());
}
#[test]
fn selected_history_config_has_no_old_mode_or_cold_fallback() {
    let root = Path::new(RESCUE_SCOPE);
    let mut candidate = SelectedHistoryResume {
        directory: root.join("p/send/native-2"),
        statement_sha256: "11".repeat(32),
        descriptor_sha256: "22".repeat(32),
        archive_sha256: "33".repeat(32),
        committed_sha256: "44".repeat(32),
        predecessor_failure: PathBuf::from(SELECTED_HISTORY_FAILURE),
        predecessor_failure_sha256: "55".repeat(32),
    };
    for phase in [
        "verify_selected_history_candidate",
        "complete_retained_submission",
    ] {
        selected_history_resume_layout(root, &root.join("p"), Some(9), true, phase, &candidate)
            .unwrap();
    }
    for phase in [
        "verify_bootstrap_retained_complete",
        "verify_retained_history_candidate",
        "flow",
        "cold",
        "receive",
    ] {
        assert!(
            selected_history_resume_layout(root, &root.join("p"), Some(9), true, phase, &candidate)
                .is_err()
        );
    }
    assert!(
        selected_history_resume_layout(
            root,
            &root.join("p"),
            Some(8),
            true,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
    assert!(
        selected_history_resume_layout(
            root,
            &root.join("p2"),
            Some(9),
            true,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
    candidate.directory = root.join("p/send/native-1");
    assert!(
        selected_history_resume_layout(
            root,
            &root.join("p"),
            Some(9),
            true,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
    candidate.directory = root.join("p/send/native-2");
    candidate.committed_sha256.clear();
    assert!(
        selected_history_resume_layout(
            root,
            &root.join("p"),
            Some(9),
            true,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
    assert!(history_resume_modes(true, true).is_err());
    history_resume_modes(false, true).unwrap();
    history_resume_modes(true, false).unwrap();
}
#[test]
fn selected_history_binding_rejects_old_head_wrong_private_public_and_parent() {
    let binding = NativeBinding {
        parent: [1; 32],
        head: [2; 32],
        private_manifest: [3; 32],
        public_record: [4; 32],
        command: [5; 32],
        command_kind: 2,
        archive_digest: [6; 32],
        archive_length: 1,
    };
    selected_binding_matches([2; 32], [3; 32], [4; 32], [1; 32], &binding).unwrap();
    for (head, private, public, parent) in [
        ([1; 32], [3; 32], [4; 32], [1; 32]),
        ([2; 32], [9; 32], [4; 32], [1; 32]),
        ([2; 32], [3; 32], [9; 32], [1; 32]),
        ([2; 32], [3; 32], [4; 32], [9; 32]),
    ] {
        assert!(selected_binding_matches(head, private, public, parent, &binding).is_err());
    }
    let mut wrong = binding.clone();
    wrong.command_kind = 3;
    assert!(selected_binding_matches([2; 32], [3; 32], [4; 32], [1; 32], &wrong).is_err());
}
#[test]
fn selected_history_failure_binding_rejects_other_stage_or_prior_payment_attempt() {
    let mut value = serde_json::json!({
        "schema":"cec-pndr-s23-exact-history-reopen-failure-v1", "status":"FAIL",
        "continuation_index":8, "runtime_revision":5, "exact_stage":"S23_EXACT_HISTORY_REOPEN_AUTHORITY",
        "exact_candidate_committed_file_present":true,
        "payment_markers":{"authenticated-receipt":false,"complete":false,"reconciliation.json":false,
            "retry-attempted":false,"retry-response.json":false}
    });
    selected_history_failure(&value).unwrap();
    value["payment_markers"]["retry-attempted"] = serde_json::json!(true);
    assert!(selected_history_failure(&value).is_err());
    value["payment_markers"]["retry-attempted"] = serde_json::json!(false);
    value["exact_stage"] = serde_json::json!("SOME_OTHER_STAGE");
    assert!(selected_history_failure(&value).is_err());
}
#[test]
fn selected_history3_config_requires_explicit_locator_new_failure_and_later_index() {
    let root = Path::new(RESCUE_SCOPE);
    let mut candidate = SelectedHistoryResume {
        directory: root.join("p/send/native-3"),
        statement_sha256: "11".repeat(32),
        descriptor_sha256: "22".repeat(32),
        archive_sha256: "33".repeat(32),
        committed_sha256: "44".repeat(32),
        predecessor_failure: PathBuf::from(SELECTED_HISTORY3_FAILURE),
        predecessor_failure_sha256: "55".repeat(32),
    };
    for phase in [
        "verify_selected_history_candidate",
        "complete_retained_submission",
    ] {
        selected_history_resume_layout(root, &root.join("p"), Some(10), true, phase, &candidate)
            .unwrap();
    }
    assert_eq!(selected_history_ordinal(root, &candidate).unwrap(), 3);
    for phase in ["receive", "cold", "verify_bootstrap_retained_complete"] {
        assert!(
            selected_history_resume_layout(
                root,
                &root.join("p"),
                Some(10),
                true,
                phase,
                &candidate
            )
            .is_err()
        );
    }
    assert!(
        selected_history_resume_layout(
            root,
            &root.join("p"),
            Some(9),
            true,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
    candidate.predecessor_failure = PathBuf::from(SELECTED_HISTORY_FAILURE);
    assert!(
        selected_history_resume_layout(
            root,
            &root.join("p"),
            Some(10),
            true,
            "complete_retained_submission",
            &candidate
        )
        .is_err()
    );
    candidate.directory = root.join("p/send/native-2");
    selected_history_resume_layout(
        root,
        &root.join("p"),
        Some(9),
        true,
        "complete_retained_submission",
        &candidate,
    )
    .unwrap();
    candidate.directory = root.join("p/send/native-5");
    assert!(selected_history_ordinal(root, &candidate).is_err());
}
#[test]
fn selected_history3_failure_requires_authenticated_reconciliation_without_retry() {
    let mut value = serde_json::json!({
        "schema":"cec-pndr-s23-post-reconciliation-discovery-failure-v1", "status":"FAIL",
        "continuation_index":9, "runtime_revision":6, "exact_stage":"S19_ORIGINAL_DISCOVERY",
        "selected2_authority_activation":"PASS_ACTUAL_MARKER",
        "normal_next_history_certificate_present":true, "normal_next_history_statement_present":true,
        "reconciliation":{"history_authenticated":true, "exact_payment_applied":false, "submission_attempted":false},
        "payment_markers":{"authenticated-receipt":false, "complete":false, "reconciliation.json":true,
            "retry-attempted":false, "retry-response.json":false}
    });
    selected_history3_failure(&value).unwrap();
    assert!(selected_history_failure(&value).is_err());
    for (section, key) in [
        ("reconciliation", "submission_attempted"),
        ("payment_markers", "retry-attempted"),
    ] {
        value[section][key] = serde_json::json!(true);
        assert!(selected_history3_failure(&value).is_err());
        value[section][key] = serde_json::json!(false);
    }
    value["normal_next_history_certificate_present"] = serde_json::json!(false);
    assert!(selected_history3_failure(&value).is_err());
}
#[test]
fn selected_history4_config_is_data_and_scope_probe_only() {
    let root = Path::new(RESCUE_SCOPE);
    let mut candidate = SelectedHistoryResume {
        directory: root.join("p/send/native-4"),
        statement_sha256: "11".repeat(32),
        descriptor_sha256: "22".repeat(32),
        archive_sha256: "33".repeat(32),
        committed_sha256: "44".repeat(32),
        predecessor_failure: PathBuf::from(SELECTED_HISTORY4_FAILURE),
        predecessor_failure_sha256: "55".repeat(32),
    };
    for phase in [
        "verify_selected_history_candidate",
        "probe_selected_history_scope",
    ] {
        selected_history_resume_layout(root, &root.join("p"), Some(11), true, phase, &candidate)
            .unwrap();
    }
    for phase in [
        "complete_retained_submission",
        "receive",
        "cold",
        "preflight",
        "probe_bootstrap_retained_complete",
    ] {
        assert!(
            selected_history_resume_layout(
                root,
                &root.join("p"),
                Some(11),
                true,
                phase,
                &candidate
            )
            .is_err()
        );
    }
    assert!(
        selected_history_resume_layout(
            root,
            &root.join("p"),
            Some(10),
            true,
            "verify_selected_history_candidate",
            &candidate
        )
        .is_err()
    );
    candidate.predecessor_failure = PathBuf::from(SELECTED_HISTORY3_FAILURE);
    assert!(
        selected_history_resume_layout(
            root,
            &root.join("p"),
            Some(11),
            true,
            "verify_selected_history_candidate",
            &candidate
        )
        .is_err()
    );
}
#[test]
fn selected_history4_financial_completion_requires_explicit_separate_mode() {
    let root = Path::new(RESCUE_SCOPE);
    let mut candidate = SelectedHistoryResume {
        directory: root.join("p/send/native-4"),
        statement_sha256: "11".repeat(32),
        descriptor_sha256: "22".repeat(32),
        archive_sha256: "33".repeat(32),
        committed_sha256: "44".repeat(32),
        predecessor_failure: PathBuf::from(SELECTED_HISTORY4_FAILURE),
        predecessor_failure_sha256: "55".repeat(32),
    };
    selected_history_resume_layout_mode(
        root,
        &root.join("p"),
        Some(11),
        true,
        "complete_retained_submission",
        &candidate,
        true,
    )
    .unwrap();
    assert!(
        selected_history_resume_layout_mode(
            root,
            &root.join("p"),
            Some(11),
            true,
            "complete_retained_submission",
            &candidate,
            false
        )
        .is_err()
    );
    for phase in [
        "verify_selected_history_candidate",
        "probe_selected_history_scope",
        "receive",
        "cold",
        "preflight",
    ] {
        assert!(
            selected_history_resume_layout_mode(
                root,
                &root.join("p"),
                Some(11),
                true,
                phase,
                &candidate,
                true
            )
            .is_err()
        );
    }
    for (providers, index, retained) in [
        (root.join("p2"), Some(11), true),
        (root.join("p"), Some(10), true),
        (root.join("p"), Some(11), false),
    ] {
        assert!(
            selected_history_resume_layout_mode(
                root,
                &providers,
                index,
                retained,
                "complete_retained_submission",
                &candidate,
                true
            )
            .is_err()
        );
    }
    candidate.directory = root.join("p/send/native-3");
    assert!(
        selected_history_resume_layout_mode(
            root,
            &root.join("p"),
            Some(11),
            true,
            "complete_retained_submission",
            &candidate,
            true
        )
        .is_err()
    );
}
#[test]
fn selected4_completion_preserves_ordinary_limits_and_caps_inclusion_by_parent() {
    assert_eq!(completion_parent_seconds(false), 3300);
    assert_eq!(completion_parent_seconds(true), 21600);
    let start = Instant::now();
    let parent = start + Duration::from_secs(21600);
    assert_eq!(
        inclusion_deadline(start, parent, false),
        start + Duration::from_secs(240)
    );
    assert_eq!(
        inclusion_deadline(start, parent, true),
        start + Duration::from_secs(3600)
    );
    let earlier = start + Duration::from_secs(60);
    assert_eq!(inclusion_deadline(start, earlier, true), earlier);
    let _scope = protect::coordinator_request_scope(earlier);
    let _nested = protect::coordinator_request_scope(inclusion_deadline(start, parent, true));
    assert_eq!(protect::coordinator_parent_deadline(), Some(earlier));
    assert_eq!(completion_tail_seconds(false, false), 1200);
    assert_eq!(completion_tail_seconds(false, true), 3600);
    assert_eq!(completion_tail_seconds(true, false), 1800);
    assert_eq!(completion_tail_seconds(true, true), 7200);
}
#[test]
fn selected_completion_tail_has_no_selected_wallet_or_answer_inputs() {
    let root = Path::new(RESCUE_SCOPE);
    let value = serde_json::json!({
        "schema":"cec-pndr-s23-adapter-v1", "root":root, "lab_run":root.join("n"),
        "source":root.join("public"), "cases":root.join("r"), "providers":root.join("p"),
        "factors":root.join("originals"), "blocks":root.join("r/wallet-blocks"),
        "engine_genesis":root.join("public/engine-genesis.json"),
        "engine_sha256_hex":"11".repeat(32), "config_sha256_hex":"22".repeat(32),
        "clock":root.join("clock"), "coordinator":root.join("s/c.sock"),
        "carrier":root.join("originals/transport.carrier"), "cold_destination":root.join("r"),
        "roles":{}, "selected_completion_tail":true
    });
    let cold: Config = serde_json::from_value(value.clone()).unwrap();
    assert!(cold.selected_completion_tail_layout("cold").unwrap());
    let mut exact: Config = serde_json::from_value(value.clone()).unwrap();
    exact.selected_exact_public_history = true;
    assert!(exact.selected_completion_tail_layout("cold").is_err());
    exact.cases = root.join("r22");
    exact.blocks = root.join("r22/wallet-blocks");
    exact.cold_destination = root.join("r22");
    assert!(exact.selected_completion_tail_layout("cold").unwrap());
    assert!(exact.selected_completion_tail_layout("receive").is_err());
    for phase in [
        "receive",
        "complete_retained_submission",
        "preflight",
        "probe_selected_history_scope",
    ] {
        assert!(cold.selected_completion_tail_layout(phase).is_err());
    }
    let mut receive: Config = serde_json::from_value(value.clone()).unwrap();
    receive.cases = root.join("devices");
    receive.blocks = root.join("public/wallet-blocks");
    receive.coordinator = root.join("p/c.sock");
    assert!(receive.selected_completion_tail_layout("receive").unwrap());
    let selected = serde_json::json!({
        "directory":root.join("p/send/native-4"), "statement_sha256":"11".repeat(32),
        "descriptor_sha256":"22".repeat(32), "archive_sha256":"33".repeat(32),
        "committed_sha256":"44".repeat(32), "predecessor_failure":SELECTED_HISTORY4_FAILURE,
        "predecessor_failure_sha256":"55".repeat(32)
    });
    for (key, input) in [
        ("selected4_completion", serde_json::json!(true)),
        ("flow_work", serde_json::json!(root.join("s23-flow-17"))),
        (
            "completion_work",
            serde_json::json!(root.join("s23-completion-11")),
        ),
        ("completion_index", serde_json::json!(11)),
        ("selected_history_resume", selected),
        (
            "exact_history_resume",
            serde_json::json!({"directory":root.join("p/send/native-2"),
            "statement_sha256":"11".repeat(32), "descriptor_sha256":"22".repeat(32), "archive_sha256":"33".repeat(32)}),
        ),
        (
            "bootstrap_retained",
            serde_json::json!({"certificate":root.join("p/send/native-1/committed"),
            "evidence":root.join("control/rescue-retained-02")}),
        ),
    ] {
        let mut changed = value.clone();
        changed[key] = input;
        let config: Config = serde_json::from_value(changed).unwrap();
        assert!(
            config.selected_completion_tail_layout("cold").is_err(),
            "{key}"
        );
    }
}
#[test]
fn selected09_data_audit_uses_distinct_path_and_rejects_financial_or_tail_modes() {
    let root = Path::new(RESCUE_SCOPE);
    let mut c: Config = serde_json::from_value(serde_json::json!({
        "schema":"cec-pndr-s23-adapter-v1", "root":root, "lab_run":root.join("n"),
        "source":root.join("public"), "cases":root.join("devices"), "providers":root.join("p"),
        "factors":root.join("originals"), "blocks":root.join("public/wallet-blocks"),
        "engine_genesis":root.join("public/engine-genesis.json"), "engine_sha256_hex":"11".repeat(32),
        "config_sha256_hex":"22".repeat(32), "clock":root.join("clock"), "coordinator":root.join("p/c.sock"),
        "carrier":root.join("originals/transport.carrier"), "cold_destination":root.join("r"), "roles":{},
        "flow_work":root.join("s23-flow-17"), "completion_work":root.join("s23-completion-11"), "completion_index":11,
        "bootstrap_retained":{"certificate":root.join("p/send/native-1/committed"), "evidence":root.join("control/rescue-retained-02")},
        "selected_history_resume":{"directory":root.join("p/send/native-4"), "statement_sha256":"11".repeat(32),
            "descriptor_sha256":"22".repeat(32), "archive_sha256":"33".repeat(32), "committed_sha256":"44".repeat(32),
            "predecessor_failure":SELECTED_HISTORY4_FAILURE, "predecessor_failure_sha256":"55".repeat(32)}
    })).unwrap();
    assert_eq!(
        selected_history_audit_path(&c, false).unwrap(),
        root.join("s23-completion-selected-audit-11")
    );
    assert_eq!(
        selected_history_audit_path(&c, true).unwrap(),
        root.join("s23-completion-selected-audit-11-r09")
    );
    c.selected4_completion = true;
    assert!(selected_history_audit_path(&c, true).is_err());
    c.selected4_completion = false;
    c.selected_completion_tail = true;
    assert!(selected_history_audit_path(&c, true).is_err());
    c.selected_completion_tail = false;
    c.selected_history_resume.as_mut().unwrap().directory = root.join("p/send/native-3");
    assert!(selected_history_audit_path(&c, true).is_err());
}
#[test]
fn selected_history4_failure_preserves_no_retry_boundary() {
    let mut value = serde_json::json!({
        "schema":"cec-pndr-s23-post-reconciliation-scope-discovery-failure-v1", "status":"FAIL",
        "continuation_index":10,"runtime_revision":7,"exact_stage":"S19_SCOPE_DISCOVERY",
        "normal_next_history_certificate_present":true,"normal_next_history_statement_present":true,
        "reconciliation":{"history_authenticated":true,"exact_payment_applied":false,"submission_attempted":false},
        "payment_markers":{"reconciliation.json":true,"authenticated-receipt":false,"complete":false,"retry-attempted":false,"retry-response.json":false}
    });
    selected_history4_failure(&value).unwrap();
    assert!(selected_history3_failure(&value).is_err());
    value["payment_markers"]["retry-response.json"] = serde_json::json!(true);
    assert!(selected_history4_failure(&value).is_err());
    value["payment_markers"]["retry-response.json"] = serde_json::json!(false);
    value["exact_stage"] = serde_json::json!("S19_ORIGINAL_DISCOVERY");
    assert!(selected_history4_failure(&value).is_err());
}
#[test]
fn selected_history3_chain_requires_exact_intermediate_and_signed_contiguous_cuts() {
    use cec_core::pndr_publication as wire;
    use ed25519_dalek::{Signer, SigningKey};
    let keys = [
        SigningKey::from_bytes(&[1; 32]),
        SigningKey::from_bytes(&[2; 32]),
    ];
    let pair = Pair {
        capacity: CAPACITY,
        original: [9; 160],
        domains: [0usize, 1].map(|i| wire::Domain {
            service: [i as u8 + 1; 32],
            key: keys[i].verifying_key().to_bytes(),
            enrollment: [i as u8 + 3; 32],
        }),
    };
    let mut previous = [pair.identity().unwrap(); 2];
    let mut revisions = [0u64; 2];
    let mut certificate = |ordinal: u8, parent: u8, session: u8| {
        let members = [[1; 140], [2; 140]];
        let statement = wire::Statement {
            capacity: CAPACITY,
            pair: pair.identity().unwrap(),
            request: [ordinal; 32],
            kind: PUBLISH,
            generation: 1,
            session: [session; 32],
            native: NativeBinding {
                parent: [parent; 32],
                head: [ordinal; 32],
                private_manifest: [ordinal + 10; 32],
                public_record: [ordinal + 20; 32],
                command: [ordinal + 30; 32],
                command_kind: if ordinal == 1 {
                    3
                } else if ordinal == 6 {
                    1
                } else {
                    2
                },
                archive_digest: [ordinal + 40; 32],
                archive_length: 1,
            },
            intents: members,
            closure: [0usize, 1].map(|i| wire::Closure {
                root: members[i],
                members: vec![members[i]],
                sets: vec![[i as u8 + 1; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        let mut records: Vec<Vec<u8>> = Vec::new();
        for (index, (phase, domain)) in [
            (wire::PREPARED_A, 0usize),
            (wire::PREPARED_B, 1),
            (wire::COMMIT, 0),
            (wire::RESOLVED_COMMIT, 1),
            (wire::SETTLED_COMMIT, 0),
        ]
        .into_iter()
        .enumerate()
        {
            revisions[domain] += 1;
            let fields = wire::RecordFields {
                pair: pair.identity().unwrap(),
                request: statement.request,
                statement: statement.identity().unwrap(),
                revision: revisions[domain],
                previous: previous[domain],
                peer_record: if index == 0 {
                    [0; 32]
                } else {
                    wire::digest(&records[index - 1])
                },
                phase,
                domain: domain as u8,
            };
            let mut raw = fields.body().unwrap();
            raw.extend(keys[domain].sign(&wire::signature_message(&raw)).to_bytes());
            previous[domain] = wire::digest(&raw);
            records.push(raw);
        }
        let statement = statement.encode().unwrap();
        let mut raw = (statement.len() as u32).to_be_bytes().to_vec();
        raw.extend(statement);
        raw.push(5);
        for record in records {
            raw.extend((record.len() as u32).to_be_bytes());
            raw.extend(record);
        }
        recovery::committed(&raw, &pair).unwrap()
    };
    let original = certificate(1, 0, 4);
    let middle = certificate(2, 1, 4);
    let selected = certificate(3, 2, 4);
    selected_history3_chain(&pair, &original, &middle, &selected).unwrap();
    let fourth = certificate(4, 3, 4);
    selected_history4_chain(&pair, &original, &middle, &selected, &fourth).unwrap();
    assert!(selected_history4_chain(&pair, &original, &middle, &selected, &selected).is_err());
    assert!(selected_history4_chain(&pair, &original, &middle, &fourth, &selected).is_err());
    assert!(selected_history3_chain(&pair, &original, &selected, &middle).is_err());
    assert!(selected_history3_chain(&pair, &original, &middle, &middle).is_err());
    // Each later certificate is individually authentic, but cannot replace the
    // exact intermediate or selected record cut of this retained chain.
    let fork = certificate(3, 1, 4);
    assert!(selected_history3_chain(&pair, &original, &middle, &fork).is_err());
    let disconnected_cut = certificate(3, 2, 4);
    assert!(selected_history3_chain(&pair, &original, &middle, &disconnected_cut).is_err());
    let other_epoch = certificate(3, 2, 5);
    assert!(selected_history3_chain(&pair, &original, &middle, &other_epoch).is_err());
    // Re-entry follows authenticated native parents beyond the selected4
    // history prefix, including an atomic private terminal publication.
    let fifth = certificate(5, 4, 4);
    let terminal = certificate(6, 5, 4);
    let ancestor = fourth.statement().native.clone();
    let current = terminal.statement().native.clone();
    let mut history = vec![original, middle, selected, fourth, fifth];
    // Same immutable config after a downstream interruption recognizes native5
    // itself and its later atomic completion, rather than replaying its DATA
    // against a parent which is no longer the selected head.
    let pending = history[4].statement().clone();
    for selected in [history[4].statement(), terminal.statement()] {
        pending_history_installed_binding(&pending, &history[4], selected, &history).unwrap();
        initial_completion_history_tip(true, 42, || Err("CONSUMED_HISTORY_REPEATED")).unwrap();
    }
    assert!(
        pending_history_installed_binding(&pending, &history[3], terminal.statement(), &history)
            .is_err()
    );
    assert!(
        pending_history_installed_binding(
            &pending,
            &history[4],
            terminal.statement(),
            &history[..4]
        )
        .is_err()
    );
    let mut changed = pending.clone();
    changed.native.archive_digest = [99; 32];
    assert!(
        pending_history_installed_binding(&changed, &history[4], terminal.statement(), &history)
            .is_err()
    );
    let mut changed_current = terminal.statement().clone();
    changed_current.session = [99; 32];
    assert!(
        pending_history_installed_binding(&pending, &history[4], &changed_current, &history)
            .is_err()
    );
    completion_descendant(&current, &history, &ancestor).unwrap();
    assert!(completion_descendant(&current, &history[..4], &ancestor).is_err());
    let mut wrong_parent = current.clone();
    wrong_parent.parent = [99; 32];
    assert!(completion_descendant(&wrong_parent, &history, &ancestor).is_err());
    let mut wrong_ancestor = ancestor.clone();
    wrong_ancestor.archive_digest = [99; 32];
    assert!(completion_descendant(&current, &history, &wrong_ancestor).is_err());
    history.push(certificate(5, 2, 4));
    assert!(completion_descendant(&current, &history, &ancestor).is_err());
}
#[test]
fn selected_history_certificate_requires_all_five_authenticated_phases() {
    use cec_core::pndr_publication as wire;
    use ed25519_dalek::{Signer, SigningKey};
    let keys = [
        SigningKey::from_bytes(&[1; 32]),
        SigningKey::from_bytes(&[2; 32]),
    ];
    let pair = Pair {
        capacity: CAPACITY,
        original: [9; 160],
        domains: [0usize, 1].map(|i| wire::Domain {
            service: [i as u8 + 1; 32],
            key: keys[i].verifying_key().to_bytes(),
            enrollment: [i as u8 + 3; 32],
        }),
    };
    let members = [[1; 140], [2; 140]];
    let statement = wire::Statement {
        capacity: CAPACITY,
        pair: pair.identity().unwrap(),
        request: [3; 32],
        kind: PUBLISH,
        generation: 1,
        session: [4; 32],
        native: NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [5; 32],
            command_kind: 2,
            archive_digest: [6; 32],
            archive_length: 1,
        },
        intents: members,
        closure: [0usize, 1].map(|i| wire::Closure {
            root: members[i],
            members: vec![members[i]],
            sets: vec![[i as u8 + 1; 64]],
        }),
        expected: [[0; 112]; 2],
        next_session: [0; 32],
        next_grants: [[0; 32]; 2],
    };
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut previous = [pair.identity().unwrap(); 2];
    let mut revisions = [0u64; 2];
    for (index, (phase, domain)) in [
        (wire::PREPARED_A, 0usize),
        (wire::PREPARED_B, 1),
        (wire::COMMIT, 0),
        (wire::RESOLVED_COMMIT, 1),
        (wire::SETTLED_COMMIT, 0),
    ]
    .into_iter()
    .enumerate()
    {
        revisions[domain] += 1;
        let fields = wire::RecordFields {
            pair: pair.identity().unwrap(),
            request: statement.request,
            statement: statement.identity().unwrap(),
            revision: revisions[domain],
            previous: previous[domain],
            peer_record: if index == 0 {
                [0; 32]
            } else {
                wire::digest(&records[index - 1])
            },
            phase,
            domain: domain as u8,
        };
        let mut raw = fields.body().unwrap();
        raw.extend(keys[domain].sign(&wire::signature_message(&raw)).to_bytes());
        previous[domain] = wire::digest(&raw);
        records.push(raw);
    }
    let encode = |records: &[Vec<u8>]| {
        let statement = statement.encode().unwrap();
        let mut raw = (statement.len() as u32).to_be_bytes().to_vec();
        raw.extend(statement);
        raw.push(records.len() as u8);
        for record in records {
            raw.extend((record.len() as u32).to_be_bytes());
            raw.extend(record);
        }
        raw
    };
    recovery::committed(&encode(&records), &pair).unwrap();
    assert!(recovery::committed(&encode(&records[..4]), &pair).is_err());
    let last = records[4].len() - 1;
    records[4][last] ^= 1;
    assert!(recovery::committed(&encode(&records), &pair).is_err());
}
#[test]
fn complete_probe_second_refresh_failure_never_inherits_first_success() {
    let mut calls = 0;
    assert_eq!(
        refresh_complete_twice(|| {
            calls += 1;
            if calls == 2 { Err("SECOND") } else { Ok(17) }
        }),
        Err("S23_COMPLETE_PROBE_SECOND_REFRESH")
    );
    assert_eq!(calls, 2);
    calls = 0;
    assert_eq!(
        refresh_complete_twice::<()>(|| {
            calls += 1;
            Err("FIRST")
        }),
        Err("S23_COMPLETE_PROBE_FIRST_REFRESH")
    );
    assert_eq!(calls, 1);
    calls = 0;
    refresh_complete_twice(|| {
        calls += 1;
        Ok(calls)
    })
    .unwrap();
    assert_eq!(calls, 2);
}
#[test]
fn complete_diagnostic_reuse_preserves_historical_absence_without_new_capture_claim() {
    let binding = RescueCorpusBinding {
        schema: "cec-pndr-s23-rescue-corpus-binding-v1".into(),
        original_capture: "ABSENT_AT_OWNER_PATH".into(),
        legacy_parent_capture: "CONTROLLER_FIXED_LEAF_ABSENCE_CHECK_REQUIRED".into(),
        original_corpus_comparison: false,
        diagnostic_capture: "NOT_CREATED".into(),
        canonical_sha256: hex::encode([17; 32]),
    };
    let old = complete_corpus_provenance(&binding, false);
    let reused = complete_corpus_provenance(&binding, true);
    assert_eq!(old.diagnostic_capture, "NEW_FROM_RETAINED_SIGNED_STATE");
    assert_eq!(
        reused.diagnostic_capture,
        "REUSED_EXACT_DIAGNOSTIC_FROM_CONTINUATION_01"
    );
    assert!(!reused.original_corpus_comparison);
    assert_eq!(reused.canonical_sha256, old.canonical_sha256);
    let raw = complete_reuse_binding(
        b"pin",
        b"projection",
        b"manifest",
        b"binding",
        b"provenance",
        &binding,
    )
    .unwrap();
    let changed = complete_reuse_binding(
        b"pin",
        b"projection",
        b"manifest",
        b"binding",
        b"different-provenance",
        &binding,
    )
    .unwrap();
    assert_ne!(raw, changed);
    let mut value: serde_json::Value =
        serde_json::from_slice(&serde_json::to_vec(&old).unwrap()).unwrap();
    value["original_corpus_comparison"] = true.into();
    let altered: RescueCorpusProvenance = serde_json::from_value(value).unwrap();
    assert!(altered != old);
}
#[test]
fn signed_retained_locks_bind_transaction_and_full_projection_never_normalizes() {
    let command = [11u8; 32];
    let tx = [22u8; 32];
    retained_lock_binding(tx, None, tx).unwrap();
    assert!(retained_lock_binding(command, None, tx).is_err());
    assert!(retained_lock_binding(tx, Some(command), tx).is_err());
    let original = serde_json::json!([
        1,
        "request",
        "intent",
        "signed-candidate",
        "frames",
        "locks",
        "counters"
    ]);
    let raw = serde_json::to_vec(&original).unwrap();
    unchanged_retained_projection(&raw, &raw).unwrap();
    for index in 0..7 {
        let mut changed = original.clone();
        changed[index] = serde_json::json!("changed");
        assert!(
            unchanged_retained_projection(&serde_json::to_vec(&changed).unwrap(), &raw).is_err()
        );
    }
    let mut whitespace = raw.clone();
    whitespace.push(b'\n');
    assert!(unchanged_retained_projection(&whitespace, &raw).is_err());
}
#[test]
fn rescue_upload_binary_preserves_machine_field_and_object_order() {
    let hash = |byte: u8| hex::encode([byte; 32]);
    let mut manifest = RescueUploadManifest {
        schema: "cec-pndr-s23-rescue-upload-manifest-v1".into(),
        pin_sha256: hash(1),
        projection_sha256: hash(2),
        command: hash(3),
        tx: hash(4),
        candidate: hash(5),
        local_state: hash(6),
        certificate_sha256: hash(7),
        archive_sha256: hash(8),
        delivery: (0..6)
            .map(|i| RescueDeliveryObject {
                scope: i / 3,
                slot: i % 3,
                role: i % 3,
                length: 100 + u32::from(i),
                sha256: hash(9 + i),
            })
            .collect(),
        native: vec![
            RescueNativeObject {
                kind: 0,
                length: 3000,
                sha256: hash(20),
            },
            RescueNativeObject {
                kind: 1,
                length: 4000,
                sha256: hash(21),
            },
            RescueNativeObject {
                kind: 2,
                length: 5000,
                sha256: hash(22),
            },
        ],
    };
    let raw = rescue_upload_manifest_bytes(&manifest).unwrap();
    assert_eq!(&raw[..10], b"PNDRS23UP\x01");
    for i in 0..8 {
        assert_eq!(&raw[10 + i * 32..10 + (i + 1) * 32], &[(i + 1) as u8; 32]);
    }
    assert_eq!(raw[266], 6);
    assert_eq!(&raw[267..274], &[0, 0, 0, 0, 0, 0, 100]);
    assert_eq!(raw[267 + 6 * 39], 3);
    assert_eq!(raw.len(), 10 + 8 * 32 + 1 + 6 * 39 + 1 + 3 * 37);
    manifest.delivery.swap(0, 1);
    assert!(rescue_upload_manifest_bytes(&manifest).is_err());
    manifest.delivery.swap(0, 1);
    manifest.native.swap(0, 1);
    assert!(rescue_upload_manifest_bytes(&manifest).is_err());
}
#[test]
fn retained_bootstrap_requires_exact_flow_and_frozen_evidence() {
    let root = Path::new(SCOPE);
    let providers = root.join("p2");
    let work = root.join("s23-flow-07");
    let mut r = RetainedBootstrap {
        certificate: root.join("p2/send/native-1/committed"),
        evidence: root.join("control/bootstrap-retained-07"),
        expected_pin_sha256: None,
        financial_projection_sha256: None,
        upload_manifest_sha256: None,
    };
    assert!(retained_bootstrap_layout(root, &providers, Some(&work), Some(&r)).is_ok());
    let flow09 = root.join("s23-flow-09");
    let audit09 = root.join("control/bootstrap-archive-audit-09");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow09), Some(&r)).is_ok());
    assert!(archive_audit_layout(root, Some(&flow09), Some(&audit09)).is_ok());
    assert!(archive_audit_layout(root, Some(&work), Some(&audit09)).is_err());
    assert!(archive_audit_layout(root, Some(&flow09), Some(&root.join("control/other"))).is_err());
    let flow11 = root.join("s23-flow-11");
    let audit11 = root.join("control/bootstrap-archive-audit-11");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow11), Some(&r)).is_ok());
    assert!(archive_audit_layout(root, Some(&flow11), Some(&audit11)).is_ok());
    assert!(archive_audit_layout(root, Some(&flow11), Some(&audit09)).is_err());
    assert!(archive_audit_layout(root, Some(&flow09), Some(&audit11)).is_err());
    let flow12 = root.join("s23-flow-12");
    let outage12 = root.join("control/outage-pending-12");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow12), Some(&r)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow12), Some(&outage12)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow11), Some(&outage12)).is_err());
    assert!(
        outage_inspection_layout(
            root,
            Some(&flow12),
            Some(&root.join("control/outage-pending-14"))
        )
        .is_err()
    );
    let flow13 = root.join("s23-flow-13");
    let outage13 = root.join("control/outage-pending-13");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow13), Some(&r)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow13), Some(&outage13)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow12), Some(&outage13)).is_err());
    assert!(outage_inspection_layout(root, Some(&flow13), Some(&outage12)).is_err());
    assert!(retained_upload_only(root, &flow13));
    let flow14 = root.join("s23-flow-14");
    let outage14 = root.join("control/outage-pending-14");
    assert!(retained_bootstrap_layout(root, &providers, Some(&flow14), Some(&r)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow14), Some(&outage14)).is_ok());
    assert!(outage_inspection_layout(root, Some(&flow14), Some(&outage13)).is_err());
    assert!(outage_inspection_layout(root, Some(&flow13), Some(&outage14)).is_err());
    assert!(retained_upload_only(root, &flow14));
    for other in [
        &work,
        &flow09,
        &flow11,
        &flow12,
        &root.join("s23-flow-13/extra"),
        &root.join("s23-flow-14/extra"),
        &root.join("s23-flow-15"),
    ] {
        assert!(!retained_upload_only(root, other));
    }
    assert!(retained_bootstrap_layout(root, &providers, Some(&work), None).is_err());
    assert!(retained_bootstrap_layout(root, &providers, None, Some(&r)).is_err());
    assert!(retained_bootstrap_layout(root, &root.join("p"), Some(&work), Some(&r)).is_err());
    r.certificate = root.join("p2/send/native-2/committed");
    assert!(retained_bootstrap_layout(root, &providers, Some(&work), Some(&r)).is_err());
    r.certificate = root.join("p2/send/native-1/committed");
    assert!(retained_evidence_hashes(&r, b"pin", b"projection").is_err());
    r.expected_pin_sha256 = Some(hex::encode(digest(b"pin")));
    assert!(retained_evidence_hashes(&r, b"pin", b"projection").is_err());
    r.financial_projection_sha256 = Some(hex::encode(digest(b"projection")));
    assert!(retained_evidence_hashes(&r, b"pin", b"projection").is_ok());
    assert!(retained_evidence_hashes(&r, b"changed", b"projection").is_err());
    assert!(retained_evidence_hashes(&r, b"pin", b"changed").is_err());
}
#[test]
fn retained_bootstrap_rejects_every_native_binding_substitution() {
    let expected = NativeBinding {
        parent: [0; 32],
        head: [1; 32],
        private_manifest: [2; 32],
        public_record: [3; 32],
        command: [4; 32],
        command_kind: 3,
        archive_digest: [5; 32],
        archive_length: 100,
    };
    assert!(retained_binding(&expected, &expected).is_ok());
    for slot in 0..8 {
        let mut changed = expected.clone();
        match slot {
            0 => changed.parent = [9; 32],
            1 => changed.head = [9; 32],
            2 => changed.private_manifest = [9; 32],
            3 => changed.public_record = [9; 32],
            4 => changed.command = [9; 32],
            5 => changed.command_kind = 1,
            6 => changed.archive_digest = [9; 32],
            _ => changed.archive_length += 1,
        }
        assert!(retained_binding(&changed, &expected).is_err());
    }
}
#[test]
fn private_history_failure_diagnostic_is_closed_and_reports_all_work() {
    use crate::runtime_history::{HistoryError, HistoryFailure, HistoryWork};
    let work = HistoryWork {
        requests_attempted: 1,
        api_busy_responses: 2,
        busy_read_retries: 3,
        last_api_error_code: None,
        last_transport_error_code: Some(19),
        response_json_bytes: 4,
        binary_response_body_bytes: 11,
        binary_responses: 12,
        legacy_json_responses: 13,
        block_bytes_downloaded: 5,
        commit_bytes_downloaded: 6,
        files_written: 7,
        bytes_written: 8,
        file_sync_attempts: 9,
        directory_sync_attempts: 10,
    };
    let expected_work = " requests_attempted=1 api_busy_responses=2 busy_read_retries=3 last_api_error_code=NONE last_transport_error_code=19 response_json_bytes=4 binary_response_body_bytes=11 binary_responses=12 legacy_json_responses=13 block_bytes_downloaded=5 commit_bytes_downloaded=6 files_written=7 bytes_written=8 file_sync_attempts=9 directory_sync_attempts=10";
    for (error, class) in [
        (HistoryError::Configuration, "CONFIGURATION"),
        (HistoryError::Permissions, "PERMISSIONS"),
        (HistoryError::Busy, "BUSY"),
        (HistoryError::ApiBusy, "API_BUSY"),
        (HistoryError::ApiRefused, "API_REFUSED"),
        (HistoryError::Unavailable, "UNAVAILABLE"),
        (HistoryError::Evidence, "EVIDENCE"),
        (HistoryError::Cancelled, "CANCELLED"),
        (HistoryError::Deadline, "DEADLINE"),
        (HistoryError::Io, "IO"),
        (HistoryError::Counter, "COUNTER"),
    ] {
        assert_eq!(
            history_failure_diagnostic(&HistoryFailure { error, work }),
            format!("S23_PRIVATE_HISTORY_FAILURE class={class}{expected_work}")
        );
    }
    let failure = HistoryFailure {
        error: HistoryError::ApiRefused,
        work: HistoryWork {
            last_api_error_code: Some(7),
            last_transport_error_code: None,
            ..work
        },
    };
    assert!(
        history_failure_diagnostic(&failure)
            .contains("last_api_error_code=7 last_transport_error_code=NONE")
    );
}
#[test]
#[ignore = "bounded original post12 selected4 DATA audit; all retained inputs must be mounted read-only"]
fn retained_selected4_original_predecessor_data() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_PREDECESSOR_DATA FAIL PANIC")));
    let result = (|| -> Check {
        need(
            std::env::var("CEC_PNDR_S23_PHASE").ok().as_deref()
                == Some("verify_selected_history_candidate_r09"),
            "S23_PREDECESSOR_DATA_PHASE",
        )?;
        let c = Config::load()?;
        // Reuse the exact post12 DATA-only configuration contract. Unlike the
        // broader archive audit, this observation creates no audit directory,
        // worker output, wallet capability or provider connection.
        selected_history_audit_path(&c, true)?;
        let adapter = c.adapter(false)?;
        let retained = c
            .bootstrap_retained
            .as_ref()
            .ok_or("S23_RETAINED_BOOTSTRAP_MODE")?;
        let payload = read_private(&retained.evidence.join("original-payload"), 32595)?;
        let b = Bootstrap::parse(&payload)?;
        c.check_original(&b, &adapter.f.genesis, 1)?;
        require_original_files(&adapter, &b)?;
        let selection = b.selection(&adapter.f.genesis)?;
        let pin_raw = read_private(&retained.evidence.join("expected-pin.json"), 32768)?;
        let projection = read_private(
            &retained.evidence.join("financial-projection.json"),
            2 * 1024 * 1024,
        )?;
        retained_evidence_hashes(retained, &pin_raw, &projection)?;
        let pin: BootstrapPin =
            serde_json::from_slice(&pin_raw).map_err(|_| "S23_PREDECESSOR_DATA_PIN")?;
        need(
            pin.schema == "cec-pndr-s23-retained-bootstrap-v1"
                && pin.generation == 1
                && pin.pair == b.pair.identity().map_err(|_| "S23_PREDECESSOR_DATA_PIN")?
                && pin.wallet.as_slice() == &b.pair.original[128..]
                && pin.original_payload_sha256 == digest(&payload)
                && pin.carrier_sha256 == digest(&read_private(&c.carrier, 65536)?)
                && pin.projection_sha256 == digest(&projection)
                && pin.selection_sha256 == digest(selection.durable_pin()),
            "S23_PREDECESSOR_DATA_PIN",
        )?;
        let original_raw = read_private(&retained.certificate, b.pair.capacity.max_body())?;
        need(
            digest(&original_raw) == pin.certificate_sha256,
            "S23_PREDECESSOR_DATA_ORIGINAL",
        )?;
        let original = recovery::committed(&original_raw, &b.pair)?;
        need(
            original.statement().native.head == pin.head
                && original.statement().native.private_manifest == pin.private_manifest
                && original.statement().native.public_record == pin.public_record
                && original.statement().native.command == pin.native_command,
            "S23_PREDECESSOR_DATA_ORIGINAL",
        )?;
        let second = recovery::committed(
            &read_private(
                &c.root.join("p/send/native-2/committed"),
                b.pair.capacity.max_body(),
            )?,
            &b.pair,
        )?;
        let third = recovery::committed(
            &read_private(
                &c.root.join("p/send/native-3/committed"),
                b.pair.capacity.max_body(),
            )?,
            &b.pair,
        )?;
        let candidate = c
            .selected_history_resume
            .as_ref()
            .ok_or("S23_SELECTED_HISTORY_REQUIRED")?;
        let raw = read_private(
            &candidate.directory.join("committed"),
            b.pair.capacity.max_body(),
        )?;
        need(
            digest(&raw) == id(&candidate.committed_sha256)?,
            "S23_PREDECESSOR_DATA_SELECTED",
        )?;
        let selected = recovery::committed(&raw, &b.pair)?;
        let statement = selected.statement();
        need(
            digest(
                &statement
                    .encode()
                    .map_err(|_| "S23_PREDECESSOR_DATA_SELECTED")?,
            ) == id(&candidate.statement_sha256)?,
            "S23_PREDECESSOR_DATA_SELECTED",
        )?;
        selected_history4_chain(&b.pair, &original, &second, &third, &selected)?;
        let root = adapter.owner(1);
        need(
            read_private(&root.join("keyring/llwr-wallet-id"), 32)?.as_slice() == pin.wallet,
            "S23_PREDECESSOR_DATA_WALLET",
        )?;
        let mut receiver = reopen_guarded(&adapter, root, pin.wallet)?;
        let head = receiver
            .wallet
            .store
            .joint_head()
            .map_err(|_| "S23_PREDECESSOR_DATA_HEAD")?;
        selected_binding_matches(
            head.selection_hash()
                .map_err(|_| "S23_PREDECESSOR_DATA_HEAD")?,
            head.private_manifest_hash()
                .map_err(|_| "S23_PREDECESSOR_DATA_HEAD")?,
            head.public_record_hash()
                .map_err(|_| "S23_PREDECESSOR_DATA_HEAD")?,
            third.statement().native.head,
            &statement.native,
        )?;
        let private = head
            .private_selection()
            .map_err(|_| "S23_PREDECESSOR_DATA_HEAD")?;
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend(statement.native.parent);
        command.extend(statement.native.private_manifest);
        command.extend(statement.native.public_record);
        command.push(statement.native.command_kind);
        need(
            private.generation
                == pin
                    .wallet_generation
                    .checked_add(3)
                    .ok_or("S23_PREDECESSOR_DATA_GENERATION")?
                && private.source_selection_sha == third.statement().native.head
                && digest(&command) == statement.native.command
                && receiver.view.selection_hash() == statement.native.head,
            "S23_PREDECESSOR_DATA_GENERATION",
        )?;
        let store = &mut receiver.wallet.store;
        need(
            store
                .pndr_send_commands(2)
                .map_err(|_| "S23_PREDECESSOR_DATA_COMMAND")?
                == [pin.command]
                && store
                    .pndr_outbox(&pin.command)
                    .map_err(|_| "S23_PREDECESSOR_DATA_COMMAND")?
                    .is_some_and(|outbox| outbox.tx == pin.tx),
            "S23_PREDECESSOR_DATA_COMMAND",
        )?;
        let progress = store
            .pndr_progress()
            .map_err(|_| "S23_PREDECESSOR_DATA_PROGRESS")?;
        need(
            progress.delivered == 0
                && progress.reconciled == 0
                && progress.completed == 0
                && progress.cursor.is_empty(),
            "S23_PREDECESSOR_DATA_PROGRESS",
        )?;
        store
            .check_joint_selection(statement.native.head)
            .map_err(|_| "S23_PREDECESSOR_DATA_CHANGED")?;
        Ok(())
    })();
    match result {
        Ok(()) => println!(
            "S23_ORIGINAL_SELECTED4_PREDECESSOR_DATA PASS predecessor_count=0 delivered=0 reconciled=0 completed=0 cursor_empty=true wallet_guarded=true current_authority=NOT_CHECKED activation=NOT_RUN publication=NOT_RUN payment_reconciliation=NOT_RUN"
        ),
        Err(stage) => {
            eprintln!("S23_PREDECESSOR_DATA FAIL {stage}");
            panic!("S23_PREDECESSOR_DATA_FAILED");
        }
    }
}

/// Exercise the actual environment-selected loader without opening any retained
/// wallet, carrier, authority floor, provider, genesis or signing-state path.
/// Their exact launch paths are inert config DATA; only newly created config and
/// role files are read. This complements the separately checked original loader,
/// and does not establish native, Tor, mount or authority-admission success.
#[test]
#[ignore = "bounded disposable Config.load/alias seam; existing S23 scope directory required"]
fn normal_and_cold_config_load_launch_seam() {
    use std::process::{Command, Stdio};
    let fixture = Path::new(SCOPE).join(format!(
        "config-launch-seam-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    new_dir(&fixture).unwrap();
    let root = Path::new(RESCUE_SCOPE);
    let mut roles = serde_json::Map::new();
    for name in [
        "history_helper",
        "envelope_worker",
        "archive_worker",
        "archive_verifier",
        "seal_worker",
        "provider_worker",
        "enrollment_worker",
    ] {
        let path = fixture.join(name);
        let inert = format!("inert S23 role {name}\n");
        write_private_new(&path, inert.as_bytes()).unwrap();
        roles.insert(
            name.into(),
            serde_json::json!({
                "path":path, "sha256":hex::encode(digest(inert.as_bytes()))
            }),
        );
    }
    for case in [
        "normal",
        "cold",
        "bad-cache",
        "bad-root",
        "bad-pin",
        "bad-alias",
    ] {
        let cold = case != "normal";
        let mut value = serde_json::json!({
            "schema":"cec-pndr-s23-adapter-v1", "root":root, "lab_run":root.join("n"),
            "source":root.join("public"),
            "cases":root.join(if cold { "r" } else { "devices" }), "providers":root.join("p"),
            "factors":root.join("originals"),
            "blocks":root.join(if cold { "r/wallet-blocks" } else { "public/wallet-blocks" }),
            "engine_genesis":root.join("public/engine-genesis.json"),
            "engine_sha256_hex":"11".repeat(32), "config_sha256_hex":"22".repeat(32),
            "clock":root.join("clock"),
            "coordinator":root.join(if cold { "s/c.sock" } else { "p/c.sock" }),
            "carrier":root.join("originals/transport.carrier"), "cold_destination":root.join("r"),
            "roles":roles, "selected_completion_tail":true
        });
        let expected = match case {
            "bad-cache" => {
                value["blocks"] = serde_json::json!(root.join("public/wallet-blocks"));
                "S23_SELECTED_COMPLETION_TAIL_LAYOUT"
            }
            "bad-root" => {
                value["root"] = serde_json::json!(SCOPE);
                "S23_LAYOUT"
            }
            "bad-pin" => {
                value["roles"]["archive_verifier"]["sha256"] = serde_json::json!("00".repeat(32));
                "S23_ROLE_PIN"
            }
            "bad-alias" => "S23_ROLE_ALIAS",
            _ => "PASS",
        };
        let path = fixture.join(format!("{case}.json"));
        write_private_new(&path, &serde_json::to_vec(&value).unwrap()).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "pndr_s23_transport::config_load_launch_seam_child",
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env_clear()
            .env("CEC_PNDR_S23_CONFIG", path)
            .env("CEC_PNDR_S23_PHASE", if cold { "cold" } else { "receive" })
            .env("CEC_PNDR_S23_INERT_EXPECT", expected)
            .env("CEC_PNDR_S18_CLOCK", root.join("clock"))
            .stdin(Stdio::null());
        for (name, env) in [
            ("seal_worker", "CEC_PNDR_S18_SEAL_WORKER"),
            ("archive_verifier", "CEC_PNDR_S18_ARCHIVE_VERIFIER"),
            ("provider_worker", "CEC_PNDR_S18_PROVIDER_WORKER"),
        ] {
            command
                .env(env, value["roles"][name]["path"].as_str().unwrap())
                .env(
                    format!("{env}_SHA256"),
                    roles[name]["sha256"].as_str().unwrap(),
                );
        }
        if case == "bad-alias" {
            command.env("CEC_PNDR_S18_ARCHIVE_VERIFIER", fixture.join("seal_worker"));
        }
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("S23_CONFIG_LAUNCH_SEAM_TIMEOUT {case}");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "S23_CONFIG_LAUNCH_SEAM {case}");
    }
    // Retain the small disposable config/roles as this check's evidence.
    println!(
        "S23_CONFIG_LAUNCH_SEAM PASS cases=6 actual_config_load=true actual_aliases=true retained_input_reads=0 authority_admission=NOT_RUN native=NOT_RUN"
    );
}

#[test]
#[ignore = "isolated child of normal_and_cold_config_load_launch_seam only"]
fn config_load_launch_seam_child() {
    let expected = std::env::var("CEC_PNDR_S23_INERT_EXPECT").unwrap();
    let result = Config::load().and_then(|c| {
        c.aliases()?;
        if c.pending_history_resume.is_some() {
            need(c.pending_history_resume_mode()?, "S23_INERT_PENDING_MODE")
        } else {
            need(c.selected_completion_tail_mode()?, "S23_INERT_TAIL_MODE")
        }
    });
    assert_eq!(
        result,
        if expected == "PASS" {
            Ok(())
        } else {
            Err(expected.as_str())
        }
    );
}

#[test]
#[ignore = "fresh S23 native network, genuine isolated C Tor, original carrier and pinned local workers required"]
fn private_transport_phase() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_PHASE FAIL PANIC")));
    let result = (|| -> Check {
        let c = Config::load()?;
        let phase = std::env::var("CEC_PNDR_S23_PHASE").map_err(|_| "S23_PHASE")?;
        match phase.as_str() {
            "preflight" => Ok(()),
            "enroll" => c.adapter(false)?.enroll_selected(2, false),
            "contacts" => c.adapter(false)?.contacts_selected_private(1),
            "validity" => validity(&c),
            "inspect_bootstrap_retained" => inspect_bootstrap_retained(&c),
            "verify_bootstrap_retained" => verify_bootstrap_retained(&c),
            "inspect_bootstrap_retained_complete" => inspect_bootstrap_retained_complete(&c),
            "verify_bootstrap_retained_complete" => verify_bootstrap_retained_complete(&c),
            "verify_retained_history_candidate" => verify_retained_history_candidate(&c),
            "verify_selected_history_candidate" => verify_selected_history_candidate(&c),
            "verify_selected_history_candidate_r09" => verify_selected_history_candidate_r09(&c),
            "probe_selected_history_scope" => probe_selected_history_scope(&c),
            "probe_bootstrap_retained_complete" => probe_bootstrap_retained_complete(&c),
            "inspect_archive" => inspect_archive(&c),
            "inspect_outage_pending" => inspect_outage_pending(&c),
            "flow" => flow(&c),
            "complete_retained_submission" => complete_retained_submission(&c),
            "receive" => receive(&c),
            "cold" => cold(&c),
            _ => Err("S23_PHASE"),
        }
    })();
    match result {
        Ok(()) => println!("S23_PHASE PASS"),
        Err(stage) => {
            eprintln!("S23_PHASE FAIL {stage}");
            panic!("S23_PHASE_FAILED")
        }
    }
}

/// Prospective disposable cold-consumer check. The source service kit's signed
/// DATA is retained byte-for-byte; only its four local address blobs are selected
/// for this new original enrollment before its first carrier is sealed. No
/// provider, wallet, publication or financial signer state is opened here.
#[cfg(test)]
pub(crate) fn readiness_cold_original_loader(
    genesis: &ApplicationGenesis,
    root: &Path,
    source_kit: &Path,
    original: &[u8; 160],
    backend: &Path,
    enrollment_worker: &Path,
    enrollment_worker_hash: [u8; 32],
) -> Check {
    use cec_core::{pndr_authority_renewal as renewal, pndr_directory as directory};
    use ed25519_dalek::{Signer, SigningKey};
    use std::{
        io::Write,
        os::unix::{fs::PermissionsExt, net::UnixListener},
    };
    scoped(root)?;
    need(
        !root.starts_with(RESCUE_SCOPE),
        "S23_READINESS_COLD_DISPOSABLE_SCOPE",
    )?;
    if root.try_exists().map_err(|_| "S23_READINESS_COLD_ROOT")? {
        private_dir(root)?;
        need(
            fs::read_dir(root)
                .map_err(|_| "S23_READINESS_COLD_ROOT")?
                .next()
                .is_none(),
            "S23_READINESS_COLD_ROOT_NOT_EMPTY",
        )?;
    } else {
        new_dir(root)?;
    }
    let source = read_private(source_kit, 16384)?;
    let mut reader = Reader::new(&source);
    need(
        reader.take(10)? == b"PNDRS19SK\x01",
        "S23_READINESS_COLD_KIT",
    )?;
    reader.blob(4096)?;
    reader.blob(4096)?;
    let mut kit = Zeroizing::new(source[..reader.at].to_vec());
    for domain in 0..2 {
        kit.extend(reader.take(32)?);
        reader.blob(100)?; // unsigned owner-local address DATA, not a capability
        let endpoint = root.join(format!("g{}/m.sock", domain * 2));
        need(
            endpoint.as_os_str().len() <= 100,
            "S23_READINESS_COLD_PATH_BOUND",
        )?;
        blob(&mut kit, endpoint.to_str().ok_or("S23_PATH")?.as_bytes());
        let start = reader.at;
        reader.take(709 + 444 + 2 * 370)?;
        need(reader.byte()? == 3, "S23_READINESS_COLD_KIT")?;
        reader.take(3 * 226)?;
        let credits = usize::from(reader.byte()?);
        need((1..=16).contains(&credits), "S23_READINESS_COLD_KIT")?;
        reader.take(credits * 338)?;
        kit.extend(&source[start..reader.at]); // exact original signed DATA
        reader.blob(100)?;
        let endpoint = root.join(format!("g{}/m.sock", domain * 2 + 1));
        need(
            endpoint.as_os_str().len() <= 100,
            "S23_READINESS_COLD_PATH_BOUND",
        )?;
        blob(&mut kit, endpoint.to_str().ok_or("S23_PATH")?.as_bytes());
        let start = reader.at;
        reader.take(709 + 226 + 2 * 338)?;
        kit.extend(&source[start..reader.at]);
    }
    reader.end()?;
    let (pair, _, _, services) = original_info(&kit)?;
    need(pair.original == *original, "S23_READINESS_COLD_ORIGINAL")?;
    let issuer = SigningKey::from_bytes(&[71; 32]);
    let native = SigningKey::from_bytes(&[74; 32]).verifying_key().to_bytes();
    let mut digest = Sha256::new();
    digest.update(b"CEC-PNDR-S23-ORIGINAL-SERVICE-KIT-v1\0");
    digest.update((kit.len() as u32).to_be_bytes());
    digest.update(kit.as_slice());
    let binding = routes::Binding::new(
        genesis.ledger().context().network,
        crate::private_network::context_identity(genesis),
        digest.finalize().into(),
        issuer.verifying_key().to_bytes(),
    )
    .map_err(|_| "S23_READINESS_COLD_BINDING")?;
    let onion = format!("{}d.onion", "a".repeat(55));
    let aliases = ["provider-sa", "provider-ra", "provider-sb", "provider-rb"];
    let mut records = Vec::new();
    for slot in 0..4 {
        records.push(
            routes::Route::new(
                RouteRole::Provider,
                services[slot].1,
                aliases[slot].into(),
                onion.clone(),
                81 + slot as u16,
                vec![0x0901],
            )
            .map_err(|_| "S23_READINESS_COLD_ROUTES")?,
        );
    }
    for (role, key, alias, port, operations) in [
        (RouteRole::Submission, native, "native-submit", 85, vec![9]),
        (
            RouteRole::PublicHistory,
            native,
            "native-history",
            85,
            vec![18, 19],
        ),
        (
            RouteRole::ReceivingBundle,
            binding.directory_key,
            "receiving-bundle",
            86,
            vec![1, 2],
        ),
        (
            RouteRole::Directory,
            binding.directory_key,
            "service-directory",
            86,
            vec![3],
        ),
    ] {
        records.push(
            routes::Route::new(role, key, alias.into(), onion.clone(), port, operations)
                .map_err(|_| "S23_READINESS_COLD_ROUTES")?,
        );
    }
    // Historical signed windows are DATA. The actual host clock is unchanged.
    let manifest = routes::Manifest::new(binding.clone(), 1, [0; 32], 100, 200, records)
        .map_err(|_| "S23_READINESS_COLD_ROUTES")?;
    let mut manifest = manifest.encode().map_err(|_| "S23_READINESS_COLD_ROUTES")?;
    let sig = issuer
        .sign(&routes::signature_message(&manifest).map_err(|_| "S23_READINESS_COLD_ROUTES")?);
    manifest.extend(sig.to_bytes());
    let active = directory_provider_keys(
        [services[0].1, services[2].1],
        [services[1].1, services[3].1],
    )?;
    let descriptors = std::array::from_fn(|slot| {
        let public_key = if slot < 2 {
            active[slot]
        } else {
            SigningKey::from_bytes(&[75 + slot as u8; 32])
                .verifying_key()
                .to_bytes()
        };
        directory::Descriptor {
            slot: slot as u8,
            service: directory::service_id(&public_key),
            public_key,
            protocol: directory::MAILBOX_PROTOCOL,
            suite: directory::ED25519_SHA256_SUITE,
            operator: "disposable-laboratory".into(),
            failure_domain: format!("domain-{slot}"),
            endpoint: ["provider-sa", "provider-sb", "standby-c", "standby-d"][slot].into(),
            limits: directory::Limits {
                objects: 64,
                bytes: 262144,
                object_bytes: 65536,
                catalog_records: 128,
                control_records: 64,
                migration_records: 32,
                completion_objects: 16,
                completion_bytes: 65536,
                retention_seconds: 3600,
            },
        }
    });
    let roster = directory::Roster {
        network: binding.network,
        directory_key: binding.directory_key,
        generation: 1,
        not_before: 100,
        expires_at: 200,
        services: descriptors,
    };
    let mut directory = roster
        .encode()
        .map_err(|_| "S23_READINESS_COLD_DIRECTORY")?;
    let sig = issuer.sign(
        &directory::signature_message(&directory).map_err(|_| "S23_READINESS_COLD_DIRECTORY")?,
    );
    directory.extend(sig.to_bytes());
    let sock_root = std::env::temp_dir().join(format!("cec-cold-{}", std::process::id()));
    new_dir(&sock_root)?;
    let socket = sock_root.join("socks");
    let listener = UnixListener::bind(&socket).map_err(|_| "S23_READINESS_COLD_SOCKET")?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
        .map_err(|_| "S23_READINESS_COLD_SOCKET")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "S23_READINESS_COLD_SOCKET")?;
    let mut payload = Zeroizing::new(b"PNDRS23B\x01".to_vec());
    payload.extend(genesis.engine_sha256());
    payload.extend(native);
    for value in [72, 73] {
        payload.extend(
            SigningKey::from_bytes(&[value; 32])
                .verifying_key()
                .to_bytes(),
        );
    }
    payload.extend(1u64.to_be_bytes());
    payload.extend(1u64.to_be_bytes());
    blob(&mut payload, &kit);
    let manifest_digest =
        routes::signed_digest(&manifest).map_err(|_| "S23_READINESS_COLD_ROUTES")?;
    for slot in 0..4 {
        let mut gateway = b"PNDRS23G\x01".to_vec();
        gateway.push(1);
        for value in [
            binding.network,
            binding.context,
            binding.enrollment,
            binding.directory_key,
            manifest_digest,
            services[slot].1,
        ] {
            gateway.extend(value);
        }
        gateway.push(aliases[slot].len() as u8);
        gateway.extend(aliases[slot].as_bytes());
        for path in [&socket, &services[slot].0] {
            let path = path.to_str().ok_or("S23_PATH")?.as_bytes();
            gateway.extend((path.len() as u16).to_be_bytes());
            gateway.extend(path);
        }
        gateway.push(1);
        for value in [3000u32, 1000, 10000, 2] {
            gateway.extend(value.to_be_bytes());
        }
        gateway.extend((manifest.len() as u16).to_be_bytes());
        gateway.extend(&manifest);
        blob(&mut payload, &gateway);
    }
    blob(&mut payload, &directory);
    let controller = root.join("controller");
    new_dir(&controller)?;
    let originals = root.join("originals");
    new_dir(&originals)?;
    let owner = originals.join("owner-1");
    new_dir(&owner)?;
    write_private_new(&owner.join("original"), original)?;
    write_private_new(
        &owner.join("original-recovery-backend"),
        &read_private(backend, 16384)?,
    )?;
    let plain = controller.join("prospective-original-payload");
    write_private_new(&plain, &payload)?;
    let carrier = originals.join("transport.carrier");
    let mut plan = b"PNDRS23E\x01".to_vec();
    plan.push(1);
    for path in [
        &owner.join("original"),
        &owner.join("original-recovery-backend"),
        &plain,
        &carrier,
    ] {
        blob(&mut plan, path.to_str().ok_or("S23_PATH")?.as_bytes());
    }
    let seal_plan = controller.join("seal.plan");
    write_private_new(&seal_plan, &plan)?;
    invoke_pinned_worker(
        enrollment_worker,
        enrollment_worker_hash,
        &seal_plan,
        &controller,
        b"S23_ENROLL PASS\n",
    )?;
    // Only after the original carrier is sealed do we issue its same-root update.
    let bundle = renewal::issue(&binding, &manifest, &directory, None, &issuer, now()?, 3600)
        .map_err(|_| "S23_READINESS_COLD_ISSUE")?;
    drop(issuer);
    let response = bundle.encode().map_err(|_| "S23_READINESS_COLD_ISSUE")?;
    let server = std::thread::spawn(move || -> Check {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    need(
                        Instant::now() < deadline,
                        "S23_READINESS_COLD_ACCEPT_TIMEOUT",
                    )?;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Err("S23_READINESS_COLD_SOCKET"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| "S23_READINESS_COLD_SOCKET")?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| "S23_READINESS_COLD_SOCKET")?;
        let mut greeting = [0; 3];
        stream
            .read_exact(&mut greeting)
            .map_err(|_| "S23_READINESS_COLD_SOCKS")?;
        need(greeting == [5, 1, 2], "S23_READINESS_COLD_SOCKS")?;
        stream
            .write_all(&[5, 2])
            .map_err(|_| "S23_READINESS_COLD_SOCKS")?;
        stream
            .read_exact(&mut [0; 67])
            .map_err(|_| "S23_READINESS_COLD_SOCKS")?;
        stream
            .write_all(&[1, 0])
            .map_err(|_| "S23_READINESS_COLD_SOCKS")?;
        let mut connect = [0; 5];
        stream
            .read_exact(&mut connect)
            .map_err(|_| "S23_READINESS_COLD_SOCKS")?;
        need(connect[..4] == [5, 1, 0, 3], "S23_READINESS_COLD_SOCKS")?;
        let mut target = vec![0; usize::from(connect[4]) + 2];
        stream
            .read_exact(&mut target)
            .map_err(|_| "S23_READINESS_COLD_SOCKS")?;
        need(
            target[..target.len() - 2] == onion.as_bytes()[..]
                && target[target.len() - 2..] == 86u16.to_be_bytes(),
            "S23_READINESS_COLD_TARGET",
        )?;
        stream
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .map_err(|_| "S23_READINESS_COLD_SOCKS")?;
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            need(header.len() < 4096, "S23_READINESS_COLD_HTTP")?;
            let mut next = [0];
            stream
                .read_exact(&mut next)
                .map_err(|_| "S23_READINESS_COLD_HTTP")?;
            header.push(next[0]);
        }
        need(
            header.starts_with(b"GET /pndr/authority-renewal HTTP/1.1\r\n")
                && !String::from_utf8_lossy(&header)
                    .to_ascii_lowercase()
                    .contains("authorization"),
            "S23_READINESS_COLD_HTTP",
        )?;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            response.len()
        )
        .map_err(|_| "S23_READINESS_COLD_HTTP")?;
        stream
            .write_all(&response)
            .map_err(|_| "S23_READINESS_COLD_HTTP")
    });
    let mut roles = BTreeMap::new();
    roles.insert(
        "enrollment_worker".into(),
        Role {
            path: enrollment_worker.to_path_buf(),
            sha256: hex::encode(enrollment_worker_hash),
        },
    );
    // A trusted local fixture Config invokes the exact normal cold method. This
    // does not exercise CLI selector/preflight; no production scope is relaxed.
    let config = Config {
        schema: "cec-pndr-s23-adapter-v1".into(),
        root: root.to_path_buf(),
        lab_run: root.to_path_buf(),
        source: root.to_path_buf(),
        cases: root.to_path_buf(),
        providers: root.to_path_buf(),
        factors: originals,
        blocks: root.to_path_buf(),
        engine_genesis: root.to_path_buf(),
        engine_sha256_hex: hex::encode(genesis.engine_sha256()),
        config_sha256_hex: hex::encode(genesis.ledger().context().config),
        clock: root.to_path_buf(),
        coordinator: root.to_path_buf(),
        carrier,
        cold_destination: root.to_path_buf(),
        flow_work: None,
        completion_work: None,
        completion_index: None,
        exact_history_resume: None,
        pending_history_resume: None,
        selected_history_resume: None,
        selected4_completion: false,
        gated_completion: None,
        selected_completion_tail: true,
        selected_exact_public_history: false,
        bootstrap_retained: None,
        archive_audit_evidence: None,
        outage_inspection_evidence: None,
        roles,
    };
    let work = root.join("cold");
    new_dir(&work)?;
    let result = (|| -> Check {
        let opened = config.open_original(&work, genesis, 1)?;
        need(
            opened.manifest == manifest && opened.digest == manifest_digest,
            "S23_READINESS_COLD_ORIGINAL_PIN",
        )?;
        let selected = opened.selection(genesis)?;
        let floor = read_private(&work.join("authority-floor"), renewal::MAX_BYTES)?;
        need(
            floor.as_slice() == bundle.encode().map_err(|_| "S23_READINESS_COLD_FLOOR")?,
            "S23_READINESS_COLD_FLOOR",
        )?;
        let reopened = config.open_original(&work, genesis, 1)?;
        let selected_again = reopened.selection(genesis)?;
        need(
            selected.durable_pin() == selected_again.durable_pin(),
            "S23_READINESS_COLD_PIN_REOPEN",
        )?;
        need(
            read_private(&source_kit, 16384)?.as_slice() == source.as_slice(),
            "S23_READINESS_COLD_SOURCE_UNCHANGED",
        )?;
        Ok(())
    })();
    let served = server.join().map_err(|_| "S23_READINESS_COLD_SERVER")?;
    fs::remove_file(&socket).map_err(|_| "S23_READINESS_COLD_SOCKET_CLEANUP")?;
    fs::remove_dir(&sock_root).map_err(|_| "S23_READINESS_COLD_SOCKET_CLEANUP")?;
    result?;
    served?;
    println!(
        "S23_READINESS_COLD_ORIGINAL PASS actual_open_original=true actual_owner_carrier=true expired_original=true metadata_only_bootstrap=true persisted_floor_reopen=true immutable_pin=true source_signed_data_preserved=true provider_calls=0 financial_effects=0"
    );
    Ok(())
}
