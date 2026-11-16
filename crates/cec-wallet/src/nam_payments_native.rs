//! The current native owner journey. This adapter supplies private fixture
//! expectations and lifecycle scheduling, never a balance or finality verdict.
use crate::{
    pndr_api::{self as api, Command, Response},
    pndr_owner_runtime::{
        NativeReadyHook, NativeResponseHook, OwnerRuntimeConfig, OwnerRuntimeHandle, PinnedFile,
        ServiceSettings,
    },
    pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices},
    pndr_owner_setup::{self as setup, CreateWallet, SetupEnvironment, SetupState},
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    runtime_client::{ClientError, RuntimeClient},
    runtime_ipc::ResponseStatus,
    wallet_store::pndr_workflow_store::{
        OwnerAuthorizedProofRecovery, OwnerProofRecoveryRequest, ROTATION_RECOVERY_COMMAND,
        ROTATION_RECOVERY_NATIVE, ROTATION_RECOVERY_REQUEST,
    },
    wallet_v2::WalletV2,
};
use cec_abci::{genesis::ApplicationGenesis, incremental::VerifiedIncremental};
use cec_core::Id;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    os::{fd::FromRawFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(super) type Check<T = ()> = Result<T, String>;
fn ck<T, E>(value: Result<T, E>, class: &str) -> Check<T> {
    value.map_err(|_| class.to_owned())
}
fn need(value: bool, class: &str) -> Check {
    if value { Ok(()) } else { Err(class.to_owned()) }
}
fn read(path: &Path, cap: usize) -> Check<Vec<u8>> {
    ck(setup::read(path, cap), "PRIVATE_READ").map(|v| v.to_vec())
}
fn save(path: &Path, value: &impl serde::Serialize) -> Check {
    let bytes = ck(serde_json::to_vec(value), "PRIVATE_ENCODING")?;
    if path.exists() {
        need(read(path, bytes.len())? == bytes, "RETAINED_RECORD_CHANGED")
    } else {
        ck(setup::write_new(path, &bytes), "PRIVATE_WRITE")
    }
}
fn unused_capture_label(root: &Path, base: &str) -> Check<String> {
    for attempt in 0..256 {
        let label = if attempt == 0 {
            base.to_owned()
        } else {
            format!("{base}-attempt-{attempt}")
        };
        // Labels serve both actor capture families and standalone JSON reports.
        if !root.join(format!("{label}.json")).exists()
            && !root.join(format!("{label}-config.json")).exists()
            && !root.join(format!("{label}-actor.json")).exists()
            && !root.join(format!("{label}-before.json")).exists()
            && !root.join(format!("{label}-after.json")).exists()
        {
            return Ok(label);
        }
    }
    Err("FINITE_CAPTURE_LIMIT".into())
}

fn hash(value: &str) -> Check<Id> {
    ck(ck(hex::decode(value), "HEX")?.try_into(), "HEX_LENGTH")
}
fn pin(path: &Path) -> Check<PinnedFile> {
    Ok(PinnedFile {
        path: path.to_owned(),
        sha256_hex: hex::encode(Sha256::digest(ck(std::fs::read(path), "PIN_READ")?)),
    })
}
fn new_dir(path: &Path) -> Check {
    if path.exists() {
        ck(setup::private_directory(path), "PRIVATE_DIR")
    } else {
        ck(setup::new_directory(path), "CREATE_DIR")
    }
}
struct TestEnvironment {
    name: &'static str,
    previous: Option<std::ffi::OsString>,
}
impl TestEnvironment {
    fn set(name: &'static str, value: &Path) -> Self {
        let previous = std::env::var_os(name);
        // The supervisor selects this one ignored test with one test thread.
        unsafe {
            std::env::set_var(name, value);
        }
        Self { name, previous }
    }
}
impl Drop for TestEnvironment {
    fn drop(&mut self) {
        unsafe {
            if let Some(value) = &self.previous {
                std::env::set_var(self.name, value);
            } else {
                std::env::remove_var(self.name);
            }
        }
    }
}
const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03";
const SUPPLY_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01";
const FRESH_SUPPLY_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-02";

// Proposal/evidence names are distinct from the historical Mint-C disposition.
// No decision or prospective attempt is manufactured by this adapter.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationRecoveryProposal {
    schema: String,
    command: String,
    native_command: String,
    request_sha256: String,
    files: std::collections::BTreeMap<String, String>,
    failed_actor_sha256: String,
    proof_seconds: u64,
    attempt_seconds: u64,
}
#[derive(serde::Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum RotationRecoveryAuthorization {
    OneExactRotationResignAcceptingPriorSigningUncertainty,
    OneExactStartupPermitReissueAcceptingRetainedConsumptionAndPriorSigningUncertainty,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationRecoveryDecision {
    schema: String,
    proposal_sha256: String,
    authorization: RotationRecoveryAuthorization,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationRecoveryAttempt {
    schema: String,
    command: String,
    native_command: String,
    request_sha256: String,
    proposal_sha256: String,
    decision_sha256: String,
    boot_id: String,
    issued_monotonic_ns: u64,
    deadline_monotonic_ns: u64,
    proof_seconds: u64,
    attempt_seconds: u64,
    owner_build_id: String,
    owner_executable_sha256: String,
    original_verifier_sha256: String,
    supplemental_verifier_sha256: String,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SupplyProofRecovery {
    Initial,
    StartupReissue,
}
const ROTATION_REISSUE_PROPOSAL_SHA: &str =
    "be526859520c0fe05a698a8ef9228e3f7664be3c41565d1105e93a83298b05a3";
const ROTATION_REISSUE_DECISION_SHA: &str =
    "ce3f97fa7f9e6e443e1525f732a0db85205e3e57844a86201a6deacdaf8f516e";
const ROTATION_REISSUE_PREDECESSOR_SHA: &str =
    "18094367fec4a220dc48ae605b52ff26ee25338ade6de188fcd14f9c35132278";
const ROTATION_REISSUE_STOP_SHA: &str =
    "785d41fb5256e4f69d40dd8cd6efbad48c9ac8fc77a255d5eb97fe9b3d870a7f";
fn supply_root(root: &Path) -> bool {
    [SUPPLY_ROOT, FRESH_SUPPLY_ROOT]
        .into_iter()
        .any(|selected| root == Path::new(selected))
}
#[path = "dpos_s06_native.rs"]
mod dpos_s06;
#[path = "nam_fees_native.rs"]
mod fees;
#[path = "nam_recovery_native.rs"]
mod recovery;
#[path = "swaps_s04_native.rs"]
mod swaps_s04;
#[path = "swaps_s05_native.rs"]
mod swaps_s05;
#[path = "swaps_s06_native.rs"]
mod swaps_s06;
#[path = "swaps_s07_native.rs"]
mod swaps_s07;
#[path = "swaps_s08_native.rs"]
mod swaps_s08;
#[path = "swaps_s09_native.rs"]
mod swaps_s09;
#[path = "swaps_s09_resident.rs"]
mod swaps_s09_resident;
#[path = "swaps_s18_native.rs"]
mod swaps_s18;
#[path = "swaps_s18_dpos.rs"]
mod swaps_s18_dpos;
#[path = "swaps_s18_master.rs"]
mod swaps_s18_master;
#[path = "swaps_s18_recovered_resident.rs"]
mod swaps_s18_recovered_resident;
#[path = "swaps_s18_recovery.rs"]
mod swaps_s18_recovery;
#[path = "swaps_s18_retention.rs"]
mod swaps_s18_retention;
#[path = "view_s03_native.rs"]
mod view_s03;
#[path = "view_s07_native.rs"]
mod view_s07;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "wallet_w03_s03_native.rs"]
mod wallet_w03_s03;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "wallet_w03_s04.rs"]
mod wallet_w03_s04;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "wallet_w03_s05_native.rs"]
mod wallet_w03_s05;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "wallet_w03_s07_native.rs"]
mod wallet_w03_s07;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "wallet_w03_s07_adapter.rs"]
mod wallet_w03_s07_adapter;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "wallet_w03_s08_native.rs"]
mod wallet_w03_s08;
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "wallet_w03_staged.rs"]
mod wallet_w03_staged;
const FEE_ROOT: &str = cec_core::pndr_nam_s10_binding::RUN_ROOT;
const FEE_PREFLIGHT_ROOT: &str = cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT;
const RECOVERY_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S09/run-01";
const NAMES: [&str; 3] = ["p", "q", "r"];
fn selected_root() -> Check<PathBuf> {
    let root = std::env::var_os("CEC_NAM_PAYMENTS_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(ROOT));
    need(
        [
            ROOT,
            SUPPLY_ROOT,
            FRESH_SUPPLY_ROOT,
            RECOVERY_ROOT,
            FEE_ROOT,
            FEE_PREFLIGHT_ROOT,
            cec_core::pndr_nam_s12_binding::RUN_ROOT,
            cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT,
            cec_core::pndr_dpos_s06_binding::RUN_ROOT,
            cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS[0],
        ]
        .into_iter()
        .chain(cec_core::pndr_swaps_s04_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s05_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s06_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s08_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s07_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s09_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s18_binding::ROOTS)
        .any(|allowed| root.as_os_str() == std::ffi::OsStr::new(allowed)),
        "EXPLICIT_CANONICAL_NAM_ROOT_REQUIRED",
    )?;
    ck(setup::private_directory(&root), "ROOT_PRIVATE")?;
    Ok(root)
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialWorkerSelection {
    schema: String,
    worker_build_id: String,
    original_runtime_sha256: String,
    native_manifest_sha256: String,
    original_archive_sha256: String,
    original_provider_sha256: String,
    original_archive: PinnedFile,
    original_provider: PinnedFile,
    roles: std::collections::BTreeMap<String, PinnedFile>,
}

fn swaps_s08_c1_worker_roles(original: &Value, selection: &Value) -> Check<Value> {
    let old = original.as_object().ok_or("S08_C1_ORIGINAL_WORKERS")?;
    let selected = selection["roles"]
        .as_object()
        .ok_or("S08_C1_SELECTED_WORKERS")?;
    let changed: std::collections::BTreeSet<_> = selected
        .iter()
        .filter_map(|(name, value)| (old.get(name) != Some(value)).then_some(name.as_str()))
        .collect();
    need(
        old.keys().eq(selected.keys())
            && changed == std::collections::BTreeSet::from(["verifier", "wallet_test"])
            && selection["changed_worker_roles"] == json!(["verifier", "wallet_test"]),
        "S08_C1_ONLY_REQUIRED_WORKER_CHANGES",
    )?;
    Ok(selection["roles"].clone())
}

fn swaps_s08_c1_corrected_worker_roles(
    original: &Value,
    failed: &Value,
    correction: &Value,
) -> Check<Value> {
    let original = original.as_object().ok_or("S08_C1_ORIGINAL_WORKERS")?;
    let selected = correction["roles"]
        .as_object()
        .ok_or("S08_C1_CORRECTED_WORKERS")?;
    let expected_keys: std::collections::BTreeSet<_> = original
        .keys()
        .map(String::as_str)
        .chain(std::iter::once("supplemental_verifier"))
        .collect();
    need(
        selected
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>()
            == expected_keys
            && original
                .iter()
                .all(|(name, value)| name == "wallet_test" || selected.get(name) == Some(value))
            && selected.get("wallet_test") != original.get("wallet_test")
            && selected.get("wallet_test") != failed["roles"].get("wallet_test")
            && selected.get("supplemental_verifier") == failed["roles"].get("verifier")
            && correction["supplemental_verifier"] == selected["supplemental_verifier"]
            && selected.get("verifier") != selected.get("supplemental_verifier"),
        "S08_C1_PRESERVE_ENROLLED_PRIMARY_REQUIRE_CURRENT_SUPPLEMENT",
    )?;
    Ok(correction["roles"].clone())
}

fn swaps_s08_c1_authority_worker_roles(prior: &Value, correction: &Value) -> Check<Value> {
    let old = prior.as_object().ok_or("S08_C1_PRIOR_EXECUTION_WORKERS")?;
    let selected = correction["roles"]
        .as_object()
        .ok_or("S08_C1_AUTHORITY_WORKERS")?;
    need(
        old.keys().eq(selected.keys())
            && old.iter().all(|(name, value)| {
                matches!(name.as_str(), "wallet_test" | "supplemental_verifier")
                    || selected.get(name) == Some(value)
            })
            && selected.get("wallet_test") != old.get("wallet_test")
            && selected.get("supplemental_verifier") != old.get("supplemental_verifier")
            && correction["supplemental_verifier"] == selected["supplemental_verifier"]
            && selected.get("verifier") != selected.get("supplemental_verifier"),
        "S08_C1_AUTHORITY_ONLY_SDK_AND_CURRENT_SUPPLEMENT",
    )?;
    Ok(correction["roles"].clone())
}

const PROTECTED_HANDOVER_TIME_STARTUP_SELECTION: &str =
    "s08-protected-claim-handover-time-startup-selection.json";
const PROTECTED_HANDOVER_TIME_SELECTION: &str = "s08-protected-claim-handover-time-selection.json";
const PROTECTED_HANDOVER_SELECTION: &str = "s08-protected-claim-handover-selection.json";
const PROTECTED_CLAIM_SELECTION: &str = "s08-protected-claim-selection.json";
const PROTECTED_RELEASE_EXECUTION_SELECTION: &str =
    "s08-protected-claim-release-execution-selection.json";
const PROTECTED_RELEASE_SELECTION: &str = "s08-protected-claim-release-selection.json";
const PROTECTED_READINESS_SELECTION: &str = "s08-protected-claim-readiness-selection.json";
const PROTECTED_CLAIM_ENV: &str = "CEC_SWAPS_S08_PROTECTED_CLAIM_SELECTION";
const PROTECTED_CLOCK_ENV: &str = "CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK";

fn protected_handover_time_startup_selected(root: &Path) -> bool {
    std::env::var_os(PROTECTED_CLAIM_ENV).as_deref()
        == Some(
            root.join(PROTECTED_HANDOVER_TIME_STARTUP_SELECTION)
                .as_os_str(),
        )
}

fn protected_handover_time_selected(root: &Path) -> bool {
    protected_handover_time_startup_selected(root)
        || std::env::var_os(PROTECTED_CLAIM_ENV).as_deref()
            == Some(root.join(PROTECTED_HANDOVER_TIME_SELECTION).as_os_str())
}

fn protected_handover_selected(root: &Path) -> bool {
    protected_handover_time_selected(root)
        || std::env::var_os(PROTECTED_CLAIM_ENV).as_deref()
            == Some(root.join(PROTECTED_HANDOVER_SELECTION).as_os_str())
}

fn protected_release_execution_selected(root: &Path) -> bool {
    std::env::var_os(PROTECTED_CLAIM_ENV).as_deref()
        == Some(root.join(PROTECTED_RELEASE_EXECUTION_SELECTION).as_os_str())
}

fn protected_release_selected(root: &Path) -> bool {
    protected_release_execution_selected(root)
        || std::env::var_os(PROTECTED_CLAIM_ENV).as_deref()
            == Some(root.join(PROTECTED_RELEASE_SELECTION).as_os_str())
}

fn protected_claim_clock_for_selection(root: &Path, selection: &Path) -> Option<&'static str> {
    use crate::pndr_owner_backend::claim_continuation::{
        S08_PROTECTED_CLOCK, S08_READINESS_CLOCK, S08_RELEASE_CLOCK, S08_RELEASE_EXECUTION_CLOCK,
    };
    if selection == root.join(PROTECTED_HANDOVER_TIME_STARTUP_SELECTION) {
        Some(crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_TIME_STARTUP_CLOCK)
    } else if selection == root.join(PROTECTED_HANDOVER_TIME_SELECTION) {
        Some(crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_TIME_CLOCK)
    } else if selection == root.join(PROTECTED_HANDOVER_SELECTION) {
        Some(crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_CLOCK)
    } else if selection == root.join(PROTECTED_RELEASE_EXECUTION_SELECTION) {
        Some(S08_RELEASE_EXECUTION_CLOCK)
    } else if selection == root.join(PROTECTED_RELEASE_SELECTION) {
        Some(S08_RELEASE_CLOCK)
    } else if selection == root.join(PROTECTED_READINESS_SELECTION) {
        Some(S08_READINESS_CLOCK)
    } else if selection == root.join(PROTECTED_CLAIM_SELECTION) {
        Some(S08_PROTECTED_CLOCK)
    } else {
        None
    }
}

fn protected_claim_clock_file(root: &Path) -> Check<&'static str> {
    let selection =
        std::env::var_os(PROTECTED_CLAIM_ENV).ok_or("S08_PROTECTED_EXPLICIT_SELECTION_REQUIRED")?;
    protected_claim_clock_for_selection(root, Path::new(&selection))
        .ok_or_else(|| "S08_PROTECTED_EXACT_SELECTION_AND_PHASE".to_owned())
}

fn protected_readiness_selected(root: &Path) -> bool {
    std::env::var_os(PROTECTED_CLAIM_ENV).as_deref()
        == Some(root.join(PROTECTED_READINESS_SELECTION).as_os_str())
}

fn swaps_s08_protected_claim_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    let readiness = protected_readiness_selected(root);
    let release = protected_release_selected(root);
    let execution = protected_release_execution_selected(root);
    let handover = protected_handover_selected(root);
    let handover_time = protected_handover_time_selected(root);
    let time_startup = protected_handover_time_startup_selected(root);
    let path = root.join(if time_startup {
        PROTECTED_HANDOVER_TIME_STARTUP_SELECTION
    } else if handover_time {
        PROTECTED_HANDOVER_TIME_SELECTION
    } else if handover {
        PROTECTED_HANDOVER_SELECTION
    } else if execution {
        PROTECTED_RELEASE_EXECUTION_SELECTION
    } else if release {
        PROTECTED_RELEASE_SELECTION
    } else if readiness {
        PROTECTED_READINESS_SELECTION
    } else {
        PROTECTED_CLAIM_SELECTION
    });
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && std::env::var_os(PROTECTED_CLAIM_ENV).as_deref() == Some(path.as_os_str())
            && matches!(
                std::env::var("CEC_SWAPS_S08_PHASE").as_deref(),
                Ok("validate-profile"
                    | "protected-claim-continue"
                    | "snapshot"
                    | "transfer"
                    | "command")
            )
            && !std::env::vars_os().any(|(name, _)| {
                let name = name.to_string_lossy();
                [
                    "C1_",
                    "C2_",
                    "C2R_",
                    "UNIT2_",
                    "UNIT3_",
                    "UNIT4_",
                    "STARTUP_REISSUE_",
                    "RETAINED_COMPLETION_",
                ]
                .iter()
                .any(|prefix| {
                    name.strip_prefix("CEC_SWAPS_S08_")
                        .is_some_and(|name| name.starts_with(prefix))
                })
            }),
        "S08_PROTECTED_EXACT_SELECTION_AND_PHASE",
    )?;
    let raw = read(&path, 1 << 20)?;
    let selected: Value = ck(serde_json::from_slice(&raw), "S08_PROTECTED_SELECTION")?;
    let context = &selected["context"];
    need(
        selected["schema"] == "cec-swaps-s08-protected-claim-selection-v1"
            && selected["scope"] == "PROTECTED_ORIGINAL_CLAIM_ONLY"
            && selected["mode"] == "PROTECTED_RETAINED_CANDIDATE_ONLY"
            && selected["offline_complete"] == true
            && selected["root"] == root.to_string_lossy().as_ref()
            && context["protected_claim"] == true
            && (context["readiness_correction"] == true) == readiness
            && (context["release_successor"] == true) == release
            && (selected["release_successor"] == true) == release
            && (selected["release_execution_successor"] == true) == execution
            && (context["release_execution_successor"] == true) == execution
            && (selected["handover_successor"] == true) == handover
            && (context["handover_successor"] == true) == handover
            && (selected["handover_time_amendment"] == true) == handover_time
            && (context["handover_time_amendment"] == true) == handover_time
            && (selected["handover_time_startup_execution"] == true) == time_startup
            && (context["handover_time_startup_execution"] == true) == time_startup
            && context["root"] == selected["root"]
            && context["restored_owner"] == cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT,
        "S08_PROTECTED_SELECTED_EXACT_ORIGINAL",
    )?;
    if handover {
        need(
            [
                "readiness_correction",
                "release_successor",
                "release_execution_successor",
            ]
            .iter()
            .all(|field| selected[*field] == false && context[*field] == false),
            "S08_HANDOVER_EXCLUSIVE_FLAGS",
        )?;
    }
    for (field, file) in [
        (
            "original_selection_sha256",
            "s08-retained-completion-selection.json",
        ),
        (
            "previous_clock_sha256",
            "s08-retained-completion-started.json",
        ),
        (
            "previous_execution_sha256",
            "s08-retained-completion-execution-correction.json",
        ),
        (
            "stopped_state_sha256",
            if time_startup {
                "protected-claim-handover-time-startup-stopped-state.json"
            } else if handover_time {
                "protected-claim-handover-headroom-stopped-state.json"
            } else if handover {
                "protected-claim-handover-stopped-state.json"
            } else if execution {
                "protected-claim-release-startup-stopped-state.json"
            } else if release {
                "protected-claim-release-stopped-state.json"
            } else if readiness {
                "protected-claim-readiness-stopped-state.json"
            } else {
                "retained-completion-terminal-stopped-state.json"
            },
        ),
        (
            "stopped_reconciliation_sha256",
            if handover {
                "protected-claim-handover-stopped-reconciliation.json"
            } else if execution {
                "protected-claim-release-startup-signed-tip-comparison.json"
            } else if release {
                "protected-claim-release-stopped-reconciliation.json"
            } else if readiness {
                "protected-claim-readiness-stopped-reconciliation.json"
            } else {
                "protected-claim-stopped-reconciliation.json"
            },
        ),
        (
            "time_owner_decision_sha256",
            if time_startup {
                "protected-claim-handover-time-startup-owner-decision.json"
            } else if handover_time {
                "protected-claim-handover-time-owner-decision.json"
            } else if handover {
                "protected-claim-handover-owner-decision.json"
            } else if execution {
                "protected-claim-release-execution-owner-decision.json"
            } else if release {
                "protected-claim-release-owner-decision.json"
            } else if readiness {
                "protected-claim-readiness-owner-decision.json"
            } else {
                "protected-claim-owner-decision.json"
            },
        ),
    ] {
        need(
            selected[field] == hex::encode(Sha256::digest(read(&root.join(file), 1 << 20)?)),
            "S08_PROTECTED_AUTHENTICATED_PREDECESSORS",
        )?;
    }
    if readiness || release || handover {
        for (field, file) in [
            (
                "previous_protected_selection_sha256",
                if release || handover {
                    PROTECTED_READINESS_SELECTION
                } else {
                    PROTECTED_CLAIM_SELECTION
                },
            ),
            (
                "previous_protected_clock_sha256",
                if release || handover {
                    crate::pndr_owner_backend::claim_continuation::S08_READINESS_CLOCK
                } else {
                    crate::pndr_owner_backend::claim_continuation::S08_PROTECTED_CLOCK
                },
            ),
            (
                "previous_protected_owner_decision_sha256",
                if release || handover {
                    "protected-claim-readiness-owner-decision.json"
                } else {
                    "protected-claim-owner-decision.json"
                },
            ),
            (
                "previous_protected_pin_sha256",
                if release || handover {
                    "restored/bob/swap-s08-protected-claim-readiness.json"
                } else {
                    "restored/bob/swap-s08-protected-claim-continuation.json"
                },
            ),
            (
                "previous_protected_used_sha256",
                if release || handover {
                    "restored/bob/swap-s08-protected-claim-readiness.used"
                } else {
                    "restored/bob/swap-s08-protected-claim-continuation.used"
                },
            ),
        ] {
            need(
                selected[field] == hex::encode(Sha256::digest(read(&root.join(file), 1 << 20)?)),
                "S08_PROTECTED_READINESS_AUTHENTICATED_PREDECESSORS",
            )?;
        }
    }
    if release || handover {
        need(
            selected["previous_protected_query_sha256"]
                == hex::encode(Sha256::digest(read(
                    &root.join(crate::pndr_owner_backend::claim_continuation::S08_READINESS_QUERY),
                    1 << 20,
                )?)),
            "S08_RELEASE_AUTHENTICATED_PREVIOUS_QUERY",
        )?;
    }
    if execution || handover {
        for (field, file) in [
            (
                "previous_release_selection_sha256",
                if handover {
                    PROTECTED_RELEASE_EXECUTION_SELECTION
                } else {
                    PROTECTED_RELEASE_SELECTION
                },
            ),
            (
                "previous_release_clock_sha256",
                if handover {
                    crate::pndr_owner_backend::claim_continuation::S08_RELEASE_EXECUTION_CLOCK
                } else {
                    crate::pndr_owner_backend::claim_continuation::S08_RELEASE_CLOCK
                },
            ),
            (
                "previous_release_owner_decision_sha256",
                if handover {
                    "protected-claim-release-execution-owner-decision.json"
                } else {
                    "protected-claim-release-owner-decision.json"
                },
            ),
        ] {
            need(
                selected[field] == hex::encode(Sha256::digest(read(&root.join(file), 1 << 20)?)),
                "S08_RELEASE_EXECUTION_AUTHENTICATED_PREDECESSORS",
            )?;
        }
    }
    if handover {
        for (field, file) in [
            (
                "previous_release_query_sha256",
                crate::pndr_owner_backend::claim_continuation::S08_RELEASE_QUERY,
            ),
            (
                "previous_release_pin_sha256",
                "restored/bob/swap-s08-protected-claim-release.json",
            ),
            (
                "previous_release_used_sha256",
                "restored/bob/swap-s08-protected-claim-release.used",
            ),
        ] {
            need(
                selected[field] == hex::encode(Sha256::digest(read(&root.join(file), 1 << 20)?)),
                "S08_HANDOVER_AUTHENTICATED_RELEASE_USE",
            )?;
        }
    }
    if handover_time {
        for (field, file) in [
            (
                "previous_handover_selection_sha256",
                PROTECTED_HANDOVER_SELECTION,
            ),
            (
                "previous_handover_clock_sha256",
                crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_CLOCK,
            ),
            (
                "previous_handover_owner_decision_sha256",
                "protected-claim-handover-owner-decision.json",
            ),
            (
                "previous_handover_query_sha256",
                crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_QUERY,
            ),
            (
                "previous_handover_pin_sha256",
                "restored/bob/swap-s08-protected-claim-handover.json",
            ),
        ] {
            need(
                selected[field] == hex::encode(Sha256::digest(read(&root.join(file), 1 << 20)?)),
                "S08_UNUSED_HANDOVER_TIME_PREDECESSORS",
            )?;
        }
    }
    if handover_time {
        let decision: Value = ck(
            serde_json::from_slice(&read(
                &root.join("protected-claim-handover-time-owner-decision.json"),
                1 << 20,
            )?),
            "S08_UNUSED_HANDOVER_ALLOWANCE_DECISION",
        )?;
        need(
            decision["explicit_allowance_approval"] == true
                && decision["new_independent_user_reply"] == true
                && decision["budget_seconds"] == 9000
                && decision["action_seconds"] == 8400
                && decision["cleanup_reserve_seconds"] == 600
                && ["allowance_approval_quote", "allowance_approval_question"]
                    .iter()
                    .all(|field| {
                        decision[*field]
                            .as_str()
                            .is_some_and(|v| !v.trim().is_empty())
                    }),
            "S08_UNUSED_HANDOVER_EXPLICIT_ALLOWANCE",
        )?;
    }
    if time_startup {
        for (field, file) in [
            (
                "previous_time_selection_sha256",
                PROTECTED_HANDOVER_TIME_SELECTION,
            ),
            (
                "previous_time_clock_sha256",
                crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_TIME_CLOCK,
            ),
            (
                "previous_time_owner_decision_sha256",
                "protected-claim-handover-time-owner-decision.json",
            ),
        ] {
            need(
                selected[field] == hex::encode(Sha256::digest(read(&root.join(file), 1 << 20)?)),
                "S08_TIME_STARTUP_PREDECESSORS",
            )?;
        }
        let continuing: Value = ck(
            serde_json::from_slice(&read(
                &root.join("protected-claim-handover-time-startup-owner-decision.json"),
                1 << 20,
            )?),
            "S08_TIME_STARTUP_DECISION",
        )?;
        let original: Value = ck(
            serde_json::from_slice(&read(
                &root.join("protected-claim-handover-time-owner-decision.json"),
                1 << 20,
            )?),
            "S08_TIME_STARTUP_ORIGINAL_DECISION",
        )?;
        need(
            continuing["schema"]
                == "cec-swaps-s08-protected-claim-handover-time-startup-owner-decision-v1"
                && continuing["new_independent_user_reply"] == false
                && continuing["budget_seconds"] == 9000
                && continuing["action_seconds"] == 8400
                && continuing["cleanup_reserve_seconds"] == 600
                && continuing["continuation_authorization_quote"]
                    == original["allowance_approval_quote"]
                && ["allowance_approval_quote", "allowance_approval_question"]
                    .iter()
                    .all(|field| continuing[*field] == original[*field]),
            "S08_TIME_STARTUP_CONTINUING_AUTHORIZATION",
        )?;
    }
    Ok((raw, selected))
}

fn swaps_s08_protected_claim_context(root: &Path) -> Check<(Value, Id, Value, Id)> {
    let (raw, selected) = swaps_s08_protected_claim_selection(root)?;
    let readiness = protected_readiness_selected(root);
    let release = protected_release_selected(root);
    let execution = protected_release_execution_selected(root);
    let handover = protected_handover_selected(root);
    let handover_time = protected_handover_time_selected(root);
    let time_startup = protected_handover_time_startup_selected(root);
    let path = root.join(protected_claim_clock_file(root)?);
    need(
        std::env::var_os(PROTECTED_CLOCK_ENV).as_deref() == Some(path.as_os_str()),
        "S08_PROTECTED_EXPLICIT_CLOCK",
    )?;
    let bytes = read(&path, 65536)?;
    let current: Value = ck(serde_json::from_slice(&bytes), "S08_PROTECTED_CLOCK")?;
    let selection: Id = Sha256::digest(raw).into();
    need(
        current["selection_sha256"] == hex::encode(selection)
            && (current["readiness_correction"] == true) == readiness
            && (current["release_successor"] == true) == release
            && (current["release_execution_successor"] == true) == execution
            && (current["handover_successor"] == true) == handover
            && (current["handover_time_amendment"] == true) == handover_time
            && (current["handover_time_startup_execution"] == true) == time_startup,
        "S08_PROTECTED_SELECTED_CLOCK",
    )?;
    for field in [
        "original_selection_sha256",
        "previous_clock_sha256",
        "previous_execution_sha256",
        "financial_owner_decision_sha256",
        "prior_time_owner_decision_sha256",
        "time_owner_decision_sha256",
        "stopped_state_sha256",
        "stopped_reconciliation_sha256",
        "expected_consumed_grant_digest_hex",
    ] {
        need(
            current[field] == selected[field] && current[field].is_string(),
            "S08_PROTECTED_CLOCK_LINEAGE",
        )?;
    }
    if readiness || release || handover {
        for field in [
            "previous_protected_selection_sha256",
            "previous_protected_clock_sha256",
            "previous_protected_owner_decision_sha256",
            "previous_protected_query_sha256",
            "previous_protected_pin_sha256",
            "previous_protected_used_sha256",
        ] {
            need(
                current[field] == selected[field] && current[field].is_string(),
                "S08_PROTECTED_READINESS_CLOCK_LINEAGE",
            )?;
        }
    }
    if execution || handover {
        for field in [
            "previous_release_selection_sha256",
            "previous_release_clock_sha256",
            "previous_release_owner_decision_sha256",
        ] {
            need(
                current[field] == selected[field] && current[field].is_string(),
                "S08_RELEASE_EXECUTION_CLOCK_LINEAGE",
            )?;
        }
    }
    if handover {
        for field in [
            "previous_release_query_sha256",
            "previous_release_pin_sha256",
            "previous_release_used_sha256",
        ] {
            need(
                current[field] == selected[field] && current[field].is_string(),
                "S08_HANDOVER_CLOCK_RELEASE_USE",
            )?;
        }
    }
    if handover_time {
        for field in [
            "previous_handover_selection_sha256",
            "previous_handover_clock_sha256",
            "previous_handover_owner_decision_sha256",
            "previous_handover_query_sha256",
            "previous_handover_pin_sha256",
        ] {
            need(
                current[field] == selected[field] && current[field].is_string(),
                "S08_UNUSED_HANDOVER_TIME_CLOCK_LINEAGE",
            )?;
        }
    }
    if time_startup {
        for field in [
            "previous_time_selection_sha256",
            "previous_time_clock_sha256",
            "previous_time_owner_decision_sha256",
        ] {
            need(
                current[field] == selected[field] && current[field].is_string(),
                "S08_TIME_STARTUP_CLOCK_LINEAGE",
            )?;
        }
    }
    let marker = ck(
        serde_json::from_slice(&read(&root.join("original-owner-offline.json"), 262144)?),
        "S08_PROTECTED_SOURCE_DENIAL",
    )?;
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
            && clock.tv_sec >= 0
            && clock.tv_nsec >= 0,
        "S08_PROTECTED_MONOTONIC",
    )?;
    let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
    let phase = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .map_err(|_| "S08_PROTECTED_PHASE")?
        .parse::<u128>()
        .map_err(|_| "S08_PROTECTED_PHASE")?;
    need(
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            &selected,
            &current,
            now,
            phase,
            phase,
            SwapsS08CompletionParent::ProtectedCandidate,
        ),
        "S08_PROTECTED_CURRENT_CLOCK",
    )?;
    Ok((selected, selection, current, Sha256::digest(bytes).into()))
}

fn select_swaps_s08_protected_claim_workers(root: &Path, roles: &mut Value) -> Check<bool> {
    if std::env::var_os(PROTECTED_CLAIM_ENV).is_none() {
        need(
            !root.join(PROTECTED_CLAIM_SELECTION).exists(),
            "S08_PROTECTED_EXPLICIT_SELECTION_REQUIRED",
        )?;
        return Ok(false);
    }
    let (_, selected) = swaps_s08_protected_claim_selection(root)?;
    let prior: Value = ck(
        serde_json::from_slice(&read(
            &root.join(if protected_handover_time_startup_selected(root) {
                PROTECTED_HANDOVER_TIME_SELECTION
            } else if protected_handover_time_selected(root) {
                PROTECTED_HANDOVER_SELECTION
            } else if protected_handover_selected(root) {
                PROTECTED_RELEASE_EXECUTION_SELECTION
            } else if protected_release_execution_selected(root) {
                PROTECTED_RELEASE_SELECTION
            } else if protected_release_selected(root) {
                PROTECTED_READINESS_SELECTION
            } else if protected_readiness_selected(root) {
                PROTECTED_CLAIM_SELECTION
            } else {
                "s08-retained-completion-execution-correction.json"
            }),
            1 << 20,
        )?),
        "S08_PROTECTED_PRIOR_ROLES",
    )?;
    check_swaps_s08_protected_roles(&prior["roles"], &selected)?;
    for name in ["wallet_test", "wallet", "verifier", "supplemental_verifier"] {
        let pin: PinnedFile = ck(
            serde_json::from_value(selected["roles"][name].clone()),
            "S08_PROTECTED_PINNED_ROLE",
        )?;
        ck(pin.worker(), "S08_PROTECTED_ACTUAL_ROLE")?;
    }
    if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile") {
        swaps_s08_protected_claim_context(root)?;
    }
    *roles = selected["roles"].clone();
    Ok(true)
}

fn check_swaps_s08_protected_roles(previous: &Value, selected: &Value) -> Check {
    let chosen = selected["roles"].as_object().ok_or("S08_PROTECTED_ROLES")?;
    let before = previous.as_object().ok_or("S08_PROTECTED_PRIOR_ROLES")?;
    need(
        chosen.len() == before.len()
            && before.iter().all(|(name, pin)| {
                chosen.get(name).is_some_and(|current| {
                    matches!(
                        name.as_str(),
                        "wallet_test" | "wallet" | "supplemental_verifier"
                    ) || pin == current
                })
            })
            && chosen.get("wallet_test") != before.get("wallet_test")
            && chosen.get("supplemental_verifier").is_some_and(|pin| {
                *pin == selected["supplemental_verifier"] && Some(pin) != chosen.get("verifier")
            }),
        "S08_PROTECTED_UNCHANGED_WORKERS",
    )
}

#[test]
fn s08_protected_roles_select_current_auditor_and_preserve_primary() {
    let previous = json!({"wallet_test":"prior-sdk","wallet":"prior-wallet",
        "verifier":"enrolled-primary","supplemental_verifier":"prior-auditor","provider":"original"});
    let selected = json!({"roles":{"wallet_test":"new-sdk","wallet":"new-wallet",
        "verifier":"enrolled-primary","supplemental_verifier":"new-auditor","provider":"original"},
        "supplemental_verifier":"new-auditor"});
    check_swaps_s08_protected_roles(&previous, &selected).unwrap();
    for name in ["verifier", "supplemental_verifier", "provider"] {
        let mut crossed = selected.clone();
        crossed["roles"][name] = json!("different");
        assert!(check_swaps_s08_protected_roles(&previous, &crossed).is_err());
    }
}

fn swaps_s08_retained_completion_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    let path = root.join("s08-retained-completion-selection.json");
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION").as_deref()
                == Some(path.as_os_str()),
        "S08_RETAINED_COMPLETION_EXPLICIT_SELECTION",
    )?;
    need(
        !std::env::vars_os().any(|(name, _)| {
            let name = name.to_string_lossy();
            [
                "CEC_SWAPS_S08_C1_",
                "CEC_SWAPS_S08_C2_",
                "CEC_SWAPS_S08_C2R_",
                "CEC_SWAPS_S08_STARTUP_REISSUE_",
                "CEC_SWAPS_S08_UNIT2_",
                "CEC_SWAPS_S08_UNIT3_",
                "CEC_SWAPS_S08_UNIT4_",
            ]
            .iter()
            .any(|prefix| name.starts_with(prefix))
        }),
        "S08_RETAINED_COMPLETION_NO_OLD_ACTIVE_CLOCK",
    )?;
    need(
        matches!(
            std::env::var("CEC_SWAPS_S08_PHASE").as_deref(),
            Ok("validate-profile"
                | "retained-completion-continue"
                | "snapshot"
                | "transfer"
                | "command")
        ),
        "S08_RETAINED_COMPLETION_ORDINARY_PHASE_ONLY",
    )?;
    let raw = read(&path, 1 << 20)?;
    let selected: Value = ck(
        serde_json::from_slice(&raw),
        "S08_RETAINED_COMPLETION_SELECTION",
    )?;
    let digest = |file: &str, cap| -> Check<String> {
        Ok(hex::encode(Sha256::digest(read(&root.join(file), cap)?)))
    };
    // Earlier selections and clocks are retained lineage DATA, never active timers.
    let prior: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-unit4-completion-allowance-selection.json"),
            1 << 20,
        )?),
        "S08_RETAINED_COMPLETION_PRIOR_DATA",
    )?;
    let decision: Value = ck(
        serde_json::from_slice(&read(
            &root.join("retained-completion-owner-decision.json"),
            65536,
        )?),
        "S08_RETAINED_COMPLETION_OWNER_DECISION",
    )?;
    let context = &selected["context"];
    need(
        selected["schema"] == "cec-swaps-s08-retained-completion-selection-v1"
            && selected["mode"] == "ORDINARY_RETAINED_OUTBOX_ONLY"
            && selected["scope"] == "RETAINED_PROVED_ORIGINAL_TIME_ONLY"
            && selected["offline_complete"] == true
            && selected["root"] == root.to_string_lossy().as_ref()
            && context["root"] == selected["root"]
            && context["schema"] == "cec-swaps-s08-c2r-context-v1"
            && context["restored_owner"] == root.join("restored/bob").to_string_lossy().as_ref()
            && context["retained_completion"] == true
            && context["expected"] == prior["context"]["expected"]
            && context["original_ticks"] == 3
            && context["effective_ticks"] == 4
            && context["max_ticks"] == 64
            && context["maximum_height"] == 4096
            && context["monitor_max_height"] == 4095
            && context["remaining_forecast"]["action_seconds"] == 2500
            && context["remaining_forecast"]["cleanup_seconds"] == 600
            && selected["stopped_state_file"] == "unit4-completion-allowance-stopped-state.json"
            && context["stopped_state_file"] == selected["stopped_state_file"]
            && selected["stopped_state_sha256"]
                == digest("unit4-completion-allowance-stopped-state.json", 1 << 20)?
            && selected["original_selection_sha256"]
                == digest("s08-unit4-completion-allowance-selection.json", 1 << 20)?
            && selected["prior_supplement_sha256"]
                == digest("s08-unit4-completion-allowance-started.json", 65536)?
            && selected["financial_owner_decision_sha256"]
                == prior["financial_owner_decision_sha256"]
            && selected["prior_time_owner_decision_sha256"] == prior["time_owner_decision_sha256"]
            && selected["owner_decision_sha256"]
                == digest("retained-completion-owner-decision.json", 65536)?
            && selected["time_owner_decision_sha256"] == selected["owner_decision_sha256"]
            && selected["expected_consumed_grant_digest_hex"]
                .as_str()
                .is_some_and(|s| {
                    hex::decode(s).is_ok_and(|v| v.len() == 32 && v.iter().any(|b| *b != 0))
                }),
        "S08_RETAINED_COMPLETION_EXACT_PROVED_LINEAGE",
    )?;
    need(
        decision["schema"] == "cec-swaps-s08-retained-completion-owner-decision-v1"
            && decision["explicit_owner_approval"] == true
            && decision["scope"] == "RETAINED_PROVED_ORIGINAL_TIME_ONLY"
            && decision["new_financial_children_authorized"] == 0
            && decision["new_proofs_authorized"] == 0
            && decision["financial_slot"] == 4
            && decision["existing_unit4_slot_only"] == true
            && decision["budget_seconds"] == 7200
            && decision["action_seconds"] == 6600
            && decision["cleanup_reserve_seconds"] == 600,
        "S08_RETAINED_COMPLETION_EXPLICIT_TIME_ONLY_AUTHORITY",
    )?;
    Ok((raw, selected))
}

fn swaps_s08_retained_completion_context(root: &Path) -> Check<(Value, Id, Value, Id)> {
    let (raw, selected) = swaps_s08_retained_completion_selection(root)?;
    let path = root.join("s08-retained-completion-started.json");
    need(
        std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT").as_deref()
            == Some(path.as_os_str()),
        "S08_RETAINED_COMPLETION_EXPLICIT_NEW_CLOCK",
    )?;
    let bytes = read(&path, 65536)?;
    let current: Value = ck(
        serde_json::from_slice(&bytes),
        "S08_RETAINED_COMPLETION_CLOCK",
    )?;
    let selection_digest: Id = Sha256::digest(raw).into();
    need(
        current["selection_sha256"] == hex::encode(selection_digest)
            && current["scope"] == "RETAINED_PROVED_ORIGINAL_TIME_ONLY",
        "S08_RETAINED_COMPLETION_SELECTED_NEW_CLOCK",
    )?;
    for key in [
        "owner_decision_sha256",
        "time_owner_decision_sha256",
        "original_selection_sha256",
        "prior_supplement_sha256",
        "financial_owner_decision_sha256",
        "prior_time_owner_decision_sha256",
        "expected_consumed_grant_digest_hex",
        "stopped_state_sha256",
    ] {
        need(
            current[key] == selected[key],
            "S08_RETAINED_COMPLETION_CLOCK_LINEAGE",
        )?;
    }
    let marker: Value = ck(
        serde_json::from_slice(&read(&root.join("original-owner-offline.json"), 262144)?),
        "S08_RETAINED_COMPLETION_SOURCE_DENIAL",
    )?;
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
            && clock.tv_sec >= 0
            && clock.tv_nsec >= 0,
        "S08_RETAINED_COMPLETION_MONOTONIC",
    )?;
    let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
    let phase = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .map_err(|_| "S08_RETAINED_COMPLETION_PHASE")?
        .parse::<u128>()
        .map_err(|_| "S08_RETAINED_COMPLETION_PHASE_ENCODING")?;
    need(
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            &selected,
            &current,
            now,
            phase,
            phase,
            SwapsS08CompletionParent::RetainedCandidate,
        ),
        "S08_RETAINED_COMPLETION_BOUNDED_PROSPECTIVE_TIME",
    )?;
    Ok((
        selected,
        selection_digest,
        current,
        Sha256::digest(bytes).into(),
    ))
}

fn select_swaps_s08_retained_completion_workers(root: &Path, roles: &mut Value) -> Check<bool> {
    if std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION").is_none() {
        need(
            !root.join("s08-retained-completion-selection.json").exists(),
            "S08_RETAINED_COMPLETION_EXPLICIT_SELECTION_REQUIRED",
        )?;
        return Ok(false);
    }
    let (_, selected) = swaps_s08_retained_completion_selection(root)?;
    let prior: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-unit4-completion-allowance-selection.json"),
            1 << 20,
        )?),
        "S08_RETAINED_COMPLETION_PRIOR_ROLES",
    )?;
    let mut chosen = swaps_s08_retained_worker_roles(&prior["roles"], &selected)?;
    let correction_path = root.join("s08-retained-completion-execution-correction.json");
    if std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_EXECUTION_CORRECTION").is_some() {
        need(
            std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_EXECUTION_CORRECTION").as_deref()
                == Some(correction_path.as_os_str()),
            "S08_RETAINED_EXECUTION_EXPLICIT_CORRECTION",
        )?;
        let correction: Value = ck(
            serde_json::from_slice(&read(&correction_path, 1 << 20)?),
            "S08_RETAINED_EXECUTION_CORRECTION",
        )?;
        let selection_raw = read(
            &root.join("s08-retained-completion-selection.json"),
            1 << 20,
        )?;
        let supplement_raw = read(&root.join("s08-retained-completion-started.json"), 65536)?;
        need(
            correction["schema"] == "cec-swaps-s08-retained-completion-execution-correction-v1"
                && correction["root"] == root.to_string_lossy().as_ref()
                && correction["original_selection_sha256"]
                    == hex::encode(Sha256::digest(&selection_raw))
                && correction["supplement_sha256"] == hex::encode(Sha256::digest(&supplement_raw))
                && correction["owner_decision_sha256"] == selected["owner_decision_sha256"],
            "S08_RETAINED_EXECUTION_SAME_SELECTION_CLOCK_AND_RUNTIME",
        )?;
        let retained = correction["context"]["retained_files"]
            .as_object()
            .ok_or("S08_RETAINED_EXECUTION_RETAINED_METADATA")?;
        // Original actor/client/capture paths remain source-denied in the
        // guest. The controller checks their hashes; this reader authenticates
        // only the copied metadata closure needed for the software override.
        for name in [
            "retained-completion-first-stopped-state.json",
            "retained-candidate-reconciliation.json",
            "retained-completion-preflight.json",
        ] {
            need(
                retained.get(name)
                    == Some(&json!(hex::encode(Sha256::digest(read(
                        &root.join(name),
                        1 << 20
                    )?)))),
                "S08_RETAINED_EXECUTION_ACTUAL_METADATA_BYTES",
            )?;
        }
        let stopped: Value = ck(
            serde_json::from_slice(&read(
                &root.join("retained-completion-first-stopped-state.json"),
                1 << 20,
            )?),
            "S08_RETAINED_EXECUTION_STOPPED_METADATA",
        )?;
        need(
            stopped["schema"] == "cec-swaps-s08-retained-completion-first-stopped-v1"
                && stopped["status"] == "PASS"
                && stopped["scope"] == "STOPPED_INVENTORY_ONLY"
                && stopped["selection_sha256"] == correction["original_selection_sha256"]
                && stopped["supplement_sha256"] == correction["supplement_sha256"],
            "S08_RETAINED_EXECUTION_SAME_STOPPED_ATTEMPT",
        )?;
        chosen = swaps_s08_retained_execution_roles(&chosen, &correction)?;
    } else {
        need(
            !correction_path.exists(),
            "S08_RETAINED_EXECUTION_CORRECTION_REQUIRED",
        )?;
    }
    for name in ["wallet_test", "wallet", "verifier", "supplemental_verifier"] {
        let pin: PinnedFile = ck(
            serde_json::from_value(chosen[name].clone()),
            "S08_RETAINED_COMPLETION_ROLE",
        )?;
        ck(pin.worker(), "S08_RETAINED_COMPLETION_ACTUAL_ROLE")?;
    }
    if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile")
        || root.join("s08-retained-completion-started.json").exists()
    {
        swaps_s08_retained_completion_context(root)?;
    }
    *roles = chosen;
    Ok(true)
}

fn swaps_s08_unit4_completion_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    let path = root.join("s08-unit4-completion-allowance-selection.json");
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").as_deref()
                == Some(path.as_os_str()),
        "S08_UNIT4_COMPLETION_EXPLICIT_TIME_SELECTION",
    )?;
    need(
        !std::env::vars_os().any(|(key, _)| {
            let key = key.to_string_lossy();
            [
                "CEC_SWAPS_S08_C1_",
                "CEC_SWAPS_S08_C2_",
                "CEC_SWAPS_S08_C2R_",
                "CEC_SWAPS_S08_STARTUP_REISSUE_",
                "CEC_SWAPS_S08_UNIT2_",
                "CEC_SWAPS_S08_UNIT3_",
            ]
            .iter()
            .any(|p| key.starts_with(p))
                || matches!(
                    key.as_ref(),
                    "CEC_SWAPS_S08_UNIT4_SELECTION"
                        | "CEC_SWAPS_S08_UNIT4_SUPPLEMENT"
                        | "CEC_SWAPS_S08_UNIT4_EXECUTION_CORRECTION"
                )
        }),
        "S08_UNIT4_COMPLETION_NO_EXPIRED_ACTIVE_CLOCK",
    )?;
    let raw = read(&path, 1 << 20)?;
    let selected: Value = ck(
        serde_json::from_slice(&raw),
        "S08_UNIT4_COMPLETION_SELECTION",
    )?;
    let original: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-exact-original-unit4-selection.json"),
            1 << 20,
        )?),
        "S08_UNIT4_COMPLETION_FINANCIAL_DATA",
    )?;
    let decision: Value = ck(
        serde_json::from_slice(&read(
            &root.join("unit4-completion-allowance-owner-decision.json"),
            65536,
        )?),
        "S08_UNIT4_COMPLETION_NEW_TIME_DECISION",
    )?;
    let digest = |name: &str, cap| -> Check<String> {
        Ok(hex::encode(Sha256::digest(read(&root.join(name), cap)?)))
    };
    let c = &selected["context"];
    need(
        selected["schema"] == "cec-swaps-s08-unit4-completion-allowance-selection-v1"
            && selected["scope"] == "TIME_ONLY_UNIT4_COMPLETION"
            && selected["financial_slot"] == 4
            && selected["existing_unit4_slot_only"] == true
            && selected["offline_complete"] == true
            && selected["root"] == root.to_string_lossy().as_ref()
            && c["root"] == selected["root"]
            && c["restored_owner"] == root.join("restored/bob").to_string_lossy().as_ref()
            && c["schema"] == "cec-swaps-s08-c2r-context-v1"
            && c["unit4_completion_allowance"] == true
            && c["expected"] == original["context"]["expected"]
            && c["original_ticks"] == 3
            && c["effective_ticks"] == 4
            && c["max_ticks"] == 64
            && c["maximum_height"] == 4096
            && c["monitor_max_height"] == 4095
            && c["remaining_forecast"]["action_seconds"] == 2500
            && c["remaining_forecast"]["cleanup_seconds"] == 600
            && selected["financial_owner_decision_sha256"] == selected["owner_decision_sha256"]
            && selected["financial_owner_decision_sha256"]
                == digest("unit4-exact-original-owner-decision.json", 65536)?
            && selected["unit4_selection_sha256"]
                == digest("s08-exact-original-unit4-selection.json", 1 << 20)?
            && selected["prior_supplement_sha256"]
                == digest("s08-exact-original-unit4-started.json", 65536)?
            && selected["unit4_execution_sha256"]
                == digest(
                    "s08-exact-original-unit4-execution-correction.json",
                    1 << 20,
                )?
            && selected["time_owner_decision_sha256"]
                == digest("unit4-completion-allowance-owner-decision.json", 65536)?
            && selected["time_stopped_state_sha256"]
                == digest("unit4-retry-stopped-state.json", 1 << 20)?
            && selected["replay_reconciliation_sha256"]
                == digest("unit4-stopped-replay-reconciliation.json", 1 << 20)?
            && c["retained_files"]["runtime.json"] == digest("runtime.json", 65536)?
            && c["retained_files"]["native/manifest.json"]
                == digest("native/manifest.json", 4 << 20)?,
        "S08_UNIT4_COMPLETION_TIME_ONLY_LINEAGE",
    )?;
    for key in [
        "predecessor_selection_sha256",
        "predecessor_supplement_sha256",
        "stopped_state_sha256",
        "owner_decision_sha256",
        "unknown_evidence_sha256",
        "predecessor_grant_file_sha256",
        "predecessor_grant_digest_hex",
    ] {
        need(
            selected[key] == original[key],
            "S08_UNIT4_COMPLETION_FINANCIAL_AUTHORITY_UNCHANGED",
        )?;
    }
    need(
        decision["schema"] == "cec-swaps-s08-unit4-completion-allowance-owner-decision-v1"
            && decision["explicit_owner_approval"] == true
            && decision["scope"] == "TIME_ONLY_UNIT4_COMPLETION"
            && decision["financial_slot"] == 4
            && decision["existing_unit4_slot_only"] == true
            && decision["new_financial_children_authorized"] == 0
            && decision["user_authorization_quote"] == "I authorize a new allowance"
            && decision["completion_authorization_quote"]
                == "And I authorize whatever you need to complete the task"
            && decision["budget_seconds"] == 7200
            && decision["action_seconds"] == 6600
            && decision["cleanup_reserve_seconds"] == 600
            && decision["unit4_selection_sha256"] == selected["unit4_selection_sha256"]
            && decision["prior_supplement_sha256"] == selected["prior_supplement_sha256"]
            && decision["unit4_execution_sha256"] == selected["unit4_execution_sha256"]
            && decision["financial_owner_decision_sha256"] == selected["owner_decision_sha256"]
            && decision["stopped_state_sha256"] == selected["time_stopped_state_sha256"]
            && decision["replay_reconciliation_sha256"] == selected["replay_reconciliation_sha256"]
            && decision["predecessor_grant_digest_hex"] == selected["predecessor_grant_digest_hex"],
        "S08_UNIT4_COMPLETION_EXPLICIT_TIME_NOT_NEW_FINANCIAL_CHILD",
    )?;
    Ok((raw, selected))
}

fn swaps_s08_current_unit4_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    if std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_some() {
        swaps_s08_unit4_completion_selection(root)
    } else {
        swaps_s08_unit4_selection(root)
    }
}

fn swaps_s08_unit4_completion_context(root: &Path) -> Check<(Value, Id, Value, Id)> {
    let (raw, selected) = swaps_s08_unit4_completion_selection(root)?;
    let path = root.join("s08-unit4-completion-allowance-started.json");
    need(
        std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SUPPLEMENT").as_deref()
            == Some(path.as_os_str()),
        "S08_UNIT4_COMPLETION_EXPLICIT_CURRENT_CLOCK",
    )?;
    let bytes = read(&path, 65536)?;
    let current: Value = ck(serde_json::from_slice(&bytes), "S08_UNIT4_COMPLETION_CLOCK")?;
    let selected_digest: Id = Sha256::digest(raw).into();
    need(
        current["selection_sha256"] == hex::encode(selected_digest)
            && current["scope"] == "TIME_ONLY_UNIT4_COMPLETION"
            && current["financial_slot"] == 4
            && current["existing_unit4_slot_only"] == true,
        "S08_UNIT4_COMPLETION_SAME_UNUSED_SLOT",
    )?;
    for key in [
        "unit4_selection_sha256",
        "prior_supplement_sha256",
        "unit4_execution_sha256",
        "time_owner_decision_sha256",
        "time_stopped_state_sha256",
        "replay_reconciliation_sha256",
        "financial_owner_decision_sha256",
        "owner_decision_sha256",
        "predecessor_selection_sha256",
        "predecessor_supplement_sha256",
        "stopped_state_sha256",
        "unknown_evidence_sha256",
        "predecessor_grant_digest_hex",
    ] {
        need(
            current[key] == selected[key],
            "S08_UNIT4_COMPLETION_CURRENT_TIME_AND_FINANCIAL_LINEAGE",
        )?;
    }
    let marker: Value = ck(
        serde_json::from_slice(&read(&root.join("original-owner-offline.json"), 262144)?),
        "S08_UNIT4_COMPLETION_SOURCE_DENIAL",
    )?;
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
            && clock.tv_sec >= 0
            && clock.tv_nsec >= 0,
        "S08_UNIT4_COMPLETION_MONOTONIC",
    )?;
    let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
    let phase = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .map_err(|_| "S08_UNIT4_COMPLETION_PHASE")?
        .parse::<u128>()
        .map_err(|_| "S08_UNIT4_COMPLETION_PHASE_ENCODING")?;
    need(
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            &selected,
            &current,
            now,
            phase,
            phase,
            SwapsS08CompletionParent::Unit4CompletionAllowance,
        ),
        "S08_UNIT4_COMPLETION_BOUNDED_NEW_TIME_ONLY",
    )?;
    Ok((
        selected,
        selected_digest,
        current,
        Sha256::digest(bytes).into(),
    ))
}

fn swaps_s08_unit4_postproof_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    let path = root.join("s08-unit4-postproof-execution-selection.json");
    need(
        std::env::var_os("CEC_SWAPS_S08_UNIT4_POSTPROOF_SELECTION").as_deref()
            == Some(path.as_os_str()),
        "S08_POSTPROOF_EXPLICIT_SELECTION",
    )?;
    need(
        matches!(
            std::env::var("CEC_SWAPS_S08_PHASE").as_deref(),
            Ok("validate-profile"
                | "retained-completion-continue"
                | "snapshot"
                | "transfer"
                | "command")
        ),
        "S08_POSTPROOF_ORDINARY_CONTINUATION_PHASE_ONLY",
    )?;
    let (prior_raw, prior) = swaps_s08_unit4_completion_selection(root)?;
    let raw = read(&path, 1 << 20)?;
    let selected: Value = ck(serde_json::from_slice(&raw), "S08_POSTPROOF_SELECTION")?;
    need(
        selected["schema"] == "cec-swaps-s08-unit4-postproof-execution-selection-v1"
            && selected["mode"] == "ORDINARY_RETAINED_OUTBOX_ONLY"
            && selected["offline_complete"] == true
            && selected["root"] == root.to_string_lossy().as_ref()
            && selected["original_selection_sha256"] == hex::encode(Sha256::digest(prior_raw))
            && selected["supplement_sha256"]
                == hex::encode(Sha256::digest(read(
                    &root.join("s08-unit4-completion-allowance-started.json"),
                    65536,
                )?))
            && selected["time_owner_decision_sha256"] == prior["time_owner_decision_sha256"]
            && selected["financial_owner_decision_sha256"]
                == prior["financial_owner_decision_sha256"]
            && selected["context"]["expected"] == prior["context"]["expected"]
            && selected["context"]["stopped_state_file"]
                == "unit4-completion-allowance-stopped-state.json"
            && selected["stopped_state_sha256"]
                == hex::encode(Sha256::digest(read(
                    &root.join("unit4-completion-allowance-stopped-state.json"),
                    1 << 20,
                )?))
            && selected["expected_consumed_grant_digest_hex"]
                .as_str()
                .is_some_and(|s| {
                    hex::decode(s).is_ok_and(|v| v.len() == 32 && v.iter().any(|b| *b != 0))
                }),
        "S08_POSTPROOF_SAME_CLOCK_ORIGINAL_AND_STOP",
    )?;
    Ok((raw, selected))
}

fn swaps_s08_postproof_worker_roles(prior: &Value, selected: &Value) -> Check<Value> {
    let old = prior.as_object().ok_or("S08_POSTPROOF_PREVIOUS_ROLES")?;
    let next = selected["roles"].as_object().ok_or("S08_POSTPROOF_ROLES")?;
    need(
        old.keys().eq(next.keys())
            && next["wallet_test"] != old["wallet_test"]
            && old.iter().all(|(name, value)| {
                matches!(name.as_str(), "wallet_test" | "supplemental_verifier")
                    || next.get(name) == Some(value)
            })
            && next["supplemental_verifier"] == selected["supplemental_verifier"]
            && next["verifier"] != next["supplemental_verifier"],
        "S08_POSTPROOF_ONLY_CURRENT_SDK_AND_OPTIONAL_AUDITOR",
    )?;
    Ok(selected["roles"].clone())
}

fn swaps_s08_retained_worker_roles(prior: &Value, selected: &Value) -> Check<Value> {
    let old = prior.as_object().ok_or("S08_RETAINED_PREVIOUS_ROLES")?;
    let next = selected["roles"].as_object().ok_or("S08_RETAINED_ROLES")?;
    need(
        old.keys().all(|name| next.contains_key(name))
            && next
                .keys()
                .all(|name| old.contains_key(name) || name == "wallet")
            && next.contains_key("wallet")
            && next["wallet_test"] != old["wallet_test"]
            && old.iter().all(|(name, value)| {
                matches!(
                    name.as_str(),
                    "wallet_test" | "wallet" | "supplemental_verifier"
                ) || next.get(name) == Some(value)
            })
            && next["supplemental_verifier"] == selected["supplemental_verifier"]
            && next["verifier"] != next["supplemental_verifier"],
        "S08_RETAINED_ONLY_CURRENT_WALLETS_AND_OPTIONAL_AUDITOR",
    )?;
    Ok(selected["roles"].clone())
}

fn swaps_s08_retained_execution_roles(prior: &Value, correction: &Value) -> Check<Value> {
    let old = prior
        .as_object()
        .ok_or("S08_RETAINED_EXECUTION_PREVIOUS_ROLES")?;
    let next = correction["roles"]
        .as_object()
        .ok_or("S08_RETAINED_EXECUTION_ROLES")?;
    need(
        old.keys().eq(next.keys())
            && next["wallet_test"] != old["wallet_test"]
            && old
                .iter()
                .all(|(name, value)| name == "wallet_test" || next.get(name) == Some(value))
            && next["supplemental_verifier"] == correction["supplemental_verifier"],
        "S08_RETAINED_EXECUTION_ONLY_SDK_CHANGE",
    )?;
    Ok(correction["roles"].clone())
}

fn select_swaps_s08_unit4_completion_workers(root: &Path, roles: &mut Value) -> Check<bool> {
    if std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_none() {
        need(
            !root
                .join("s08-unit4-completion-allowance-selection.json")
                .exists(),
            "S08_UNIT4_COMPLETION_EXPLICIT_SELECTION_REQUIRED",
        )?;
        return Ok(false);
    }
    let (_, selected) = swaps_s08_unit4_completion_selection(root)?;
    let prior: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-exact-original-unit4-execution-correction.json"),
            1 << 20,
        )?),
        "S08_UNIT4_COMPLETION_PREVIOUS_SOFTWARE_DATA",
    )?;
    need(
        prior["original_selection_sha256"] == selected["unit4_selection_sha256"]
            && prior["supplement_sha256"] == selected["prior_supplement_sha256"]
            && prior["owner_decision_sha256"] == selected["financial_owner_decision_sha256"],
        "S08_UNIT4_COMPLETION_CORRECTION_IS_DATA_ONLY",
    )?;
    let mut chosen = swaps_s08_c1_authority_worker_roles(&prior["roles"], &selected)?;
    if std::env::var_os("CEC_SWAPS_S08_UNIT4_POSTPROOF_SELECTION").is_some() {
        let (_, postproof) = swaps_s08_unit4_postproof_selection(root)?;
        chosen = swaps_s08_postproof_worker_roles(&selected["roles"], &postproof)?;
    } else {
        need(
            !root
                .join("s08-unit4-postproof-execution-selection.json")
                .exists(),
            "S08_POSTPROOF_EXPLICIT_OVERRIDE_REQUIRED",
        )?;
    }
    need(
        chosen["verifier"]["sha256_hex"]
            == "6b2a74acd9f84ba782a5982d902701e5907b1ac1fcc52dfb75c0303f9d5f1287",
        "S08_UNIT4_COMPLETION_PRIMARY_UNCHANGED",
    )?;
    for name in ["wallet_test", "verifier", "supplemental_verifier"] {
        let pin: PinnedFile = ck(
            serde_json::from_value(chosen[name].clone()),
            "S08_UNIT4_COMPLETION_ROLE",
        )?;
        ck(pin.worker(), "S08_UNIT4_COMPLETION_ACTUAL_ROLE")?;
    }
    if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile")
        || root
            .join("s08-unit4-completion-allowance-started.json")
            .exists()
    {
        swaps_s08_unit4_completion_context(root)?;
    }
    *roles = chosen;
    Ok(true)
}

fn swaps_s08_unit4_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    let path = root.join("s08-exact-original-unit4-selection.json");
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && std::env::var_os("CEC_SWAPS_S08_UNIT4_SELECTION").as_deref()
                == Some(path.as_os_str()),
        "S08_UNIT4_EXPLICIT_SELECTION",
    )?;
    need(
        !std::env::vars_os().any(|(key, _)| {
            let key = key.to_string_lossy();
            [
                "CEC_SWAPS_S08_C1_",
                "CEC_SWAPS_S08_C2_",
                "CEC_SWAPS_S08_C2R_",
                "CEC_SWAPS_S08_STARTUP_REISSUE_",
                "CEC_SWAPS_S08_UNIT2_",
                "CEC_SWAPS_S08_UNIT3_",
            ]
            .iter()
            .any(|p| key.starts_with(p))
        }),
        "S08_UNIT4_NO_EXPIRED_ACTIVE_AUTHORITY",
    )?;
    let raw = read(&path, 1 << 20)?;
    let selected: Value = ck(serde_json::from_slice(&raw), "S08_UNIT4_SELECTION")?;
    let c = &selected["context"];
    let digest = |name: &str, cap| -> Check<String> {
        Ok(hex::encode(Sha256::digest(read(&root.join(name), cap)?)))
    };
    let prior: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-startup-reissue-unit3-selection.json"),
            1 << 20,
        )?),
        "S08_UNIT4_OLD_SELECTION_DATA",
    )?;
    let decision: Value = ck(
        serde_json::from_slice(&read(
            &root.join("unit4-exact-original-owner-decision.json"),
            65536,
        )?),
        "S08_UNIT4_NEW_DECISION",
    )?;
    need(
        selected["schema"] == "cec-swaps-s08-unit4-selection-v1"
            && selected["scope"] == "EXACT_ORIGINAL_UNKNOWN_CONTINUATION"
            && selected["allowance_unit"] == 4
            && selected["offline_complete"] == true
            && selected["root"] == root.to_string_lossy().as_ref()
            && c["schema"] == "cec-swaps-s08-c2r-context-v1"
            && c["unit4_continuation"] == true
            && c["root"] == selected["root"]
            && c["restored_owner"] == root.join("restored/bob").to_string_lossy().as_ref()
            && c["expected"] == prior["context"]["expected"]
            && c["prior_financial_outcome"] == "UNKNOWN"
            && c["original_ticks"] == 3
            && c["effective_ticks"] == 4
            && c["max_ticks"] == 64
            && c["maximum_height"] == 4096
            && c["monitor_max_height"] == 4095
            && c["remaining_forecast"]["action_seconds"] == 2500
            && c["remaining_forecast"]["cleanup_seconds"] == 600
            && selected["predecessor_selection_sha256"]
                == digest("s08-startup-reissue-unit3-selection.json", 1 << 20)?
            && selected["predecessor_supplement_sha256"]
                == digest("s08-startup-reissue-unit3-started.json", 65536)?
            && selected["stopped_state_sha256"]
                == digest("unit3-final-stopped-state.json", 1 << 20)?
            && selected["owner_decision_sha256"]
                == digest("unit4-exact-original-owner-decision.json", 65536)?
            && c["retained_files"]["runtime.json"] == digest("runtime.json", 65536)?
            && c["retained_files"]["native/manifest.json"]
                == digest("native/manifest.json", 4 << 20)?,
        "S08_UNIT4_RETAINED_LINEAGE",
    )?;
    need(
        decision["schema"] == "cec-swaps-s08-unit4-owner-decision-v1"
            && decision["scope"] == "EXACT_ORIGINAL_CONTINUATION"
            && decision["explicit_owner_approval"] == true
            && decision["allowance_unit"] == 4
            && decision["additional_allowances_authorized"] == 1
            && decision["additional_reissues_authorized"] == 1
            && decision["user_authorization_quote"]
                == "Authorize one additional exact-original continuation"
            && decision["prior_financial_outcome"] == "UNKNOWN"
            && decision["exact_original_only"] == true
            && decision["budget_seconds"] == 7200
            && decision["action_seconds"] == 6600
            && decision["cleanup_reserve_seconds"] == 600
            && decision["predecessor_selection_sha256"] == selected["predecessor_selection_sha256"]
            && decision["predecessor_supplement_sha256"]
                == selected["predecessor_supplement_sha256"]
            && decision["stopped_state_sha256"] == selected["stopped_state_sha256"]
            && decision["predecessor_grant_digest_hex"] == selected["predecessor_grant_digest_hex"]
            && decision["predecessor_grant_file_sha256"]
                == selected["predecessor_grant_file_sha256"]
            && c["predecessor_grant_digest_hex"] == selected["predecessor_grant_digest_hex"],
        "S08_UNIT4_ONE_NEW_EXACT_ORIGINAL_AUTHORIZATION",
    )?;
    let evidence_raw = read(&root.join("unit4-retained-unknown-evidence.json"), 65536)?;
    let evidence: Value = ck(
        serde_json::from_slice(&evidence_raw),
        "S08_UNIT4_UNKNOWN_EVIDENCE",
    )?;
    need(
        selected["unknown_evidence_sha256"] == hex::encode(Sha256::digest(evidence_raw))
            && evidence["schema"] == "cec-swaps-s08-unit4-retained-unknown-evidence-v1"
            && evidence["prior_financial_outcome"] == "UNKNOWN"
            && evidence["terminal_actor_report_status"] == "MISSING_UNKNOWN_NOT_ZERO"
            && evidence["owner_decision_sha256"] == selected["owner_decision_sha256"]
            && evidence["predecessor_supplement_sha256"]
                == selected["predecessor_supplement_sha256"]
            && evidence["predecessor_grant_digest_hex"] == selected["predecessor_grant_digest_hex"],
        "S08_UNIT4_UNKNOWN_NOT_PRIOR_ZERO_WORK",
    )?;
    for name in [
        "accepted_continue",
        "started_receipt",
        "phase_wait",
        "phase_stderr",
        "cleanup",
    ] {
        let file = evidence[format!("{name}_file")]
            .as_str()
            .ok_or("S08_UNIT4_EVIDENCE_PATH")?;
        need(
            c["retained_files"][file] == evidence[format!("{name}_sha256")],
            "S08_UNIT4_ACTUAL_UNKNOWN_SOURCE_JOINS",
        )?;
    }
    Ok((raw, selected))
}

fn swaps_s08_unit4_context(root: &Path) -> Check<(Value, Id, Value, Id)> {
    if std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_some() {
        return swaps_s08_unit4_completion_context(root);
    }
    let (raw, selected) = swaps_s08_unit4_selection(root)?;
    let path = root.join("s08-exact-original-unit4-started.json");
    need(
        std::env::var_os("CEC_SWAPS_S08_UNIT4_SUPPLEMENT").as_deref() == Some(path.as_os_str()),
        "S08_UNIT4_EXPLICIT_CURRENT_CLOCK",
    )?;
    let bytes = read(&path, 65536)?;
    let current: Value = ck(serde_json::from_slice(&bytes), "S08_UNIT4_CURRENT_CLOCK")?;
    let selection_digest: Id = Sha256::digest(raw).into();
    need(
        current["selection_sha256"] == hex::encode(selection_digest)
            && current["scope"] == "EXACT_ORIGINAL_UNKNOWN_CONTINUATION"
            && current["allowance_unit"] == 4
            && current["unit4_continuation"] == true,
        "S08_UNIT4_CURRENT_SELECTION",
    )?;
    for key in [
        "predecessor_selection_sha256",
        "predecessor_supplement_sha256",
        "stopped_state_sha256",
        "owner_decision_sha256",
        "unknown_evidence_sha256",
        "predecessor_grant_digest_hex",
    ] {
        need(
            current[key] == selected[key],
            "S08_UNIT4_CURRENT_CLOCK_LINEAGE",
        )?;
    }
    let marker: Value = ck(
        serde_json::from_slice(&read(&root.join("original-owner-offline.json"), 262144)?),
        "S08_UNIT4_SOURCE_DENIAL",
    )?;
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
            && clock.tv_sec >= 0
            && clock.tv_nsec >= 0,
        "S08_UNIT4_MONOTONIC",
    )?;
    let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
    let phase = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .map_err(|_| "S08_UNIT4_PHASE")?
        .parse::<u128>()
        .map_err(|_| "S08_UNIT4_PHASE_ENCODING")?;
    need(
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            &selected,
            &current,
            now,
            phase,
            phase,
            SwapsS08CompletionParent::Unit4Reissue,
        ),
        "S08_UNIT4_FINITE_INDEPENDENT_CLOCK",
    )?;
    Ok((
        selected,
        selection_digest,
        current,
        Sha256::digest(bytes).into(),
    ))
}

fn select_swaps_s08_unit4_workers(root: &Path, roles: &mut Value) -> Check<bool> {
    if std::env::var_os("CEC_SWAPS_S08_UNIT4_SELECTION").is_none() {
        need(
            !root
                .join("s08-exact-original-unit4-selection.json")
                .exists(),
            "S08_UNIT4_EXPLICIT_SELECTION_REQUIRED",
        )?;
        return Ok(false);
    }
    let (_, selected) = swaps_s08_unit4_selection(root)?;
    let prior_path = if root
        .join("s08-startup-reissue-unit3-execution-correction.json")
        .exists()
    {
        "s08-startup-reissue-unit3-execution-correction.json"
    } else {
        "s08-startup-reissue-unit3-selection.json"
    };
    let prior: Value = ck(
        serde_json::from_slice(&read(&root.join(prior_path), 1 << 20)?),
        "S08_UNIT4_PREVIOUS_SOFTWARE_DATA",
    )?;
    let mut chosen = swaps_s08_c1_authority_worker_roles(&prior["roles"], &selected)?;
    let correction_path = root.join("s08-exact-original-unit4-execution-correction.json");
    if let Some(explicit) = std::env::var_os("CEC_SWAPS_S08_UNIT4_EXECUTION_CORRECTION") {
        need(
            Path::new(&explicit) == correction_path,
            "S08_UNIT4_EXACT_SOFTWARE_CORRECTION",
        )?;
        let correction: Value = ck(
            serde_json::from_slice(&read(&correction_path, 1 << 20)?),
            "S08_UNIT4_SOFTWARE_CORRECTION",
        )?;
        need(
            correction["schema"] == "cec-swaps-s08-unit4-execution-correction-v1"
                && correction["root"] == selected["root"]
                && correction["original_selection_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-exact-original-unit4-selection.json"),
                        1 << 20,
                    )?))
                && correction["supplement_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-exact-original-unit4-started.json"),
                        65536,
                    )?))
                && correction["owner_decision_sha256"] == selected["owner_decision_sha256"],
            "S08_UNIT4_CORRECTION_NEVER_RENEWS_CLOCK",
        )?;
        chosen = swaps_s08_c1_authority_worker_roles(&chosen, &correction)?;
    } else {
        need(
            !correction_path.exists(),
            "S08_UNIT4_SOFTWARE_CORRECTION_EXPLICIT_REQUIRED",
        )?;
    }

    need(
        chosen["verifier"]["sha256_hex"]
            == "6b2a74acd9f84ba782a5982d902701e5907b1ac1fcc52dfb75c0303f9d5f1287",
        "S08_UNIT4_PRIMARY_EPOCH_UNCHANGED",
    )?;
    for name in ["wallet_test", "verifier", "supplemental_verifier"] {
        let pin: PinnedFile = ck(
            serde_json::from_value(chosen[name].clone()),
            "S08_UNIT4_ROLE",
        )?;
        ck(pin.worker(), "S08_UNIT4_ACTUAL_SOFTWARE_PIN")?;
    }
    if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile")
        || root.join("s08-exact-original-unit4-started.json").exists()
    {
        swaps_s08_unit4_context(root)?;
    }
    *roles = chosen;
    Ok(true)
}

fn swaps_s08_unit3_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    let path = root.join("s08-startup-reissue-unit3-selection.json");
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && std::env::var_os("CEC_SWAPS_S08_UNIT3_SELECTION").as_deref()
                == Some(path.as_os_str()),
        "S08_UNIT3_EXPLICIT_SELECTION",
    )?;
    need(
        !std::env::vars_os().any(|(key, _)| {
            let key = key.to_string_lossy();
            [
                "CEC_SWAPS_S08_C1_",
                "CEC_SWAPS_S08_C2_",
                "CEC_SWAPS_S08_C2R_",
                "CEC_SWAPS_S08_STARTUP_REISSUE_",
                "CEC_SWAPS_S08_UNIT2_",
            ]
            .iter()
            .any(|p| key.starts_with(p))
        }),
        "S08_UNIT3_NO_PRIOR_ACTIVE_AUTHORITY",
    )?;
    let raw = read(&path, 1 << 20)?;
    let selected: Value = ck(serde_json::from_slice(&raw), "S08_UNIT3_SELECTION")?;
    let context = &selected["context"];
    let digest = |name: &str, cap| -> Check<String> {
        Ok(hex::encode(Sha256::digest(read(&root.join(name), cap)?)))
    };
    let previous: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-startup-reissue-unit2-query-selection.json"),
            1 << 20,
        )?),
        "S08_UNIT3_UNIT2_SELECTION_DATA",
    )?;
    let query: Value = ck(
        serde_json::from_slice(&read(
            &root.join("unit2-consumption-reconciliation.json"),
            1 << 20,
        )?),
        "S08_UNIT3_AUTHENTICATED_UNIT2_QUERY",
    )?;
    let decision: Value = ck(
        serde_json::from_slice(&read(
            &root.join("startup-reissue-unit3-owner-decision.json"),
            65536,
        )?),
        "S08_UNIT3_EXACT_UNKNOWN_AMENDMENT",
    )?;
    need(
        selected["schema"] == "cec-swaps-s08-unit3-selection-v1"
            && selected["scope"] == "EXACT_ORIGINAL_UNKNOWN_RECONSTRUCTION"
            && selected["allowance_unit"] == 3
            && selected["offline_complete"] == true
            && selected["root"] == root.to_string_lossy().as_ref()
            && context["schema"] == "cec-swaps-s08-c2r-context-v1"
            && context["unit3_amendment"] == true
            && context["root"] == selected["root"]
            && context["restored_owner"] == root.join("restored/bob").to_string_lossy().as_ref()
            && context["expected"] == previous["context"]["expected"]
            && context["prior_financial_outcome"] == "UNKNOWN"
            && context["original_ticks"] == 3
            && context["effective_ticks"] == 4
            && context["max_ticks"] == 64
            && context["maximum_height"] == 4096
            && context["monitor_max_height"] == 4095
            && context["remaining_forecast"]["action_seconds"] == 2500
            && context["remaining_forecast"]["cleanup_seconds"] == 600
            && context["predecessor_query_file"] == "unit2-consumption-reconciliation.json"
            && selected["original_selection_sha256"]
                == digest("s08-c2r-startup-reissue-selection.json", 1 << 20)?
            && selected["predecessor_supplement_sha256"]
                == digest("s08-c2r-startup-reissue-started.json", 65536)?
            && selected["unit2_selection_sha256"]
                == digest("s08-startup-reissue-unit2-query-selection.json", 1 << 20)?
            && selected["unit2_supplement_sha256"]
                == digest("s08-startup-reissue-unit2-started.json", 65536)?
            && selected["query_report_sha256"]
                == digest("unit2-consumption-reconciliation.json", 1 << 20)?
            && selected["query_report_sha256"]
                == "e88e949b483c5dbe75a56833f26e58ba753505179ced8aab055f643b763d52d0"
            && selected["stopped_state_sha256"]
                == digest("unit2-query-stopped-state.json", 1 << 20)?
            && selected["owner_decision_sha256"]
                == digest("startup-reissue-unit3-owner-decision.json", 65536)?
            && context["retained_files"]["runtime.json"] == digest("runtime.json", 65536)?
            && context["retained_files"]["native/manifest.json"]
                == digest("native/manifest.json", 4 << 20)?,
        "S08_UNIT3_EXACT_FINAL_ALLOWANCE_LINEAGE",
    )?;
    need(
        decision["schema"] == "cec-swaps-s08-unit3-owner-decision-v1"
            && decision["scope"] == "EXACT_ORIGINAL_AMENDMENT"
            && decision["explicit_owner_approval"] == true
            && decision["allowance_unit"] == 3
            && decision["authorized_reissue_count"] == 3
            && decision["selected_reissue_ordinal"] == 3
            && decision["user_authorization_quote"] == "Authorize this exact-original amendment"
            && decision["prior_financial_outcome"] == "UNKNOWN"
            && decision["exact_original_only"] == true
            && decision["budget_seconds"] == 7200
            && decision["action_seconds"] == 6600
            && decision["cleanup_reserve_seconds"] == 600
            && decision["query_report_sha256"] == selected["query_report_sha256"]
            && decision["consumed_record_sha256"] == query["consumed_record_sha256"],
        "S08_UNIT3_NEW_EXPLICIT_UNKNOWN_DISPOSITION",
    )?;
    need(
        query["schema"] == "cec-swaps-s08-unit2-consumption-reconciliation-v1"
            && query["status"] == "PASS"
            && query["source_bound"] == true
            && query["owner_actor_started"] == false
            && query["financial_command_issued"] == false
            && query["native_command_hex"] == context["expected"]["native_command_hex"]
            && query["trade_id_hex"] == context["expected"]["trade_id_hex"]
            && query["original_command_id"] == context["expected"]["command_id_hex"]
            && context["active_child_sha256"] == query["active_child_sha256"]
            && context["consumed_record_sha256"] == query["consumed_record_sha256"]
            && context["consumed_grant_digest_hex"] == query["consumed_grant_digest_hex"]
            && query["original_outbox_tx_hex"].is_null()
            && query["escrow_winner_hex"].is_null()
            && query["original_fee_spent_by_hex"].is_null()
            && query["private_preparation_matches_consumed"] == true
            && query["original_fee_lock_valid"] == true
            && query["saved_policy_lifetimes"]["valid"] == true
            && query["accepted_root_and_input_witnesses_valid"] == true,
        "S08_UNIT3_RETAINED_CURRENT_QUERY_IS_NOT_PRIOR_ZERO_WORK_EVIDENCE",
    )?;
    let evidence_raw = read(&root.join("unit3-retained-unknown-evidence.json"), 65536)?;
    let evidence: Value = ck(
        serde_json::from_slice(&evidence_raw),
        "S08_UNIT3_ACTUAL_UNKNOWN_EVIDENCE",
    )?;
    need(
        selected["unknown_evidence_sha256"] == hex::encode(Sha256::digest(evidence_raw))
            && context["unknown_evidence_sha256"] == selected["unknown_evidence_sha256"]
            && evidence["schema"] == "cec-swaps-s08-unit3-retained-unknown-evidence-v1"
            && evidence["prior_financial_outcome"] == "UNKNOWN"
            && evidence["terminal_actor_report_status"] == "MISSING_UNKNOWN_NOT_ZERO"
            && evidence["query_report_sha256"] == selected["query_report_sha256"]
            && evidence["owner_decision_sha256"] == selected["owner_decision_sha256"]
            && evidence["old_unit1_supplement_sha256"] == selected["predecessor_supplement_sha256"],
        "S08_UNIT3_UNKNOWN_IS_NOT_ZERO_WORKER_EVIDENCE",
    )?;
    for (file, digest) in [
        ("accepted_continue_file", "accepted_continue_sha256"),
        ("started_receipt_file", "started_receipt_sha256"),
        ("phase_wait_file", "phase_wait_sha256"),
        ("phase_stderr_file", "phase_stderr_sha256"),
        ("cleanup_file", "cleanup_sha256"),
    ] {
        let name = evidence[file]
            .as_str()
            .ok_or("S08_UNIT3_UNKNOWN_EVIDENCE_FILE")?;
        need(
            context["retained_files"][name] == evidence[digest]
                && evidence[digest].as_str().is_some_and(|s| s.len() == 64),
            "S08_UNIT3_ACTUAL_ACCEPTED_CAPTURE_CLEANUP_HASH_JOINS",
        )?;
    }
    Ok((raw, selected))
}

fn swaps_s08_unit3_context(root: &Path) -> Check<(Value, Id, Value, Id)> {
    let (raw, selected) = swaps_s08_unit3_selection(root)?;
    let path = root.join("s08-startup-reissue-unit3-started.json");
    need(
        std::env::var_os("CEC_SWAPS_S08_UNIT3_SUPPLEMENT").as_deref() == Some(path.as_os_str()),
        "S08_UNIT3_EXPLICIT_CURRENT_CLOCK",
    )?;
    let bytes = read(&path, 65536)?;
    let current: Value = ck(serde_json::from_slice(&bytes), "S08_UNIT3_CURRENT_CLOCK")?;
    let selected_digest: Id = Sha256::digest(raw).into();
    need(
        current["selection_sha256"] == hex::encode(selected_digest)
            && current["scope"] == "EXACT_ORIGINAL_UNKNOWN_RECONSTRUCTION"
            && current["allowance_unit"] == 3
            && current["unit3_amendment"] == true,
        "S08_UNIT3_CURRENT_CLOCK_SELECTION",
    )?;
    for key in [
        "original_selection_sha256",
        "predecessor_supplement_sha256",
        "unit2_selection_sha256",
        "unit2_supplement_sha256",
        "query_report_sha256",
        "stopped_state_sha256",
        "owner_decision_sha256",
        "unknown_evidence_sha256",
    ] {
        need(
            current[key] == selected[key],
            "S08_UNIT3_CURRENT_CLOCK_HASH_LINEAGE",
        )?;
    }
    let marker: Value = ck(
        serde_json::from_slice(&read(&root.join("original-owner-offline.json"), 262144)?),
        "S08_UNIT3_SOURCE_DENIAL_MARKER",
    )?;
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
            && clock.tv_sec >= 0
            && clock.tv_nsec >= 0,
        "S08_UNIT3_MONOTONIC",
    )?;
    let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
    let phase = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .map_err(|_| "S08_UNIT3_PHASE")?
        .parse::<u128>()
        .map_err(|_| "S08_UNIT3_PHASE_ENCODING")?;
    need(
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            &selected,
            &current,
            now,
            phase,
            phase,
            SwapsS08CompletionParent::UnknownReissue,
        ),
        "S08_UNIT3_NEW_CURRENT_CLOCK_ONLY",
    )?;
    Ok((
        selected,
        selected_digest,
        current,
        Sha256::digest(bytes).into(),
    ))
}

fn select_swaps_s08_unit3_workers(root: &Path, roles: &mut Value) -> Check<bool> {
    if std::env::var_os("CEC_SWAPS_S08_UNIT3_SELECTION").is_none() {
        need(
            !root
                .join("s08-startup-reissue-unit3-selection.json")
                .exists(),
            "S08_UNIT3_EXPLICIT_SELECTION_REQUIRED",
        )?;
        return Ok(false);
    }
    let (_, selected) = swaps_s08_unit3_selection(root)?;
    let previous: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-startup-reissue-unit2-query-selection.json"),
            1 << 20,
        )?),
        "S08_UNIT3_PREVIOUS_ROLES",
    )?;
    let choose = |prior: &Value, next: &Value| -> Check<Value> {
        let old = prior.as_object().ok_or("S08_UNIT3_PREVIOUS_WORKERS")?;
        let roles = next["roles"]
            .as_object()
            .ok_or("S08_UNIT3_SELECTED_WORKERS")?;
        need(
            old.keys().eq(roles.keys())
                && old.get("wallet_test") != roles.get("wallet_test")
                && old.iter().all(|(name, row)| {
                    matches!(name.as_str(), "wallet_test" | "supplemental_verifier")
                        || roles.get(name) == Some(row)
                })
                && roles["verifier"]["sha256_hex"]
                    == "6b2a74acd9f84ba782a5982d902701e5907b1ac1fcc52dfb75c0303f9d5f1287"
                && roles["supplemental_verifier"] == next["supplemental_verifier"]
                && roles["verifier"] != roles["supplemental_verifier"],
            "S08_UNIT3_ONLY_EXACT_QUERY_SOFTWARE_CHANGED",
        )?;
        Ok(next["roles"].clone())
    };
    let mut chosen = choose(&previous["roles"], &selected)?;
    let path = root.join("s08-startup-reissue-unit3-execution-correction.json");
    if let Some(explicit) = std::env::var_os("CEC_SWAPS_S08_UNIT3_EXECUTION_CORRECTION") {
        need(
            Path::new(&explicit) == path,
            "S08_UNIT3_EXACT_SOFTWARE_CORRECTION",
        )?;
        let correction: Value = ck(
            serde_json::from_slice(&read(&path, 1 << 20)?),
            "S08_UNIT3_SOFTWARE_CORRECTION",
        )?;
        need(
            correction["schema"] == "cec-swaps-s08-unit3-execution-correction-v1"
                && correction["root"] == selected["root"]
                && correction["original_selection_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-startup-reissue-unit3-selection.json"),
                        1 << 20,
                    )?))
                && correction["supplement_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-startup-reissue-unit3-started.json"),
                        65536,
                    )?)),
            "S08_UNIT3_CORRECTION_NEVER_RENEWS_CLOCK",
        )?;
        chosen = choose(&chosen, &correction)?;
    } else {
        need(
            !path.exists(),
            "S08_UNIT3_SOFTWARE_CORRECTION_EXPLICIT_REQUIRED",
        )?;
    }
    for name in ["wallet_test", "verifier", "supplemental_verifier"] {
        let pin: PinnedFile = ck(
            serde_json::from_value(chosen[name].clone()),
            "S08_UNIT3_AUDITOR",
        )?;
        ck(pin.worker(), "S08_UNIT3_ACTUAL_AUDITOR")?;
    }
    if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile")
        || root.join("s08-startup-reissue-unit3-started.json").exists()
    {
        swaps_s08_unit3_context(root)?;
    }
    *roles = chosen;
    Ok(true)
}

fn swaps_s08_unit2_query_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    let path = root.join("s08-startup-reissue-unit2-query-selection.json");
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && std::env::var_os("CEC_SWAPS_S08_UNIT2_QUERY_SELECTION").as_deref()
                == Some(path.as_os_str())
            && matches!(
                std::env::var("CEC_SWAPS_S08_PHASE").as_deref(),
                Ok("validate-profile" | "startup-reissue-unit2-consumption-reconcile")
            ),
        "S08_UNIT2_EXPLICIT_QUERY_ONLY_SELECTION",
    )?;
    need(
        !std::env::vars_os().any(|(key, _)| {
            let key = key.to_string_lossy();
            [
                "CEC_SWAPS_S08_C1_",
                "CEC_SWAPS_S08_C2_",
                "CEC_SWAPS_S08_C2R_",
                "CEC_SWAPS_S08_STARTUP_REISSUE_",
                "CEC_NAM_NATIVE_READY_",
            ]
            .iter()
            .any(|prefix| key.starts_with(prefix))
        }),
        "S08_UNIT2_NO_PRIOR_ACTIVE_AUTHORITY_OR_READY_HOOK",
    )?;
    let raw = read(&path, 1 << 20)?;
    let selected: Value = ck(serde_json::from_slice(&raw), "S08_UNIT2_SELECTION")?;
    let context = &selected["context"];
    let digest = |name: &str, cap| -> Check<String> {
        Ok(hex::encode(Sha256::digest(read(&root.join(name), cap)?)))
    };
    let original: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-c2r-startup-reissue-selection.json"),
            1 << 20,
        )?),
        "S08_UNIT2_ORIGINAL_SELECTION_DATA",
    )?;
    let decision: Value = ck(
        serde_json::from_slice(&read(
            &root.join("startup-reissue-unit2-owner-decision.json"),
            65536,
        )?),
        "S08_UNIT2_OWNER_DECISION",
    )?;
    let prior_decision: Value = ck(
        serde_json::from_slice(&read(
            &root.join("c2r-startup-reissue-owner-decision.json"),
            65536,
        )?),
        "S08_UNIT2_UNIT1_DECISION_DATA",
    )?;
    need(
        selected["schema"] == "cec-swaps-s08-unit2-query-selection-v1"
            && selected["root"] == root.to_string_lossy().as_ref()
            && selected["scope"] == "QUERY_ONLY"
            && selected["allowance_unit"] == 2
            && selected["offline_complete"] == true
            && context["schema"] == "cec-swaps-s08-c2r-context-v1"
            && context["scope"] == "QUERY_ONLY"
            && context["allowance_unit"] == 2
            && context["root"] == selected["root"]
            && context["restored_owner"] == root.join("restored/bob").to_string_lossy().as_ref()
            && context["prior_financial_outcome"] == "UNKNOWN"
            && context["expected"] == original["context"]["expected"]
            && context["original_ticks"] == 3
            && context["effective_ticks"] == 4
            && context["max_ticks"] == 64
            && context["maximum_height"] == 4096
            && context["monitor_max_height"] == 4095
            && context["remaining_forecast"]["action_seconds"] == 2500
            && context["remaining_forecast"]["cleanup_seconds"] == 600
            && selected["original_selection_sha256"]
                == digest("s08-c2r-startup-reissue-selection.json", 1 << 20)?
            && selected["predecessor_supplement_sha256"]
                == digest("s08-c2r-startup-reissue-started.json", 65536)?
            && selected["execution_correction_sha256"]
                == digest(
                    "s08-c2r-startup-reissue-execution-correction-2.json",
                    1 << 20,
                )?
            && selected["owner_decision_sha256"]
                == digest("startup-reissue-unit2-owner-decision.json", 65536)?
            && context["retained_files"]["runtime.json"] == digest("runtime.json", 65536)?
            && context["retained_files"]["native/manifest.json"]
                == digest("native/manifest.json", 4 << 20)?,
        "S08_UNIT2_EXACT_CURRENT_SELECTION_AND_PASSIVE_LINEAGE",
    )?;
    need(
        decision["schema"] == "cec-swaps-s08-unit2-owner-decision-v1"
            && decision["scope"] == "S08-UNIT2-QUERY_ONLY"
            && decision["explicit_owner_approval"] == true
            && decision["user_authorization_quote"] == "I authorize 3 more reissues"
            && prior_decision["user_authorization_quote"] == decision["user_authorization_quote"]
            && prior_decision["authorized_reissue_count"] == 3
            && prior_decision["selected_reissue_ordinal"] == 1
            && decision["authorized_reissue_count"] == 3
            && decision["selected_reissue_ordinal"] == 2
            && decision["predecessor_supplement_sha256"]
                == selected["predecessor_supplement_sha256"]
            && decision["budget_seconds"] == 7200
            && decision["action_seconds"] == 6600
            && decision["cleanup_reserve_seconds"] == 600,
        "S08_UNIT2_EXPLICIT_SECOND_UNIT_QUERY_ONLY",
    )?;
    Ok((raw, selected))
}

fn swaps_s08_unit2_query_clock(
    selected: &Value,
    current: &Value,
    now: u128,
    unix: u64,
    phase: u128,
    boot: &str,
) -> bool {
    let number = |name: &str| current[name].as_u64().map(u128::from);
    let (Some(start), Some(action), Some(end), Some(start_unix)) = (
        number("started_monotonic_ns"),
        number("action_deadline_monotonic_ns"),
        number("deadline_monotonic_ns"),
        number("start_unix"),
    ) else {
        return false;
    };
    let unix = u128::from(unix);
    current["schema"] == "cec-swaps-s08-unit2-local-supplement-v1"
        && current["root"] == selected["root"]
        && current["scope"] == "QUERY_ONLY"
        && current["allowance_unit"] == 2
        && current["boot_id"] == boot
        && current["owner_decision_sha256"] == selected["owner_decision_sha256"]
        && current["predecessor_supplement_sha256"] == selected["predecessor_supplement_sha256"]
        && current["current_stopped_verification"] == selected["context"]["stopped"]
        && current["expected"] == selected["context"]["expected"]
        && current["original_ticks"] == 3
        && current["effective_ticks"] == 4
        && current["max_ticks"] == 64
        && current["maximum_height"] == 4096
        && current["monitor_max_height"] == 4095
        && current["budget_seconds"] == 7200
        && current["cleanup_reserve_seconds"] == 600
        && start.checked_add(6_600_000_000_000) == Some(action)
        && start.checked_add(7_200_000_000_000) == Some(end)
        && start_unix.checked_add(6600) == number("action_deadline_unix")
        && start_unix.checked_add(7200) == number("deadline_unix")
        && start <= now
        && now < phase
        && phase <= action
        && start_unix <= unix
        && number("action_deadline_unix").is_some_and(|limit| unix < limit)
        && ((now - start) / 1_000_000_000).abs_diff(unix - start_unix) <= 2
}

#[test]
fn swaps_s08_unit2_query_clock_is_separate_and_observational() {
    let selected = json!({"root":"/exact-root","owner_decision_sha256":"11".repeat(32),
        "predecessor_supplement_sha256":"22".repeat(32),
        "context":{"stopped":{"native_records":208},"expected":{"escrow_hex":"33".repeat(32),"consumption_hex":"44".repeat(32)}}});
    let start = 100_000_000_000u128;
    let current = json!({"schema":"cec-swaps-s08-unit2-local-supplement-v1","root":"/exact-root",
        "scope":"QUERY_ONLY","allowance_unit":2,"boot_id":"same-boot",
        "owner_decision_sha256":"11".repeat(32),"predecessor_supplement_sha256":"22".repeat(32),
        "current_stopped_verification":{"native_records":208},"expected":selected["context"]["expected"],
        "original_ticks":3,"effective_ticks":4,"max_ticks":64,"maximum_height":4096,"monitor_max_height":4095,
        "budget_seconds":7200,"cleanup_reserve_seconds":600,"started_monotonic_ns":start as u64,
        "action_deadline_monotonic_ns":(start+6_600_000_000_000) as u64,"deadline_monotonic_ns":(start+7_200_000_000_000) as u64,
        "start_unix":1000,"action_deadline_unix":7600,"deadline_unix":8200});
    let now = start + 10_000_000_000;
    let phase = start + 60_000_000_000;
    assert!(swaps_s08_unit2_query_clock(
        &selected,
        &current,
        now,
        1010,
        phase,
        "same-boot"
    ));
    for (name, value) in [
        (
            "schema",
            json!("cec-swaps-s08-c2r-startup-reissue-local-supplement-v1"),
        ),
        ("scope", json!("CONTINUE")),
        ("allowance_unit", json!(1)),
        ("boot_id", json!("other")),
        ("owner_decision_sha256", json!("55".repeat(32))),
        ("predecessor_supplement_sha256", json!("66".repeat(32))),
        ("original_ticks", json!(4)),
        ("effective_ticks", json!(3)),
        ("cleanup_reserve_seconds", json!(599)),
        (
            "current_stopped_verification",
            json!({"native_records":184}),
        ),
        (
            "action_deadline_monotonic_ns",
            json!((start + 6_600_000_000_001) as u64),
        ),
    ] {
        let mut changed = current.clone();
        changed[name] = value;
        assert!(!swaps_s08_unit2_query_clock(
            &selected,
            &changed,
            now,
            1010,
            phase,
            "same-boot"
        ));
    }
    let mut changed = current.clone();
    changed["expected"]["consumption_hex"] = json!("crossed");
    assert!(!swaps_s08_unit2_query_clock(
        &selected,
        &changed,
        now,
        1010,
        phase,
        "same-boot"
    ));
    assert!(!swaps_s08_unit2_query_clock(
        &selected,
        &current,
        now,
        1013,
        phase,
        "same-boot"
    ));
    assert!(!swaps_s08_unit2_query_clock(
        &selected,
        &current,
        now,
        1010,
        start + 6_600_000_000_001,
        "same-boot"
    ));
}

fn swaps_s08_unit2_query_context(root: &Path) -> Check<(Value, Id, Value, Id)> {
    let (raw, selected) = swaps_s08_unit2_query_selection(root)?;
    let path = root.join("s08-startup-reissue-unit2-started.json");
    need(
        std::env::var_os("CEC_SWAPS_S08_UNIT2_SUPPLEMENT").as_deref() == Some(path.as_os_str()),
        "S08_UNIT2_CURRENT_QUERY_CLOCK_REQUIRED",
    )?;
    let bytes = read(&path, 65536)?;
    let current: Value = ck(serde_json::from_slice(&bytes), "S08_UNIT2_QUERY_CLOCK")?;
    let selected_digest: Id = Sha256::digest(raw).into();
    need(
        current["selection_sha256"] == hex::encode(selected_digest),
        "S08_UNIT2_CURRENT_SELECTION_CLOCK_JOIN",
    )?;
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } == 0
            && time.tv_sec >= 0
            && time.tv_nsec >= 0,
        "S08_UNIT2_QUERY_MONOTONIC",
    )?;
    let now = time.tv_sec as u128 * 1_000_000_000 + time.tv_nsec as u128;
    let unix = ck(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH),
        "S08_UNIT2_QUERY_UNIX",
    )?
    .as_secs();
    let phase = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .map_err(|_| "S08_UNIT2_QUERY_PHASE_PARENT")?
        .parse::<u128>()
        .map_err(|_| "S08_UNIT2_QUERY_PHASE_ENCODING")?;
    let boot = ck(
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
        "S08_UNIT2_QUERY_BOOT",
    )?;
    need(
        swaps_s08_unit2_query_clock(&selected, &current, now, unix, phase, boot.trim()),
        "S08_UNIT2_FINITE_CURRENT_QUERY_ONLY_PARENT",
    )?;
    Ok((
        selected,
        selected_digest,
        current,
        Sha256::digest(bytes).into(),
    ))
}

fn select_swaps_s08_unit2_query_workers(root: &Path, roles: &mut Value) -> Check<bool> {
    if std::env::var_os("CEC_SWAPS_S08_UNIT2_QUERY_SELECTION").is_none() {
        need(
            !root
                .join("s08-startup-reissue-unit2-query-selection.json")
                .exists(),
            "S08_UNIT2_EXPLICIT_QUERY_SELECTION_REQUIRED",
        )?;
        return Ok(false);
    }
    let (_, selected) = swaps_s08_unit2_query_selection(root)?;
    let previous: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-c2r-startup-reissue-execution-correction-2.json"),
            1 << 20,
        )?),
        "S08_UNIT2_LATEST_UNIT1_SOFTWARE_DATA",
    )?;
    let old = previous["roles"]
        .as_object()
        .ok_or("S08_UNIT2_PREVIOUS_ROLES")?;
    let next = selected["roles"]
        .as_object()
        .ok_or("S08_UNIT2_QUERY_ROLES")?;
    need(
        old.keys().eq(next.keys())
            && next["wallet_test"] != old["wallet_test"]
            && old.iter().all(|(name, value)| {
                matches!(name.as_str(), "wallet_test" | "supplemental_verifier")
                    || next.get(name) == Some(value)
            })
            && next["verifier"]["sha256_hex"]
                == "6b2a74acd9f84ba782a5982d902701e5907b1ac1fcc52dfb75c0303f9d5f1287"
            && next["supplemental_verifier"] == selected["supplemental_verifier"]
            && next["verifier"] != next["supplemental_verifier"],
        "S08_UNIT2_ONLY_QUERY_SDK_AND_CURRENT_AUDITOR_CHANGED",
    )?;
    for name in ["wallet_test", "verifier", "supplemental_verifier"] {
        let pin: PinnedFile = ck(
            serde_json::from_value(selected["roles"][name].clone()),
            "S08_UNIT2_WORKER_PIN",
        )?;
        ck(pin.worker(), "S08_UNIT2_ACTUAL_QUERY_WORKER_PIN")?;
    }
    if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile")
        || root.join("s08-startup-reissue-unit2-started.json").exists()
    {
        swaps_s08_unit2_query_context(root)?;
    } else {
        need(
            std::env::var_os("CEC_SWAPS_S08_UNIT2_SUPPLEMENT").is_none(),
            "S08_UNIT2_NO_UNSELECTED_OFFLINE_CLOCK",
        )?;
    }
    *roles = selected["roles"].clone();
    Ok(true)
}

fn swaps_s08_startup_reissue_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    let path = root.join("s08-c2r-startup-reissue-selection.json");
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && std::env::var_os("CEC_SWAPS_S08_STARTUP_REISSUE_SELECTION").as_deref()
                == Some(path.as_os_str()),
        "S08_STARTUP_REISSUE_EXPLICIT_SELECTION",
    )?;
    // The predecessor selection is DATA lineage only; never evaluate its old
    // clock, reset its consumed row, or infer a new owner disposition from it.
    let (_, previous) = swaps_s08_c2r_selection(root)?;
    let raw = read(&path, 1 << 20)?;
    let selected: Value = ck(
        serde_json::from_slice(&raw),
        "S08_STARTUP_REISSUE_SELECTION",
    )?;
    let context = &selected["context"];
    for key in [
        "predecessor_consumption_sha256",
        "query_report_sha256",
        "owner_decision_sha256",
    ] {
        need(
            selected[key].as_str().is_some_and(|s| {
                s.len() == 64
                    && s.bytes().any(|b| b != b'0')
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }) && context[key] == selected[key],
            "S08_STARTUP_REISSUE_NONEMPTY_EVIDENCE_DIGEST",
        )?;
    }
    need(
        context["predecessor_grant_digest_hex"]
            .as_str()
            .is_some_and(|s| {
                s.len() == 64
                    && s.bytes().any(|b| b != b'0')
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }),
        "S08_STARTUP_REISSUE_NONEMPTY_PREDECESSOR_DIGEST",
    )?;
    let digest = |name: &str, cap| -> Check<String> {
        Ok(hex::encode(Sha256::digest(read(&root.join(name), cap)?)))
    };
    let query_file = context["predecessor_query_file"]
        .as_str()
        .ok_or("S08_STARTUP_REISSUE_QUERY_FILE")?;
    need(
        query_file.starts_with("c2r-consumption-reconciliation")
            && query_file.ends_with("-before.json")
            && query_file.len() <= 160
            && query_file
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'),
        "S08_STARTUP_REISSUE_QUERY_SAFE_BASENAME",
    )?;
    let query: Value = ck(
        serde_json::from_slice(&read(&root.join(query_file), 1 << 20)?),
        "S08_STARTUP_REISSUE_QUERY",
    )?;
    let decision: Value = ck(
        serde_json::from_slice(&read(
            &root.join("c2r-startup-reissue-owner-decision.json"),
            65536,
        )?),
        "S08_STARTUP_REISSUE_DECISION",
    )?;
    need(
        selected["schema"] == "cec-swaps-s08-c2r-startup-reissue-selection-v1"
            && selected["offline_complete"] == true
            && context["schema"] == "cec-swaps-s08-c2r-context-v1"
            && context["startup_reissue"] == true
            && context["root"] == root.to_string_lossy().as_ref()
            && context["restored_owner"] == root.join("restored/bob").to_string_lossy().as_ref()
            && context["expected"] == previous["context"]["expected"]
            && context["original_ticks"] == 3
            && context["effective_ticks"] == 4
            && context["max_ticks"] == 64
            && context["maximum_height"] == 4096
            && context["monitor_max_height"] == 4095
            && context["remaining_forecast"]["action_seconds"] == 2500
            && context["remaining_forecast"]["cleanup_seconds"] == 600
            && context["stopped"]["native_records"]
                .as_u64()
                .is_some_and(|n| n >= 152)
            && selected["previous_selection_sha256"] == digest("s08-c2r-selection.json", 1 << 20)?
            && selected["previous_execution_sha256"]
                == digest("s08-c2r-execution-correction.json", 1 << 20)?
            && selected["previous_supplement_sha256"] == digest("s08-c2r-started.json", 65536)?
            && selected["owner_decision_sha256"]
                == digest("c2r-startup-reissue-owner-decision.json", 65536)?
            && context["owner_decision_sha256"] == selected["owner_decision_sha256"]
            && selected["query_report_sha256"] == digest(query_file, 1 << 20)?
            && context["query_report_sha256"] == selected["query_report_sha256"]
            && selected["predecessor_consumption_sha256"] == query["consumed_record_sha256"]
            && context["predecessor_consumption_sha256"]
                == selected["predecessor_consumption_sha256"]
            && context["predecessor_grant_digest_hex"] == query["consumed_grant_digest_hex"]
            && context["retained_files"]["runtime.json"] == digest("runtime.json", 65536)?
            && context["retained_files"]["native/manifest.json"]
                == digest("native/manifest.json", 4 << 20)?,
        "S08_STARTUP_REISSUE_EXACT_FUTURE_LINEAGE",
    )?;
    need(
        decision["schema"] == "cec-swaps-s08-c2r-startup-reissue-owner-decision-v1"
            && decision["explicit_owner_approval"] == true
            && decision["scope"] == "S08-C2R-STARTUP-REISSUE"
            && decision["budget_seconds"] == 7200
            && decision["action_seconds"] == 6600
            && decision["cleanup_reserve_seconds"] == 600
            && decision["user_authorization_quote"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty())
            && decision["predecessor_supplement_sha256"] == selected["previous_supplement_sha256"]
            && decision["predecessor_consumption_sha256"]
                == selected["predecessor_consumption_sha256"],
        "S08_STARTUP_REISSUE_NEW_EXPLICIT_OWNER_DECISION_REQUIRED",
    )?;
    need(
        query["schema"] == "cec-swaps-s08-c2r-consumption-reconciliation-v1"
            && query["status"] == "PASS"
            && query["source_bound"] == true
            && query["selection_sha256"] == selected["previous_selection_sha256"]
            && query["supplement_sha256"] == selected["previous_supplement_sha256"]
            && query["original_command_id"] == context["expected"]["command_id_hex"]
            && query["native_command_hex"] == context["expected"]["native_command_hex"]
            && query["trade_id_hex"] == context["expected"]["trade_id_hex"]
            && query["consumed_record"].is_object()
            && query["unsigned_preparation_checked"] == true
            && query["original_fee_lock_valid"] == true
            && query["accepted_root_and_input_witnesses_valid"] == true
            && query["original_outbox_tx_hex"].is_null()
            && query["transaction_id_hex"].is_null()
            && query["escrow_winner_hex"].is_null()
            && query["original_fee_spent_by_hex"].is_null()
            && query["proof_dispatched"] == true
            && query["saved_policy_lifetimes"]["valid"] == true
            && query["owner_actor_started"] == false
            && query["financial_command_issued"] == false
            && query["proof_jobs_started"] == 0
            && query["network_jobs_started"] == 0
            && query["normal_owner_stop"] == true,
        "S08_STARTUP_REISSUE_ACTUAL_CONSUMED_UNSIGNED_QUERY_REQUIRED",
    )?;
    Ok((raw, selected))
}

fn swaps_s08_startup_reissue_clock(
    root: &Path,
    raw: &[u8],
    selected: &Value,
    marker: &Value,
    now: u128,
    end: u128,
    phase: u128,
) -> Check<bool> {
    let path = root.join("s08-c2r-startup-reissue-started.json");
    need(
        std::env::var_os("CEC_SWAPS_S08_STARTUP_REISSUE_SUPPLEMENT").as_deref()
            == Some(path.as_os_str()),
        "S08_STARTUP_REISSUE_EXPLICIT_SUPPLEMENT",
    )?;
    let value: Value = ck(
        serde_json::from_slice(&read(&path, 65536)?),
        "S08_STARTUP_REISSUE_CLOCK",
    )?;
    for key in [
        "previous_selection_sha256",
        "previous_execution_sha256",
        "previous_supplement_sha256",
        "owner_decision_sha256",
        "predecessor_consumption_sha256",
        "query_report_sha256",
    ] {
        need(
            value[key] == selected[key],
            "S08_STARTUP_REISSUE_CURRENT_CLOCK_LINEAGE",
        )?;
    }
    need(
        value["selection_sha256"] == hex::encode(Sha256::digest(raw))
            && value["expected"] == selected["context"]["expected"]
            && value["original_parent_sha256"]
                == hex::encode(Sha256::digest(read(
                    &root.join("controller-parent.json"),
                    4096,
                )?))
            && value["captured_policy_sha256"]
                == hex::encode(Sha256::digest(read(
                    &root.join("recovery-inputs/monitor-policy.json"),
                    16384,
                )?))
            && selected["context"]["retained_files"]["original-owner-offline.json"]
                == hex::encode(Sha256::digest(read(
                    &root.join("original-owner-offline.json"),
                    262144,
                )?)),
        "S08_STARTUP_REISSUE_CURRENT_CLOCK_AND_ORIGINAL_POLICY",
    )?;
    Ok(native_ready_swaps_s08_startup_reissue_parent(
        marker, selected, &value, now, end, phase,
    ))
}

fn select_swaps_s08_startup_reissue_workers(root: &Path, roles: &mut Value) -> Check<bool> {
    if std::env::var_os("CEC_SWAPS_S08_STARTUP_REISSUE_SELECTION").is_none() {
        need(
            !root.join("s08-c2r-startup-reissue-selection.json").exists(),
            "S08_STARTUP_REISSUE_EXPLICIT_SELECTION_REQUIRED",
        )?;
        return Ok(false);
    }
    let (raw, selected) = swaps_s08_startup_reissue_selection(root)?;
    let previous: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-c2r-execution-correction.json"),
            1 << 20,
        )?),
        "S08_STARTUP_REISSUE_PRIOR_EXECUTION",
    )?;
    let mut chosen = swaps_s08_c1_authority_worker_roles(&previous["roles"], &selected)?;
    let first_correction_path = root.join("s08-c2r-startup-reissue-execution-correction.json");
    let second_correction_path = root.join("s08-c2r-startup-reissue-execution-correction-2.json");
    let correction_path = if second_correction_path.exists() {
        second_correction_path
    } else {
        first_correction_path.clone()
    };
    if let Some(path) = std::env::var_os("CEC_SWAPS_S08_STARTUP_REISSUE_EXECUTION_CORRECTION") {
        need(
            Path::new(&path) == correction_path,
            "S08_STARTUP_EXECUTION_EXPLICIT_PATH",
        )?;
        let correction: Value = ck(
            serde_json::from_slice(&read(&correction_path, 1 << 20)?),
            "S08_STARTUP_EXECUTION_SELECTION",
        )?;
        if correction_path != first_correction_path {
            let first_raw = read(&first_correction_path, 1 << 20)?;
            let first: Value = ck(
                serde_json::from_slice(&first_raw),
                "S08_STARTUP_EXECUTION_FIRST_SELECTION",
            )?;
            need(
                correction["correction_number"] == 2
                    && correction["previous_execution_correction_sha256"]
                        == hex::encode(Sha256::digest(first_raw))
                    && first["schema"]
                        == "cec-swaps-s08-c2r-startup-reissue-execution-correction-v1"
                    && first["root"] == correction["root"]
                    && first["original_selection_sha256"]
                        == correction["original_selection_sha256"]
                    && first["supplement_sha256"] == correction["supplement_sha256"]
                    && first["owner_decision_sha256"] == correction["owner_decision_sha256"]
                    && first["roles"]["wallet_test"] != correction["roles"]["wallet_test"],
                "S08_STARTUP_EXECUTION_ONE_RETAINED_SUPERSESSION",
            )?;
        }
        need(
            correction["schema"] == "cec-swaps-s08-c2r-startup-reissue-execution-correction-v1"
                && correction["root"] == root.to_string_lossy().as_ref()
                && correction["original_selection_sha256"] == hex::encode(Sha256::digest(&raw))
                && correction["supplement_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-c2r-startup-reissue-started.json"),
                        65536,
                    )?))
                && correction["owner_decision_sha256"] == selected["owner_decision_sha256"],
            "S08_STARTUP_EXECUTION_ORIGINAL_DECISION_AND_CLOCK",
        )?;
        let old = chosen
            .as_object()
            .ok_or("S08_STARTUP_EXECUTION_OLD_ROLES")?;
        let corrected = correction["roles"]
            .as_object()
            .ok_or("S08_STARTUP_EXECUTION_ROLES")?;
        need(
            old.keys().eq(corrected.keys())
                && old.iter().all(|(name, value)| {
                    matches!(name.as_str(), "wallet_test" | "supplemental_verifier")
                        || corrected.get(name) == Some(value)
                })
                && corrected.get("wallet_test") != old.get("wallet_test")
                && correction["supplemental_verifier"] == corrected["supplemental_verifier"]
                && corrected.get("verifier") != corrected.get("supplemental_verifier"),
            "S08_STARTUP_EXECUTION_ONLY_SELECTED_SDK_AND_AUDITOR",
        )?;
        chosen = correction["roles"].clone();
    } else {
        need(
            !correction_path.exists(),
            "S08_STARTUP_EXECUTION_EXPLICIT_SELECTION_REQUIRED",
        )?;
    }
    for name in ["verifier", "supplemental_verifier"] {
        let pin: PinnedFile = ck(
            serde_json::from_value(chosen[name].clone()),
            "S08_STARTUP_REISSUE_AUDITOR",
        )?;
        ck(pin.worker(), "S08_STARTUP_REISSUE_ACTUAL_AUDITOR_PIN")?;
    }
    if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile") {
        let marker: Value = ck(
            serde_json::from_slice(&read(&root.join("original-owner-offline.json"), 262144)?),
            "S08_STARTUP_REISSUE_LOSS_MARKER",
        )?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "S08_STARTUP_REISSUE_MONOTONIC",
        )?;
        let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
        let value: Value = ck(
            serde_json::from_slice(&read(
                &root.join("s08-c2r-startup-reissue-started.json"),
                65536,
            )?),
            "S08_STARTUP_REISSUE_CURRENT_CLOCK",
        )?;
        let action = value["action_deadline_monotonic_ns"]
            .as_u64()
            .ok_or("S08_STARTUP_REISSUE_ACTION")? as u128;
        need(
            swaps_s08_startup_reissue_clock(root, &raw, &selected, &marker, now, action, action)?,
            "S08_STARTUP_REISSUE_CURRENT_FINITE_PARENT",
        )?;
    }
    *roles = chosen;
    Ok(true)
}

fn swaps_s08_c2r_selection(root: &Path) -> Check<(Vec<u8>, Value)> {
    let path = root.join("s08-c2r-selection.json");
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && std::env::var_os("CEC_SWAPS_S08_C2R_SELECTION").as_deref() == Some(path.as_os_str()),
        "S08_C2R_EXACT_SELECTION",
    )?;
    let raw = read(&path, 1 << 20)?;
    let selected: Value = ck(serde_json::from_slice(&raw), "S08_C2R_SELECTION")?;
    let context = &selected["context"];
    let digest = |name: &str, cap| -> Check<String> {
        Ok(hex::encode(Sha256::digest(read(&root.join(name), cap)?)))
    };
    let previous: Value = ck(
        serde_json::from_slice(&read(&root.join("s08-c2-selection.json"), 1 << 20)?),
        "S08_C2R_ORIGINAL_SELECTION",
    )?;
    need(
        selected["schema"] == "cec-swaps-s08-c2r-selection-v1"
            && selected["offline_complete"] == true
            && context["schema"] == "cec-swaps-s08-c2r-context-v1"
            && context["root"] == root.to_string_lossy().as_ref()
            && context["restored_owner"] == root.join("restored/bob").to_string_lossy().as_ref()
            && context["stopped"]["native_records"]
                .as_u64()
                .is_some_and(|n| n >= 152)
            && context["original_ticks"] == 3
            && context["effective_ticks"] == 4
            && context["max_ticks"] == 64
            && context["maximum_height"] == 4096
            && context["monitor_max_height"] == 4095
            && context["expected"] == previous["context"]["expected"]
            && selected["previous_selection_sha256"] == digest("s08-c2-selection.json", 1 << 20)?
            && selected["previous_execution_sha256"]
                == digest("s08-c2-execution-correction.json", 1 << 20)?
            && selected["previous_supplement_sha256"] == digest("s08-c2-started.json", 65536)?
            && selected["owner_decision_sha256"] == digest("c2r-owner-decision.json", 65536)?
            && context["owner_decision_sha256"] == selected["owner_decision_sha256"]
            && context["final_query_sha256"] == digest("c2-final-original-query.json", 1 << 20)?
            && context["retained_files"]["runtime.json"] == digest("runtime.json", 65536)?
            && context["retained_files"]["native/manifest.json"]
                == digest("native/manifest.json", 4 << 20)?,
        "S08_C2R_PRESERVED_ORIGINAL_AND_OWNER_DECISION",
    )?;
    Ok((raw, selected))
}

fn swaps_s08_c2r_clock(
    root: &Path,
    raw: &[u8],
    selected: &Value,
    marker: &Value,
    now: u128,
    end: u128,
    phase: u128,
) -> Check<bool> {
    let path = root.join("s08-c2r-started.json");
    need(
        std::env::var_os("CEC_SWAPS_S08_C2R_SUPPLEMENT").as_deref() == Some(path.as_os_str()),
        "S08_C2R_EXACT_SUPPLEMENT",
    )?;
    let value: Value = ck(
        serde_json::from_slice(&read(&path, 65536)?),
        "S08_C2R_SUPPLEMENT",
    )?;
    let digest = |name: &str, cap| -> Check<String> {
        Ok(hex::encode(Sha256::digest(read(&root.join(name), cap)?)))
    };
    need(
        value["selection_sha256"] == hex::encode(Sha256::digest(raw))
            && value["previous_selection_sha256"] == selected["previous_selection_sha256"]
            && value["previous_execution_sha256"] == selected["previous_execution_sha256"]
            && value["previous_supplement_sha256"] == selected["previous_supplement_sha256"]
            && value["owner_decision_sha256"] == selected["owner_decision_sha256"]
            && value["original_parent_sha256"] == digest("controller-parent.json", 4096)?
            && value["captured_policy_sha256"]
                == digest("recovery-inputs/monitor-policy.json", 16384)?
            && selected["context"]["retained_files"]["original-owner-offline.json"]
                == digest("original-owner-offline.json", 262144)?,
        "S08_C2R_CURRENT_CLOCK_LINEAGE",
    )?;
    Ok(native_ready_swaps_s08_completion_parent(
        marker, selected, &value, now, end, phase, true,
    ))
}

fn select_swaps_s08_c2r_workers(root: &Path, roles: &mut Value) -> Check<bool> {
    if std::env::var_os("CEC_SWAPS_S08_C2R_SELECTION").is_none() {
        need(
            !root.join("s08-c2r-selection.json").exists(),
            "S08_C2R_EXPLICIT_SELECTION_REQUIRED",
        )?;
        return Ok(false);
    }
    let (raw, selected) = swaps_s08_c2r_selection(root)?;
    let previous: Value = ck(
        serde_json::from_slice(&read(
            &root.join("s08-c2-execution-correction.json"),
            1 << 20,
        )?),
        "S08_C2R_PREVIOUS_EXECUTION",
    )?;
    let mut chosen = swaps_s08_c1_authority_worker_roles(&previous["roles"], &selected)?;
    let correction_path = root.join("s08-c2r-execution-correction.json");
    if let Some(explicit) = std::env::var_os("CEC_SWAPS_S08_C2R_EXECUTION_CORRECTION") {
        need(
            Path::new(&explicit) == correction_path,
            "S08_C2R_EXACT_EXECUTION_CORRECTION",
        )?;
        let correction: Value = ck(
            serde_json::from_slice(&read(&correction_path, 1 << 20)?),
            "S08_C2R_EXECUTION_CORRECTION",
        )?;
        need(
            correction["schema"] == "cec-swaps-s08-c2r-execution-correction-v1"
                && correction["root"] == root.to_string_lossy().as_ref()
                && correction["original_selection_sha256"] == hex::encode(Sha256::digest(&raw))
                && correction["supplement_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-c2r-started.json"),
                        65536,
                    )?)),
            "S08_C2R_EXECUTION_PRESERVES_SELECTION_AND_CLOCK",
        )?;
        let old = chosen.as_object().ok_or("S08_C2R_PRIOR_EXECUTION_ROLES")?;
        let corrected = correction["roles"]
            .as_object()
            .ok_or("S08_C2R_EXECUTION_ROLES")?;
        need(
            old.keys().eq(corrected.keys())
                && old.iter().all(|(name, value)| {
                    matches!(name.as_str(), "wallet_test" | "supplemental_verifier")
                        || corrected.get(name) == Some(value)
                })
                && corrected.get("wallet_test") != old.get("wallet_test")
                && correction["supplemental_verifier"] == corrected["supplemental_verifier"]
                && corrected.get("verifier") != corrected.get("supplemental_verifier"),
            "S08_C2R_EXECUTION_ONLY_SDK_AND_CURRENT_SUPPLEMENT",
        )?;
        chosen = correction["roles"].clone();
    } else {
        need(
            !correction_path.exists(),
            "S08_C2R_EXPLICIT_EXECUTION_CORRECTION_REQUIRED",
        )?;
    }
    if let Some(explicit) = std::env::var_os("CEC_SWAPS_S08_C2R_QUERY_SELECTION") {
        let path = root.join("s08-c2r-query-selection.json");
        need(
            Path::new(&explicit) == path
                && matches!(
                    std::env::var("CEC_SWAPS_S08_PHASE").as_deref(),
                    Ok("validate-profile" | "c2r-consumption-reconcile")
                ),
            "S08_C2R_QUERY_ONLY_SELECTION",
        )?;
        let query: Value = ck(
            serde_json::from_slice(&read(&path, 1 << 20)?),
            "S08_C2R_QUERY_SELECTION",
        )?;
        need(
            query["schema"] == "cec-swaps-s08-c2r-query-selection-v1"
                && query["root"] == root.to_string_lossy().as_ref()
                && query["original_selection_sha256"] == hex::encode(Sha256::digest(&raw))
                && query["supplement_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-c2r-started.json"),
                        65536,
                    )?))
                && query["execution_correction_sha256"]
                    == hex::encode(Sha256::digest(read(&correction_path, 1 << 20)?)),
            "S08_C2R_QUERY_SAME_CLOCK_AND_HISTORY",
        )?;
        let before = chosen.as_object().ok_or("S08_C2R_QUERY_PRIOR_ROLES")?;
        let after = query["roles"].as_object().ok_or("S08_C2R_QUERY_ROLES")?;
        need(
            before.keys().eq(after.keys())
                && before.iter().all(|(name, value)| {
                    matches!(name.as_str(), "wallet_test" | "supplemental_verifier")
                        || after.get(name) == Some(value)
                })
                && query["supplemental_verifier"] == after["supplemental_verifier"]
                && after.get("verifier") != after.get("supplemental_verifier"),
            "S08_C2R_QUERY_ONLY_CURRENT_SDK_AND_AUDIT",
        )?;
        chosen = query["roles"].clone();
    } else {
        need(
            std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("c2r-consumption-reconcile"),
            "S08_C2R_QUERY_SELECTION_REQUIRED",
        )?;
    }
    for name in ["verifier", "supplemental_verifier"] {
        let pin: PinnedFile = ck(
            serde_json::from_value(chosen[name].clone()),
            "S08_C2R_AUDITOR",
        )?;
        ck(pin.worker(), "S08_C2R_ACTUAL_AUDITOR_PIN")?;
    }
    if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile") {
        let marker: Value = ck(
            serde_json::from_slice(&read(&root.join("original-owner-offline.json"), 262144)?),
            "S08_C2R_LOSS_MARKER",
        )?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "S08_C2R_MONOTONIC",
        )?;
        let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
        let value: Value = ck(
            serde_json::from_slice(&read(&root.join("s08-c2r-started.json"), 65536)?),
            "S08_C2R_CLOCK",
        )?;
        let action = value["action_deadline_monotonic_ns"]
            .as_u64()
            .ok_or("S08_C2R_ACTION")? as u128;
        need(
            swaps_s08_c2r_clock(root, &raw, &selected, &marker, now, action, action)?,
            "S08_C2R_CURRENT_FINITE_SUPPLEMENT",
        )?;
    }
    *roles = chosen;
    Ok(true)
}

fn select_swaps_s08_c2_workers(root: &Path, native: &Path, roles: &mut Value) -> Check<bool> {
    let selection_path = root.join("s08-c2-selection.json");
    let Some(explicit) = std::env::var_os("CEC_SWAPS_S08_C2_SELECTION") else {
        need(
            !selection_path.exists(),
            "S08_C2_EXPLICIT_SELECTION_REQUIRED",
        )?;
        return Ok(false);
    };
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && Path::new(&explicit) == selection_path,
        "S08_C2_EXACT_SELECTION",
    )?;
    let selected_raw = read(&selection_path, 1 << 20)?;
    let selected: Value = ck(serde_json::from_slice(&selected_raw), "S08_C2_SELECTION")?;
    let context = &selected["context"];
    let retained = &context["retained_files"];
    let previous_raw = read(&root.join("s08-c1-preproof-correction.json"), 1 << 20)?;
    let previous: Value = ck(
        serde_json::from_slice(&previous_raw),
        "S08_C2_PREVIOUS_WORKERS",
    )?;
    let digest = |name: &str, cap: usize| -> Check<String> {
        Ok(hex::encode(Sha256::digest(read(&root.join(name), cap)?)))
    };
    need(
        selected["schema"] == "cec-swaps-s08-c2-selection-v1"
            && selected["offline_complete"] == true
            && context["schema"] == "cec-swaps-s08-c2-context-v1"
            && context["root"] == root.to_string_lossy().as_ref()
            && context["restored_owner"] == root.join("restored/bob").to_string_lossy().as_ref()
            && context["stopped"]["native_records"] == 104
            && context["original_ticks"] == 3
            && context["effective_ticks"] == 4
            && context["max_ticks"] == 64
            && context["maximum_height"] == 4096
            && context["monitor_max_height"] == 4095
            && retained["runtime.json"] == digest("runtime.json", 65536)?
            && retained["native/manifest.json"]
                == hex::encode(Sha256::digest(read(
                    &native.join("manifest.json"),
                    4 << 20,
                )?))
            && retained["s08-c1-preproof-correction.json"]
                == hex::encode(Sha256::digest(previous_raw))
            && selected["original_selection_sha256"] == digest("s08-c1-selection.json", 1 << 20)?
            && selected["previous_supplement_sha256"] == digest("s08-c1-started.json", 65536)?
            && selected["prior_activation_sha256"] == digest("c1-monitor-activation.json", 65536)?,
        "S08_C2_PRESERVED_LINEAGE_AND_CONTEXT",
    )?;
    let mut chosen = swaps_s08_c1_authority_worker_roles(&previous["roles"], &selected)?;
    let correction_path = root.join("s08-c2-execution-correction.json");
    if let Some(explicit) = std::env::var_os("CEC_SWAPS_S08_C2_EXECUTION_CORRECTION") {
        need(
            Path::new(&explicit) == correction_path,
            "S08_C2_EXACT_EXECUTION_CORRECTION",
        )?;
        let correction: Value = ck(
            serde_json::from_slice(&read(&correction_path, 1 << 20)?),
            "S08_C2_EXECUTION_CORRECTION",
        )?;
        need(
            correction["schema"] == "cec-swaps-s08-c2-execution-correction-v1"
                && correction["root"] == root.to_string_lossy().as_ref()
                && correction["original_selection_sha256"]
                    == hex::encode(Sha256::digest(&selected_raw))
                && correction["supplement_sha256"] == digest("s08-c2-started.json", 65536)?,
            "S08_C2_EXECUTION_PRESERVES_SELECTION_AND_CLOCK",
        )?;
        chosen = swaps_s08_c1_authority_worker_roles(&chosen, &correction)?;
    } else {
        need(
            !correction_path.exists(),
            "S08_C2_EXPLICIT_EXECUTION_CORRECTION_REQUIRED",
        )?;
    }
    for name in ["verifier", "supplemental_verifier"] {
        let pin: PinnedFile = ck(
            serde_json::from_value(chosen[name].clone()),
            "S08_C2_AUDITOR",
        )?;
        ck(pin.worker(), "S08_C2_ACTUAL_AUDITOR_PIN")?;
    }
    if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile") {
        let path =
            std::env::var_os("CEC_SWAPS_S08_C2_SUPPLEMENT").ok_or("S08_C2_REQUIRED_SUPPLEMENT")?;
        need(
            Path::new(&path) == root.join("s08-c2-started.json"),
            "S08_C2_EXACT_SUPPLEMENT",
        )?;
        let supplement: Value = ck(
            serde_json::from_slice(&read(Path::new(&path), 65536)?),
            "S08_C2_SUPPLEMENT",
        )?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "S08_C2_MONOTONIC_CLOCK",
        )?;
        let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
        let action = supplement["action_deadline_monotonic_ns"]
            .as_u64()
            .ok_or("S08_C2_ACTION_BOUND")? as u128;
        let marker: Value = ck(
            serde_json::from_slice(&read(&root.join("original-owner-offline.json"), 262144)?),
            "S08_C2_LOSS_MARKER",
        )?;
        need(
            supplement["selection_sha256"] == hex::encode(Sha256::digest(&selected_raw))
                && supplement["original_selection_sha256"] == selected["original_selection_sha256"]
                && supplement["previous_supplement_sha256"]
                    == selected["previous_supplement_sha256"]
                && supplement["prior_activation_sha256"] == selected["prior_activation_sha256"]
                && supplement["original_parent_sha256"] == digest("controller-parent.json", 4096)?
                && supplement["captured_policy_sha256"]
                    == digest("recovery-inputs/monitor-policy.json", 16384)?
                && native_ready_swaps_s08_c2_parent(
                    &marker,
                    &selected,
                    &supplement,
                    now,
                    action,
                    action,
                ),
            "S08_C2_CURRENT_FINITE_SUPPLEMENT",
        )?;
    }
    *roles = chosen;
    Ok(true)
}

fn select_swaps_s08_c1_workers(root: &Path, native: &Path, roles: &mut Value) -> Check {
    let Some(path) = std::env::var_os("CEC_SWAPS_S08_C1_SUPPLEMENT") else {
        return Ok(());
    };
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && Path::new(&path) == root.join("s08-c1-started.json"),
        "S08_C1_WORKER_SELECTION_SCOPE",
    )?;
    let supplement: Value = ck(
        serde_json::from_slice(&read(Path::new(&path), 65536)?),
        "S08_C1_WORKER_SUPPLEMENT",
    )?;
    let selected_bytes = read(&root.join("s08-c1-selection.json"), 1 << 20)?;
    let selected: Value = ck(
        serde_json::from_slice(&selected_bytes),
        "S08_C1_WORKER_SELECTION",
    )?;
    let retained = &selected["context"]["retained_files"];
    need(
        supplement["schema"] == "cec-swaps-s08-c1-local-supplement-v1"
            && selected["schema"] == "cec-swaps-s08-c1-selection-v1"
            && selected["offline_complete"] == true
            && selected["context"]["root"] == root.to_string_lossy().as_ref()
            && selected["context"]["restored_owner"]
                == root.join("restored/bob").to_string_lossy().as_ref()
            && supplement["selection_sha256"] == hex::encode(Sha256::digest(&selected_bytes))
            && retained["runtime.json"]
                == hex::encode(Sha256::digest(read(&root.join("runtime.json"), 65536)?))
            && retained["native/manifest.json"]
                == hex::encode(Sha256::digest(read(
                    &native.join("manifest.json"),
                    4 << 20,
                )?)),
        "S08_C1_AUTHENTICATED_CURRENT_WORKER_BINDING",
    )?;
    let correction_path = root.join("s08-c1-execution-correction.json");
    let mut selected_roles =
        if let Some(path) = std::env::var_os("CEC_SWAPS_S08_C1_EXECUTION_CORRECTION") {
            need(
                Path::new(&path) == correction_path,
                "S08_C1_EXACT_EXECUTION_CORRECTION",
            )?;
            let correction_bytes = read(&correction_path, 1 << 20)?;
            let correction: Value = ck(
                serde_json::from_slice(&correction_bytes),
                "S08_C1_EXECUTION_CORRECTION",
            )?;
            need(
                correction["schema"] == "cec-swaps-s08-c1-execution-correction-v1"
                    && correction["root"] == root.to_string_lossy().as_ref()
                    && correction["original_selection_sha256"]
                        == hex::encode(Sha256::digest(&selected_bytes))
                    && correction["supplement_sha256"]
                        == hex::encode(Sha256::digest(read(
                            Path::new(&path)
                                .with_file_name("s08-c1-started.json")
                                .as_path(),
                            65536,
                        )?))
                    && correction["original_runtime_sha256"] == retained["runtime.json"]
                    && correction["native_manifest_sha256"] == retained["native/manifest.json"],
                "S08_C1_SAME_ALLOWANCE_EXECUTION_CORRECTION",
            )?;
            if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile") {
                let consumed: Value = ck(
                    serde_json::from_slice(&read(
                        &root.join("s08-c1-execution-correction-started.json"),
                        65536,
                    )?),
                    "S08_C1_EXECUTION_CORRECTION_CONSUMED",
                )?;
                need(
                    consumed["correction_sha256"] == hex::encode(Sha256::digest(&correction_bytes))
                        && consumed["action_deadline_monotonic_ns"]
                            == supplement["action_deadline_monotonic_ns"]
                        && consumed["deadline_monotonic_ns"] == supplement["deadline_monotonic_ns"],
                    "S08_C1_EXECUTION_CORRECTION_NOT_RENEWED",
                )?;
            }
            swaps_s08_c1_corrected_worker_roles(roles, &selected, &correction)?
        } else {
            need(
                !correction_path.exists(),
                "S08_C1_CORRECTION_MUST_BE_SELECTED",
            )?;
            swaps_s08_c1_worker_roles(roles, &selected)?
        };
    let authority_path = root.join("s08-c1-authority-correction.json");
    if let Some(path) = std::env::var_os("CEC_SWAPS_S08_C1_AUTHORITY_CORRECTION") {
        need(
            Path::new(&path) == authority_path
                && std::env::var_os("CEC_SWAPS_S08_C1_EXECUTION_CORRECTION").is_some(),
            "S08_C1_EXACT_AUTHORITY_CORRECTION",
        )?;
        let raw = read(&authority_path, 1 << 20)?;
        let correction: Value = ck(serde_json::from_slice(&raw), "S08_C1_AUTHORITY_CORRECTION")?;
        need(
            correction["schema"] == "cec-swaps-s08-c1-authority-correction-v1"
                && correction["root"] == root.to_string_lossy().as_ref()
                && correction["original_selection_sha256"]
                    == hex::encode(Sha256::digest(&selected_bytes))
                && correction["supplement_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-c1-started.json"),
                        65536,
                    )?))
                && correction["execution_correction_sha256"]
                    == hex::encode(Sha256::digest(read(&correction_path, 1 << 20)?))
                && correction["execution_consumed_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-c1-execution-correction-started.json"),
                        65536,
                    )?))
                && correction["original_runtime_sha256"] == retained["runtime.json"]
                && correction["native_manifest_sha256"] == retained["native/manifest.json"],
            "S08_C1_AUTHORITY_CORRECTION_SAME_HISTORY_ALLOWANCE",
        )?;
        if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile") {
            let consumed: Value = ck(
                serde_json::from_slice(&read(
                    &root.join("s08-c1-authority-correction-started.json"),
                    65536,
                )?),
                "S08_C1_AUTHORITY_CORRECTION_CONSUMED",
            )?;
            need(
                consumed["schema"] == "cec-swaps-s08-c1-authority-started-v1"
                    && consumed["correction_sha256"] == hex::encode(Sha256::digest(&raw))
                    && consumed["started_monotonic_ns"] == supplement["started_monotonic_ns"]
                    && consumed["action_deadline_monotonic_ns"]
                        == supplement["action_deadline_monotonic_ns"]
                    && consumed["deadline_monotonic_ns"] == supplement["deadline_monotonic_ns"],
                "S08_C1_AUTHORITY_CORRECTION_NOT_RENEWED",
            )?;
        }
        selected_roles = swaps_s08_c1_authority_worker_roles(&selected_roles, &correction)?;
    } else {
        need(
            !authority_path.exists(),
            "S08_C1_AUTHORITY_CORRECTION_MUST_BE_SELECTED",
        )?;
    }
    let preproof_path = root.join("s08-c1-preproof-correction.json");
    if let Some(path) = std::env::var_os("CEC_SWAPS_S08_C1_PREPROOF_CORRECTION") {
        need(
            Path::new(&path) == preproof_path
                && std::env::var_os("CEC_SWAPS_S08_C1_AUTHORITY_CORRECTION").is_some(),
            "S08_C1_EXACT_PREPROOF_CORRECTION",
        )?;
        let raw = read(&preproof_path, 1 << 20)?;
        let correction: Value = ck(serde_json::from_slice(&raw), "S08_C1_PREPROOF_CORRECTION")?;
        need(
            correction["schema"] == "cec-swaps-s08-c1-preproof-correction-v1"
                && correction["root"] == root.to_string_lossy().as_ref()
                && correction["original_selection_sha256"]
                    == hex::encode(Sha256::digest(&selected_bytes))
                && correction["supplement_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-c1-started.json"),
                        65536,
                    )?))
                && correction["authority_correction_sha256"]
                    == hex::encode(Sha256::digest(read(&authority_path, 1 << 20)?))
                && correction["authority_consumed_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-c1-authority-correction-started.json"),
                        65536,
                    )?))
                && correction["execution_correction_sha256"]
                    == hex::encode(Sha256::digest(read(&correction_path, 1 << 20)?))
                && correction["execution_consumed_sha256"]
                    == hex::encode(Sha256::digest(read(
                        &root.join("s08-c1-execution-correction-started.json"),
                        65536,
                    )?))
                && correction["original_runtime_sha256"] == retained["runtime.json"]
                && correction["native_manifest_sha256"] == retained["native/manifest.json"],
            "S08_C1_PREPROOF_CORRECTION_SAME_HISTORY_ALLOWANCE",
        )?;
        if std::env::var("CEC_SWAPS_S08_PHASE").as_deref() != Ok("validate-profile") {
            let consumed: Value = ck(
                serde_json::from_slice(&read(
                    &root.join("s08-c1-preproof-correction-started.json"),
                    65536,
                )?),
                "S08_C1_PREPROOF_CORRECTION_CONSUMED",
            )?;
            need(
                consumed["schema"] == "cec-swaps-s08-c1-preproof-started-v1"
                    && consumed["correction_sha256"] == hex::encode(Sha256::digest(&raw))
                    && consumed["started_monotonic_ns"] == supplement["started_monotonic_ns"]
                    && consumed["action_deadline_monotonic_ns"]
                        == supplement["action_deadline_monotonic_ns"]
                    && consumed["deadline_monotonic_ns"] == supplement["deadline_monotonic_ns"],
                "S08_C1_PREPROOF_CORRECTION_NOT_RENEWED",
            )?;
        }
        selected_roles = swaps_s08_c1_authority_worker_roles(&selected_roles, &correction)?;
    } else {
        need(
            !preproof_path.exists(),
            "S08_C1_PREPROOF_CORRECTION_MUST_BE_SELECTED",
        )?;
    }
    // This process is the selected SDK. The archive auditor must also be the
    // selected updated executable; all other original worker objects stay exact.
    let verifier: PinnedFile = ck(
        serde_json::from_value(selected_roles["verifier"].clone()),
        "S08_C1_ARCHIVE_AUDITOR",
    )?;
    ck(verifier.worker(), "S08_C1_PINNED_ARCHIVE_AUDITOR")?;
    if let Some(extra) = selected_roles.get("supplemental_verifier") {
        let extra: PinnedFile = ck(
            serde_json::from_value(extra.clone()),
            "S08_C1_SUPPLEMENTAL_AUDITOR",
        )?;
        ck(extra.worker(), "S08_C1_PINNED_SUPPLEMENTAL_AUDITOR")?;
    }
    *roles = selected_roles;
    Ok(())
}

#[test]
fn swaps_s08_c1_worker_selection_reaches_owner_and_refuses_other_changes() {
    let original = json!({"helper":"helper", "archive":"archive", "provider":"provider", "verifier":"old-verifier", "wallet_test":"old-sdk"});
    let mut selected = json!({"roles":original,"changed_worker_roles":["verifier","wallet_test"]});
    selected["roles"]["verifier"] = json!("new-verifier");
    selected["roles"]["wallet_test"] = json!("new-sdk");
    assert_eq!(
        swaps_s08_c1_worker_roles(&original, &selected).unwrap()["verifier"],
        "new-verifier"
    );
    for name in ["helper", "archive", "provider"] {
        let mut crossed = selected.clone();
        crossed["roles"][name] = json!("other");
        assert!(swaps_s08_c1_worker_roles(&original, &crossed).is_err());
    }
    selected["roles"]["verifier"] = original["verifier"].clone();
    assert!(swaps_s08_c1_worker_roles(&original, &selected).is_err());
}

#[test]
fn swaps_s08_c1_execution_correction_keeps_epoch_and_requires_both_auditors() {
    let original = json!({"helper":"helper","archive":"archive","verifier":"enrolled","wallet_test":"old-sdk"});
    let failed = json!({"roles":{"helper":"helper","archive":"archive","verifier":"current-auditor","wallet_test":"failed-sdk"}});
    let correction = json!({"roles":{"helper":"helper","archive":"archive","verifier":"enrolled","wallet_test":"corrected-sdk", "supplemental_verifier":"current-auditor"},
        "supplemental_verifier":"current-auditor"});
    let chosen = swaps_s08_c1_corrected_worker_roles(&original, &failed, &correction).unwrap();
    assert_eq!(chosen["verifier"], "enrolled");
    assert_eq!(chosen["supplemental_verifier"], "current-auditor");
    for (name, value) in [
        ("verifier", json!("current-auditor")),
        ("supplemental_verifier", json!("other")),
        ("wallet_test", json!("failed-sdk")),
        ("archive", json!("other")),
    ] {
        let mut wrong = correction.clone();
        wrong["roles"][name] = value;
        assert!(swaps_s08_c1_corrected_worker_roles(&original, &failed, &wrong).is_err());
    }
}

#[test]
fn swaps_s08_c1_authority_correction_keeps_primary_and_other_roles() {
    let old = json!({"helper":"helper","archive":"archive","verifier":"enrolled","wallet_test":"prior-sdk", "supplemental_verifier":"prior-current"});
    let correction = json!({"roles":{"helper":"helper","archive":"archive","verifier":"enrolled","wallet_test":"current-sdk", "supplemental_verifier":"current-auditor"}, "supplemental_verifier":"current-auditor"});
    assert!(swaps_s08_c1_authority_worker_roles(&old, &correction).is_ok());
    for (name, value) in [
        ("archive", "changed"),
        ("verifier", "current-auditor"),
        ("wallet_test", "prior-sdk"),
        ("supplemental_verifier", "prior-current"),
    ] {
        let mut crossed = correction.clone();
        crossed["roles"][name] = json!(value);
        assert!(swaps_s08_c1_authority_worker_roles(&old, &crossed).is_err());
    }
}

fn swaps_s08_operational_selection(
    root: &Path,
) -> Check<
    Option<(
        cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
        Value,
    )>,
> {
    let Some(permit_path) = std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION") else {
        need(
            std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION").is_none()
                && std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK").is_none()
                && std::env::var_os("CEC_SWAPS_S08_TAIL_SDK_CORRECTION").is_none()
                && std::env::var_os("CEC_SWAPS_S08_TAIL_SDK_CORRECTION_SHA256").is_none(),
            "S08_EXTENSION_COMPLETE_SELECTION",
        )?;
        return Ok(None);
    };
    let paths = ck(
        cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected(),
        "S08_EXTENSION_FINITE_SELECTION",
    )?;
    need(
        (5..=24).contains(&paths.ordinal),
        "S08_EXTENSION_FINITE_SLOT",
    )?;
    need(
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && Path::new(&permit_path) == root.join(paths.permit_file())
            && std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION").as_deref()
                == Some(root.join(&paths.selection).as_os_str()),
        "S08_EXTENSION_EXACT_SELECTION",
    )?;
    let raw = read(&root.join(&paths.selection), 1 << 20)?;
    ck(
        paths.clock_selection_digest(&raw),
        "S08_EXTENSION_CLOCK_SELECTION",
    )?;
    let selected = ck(
        cec_core::cj::parse_unique(&raw, 1 << 20),
        "S08_EXTENSION_SELECTION_JSON",
    )?;
    ck(
        cec_core::cj::exact_fields(
            &selected,
            &[
                "schema",
                "root",
                "owner_decision_sha256",
                "permit",
                "roles",
                "node",
                "generator",
                "source_head",
                "stopped_reconciliation_sha256",
            ],
        ),
        "S08_EXTENSION_SELECTION_FIELDS",
    )?;
    need(
        selected["schema"] == "cec-swaps-s08-operational-extension-selection-v1"
            && selected["root"].as_str() == root.to_str()
            && selected["owner_decision_sha256"]
                == cec_core::pndr_swaps_s08_extension::DECISION_SHA256,
        "S08_EXTENSION_SELECTION_CONTEXT",
    )?;
    let permit: PinnedFile = ck(
        serde_json::from_value(selected["permit"].clone()),
        "S08_EXTENSION_PERMIT_PIN",
    )?;
    need(
        permit.path == Path::new(&permit_path),
        "S08_EXTENSION_PERMIT_PATH",
    )?;
    let token = ck(
        cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(&ck(
            permit.private_bytes(131072),
            "S08_EXTENSION_PERMIT_BYTES",
        )?),
        "S08_EXTENSION_PERMIT",
    )?;
    let decision = read(
        &root.join("protected-claim-operational-extension-owner-decision.json"),
        131072,
    )?;
    need(
        hex::encode(Sha256::digest(decision))
            == cec_core::pndr_swaps_s08_extension::DECISION_SHA256,
        "S08_EXTENSION_OWNER_DECISION",
    )?;
    Ok(Some((token, selected)))
}
fn original_swaps_s08_history_helper(
    native: &Path,
    manifest: &Value,
    original_roles: &Value,
) -> Check<PinnedFile> {
    let row = &manifest["binaries"]["helper"];
    need(
        row["file"] == "bin/cec-engine-observer",
        "S08_ORIGINAL_GENESIS_HELPER",
    )?;
    let sha = row["sha256"]
        .as_str()
        .ok_or("S08_ORIGINAL_GENESIS_HELPER")?;
    hash(sha)?;
    let helper: PinnedFile = ck(
        serde_json::from_value(original_roles["helper"].clone()),
        "S08_ORIGINAL_HISTORY_HELPER",
    )?;
    // Recovery authenticates the enrolled pathname as well as its bytes. A
    // native/bin copy has the same hash but is not that original artifact pin.
    need(
        native == Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT).join("native")
            && helper.sha256_hex == sha
            && helper.path.is_absolute(),
        "S08_ORIGINAL_HISTORY_HELPER",
    )?;
    Ok(helper)
}
// SDK helper means the enrolled genesis/history reader in every config,
// including restored Bob. The qualified replacement is only the Node's live
// finalized-block reader, never a replacement original-wallet history pin.
fn sdk_worker_role(
    root: &Path,
    native: &Path,
    manifest: &Value,
    original_roles: &Value,
    roles: &Value,
    name: &str,
    operational: Option<&cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths>,
) -> Check<PinnedFile> {
    if name == "helper"
        && cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
        && operational.is_some_and(|paths| {
            matches!(
                paths.ordinal,
                10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
            )
        })
    {
        original_swaps_s08_history_helper(native, manifest, original_roles)
    } else {
        ck(serde_json::from_value(roles[name].clone()), "WORKER_ROLE")
    }
}

#[test]
fn swaps_s08_sdk_helper_keeps_original_pin_for_restored_and_original_configs() {
    use cec_core::pndr_swaps_s08_extension::{OperationalExecutionPaths, RUN_ROOT};
    let root = Path::new(RUN_ROOT);
    let native = root.join("native");
    let original = "11".repeat(32);
    let live = "22".repeat(32);
    let manifest =
        json!({"binaries":{"helper":{"file":"bin/cec-engine-observer","sha256":original}}});
    let original_roles =
        json!({"helper":{"path":"/immutable/enrolled-history-observer","sha256_hex":original}});
    let roles = json!({"helper":{"path":"/immutable/new-finalized-observer","sha256_hex":live},
        "archive":{"path":"/immutable/original-archive","sha256_hex":"33".repeat(32)}});
    let slot10 = OperationalExecutionPaths::for_ordinal(10).unwrap();
    for ordinal in [11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24] {
        let selected = OperationalExecutionPaths::for_ordinal(ordinal).unwrap();
        let helper = sdk_worker_role(
            root,
            &native,
            &manifest,
            &original_roles,
            &roles,
            "helper",
            Some(&selected),
        )
        .unwrap();
        assert_eq!(
            helper.path,
            Path::new("/immutable/enrolled-history-observer")
        );
        assert_eq!(helper.sha256_hex, original);
        let mut crossed_roles = original_roles.clone();
        crossed_roles["helper"]["sha256_hex"] = json!(live);
        assert!(
            sdk_worker_role(
                root,
                &native,
                &manifest,
                &crossed_roles,
                &roles,
                "helper",
                Some(&selected),
            )
            .is_err()
        );
    }
    let helper = sdk_worker_role(
        root,
        &native,
        &manifest,
        &original_roles,
        &roles,
        "helper",
        Some(&slot10),
    )
    .unwrap();
    assert_eq!(
        helper.path,
        Path::new("/immutable/enrolled-history-observer")
    );
    assert_ne!(helper.path, native.join("bin/cec-engine-observer"));
    assert_eq!(helper.sha256_hex, original);
    // Both ordinary config and restored recovery_config call Run::role, which
    // uses this same selector. The external execution role remains attributed
    // to the new finalized reader; no roles or enrollment bytes are rewritten.
    assert_eq!(roles["helper"]["sha256_hex"], live);
    let archive = sdk_worker_role(
        root,
        &native,
        &manifest,
        &original_roles,
        &roles,
        "archive",
        Some(&slot10),
    )
    .unwrap();
    assert_eq!(archive.path, Path::new("/immutable/original-archive"));
    for slot in [
        None,
        Some(OperationalExecutionPaths::for_ordinal(9).unwrap()),
    ] {
        let helper = sdk_worker_role(
            root,
            &native,
            &manifest,
            &original_roles,
            &roles,
            "helper",
            slot.as_ref(),
        )
        .unwrap();
        assert_eq!(helper.path, Path::new("/immutable/new-finalized-observer"));
    }
    let mut crossed = manifest.clone();
    crossed["binaries"]["helper"]["file"] = json!("bin/replacement-observer");
    assert!(
        sdk_worker_role(
            root,
            &native,
            &crossed,
            &original_roles,
            &roles,
            "helper",
            Some(&slot10)
        )
        .is_err()
    );
    let mut crossed_roles = original_roles.clone();
    crossed_roles["helper"]["sha256_hex"] = json!(live);
    assert!(
        sdk_worker_role(
            root,
            &native,
            &manifest,
            &crossed_roles,
            &roles,
            "helper",
            Some(&slot10)
        )
        .is_err()
    );
}

fn check_swaps_s08_operational_retained_roles(
    roles: &Value,
    chosen: &Value,
    selected: &Value,
) -> Check<()> {
    let before = roles.as_object().ok_or("S08_EXTENSION_PRIOR_ROLES")?;
    let after = chosen.as_object().ok_or("S08_EXTENSION_ROLES")?;
    let root = Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT);
    let tail_observer_lock = cec_ledger::native_verifier::swaps_s08_tail_build_lock();
    let tail_observer: Value = ck(
        serde_json::from_slice(tail_observer_lock),
        "S08_TAIL_OBSERVER_LOCK",
    )?;
    let tail_helper = ((10..=24).any(|ordinal| {
        cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::for_ordinal(ordinal)
            .is_ok_and(|paths| {
                selected["roles"]["path"].as_str() == root.join(paths.roles).to_str()
            })
    }) || selected["roles"]["path"].as_str()
        == root
            .join(
                cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::store_corrected()
                    .roles,
            )
            .to_str())
        && selected["permit"]["path"].as_str()
            == root
                .join("s08-operational-extension-tail-permit.json")
                .to_str()
        && chosen["_build_metadata"]["native_observer_build"]["path"].as_str()
            == root.join("s08-native-observer-tail-build.json").to_str()
        && chosen["_build_metadata"]["native_observer_build"]["sha256_hex"]
            == hex::encode(Sha256::digest(tail_observer_lock))
        && chosen["helper"]["sha256_hex"] == tail_observer["binary_sha256"]
        && chosen["_build_metadata"]["selected_role_sha256"]["helper"]
            == chosen["helper"]["sha256_hex"];
    need(
        after.keys().all(|name| {
            before.contains_key(name)
                || matches!(
                    name.as_str(),
                    "wallet" | "supplemental_verifier" | "node" | "generator" | "_build_metadata"
                )
        }) && after.contains_key("supplemental_verifier")
            && chosen["verifier"] == roles["verifier"]
            && before.iter().all(|(name, previous)| {
                after.get(name).is_some_and(|current| {
                    matches!(
                        name.as_str(),
                        "wallet_test"
                            | "wallet"
                            | "supplemental_verifier"
                            | "provider"
                            | "current_discovery"
                            | "history"
                    ) || name == "helper" && tail_helper
                        || current == previous
                })
            })
            && ["node", "generator"]
                .iter()
                .all(|name| chosen[*name] == selected[*name]),
        "S08_EXTENSION_RETAINED_ROLES",
    )
}

#[test]
fn swaps_s08_operational_retained_roles_accepts_actual_runtime_shape() {
    // Retained runtime.json predates the supplemental auditor: these are its
    // actual role names. Pin qualification is checked by the selection loader.
    let original = json!({
        "archive":"archive", "contact":"contact", "current_discovery":"old-provider",
        "envelope":"envelope", "escrow":"escrow", "helper":"helper", "history":"history",
        "provider":"old-provider", "seal":"seal", "verifier":"enrolled-primary",
        "wallet_test":"old-sdk"
    });
    assert!(original.get("supplemental_verifier").is_none());
    let selected = json!({"node":"new-node", "generator":"new-generator"});
    let mut chosen = original.clone();
    for (name, value) in [
        ("wallet_test", "new-sdk"),
        ("wallet", "new-wallet"),
        ("provider", "new-provider"),
        ("current_discovery", "new-provider"),
        ("history", "qualified-history"),
        ("supplemental_verifier", "new-auditor"),
        ("node", "new-node"),
        ("generator", "new-generator"),
    ] {
        chosen[name] = json!(value);
    }
    chosen["_build_metadata"] = json!({});
    assert!(check_swaps_s08_operational_retained_roles(&original, &chosen, &selected).is_ok());
    for name in original.as_object().unwrap().keys() {
        let mut missing = chosen.clone();
        missing.as_object_mut().unwrap().remove(name);
        assert!(
            check_swaps_s08_operational_retained_roles(&original, &missing, &selected).is_err()
        );
    }
    for name in [
        "archive", "contact", "envelope", "escrow", "helper", "seal", "verifier",
    ] {
        let mut changed = chosen.clone();
        changed[name] = json!("changed-retained-role");
        assert!(
            check_swaps_s08_operational_retained_roles(&original, &changed, &selected).is_err()
        );
    }
    // r15 keeps the already qualified finalized reader while restoring the
    // original enrolled history helper separately in the SDK configuration.
    let root = Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT);
    let lock = cec_ledger::native_verifier::swaps_s08_tail_build_lock();
    let observer: Value = serde_json::from_slice(lock).unwrap();
    let mut r15_selection = selected.clone();
    r15_selection["roles"] = json!({"path":root.join("s08-operational-extension-roles-r15.json")});
    r15_selection["permit"] =
        json!({"path":root.join("s08-operational-extension-tail-permit.json")});
    let mut r15 = chosen.clone();
    r15["helper"] = json!({"sha256_hex":observer["binary_sha256"]});
    r15["_build_metadata"] = json!({
        "native_observer_build":{"path":root.join("s08-native-observer-tail-build.json"),
            "sha256_hex":hex::encode(Sha256::digest(lock))},
        "selected_role_sha256":{"helper":observer["binary_sha256"]}});
    assert!(check_swaps_s08_operational_retained_roles(&original, &r15, &r15_selection).is_ok());
    let mut crossed = r15.clone();
    crossed["_build_metadata"]["native_observer_build"]["sha256_hex"] = json!("00".repeat(32));
    assert!(
        check_swaps_s08_operational_retained_roles(&original, &crossed, &r15_selection).is_err()
    );
    let mut corrected = r15_selection.clone();
    corrected["roles"]["path"] = json!(root.join(
        cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::store_corrected().roles
    ));
    assert!(check_swaps_s08_operational_retained_roles(&original, &r15, &corrected).is_ok());
    let mut ns2 = r15_selection.clone();
    ns2["roles"]["path"] = json!(root.join("s08-operational-extension-roles-r16.json"));
    assert!(check_swaps_s08_operational_retained_roles(&original, &r15, &ns2).is_ok());
    assert!(check_swaps_s08_operational_retained_roles(&original, &crossed, &ns2).is_err());
    let mut ns3 = r15_selection.clone();
    ns3["roles"]["path"] = json!(
        root.join(
            cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::for_ordinal(14)
                .unwrap()
                .roles
        )
    );
    assert!(check_swaps_s08_operational_retained_roles(&original, &r15, &ns3).is_ok());
    assert!(check_swaps_s08_operational_retained_roles(&original, &crossed, &ns3).is_err());
    for ordinal in [15, 16, 17, 18, 19, 20, 21, 22, 23, 24] {
        let mut receiving = r15_selection.clone();
        receiving["roles"]["path"] = json!(
            root.join(
                cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::for_ordinal(ordinal)
                    .unwrap()
                    .roles
            )
        );
        assert!(check_swaps_s08_operational_retained_roles(&original, &r15, &receiving).is_ok());
        assert!(
            check_swaps_s08_operational_retained_roles(&original, &crossed, &receiving).is_err()
        );
    }
    let mut obsolete = ns3.clone();
    obsolete["roles"]["path"] = json!(root.join("s08-operational-extension-roles-r17.json"));
    assert!(check_swaps_s08_operational_retained_roles(&original, &r15, &obsolete).is_err());
    let mut unsupported = r15_selection.clone();
    unsupported["roles"]["path"] = json!(root.join("s08-operational-extension-roles-r18.json"));
    assert!(check_swaps_s08_operational_retained_roles(&original, &r15, &unsupported).is_err());

    let mut foreign = chosen.clone();
    foreign["unqualified_extra"] = json!("extra");
    assert!(check_swaps_s08_operational_retained_roles(&original, &foreign, &selected).is_err());
    let mut missing = chosen.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("supplemental_verifier");
    assert!(check_swaps_s08_operational_retained_roles(&original, &missing, &selected).is_err());
    for name in ["node", "generator"] {
        let mut crossed = chosen.clone();
        crossed[name] = json!("crossed-selection");
        assert!(
            check_swaps_s08_operational_retained_roles(&original, &crossed, &selected).is_err()
        );
    }
}

const TAIL_SDK_BASE_HEAD: &str = "4323be833f47ed887cdb7b0d1175d8f741285e96";
const TAIL_SDK_SELECTION_SHA: &str =
    "567252bbc200ac15e0d70c7a2867a0be19c7ac54bfc66402aac2c96ce4db88a1";
const TAIL_SDK_CLOCK_SHA: &str = "de272cb55a254a35fa797bcbf4460aeeb2c785473ef903ba6a1a295aa16f427f";
const TAIL_SDK_PHASE_DEADLINE: u64 = 767230459651599;
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TailSdkSourceChange {
    previous_sha256: String,
    current_sha256: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TailSdkCorrection {
    schema: String,
    root: PathBuf,
    run_ordinal: u8,
    original_selection: PinnedFile,
    original_clock: PinnedFile,
    original_roles: PinnedFile,
    sdk: PinnedFile,
    source_head: String,
    source_files: std::collections::BTreeMap<String, TailSdkSourceChange>,
    sdk_build_id: String,
    sdk_compiled_source: Value,
    stopped: PinnedFile,
    failure_wait: PinnedFile,
    failure_stderr: PinnedFile,
    cleanup: PinnedFile,
    phase_parent: PinnedFile,
    query_required: bool,
    new_clock: bool,
    new_financial_command: bool,
    new_claim_proof: bool,
    #[serde(default)]
    predecessor_correction: Option<PinnedFile>,
    #[serde(default)]
    predecessor_used: Option<PinnedFile>,
    #[serde(default)]
    retry_failure_wait: Option<PinnedFile>,
    #[serde(default)]
    retry_failure_stderr: Option<PinnedFile>,
    #[serde(default)]
    retry_cleanup: Option<PinnedFile>,
}
fn tail_sdk_predecessor_shape(record: &TailSdkCorrection, root: &Path, second: bool) -> Check {
    let fields = [
        (
            record.predecessor_correction.as_ref(),
            "s08-tail-sdk-correction-r13.json",
        ),
        (
            record.predecessor_used.as_ref(),
            "s08-tail-sdk-correction-r13.used",
        ),
        (
            record.retry_failure_wait.as_ref(),
            "captures/s08-transfer-native-onward-tail-r13-sdk-corrected/wait.json",
        ),
        (
            record.retry_failure_stderr.as_ref(),
            "captures/s08-transfer-native-onward-tail-r13-sdk-corrected/stderr",
        ),
        (
            record.retry_cleanup.as_ref(),
            "cleanup-1794472778482148724.json",
        ),
    ];
    need(
        fields.iter().all(|(pin, path)| match pin {
            Some(pin) => second && pin.path == root.join(path) && sdk_hex(&pin.sha256_hex, 64),
            None => !second,
        }) && (!second
            || record.predecessor_correction.as_ref().is_some_and(|pin| {
                pin.sha256_hex == "95c8cc0ce3df616c74738ce6490a348192ba03368b980a413ba90e2e8e693d24"
            }) && record.predecessor_used.as_ref().is_some_and(|pin| {
                pin.sha256_hex == "fee870e426bdee8761eed96dc28991f2c3506e1fa3ddb60dff251f7d9d24d3b5"
            })),
        "S08_SDK_CORRECTION_EXACT_PREDECESSOR",
    )
}
fn sdk_hex(value: &str, width: usize) -> bool {
    value.len() == width
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn tail_sdk_correction_scope(
    record: &TailSdkCorrection,
    root: &Path,
    chosen: &Value,
    selected: &Value,
) -> Check {
    let own = "crates/cec-wallet/src/nam_payments_native.rs";
    let source = &record.sdk_compiled_source;
    need(
        record.schema == "cec-swaps-s08-tail-sdk-correction-v1"
            && record.root == root
            && record.run_ordinal == 10
            && record.source_head == TAIL_SDK_BASE_HEAD
            && record.query_required
            && !record.new_clock
            && !record.new_financial_command
            && !record.new_claim_proof
            && record.original_selection.path
                == root.join("s08-operational-extension-selection-r13.json")
            && record.original_selection.sha256_hex == TAIL_SDK_SELECTION_SHA
            && record.original_clock.path
                == root.join("s08-operational-extension-started-r13.json")
            && record.original_clock.sha256_hex == TAIL_SDK_CLOCK_SHA
            && record.original_roles.path == root.join("s08-operational-extension-roles-r13.json")
            && ck(
                serde_json::to_value(&record.original_roles),
                "S08_SDK_CORRECTION_ROLES",
            )? == selected["roles"]
            && selected["source_head"] == record.source_head
            && sdk_hex(&record.sdk_build_id, 64)
            && sdk_hex(&record.sdk.sha256_hex, 64)
            && ck(serde_json::to_value(&record.sdk), "S08_SDK_CORRECTION_SDK")?
                != chosen["wallet_test"]
            && record
                .source_files
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                == [own, "scripts/swaps-s08.py"]
            && record
                .source_files
                .values()
                .all(|row| sdk_hex(&row.previous_sha256, 64) && sdk_hex(&row.current_sha256, 64))
            && source["source_head"] == record.source_head
            && source["contents_equal_committed_head"] == false
            && source["tracked_diff_sha256"]
                .as_str()
                .is_some_and(|s| sdk_hex(s, 64)),
        "S08_SDK_CORRECTION_SCOPE",
    )?;
    let own_change = record
        .source_files
        .get(own)
        .ok_or("S08_SDK_CORRECTION_SOURCE")?;
    need(
        chosen["_build_metadata"]["sdk_compiled_source"]["source_files"][own]
            == own_change.previous_sha256
            && source["source_files"][own] == own_change.current_sha256
            && own_change.current_sha256
                == hex::encode(Sha256::digest(include_bytes!("nam_payments_native.rs"))),
        "S08_SDK_CORRECTION_COMPILED_SOURCE",
    )
}
// Stopped file-image metadata uses exact filesystem nanoseconds above CJ's
// protocol integer range. Only this pinned diagnostic reader accepts u64; it
// still rejects floating point, duplicate keys and trailing input.
fn sdk_stopped_metadata(raw: &[u8], limit: usize) -> Check<Value> {
    struct Exact(Value);
    impl<'de> serde::Deserialize<'de> for Exact {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Exact;
                fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
                    out.write_str("duplicate-free diagnostic JSON with exact integer values")
                }
                fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Exact, E> {
                    Ok(Exact(value.into()))
                }
                fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Exact, E> {
                    Ok(Exact(value.into()))
                }
                fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Exact, E> {
                    Ok(Exact(value.into()))
                }
                fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Exact, E> {
                    Err(E::custom("floating diagnostic number"))
                }
                fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Exact, E> {
                    Ok(Exact(value.into()))
                }
                fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Exact, E> {
                    Ok(Exact(value.into()))
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Exact, E> {
                    Ok(Exact(Value::Null))
                }
                fn visit_none<E: serde::de::Error>(self) -> Result<Exact, E> {
                    Ok(Exact(Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut array: A,
                ) -> Result<Exact, A::Error> {
                    let mut result = Vec::new();
                    while let Some(Exact(value)) = array.next_element::<Exact>()? {
                        result.push(value);
                    }
                    Ok(Exact(Value::Array(result)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Exact, A::Error> {
                    let mut result = serde_json::Map::new();
                    while let Some(key) = map.next_key::<String>()? {
                        // serde_json's arbitrary_precision feature represents
                        // fractional/out-of-u64 numbers as this private map.
                        // Refuse it rather than accepting a number as an object.
                        if key == "$serde_json::private::Number" {
                            return Err(serde::de::Error::custom(
                                "non-integer or out-of-range diagnostic number",
                            ));
                        }
                        if result.contains_key(&key) {
                            return Err(serde::de::Error::custom("duplicate diagnostic key"));
                        }
                        let Exact(value) = map.next_value::<Exact>()?;
                        result.insert(key, value);
                    }
                    Ok(Exact(Value::Object(result)))
                }
            }
            deserializer.deserialize_any(Visitor)
        }
    }
    need(raw.len() <= limit, "S08_SDK_CORRECTION_DIAGNOSTIC_LIMIT")?;
    ck(
        serde_json::from_slice::<Exact>(raw),
        "S08_SDK_CORRECTION_EVIDENCE_JSON",
    )
    .map(|Exact(value)| value)
}

fn check_tail_sdk_used(
    used: &Value,
    root: &Path,
    digest: &str,
    clock: &Value,
    now: u64,
) -> Check<u64> {
    ck(
        cec_core::cj::exact_fields(
            used,
            &[
                "schema",
                "root",
                "correction_sha256",
                "clock_sha256",
                "used_monotonic_ns",
                "action_deadline_monotonic_ns",
                "deadline_monotonic_ns",
            ],
        ),
        "S08_SDK_CORRECTION_USED_FIELDS",
    )?;
    let consumed = used["used_monotonic_ns"]
        .as_u64()
        .ok_or("S08_SDK_CORRECTION_USED")?;
    need(
        used["schema"] == "cec-swaps-s08-tail-sdk-correction-used-v1"
            && used["root"].as_str() == root.to_str()
            && used["correction_sha256"] == digest
            && used["clock_sha256"] == TAIL_SDK_CLOCK_SHA
            && clock["started_monotonic_ns"]
                .as_u64()
                .is_some_and(|start| start <= consumed)
            && consumed <= now
            && consumed < TAIL_SDK_PHASE_DEADLINE
            && used["action_deadline_monotonic_ns"] == clock["action_deadline_monotonic_ns"]
            && used["deadline_monotonic_ns"] == clock["deadline_monotonic_ns"],
        "S08_SDK_CORRECTION_USED",
    )?;
    Ok(consumed)
}

fn sdk_pinned_json(pin: &PinnedFile, expected: &Path, limit: usize) -> Check<Value> {
    need(pin.path == expected, "S08_SDK_CORRECTION_EVIDENCE_PATH")?;
    let bytes = ck(pin.private_bytes(limit), "S08_SDK_CORRECTION_EVIDENCE")?;
    if matches!(
        expected.file_name().and_then(|name| name.to_str()),
        Some(
            "s08-tail-sdk-correction-stopped-r13.json"
                | "s08-tail-sdk-correction-stopped-r13-02.json"
        )
    ) {
        sdk_stopped_metadata(&bytes, limit)
    } else {
        ck(
            cec_core::cj::parse_unique(&bytes, limit),
            "S08_SDK_CORRECTION_EVIDENCE_JSON",
        )
    }
}
/// An exact SDK implementation repair under the already consumed slot10. It
/// changes no role enrollment, clock, original command or financial authority.
fn apply_tail_sdk_correction(
    root: &Path,
    extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    selected: &Value,
    chosen: &mut Value,
) -> Check {
    let path = std::env::var_os("CEC_SWAPS_S08_TAIL_SDK_CORRECTION");
    let digest = std::env::var("CEC_SWAPS_S08_TAIL_SDK_CORRECTION_SHA256").ok();
    if path.is_none() && digest.is_none() {
        return Ok(());
    }
    let paths = ck(
        cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected(),
        "S08_SDK_CORRECTION_SLOT",
    )?;
    let digest = digest.ok_or("S08_SDK_CORRECTION_PIN")?;
    let second =
        path.as_deref() == Some(root.join("s08-tail-sdk-correction-r13-02.json").as_os_str());
    let correction_file = if second {
        "s08-tail-sdk-correction-r13-02.json"
    } else {
        "s08-tail-sdk-correction-r13.json"
    };
    let stopped_file = if second {
        "s08-tail-sdk-correction-stopped-r13-02.json"
    } else {
        "s08-tail-sdk-correction-stopped-r13.json"
    };
    let used_file = if second {
        "s08-tail-sdk-correction-r13-02.used"
    } else {
        "s08-tail-sdk-correction-r13.used"
    };
    need(
        paths.ordinal == 10
            && extension.is_tail_successor()
            && cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
            && sdk_hex(&digest, 64)
            && path.as_deref() == Some(root.join(correction_file).as_os_str()),
        "S08_SDK_CORRECTION_EXACT_SELECTION",
    )?;
    let pin = PinnedFile {
        path: PathBuf::from(path.ok_or("S08_SDK_CORRECTION_PIN")?),
        sha256_hex: digest.clone(),
    };
    let raw = ck(pin.private_bytes(4 << 20), "S08_SDK_CORRECTION_PIN")?;
    let value = ck(
        cec_core::cj::parse_unique(&raw, 4 << 20),
        "S08_SDK_CORRECTION_JSON",
    )?;
    let record: TailSdkCorrection = ck(serde_json::from_value(value), "S08_SDK_CORRECTION_FIELDS")?;
    tail_sdk_correction_scope(&record, root, chosen, selected)?;
    tail_sdk_predecessor_shape(&record, root, second)?;
    let original = sdk_pinned_json(
        &record.original_selection,
        &root.join(&paths.selection),
        1 << 20,
    )?;
    let roles = sdk_pinned_json(&record.original_roles, &root.join(&paths.roles), 1 << 20)?;
    need(
        original == *selected && roles == *chosen,
        "S08_SDK_CORRECTION_ORIGINAL_BYTES",
    )?;
    let clock_raw = ck(
        record.original_clock.private_bytes(16384),
        "S08_SDK_CORRECTION_CLOCK",
    )?;
    let clock = ck(
        extension.verify_live_clock(&clock_raw, hash(TAIL_SDK_SELECTION_SHA)?),
        "S08_SDK_CORRECTION_CURRENT_CLOCK",
    )?;
    need(
        clock
            .effect_lease()
            .is_some_and(|lease| lease.run_ordinal == 10),
        "S08_SDK_CORRECTION_CURRENT_SLOT",
    )?;
    let clock: Value = ck(
        cec_core::cj::parse_unique(&clock_raw, 16384),
        "S08_SDK_CORRECTION_CLOCK_JSON",
    )?;
    let wait = sdk_pinned_json(
        &record.failure_wait,
        &root.join("captures/s08-transfer-native-onward-tail-r13/wait.json"),
        16384,
    )?;
    need(
        wait == json!({"actual_exit":101,"completed_without_native_ready":true,"timed_out":false}),
        "S08_SDK_CORRECTION_FAILURE_WAIT",
    )?;
    need(
        record.failure_stderr.path
            == root.join("captures/s08-transfer-native-onward-tail-r13/stderr"),
        "S08_SDK_CORRECTION_FAILURE_PATH",
    )?;
    let stderr = ck(
        record.failure_stderr.private_bytes(4 << 20),
        "S08_SDK_CORRECTION_FAILURE_STDERR",
    )?;
    need(
        stderr
            .windows(b"NAM_OWNER_ACTOR stage=START class=PNDR_OWNER_NATIVE_GENESIS".len())
            .any(|window| window == b"NAM_OWNER_ACTOR stage=START class=PNDR_OWNER_NATIVE_GENESIS"),
        "S08_SDK_CORRECTION_DIAGNOSIS",
    )?;
    let cleanup = sdk_pinned_json(
        &record.cleanup,
        &root.join("cleanup-1794471103250359931.json"),
        1 << 20,
    )?;
    let stopped = sdk_pinned_json(&record.stopped, &root.join(stopped_file), 4 << 20)?;
    need(
        cleanup["native_stop_complete"] == true
            && cleanup["cleanup_overrun_seconds"] == 0
            && cleanup["original_parent_deadline_ns"] == clock["deadline_monotonic_ns"]
            && stopped["schema"] == "cec-swaps-s08-operational-extension-stopped-state-v1"
            && stopped["status"] == "PASS"
            && stopped["scope"] == "STOPPED_INVENTORY_ONLY"
            && stopped["retained_files_unchanged"] == true
            && stopped["owner_endpoints_absent"] == true
            && (second || stopped["cleanup_sha256"] == record.cleanup.sha256_hex),
        "S08_SDK_CORRECTION_STOPPED",
    )?;
    let parent = sdk_pinned_json(
        &record.phase_parent,
        &root.join("captures/s08-transfer-native-onward-tail-r13/native-ready-parent.json"),
        16384,
    )?;
    let boot = ck(
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
        "S08_SDK_CORRECTION_BOOT",
    )?;
    need(
        parent["schema"] == "cec-nam-native-ready-parent-v1"
            && parent["label"] == "s08-transfer-native-onward-tail-r13"
            && parent["capture"] == parent["label"]
            && parent["captures_directory"].as_str() == root.join("captures").to_str()
            && parent["boot_id"] == clock["boot_id"]
            && parent["boot_id"].as_str() == Some(boot.trim())
            && parent["deadline_monotonic_ns"] == TAIL_SDK_PHASE_DEADLINE
            && TAIL_SDK_PHASE_DEADLINE
                <= clock["action_deadline_monotonic_ns"]
                    .as_u64()
                    .ok_or("S08_SDK_CORRECTION_CLOCK")?,
        "S08_SDK_CORRECTION_PHASE_PARENT",
    )?;
    let phase = std::env::var("CEC_SWAPS_S08_PHASE").map_err(|_| "S08_SDK_CORRECTION_PHASE")?;
    need(
        matches!(
            phase.as_str(),
            "validate-profile" | "snapshot" | "transfer" | "command"
        ),
        "S08_SDK_CORRECTION_TAIL_ONLY",
    )?;
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } == 0
            && now.tv_sec >= 0
            && now.tv_nsec >= 0,
        "S08_SDK_CORRECTION_MONOTONIC",
    )?;
    let now = u64::try_from(now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128)
        .map_err(|_| "S08_SDK_CORRECTION_MONOTONIC")?;
    let prior_consumed = if second {
        let previous = record
            .predecessor_correction
            .as_ref()
            .ok_or("S08_SDK_CORRECTION_PREDECESSOR")?;
        need(
            previous.sha256_hex
                == "95c8cc0ce3df616c74738ce6490a348192ba03368b980a413ba90e2e8e693d24",
            "S08_SDK_CORRECTION_PREDECESSOR",
        )?;
        let previous = sdk_pinned_json(
            previous,
            &root.join("s08-tail-sdk-correction-r13.json"),
            4 << 20,
        )?;
        need(
            previous["schema"] == "cec-swaps-s08-tail-sdk-correction-v1"
                && previous["root"].as_str() == root.to_str()
                && previous["run_ordinal"] == 10
                && previous["original_selection"]["sha256_hex"] == TAIL_SDK_SELECTION_SHA
                && previous["original_clock"]["sha256_hex"] == TAIL_SDK_CLOCK_SHA
                && previous.get("predecessor_correction").is_none()
                && previous["sdk"]
                    != ck(
                        serde_json::to_value(&record.sdk),
                        "S08_SDK_CORRECTION_PREDECESSOR",
                    )?,
            "S08_SDK_CORRECTION_PREDECESSOR",
        )?;
        let previous_used = sdk_pinned_json(
            record
                .predecessor_used
                .as_ref()
                .ok_or("S08_SDK_CORRECTION_PREDECESSOR")?,
            &root.join("s08-tail-sdk-correction-r13.used"),
            16384,
        )?;
        let consumed = check_tail_sdk_used(
            &previous_used,
            root,
            "95c8cc0ce3df616c74738ce6490a348192ba03368b980a413ba90e2e8e693d24",
            &clock,
            now,
        )?;
        let wait = sdk_pinned_json(
            record
                .retry_failure_wait
                .as_ref()
                .ok_or("S08_SDK_CORRECTION_RETRY_FAILURE")?,
            &root.join("captures/s08-transfer-native-onward-tail-r13-sdk-corrected/wait.json"),
            16384,
        )?;
        need(
            wait == json!({"actual_exit":101,"completed_without_native_ready":true,"timed_out":false}),
            "S08_SDK_CORRECTION_RETRY_FAILURE",
        )?;
        let stderr = record
            .retry_failure_stderr
            .as_ref()
            .ok_or("S08_SDK_CORRECTION_RETRY_FAILURE")?;
        need(
            stderr.path
                == root.join("captures/s08-transfer-native-onward-tail-r13-sdk-corrected/stderr"),
            "S08_SDK_CORRECTION_RETRY_FAILURE",
        )?;
        let stderr = ck(
            stderr.private_bytes(4 << 20),
            "S08_SDK_CORRECTION_RETRY_FAILURE",
        )?;
        need(
            stderr
                .windows(b"S08_SDK_CORRECTION_EVIDENCE_JSON".len())
                .any(|bytes| bytes == b"S08_SDK_CORRECTION_EVIDENCE_JSON"),
            "S08_SDK_CORRECTION_RETRY_DIAGNOSIS",
        )?;
        let cleanup_pin = record
            .retry_cleanup
            .as_ref()
            .ok_or("S08_SDK_CORRECTION_RETRY_CLEANUP")?;
        let cleanup = sdk_pinned_json(
            cleanup_pin,
            &root.join("cleanup-1794472778482148724.json"),
            1 << 20,
        )?;
        need(
            cleanup["native_stop_complete"] == true
                && cleanup["cleanup_overrun_seconds"] == 0
                && cleanup["original_parent_deadline_ns"] == clock["deadline_monotonic_ns"]
                && stopped["cleanup_sha256"] == cleanup_pin.sha256_hex,
            "S08_SDK_CORRECTION_RETRY_CLEANUP",
        )?;
        Some(consumed)
    } else {
        None
    };
    if phase == "transfer" {
        let deadline = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
            .map_err(|_| "S08_SDK_CORRECTION_PHASE_PARENT")?
            .parse::<u64>()
            .map_err(|_| "S08_SDK_CORRECTION_PHASE_PARENT")?;
        need(
            now < deadline && deadline <= TAIL_SDK_PHASE_DEADLINE,
            "S08_SDK_CORRECTION_PHASE_PARENT",
        )?;
    }
    if phase != "validate-profile" {
        let used = ck(
            crate::secret_store::read_private(&root.join(used_file), 16384),
            "S08_SDK_CORRECTION_USED",
        )?;
        let used = ck(
            cec_core::cj::parse_unique(&used, 16384),
            "S08_SDK_CORRECTION_USED",
        )?;
        let consumed = check_tail_sdk_used(&used, root, &digest, &clock, now)?;
        need(
            prior_consumed.is_none_or(|prior| prior < consumed),
            "S08_SDK_CORRECTION_CHILD_ORDER",
        )?;
    }
    // worker() verifies the immutable executable bytes; the existing following
    // current_exe inode/device check still owns this process's self identity.
    ck(record.sdk.worker(), "S08_SDK_CORRECTION_EXECUTABLE")?;
    use std::os::unix::fs::MetadataExt;
    let executable = ck(
        std::fs::symlink_metadata(&record.sdk.path),
        "S08_SDK_CORRECTION_EXECUTABLE",
    )?;
    need(
        executable.is_file()
            && !executable.file_type().is_symlink()
            && executable.mode() & 0o222 == 0,
        "S08_SDK_CORRECTION_EXECUTABLE",
    )?;
    chosen["wallet_test"] = ck(
        serde_json::to_value(&record.sdk),
        "S08_SDK_CORRECTION_EXECUTABLE",
    )?;
    Ok(())
}

#[test]
fn swaps_s08_sdk_stopped_diagnostic_preserves_u64_and_rejects_duplicates() {
    let raw = br#"{"immutable_file_images":{"native/processes.json":{"mtime_ns":1794472778482148724,"ctime_ns":1794472778482148725,"size":18446744073709551615}},"unknown_count":-1}"#;
    let parsed = sdk_stopped_metadata(raw, 4096).unwrap();
    assert_eq!(
        parsed["immutable_file_images"]["native/processes.json"]["mtime_ns"].as_u64(),
        Some(1794472778482148724)
    );
    assert_eq!(
        parsed["immutable_file_images"]["native/processes.json"]["ctime_ns"].as_u64(),
        Some(1794472778482148725)
    );
    assert_eq!(
        parsed["immutable_file_images"]["native/processes.json"]["size"].as_u64(),
        Some(u64::MAX)
    );
    assert!(cec_core::cj::parse_unique(raw, 4096).is_err());
    for bad in [
        br#"{"a":{"mtime_ns":1,"mtime_ns":2}}"#.as_slice(),
        br#"{"mtime_ns":1,"\u006dtime_ns":2}"#,
        br#"{"n":1.0}"#,
        br#"{"n":18446744073709551616}"#,
        br#"{"n":-9223372036854775809}"#,
        br#"{"n":1e3}"#,
        br#"{"$serde_json::private::Number":"1"}"#,
        br#"{} null"#,
    ] {
        assert!(
            sdk_stopped_metadata(bad, 4096).is_err(),
            "accepted invalid diagnostic: {}",
            String::from_utf8_lossy(bad)
        );
    }
    assert!(sdk_stopped_metadata(raw, 8).is_err());
}

#[test]
fn swaps_s08_sdk_correction_scope_binds_original_selection_and_compiled_source() {
    let root = Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT);
    let own = "crates/cec-wallet/src/nam_payments_native.rs";
    let old = "11".repeat(32);
    let current = hex::encode(Sha256::digest(include_bytes!("nam_payments_native.rs")));
    let roles_pin = json!({"path":root.join("s08-operational-extension-roles-r13.json"),"sha256_hex":"22".repeat(32)});
    let selected = json!({"roles":roles_pin,"source_head":TAIL_SDK_BASE_HEAD});
    let chosen = json!({"wallet_test":{"path":"/immutable/original-sdk","sha256_hex":"33".repeat(32)},
        "_build_metadata":{"sdk_compiled_source":{"source_files":{own:old}}}});
    let pin = |file: &str| json!({"path":root.join(file),"sha256_hex":"44".repeat(32)});
    let mut value = json!({"schema":"cec-swaps-s08-tail-sdk-correction-v1","root":root,"run_ordinal":10,
        "original_selection":{"path":root.join("s08-operational-extension-selection-r13.json"),"sha256_hex":TAIL_SDK_SELECTION_SHA},
        "original_clock":{"path":root.join("s08-operational-extension-started-r13.json"),"sha256_hex":TAIL_SDK_CLOCK_SHA},
        "original_roles":roles_pin,"sdk":{"path":"/immutable/corrected-sdk","sha256_hex":"55".repeat(32)},
        "source_head":TAIL_SDK_BASE_HEAD,"source_files":{own:{"previous_sha256":old,"current_sha256":current},
            "scripts/swaps-s08.py":{"previous_sha256":"66".repeat(32),"current_sha256":"77".repeat(32)}},
        "sdk_build_id":"88".repeat(32),"sdk_compiled_source":{"source_head":TAIL_SDK_BASE_HEAD,
            "contents_equal_committed_head":false,"tracked_diff_sha256":"99".repeat(32),"source_files":{own:current}},
        "stopped":pin("stopped"),"failure_wait":pin("wait"),"failure_stderr":pin("stderr"),
        "cleanup":pin("cleanup"),"phase_parent":pin("parent"),"query_required":true,
        "new_clock":false,"new_financial_command":false,"new_claim_proof":false});
    let parse = |value: Value| serde_json::from_value::<TailSdkCorrection>(value).unwrap();
    assert!(tail_sdk_correction_scope(&parse(value.clone()), root, &chosen, &selected).is_ok());
    for field in ["new_clock", "new_financial_command", "new_claim_proof"] {
        let mut crossed = value.clone();
        crossed[field] = true.into();
        assert!(tail_sdk_correction_scope(&parse(crossed), root, &chosen, &selected).is_err());
    }
    for pointer in [
        "/original_clock/sha256_hex",
        "/original_selection/sha256_hex",
        "/source_files/crates~1cec-wallet~1src~1nam_payments_native.rs/current_sha256",
    ] {
        let mut crossed = value.clone();
        *crossed.pointer_mut(pointer).unwrap() = json!("aa".repeat(32));
        assert!(tail_sdk_correction_scope(&parse(crossed), root, &chosen, &selected).is_err());
    }
    let mut crossed = value.clone();
    crossed["sdk"] = chosen["wallet_test"].clone();
    assert!(tail_sdk_correction_scope(&parse(crossed), root, &chosen, &selected).is_err());
    let mut child = value.clone();
    for (field, path) in [
        ("predecessor_correction", "s08-tail-sdk-correction-r13.json"),
        ("predecessor_used", "s08-tail-sdk-correction-r13.used"),
        (
            "retry_failure_wait",
            "captures/s08-transfer-native-onward-tail-r13-sdk-corrected/wait.json",
        ),
        (
            "retry_failure_stderr",
            "captures/s08-transfer-native-onward-tail-r13-sdk-corrected/stderr",
        ),
        ("retry_cleanup", "cleanup-1794472778482148724.json"),
    ] {
        child[field] = pin(path);
    }
    child["predecessor_correction"]["sha256_hex"] =
        json!("95c8cc0ce3df616c74738ce6490a348192ba03368b980a413ba90e2e8e693d24");
    child["predecessor_used"]["sha256_hex"] =
        json!("fee870e426bdee8761eed96dc28991f2c3506e1fa3ddb60dff251f7d9d24d3b5");
    assert!(tail_sdk_predecessor_shape(&parse(child.clone()), root, true).is_ok());
    assert!(tail_sdk_predecessor_shape(&parse(child.clone()), root, false).is_err());
    child["predecessor_used"] = Value::Null;
    assert!(tail_sdk_predecessor_shape(&parse(child), root, true).is_err());
    value["unexpected_role_override"] = json!({"wallet":"changed"});
    assert!(serde_json::from_value::<TailSdkCorrection>(value).is_err());
}

fn select_swaps_s08_operational_workers(root: &Path, roles: &mut Value) -> Check<bool> {
    let Some((extension, selected)) = swaps_s08_operational_selection(root)? else {
        return Ok(false);
    };
    let file: PinnedFile = ck(
        serde_json::from_value(selected["roles"].clone()),
        "S08_EXTENSION_ROLES_PIN",
    )?;
    let bytes = ck(file.private_bytes(1 << 20), "S08_EXTENSION_ROLES_BYTES")?;
    let mut chosen = ck(
        cec_core::cj::parse_unique(&bytes, 1 << 20),
        "S08_EXTENSION_ROLES_JSON",
    )?;
    check_swaps_s08_operational_retained_roles(roles, &chosen, &selected)?;
    let metadata = chosen
        .get("_build_metadata")
        .and_then(Value::as_object)
        .ok_or("S08_EXTENSION_BUILD_METADATA")?;
    if matches!(
        ck(
            cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected(),
            "S08_TAIL_OBSERVER_SLOT",
        )?
        .ordinal,
        10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
    ) {
        need(extension.is_tail_successor(), "S08_TAIL_OBSERVER_PERMIT")?;
        let build: PinnedFile = ck(
            serde_json::from_value(
                metadata
                    .get("native_observer_build")
                    .cloned()
                    .ok_or("S08_TAIL_OBSERVER_BUILD")?,
            ),
            "S08_TAIL_OBSERVER_BUILD",
        )?;
        need(
            build.path == root.join("s08-native-observer-tail-build.json")
                && ck(build.private_bytes(262144), "S08_TAIL_OBSERVER_BUILD")?.as_slice()
                    == cec_ledger::native_verifier::swaps_s08_tail_build_lock(),
            "S08_TAIL_OBSERVER_BUILD",
        )?;
    }
    for name in ["runtime_build", "worker_build", "supplemental_build"] {
        hash(
            metadata
                .get(name)
                .and_then(Value::as_str)
                .ok_or("S08_EXTENSION_BUILD_ID")?,
        )?;
    }
    need(
        chosen["provider"] == chosen["current_discovery"]
            && chosen["provider"] != roles["provider"]
            && chosen["current_discovery"] != roles["current_discovery"]
            && chosen["_build_metadata"]["compiled_contents_equal_committed_head"]
                == selected["source_head"]
            && [
                "wallet_test",
                "wallet",
                "supplemental_verifier",
                "provider",
                "current_discovery",
                "history",
                "node",
                "generator",
            ]
            .iter()
            .all(|name| {
                chosen["_build_metadata"]["selected_role_sha256"][*name]
                    == chosen[*name]["sha256_hex"]
            }),
        "S08_EXTENSION_QUALIFIED_WORKER_BUILD",
    )?;
    for name in [
        "wallet_test",
        "wallet",
        "supplemental_verifier",
        "provider",
        "history",
        "node",
        "generator",
    ] {
        let pin: PinnedFile = ck(
            serde_json::from_value(chosen[name].clone()),
            "S08_EXTENSION_ACTUAL_ROLE",
        )?;
        ck(pin.worker(), "S08_EXTENSION_ACTUAL_ROLE")?;
    }
    let reader: PinnedFile = ck(
        serde_json::from_value(chosen["_build_metadata"]["reader_adoption"].clone()),
        "S08_READER_ADOPTION_PIN",
    )?;
    need(
        reader.path
            == root.join(
                ck(
                    cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected(),
                    "S08_READER_ADOPTION_SLOT",
                )?
                .reader_adoption,
            ),
        "S08_READER_ADOPTION_PATH",
    )?;
    let adoption = ck(
        cec_core::pndr_swaps_s08_extension::VerifiedReaderAdoption::verify(
            &ck(reader.private_bytes(16384), "S08_READER_ADOPTION_BYTES")?,
            &extension,
        ),
        "S08_READER_ADOPTION",
    )?;
    need(
        adoption.enrolled_identity()
            == hash(
                chosen["verifier"]["sha256_hex"]
                    .as_str()
                    .ok_or("S08_READER_ENROLLED")?,
            )?
            && adoption.reader_identity()
                == hash(
                    chosen["supplemental_verifier"]["sha256_hex"]
                        .as_str()
                        .ok_or("S08_READER_ACTUAL")?,
                )?,
        "S08_READER_ACTUAL_ROLE",
    )?;
    ck(adoption.check_current(), "S08_READER_CURRENT_SELECTION")?;
    apply_tail_sdk_correction(root, &extension, &selected, &mut chosen)?;
    use std::os::unix::fs::MetadataExt;
    let actual = ck(
        std::fs::metadata(ck(std::env::current_exe(), "S08_EXTENSION_SELF")?),
        "S08_EXTENSION_SELF",
    )?;
    let expected: PinnedFile = ck(
        serde_json::from_value(chosen["wallet_test"].clone()),
        "S08_EXTENSION_SDK",
    )?;
    let expected = ck(std::fs::metadata(&expected.path), "S08_EXTENSION_SDK")?;
    need(
        actual.dev() == expected.dev() && actual.ino() == expected.ino(),
        "S08_EXTENSION_ACTUAL_SDK",
    )?;
    *roles = chosen;
    Ok(true)
}

fn selected_initial_workers(root: &Path, native: &Path, input: &Value) -> Check<Value> {
    let mut roles = input["roles"].clone();
    let path = root.join("pre-enrollment-worker-selection.json");
    if root == Path::new(RECOVERY_ROOT) && path.exists() {
        return recovery::selected_preprotection_workers(root, native, input, &path);
    }
    if !path.exists() {
        return Ok(roles);
    }
    need(
        root == Path::new(SUPPLY_ROOT),
        "INITIAL_WORKER_SELECTION_EXACT_SUPPLY_SCOPE",
    )?;
    let selection: InitialWorkerSelection = ck(
        serde_json::from_slice(&read(&path, 65536)?),
        "INITIAL_WORKER_SELECTION",
    )?;
    need(
        selection.schema == "cec-nam-pre-enrollment-workers-v1"
            && hash(&selection.worker_build_id).is_ok()
            && selection
                .roles
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                == ["archive", "provider"]
            && selection.original_runtime_sha256
                == hex::encode(Sha256::digest(read(&root.join("runtime.json"), 65536)?))
            && selection.native_manifest_sha256
                == hex::encode(Sha256::digest(read(
                    &native.join("manifest.json"),
                    4 * 1024 * 1024,
                )?)),
        "INITIAL_WORKER_SELECTION_ORIGINAL_CONTEXT",
    )?;
    for (name, original, digest) in [
        (
            "archive",
            selection.original_archive,
            selection.original_archive_sha256,
        ),
        (
            "provider",
            selection.original_provider,
            selection.original_provider_sha256,
        ),
    ] {
        let original_pin: PinnedFile = ck(
            serde_json::from_value(input["roles"][name].clone()),
            "INITIAL_WORKER_ORIGINAL_ROLE",
        )?;
        need(
            original.path == original_pin.path
                && original.sha256_hex == original_pin.sha256_hex
                && digest == original_pin.sha256_hex,
            "INITIAL_WORKER_ORIGINAL_PIN",
        )?;
        let corrected = selection
            .roles
            .get(name)
            .ok_or("EXACT_INITIAL_WORKER_PAIR")?;
        hash(&corrected.sha256_hex)?;
        let expected =
            Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256")
                .join(&corrected.sha256_hex);
        need(
            corrected.path == expected
                && ck(
                    std::fs::canonicalize(&expected),
                    "INITIAL_WORKER_CANONICAL_OBJECT",
                )? == expected
                && ck(
                    std::fs::symlink_metadata(&expected),
                    "INITIAL_WORKER_OBJECT",
                )?
                .is_file()
                && pin(&expected)?.sha256_hex == corrected.sha256_hex,
            "INITIAL_WORKER_ACTUAL_IMMUTABLE_PIN",
        )?;
        roles[name] = ck(
            serde_json::to_value(corrected),
            "INITIAL_WORKER_EFFECTIVE_ROLE",
        )?;
    }
    Ok(roles)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentDiscoverySelection {
    schema: String,
    discovery_build_id: String,
    original_runtime_sha256: String,
    native_manifest_sha256: String,
    pre_enrollment_selection_sha256: String,
    provider_plan_sha256: String,
    original_provider_sha256: String,
    current_discovery: PinnedFile,
}
fn select_current_discovery_input(
    root: &Path,
    native: &Path,
    input: &mut Value,
    roles: &Value,
) -> Check {
    let explicit = std::env::var_os("CEC_NAM_CURRENT_DISCOVERY_SELECTION");
    let path = explicit
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("current-discovery-selection.json"));
    need(
        path.parent() == Some(root),
        "CURRENT_DISCOVERY_SELECTION_PATH",
    )?;
    if !path.exists() {
        need(
            explicit.is_none(),
            "EXPLICIT_CURRENT_DISCOVERY_SELECTION_REQUIRED",
        )?;
        return Ok(());
    }
    need(
        root == Path::new(SUPPLY_ROOT) && input["current_discovery"].is_null(),
        "CURRENT_DISCOVERY_EXACT_ORIGINAL_SCOPE",
    )?;
    let selected: CurrentDiscoverySelection = ck(
        serde_json::from_slice(&read(&path, 65536)?),
        "CURRENT_DISCOVERY_SELECTION",
    )?;
    if explicit.is_some() {
        need(
            path == root.join(format!(
                "current-discovery-selection-{}.json",
                selected.discovery_build_id
            )),
            "EXACT_CURRENT_DISCOVERY_BUILD_SELECTION_PATH",
        )?;
    }
    need(
        selected.schema == "cec-nam-current-discovery-selection-v1"
            && hash(&selected.discovery_build_id).is_ok()
            && selected.original_runtime_sha256
                == hex::encode(Sha256::digest(read(&root.join("runtime.json"), 65536)?))
            && selected.native_manifest_sha256
                == hex::encode(Sha256::digest(read(
                    &native.join("manifest.json"),
                    4 * 1024 * 1024,
                )?))
            && selected.pre_enrollment_selection_sha256
                == hex::encode(Sha256::digest(read(
                    &root.join("pre-enrollment-worker-selection.json"),
                    65536,
                )?))
            && selected.provider_plan_sha256
                == hex::encode(Sha256::digest(read(&root.join("provider-plan"), 65536)?))
            && roles["provider"]["sha256_hex"].as_str()
                == Some(selected.original_provider_sha256.as_str()),
        "CURRENT_DISCOVERY_ORIGINAL_CONTEXT",
    )?;
    hash(&selected.current_discovery.sha256_hex)?;
    let expected =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256")
            .join(&selected.current_discovery.sha256_hex);
    need(
        selected.current_discovery.path == expected
            && ck(
                std::fs::canonicalize(&expected),
                "CURRENT_DISCOVERY_CANONICAL_OBJECT",
            )? == expected
            && ck(
                std::fs::symlink_metadata(&expected),
                "CURRENT_DISCOVERY_OBJECT",
            )?
            .is_file()
            && pin(&expected)?.sha256_hex == selected.current_discovery.sha256_hex,
        "CURRENT_DISCOVERY_ACTUAL_IMMUTABLE_PIN",
    )?;
    // This is the existing read-only discovery selection. Original provider
    // pins, setup settings and all enrolled endpoint/grant bytes stay retained.
    input["current_discovery"] = ck(
        serde_json::to_value(selected.current_discovery),
        "CURRENT_DISCOVERY_INPUT",
    )?;
    Ok(())
}

pub(super) struct Owner {
    pub(super) wallet: WalletV2,
    pub(super) view: VerifiedIncremental,
    pub(super) root: PathBuf,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SupplementalArchiveVerifierSelection {
    schema: String,
    archive_verifier_build_id: String,
    original_runtime_sha256: String,
    native_manifest_sha256: String,
    original_verifier_sha256: String,
    supplemental_verifier: PinnedFile,
}
fn select_archive_verifier(root: &Path, native: &Path, input: &Value, roles: &mut Value) -> Check {
    let Some(selected) = std::env::var_os("CEC_NAM_SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION") else {
        need(
            root != Path::new(FRESH_SUPPLY_ROOT)
                || !root
                    .join("owner-authorized-recovery-attempt.json")
                    .try_exists()
                    .map_err(|_| "OWNER_RECOVERY_ATTEMPT_METADATA")?,
            "OWNER_RECOVERY_REQUIRES_CURRENT_SUPPLEMENTAL_AUDIT",
        )?;
        return Ok(());
    };
    need(
        root == Path::new(FRESH_SUPPLY_ROOT),
        "CURRENT_ARCHIVE_VERIFIER_EXACT_SCOPE",
    )?;
    let path = PathBuf::from(selected);
    need(
        path.parent() == Some(root),
        "CURRENT_ARCHIVE_VERIFIER_SELECTION_PATH",
    )?;
    let row: SupplementalArchiveVerifierSelection = ck(
        serde_json::from_slice(&read(&path, 65536)?),
        "CURRENT_ARCHIVE_VERIFIER_SELECTION",
    )?;
    hash(&row.archive_verifier_build_id)?;
    need(
        path == root.join(format!(
            "supplemental-archive-verifier-selection-{}.json",
            row.archive_verifier_build_id
        )) && row.schema == "cec-nam-supplemental-archive-verifier-selection-v1"
            && row.original_runtime_sha256
                == hex::encode(Sha256::digest(read(&root.join("runtime.json"), 65536)?))
            && row.native_manifest_sha256
                == hex::encode(Sha256::digest(ck(
                    std::fs::read(native.join("manifest.json")),
                    "CURRENT_ARCHIVE_VERIFIER_MANIFEST",
                )?))
            && input["roles"]["verifier"]["sha256_hex"] == row.original_verifier_sha256,
        "CURRENT_ARCHIVE_VERIFIER_ORIGINAL_CONTEXT",
    )?;
    hash(&row.supplemental_verifier.sha256_hex)?;
    let object =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256")
            .join(&row.supplemental_verifier.sha256_hex);
    need(
        row.supplemental_verifier.path == object
            && ck(
                std::fs::canonicalize(&object),
                "CURRENT_ARCHIVE_VERIFIER_CANONICAL",
            )? == object
            && ck(
                std::fs::symlink_metadata(&object),
                "CURRENT_ARCHIVE_VERIFIER_OBJECT",
            )?
            .is_file()
            && pin(&object)?.sha256_hex == row.supplemental_verifier.sha256_hex
            && row.supplemental_verifier.sha256_hex != row.original_verifier_sha256,
        "CURRENT_ARCHIVE_VERIFIER_ACTUAL_IMMUTABLE_PIN",
    )?;
    roles["supplemental_verifier"] = ck(
        serde_json::to_value(&row.supplemental_verifier),
        "CURRENT_ARCHIVE_VERIFIER_ROLE",
    )?;
    Ok(())
}
#[test]
#[ignore = "exact S08 metadata plus one guarded read-only wallet audit; no actor, services, network or financial effects"]
fn swaps_s08_sdk_restored_config_and_guarded_onward_preflight() {
    let result = (|| -> Check {
        let root = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S08_ROOT").ok_or("S08_METADATA_PREFLIGHT_ROOT")?,
        );
        need(
            cec_core::pndr_swaps_s08_binding::is_fixture_root(&root)
                && std::env::var_os("CEC_SWAPS_S08_TAIL_SDK_CORRECTION").is_none()
                && std::env::var_os("CEC_SWAPS_S08_TAIL_SDK_CORRECTION_SHA256").is_none(),
            "S08_METADATA_PREFLIGHT_NO_LIVE_SDK_CORRECTION",
        )?;
        let target = std::env::var("CEC_SWAPS_S08_HEIGHT")
            .map_err(|_| "S08_METADATA_PREFLIGHT_TARGET")?
            .parse::<u64>()
            .map_err(|_| "S08_METADATA_PREFLIGHT_TARGET")?;
        need(target > 0 && target < 6144, "S08_METADATA_PREFLIGHT_TARGET")?;
        let _root = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let _phase = TestEnvironment::set(
            "CEC_SWAPS_S08_PHASE",
            Path::new("restored-config-metadata-preflight"),
        );
        // These select immutable DATA only. No clock is created, renewed or
        // checked as live by this diagnostic entry, and Run::load is not used.
        let _permit = TestEnvironment::set(
            "CEC_SWAPS_S08_OPERATIONAL_EXTENSION",
            &root.join("s08-operational-extension-tail-permit.json"),
        );
        let _selection = TestEnvironment::set(
            "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION",
            &root.join("s08-operational-extension-selection-r13.json"),
        );
        let _clock = TestEnvironment::set(
            "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK",
            &root.join("s08-operational-extension-started-r13.json"),
        );
        let deadline = Instant::now() + Duration::from_secs(120);
        let input: Value = ck(
            serde_json::from_slice(&read(&root.join("runtime.json"), 65536)?),
            "S08_METADATA_PREFLIGHT_RUNTIME",
        )?;
        let native = root.join("native");
        need(
            input["schema"] == "cec-swaps-s08-runtime-v1"
                && input["native_directory"].as_str() == native.to_str(),
            "S08_METADATA_PREFLIGHT_RUNTIME",
        )?;
        let manifest: Value = ck(
            serde_json::from_slice(&read(&native.join("manifest.json"), 4 << 20)?),
            "S08_METADATA_PREFLIGHT_MANIFEST",
        )?;
        let (extension, selected) =
            swaps_s08_operational_selection(&root)?.ok_or("S08_METADATA_PREFLIGHT_SELECTION")?;
        need(
            extension.is_tail_successor()
                && hex::encode(Sha256::digest(read(
                    &root.join("s08-operational-extension-selection-r13.json"),
                    1 << 20,
                )?)) == TAIL_SDK_SELECTION_SHA,
            "S08_METADATA_PREFLIGHT_SELECTION",
        )?;
        let roles_pin: PinnedFile = ck(
            serde_json::from_value(selected["roles"].clone()),
            "S08_METADATA_PREFLIGHT_ROLES",
        )?;
        let roles = sdk_pinned_json(
            &roles_pin,
            &root.join("s08-operational-extension-roles-r13.json"),
            1 << 20,
        )?;
        let mut original_roles = selected_initial_workers(&root, &native, &input)?;
        select_archive_verifier(&root, &native, &input, &mut original_roles)?;
        check_swaps_s08_operational_retained_roles(&original_roles, &roles, &selected)?;
        let adoption: PinnedFile = ck(
            serde_json::from_value(roles["_build_metadata"]["reader_adoption"].clone()),
            "S08_METADATA_PREFLIGHT_READER",
        )?;
        let adoption = ck(
            cec_core::pndr_swaps_s08_extension::VerifiedReaderAdoption::verify(
                &ck(
                    adoption.private_bytes(16384),
                    "S08_METADATA_PREFLIGHT_READER",
                )?,
                &extension,
            ),
            "S08_METADATA_PREFLIGHT_READER",
        )?;
        ck(adoption.check_current(), "S08_METADATA_PREFLIGHT_READER")?;
        let paths = ck(
            cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::for_ordinal(10),
            "S08_METADATA_PREFLIGHT_SLOT",
        )?;
        let helper = sdk_worker_role(
            &root,
            &native,
            &manifest,
            &input["roles"],
            &roles,
            "helper",
            Some(&paths),
        )?;
        let profile = ck(
            cec_abci::cli::NamProfileFiles::load(&native.join("profile")).inspect_err(|error| {
                // Public profile metadata only; never print material or a
                // private runtime error when diagnosing executable provenance.
                let message = error.to_string();
                let class = match message.as_str() {
                    "NAM compiled proof material differs from launch pin" => "PROOF_IDENTITY",
                    "NAM retained public material differs from compiled derivation" => {
                        "PUBLIC_MATERIAL"
                    }
                    "NAM dependency lock differs from compiled derivation" => "LOCK_IDENTITY",
                    "invalid NAM public material" => "PUBLIC_BOUND",
                    "invalid NAM initialization pins" => "PIN_BOUND",
                    "unsupported NAM initialization pins" => "PIN_SCHEMA",
                    "invalid NAM initialization identity" | "NAM identity length" => "PIN_IDENTITY",
                    _ => "PUBLIC_PROFILE_OTHER",
                };
                eprintln!("NAM_PUBLIC_PROFILE_REFUSAL class={class}");
            }),
            "S08_METADATA_PREFLIGHT_PROFILE",
        )?;
        let engine = native.join("engine-genesis.json");
        let genesis = ck(
            ApplicationGenesis::load_swaps_s08_local_with_cancel(
                &helper.path,
                &engine,
                hash(
                    manifest["engine_genesis_sha256"]
                        .as_str()
                        .ok_or("S08_METADATA_PREFLIGHT_ENGINE")?,
                )?,
                hash(
                    manifest["config_hash_hex"]
                        .as_str()
                        .ok_or("S08_METADATA_PREFLIGHT_CONFIG")?,
                )?,
                profile.artifacts(),
                profile.trust(),
                &read(&native.join("pndr-local-authorization.json"), 262144)?,
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                deadline,
            ),
            "S08_METADATA_PREFLIGHT_GENESIS",
        )?;
        let genesis = ck(
            genesis.with_operational_extension(extension),
            "S08_METADATA_PREFLIGHT_EXTENSION",
        )?;
        let run = Run {
            root,
            genesis: Arc::new(genesis),
            roles,
            input,
            manifest,
            native,
            engine,
        };
        let config = run.preflight_restored_runtime_artifacts(deadline)?;
        run.guarded_original_onward_diagnostic(&config)?;
        eprintln!(
            "S08_METADATA_AND_GUARDED_PREFLIGHT_PASS target={target} guarded_read_only_wallet=true actor_started=false services_started=false network=false financial_authority=false"
        );
        Ok(())
    })();
    assert!(result.is_ok(), "{}", result.err().unwrap_or_default());
}

pub(super) struct Run {
    pub(super) root: PathBuf,
    pub(super) genesis: Arc<ApplicationGenesis>,
    pub(super) roles: Value,
    input: Value,
    manifest: Value,
    native: PathBuf,
    engine: PathBuf,
}
// A saved original kit is not a device-loss event in the same-pair journeys.
fn select_restored_bob(
    recovery: bool,
    requires_loss_marker: bool,
    offline: bool,
    saved_kit: bool,
) -> bool {
    recovery
        && if requires_loss_marker {
            offline
        } else {
            saved_kit
        }
}
#[test]
fn s08_bob_stays_original_after_kit_save_until_actual_loss() {
    assert!(!select_restored_bob(true, true, false, true));
    assert!(select_restored_bob(true, true, true, true));
    assert!(select_restored_bob(true, false, false, true));
    assert!(!select_restored_bob(false, true, true, true));
}

impl Run {
    fn original_transfer_recovery_selected(&self) -> bool {
        self.swaps_s08_journey()
            && cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected()
                .is_ok_and(|paths| matches!(paths.ordinal, 11 | 12 | 13 | 14))
    }
    fn original_transfer_recovery_request(
        &self,
        retained: &crate::runtime_client::RetainedCommand,
    ) -> Check<crate::wallet_store::pndr_workflow_store::ContactTransferRecoveryRequest> {
        use cec_core::pndr_swaps_s08_extension::{CONTACT_MASTER_FILE, CONTACT_MASTER_SHA256};
        need(
            self.original_transfer_recovery_selected(),
            "S08_TRANSFER_EXPLICIT_SELECTED_SCOPE",
        )?;
        let owner_amendment = read(&self.root.join(CONTACT_MASTER_FILE), 131072)?;
        need(
            hex::encode(Sha256::digest(&owner_amendment)) == CONTACT_MASTER_SHA256,
            "S08_TRANSFER_OWNER_AMENDMENT",
        )?;
        let decision: Value = ck(
            serde_json::from_slice(&owner_amendment),
            "S08_TRANSFER_OWNER_AMENDMENT",
        )?;
        need(
            decision["original_owner_command"].as_str() == retained.command_id()
                && decision["original_confirmation_sha256"].as_str()
                    == Some(retained.request_sha256_hex()),
            "S08_TRANSFER_ORIGINAL_CONFIRMATION",
        )?;
        let evidence_pin: PinnedFile = ck(
            serde_json::from_value(
                self.roles["_build_metadata"]["original_transfer_recovery_evidence"].clone(),
            ),
            "S08_TRANSFER_EVIDENCE_PIN",
        )?;
        let evidence = sdk_pinned_json(
            &evidence_pin,
            &self
                .root
                .join("s08-original-transfer-recovery-evidence-r14.json"),
            65536,
        )?;
        need(
            evidence["schema"] == "cec-swaps-s08-original-transfer-recovery-evidence-v1"
                && evidence["owner_amendment_sha256"] == CONTACT_MASTER_SHA256
                && evidence["original_worker_outcome"] == "UNKNOWN",
            "S08_TRANSFER_ORIGINAL_UNKNOWN_EVIDENCE",
        )?;
        let preparation_pin: PinnedFile = ck(
            serde_json::from_value(
                self.roles["_build_metadata"]["original_transfer_preparation"].clone(),
            ),
            "S08_TRANSFER_ORIGINAL_PREPARATION_PIN",
        )?;
        let preparation = sdk_pinned_json(
            &preparation_pin,
            &self.root.join("s08-original-transfer-preparation-r14.json"),
            65536,
        )?;
        need(
            preparation["schema"] == "cec-swaps-s08-original-transfer-preparation-v1"
                && preparation["owner_amendment_sha256"] == CONTACT_MASTER_SHA256
                && preparation["original_owner_command"].as_str() == retained.command_id(),
            "S08_TRANSFER_ORIGINAL_PREPARATION_RECEIPT",
        )?;
        let paths = ck(
            cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected(),
            "S08_TRANSFER_SELECTED_PATHS",
        )?;
        let clock = read(&self.root.join(&paths.clock), 16384)?;
        // The execution selection is checked separately. Recovery retains the
        // original financial selection and the unchanged absolute clock.
        let selection_sha256 = ck(
            paths.clock_selection_digest(&read(&self.root.join(&paths.selection), 1 << 20)?),
            "S08_TRANSFER_CHECKED_CLOCK_SELECTION",
        )?;
        let failed_selection: Value = ck(
            serde_json::from_slice(&read(
                &self
                    .root
                    .join("s08-operational-extension-selection-r11.json"),
                1 << 20,
            )?),
            "S08_TRANSFER_ORIGINAL_FAILED_SELECTION",
        )?;
        let failed_roles_pin: PinnedFile = ck(
            serde_json::from_value(failed_selection["roles"].clone()),
            "S08_TRANSFER_ORIGINAL_FAILED_ROLES",
        )?;
        let failed_roles = sdk_pinned_json(
            &failed_roles_pin,
            &self.root.join("s08-operational-extension-roles-r11.json"),
            1 << 20,
        )?;
        let failed_actor: PinnedFile = ck(
            serde_json::from_value(failed_roles["wallet_test"].clone()),
            "S08_TRANSFER_ORIGINAL_FAILED_EXECUTABLE",
        )?;
        Ok(
            crate::wallet_store::pndr_workflow_store::ContactTransferRecoveryRequest {
                owner_amendment,
                native_manifest_sha256: Sha256::digest(read(
                    &self.native.join("manifest.json"),
                    4 << 20,
                )?)
                .into(),
                evidence_sha256: hash(&evidence_pin.sha256_hex)?,
                failed_actor_sha256: hash(&failed_actor.sha256_hex)?,
                recovery_actor_sha256: hash(&self.role("wallet_test")?.sha256_hex)?,
                clock,
                selection_sha256,
                expected_original_preparation_sha256: hash(
                    preparation["original_preparation_sha256"]
                        .as_str()
                        .ok_or("S08_TRANSFER_ORIGINAL_PREPARATION_RECEIPT")?,
                )?,
            },
        )
    }
    pub(super) fn s04_journey(&self) -> bool {
        cec_core::pndr_swaps_s04_binding::is_fixture_root(&self.root)
    }
    pub(super) fn s05_journey(&self) -> bool {
        cec_core::pndr_swaps_s05_binding::is_fixture_root(&self.root)
    }
    pub(super) fn swaps_s08_journey(&self) -> bool {
        cec_core::pndr_swaps_s08_binding::is_fixture_root(&self.root)
    }
    pub(super) fn swaps_s09_journey(&self) -> bool {
        cec_core::pndr_swaps_s09_binding::is_fixture_root(&self.root)
    }
    pub(super) fn swaps_s18_journey(&self) -> bool {
        cec_core::pndr_swaps_s18_binding::is_fixture_root(&self.root)
    }
    // These two exact fixtures share normal protected custody and managed IPC.
    pub(super) fn protected_swaps_journey(&self) -> bool {
        self.swaps_s09_journey() || self.swaps_s18_journey()
    }
    pub(super) fn swap_result_directory(&self, n: usize) -> PathBuf {
        self.root.join(if n == 1 && self.s18_restored_selected() {
            "recovery-results"
        } else {
            "results"
        })
    }
    pub(super) fn protected_owner_count(&self) -> usize {
        if self.swaps_s18_journey() { 4 } else { 3 }
    }
    pub(super) fn swaps_s07_journey(&self) -> bool {
        cec_core::pndr_swaps_s07_binding::is_fixture_root(&self.root)
    }
    pub(super) fn swaps_s06_journey(&self) -> bool {
        cec_core::pndr_swaps_s06_binding::is_fixture_root(&self.root)
    }
    fn swaps_journey(&self) -> bool {
        self.s04_journey()
            || self.s05_journey()
            || self.swaps_s06_journey()
            || self.swaps_s08_journey()
            || self.swaps_s07_journey()
            || self.swaps_s09_journey()
            || self.swaps_s18_journey()
    }
    pub(super) fn s06_journey(&self) -> bool {
        cec_core::pndr_dpos_s06_binding::is_fixture_root(&self.root)
    }
    fn monetary_journey(&self) -> bool {
        self.fee_journey() || self.s06_journey() || self.swaps_journey()
    }
    fn public_contacts_selected(&self) -> bool {
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if self.w03_s07_journey() {
            return self.root.join("original-owner-offline.json").exists()
                || self.root.join("public-contacts/p/receive-bundle").exists();
        }
        self.restored_bob_selected()
            || self.s06_journey() && self.root.join("operator-offline.json").exists()
            || cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS
                .iter()
                .any(|root| self.root == Path::new(root))
                && self.root.join("q-financial-offline.json").exists()
    }
    fn restored_bob_selected(&self) -> bool {
        select_restored_bob(
            self.recovery_journey(),
            self.s06_journey() || self.s04_journey() || self.swaps_s08_journey(),
            self.root.join("original-owner-offline.json").exists(),
            self.root.join("saved-recovery/bob-original-kit").exists(),
        )
    }
    pub(super) fn s12_journey(&self) -> bool {
        cec_core::pndr_nam_s12_binding::is_fixture_root(&self.root)
    }
    fn supply_journey(&self) -> bool {
        supply_root(&self.root) || self.recovery_journey()
    }
    fn load() -> Check<Self> {
        let root = selected_root()?;
        let mut input: Value = ck(
            serde_json::from_slice(&read(&root.join("runtime.json"), 65536)?),
            "RUNTIME_INPUT",
        )?;
        if cec_core::pndr_swaps_s18_binding::is_fixture_root(&root) {
            need(
                input["schema"] == "cec-swaps-s18-runtime-v1",
                "S18_RUNTIME_SCHEMA",
            )?;
        } else if cec_core::pndr_swaps_s09_binding::is_fixture_root(&root) {
            need(
                input["schema"] == "cec-swaps-s09-runtime-v1",
                "S09_RUNTIME_SCHEMA",
            )?;
        } else if cec_core::pndr_swaps_s08_binding::is_fixture_root(&root) {
            need(
                input["schema"] == "cec-swaps-s08-runtime-v1",
                "S07_RUNTIME_SCHEMA",
            )?;
        } else if cec_core::pndr_swaps_s07_binding::is_fixture_root(&root) {
            need(
                input["schema"] == "cec-swaps-s07-runtime-v1",
                "S07_RUNTIME_SCHEMA",
            )?;
        }
        let native = PathBuf::from(
            input["native_directory"]
                .as_str()
                .ok_or("NATIVE_DIRECTORY_REQUIRED")?,
        );
        ck(
            setup::private_directory(&native),
            "NATIVE_DIRECTORY_CANONICAL_PRIVATE",
        )?;
        need(
            native.parent() == Some(root.as_path()),
            "NATIVE_DIRECTORY_SCOPE",
        )?;
        if cec_core::pndr_swaps_s08_binding::is_fixture_root(&root) {
            need(
                native.as_os_str() == root.join("native").as_os_str(),
                "S07_NATIVE_DIRECTORY",
            )?;
        } else if cec_core::pndr_swaps_s07_binding::is_fixture_root(&root) {
            need(
                native.as_os_str() == root.join("native").as_os_str(),
                "S07_NATIVE_DIRECTORY",
            )?;
        }
        let manifest: Value = ck(
            serde_json::from_slice(&ck(
                std::fs::read(native.join("manifest.json")),
                "MANIFEST_READ",
            )?),
            "MANIFEST",
        )?;
        let mut roles = selected_initial_workers(&root, &native, &input)?;
        select_archive_verifier(&root, &native, &input, &mut roles)?;
        if !select_swaps_s08_operational_workers(&root, &mut roles)?
            && !select_swaps_s08_protected_claim_workers(&root, &mut roles)?
            && !select_swaps_s08_retained_completion_workers(&root, &mut roles)?
            && !select_swaps_s08_unit4_completion_workers(&root, &mut roles)?
            && !select_swaps_s08_unit4_workers(&root, &mut roles)?
            && !select_swaps_s08_unit3_workers(&root, &mut roles)?
            && !select_swaps_s08_unit2_query_workers(&root, &mut roles)?
            && !select_swaps_s08_startup_reissue_workers(&root, &mut roles)?
            && !select_swaps_s08_c2r_workers(&root, &mut roles)?
            && !select_swaps_s08_c2_workers(&root, &native, &mut roles)?
        {
            select_swaps_s08_c1_workers(&root, &native, &mut roles)?;
        }
        select_current_discovery_input(&root, &native, &mut input, &roles)?;
        let operational =
            cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected().ok();
        let helper = sdk_worker_role(
            &root,
            &native,
            &manifest,
            &input["roles"],
            &roles,
            "helper",
            operational.as_ref(),
        )?;
        let profile = ck(
            cec_abci::cli::NamProfileFiles::load(&native.join("profile")),
            "CURRENT_PROFILE",
        )?;
        let engine = native.join("engine-genesis.json");
        let load = if cec_core::pndr_swaps_s18_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_swaps_s18_local
        } else if cec_core::pndr_swaps_s09_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_swaps_s09_local
        } else if cec_core::pndr_swaps_s08_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_swaps_s08_local
        } else if cec_core::pndr_swaps_s07_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_swaps_s07_local
        } else if cec_core::pndr_swaps_s06_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_swaps_s06_local
        } else if cec_core::pndr_swaps_s05_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_swaps_s05_local
        } else if cec_core::pndr_swaps_s04_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_swaps_s04_local
        } else if cec_core::pndr_dpos_s06_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_dpos_s06_local
        } else if cec_core::pndr_nam_s12_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_nam_s12_local
        } else if cec_core::pndr_nam_s10_binding::is_fixture_root(&root) {
            ApplicationGenesis::load_nam_s10_local
        } else {
            ApplicationGenesis::load_nam_local
        };
        let genesis = ck(
            load(
                &helper.path,
                &engine,
                hash(
                    manifest["engine_genesis_sha256"]
                        .as_str()
                        .ok_or("MANIFEST_ENGINE")?,
                )?,
                hash(
                    manifest["config_hash_hex"]
                        .as_str()
                        .ok_or("MANIFEST_CONFIG")?,
                )?,
                profile.artifacts(),
                profile.trust(),
                &read(&native.join("pndr-local-authorization.json"), 262144)?,
            ),
            "CURRENT_GENESIS",
        )?;
        let genesis = if let Some((extension, _)) = swaps_s08_operational_selection(&root)? {
            ck(
                genesis.with_operational_extension(extension),
                "S08_EXTENSION_GENESIS",
            )?
        } else {
            genesis
        };
        if cec_core::pndr_dpos_s06_binding::VIEW_ROOTS
            .iter()
            .chain(cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS.iter())
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS.iter())
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS.iter())
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS.iter())
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS.iter())
            .any(|selected| root == Path::new(selected))
        {
            need(
                genesis
                    .ledger()
                    .staking()
                    .ok_or("VIEW_STAKING_REQUIRED")?
                    .config()
                    .epoch_blocks()
                    == 5,
                "VIEW_ACTUAL_FIVE_BLOCK_EPOCH",
            )?;
        }
        need(
            genesis.ledger().descriptor().members().len() == 4
                && genesis.ledger().descriptor().roster().quorum() == 3,
            "SUPPORTED_NATIVE_TOPOLOGY",
        )?;
        let run = Self {
            root,
            genesis: Arc::new(genesis),
            roles,
            input,
            manifest,
            native,
            engine,
        };
        if run.swaps_s18_journey() {
            run.s18_route()?;
        }
        if run.swaps_s08_journey()
            && operational.as_ref().is_some_and(|paths| {
                matches!(
                    paths.ordinal,
                    10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
                )
            })
            && std::env::var("CEC_SWAPS_S08_PHASE").as_deref() == Ok("validate-profile")
            && run.root.join("original-owner-offline.json").exists()
        {
            run.preflight_restored_runtime_artifacts(fees::phase_deadline()?)?;
        }
        Ok(run)
    }
    // Exercise the actual restored configuration through the actor's public
    // genesis and selected-worker checks. This stops before creating services,
    // opening a wallet, binding an actor socket, or scheduling any work.
    fn preflight_restored_runtime_artifacts(&self, deadline: Instant) -> Check<OwnerRuntimeConfig> {
        let target = std::env::var("CEC_SWAPS_S08_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S08_RESTORED_CONFIG_TARGET")?;
        let raw = self.config(1, target, true)?;
        let config: OwnerRuntimeConfig = ck(serde_json::from_value(raw), "S08_RESTORED_CONFIG")?;
        need(
            config.swap_claim_continuation.is_none() && config.swap_fund_continuation.is_none(),
            "S08_RESTORED_CONFIG_NO_CLAIM_AUTHORITY",
        )?;
        let helper = ck(config.history_helper.worker(), "S08_RESTORED_CONFIG_HELPER")?;
        let profile = ck(
            cec_abci::cli::NamProfileFiles::load(&config.profile_directory),
            "S08_RESTORED_CONFIG_PROFILE",
        )?;
        let crate::pndr_owner_runtime::ReleaseSettings::Local { authorization, .. } =
            &config.release
        else {
            return Err("S08_RESTORED_CONFIG_LOCAL_RELEASE".into());
        };
        let engine = ck(
            config.engine_genesis.private_bytes(32 << 20),
            "S08_RESTORED_CONFIG_ENGINE",
        )?;
        need(
            <Id>::from(Sha256::digest(engine.as_slice()))
                == hash(&config.engine_genesis.sha256_hex)?,
            "S08_RESTORED_CONFIG_ENGINE",
        )?;
        let genesis = ck(
            ApplicationGenesis::load_swaps_s08_local_with_cancel(
                &helper.path,
                &config.engine_genesis.path,
                hash(&config.engine_genesis.sha256_hex)?,
                hash(&config.expected.config_hex)?,
                profile.artifacts(),
                profile.trust(),
                &ck(
                    authorization.private_bytes(cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES),
                    "S08_RESTORED_CONFIG_AUTHORIZATION",
                )?,
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                deadline,
            ),
            "S08_RESTORED_CONFIG_NATIVE_GENESIS",
        )?;
        let genesis = if let Some(extension) = self.genesis.operational_extension() {
            ck(
                genesis.with_operational_extension(extension.clone()),
                "S08_RESTORED_CONFIG_EXTENSION",
            )?
        } else {
            return Err("S08_RESTORED_CONFIG_EXTENSION".into());
        };
        let context = genesis.ledger().context();
        need(
            context.network == hash(&config.expected.network_hex)?
                && context.profile == hash(&config.expected.profile_hex)?
                && context.config == hash(&config.expected.config_hex)?
                && genesis.ledger().genesis_hash() == hash(&config.expected.genesis_hex)?,
            "S08_RESTORED_CONFIG_CONTEXT",
        )?;
        crate::pndr_owner_runtime::check_selected_runtime_workers(&genesis, &config)
            .map_err(|error| format!("S08_RESTORED_CONFIG_WORKER_IDENTITY:{error}"))?;
        ck(
            config.contact_history_worker.worker(),
            "S08_RESTORED_CONFIG_CONTACT",
        )?;
        ck(config.seal_worker.worker(), "S08_RESTORED_CONFIG_SEAL")?;
        ck(
            config
                .escrow_worker
                .as_ref()
                .ok_or("S08_RESTORED_CONFIG_ESCROW")?
                .worker(),
            "S08_RESTORED_CONFIG_ESCROW",
        )?;
        eprintln!(
            "S08_RESTORED_RUNTIME_ARTIFACT_PREFLIGHT {}",
            json!({"status":"PASS",
            "history_helper":config.history_helper,"contact_worker":config.contact_history_worker,"seal_worker":config.seal_worker,
            "wallet_opened":false,"actor_started":false,"services_started":false,"financial_command_issued":false})
        );
        Ok(config)
    }
    fn guarded_original_onward_diagnostic(&self, config: &OwnerRuntimeConfig) -> Check {
        let owner = self.root.join("restored/bob");
        let indexed = owner.join("restored/data");
        let keyring = owner.join("restored/keyring");
        need(
            config.owner_root == owner
                && config.wallet_directory == indexed
                && config.restored_indexed_directory.as_ref() == Some(&indexed)
                && config.keyring_directory == keyring,
            "S08_OFFLINE_ONWARD_EXACT_STORE",
        )?;
        let approval = ck(
            cec_core::cj::parse_unique(
                &read(
                    &self.root.join("requests/native-onward-approval.json"),
                    16384,
                )?,
                16384,
            ),
            "S08_OFFLINE_ONWARD_APPROVAL",
        )?;
        let command = approval["command"]
            .as_str()
            .ok_or("S08_OFFLINE_ONWARD_COMMAND")?;
        let command_bytes: [u8; 16] = ck(hex::decode(command), "S08_OFFLINE_ONWARD_COMMAND")?
            .try_into()
            .map_err(|_| "S08_OFFLINE_ONWARD_COMMAND")?;
        let request_data = ck(
            cec_core::cj::parse_unique(
                &read(&self.root.join("requests/native-onward.json"), 16384)?,
                16384,
            ),
            "S08_OFFLINE_ONWARD_REQUEST",
        )?;
        need(
            request_data["label"] == "native-onward"
                && request_data["owner"] == 1
                && request_data["recipient"] == 0
                && request_data["asset_hex"] == hex::encode(cec_nam::note::NATIVE)
                && request_data["amount"] == 39
                && request_data["fee"] == 1,
            "S08_OFFLINE_ONWARD_TERMS",
        )?;
        let required = hash(
            request_data["required_input"]
                .as_str()
                .ok_or("S08_OFFLINE_ONWARD_INPUT")?,
        )?;
        let client_directory = owner.join("owner/client");
        let socket = self.root.join("owner-1.sock");
        need(
            read(&client_directory.join("context.json"), 4096)?
                == ck(
                    RuntimeClient::encoded_query_context(&socket, &client_directory),
                    "S08_OFFLINE_ONWARD_CLIENT_CONTEXT",
                )?,
            "S08_OFFLINE_ONWARD_CLIENT_CONTEXT",
        )?;
        let client = ck(
            RuntimeClient::open(&socket, &client_directory),
            "S08_OFFLINE_ONWARD_CLIENT",
        )?;
        let retained = ck(
            client.load(
                approval["local_request_id"]
                    .as_str()
                    .ok_or("S08_OFFLINE_ONWARD_CLIENT_ID")?,
            ),
            "S08_OFFLINE_ONWARD_RETAINED",
        )?;
        need(
            retained.command_id() == Some(command)
                && approval["request_sha256"].as_str() == Some(retained.request_sha256_hex()),
            "S08_OFFLINE_ONWARD_APPROVAL_BINDING",
        )?;
        let original = ck(
            client.validate_original_contact_attempt(&retained),
            "S08_OFFLINE_ONWARD_ORIGINAL_ATTEMPT",
        )?;
        let Command::Confirm { command_id, quote } = &original else {
            return Err("S08_OFFLINE_ONWARD_ORIGINAL_CONFIRM".into());
        };
        need(
            command_id == command
                && quote.payments()
                    == [api::PaymentLeg {
                        root_hex: self.card(0, false)?.0,
                        asset_hex: hex::encode(cec_nam::note::NATIVE),
                        amount: 39,
                    }]
                && quote.fee == 1,
            "S08_OFFLINE_ONWARD_ORIGINAL_TERMS",
        )?;
        // These files must already exist. Guarded open must never initialize or
        // replace a head/marker, reconcile a publication, or attach authority.
        let head_path = keyring.join("current-head");
        let marker_path = keyring.join("pndr-publication-v1");
        let head_before = read(&head_path, 1 << 20)?;
        let marker_before = read(&marker_path, 65536)?;
        let wallet: Id = read(&keyring.join("llwr-wallet-id"), 32)?
            .try_into()
            .map_err(|_| "S08_OFFLINE_ONWARD_WALLET_ID")?;
        let context = self.genesis.ledger().context();
        let context = cec_abci::joint_head::Context {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: self.genesis.ledger().genesis_hash(),
        };
        let head = ck(
            cec_abci::joint_head::OpenedJointHead::open_guarded(
                &keyring,
                &indexed.join("objects"),
                context,
                wallet,
            ),
            "S08_OFFLINE_ONWARD_GUARDED_OPEN",
        )?;
        need(
            matches!(
                head.check_writable(),
                Err(cec_abci::joint_head::Error::Poisoned)
            ),
            "S08_OFFLINE_ONWARD_READ_ONLY",
        )?;
        need(
            ck(head.selected_head_bytes(), "S08_OFFLINE_ONWARD_HEAD")? == head_before,
            "S08_OFFLINE_ONWARD_HEAD",
        )?;
        let selection = ck(head.selection_hash(), "S08_OFFLINE_ONWARD_HEAD")?;
        let generation = ck(head.generation(), "S08_OFFLINE_ONWARD_GENERATION")?;
        let selected_replay_height = ck(head.replay_height(), "S08_OFFLINE_ONWARD_REPLAY_HEIGHT")?;
        let lease = ck(head.protected_read_lease(), "S08_OFFLINE_ONWARD_READ_LEASE")?;
        let pending_absent = match head.check_successor_handoff_source() {
            Ok(()) => true,
            Err(cec_abci::joint_head::Error::Poisoned) => false,
            Err(_) => return Err("S08_OFFLINE_ONWARD_PENDING_PUBLICATION_CHECK".into()),
        };
        let mut store = ck(
            crate::wallet_store::WalletStore::open_joint(&indexed, head),
            "S08_OFFLINE_ONWARD_AUTHENTICATED_STORE",
        )?;
        let audit_started = Instant::now();
        let index_audit = store.audit();
        let amendment = read(
            &self
                .root
                .join(cec_core::pndr_swaps_s08_extension::CONTACT_MASTER_FILE),
            131072,
        )
        .ok();
        let target = amendment
            .as_ref()
            .and_then(|raw| {
                crate::wallet_store::pndr_workflow_store::contact_recovery_target(raw).ok()
            })
            .filter(|target| target.command == command_bytes && target.input == required);
        let consumption_classification = if index_audit.is_ok() {
            match target
                .as_ref()
                .map(|target| store.pndr_contact_recovery(&target.native))
            {
                Some(Ok(None)) => "ABSENT_PAIR_VERIFIED_AT_LOCAL_HEAD",
                Some(Ok(Some(_))) => "CONSUMED_MATCHING_PAIR",
                _ => "INCONSISTENT_OR_UNREADABLE",
            }
        } else {
            "INCONSISTENT_OR_UNREADABLE"
        };
        let operation_read = store.pndr_workflow_operation(&command_bytes);
        let operation_for_result = operation_read
            .as_ref()
            .ok()
            .and_then(|row| row.as_ref())
            .filter(|operation| {
                target
                    .as_ref()
                    .is_some_and(|target| operation.native_command == target.native)
            });
        let retained_result = match (operation_for_result, amendment.as_ref()) {
            (Some(operation), Some(raw)) if index_audit.is_ok() => {
                store.pndr_retained_contact_proof_status(operation, raw)
            }
            _ => Err(crate::WalletError::Artifact),
        };
        let outbox_read = match target.as_ref() {
            Some(target) if index_audit.is_ok() => store.pndr_outbox(&target.native),
            _ => Err(crate::WalletError::Artifact),
        };
        let mut result_classification = match (&retained_result, &outbox_read) {
            (Err(_), _) | (_, Err(_)) => "UNREADABLE",
            (Ok(_), Ok(Some(_))) => "OUTBOX_PRESENT",
            (Ok(crate::wallet_v2::pndr_send::ContactRetainedProofStatus::Absent), _) => "ABSENT",
            (Ok(crate::wallet_v2::pndr_send::ContactRetainedProofStatus::Incomplete), _) => {
                "INCOMPLETE"
            }
            (Ok(crate::wallet_v2::pndr_send::ContactRetainedProofStatus::Complete { .. }), _) => {
                "COMPLETE_UNADOPTED"
            }
        };
        let preparation = match (target.as_ref(), amendment.as_ref()) {
            (Some(target), Some(raw)) if index_audit.is_ok() => store
                .pndr_contact_recovery_preparation(command_bytes, target.native, raw)
                .ok(),
            _ => None,
        };
        let recovery_metadata = json!({
            "immutable_preparation_sha256":preparation.map(hex::encode),
            "retained_result":retained_result.ok(),
            "recipient_roots":operation_for_result.and_then(|operation|
                operation.payment_quote().ok().map(|quote| quote.payments())),
        });
        // Broad domain failures do not erase an independently authenticated
        // paired-row/result observation. Mandatory selection checks below run
        // for both complete and incomplete reports before anything is emitted.
        let projection = (|| -> Check<Value> {
            ck(index_audit, "S08_OFFLINE_ONWARD_INDEX_AUDIT")?;
            ck(
                crate::wallet_store::pndr_recovery::audit_joint_keys(&mut store),
                "S08_OFFLINE_ONWARD_KEY_AUDIT",
            )?;
            ck(store.audit_pndr_send(), "S08_OFFLINE_ONWARD_SEND_AUDIT")?;
            ck(
                store.audit_pndr_contacts(),
                "S08_OFFLINE_ONWARD_CONTACT_AUDIT",
            )?;
            ck(
                store.audit_pndr_workflow(),
                "S08_OFFLINE_ONWARD_WORKFLOW_AUDIT",
            )?;
            ck(store.audit_dpos_owner(), "S08_OFFLINE_ONWARD_DPOS_AUDIT")?;
            ck(store.audit_swap_owner(), "S08_OFFLINE_ONWARD_SWAP_AUDIT")?;
            let operation = ck(operation_read, "S08_OFFLINE_ONWARD_OPERATION")?
                .ok_or("S08_OFFLINE_ONWARD_ORIGINAL_UNKNOWN")?;
            need(
                ck(operation.payment_quote(), "S08_OFFLINE_ONWARD_PAYMENT")? == quote,
                "S08_OFFLINE_ONWARD_RETAINED_QUOTE",
            )?;
            let native = operation.native_command;
            let request = ck(
                store.pndr_send_request(&native),
                "S08_OFFLINE_ONWARD_SEND_REQUEST",
            )?
            .ok_or("S08_OFFLINE_ONWARD_SEND_REQUEST")?;
            let intent = ck(store.intent_data(&native), "S08_OFFLINE_ONWARD_INTENT")?;
            // Ordinary Contact's saved local command is independently random;
            // workflow.command is the retained S25 approval. Their equality is
            // diagnostic DATA only. The native command joins the saved intent.
            let request_matches_intent = request.matches_intent(&intent).ok();
            let sole_required_input =
                intent.inputs.len() == 1 && intent.inputs.first() == Some(&required);
            let required_input_present = intent.inputs.contains(&required);
            let predicates = json!({
            "workflow_command_matches_original":operation.command == command_bytes,
            "request_native_command_matches_workflow":request.command == native,
            "intent_native_command_matches_workflow":intent.id == native,
            "request_native_command_matches_intent":request.command == intent.id,
            "saved_local_command_equals_workflow_command_descriptive_only":request.local_command == command_bytes,
            "swap_absent":request.swap.is_none(),"supply_absent":request.supply.is_none(),
            "contribution_absent":request.contribution.is_none(),"fee_is_one":request.fee == 1,
            "one_recipient_leg":request.legs.len() == 1,
            "recipient_leg_native_asset":request.legs.first().is_some_and(|leg| leg.asset == cec_nam::note::NATIVE),
            "recipient_leg_amount_is_39":request.legs.first().is_some_and(|leg| leg.amount == 39),
            "request_matches_intent":request_matches_intent,"required_input_present":required_input_present,
            "sole_required_input":sole_required_input});
            let mut input_amount_total = 0u128;
            let mut input_notes_present = 0usize;
            let mut input_native_only = true;
            let mut all_input_locks_match = true;
            for input in &intent.inputs {
                if let Some(note) = ck(store.nam_note(input), "S08_OFFLINE_ONWARD_INPUT_NOTE")? {
                    let opening = ck(note.opening(), "S08_OFFLINE_ONWARD_INPUT_OPENING")?;
                    input_notes_present += 1;
                    input_amount_total = input_amount_total
                        .checked_add(u128::from(opening.amount))
                        .ok_or("S08_OFFLINE_ONWARD_INPUT_ACCOUNTING")?;
                    input_native_only &= opening.asset == cec_nam::note::NATIVE;
                }
                all_input_locks_match &=
                    ck(store.lock_data(input), "S08_OFFLINE_ONWARD_INPUT_LOCK")?
                        .is_some_and(|lock| lock.original == native);
            }
            let input_amounts_complete = input_notes_present == intent.inputs.len();
            let native_asset_only = input_amounts_complete.then_some(input_native_only);
            let mut change_amount_total = 0u128;
            let mut native_change_amount = 0u128;
            let mut native_change_only = true;
            for (asset, amount) in &request.changes {
                change_amount_total = change_amount_total
                    .checked_add(u128::from(*amount))
                    .ok_or("S08_OFFLINE_ONWARD_CHANGE_ACCOUNTING")?;
                if *asset == cec_nam::note::NATIVE {
                    native_change_amount += u128::from(*amount);
                } else {
                    native_change_only = false;
                }
            }
            let financial_scope_match = operation.command == command_bytes
                && request.command == native
                && intent.id == native
                && request.swap.is_none()
                && request.supply.is_none()
                && request.contribution.is_none()
                && request.fee == 1
                && request.legs.len() == 1
                && request
                    .legs
                    .first()
                    .is_some_and(|leg| leg.asset == cec_nam::note::NATIVE && leg.amount == 39)
                && request_matches_intent == Some(true)
                && sole_required_input
                && native_asset_only == Some(true)
                && input_amount_total == 40
                && change_amount_total == 0;
            let dispatched = ck(
                store.pndr_workflow_proof_dispatched(&native),
                "S08_OFFLINE_ONWARD_PROOF_DISPATCH",
            )?;
            let outbox = ck(outbox_read, "S08_OFFLINE_ONWARD_OUTBOX")?;
            if outbox.is_some() && result_classification != "UNREADABLE" {
                result_classification = "OUTBOX_PRESENT";
            }
            let outbox_data = outbox.as_ref().map(|row| json!({"transaction_id_hex":hex::encode(row.tx),
            "candidate_sha256":hex::encode(Sha256::digest(&row.bytes)),"candidate_bytes":row.bytes.len()}));
            let state = outbox
                .as_ref()
                .map(|row| store.state_data(&row.tx))
                .transpose()
                .map_err(|_| "S08_OFFLINE_ONWARD_STATE")?
                .flatten();
            let intent_state = ck(
                store.intent_state(&native),
                "S08_OFFLINE_ONWARD_INTENT_STATE",
            )?
            .map(|state| match state {
                crate::wallet_store::IntentState::Prepared => json!({"state":"Prepared"}),
                crate::wallet_store::IntentState::Proved { tx } => {
                    json!({"state":"Proved","transaction_id_hex":hex::encode(tx)})
                }
            });
            let locked = ck(store.lock_data(&required), "S08_OFFLINE_ONWARD_INPUT_LOCK")?;
            let note_present =
                ck(store.nam_note(&required), "S08_OFFLINE_ONWARD_INPUT_NOTE")?.is_some();
            let initial_protection = ck(
                store.pndr_workflow_initial_protection(&native),
                "S08_OFFLINE_ONWARD_INITIAL_PROTECTION",
            )?;
            let mut delivery_frames = 0usize;
            let mut recovery_frames = 0usize;
            for output in 0..cec_nam::note::OUTPUTS {
                for purpose in [
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                    cec_crypto::pndr_nd1::Purpose::Recovery,
                ] {
                    if ck(
                        store.pndr_frame(&native, output, purpose),
                        "S08_OFFLINE_ONWARD_RETAINED_FRAME",
                    )?
                    .is_some()
                    {
                        match purpose {
                            cec_crypto::pndr_nd1::Purpose::Delivery => delivery_frames += 1,
                            cec_crypto::pndr_nd1::Purpose::Recovery => recovery_frames += 1,
                        }
                    }
                }
            }
            let mut diagnostic = json!({"status":"OBSERVATION_COMPLETE","scope":"AUTHENTICATED_LOCAL_SELECTED_DATA_ONLY",
            "consumption_classification":consumption_classification,"result_classification":result_classification,
            "consumption_rows_checked":"ORIGINAL_NATIVE_KEYED_RETAINED_AND_SELECTED_PAIR",
            "historical_consumption_confers_financial_authority":false,"public_inclusion":"NOT_CHECKED",
            "financial_scope_match":financial_scope_match,"reservation_predicates":predicates,
            "saved_request_local_command_id_hex":hex::encode(request.local_command),
            "saved_request_native_command_hex":hex::encode(request.command),"intent_native_command_hex":hex::encode(intent.id),
            "command_id":command,"native_command_hex":hex::encode(native),"request_sha256":retained.request_sha256_hex(),
            "proof_dispatched_at_selected_head":dispatched,"outbox_present_at_selected_head":outbox.is_some(),"outbox":outbox_data,
            "intent_state":intent_state,"state":state.map(|row| row.state),"initial_protection_at_selected_head":initial_protection,
            "delivery_frames_present":delivery_frames > 0,"delivery_frame_count":delivery_frames,
            "recovery_frames_present":recovery_frames > 0,"recovery_frame_count":recovery_frames});
            let reservation = json!({"transfer_recovery_metadata":recovery_metadata,
            "input_count":intent.inputs.len(),"input_amount_total_atomic":input_amount_total.to_string(),
            "input_amounts_complete":input_amounts_complete,"input_notes_present":input_notes_present,"native_asset_only":native_asset_only,
            "required_input_present":required_input_present,"sole_required_input":sole_required_input,
            "change_output_count":request.changes.len(),"change_amount_total_atomic":change_amount_total.to_string(),
            "native_change_amount_atomic":native_change_amount.to_string(),"native_change_only":native_change_only,
            "all_input_locks_match_original":!intent.inputs.is_empty() && all_input_locks_match,
            "input_locked":locked.is_some(),"input_lock_matches_original":locked.as_ref().is_some_and(|lock| lock.original == native),
            "input_note_present_at_selected_head":note_present,"current_public_spend_status":"NOT_CHECKED"});
            let boundaries = json!({
            "saved_policy_lifetimes":{"sender_until_unix":request.sender_until,"recipient_until_unix_min":request.legs.iter().map(|leg| leg.recipient.until).min(),
                "creation_checked_at_unix":request.checked_at,"current_signature_and_clock_validation":"NOT_CHECKED"},
            "pending_publication_absent":pending_absent,"selected_state_complete":pending_absent,
            "selected_head_sha256":hex::encode(selection),"publication_marker_sha256":hex::encode(Sha256::digest(&marker_before)),"generation":generation,
            "selected_replay_height":selected_replay_height,
            "selection_and_marker_unchanged":true,"audit_elapsed_ms":audit_started.elapsed().as_millis(),
            "provider_freshness":"NOT_CHECKED","financial_authority":false,"services_started":false,"actor_started":false,"state_writes":false});
            for section in [reservation, boundaries] {
                if let (Value::Object(report), Value::Object(section)) = (&mut diagnostic, section)
                {
                    report.extend(section);
                }
            }
            Ok(diagnostic)
        })();
        let pending_after = match ck(store.joint_head(), "S08_OFFLINE_ONWARD_HEAD")?
            .check_successor_handoff_source()
        {
            Ok(()) => true,
            Err(cec_abci::joint_head::Error::Poisoned) => false,
            Err(_) => return Err("S08_OFFLINE_ONWARD_PENDING_PUBLICATION_CHECK".into()),
        };
        need(
            pending_after == pending_absent
                && store.generation() == generation
                && ck(
                    ck(store.joint_head(), "S08_OFFLINE_ONWARD_HEAD")?.selection_hash(),
                    "S08_OFFLINE_ONWARD_HEAD",
                )? == selection
                && ck(
                    ck(store.joint_head(), "S08_OFFLINE_ONWARD_HEAD")?.selected_head_bytes(),
                    "S08_OFFLINE_ONWARD_HEAD",
                )? == head_before
                && read(&head_path, 1 << 20)? == head_before
                && read(&marker_path, 65536)? == marker_before
                && matches!(
                    store.check_native_writable(),
                    Err(crate::WalletError::PersistenceUncertain)
                ),
            "S08_OFFLINE_ONWARD_UNCHANGED_READ_ONLY_SELECTION",
        )?;
        ck(lease.check_current(), "S08_OFFLINE_ONWARD_READ_LEASE")?;
        let projection_complete = projection.is_ok();
        let mut diagnostic = match projection {
            Ok(diagnostic) => diagnostic,
            Err(class) => json!({"status":"OBSERVATION_INCOMPLETE",
                "scope":"AUTHENTICATED_LOCAL_SELECTED_DATA_ONLY","projection_failure":class,
                "financial_authority":false,"services_started":false,"actor_started":false,"state_writes":false}),
        };
        diagnostic["consumption_classification"] = consumption_classification.into();
        diagnostic["result_classification"] = result_classification.into();
        diagnostic["consumption_rows_checked"] =
            "ORIGINAL_NATIVE_KEYED_RETAINED_AND_SELECTED_PAIR".into();
        diagnostic["selected_head_sha256"] = hex::encode(selection).into();
        diagnostic["selected_replay_height"] = selected_replay_height.into();
        diagnostic["generation"] = generation.into();
        diagnostic["selection_and_marker_unchanged"] = true.into();
        diagnostic["public_inclusion"] = "NOT_CHECKED".into();
        diagnostic["provider_freshness"] = "NOT_CHECKED".into();
        diagnostic["historical_consumption_confers_financial_authority"] = false.into();
        eprintln!("S08_OFFLINE_ORIGINAL_ONWARD_DIAGNOSTIC {diagnostic}");
        need(
            projection_complete,
            "S08_OFFLINE_ONWARD_PROJECTION_INCOMPLETE",
        )
    }
    pub(super) fn role(&self, name: &str) -> Check<PinnedFile> {
        let operational =
            cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected().ok();
        sdk_worker_role(
            &self.root,
            &self.native,
            &self.manifest,
            &self.input["roles"],
            &self.roles,
            name,
            operational.as_ref(),
        )
    }
    fn owner(&self, n: usize) -> PathBuf {
        if self.s18_restored_selected() && n == 1 {
            return self.s18_restored_owner();
        }
        if self.protected_swaps_journey() {
            return self
                .root
                .join("w")
                .join(swaps_s09_resident::protected_name(n))
                .join("account");
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if self.w03_s07_restored_selected(n) {
            return self.root.join("restored").join(NAMES[n]);
        }
        if self.restored_bob_selected() && n == 1 {
            self.root.join("restored/bob")
        } else {
            self.root.join("w").join(NAMES[n])
        }
    }
    fn restored_layout(&self, n: usize) -> bool {
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if self.w03_s07_restored_selected(n) {
            return true;
        }
        self.restored_bob_selected() && n == 1
    }
    fn endpoint(&self, n: usize) -> PathBuf {
        self.root.join(if self.swaps_s18_journey() {
            swaps_s09_resident::protected_name(n)
        } else {
            NAMES[n]
        })
    }
    fn until(&self) -> Check<u64> {
        let origin = u64::from_be_bytes(
            read(&self.root.join("funding-origin"), 8)?
                .try_into()
                .map_err(|_| "FUNDING_ORIGIN")?,
        );
        origin
            .checked_add(cec_core::pndr_publication::S28Local::FUNDED_SECONDS)
            .and_then(|n| n.checked_sub(1))
            .ok_or("FUNDING_HORIZON".into())
    }
    fn input_helper(&self) -> PathBuf {
        self.role("helper")
            .expect("validated historical helper")
            .path
    }
    fn request(&self, n: usize) -> CreateWallet {
        CreateWallet {
            command_id: [n as u8 + 1; 16],
            directory: self.owner(n),
            transport: TransportMode::Off,
        }
    }
    fn w03_journey(&self) -> bool {
        cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS
            .iter()
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS.iter())
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS.iter())
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS.iter())
            .any(|root| self.root == Path::new(root))
    }
    fn create_owner(&self, n: usize) -> Check {
        if self.protected_swaps_journey() {
            return self.s09_create_owner(n);
        }
        let helper = self.input_helper();
        let history = self.root.join("history");
        let archive = self.role("archive")?;
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &helper,
            engine_genesis: &self.engine,
            history_blocks: &history,
            original_height: 1,
            archive_worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: hash(&archive.sha256_hex)?,
            },
        };
        let request = self.request(n);
        if self
            .root
            .join("pre-enrollment-worker-selection.json")
            .exists()
            && !self.recovery_journey()
            && request.directory.join("setup-command").exists()
            && !request.directory.join("setup-archive-selection").exists()
        {
            let original: PinnedFile = ck(
                serde_json::from_value(self.input["roles"]["archive"].clone()),
                "ORIGINAL_SETUP_ARCHIVE_PIN",
            )?;
            let previous = SetupEnvironment {
                genesis: self.genesis.clone(),
                history_helper: &helper,
                engine_genesis: &self.engine,
                history_blocks: &history,
                original_height: 1,
                archive_worker: ArchiveWorkerPin {
                    path: original.path,
                    sha256: hash(&original.sha256_hex)?,
                },
            };
            // A fresh q/r command already written with the corrected pin
            // continues directly; only the retained original p command
            // may enter the strict one-time pre-enrollment transition.
            if setup::query_status(&request, &previous).is_ok() {
                ck(
                    setup::select_pre_enrollment_archive_worker(
                        &request,
                        &previous,
                        &env.archive_worker,
                    ),
                    "SELECT_PRE_ENROLLMENT_ARCHIVE_WORKER",
                )?;
            }
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        let result = if self.w03_journey() && n < 2 {
            self.w03_create(n, &request, &env)?
        } else {
            ck(setup::create_wallet(&request, &env), "CREATE_WALLET")?
        };
        #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
        let result = ck(setup::create_wallet(&request, &env), "CREATE_WALLET")?;
        need(
            result.state == SetupState::AwaitingServiceProtection,
            "CREATE_REQUIRES_PROTECTION",
        )?;
        Ok(())
    }
    fn create(&self) -> Check {
        for n in 0..self.protected_owner_count() {
            self.create_owner(n)?;
        }
        save(
            &self.root.join("create-result.json"),
            &json!({"status":"PASS","owners":self.protected_owner_count(),"authenticated_genesis":true}),
        )
    }
    fn card(&self, n: usize, change: bool) -> Check<(String, Vec<u8>)> {
        if self.protected_swaps_journey() {
            return self.s09_card(n, change);
        }
        let root = if self.public_contacts_selected() {
            self.root.join("public-contacts").join(NAMES[n])
        } else {
            self.owner(n)
        };
        let raw = read(
            &root.join(if change {
                "change-bundle"
            } else {
                "receive-bundle"
            }),
            16384,
        )?;
        need(raw.starts_with(b"PNDRS08B\x02"), "CURRENT_RECEIVING_FORMAT")?;
        Ok((hex::encode(&raw[11..43]), raw))
    }
    fn settings_value(&self, n: usize, change: bool, setup_mode: bool) -> Check<Value> {
        if self.protected_swaps_journey() {
            return self.s09_settings_value(n, change, setup_mode);
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if self.w03_s07_journey() || self.w03_s08_journey() {
            return self.w03_s07_settings_value(n, change, setup_mode);
        }
        let owner = self.owner(n);
        let endpoint = self.endpoint(n);
        let mut recipients = serde_json::Map::new();
        for recipient in 0..3 {
            if recipient == n && !self.swaps_journey() {
                continue;
            }
            let key_root = if self.public_contacts_selected() {
                self.root.join("public-contacts").join(NAMES[recipient])
            } else {
                self.owner(recipient)
            };
            let key = key_root.join("receive-key.cipher");
            let locator = hex::encode(Sha256::digest(read(&key, 65536)?));
            recipients.insert(locator.clone(), json!({"enrollment":pin(&endpoint.join("routes").join(&locator).join("enrollment"))?,"key_cipher":pin(&key)?}));
        }
        let discovery_original = endpoint.join(if change {
            "sender-original"
        } else {
            "own-receive-original"
        });
        let mut settings = json!({"archive_codec":if self.monetary_journey(){"dpos_i5_local_v1"}else{"s28_local_v1"},"current_local_plan":pin(&self.root.join("provider-setup-plan"))?,
            "endpoint_root":endpoint,"enrollment":pin(&endpoint.join("enrollment"))?,"receive_enrollment":pin(&endpoint.join("own-receive-enrollment"))?,"writer_context":pin(&endpoint.join("writer-context"))?,
            "original":pin(&owner.join("original"))?,"recovery_backend":pin(&owner.join("recovery-backend"))?,"clock":self.root.join("clock"),
            "recipients":recipients,
            "sender_key_cipher":pin(&owner.join("change-key.cipher"))?,"discovery_original":pin(&discovery_original)?,
            "discovery_key_cipher":pin(&owner.join(if change{"change-key.cipher"}else{"receive-key.cipher"}))?,
            "archive_worker":self.role("archive")?,"archive_verifier":self.role("verifier")?,"envelope_worker":self.role("envelope")?,"provider_worker":self.role("provider")?,"required_until":self.until()?});
        if !setup_mode && !change {
            let current = if self.genesis.operational_extension().is_some() {
                self.roles.get("current_discovery")
            } else {
                self.input.get("current_discovery")
            };
            if let Some(current) = current.filter(|value| !value.is_null()) {
                let selected: PinnedFile = ck(
                    serde_json::from_value(current.clone()),
                    "CURRENT_DISCOVERY_PIN",
                )?;
                settings["current_discovery_worker"] =
                    ck(serde_json::to_value(selected), "CURRENT_DISCOVERY_SETTINGS")?;
            }
        }
        Ok(settings)
    }
    fn recovery_kit_deferred(&self) -> bool {
        if self.s05_journey()
            || self.swaps_s06_journey()
            || self.swaps_s08_journey()
            || self.swaps_s07_journey()
            || self.swaps_s09_journey()
            || self.swaps_s18_journey()
        {
            return false;
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if self.w03_s07_journey() || self.w03_s08_journey() {
            return false;
        }
        self.recovery_journey() && !self.root.join("recovery-save-kit-authorized.json").exists()
    }
    fn protect_owner(&self, n: usize) -> Check {
        if self.protected_swaps_journey() {
            return self.s09_protect_owner(n);
        }
        need(
            self.recovery_journey() || self.monetary_journey(),
            "RETAINED_S07_S08_NEW_KIT_EXPORT_UNSUPPORTED",
        )?;
        let helper = self.input_helper();
        let history = self.root.join("history");
        let archive = self.role("archive")?;
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &helper,
            engine_genesis: &self.engine,
            history_blocks: &history,
            original_height: 1,
            archive_worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: hash(&archive.sha256_hex)?,
            },
        };
        let owner = self.owner(n);
        let source = crate::pndr_owner_restore::OriginalHistorySource {
            schema: crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA.into(),
            engine_genesis_sha256_hex: hex::encode(self.genesis.engine_sha256()),
            address: ck(
                self.manifest["validators"][0]["api_address"]
                    .as_str()
                    .ok_or("API_ADDRESS")?
                    .parse(),
                "API_ADDRESS",
            )?,
        };
        let history_trust = if self.monetary_journey() {
            self.owner(n).join("history-trust")
        } else {
            self.recovery_history_source_path(n)?
        };
        if self.monetary_journey() && !self.healthy_original_pair_journey() {
            let trust = self.genesis.initialization_trust();
            save(
                &history_trust,
                &crate::pndr_owner_restore::CurrentHistorySourceV2 {
                    schema: crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA.into(),
                    profile: "nam-s10-local-v1".into(),
                    source,
                    genesis_artifact_hex: hex::encode(trust.genesis.artifact),
                    proof_hex: hex::encode(trust.genesis.proof),
                    policy_hex: hex::encode(trust.genesis.policy),
                    descriptor_hex: hex::encode(trust.descriptor),
                    local_authorization_b64: cec_api::encode(&read(
                        &self.native.join("pndr-local-authorization.json"),
                        262144,
                    )?),
                },
            )?;
        } else {
            let mut source = source;
            source.address = ck(
                self.input["history_address"]
                    .as_str()
                    .ok_or("RECOVERY_ORIGINAL_HISTORY_ROUTE")?
                    .parse(),
                "RECOVERY_ORIGINAL_HISTORY_ROUTE",
            )?;
            self.recovery_history_trust(&history_trust, source)?;
        }
        let settings: ServiceSettings = ck(
            serde_json::from_value(self.settings_value(n, false, true)?),
            "SETUP_SETTINGS",
        )?;
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        let protected = if self.w03_journey() && n < 2 {
            self.w03_protect(n, &env, settings, history_trust)?
        } else {
            ck(
                setup::protect_wallet(&self.request(n), &env, settings, history_trust),
                "PROTECT_WALLET",
            )?
        };
        #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
        let protected = ck(
            setup::protect_wallet(&self.request(n), &env, settings, history_trust).inspect_err(
                |error| {
                    // WalletError is a closed, fieldless enum. Log only its
                    // typed variant and the fixture owner ordinal.
                    eprintln!("NAM_SETUP owner={n} stage=PROTECT_WALLET class={error:?}");
                },
            ),
            "PROTECT_WALLET",
        )?;
        let kit_path = owner.join("original-kit");
        if self.recovery_kit_deferred() {
            need(
                protected.status().state == SetupState::SaveRecoveryKit,
                "RECOVERY_KIT_DEFERRED_UNTIL_ORIGINAL_REPLACEMENT",
            )?;
            return Ok(());
        }
        match protected.status().state {
            SetupState::SaveRecoveryKit => {
                need(!kit_path.exists(), "ORIGINAL_KIT_EXPORT_ALREADY_EXISTS")?;
                ck(
                    protected.save_recovery_kit(kit_path.clone()),
                    "SAVE_ORIGINAL_KIT",
                )?;
            }
            SetupState::CheckSavedKit | SetupState::ReadyToReceive => (),
            _ => return Err("UNEXPECTED_PROTECTED_SETUP_STAGE".into()),
        }
        // Reselect and authenticate the actual retained kit at every stage;
        // readiness and the live challenge flag are required only afterward.
        ck(protected.check_saved_kit(kit_path), "CHECK_SAVED_KIT")?;
        need(
            protected.status().state == SetupState::ReadyToReceive
                && protected.status().service_protection_verified,
            "ACTUAL_RECEIVING_READINESS",
        )?;
        let card = protected.recovery_card();
        save(
            &owner.join("recovery-card.json"),
            &json!({"original":hex::encode(card.original),"receive_root":hex::encode(card.receive_root),"change_root":hex::encode(card.change_root),"required_until":card.required_until,"transport":"off"}),
        )?;
        Ok(())
    }
    fn protect(&self) -> Check {
        for n in 0..self.protected_owner_count() {
            self.protect_owner(n)?;
        }
        if self.recovery_kit_deferred() {
            save(
                &self.root.join("recovery-protection-ready.json"),
                &json!({"status":"PASS","owners":self.protected_owner_count(),"receiving_protection":true,"kit_exported":false}),
            )
        } else {
            save(
                &self.root.join("setup-result.json"),
                &json!({"status":"PASS","owners":self.protected_owner_count(),"actual_two_copy_protection":true,"saved_kit_checked":true}),
            )
        }
    }
    pub(super) fn config(&self, n: usize, target: u64, change: bool) -> Check<Value> {
        if self.s18_restored_selected() && n == 1 {
            return self.s18_restored_config(target, change);
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if self.w03_s07_restored_selected(n) {
            return self.w03_s07_restored_config(n, target, change);
        }
        need(
            n != 1 || !self.root.join("q-financial-offline.json").exists(),
            "W03_S05_Q_OFFLINE_NO_FINANCIAL_CONFIG",
        )?;
        if self.restored_bob_selected() && n == 1 {
            let mut config = self.recovery_config(target, change)?;
            if self.swaps_s08_journey()
                && std::env::var("CEC_SWAPS_S08_PHASE").as_deref()
                    == Ok("operational-extension-continue")
            {
                let paths = ck(
                    cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected(),
                    "S08_EXTENSION_CONTINUE_SLOT",
                )?;
                need(
                    swaps_s08_operational_selection(&self.root)?.is_some()
                        && self
                            .genesis
                            .operational_extension()
                            .is_some_and(|extension| !extension.is_tail_successor())
                        && std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK").as_deref()
                            == Some(self.root.join(&paths.clock).as_os_str()),
                    "S08_EXTENSION_CONTINUE_SELECTED",
                )?;
                let path = self.root.join("restored/bob").join(&paths.pin);
                // The metadata-only initial query precedes publication. The
                // ordinary Continue caller recomputes config after that write.
                if path.exists() {
                    config["swap_claim_continuation"] = json!(pin(&path)?);
                }
            }
            return Ok(config);
        }
        let owner = self.owner(n);
        let c = self.genesis.ledger().context();
        let proof_timeout_seconds = if self.root == Path::new(FRESH_SUPPLY_ROOT)
            || self.recovery_journey()
            || self.monetary_journey()
        {
            need(
                self.input["proof_timeout_seconds"].as_u64() == Some(1800)
                    && self.input["native_ready_parent_seconds"].as_u64()
                        == Some(if self.swaps_s18_journey() {
                            28800
                        } else if self.swaps_s09_journey() {
                            21600
                        } else {
                            7200
                        }),
                "FRESH_PROSPECTIVE_PROOF_TIMEOUT_REQUIRED",
            )?;
            1800
        } else {
            180
        };
        let swap_claim_continuation =
            if let Some(selected) = std::env::var_os("CEC_SWAPS_S05_CLAIM_CONTINUATION") {
                let selected = PathBuf::from(selected);
                need(
                    self.s05_journey()
                        && n == 1
                        && selected == owner.join("swap-claim-continuation.json"),
                    "S05_EXACT_CLAIM_CONTINUATION_SELECTION",
                )?;
                Some(pin(&selected)?)
            } else {
                None
            };
        let swap_fund_continuation = if let Some(selected) =
            std::env::var_os("CEC_SWAPS_S06_FUND_CONTINUATION")
        {
            let selected = PathBuf::from(selected);
            need(
                self.swaps_s06_journey()
                    && n == 2
                    && (selected == owner.join("swap-fund-continuation.json")
                        || selected == owner.join("swap-fund-collection-continuation.json")
                        || self.root
                            == Path::new(
                                "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S06/r3",
                            )
                            && selected == owner.join("swap-fund-readiness-continuation.json")),
                "S06_EXACT_FUND_CONTINUATION_SELECTION",
            )?;
            Some(pin(&selected)?)
        } else {
            None
        };
        let mut config = json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":self.root,"wallet_directory":owner.join("wallet"),"keyring_directory":owner.join("keyring"),"socket":self.root.join(format!("owner-{n}.sock")),"open_mode":"published",
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":self.card(n,false)?.0,"own_change_root_hex":self.card(n,true)?.0,
            "engine_genesis":pin(&self.engine)?,"profile_directory":self.native.join("profile"),"history_helper":self.role("helper")?,"history_blocks":self.root.join("history"),"public_pages":owner.join("public-pages"),"contact_history_worker":self.role("contact")?,"seal_worker":self.role("seal")?,
            "services":self.settings_value(n,change,false)?,"release":{"mode":"local","authorization":pin(&self.native.join("pndr-local-authorization.json"))?,"api_address":self.manifest["validators"][if self.s06_journey() {1} else {n}]["api_address"],"maximum_response_bytes":65536,"timeout_ms":30000},
            "requests":null,"swap_claim_continuation":swap_claim_continuation,"swap_fund_continuation":swap_fund_continuation,"swap_external":if (self.s05_journey() || self.swaps_s06_journey() || self.swaps_s08_journey() || self.swaps_s07_journey()) && self.owner(n).join("swap-external-selection.json").exists(){Some(pin(&self.owner(n).join("swap-external-selection.json"))?)}else{None},"escrow_worker":if self.swaps_journey(){Some(self.role("escrow")?)}else{None},"startup_timeout_seconds":if self.monetary_journey(){1800}else{180},"proof_timeout_seconds":proof_timeout_seconds,"seal_timeout_ms":30000,"history_target":target});
        if self.protected_swaps_journey() {
            self.s09_adjust_config(n, &mut config)?;
        }
        Ok(config)
    }
    pub(super) fn services(&self, config: &Value) -> Check<PndrOwnerServices> {
        let s: ServiceSettings = ck(
            serde_json::from_value(config["services"].clone()),
            "SERVICE_SETTINGS",
        )?;
        let services = ck(
            PndrOwnerServices::new(
                OwnerServiceConfig {
                    current_local_plan: s.current_local_plan,
                    receive_enrollment: s.receive_enrollment.path,
                    replacement_bootstrap: s.replacement_bootstrap.map(|p| p.path),
                    archive_codec: s.archive_codec.into(),
                    owner_root: PathBuf::from(config["owner_root"].as_str().ok_or("OWNER_ROOT")?),
                    original: s.original.path,
                    recovery_backend: s.recovery_backend.path,
                    endpoint_root: s.endpoint_root,
                    writer_context: s.writer_context.path,
                    clock: s.clock,
                    recipients: s
                        .recipients
                        .into_iter()
                        .map(|(route, setting)| {
                            Ok((
                                hash(&route)?,
                                crate::pndr_owner_services::RecipientServiceConfig {
                                    enrollment: setting.enrollment.path,
                                    key_cipher: setting.key_cipher.path,
                                },
                            ))
                        })
                        .collect::<Check<_>>()?,
                    sender_key_cipher: s.sender_key_cipher.path,
                    discovery_original: s.discovery_original.path,
                    discovery_key_cipher: s.discovery_key_cipher.path,
                    archive_worker: ck(s.archive_worker.worker(), "ARCHIVE_PIN")?,
                    archive_verifier: ck(s.archive_verifier.worker(), "VERIFIER_PIN")?,
                    envelope_worker: ck(s.envelope_worker.worker(), "ENVELOPE_PIN")?,
                    provider_worker: ck(s.provider_worker.worker(), "PROVIDER_PIN")?,
                    directory_floor: None,
                    current_discovery_worker: s
                        .current_discovery_worker
                        .as_ref()
                        .map(PinnedFile::worker)
                        .transpose()
                        .map_err(|_| "CURRENT_DISCOVERY_WORKER")?,
                    history_helper: ck(self.role("helper")?.worker(), "HELPER_PIN")?,
                    engine_genesis: self.engine.clone(),
                    history_blocks: PathBuf::from(
                        config["history_blocks"].as_str().ok_or("HISTORY_BLOCKS")?,
                    ),
                    public_pages: PathBuf::from(config["public_pages"].as_str().ok_or("PAGES")?),
                    required_until: s.required_until,
                },
                self.genesis.clone(),
            ),
            "SERVICES",
        )?;
        match self.supplemental_verifier()? {
            Some(auditor) => ck(
                services.with_supplemental_archive_verifier(auditor),
                "SERVICES_REQUIRED_SUPPLEMENTAL_AUDIT",
            ),
            None => Ok(services),
        }
    }
    fn supplemental_verifier(&self) -> Check<Option<crate::pndr_owner_services::WorkerPin>> {
        self.roles
            .get("supplemental_verifier")
            .map(|value| {
                let pin: PinnedFile = ck(
                    serde_json::from_value(value.clone()),
                    "SUPPLEMENTAL_AUDITOR",
                )?;
                ck(pin.worker(), "SUPPLEMENTAL_AUDITOR_PIN")
            })
            .transpose()
    }
    pub(super) fn published(&self, n: usize, config: &Value) -> Check<Owner> {
        self.published_until(
            n,
            config,
            if self.monetary_journey() {
                Some(fees::phase_deadline()?)
            } else {
                None
            },
        )
    }
    fn published_until(&self, n: usize, config: &Value, parent: Option<Instant>) -> Check<Owner> {
        if self.s18_restored_selected() && n == 1 {
            return self.s18_restored_published(config, parent);
        }
        if self.protected_swaps_journey() {
            return self.s09_published(n, config, parent);
        }
        let services = self.services(config)?;
        let root = self.owner(n);
        let keyring = if self.restored_layout(n) {
            PathBuf::from(
                config["keyring_directory"]
                    .as_str()
                    .ok_or("RESTORED_KEYRING")?,
            )
        } else {
            root.join("keyring")
        };
        let identity: Id = read(&keyring.join("llwr-wallet-id"), 32)?
            .try_into()
            .map_err(|_| "WALLET_IDENTITY")?;
        let indexed = if self.restored_layout(n) {
            config["restored_indexed_directory"]
                .as_str()
                .map(PathBuf::from)
                .unwrap_or_else(|| root.join("restored/data"))
        } else {
            root.join("wallet/indexed-objects-v2")
        };
        let reopen_started = Instant::now();
        let opened = services.reopen_published(&indexed, &keyring, identity, parent);
        if self.swaps_s08_journey() {
            eprintln!(
                "S08_TIMING stage=WALLET_REOPEN owner={n} elapsed_ms={} ok={} scope=publication_archive_and_local_reopen",
                reopen_started.elapsed().as_millis(),
                opened.is_ok()
            );
        }
        let (mut wallet, view) = ck(opened, "PUBLISHED_HEAD")?;
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if self.w03_s07_restored_selected(n) {
            self.w03_s07_check_store(n, &mut wallet.store)?;
        }
        Ok(Owner { wallet, view, root })
    }
    fn actor<T>(
        &self,
        n: usize,
        target: u64,
        change: bool,
        label: &str,
        action: impl FnOnce(&RuntimeClient, &OwnerRuntimeHandle) -> Check<T>,
    ) -> Check<T> {
        self.actor_until(
            n,
            target,
            change,
            label,
            if self.monetary_journey() {
                Some(fees::phase_deadline()?)
            } else {
                None
            },
            None,
            action,
        )
    }
    fn actor_until<T>(
        &self,
        n: usize,
        target: u64,
        change: bool,
        label: &str,
        deadline: Option<Instant>,
        native_ready: Option<NativeReadyHook>,
        action: impl FnOnce(&RuntimeClient, &OwnerRuntimeHandle) -> Check<T>,
    ) -> Check<T> {
        self.actor_until_with_recovery(
            n,
            target,
            change,
            label,
            deadline,
            native_ready,
            None,
            None,
            action,
        )
    }
    fn actor_until_with_recovery<T>(
        &self,
        n: usize,
        target: u64,
        change: bool,
        label: &str,
        deadline: Option<Instant>,
        native_ready: Option<NativeReadyHook>,
        recovery: Option<OwnerProofRecoveryRequest>,
        native_response: Option<NativeResponseHook>,
        action: impl FnOnce(&RuntimeClient, &OwnerRuntimeHandle) -> Check<T>,
    ) -> Check<T> {
        // A failed backend drops its release target before this thread can
        // collect the terminal report. Retain the same channel until the report
        // is captured, so EOF cannot make the supervisor kill those diagnostics.
        // This clone neither invokes the hook nor permits another handoff.
        let _ready_diagnostic_lifetime = native_ready.clone();
        if self.swaps_s08_journey() {
            swaps_s08::validate_actor_stop_context(n)?;
        }
        let mut config = self.config(n, target, change)?;
        if self.swaps_s08_journey() {
            self.s08_receive_only_actor_config(n, &mut config)?;
        }
        save(&self.root.join(format!("{label}-config.json")), &config)?;
        let config = ck(
            serde_json::from_value::<OwnerRuntimeConfig>(config),
            "ACTOR_CONFIG",
        )?;
        let actor_open_started = Instant::now();
        let actor = ck(
            if self.restored_layout(n) && self.w03_journey() {
                #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
                {
                    self.w03_s07_start_restored(n, config, deadline, native_ready, native_response)
                }
                #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
                {
                    return Err("W03_ACCOUNT_FEATURE_REQUIRED".into());
                }
            } else if self.w03_journey() && n < 2 {
                #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
                {
                    self.w03_start(n, config, deadline, native_ready, recovery, native_response)
                }
                #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
                {
                    return Err("W03_ACCOUNT_FEATURE_REQUIRED".into());
                }
            } else if let Some(auditor) = self.supplemental_verifier()? {
                need(
                    native_response.is_none(),
                    "RESPONSE_OBSERVER_REQUIRES_CURRENT_WORKERS",
                )?;
                OwnerRuntimeHandle::start_fixture_with_supplemental_auditor(
                    config,
                    deadline,
                    native_ready,
                    recovery,
                    auditor,
                )
            } else {
                match (deadline, native_ready, recovery) {
                    (Some(deadline), Some(ready), None) => {
                        OwnerRuntimeHandle::start_until_with_native_ready(
                            config,
                            deadline,
                            ready,
                            native_response,
                        )
                    }
                    (Some(deadline), None, None) => {
                        OwnerRuntimeHandle::start_until(config, deadline)
                    }
                    (None, None, None) => OwnerRuntimeHandle::start(config),
                    _ => return Err("NATIVE_READY_ORIGINAL_PARENT_REQUIRED".into()),
                }
            }
            .inspect_err(|error| eprintln!("NAM_OWNER_ACTOR stage=START class={error}")),
            "ACTOR_START",
        );
        if self.swaps_s08_journey() {
            eprintln!(
                "S08_TIMING stage=WALLET_ACTOR_OPEN owner={n} elapsed_ms={} ok={} scope=runtime_artifacts_services_archive_and_local_audits",
                actor_open_started.elapsed().as_millis(),
                actor.is_ok()
            );
        }
        let actor = actor?;
        if self.swaps_s08_journey() {
            swaps_s08::bind_actor_stop_context(&self.root, n)?;
        }
        let clients = if self.restored_layout(n) {
            self.owner(n).join("owner/client")
        } else {
            self.owner(n).join("client")
        };
        let result = (|| {
            new_dir(&clients)?;
            let client = ck(
                RuntimeClient::open(&self.root.join(format!("owner-{n}.sock")), &clients),
                "CLIENT_OPEN",
            )?;
            action(&client, &actor)
        })();
        if let Err(error) = &result {
            let class = match error.as_str() {
                "SUPPLY_OWNER_ACTOR_TERMINATED" => "SUPPLY_OWNER_ACTOR_TERMINATED",
                "SUPPLY_ORIGINAL_OBSERVATION_DEADLINE" => "SUPPLY_ORIGINAL_OBSERVATION_DEADLINE",
                "AUTHENTICATED_IMPORT_ACTOR_TERMINATED" => "AUTHENTICATED_IMPORT_ACTOR_TERMINATED",
                "SUPPLY_QUERY_EXACT_SETTLED_OPERATION" => "SUPPLY_QUERY_EXACT_SETTLED_OPERATION",
                "SUPPLY_ADMISSION_REFUSED" => "SUPPLY_ADMISSION_REFUSED",
                "SUPPLY_ADMISSION_DEFERRED" => "SUPPLY_ADMISSION_DEFERRED",
                "SUPPLY_ADMISSION_STOPPED" => "SUPPLY_ADMISSION_STOPPED",
                _ => "PHASE_ACTION_FAILED",
            };
            eprintln!("NAM_OWNER_ACTOR stage=ACTION class={class}");
        }
        let report = ck(
            actor
                .stop()
                .inspect_err(|error| eprintln!("NAM_OWNER_ACTOR stage=STOP class={error}")),
            "ACTOR_STOP",
        )?;
        // These report fields are closed runtime classes/counters, never
        // request bodies, note data, keys or arbitrary error payloads.
        eprintln!(
            "NAM_OWNER_ACTOR stage=REPORT terminal={} terminal_stage={} wallet_class={} proof_jobs={} network_jobs={} worker_failures={}",
            report.terminal_error.unwrap_or("none"),
            report.terminal_stage.unwrap_or("none"),
            report.terminal_wallet_error.unwrap_or("none"),
            report.proof_jobs_started,
            report.network_jobs_started,
            report.worker_failures,
        );
        save(&self.root.join(format!("{label}-actor.json")), &report).inspect_err(|_| {
            eprintln!("NAM_OWNER_ACTOR stage=REPORT_SAVE class=PRIVATE_CAPTURE_FAILED");
        })?;
        if self.swaps_s08_journey() {
            // Preserve the terminal DATA before refusing an unhealthy Stop.
            // Process cleanup or an IPC ACK alone cannot establish shutdown.
            need(
                report.terminal_error.is_none() && report.unfinished_workers == 0,
                "S08_ACTOR_STOP_UNHEALTHY",
            )?;
        }
        result
    }
    fn unused_label(&self, base: &str) -> Check<String> {
        unused_capture_label(&self.root, base)
    }
    fn contacts(&self) -> Check {
        if self.protected_swaps_journey() {
            return self.s09_contacts();
        }
        for n in 0..3 {
            let contacts = {
                let config = self.config(n, 1, false)?;
                let mut state = self.published(n, &config)?;
                let now = ck(self.services(&config)?.trusted_now(), "CONTACT_CLOCK")?;
                let c = self.genesis.ledger().context();
                let mut contacts = Vec::new();
                for (owner, change) in [
                    (n, false),
                    (n, true),
                    ((n + 1) % 3, false),
                    ((n + 2) % 3, false),
                ] {
                    let (root_hex, raw) = self.card(owner, change)?;
                    let root = hash(&root_hex)?;
                    let context = ck(
                        cec_crypto::pndr_nd1::Context::new(
                            c.network,
                            c.config,
                            c.profile,
                            self.genesis.ledger().genesis_hash(),
                            cec_crypto::pndr_nd1::Purpose::Delivery,
                            if change { 2 } else { 1 },
                            1,
                        ),
                        "CONTACT_CONTEXT",
                    )?;
                    let policy = ck(
                        crate::pndr_send_contact::CheckedReceivingPolicy::verify(
                            &raw, root, &context, now,
                        ),
                        "CONTACT_CARD",
                    )?;
                    let trusted = ck(
                        state.wallet.store.pndr_workflow_contact(&root),
                        "CONTACT_RETAINED_TRUST",
                    )?
                    .is_some();
                    contacts.push((root_hex, raw, policy, trusted));
                }
                contacts
            }; // Release the authenticated preflight wallet writer before the actor.
            self.actor(n, 1, false, &self.unused_label(&format!("contacts-{n}"))?, |client, _| {
                for (ordinal, (root_hex, raw, policy, trusted)) in contacts.into_iter().enumerate() {
                    let began = Instant::now();
                    let end = began + Duration::from_secs(30);
                    let trace = |stage: &str, attempt: usize, result: &Result<Response, ClientError>| {
                        let class = match result {
                            Ok(_) => "observed".to_owned(),
                            Err(error) => error.to_string(),
                        };
                        eprintln!("NAM_S07_CONTACT owner={n} root_ordinal={ordinal} trusted={trusted} stage={stage} attempt={attempt} elapsed_ms={} class={class}", began.elapsed().as_millis());
                    };
                    // Retained trust is read only. A missing trust label gets
                    // exactly one explicit verification, even if its reply is lost.
                    let mut result = if trusted {
                        client.contact_payment(Command::Contact { root_hex: root_hex.clone() })
                    } else {
                        client.contact_payment(Command::VerifyContact {
                            root_hex: root_hex.clone(),
                            label: "enrolled current owner".into(),
                            history_b64: vec![cec_api::encode(&raw)],
                        })
                    };
                    trace(if trusted { "observe-first" } else { "verify-once" }, 1, &result);
                    let mut attempt = 1;
                    // This bounds result observation under the existing phase
                    // budget; each IPC and worker deadline remains unchanged.
                    while matches!(result, Err(ClientError::UnknownQueryOriginal)) && Instant::now() < end {
                        std::thread::sleep(Duration::from_millis(200).min(end.saturating_duration_since(Instant::now())));
                        if Instant::now() >= end { break; }
                        attempt += 1;
                        result = client.contact_payment(Command::Contact { root_hex: root_hex.clone() });
                        trace(if trusted { "observe-first" } else { "observe-after-verify" }, attempt, &result);
                    }
                    let response = result.map_err(|error| format!("VERIFY_CONTACT_{error}"))?;
                    need(
                        response.valid_for(&Command::Contact {
                            root_hex: root_hex.clone(),
                        }),
                        "CONTACT_RESPONSE_ROOT",
                    )?;
                    let Response::Contact { contact } = response else {
                        return Err("CONTACT_RESPONSE".into());
                    };
                    need(
                        contact.label == "enrolled current owner"
                            && contact.bundle_id_hex == hex::encode(policy.bundle_id())
                            && contact.policy_commitment_hex
                                == hex::encode(policy.policy_commitment())
                            && contact.bundle_generation == policy.generation()
                            && contact.valid_until == policy.valid_until(),
                        "CONTACT_CURRENT_CARD",
                    )?;
                }
                Ok(())
            })?;
        }
        save(
            &self.root.join("contacts-result.json"),
            &json!({"status":"PASS","owners":3,"trusted_current_contacts_per_owner":4}),
        )
    }

    fn payments(&self, payment: usize) -> Check<Vec<api::PaymentLeg>> {
        let a = self.input["token_hex"]
            .as_str()
            .ok_or("TOKEN_A")?
            .to_owned();
        let b = self.input["token_b_hex"]
            .as_str()
            .ok_or("TOKEN_B")?
            .to_owned();
        let bob = self.card(1, false)?.0;
        let carol = self.card(2, false)?.0;
        let leg = |root_hex, asset_hex, amount| api::PaymentLeg {
            root_hex,
            asset_hex,
            amount,
        };
        match payment {
            0 => Ok(vec![
                leg(bob.clone(), hex::encode(cec_nam::note::NATIVE), 100),
                leg(bob, a.clone(), 200),
                leg(carol.clone(), a, 150),
                leg(carol, b, 250),
            ]),
            1 => Ok(vec![leg(bob.clone(), a, 60), leg(bob, b, 100)]),
            _ => Err("EXACT_TWO_PAYMENTS".into()),
        }
    }
    fn financial_observation(&self, owner: &mut Owner, command: Id) -> Check<Value> {
        let state = ck(
            owner.wallet.store.intent_state(&command),
            "DIAGNOSTIC_INTENT_STATE",
        )?;
        let intent = if state.is_some() {
            Some(ck(
                owner.wallet.store.intent_data(&command),
                "DIAGNOSTIC_INTENT",
            )?)
        } else {
            None
        };
        let request = ck(
            owner.wallet.store.pndr_send_request(&command),
            "DIAGNOSTIC_SEND_REQUEST",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&command),
            "DIAGNOSTIC_OUTBOX",
        )?;
        let dispatched = ck(
            owner.wallet.pndr_owner_proof_dispatched(command),
            "DIAGNOSTIC_PROOF_DISPATCH",
        )?;
        let initial_protection = ck(
            owner
                .wallet
                .store
                .pndr_workflow_initial_protection(&command),
            "DIAGNOSTIC_INITIAL_PROTECTION",
        )?;
        let mut inputs = Vec::new();
        for input in intent.as_ref().map(|i| i.inputs.as_slice()).unwrap_or(&[]) {
            inputs.push(json!({"nullifier":hex::encode(input),"locked":ck(owner.wallet.store.lock_data(input),"DIAGNOSTIC_INPUT_LOCK")?.is_some(),
                "spent_at_selected_history":ck(owner.view.spend(input),"DIAGNOSTIC_INPUT_SPEND")?.map(hex::encode)}));
        }
        let mut frame_count = 0usize;
        let mut frame_hashes = Vec::new();
        for output in 0..cec_nam::note::OUTPUTS {
            if let Some(frame) = ck(
                owner.wallet.store.pndr_frame(
                    &command,
                    output,
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                ),
                "DIAGNOSTIC_RETAINED_FRAME",
            )? {
                frame_count += 1;
                frame_hashes
                    .push(json!({"index":output,"sha256":hex::encode(Sha256::digest(frame))}));
            }
        }
        let notes = ck(
            owner.wallet.store.nam_notes(None, 128),
            "DIAGNOSTIC_OWNED_NOTES",
        )?;
        need(notes.len() < 128, "DIAGNOSTIC_COMPLETE_OWNED_NOTE_BOUND")?;
        let mut owned_locks = Vec::new();
        for note in notes {
            if ck(
                owner.wallet.store.lock_data(&note.nullifier),
                "DIAGNOSTIC_OWNED_LOCK",
            )?
            .is_some()
            {
                owned_locks.push(note.nullifier);
            }
        }
        owned_locks.sort();
        let owned_lock_digest = hex::encode(Sha256::digest(
            owned_locks.iter().flatten().copied().collect::<Vec<_>>(),
        ));
        let head = ck(
            ck(owner.wallet.store.joint_head(), "DIAGNOSTIC_HEAD")?.selection_hash(),
            "DIAGNOSTIC_HEAD_SELECTION",
        )?;
        Ok(
            json!({"native_command":hex::encode(command),"head":hex::encode(head),"private_generation":owner.wallet.store.generation(),
            "authenticated_history_height":owner.view.height(),"history_state_hash":hex::encode(owner.view.state_hash()),
            "intent_state":match state {None=>"missing",Some(crate::wallet_store::IntentState::Prepared)=>"prepared",Some(crate::wallet_store::IntentState::Proved{..})=>"proved"},
            "send_request_exists":request.is_some(),"leg_count":request.as_ref().map(|r|r.legs.len()),"change_count":request.as_ref().map(|r|r.changes.len()),
            "proof_dispatch_marker":dispatched,"initial_protection_observed":initial_protection,"outbox_exists":outbox.is_some(),"transaction":outbox.as_ref().map(|o|hex::encode(o.tx)),
            "candidate_sha256":outbox.as_ref().map(|o|hex::encode(Sha256::digest(&o.bytes))),"retained_output_count":outbox.as_ref().map(|o|o.outputs.len()),
            "retained_frame_count":frame_count,"retained_frames_sha256":frame_hashes,"owned_locked_note_count":owned_locks.len(),"owned_lock_digest":owned_lock_digest,"inputs":inputs}),
        )
    }
    /// Original-provider authentication/open may reconcile the same pending
    /// private publication. After that boundary, this diagnostic never queues
    /// an actor, proof, payment continuation, release or input retirement.
    fn diagnose_financial(&self, payment: usize, target: u64, preflight: bool) -> Check<()> {
        let sender = match payment {
            0 => 0,
            1 => 2,
            _ => return Err("DIAGNOSTIC_EXACT_TWO_OPERATIONS".into()),
        };
        let approval: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("operation-{payment}.json")),
                65536,
            )?),
            "DIAGNOSTIC_ORIGINAL_APPROVAL",
        )?;
        let command = approval["command"]
            .as_str()
            .ok_or("DIAGNOSTIC_OWNER_COMMAND")?;
        let config = self.config(sender, target, true)?;
        let mut owner = self.published(sender, &config)?;
        let operations = ck(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "DIAGNOSTIC_WORKFLOW",
        )?;
        need(
            operations.len() == 1
                && hex::encode(operations[0].command) == command
                && operations[0].delivery().payments() == self.payments(payment)?
                && operations[0].delivery().fee == if payment == 0 { 7 } else { 0 },
            "DIAGNOSTIC_EXACT_ORIGINAL_OPERATION",
        )?;
        let operation = &operations[0];
        let before = self.financial_observation(&mut owner, operation.native_command)?;
        let label = self.unused_label(if payment == 1 {
            "financial-state-onward"
        } else if preflight {
            "capacity-check"
        } else {
            "financial-state"
        })?;
        let record = self.root.join(format!("{label}-before.json"));
        save(
            &record,
            &json!({"scope":"original_provider_authenticated_open_may_reconcile_same_private_publication_then_financial_observation",
            "payment":payment,"owner_command":command,"quote_id":operation.delivery().quote_id,"observation":before,
            "new_actor_quote_confirmation_proof_release_or_input_retirement":false}),
        )?;
        if !preflight {
            return Ok(());
        }
        let services = self.services(&config)?;
        let result = services.preflight_full_workflow(
            &mut owner.wallet,
            operation.native_command,
            services.send_publication_bound(),
        );
        ck(
            owner.wallet.refresh_view(&mut owner.view),
            "DIAGNOSTIC_REFRESH_AFTER_PREFLIGHT",
        )?;
        let after = self.financial_observation(&mut owner, operation.native_command)?;
        need(
            [
                "intent_state",
                "send_request_exists",
                "proof_dispatch_marker",
                "initial_protection_observed",
                "outbox_exists",
                "transaction",
                "candidate_sha256",
                "retained_output_count",
                "retained_frame_count",
                "retained_frames_sha256",
                "inputs",
                "owned_locked_note_count",
                "owned_lock_digest",
            ]
            .iter()
            .all(|key| before[*key] == after[*key]),
            "DIAGNOSTIC_PREFLIGHT_PRESERVES_FINANCIAL_OBLIGATIONS",
        )?;
        let capacity = match &result {
            Ok(p) => {
                json!({"status":"PASS","service_credit_authorization_verified":p.service_credit_authorization_verified,
                "native_publications_observed":p.native_publications_observed,"native_publications_planned":p.native_publications_planned,
                "sender_members_upper":p.sender_members_upper,"sender_sets_upper":p.sender_sets_upper,"sender_bytes_upper":p.sender_bytes_upper.to_string(),
                "recipient_members":p.recipient_members,"recipient_bytes":p.recipient_bytes.to_string(),"completion_reserve":p.completion_reserve.to_string()})
            }
            Err(error) => json!({"status":"FAIL","class":error.to_string()}),
        };
        save(
            &self.root.join(format!("{label}-after.json")),
            &json!({"scope":"ordinary_existing_capacity_preflight_only_no_actor_or_financial_dispatch",
            "before_record":record,"capacity":capacity,"observation":after,"financial_obligations_unchanged":true}),
        )?;
        ck(result.map(|_| ()), "DIAGNOSTIC_CAPACITY_PREFLIGHT")
    }
    /// Refresh only the original O candidate's complete provider protection.
    /// The checked result is dropped: no initial marker, ESCAPE or release is
    /// selected, and no proof or actor work is created by this phase.
    fn diagnose_onward_protection(&self, target: u64) -> Check<()> {
        let approval: Value = ck(
            serde_json::from_slice(&read(&self.root.join("operation-1.json"), 65536)?),
            "PROTECTION_ORIGINAL_ONWARD_APPROVAL",
        )?;
        let command = approval["command"]
            .as_str()
            .ok_or("PROTECTION_ORIGINAL_OWNER_COMMAND")?;
        let config = self.config(2, target, true)?;
        let mut owner = self.published(2, &config)?;
        let operations = ck(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "PROTECTION_ORIGINAL_WORKFLOW",
        )?;
        need(
            operations.len() == 1
                && hex::encode(operations[0].command) == command
                && operations[0].delivery().payments() == self.payments(1)?
                && operations[0].delivery().fee == 0,
            "PROTECTION_EXACT_ORIGINAL_O",
        )?;
        let operation = &operations[0];
        let before = self.financial_observation(&mut owner, operation.native_command)?;
        need(
            before["intent_state"] == "proved"
                && before["proof_dispatch_marker"] == true
                && before["outbox_exists"] == true
                && before["retained_output_count"] == 4
                && before["retained_frame_count"] == 4
                && before["inputs"].as_array().is_some_and(|inputs| {
                    inputs.len() == 2 && inputs.iter().all(|input| input["locked"] == true)
                }),
            "PROTECTION_ONLY_EXACT_RETAINED_SIGNED_O",
        )?;
        let label = self.unused_label("protection-check-onward")?;
        save(
            &self.root.join(format!("{label}-before.json")),
            &json!({"scope":"original_provider_authenticated_open_then_original_O_protection_only",
            "owner_command":command,"quote_id":operation.delivery().quote_id,"observation":before,
            "proof_dispatch_release_escape_or_new_command_invoked":false}),
        )?;
        let services = self.services(&config)?;
        let (_authority, job, _initial_observed) = match services.prepare_retained_protection(
            &mut owner.wallet,
            &mut owner.view,
            operation,
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                let class = error.to_string();
                save(
                    &self.root.join(format!("{label}-after.json")),
                    &json!({"status":"FAIL","stage":"retained_prepare","class":class,
                    "after_observation":"guarded/reopen_required","financial_mutation_status":"unknown_until_fresh_authenticated_reopen",
                    "proof_dispatch_release_escape_or_new_command_invoked":false}),
                )?;
                return Err(format!("PROTECTION_RETAINED_PREPARE_{class}"));
            }
        };
        let result = job.run();
        let (passed, class) = match &result {
            Ok(checked) => (
                checked.command() == operation.native_command,
                "checked_original_protection".to_owned(),
            ),
            Err(error) => (false, error.to_string()),
        };
        // ProtectionJob owns no wallet handle; it can upload original objects
        // and authenticate current coverage, but cannot commit financial rows.
        let after = match self.financial_observation(&mut owner, operation.native_command) {
            Ok(after) => after,
            Err(error) => {
                save(
                    &self.root.join(format!("{label}-after.json")),
                    &json!({"status":"FAIL","stage":"post_run_observation","class":class,
                    "observation_error":error,"after_observation":"guarded/reopen_required",
                    "financial_mutation_status":"unknown_until_fresh_authenticated_reopen",
                    "proof_dispatch_release_escape_or_new_command_invoked":false}),
                )?;
                return Err(format!("PROTECTION_RUN_{class}_AFTER_OBSERVATION_GUARDED"));
            }
        };
        let unchanged = before == after;
        save(
            &self.root.join(format!("{label}-after.json")),
            &json!({"scope":"original_candidate_upload_and_challenged_protection_only_checked_result_dropped",
            "status":if passed {"PASS"} else {"FAIL"},"stage":"protection_job","class":class,"observation":after,
            "original_candidate_frames_inputs_marker_locks_generation_head_unchanged":unchanged,
            "proof_dispatch_release_escape_or_new_command_invoked":false}),
        )?;
        drop(result);
        need(unchanged, "PROTECTION_DIAGNOSTIC_FINANCIAL_STATE_CHANGED")?;
        need(passed, &format!("PROTECTION_JOB_{class}"))
    }
    /// Exercise only normal preparation of the exact accepted operation. A
    /// returned proof intent is dropped before any dispatch marker or WorkJob.
    fn diagnose_preparation(&self, target: u64) -> Check<()> {
        let approval: Value = ck(
            serde_json::from_slice(&read(&self.root.join("operation-0.json"), 65536)?),
            "PREPARATION_ORIGINAL_APPROVAL",
        )?;
        let command = approval["command"]
            .as_str()
            .ok_or("PREPARATION_OWNER_COMMAND")?;
        let config = self.config(0, target, true)?;
        let mut owner = self.published(0, &config)?;
        let operations = ck(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "PREPARATION_WORKFLOW",
        )?;
        need(
            operations.len() == 1
                && hex::encode(operations[0].command) == command
                && operations[0].delivery().payments() == self.payments(0)?
                && operations[0].delivery().fee == 7,
            "PREPARATION_EXACT_ACCEPTED_M",
        )?;
        let operation = &operations[0];
        let before = self.financial_observation(&mut owner, operation.native_command)?;
        need(
            before["intent_state"] == "missing"
                && before["send_request_exists"] == false
                && before["proof_dispatch_marker"] == false
                && before["outbox_exists"] == false
                && before["retained_frame_count"] == 0,
            "PREPARATION_ONLY_UNRESERVED_UNDISPATCHED_ACCEPTED_OPERATION",
        )?;
        let label = self.unused_label("preparation-check")?;
        save(
            &self.root.join(format!("{label}-before.json")),
            &json!({"scope":"original_provider_authenticated_open_then_one_normal_begin_of_exact_accepted_M",
            "owner_command":command,"quote_id":operation.delivery().quote_id,"observation":before}),
        )?;
        let context = owner.view.context();
        let worker = self.role("contact")?;
        let contact = crate::pndr_contact_runtime::ContactRuntime {
            own_root: hash(
                config["own_contact_root_hex"]
                    .as_str()
                    .ok_or("PREPARATION_OWN_ROOT")?,
            )?,
            change_root: hash(
                config["own_change_root_hex"]
                    .as_str()
                    .ok_or("PREPARATION_CHANGE_ROOT")?,
            )?,
            context: cec_crypto::pndr_contacts::RequestContext {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: owner.view.genesis_hash(),
            },
            worker: ck(
                crate::pndr_send_contact::PinnedContactWorker::pin(
                    &worker.path,
                    hash(&worker.sha256_hex)?,
                ),
                "PREPARATION_CONTACT_WORKER",
            )?,
        };
        let services = self.services(&config)?;
        let result = contact.begin_confirmed(
            &mut owner.wallet,
            &mut owner.view,
            operation,
            ck(services.trusted_now(), "PREPARATION_CAPTURED_TIME")?,
        );
        let (prepared, class) = match &result {
            Ok(crate::wallet_v2::pndr_send::PndrBegin::Proof(_)) => {
                (true, "prepared_undispatched".to_owned())
            }
            Ok(crate::wallet_v2::pndr_send::PndrBegin::Retained) => {
                (false, "unexpected_retained".to_owned())
            }
            Err(error) => (false, error.to_string()),
        };
        drop(result);
        if !prepared {
            // A failed commit can poison this very handle while retaining a
            // complete or incomplete same-publication obligation. Preserve
            // the original error; only a fresh authenticated open may resolve
            // and observe the selected financial state afterward.
            save(
                &self.root.join(format!("{label}-after.json")),
                &json!({
                "scope":"one_normal_begin_confirmed_no_workjob_dispatch_mark_proof_or_release",
                "status":"FAIL","class":class,"after_observation":"guarded/reopen_required",
                "financial_mutation_status":"unknown_until_fresh_authenticated_reopen",
                "required_next_phase":"financial-state","atomic_current_contact_floors_may_advance":true}),
            )?;
            return Err(format!("PREPARATION_NORMAL_BEGIN_{class}"));
        }
        ck(
            owner.wallet.refresh_view(&mut owner.view),
            "PREPARATION_REFRESH_SELECTED_VIEW",
        )?;
        let after = self.financial_observation(&mut owner, operation.native_command)?;
        let undispatched = after["proof_dispatch_marker"] == false
            && after["outbox_exists"] == false
            && after["retained_frame_count"] == 0;
        let complete = after["intent_state"] == "prepared"
            && after["send_request_exists"] == true
            && after["inputs"].as_array().is_some_and(|inputs| {
                !inputs.is_empty() && inputs.iter().all(|input| input["locked"] == true)
            });
        save(
            &self.root.join(format!("{label}-after.json")),
            &json!({"scope":"one_normal_begin_confirmed_no_workjob_dispatch_mark_proof_or_release",
            "status":"PASS","class":class,"observation":after,
            "no_dispatch_outbox_or_frames":undispatched,"complete_original_reservation":complete,
            "atomic_current_contact_floors_may_advance":true}),
        )?;
        need(
            undispatched && complete,
            "PREPARATION_PARTIAL_OR_DISPATCHED_OBLIGATION",
        )?;
        Ok(())
    }
    /// One owner approval and proof per monetary transaction. The explicit
    /// continuation branch can only select the exact durable command retained
    /// by the original invocation; it never quotes, confirms or replaces it.
    fn send(&self, payment: usize, target: u64, continuation: bool) -> Check {
        let sender = if payment == 0 { 0 } else { 2 };
        let legs = self.payments(payment)?;
        let fee = if payment == 0 { 7 } else { 0 };
        let path = self.root.join(format!("operation-{payment}.json"));
        need(
            path.exists() == continuation,
            "EXPLICIT_SAME_OPERATION_CONTINUATION_REQUIRED",
        )?;
        let ordinal = if continuation {
            (1u32..=256)
                .find(|n| {
                    !self
                        .root
                        .join(format!("send-{payment}-continue-{n}-actor.json"))
                        .exists()
                })
                .ok_or("CONTINUATION_CAPTURE_LIMIT")?
        } else {
            0
        };
        let label = self.unused_label(&if continuation {
            format!("send-{payment}-continue-{ordinal}")
        } else {
            format!("send-{payment}")
        })?;
        let refusal = self.root.join("protection-later-recipient-refusal.json");
        let withhold = if payment == 0 && !refusal.exists() {
            Some(TestEnvironment::set(
                "CEC_NAM_PAYMENTS_WITHHOLD_LATER_RECIPIENT",
                &refusal,
            ))
        } else {
            None
        };
        self.actor(sender, target, true, &label, |client, actor| {
            let (command, retained) = if continuation {
                let old: Value = ck(serde_json::from_slice(&read(&path, 65536)?), "RETAINED_APPROVAL")?;
                let command = old["command"].as_str().ok_or("RETAINED_COMMAND")?.to_owned();
                let retained = ck(client.load(old["local_request_id"].as_str().ok_or("RETAINED_REQUEST")?), "RELOAD_CONFIRMATION")?;
                need(retained.request_sha256_hex() == old["request_sha256"].as_str().ok_or("RETAINED_HASH")?, "EXACT_RETAINED_CONFIRMATION")?;
                // A retained but never attempted confirmation may make its one
                // original delivery. Any durable attempt record, including an
                // Unknown receipt, selects only the explicit Continue API.
                let receipt = ck(client.receipt_file(&retained), "ORIGINAL_RECEIPT_PATH")?;
                let reply = match std::fs::symlink_metadata(receipt) {
                    Ok(_) => ck(client.continue_original_contact_payment(&retained), "EXPLICIT_CONTINUE_ORIGINAL")?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => ck(client.deliver_once(&retained), "DELIVER_UNATTEMPTED_ORIGINAL_ONCE")?,
                    Err(_) => return Err("ORIGINAL_ATTEMPT_OBSERVATION_FAILED".into()),
                };
                need(matches!(reply.status, ResponseStatus::Accepted|ResponseStatus::Observed|ResponseStatus::Deferred|ResponseStatus::Unknown), "CONTINUE_STATUS")?;
                if let Some(response) = reply.contact_payment {
                    let Response::Operation {operation} = response else {return Err("CONTINUE_OPERATION_RESPONSE".into())};
                    need(operation.command_id.as_deref() == Some(command.as_str()) && operation.legs == legs && operation.fee == Some(fee), "CONTINUE_WHOLE_ORIGINAL_OPERATION")?;
                }
                (command, retained)
            } else {
                let quote_command = Command::Quote {legs: legs.clone(), fee, memo: "current native mixed payment journey".into(), request_id: None};
                let end = Instant::now() + Duration::from_secs(30);
                let response = loop {
                    match client.contact_payment(quote_command.clone()) {
                        Ok(response) => break response,
                        Err(ClientError::UnknownQueryOriginal) if Instant::now() < end => std::thread::sleep(Duration::from_millis(200)),
                        Err(error) => return Err(format!("OWNER_QUOTE_{error}")),
                    }
                };
                need(response.valid_for(&quote_command), "WHOLE_QUOTE_COMMAND")?;
                let Response::Quote {quote} = response else {return Err("QUOTE_RESPONSE".into())};
                let context = self.genesis.ledger().context();
                need(quote.payments() == legs && quote.fee == fee
                    && quote.network_hex == hex::encode(context.network)
                    && quote.config_hex == hex::encode(context.config)
                    && quote.profile_hex == hex::encode(context.profile)
                    && quote.genesis_hex == hex::encode(self.genesis.ledger().genesis_hash()), "WHOLE_CURRENT_QUOTE")?;
                let command = ck(client.new_contact_command_id(), "COMMAND_ID")?;
                let retained = ck(client.retain_contact_confirmation(command.clone(), quote.clone()), "RETAIN_CONFIRMATION")?;
                for changed in 0..3 {
                    let mut altered = quote.clone();
                    match changed {
                        0 => altered.legs.last_mut().ok_or("LATE_LEG")?.payment.amount += 1,
                        1 => altered.legs.swap(0, legs.len()-1),
                        _ => altered.fee += 1,
                    }
                    need(client.retain_contact_confirmation(command.clone(), altered).is_err(), "CHANGED_RETAINED_APPROVAL_REFUSED")?;
                }
                let displayed_debits = quote.debits().ok_or("EXACT_DISPLAYED_DEBITS")?.into_iter()
                    .map(|(asset,amount)| (asset,amount.to_string())).collect::<Vec<_>>();
                save(&path, &json!({"command":command,"local_request_id":retained.local_request_id(),
                    "request_sha256":retained.request_sha256_hex(),"legs":legs,"debits":displayed_debits,"fee":fee.to_string()}))?;
                let reply = ck(client.deliver_once(&retained), "CONFIRM_ONCE")?;
                need(matches!(reply.status, ResponseStatus::Accepted|ResponseStatus::Observed|ResponseStatus::Deferred|ResponseStatus::Unknown), "CONFIRM_STATE")?;
                if let Some(response) = reply.contact_payment {
                    need(response.valid_for(&Command::Confirm {command_id:command.clone(),quote:quote.clone()}), "CONFIRM_EXACT_OPERATION_RESPONSE")?;
                }
                need(matches!(client.deliver_once(&retained), Err(ClientError::AlreadyAttempted)), "NO_SECOND_CONFIRMATION_DELIVERY")?;
                (command, retained)
            };
            let end = Instant::now() + Duration::from_secs(1800);
            loop {
                need(!actor.is_finished() && Instant::now() < end, "SEND_OBSERVATION_DEADLINE")?;
                if let Ok(response) = client.query_original(&retained) {
                    if let Some(Response::Operation {operation}) = response.contact_payment {
                        need(operation.command_id.as_deref() == Some(command.as_str()) && operation.legs == legs && operation.fee == Some(fee), "WHOLE_OPERATION_BINDING")?;
                        if let Some(tx) = operation.transaction_id_hex {
                            let address = ck(self.manifest["validators"][sender]["api_address"].as_str().ok_or("API_ADDRESS")?.parse(), "API_ADDRESS")?;
                            if let Ok(reply) = cec_api::http::post_blocking(address, &cec_api::Request::GetPaymentStatus {tx_id_hex:tx.clone()}, 65536, Duration::from_secs(3)) {
                                if reply.into_result().is_ok_and(|data| data["status"] == "CHECKPOINTED") {
                                    save(&self.root.join(format!("submitted-{payment}.json")), &json!({"command":command,"transaction":tx,"scope":"node_hint_authenticated_receipt_follows"}))?;
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })?;
        drop(withhold);
        self.inspect_retained(payment, target)
    }
    /// Complete private evidence after a settled send observer returned. This
    /// route performs only authenticated retained reads and Query on reopen;
    /// it cannot quote, confirm, Continue, prove, seal or release a payment.
    fn inspect_retained(&self, payment: usize, previous_height: u64) -> Check {
        need(
            self.root
                .join(format!("submitted-{payment}.json"))
                .is_file(),
            "INSPECT_ONLY_AFTER_RETAINED_SUBMISSION",
        )?;
        self.capture_outbox(
            payment,
            previous_height,
            &format!("send-{payment}-retained"),
        )?;
        if !self
            .root
            .join(format!("send-{payment}-reopen-retained.json"))
            .exists()
        {
            self.reopen(payment, previous_height)?;
        }
        Ok(())
    }
    fn reopen(&self, payment: usize, target: u64) -> Check {
        let sender = if payment == 0 { 0 } else { 2 };
        let path = self.root.join(format!("operation-{payment}.json"));
        let operation: Value = ck(
            serde_json::from_slice(&read(&path, 65536)?),
            "REOPEN_OPERATION",
        )?;
        let submitted: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("submitted-{payment}.json")),
                65536,
            )?),
            "REOPEN_SUBMITTED",
        )?;
        let legs = self.payments(payment)?;
        let label = self.unused_label(&format!("send-{payment}-reconnect"))?;
        self.actor(sender, target, true, &label, |client, actor| {
            let retained = ck(
                client.load(
                    operation["local_request_id"]
                        .as_str()
                        .ok_or("REOPEN_REQUEST")?,
                ),
                "REOPEN_RETAINED_CLIENT",
            )?;
            need(
                retained.request_sha256_hex()
                    == operation["request_sha256"].as_str().ok_or("REOPEN_HASH")?,
                "EXACT_CLIENT_BYTES_REOPEN",
            )?;
            let end = Instant::now() + Duration::from_secs(120);
            loop {
                need(
                    !actor.is_finished() && Instant::now() < end,
                    "REOPEN_QUERY_DEADLINE",
                )?;
                if let Ok(response) = client.query_original(&retained) {
                    if let Some(Response::Operation {
                        operation: observed,
                    }) = response.contact_payment
                    {
                        need(
                            observed.command_id.as_deref() == operation["command"].as_str()
                                && observed.legs == legs
                                && observed.transaction_id_hex.as_deref()
                                    == submitted["transaction"].as_str(),
                            "WHOLE_REOPEN_ASSOCIATION",
                        )?;
                        return Ok(());
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })?;
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("{label}-actor.json")),
                65536,
            )?),
            "REOPEN_REPORT",
        )?;
        need(
            report["proof_jobs_started"] == 0 && report["network_jobs_started"] == 0,
            "QUERY_REOPEN_CREATES_NO_WORK",
        )?;
        self.capture_outbox(payment, target, &format!("send-{payment}-reopen-retained"))?;
        need(
            read(
                &self.root.join(format!("send-{payment}-retained.json")),
                65536,
            )? == read(
                &self
                    .root
                    .join(format!("send-{payment}-reopen-retained.json")),
                65536,
            )?,
            "EXACT_OUTBOX_FRAMES_INPUTS_REOPEN",
        )
    }
    fn capture_outbox(&self, n: usize, target: u64, label: &str) -> Check {
        let sender = if n == 0 { 0 } else { 2 };
        let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
        let operations = ck(
            owner
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "WORKFLOW_OPERATIONS",
        )?;
        need(operations.len() == 1, "EXACT_ONE_OPERATION")?;
        let operation = &operations[0];
        let row = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "OUTBOX_READ",
        )?
        .ok_or("OUTBOX_MISSING")?;
        let request = ck(
            owner
                .wallet
                .store
                .pndr_send_request(&operation.native_command),
            "REQUEST_READ",
        )?
        .ok_or("REQUEST_MISSING")?;
        let intent = ck(
            owner.wallet.store.intent_data(&operation.native_command),
            "INTENT_READ",
        )?;
        let frames = ck(
            owner.wallet.store.pndr_frames(&operation.native_command),
            "FRAMES_READ",
        )?
        .ok_or("FRAMES_MISSING")?;
        need(
            row.outputs.len() == if n == 0 { 7 } else { 4 } && frames.len() == row.outputs.len(),
            "ALL_REAL_OUTPUTS_RETAINED",
        )?;
        let payloads=row.outputs.iter().map(|output|{
            let p=ck(cec_nam::private::Payload::decode(&output.payload),"PAYLOAD_READ")?;
            Ok(json!({"index":p.output_index,"commitment":hex::encode(ck(p.opening.commitment(),"OUTPUT_COMMITMENT")?.bytes()),"asset":hex::encode(p.opening.asset),"amount":p.opening.amount.to_string(),"role":output.role,"leg":output.leg}))
        }).collect::<Check<Vec<_>>>()?;
        save(
            &self.root.join(format!("{label}.json")),
            &json!({"command":hex::encode(operation.command),"native_command":hex::encode(operation.native_command),"transaction":hex::encode(row.tx),"candidate_sha256":hex::encode(Sha256::digest(&row.bytes)),"frames_sha256":frames.iter().map(|f|hex::encode(Sha256::digest(&f.note))).collect::<Vec<_>>(),"inputs":intent.inputs.iter().map(hex::encode).collect::<Vec<_>>(),"legs":request.legs.iter().map(|l|json!({"asset":hex::encode(l.asset),"amount":l.amount.to_string()})).collect::<Vec<_>>(),"fee":request.fee.to_string(),"changes":request.changes.iter().map(|(a,n)|json!({"asset":hex::encode(a),"amount":n.to_string()})).collect::<Vec<_>>(),"outputs":payloads}),
        )
    }
    fn observe(&self, n: usize, target: u64, label: &str) -> Check {
        self.observe_named(n, target, label, label)
    }
    fn observe_named(
        &self,
        n: usize,
        target: u64,
        actor_label: &str,
        snapshot_label: &str,
    ) -> Check {
        self.observe_actor(n, target, actor_label)?;
        self.snapshot(n, target, snapshot_label)
    }
    fn observe_actor(&self, n: usize, target: u64, actor_label: &str) -> Check {
        if self.protected_swaps_journey() {
            return self.s09_observe_actor(n, target, actor_label);
        }
        // Current S08/S09 history reconciliation can finish multiple durable
        // publications before import. Reuse the prospectively selected phase
        // allowance; the supervisor still enforces its earlier outer deadline.
        let observation_seconds =
            if self.root == Path::new(FRESH_SUPPLY_ROOT) || self.recovery_journey() {
                self.input["native_ready_parent_seconds"]
                    .as_u64()
                    .filter(|seconds| *seconds == 7200)
                    .ok_or("FRESH_PROSPECTIVE_OBSERVATION_TIMEOUT_REQUIRED")?
            } else {
                900
            };
        // Startup, history reconciliation, import and duplicate discovery all
        // consume this one original observation window without renewing it.
        let end = if self.monetary_journey() {
            fees::phase_deadline()?
        } else {
            Instant::now() + Duration::from_secs(observation_seconds)
        };
        self.actor_until(
            n,
            target,
            false,
            &self.unused_label(actor_label)?,
            Some(end),
            None,
            |client, actor| {
                let mut discovered = false;
                loop {
                    need(
                        !actor.is_finished(),
                        "AUTHENTICATED_IMPORT_ACTOR_TERMINATED",
                    )?;
                    need(Instant::now() < end, "AUTHENTICATED_IMPORT_DEADLINE")?;
                    // Ordinary discovery advances the authenticated history target;
                    // waiting for that target before queuing discovery would deadlock.
                    if !discovered {
                        if let Ok(reply) = client.discover_contact_payments(api::MAX_ACTIVITY) {
                            if reply.status == ResponseStatus::Observed
                                && matches!(reply.contact_payment, Some(Response::Discovery { .. }))
                            {
                                discovered = true;
                            }
                        }
                    }
                    if discovered {
                        if let Ok(status) = client.status_details() {
                            need(
                                !status.seed_only_guard && !status.contradiction_guard,
                                "OWNER_GUARDS",
                            )?;
                            if status.verified_height == target {
                                break;
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                // NAM's own qualification exercises duplicate discovery. S06
                // and S05 retain the authenticated intake above and their exact
                // payout, spent-note and final accounting checks.
                if n == 1
                    && !cec_core::pndr_dpos_s06_binding::is_fixture_root(&self.root)
                    && !self.s05_journey()
                    && !self.swaps_s06_journey()
                    && !self.swaps_s08_journey()
                    && !self.swaps_s07_journey()
                    && !self.swaps_s09_journey()
                {
                    loop {
                        need(!actor.is_finished(), "DEDUP_DISCOVERY_ACTOR_TERMINATED")?;
                        need(Instant::now() < end, "DEDUP_DISCOVERY_DEADLINE")?;
                        if let Ok(reply) = client.discover_contact_payments(api::MAX_ACTIVITY) {
                            if reply.status == ResponseStatus::Observed {
                                if let Some(Response::Discovery { new_payments, .. }) =
                                    reply.contact_payment
                                {
                                    need(new_payments == 0, "DUPLICATE_DISCOVERY_NO_CREDIT")?;
                                    break;
                                }
                            }
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
                Ok(())
            },
        )
    }
    fn snapshot(&self, n: usize, target: u64, label: &str) -> Check {
        let mut owner = self.published(n, &self.config(n, target, false)?)?;
        self.snapshot_with_owner(n, target, label, &mut owner)
    }
    fn snapshot_with_owner(&self, n: usize, target: u64, label: &str, owner: &mut Owner) -> Check {
        save(
            &self.root.join(format!("{label}-snapshot.json")),
            &self.snapshot_value_with_owner(n, target, label, owner)?,
        )
    }
    fn snapshot_value_with_owner(
        &self,
        n: usize,
        target: u64,
        label: &str,
        owner: &mut Owner,
    ) -> Check<Value> {
        need(
            owner.view.height() == target,
            "CURRENT_AUTHENTICATED_HEIGHT",
        )?;
        // S12's three unspent incoming O notes belong to Alice. Bob has spent
        // his original receipts; his live O changes are sender-completion rows.
        let revisit_label = if self.s12_journey() {
            "final-0"
        } else {
            "final-1"
        };
        let completed_import_revisits = if label == revisit_label {
            let count = ck(
                owner.wallet.store.pndr_test_revisit_completed_imports(),
                "COMPLETED_IMPORT_REVISITS_UNCHANGED",
            )?;
            need(count >= 2, "MULTIPLE_ACTUAL_COMPLETED_IMPORT_REVISITS")?;
            // The helper's retained PASS trace records its actual S12 count.
            // Preserve the already-collected S12 snapshot bytes on continuation.
            (!self.s12_journey()).then_some(count)
        } else {
            None
        };
        let registry = ck(owner.view.nam_registry(), "AUTHENTICATED_CURRENT_REGISTRY")?;
        if !self.supply_journey() && !self.monetary_journey() {
            need(
                &registry == self.genesis.ledger().registry(),
                "AUTHENTICATED_REGISTRY_UNCHANGED",
            )?;
        }
        let native = registry.native();
        let tokens = registry.tokens().values().map(|token| {
            let (policy,cap) = match token.policy {
                cec_nam::supply::SupplyPolicy::LifetimeCap(cap) => ("lifetime_cap",Some(cap.to_string())),
                cec_nam::supply::SupplyPolicy::IssuerManaged => ("issuer_managed",None),
            };
            Ok(json!({"asset":hex::encode(token.asset),"precision":token.precision,"issuer":hex::encode(token.issuer),
                "policy":policy,"lifetime_cap":cap,"lifetime_issued":token.lifetime_issued.to_string(),
                "burned":token.burned.to_string(),"outstanding":ck(token.outstanding(),"TOKEN_OUTSTANDING")?.to_string(),
                "authority_nonce":token.authority_nonce.to_string()}))
        }).collect::<Check<Vec<_>>>()?;
        let supplies = json!({"records_sha256":hex::encode(Sha256::digest(ck(registry.encode_records(),"REGISTRY_RECORDS")?)),
            "unchanged_from_authenticated_genesis":&registry==self.genesis.ledger().registry(),"native":{"precision":native.precision,
            "genesis_issued":native.genesis_issued.to_string(),"future_issued":native.future_issued.to_string(),
            "burned":native.burned.to_string(),"eligible_rewards":native.eligible_rewards.to_string()},"tokens":tokens});
        let genesis_preservation = if self.s12_journey() && label == "final-0" {
            let original = self.genesis.ledger().descriptor().nam_genesis();
            let original_commitment_count = original.commitments().len();
            need(
                original_commitment_count > 0,
                "S12_AUTHENTICATED_GENESIS_COMMITMENTS_REQUIRED",
            )?;
            for (position, commitment) in original.commitments().iter().enumerate() {
                need(
                    ck(
                        owner.view.commitment(position as u64),
                        "S12_GENESIS_COMMITMENT",
                    )? == commitment.bytes(),
                    "S12_ORIGINAL_GENESIS_COMMITMENT_UNCHANGED",
                )?;
            }
            Some(
                json!({"original_commitments_unchanged":original_commitment_count,"scope":"exact original authenticated commitment prefix"}),
            )
        } else if label == "final-0"
            || self.recovery_journey()
                && label.starts_with("recovery-alice-")
                && self.root.join("recovery-operation-o.json").exists()
        {
            let seed = zeroize::Zeroizing::new(read(&self.root.join("reserve-seed"), 32)?);
            let seed: &[u8; 32] = seed
                .as_slice()
                .try_into()
                .map_err(|_| "RESERVE_SEED_LENGTH")?;
            let secret =
                zeroize::Zeroizing::new(ck(crate::nam_spending_secret(seed), "RESERVE_SECRET")?);
            let reserve_owner = ck(cec_nam::note::owner(secret.field()), "RESERVE_OWNER")?;
            let genesis = self.genesis.ledger().descriptor().nam_genesis();
            need(
                genesis.commitments().len() == 8,
                "COMPLETE_EIGHT_GENESIS_ALLOCATIONS",
            )?;
            let mut rows = Vec::new();
            let mut reserve_count = 0usize;
            for (position, commitment) in genesis.commitments().iter().enumerate() {
                need(
                    ck(
                        owner.view.commitment(position as u64),
                        "AUTHENTICATED_GENESIS_COMMITMENT",
                    )? == commitment.bytes(),
                    "ORIGINAL_GENESIS_COMMITMENT_UNCHANGED",
                )?;
                let opening = ck(genesis.opening(position), "GENESIS_OPENING")?;
                let reserve = opening.owner.field() == reserve_owner;
                if reserve {
                    let nf = ck(opening.nullifier(secret.field()), "RESERVE_NULLIFIER")?.bytes();
                    need(
                        ck(owner.view.spend(&nf), "RESERVE_SPENT_STATE")?.is_none(),
                        "UNTOUCHED_RESERVE_ALLOCATION_UNSPENT",
                    )?;
                    reserve_count += 1;
                }
                rows.push(json!({"position":position,"commitment":hex::encode(commitment.bytes()),"asset":hex::encode(opening.asset),"amount":opening.amount.to_string(),"reserve":reserve,"reserve_unspent_unsealed":reserve.then_some(true)}));
            }
            need(reserve_count == 5, "ALL_FIVE_UNTOUCHED_RESERVE_ALLOCATIONS")?;
            Some(
                json!({"original_commitments_unchanged":8,"reserve_allocations_unspent_unsealed":reserve_count,"allocations":rows}),
            )
        } else {
            None
        };
        let notes = ck(owner.wallet.store.nam_notes(None, 128), "CURRENT_NOTES")?;
        let mut balances = std::collections::BTreeMap::<String, u128>::new();
        let mut rows = Vec::new();
        for note in notes {
            let opening = ck(note.opening(), "CURRENT_OPENING")?;
            let spent = ck(owner.view.spend(&note.nullifier), "CURRENT_SPEND")?.is_some();
            let locked = ck(
                owner.wallet.store.lock_data(&note.nullifier),
                "CURRENT_LOCK",
            )?
            .is_some();
            let eligible = owner
                .wallet
                .pndr_eligible(&mut owner.view, note.nullifier)
                .is_ok();
            need(eligible == (!spent && !locked), "CURRENT_NOTE_ELIGIBILITY")?;
            if eligible {
                *balances.entry(hex::encode(opening.asset)).or_default() +=
                    u128::from(opening.amount);
            }
            rows.push(json!({"origin":hex::encode(note.origin),"index":note.output_index,"position":note.position,"commitment":hex::encode(note.commitment),"nullifier":hex::encode(note.nullifier),"asset":hex::encode(opening.asset),"amount":opening.amount.to_string(),"internal":note.internal,"spent":spent,"locked":locked,"eligible":eligible}));
        }
        Ok(
            json!({"height":target,"owner":NAMES[n],"private_generation":owner.wallet.store.generation(),"state_hash":hex::encode(owner.view.state_hash()),"tree_root":hex::encode(owner.view.root()),"tree_size":owner.view.tree_size(),"payment_count":owner.view.payment_count(),"balances":balances.iter().map(|(a,n)|(a,n.to_string())).collect::<std::collections::BTreeMap<_,_>>(),"fee_holding":ck(owner.view.collected_fees(),"CONSERVed_FEES")?.to_string(),"supplies":supplies,"genesis_preservation":genesis_preservation,"completed_import_revisits_unchanged":completed_import_revisits,"notes":rows}),
        )
    }
    fn initial(&self) -> Check {
        if supply_root(&self.root) {
            let registry = self.genesis.ledger().registry();
            need(
                !registry.tokens().contains_key(&[3; 32])
                    && !registry.tokens().contains_key(&[4; 32]),
                "POSTGENESIS_C_D_ABSENT",
            )?;
            let keys = self.supply_keys()?;
            need(
                registry.admission_key()
                    == hash(keys["admission"].as_str().ok_or("SELECTED_ADMISSION")?)?,
                "PUBLIC_ADMISSION_ANCHOR_FIXED_BEFORE_GENESIS",
            )?;
        }
        let token = self.input["token_hex"].as_str().ok_or("TOKEN_ID")?;
        for n in 0..3 {
            self.snapshot(n, 1, &format!("initial-{n}"))?;
            let row: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("initial-{n}-snapshot.json")),
                    65536,
                )?),
                "INITIAL_SNAPSHOT",
            )?;
            let amount = |asset: &str| {
                row["balances"][asset]
                    .as_str()
                    .unwrap_or("0")
                    .parse::<u128>()
                    .map_err(|_| "BALANCE_DECIMAL".to_owned())
            };
            need(
                amount(token)? == if n == 0 { 700 } else { 0 }
                    && amount(&"00".repeat(32))?
                        == if n == 0 {
                            1000
                        } else if self.s12_journey() && n == 2 {
                            100
                        } else {
                            0
                        }
                    && amount(&"02".repeat(32))? == if n == 0 { 900 } else { 0 }
                    && row["fee_holding"] == "0",
                "EXACT_AUTHENTICATED_INITIAL_FUNDING",
            )?;
            if n > 0 && !(self.s12_journey() && n == 2) {
                need(
                    row["notes"]
                        .as_array()
                        .is_some_and(|notes| notes.is_empty()),
                    "RECIPIENT_BEGINS_WITHOUT_INJECTED_NOTES",
                )?;
            }
        }
        Ok(())
    }

    fn accounting(&self, target: u64) -> Check {
        let a = self.input["token_hex"].as_str().ok_or("TOKEN_A")?;
        let b = self.input["token_b_hex"].as_str().ok_or("TOKEN_B")?;
        let cec = hex::encode(cec_nam::note::NATIVE);
        let mut snapshots = Vec::new();
        for (n, native, token_a, token_b) in [
            (0, 893u128, 350u128, 650u128),
            (1, 100, 260, 100),
            (2, 0, 90, 150),
        ] {
            self.snapshot(n, target, &format!("final-{n}"))?;
            let row: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("final-{n}-snapshot.json")),
                    65536,
                )?),
                "FINAL_SNAPSHOT",
            )?;
            let amount = |asset: &str| {
                row["balances"][asset]
                    .as_str()
                    .unwrap_or("0")
                    .parse::<u128>()
                    .map_err(|_| "FINAL_AMOUNT".to_owned())
            };
            need(
                amount(&cec)? == native
                    && amount(a)? == token_a
                    && amount(b)? == token_b
                    && row["fee_holding"] == "7"
                    && row["payment_count"] == 2
                    && row["tree_size"] == 19,
                "EXACT_FINAL_AUTHENTICATED_RECONCILIATION",
            )?;
            snapshots.push(row);
        }
        need(
            snapshots
                .iter()
                .all(|row| row["state_hash"] == snapshots[0]["state_hash"]),
            "ALL_OWNERS_SAME_AUTHENTICATED_STATE",
        )?;
        let initial: Value = ck(
            serde_json::from_slice(&read(&self.root.join("initial-0-snapshot.json"), 65536)?),
            "INITIAL_SUPPLY_SNAPSHOT",
        )?;
        need(
            snapshots
                .iter()
                .all(|row| row["supplies"] == initial["supplies"])
                && snapshots[0]["genesis_preservation"]["original_commitments_unchanged"] == 8
                && snapshots[0]["genesis_preservation"]["reserve_allocations_unspent_unsealed"]
                    == 5,
            "UNCHANGED_REGISTERED_SUPPLIES_AND_UNTOUCHED_ALLOCATIONS",
        )?;
        let received: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("carol-receive-snapshot.json"),
                65536,
            )?),
            "CAROL_ACTUAL_RECEIPT",
        )?;
        let onward: Value = ck(
            serde_json::from_slice(&read(&self.root.join("send-1-retained.json"), 65536)?),
            "ONWARD_OUTBOX",
        )?;
        let received_notes = received["notes"].as_array().ok_or("CAROL_NOTES")?;
        need(
            received_notes.len() == 2
                && received_notes
                    .iter()
                    .all(|note| note["eligible"] == true && note["internal"] == false),
            "CAROL_TWO_ACTUAL_ELIGIBLE_TOKENS",
        )?;
        let mut actual = received_notes
            .iter()
            .map(|note| {
                note["nullifier"]
                    .as_str()
                    .ok_or("RECEIVED_NF")
                    .map(str::to_owned)
            })
            .collect::<Result<Vec<_>, _>>()?;
        actual.sort();
        let mut selected = onward["inputs"]
            .as_array()
            .ok_or("ONWARD_INPUTS")?
            .iter()
            .map(|nf| nf.as_str().ok_or("ONWARD_NF").map(str::to_owned))
            .collect::<Result<Vec<_>, _>>()?;
        selected.sort();
        need(
            actual == selected
                && onward["fee"] == "0"
                && received_notes.iter().all(|note| note["asset"] != cec),
            "ONWARD_SPENDS_BOTH_RECEIVED_TOKENS_NO_CEC",
        )?;
        let bob = snapshots[1]["notes"].as_array().ok_or("BOB_NOTES")?;
        need(
            bob.iter()
                .filter(|note| note["asset"] == a && note["eligible"] == true)
                .count()
                == 2
                && bob
                    .iter()
                    .any(|note| note["asset"] == a && note["amount"] == "200")
                && bob
                    .iter()
                    .any(|note| note["asset"] == a && note["amount"] == "60"),
            "DISTINCT_BOB_A_NOTES_RETAINED",
        )?;
        let completed_import_revisits = snapshots[1]["completed_import_revisits_unchanged"]
            .as_u64()
            .ok_or("ACTUAL_COMPLETED_IMPORT_REVISIT_COUNT")?;
        need(
            completed_import_revisits >= 2,
            "MULTIPLE_ACTUAL_COMPLETED_IMPORT_REVISITS",
        )?;
        let mut associations = Vec::new();
        for payment in 0..2 {
            let retained: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("send-{payment}-retained.json")),
                    65536,
                )?),
                "FINAL_RETAINED",
            )?;
            let tx = retained["transaction"].as_str().ok_or("FINAL_TX")?;
            for output in retained["outputs"].as_array().ok_or("FINAL_OUTPUTS")? {
                let matches = snapshots
                    .iter()
                    .enumerate()
                    .flat_map(|(owner, row)| {
                        row["notes"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(move |note| (owner, note))
                    })
                    .filter(|(_, note)| {
                        note["origin"] == tx
                            && note["index"] == output["index"]
                            && note["commitment"] == output["commitment"]
                    })
                    .collect::<Vec<_>>();
                need(matches.len() == 1, "EVERY_REAL_OUTPUT_ONE_ORDINARY_OWNER")?;
                let (owner, note) = matches[0];
                need(
                    note["asset"] == output["asset"] && note["amount"] == output["amount"],
                    "OUTPUT_PRIVATE_PUBLIC_ASSOCIATION",
                )?;
                associations.push(json!({"payment":payment,"transaction":tx,"owner":NAMES[owner],"index":output["index"],"leg":output["leg"],"position":note["position"],"commitment":output["commitment"],"asset":output["asset"],"amount":output["amount"],"role":output["role"]}));
            }
            for nf in retained["inputs"].as_array().ok_or("RETAINED_INPUTS")? {
                need(
                    snapshots
                        .iter()
                        .flat_map(|row| row["notes"].as_array().into_iter().flatten())
                        .any(|note| {
                            note["nullifier"] == *nf
                                && note["spent"] == true
                                && note["locked"] == false
                        }),
                    "ALL_INPUTS_SPENT_LOCKS_RETIRED",
                )?;
            }
        }
        need(
            associations.len() == 11,
            "ALL_ELEVEN_REAL_OUTPUT_ASSOCIATIONS",
        )?;
        let mut proofs = 0u64;
        let mut network_jobs = 0u64;
        for entry in ck(std::fs::read_dir(&self.root), "ACTOR_CAPTURE_DIRECTORY")? {
            let entry = ck(entry, "ACTOR_CAPTURE_ENTRY")?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with("send-") && name.ends_with("-actor.json") {
                let report: Value = ck(
                    serde_json::from_slice(&read(&entry.path(), 65536)?),
                    "ACTOR_CAPTURE",
                )?;
                proofs = proofs
                    .checked_add(
                        report["proof_jobs_started"]
                            .as_u64()
                            .ok_or("ACTOR_PROOF_COUNT")?,
                    )
                    .ok_or("PROOF_COUNT_OVERFLOW")?;
                network_jobs = network_jobs
                    .checked_add(
                        report["network_jobs_started"]
                            .as_u64()
                            .ok_or("ACTOR_NETWORK_COUNT")?,
                    )
                    .ok_or("NETWORK_COUNT_OVERFLOW")?;
            }
        }
        need(proofs == 2, "TWO_DISTINCT_PAYMENTS_EXACTLY_TWO_PROOFS")?;
        let refusal: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("protection-later-recipient-refusal.json"),
                65536,
            )?),
            "ACTUAL_PROTECTION_REFUSAL",
        )?;
        let first: Value = ck(
            serde_json::from_slice(&read(&self.root.join("send-0-retained.json"), 65536)?),
            "FIRST_RETAINED",
        )?;
        need(
            refusal["command"] == first["native_command"]
                && refusal["candidate"] == first["candidate_sha256"]
                && refusal["withheld_digest"] == first["frames_sha256"][3]
                && refusal["escape_attempted"] == false
                && refusal["original_upload_retained"] == true,
            "LATE_RECIPIENT_REFUSAL_EXACT_CANDIDATE_CONTINUED",
        )?;
        save(
            &self.root.join("result.json"),
            &json!({"status":"PASS","payments":2,"real_outputs":11,"padding_outputs":0,
            "one_collected_fee":7,"zero_fee_onward":true,"onward_actual_received_nullifiers":actual,
            "all_outputs_protected_and_imported":true,"private_reconciliation":true,"output_associations":associations,
            "proof_jobs":proofs,"network_jobs":network_jobs,
            "completed_import_revisits_unchanged":completed_import_revisits,
            "supplies":snapshots[0]["supplies"],"genesis_preservation":snapshots[0]["genesis_preservation"],
            "scope":"isolated_synthetic_native_4_validator_2_complete_local_provider_copies"}),
        )
    }
}
impl Run {
    fn supply_refusal_state(&self, owner: usize, target: u64, command: &[u8; 16]) -> Check<Value> {
        let mut state = self.published(owner, &self.config(owner, target, true)?)?;
        need(
            state.view.height() == target,
            "TWO_FACTOR_AUTHENTICATED_HEIGHT",
        )?;
        let registry = ck(
            state.view.nam_registry(),
            "TWO_FACTOR_AUTHENTICATED_REGISTRY",
        )?;
        need(
            ck(
                state.wallet.store.pndr_workflow_operation(command),
                "TWO_FACTOR_NO_RETAINED_OPERATION",
            )?
            .is_none(),
            "REFUSED_BURN_HAS_NO_WORKFLOW_OR_OUTBOX_MAPPING",
        )?;
        let operations = ck(
            state
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "TWO_FACTOR_ALL_OPERATIONS",
        )?;
        let notes = ck(
            state.wallet.store.nam_notes(None, 128),
            "TWO_FACTOR_ALL_NOTES",
        )?;
        need(notes.len() < 128, "TWO_FACTOR_COMPLETE_NOTE_BOUND")?;
        let mut current = Vec::new();
        let mut eligible_c = 0u128;
        for note in notes {
            let opening = ck(note.opening(), "TWO_FACTOR_OPENING")?;
            let spent = ck(state.view.spend(&note.nullifier), "TWO_FACTOR_SPENT")?.is_some();
            let locked = ck(
                state.wallet.store.lock_data(&note.nullifier),
                "TWO_FACTOR_LOCKED",
            )?
            .is_some();
            let eligible = state
                .wallet
                .pndr_eligible(&mut state.view, note.nullifier)
                .is_ok();
            if opening.asset == [3; 32] && eligible {
                eligible_c += u128::from(opening.amount);
            }
            current.push(json!({"nullifier":hex::encode(note.nullifier),"commitment":hex::encode(note.commitment),"asset":hex::encode(opening.asset),"amount":opening.amount.to_string(),"spent":spent,"locked":locked,"eligible":eligible}));
        }
        let issuer = registry
            .tokens()
            .get(&[3; 32])
            .ok_or("TWO_FACTOR_REGISTERED_C")?
            .issuer;
        let has_issuer_authority = state
            .wallet
            .store
            .nam_authority_seed(crate::NamAuthorityPurpose::Issuer, issuer)
            .is_ok();
        Ok(
            json!({"generation":state.wallet.store.generation(),"selection":hex::encode(ck(ck(state.wallet.store.joint_head(),"TWO_FACTOR_HEAD")?.selection_hash(),"TWO_FACTOR_SELECTION")?),"state_hash":hex::encode(state.view.state_hash()),"registry_digest":hex::encode(ck(registry.digest(),"TWO_FACTOR_REGISTRY_DIGEST")?),"eligible_c":eligible_c.to_string(),"has_issuer_authority":has_issuer_authority,"operations":operations.iter().map(|op|hex::encode(op.command)).collect::<Vec<_>>(),"notes":current}),
        )
    }
    /// Exercise the maintained admission preflights on the actual published
    /// wallets before any return. No approval is delivered: a lost IPC reply
    /// from an earlier refusal remains unknown and is never retried here.
    fn supply_two_factor_refusals(&self, target: u64) -> Check {
        need(self.supply_journey(), "TWO_FACTOR_SUPPLY_FIXTURE")?;
        let mut results = Vec::new();
        for (owner, label, expected_c, expected_key) in [
            (1usize, "holder-only", "80", false),
            (0, "issuer-without-owned-note", "0", true),
        ] {
            let command = [0xf0 + owner as u8; 16];
            let before = self.supply_refusal_state(owner, target, &command)?;
            need(
                before["eligible_c"] == expected_c
                    && before["has_issuer_authority"] == expected_key,
                "TWO_FACTOR_ACTUAL_SEPARATE_AUTHORITIES",
            )?;
            let mut state = self.published(owner, &self.config(owner, target, true)?)?;
            need(
                state.view.height() == target,
                "TWO_FACTOR_AUTHENTICATED_HEIGHT",
            )?;
            let registry = ck(state.view.nam_registry(), "TWO_FACTOR_CURRENT_REGISTRY")?;
            let token = registry
                .tokens()
                .get(&[3; 32])
                .ok_or("TWO_FACTOR_REGISTERED_C")?;
            need(
                ck(token.outstanding(), "TWO_FACTOR_OUTSTANDING")? >= 20,
                "TWO_FACTOR_VALID_BURN_AMOUNT",
            )?;
            let issuer = token.issuer;
            let request = api::SupplyRequest::Burn {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                asset_hex: "03".repeat(32),
                amount: 20,
                fee: 0,
            };
            need(request.valid(), "TWO_FACTOR_VALID_BURN_REQUEST")?;
            // These are the production Supply handler's two checks before
            // confirm_supply can retain an intent or queue work. Also establish
            // the other factor positively, so an unrelated refusal cannot pass.
            ck(
                state.wallet.store.check_native_writable(),
                "TWO_FACTOR_WRITABLE_OWNER",
            )?;
            if owner == 1 {
                need(
                    !ck(
                        state.wallet.store.nam_authority_state_present(),
                        "TWO_FACTOR_AUTHORITY_STATE",
                    )?,
                    "HOLDER_HAS_NO_NAM_AUTHORITY_RECORD",
                )?;
            }
            let authority = state
                .wallet
                .store
                .nam_authority_seed(crate::NamAuthorityPurpose::Issuer, issuer)
                .map(drop);
            let funding = state
                .wallet
                .pndr_preflight_supply_funding(&mut state.view, &request);
            let refusal = if owner == 1 {
                need(
                    matches!(authority, Err(crate::WalletError::RecoveryGuarded))
                        && funding.is_ok(),
                    "HOLDER_BURN_REQUIRES_ACTUAL_ISSUER_AUTHORITY",
                )?;
                "missing_issuer_authority"
            } else {
                need(
                    authority.is_ok() && matches!(funding, Err(crate::WalletError::Insufficient)),
                    "ISSUER_BURN_REQUIRES_ACTUAL_OWNED_NOTE",
                )?;
                "insufficient_owned_notes"
            };
            drop(state);
            let after = self.supply_refusal_state(owner, target, &command)?;
            need(
                before == after,
                "TWO_FACTOR_REFUSAL_NO_PRIVATE_PUBLIC_OR_LOCK_CHANGE",
            )?;
            results.push(json!({"owner":NAMES[owner],"case":label,"command":hex::encode(command),"refusal":refusal,"before":before,"after_unchanged":true,"actor_started":false,"approval_delivered":false,"proof_jobs_started":0,"network_jobs_started":0,"no_workflow_or_outbox_mapping":true}));
        }
        save(
            &self.root.join("supply-two-factor-refusals.json"),
            &json!({"status":"PASS","height":target,"scope":"actual_current_state_common_owner_admission_preflights_before_ordinary_return","cases":results}),
        )
    }
    fn supply_refusals(&self, stage: usize, target: u64) -> Check {
        use ed25519_dalek::Signer;
        need([6, 7, 8].contains(&stage), "SUPPLY_REFUSAL_BOUNDARY")?;
        let mut owner = self.published(0, &self.config(0, target, true)?)?;
        let registry = ck(owner.view.nam_registry(), "SUPPLY_REFUSAL_CURRENT_STATE")?;
        let before = ck(registry.encode(), "SUPPLY_REFUSAL_STATE_BYTES")?;
        let c = [3; 32];
        let token = registry.tokens().get(&c).ok_or("SUPPLY_REFUSAL_TOKEN")?;
        let original: Value = ck(
            serde_json::from_slice(&read(&self.root.join("supply-operation-2.json"), 65536)?),
            "SUPPLY_ORIGINAL_MINT",
        )?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(original["command"].as_str().ok_or("MINT_COMMAND")?),
                "MINT_HEX",
            )?
            .try_into(),
            "MINT_COMMAND_LENGTH",
        )?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "ORIGINAL_MINT_INTENT",
        )?
        .ok_or("ORIGINAL_MINT_INTENT_MISSING")?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "ORIGINAL_MINT_OUTBOX",
        )?
        .ok_or("ORIGINAL_MINT_OUTBOX_MISSING")?;
        let mut candidate = ck(
            cec_nam::operation::Candidate::decode(&outbox.bytes),
            "ORIGINAL_MINT_CANDIDATE",
        )?;
        let (amount, role, label) = match stage {
            6 => (21, "issuer_k0", "capped-21"),
            7 => (20, "issuer_k0", "old-key"),
            8 => (1, "issuer_k1", "capped-extra-1"),
            _ => unreachable!(),
        };
        candidate.body.kind = cec_nam::operation::Kind::Mint {
            asset: c,
            amount,
            nonce: ck(token.next_nonce(), "REFUSAL_NEXT_NONCE")?,
        };
        let keys = self.supply_keys()?;
        let public = hash(keys[role].as_str().ok_or("REFUSAL_SIGNER_PUBLIC")?)?;
        let seed = ck(
            owner
                .wallet
                .store
                .nam_authority_seed(crate::NamAuthorityPurpose::Issuer, public),
            "REFUSAL_RETAINED_ISSUER_KEY",
        )?;
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        candidate.signature = Some(
            key.sign(&ck(
                candidate.authorization_message(),
                "REFUSAL_AUTHORIZATION",
            )?)
            .to_bytes(),
        );
        ck(
            candidate.check_signature(registry.context(), key.verifying_key().to_bytes()),
            "FRESH_CORRECT_TEST_SIGNATURE",
        )?;
        let refusal = registry.check(&candidate);
        let expected = if stage == 7 {
            cec_nam::Reject::Authorization
        } else {
            cec_nam::Reject::Bounds
        };
        need(
            matches!(refusal,Err(ref e) if *e==expected),
            "CURRENT_STATE_SUPPLY_REFUSAL",
        )?;
        need(
            before == ck(registry.encode(), "REFUSAL_AFTER_STATE")?,
            "REFUSAL_REGISTRY_UNCHANGED",
        )?;
        save(
            &self.root.join(format!("supply-refusal-{label}.json")),
            &json!({"status":"PASS","height":target,"asset":hex::encode(c),"requested_amount":amount.to_string(),"nonce":token.next_nonce().map_err(|_|"NONCE")?,"fresh_signature_valid_for_selected_test_key":true,"selected_test_key":hex::encode(key.verifying_key().to_bytes()),"current_issuer":hex::encode(token.issuer),"live_registry_digest":hex::encode(ck(registry.digest(),"REFUSAL_REGISTRY_DIGEST")?),"state_unchanged":true,"scope":"authenticated_current_registry_authority_and_cap_refusal; mutated_proof_not_evaluated; no_runtime_admission_or_new_proof"}),
        )
    }
    fn supply_accounting(&self, target: u64) -> Check {
        need(
            self.supply_journey() || self.monetary_journey(),
            "SUPPLY_FIXTURE_REQUIRED",
        )?;
        let mut snapshots = Vec::new();
        for n in 0..3 {
            self.snapshot(n, target, &format!("final-{n}"))?;
            snapshots.push(ck(
                serde_json::from_slice::<Value>(&read(
                    &self.root.join(format!("final-{n}-snapshot.json")),
                    262144,
                )?),
                "SUPPLY_FINAL_SNAPSHOT",
            )?);
        }
        need(
            snapshots.iter().all(|s| {
                s["state_hash"] == snapshots[0]["state_hash"]
                    && s["supplies"] == snapshots[0]["supplies"]
                    && s["fee_holding"] == "7"
                    && s["payment_count"] == 10
            }),
            "SUPPLY_COMMON_AUTHENTICATED_FINAL_STATE",
        )?;
        let amount = |owner: usize, asset: &str| -> Check<u128> {
            snapshots[owner]["balances"][asset]
                .as_str()
                .unwrap_or("0")
                .parse()
                .map_err(|_| "SUPPLY_BALANCE".into())
        };
        let native = hex::encode(cec_nam::note::NATIVE);
        let c = "03".repeat(32);
        let d = "04".repeat(32);
        need(
            amount(0, &native)? == 993
                && amount(1, &native)? == 0
                && amount(0, &c)? == 10
                && amount(1, &c)? == 70
                && amount(0, &d)? == 10
                && amount(1, &d)? == 100,
            "SUPPLY_EXACT_OWNER_BALANCES",
        )?;
        let keys = self.supply_keys()?;
        let tokens = snapshots[0]["supplies"]["tokens"]
            .as_array()
            .ok_or("SUPPLY_FINAL_TOKENS")?;
        for (asset, issued, burned, outstanding, nonce, issuer, policy, cap) in [
            (
                &c,
                "100",
                "20",
                "80",
                "4",
                "issuer_k1",
                "lifetime_cap",
                Some("100"),
            ),
            (
                &d,
                "130",
                "20",
                "110",
                "3",
                "issuer_k0",
                "issuer_managed",
                None,
            ),
        ] {
            let row = tokens
                .iter()
                .find(|t| t["asset"] == *asset)
                .ok_or("SUPPLY_REGISTERED_FINAL_TOKEN")?;
            need(
                row["lifetime_issued"] == issued
                    && row["burned"] == burned
                    && row["outstanding"] == outstanding
                    && row["authority_nonce"] == nonce
                    && row["issuer"] == keys[issuer]
                    && row["policy"] == policy
                    && row["lifetime_cap"].as_str() == cap,
                "SUPPLY_EXACT_COUNTER_POLICY_ISSUER_NONCE",
            )?;
        }
        let initial: Value = ck(
            serde_json::from_slice(&read(&self.root.join("initial-0-snapshot.json"), 262144)?),
            "SUPPLY_INITIAL_SNAPSHOT",
        )?;
        need(
            snapshots[0]["supplies"]["native"] == initial["supplies"]["native"],
            "SUPPLY_NATIVE_ISSUANCE_UNCHANGED",
        )?;
        for asset in ["01".repeat(32), "02".repeat(32)] {
            let original = initial["supplies"]["tokens"]
                .as_array()
                .ok_or("GENESIS_TOKENS")?
                .iter()
                .find(|t| t["asset"] == asset)
                .ok_or("GENESIS_TOKEN")?;
            need(
                tokens.iter().find(|t| t["asset"] == asset) == Some(original),
                "UNTOUCHED_GENESIS_TOKEN_SUPPLY",
            )?;
            for n in 0..3 {
                need(
                    amount(n, &asset)?
                        == if n == 0 {
                            if asset == "01".repeat(32) { 700 } else { 900 }
                        } else {
                            0
                        },
                    "UNTOUCHED_GENESIS_TOKEN_NOTES",
                )?;
            }
        }
        let notes = snapshots
            .iter()
            .enumerate()
            .flat_map(|(owner, s)| {
                s["notes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(move |note| (owner, note))
            })
            .collect::<Vec<_>>();
        let mut associations = Vec::new();
        let mut consumed = Vec::new();
        let mut transactions = Vec::new();
        let mut monetary_proofs = 0usize;
        for stage in 0..10 {
            let load = |suffix: &str| -> Check<Value> {
                ck(
                    serde_json::from_slice(&read(
                        &self
                            .root
                            .join(format!("supply-{stage}-{suffix}-retained.json")),
                        262144,
                    )?),
                    "SUPPLY_RETAINED_EVIDENCE",
                )
            };
            let prepared = load("prepared")?;
            let final_row = load("inspect")?;
            need(
                prepared == final_row,
                "SUPPLY_EXACT_REOPEN_CANDIDATE_SIGNATURE_FRAMES_INPUTS",
            )?;
            monetary_proofs += usize::from(final_row["monetary_proof"] == true);
            let tx = final_row["transaction"].as_str().ok_or("SUPPLY_FINAL_TX")?;
            need(
                !transactions.contains(&tx.to_owned()),
                "TEN_DISTINCT_SUPPLY_OPERATION_IDS",
            )?;
            transactions.push(tx.to_owned());
            for output in final_row["outputs"]
                .as_array()
                .ok_or("SUPPLY_FINAL_OUTPUTS")?
            {
                let matches = notes
                    .iter()
                    .filter(|(_, n)| {
                        n["origin"] == tx
                            && n["index"] == output["index"]
                            && n["commitment"] == output["commitment"]
                    })
                    .collect::<Vec<_>>();
                need(
                    matches.len() == 1,
                    "SUPPLY_EVERY_REAL_OUTPUT_EXACTLY_ONE_OWNER",
                )?;
                let (owner, note) = *matches[0];
                need(
                    note["asset"] == output["asset"] && note["amount"] == output["amount"],
                    "SUPPLY_PRIVATE_PUBLIC_OUTPUT_ASSOCIATION",
                )?;
                associations.push(json!({"stage":stage,"transaction":tx,"owner":NAMES[owner],"index":output["index"],"position":note["position"],"commitment":note["commitment"],"asset":note["asset"],"amount":note["amount"],"spent":note["spent"],"eligible":note["eligible"],"role":output["role"]}));
            }
            for nf in final_row["inputs"]
                .as_array()
                .ok_or("SUPPLY_FINAL_INPUTS")?
            {
                need(
                    !consumed.contains(nf)
                        && notes.iter().any(|(_, note)| {
                            note["nullifier"] == *nf
                                && note["spent"] == true
                                && note["locked"] == false
                        }),
                    "SUPPLY_CONSUMED_INPUT_SPENT_LOCK_RETIRED",
                )?;
                consumed.push(nf.clone());
            }
        }
        need(
            monetary_proofs == 7
                && associations.len() == 11
                && consumed.len() == 5
                && associations
                    .iter()
                    .filter(|o| o["eligible"] == true)
                    .count()
                    == 7
                && associations.iter().filter(|o| o["spent"] == true).count() == 4,
            "ELEVEN_OUTPUTS_FIVE_INPUTS_SEVEN_UNSPENT_NEW_NOTES",
        )?;
        let original_count = self
            .genesis
            .ledger()
            .descriptor()
            .nam_genesis()
            .commitments()
            .len() as u64;
        need(
            snapshots[0]["tree_size"].as_u64() == Some(original_count + associations.len() as u64),
            "SUPPLY_ACTUAL_TREE_APPEND_COUNT",
        )?;
        let return_row: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("supply-4-inspect-retained.json"),
                262144,
            )?),
            "ORDINARY_RETURN_RETAINED",
        )?;
        let minted_inputs = notes
            .iter()
            .filter(|(owner, n)| {
                *owner == 1
                    && n["spent"] == true
                    && n["internal"] == false
                    && transactions[2..4].iter().any(|tx| n["origin"] == *tx)
            })
            .map(|(_, n)| n["nullifier"].clone())
            .collect::<Vec<_>>();
        let return_inputs = return_row["inputs"]
            .as_array()
            .ok_or("ORDINARY_RETURN_INPUTS")?;
        need(
            minted_inputs.len() == 2
                && return_inputs.len() == 2
                && minted_inputs.iter().all(|nf| return_inputs.contains(nf))
                && return_row["fee"] == "0",
            "ORDINARY_RETURN_SPENT_BOTH_NORMALLY_IMPORTED_MINTS",
        )?;
        let two_factor: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("supply-two-factor-refusals.json"),
                262144,
            )?),
            "ACTUAL_TWO_FACTOR_REFUSAL_EVIDENCE",
        )?;
        need(
            two_factor["status"] == "PASS"
                && two_factor["scope"]
                    == "actual_current_state_common_owner_admission_preflights_before_ordinary_return"
                && two_factor["cases"].as_array().is_some_and(|cases| {
                    cases.len() == 2
                        && cases[0]["case"] == "holder-only"
                        && cases[0]["refusal"] == "missing_issuer_authority"
                        && cases[1]["case"] == "issuer-without-owned-note"
                        && cases[1]["refusal"] == "insufficient_owned_notes"
                        && cases.iter().all(|case| {
                            case["after_unchanged"] == true
                                && case["actor_started"] == false
                                && case["approval_delivered"] == false
                                && case["proof_jobs_started"] == 0
                                && case["network_jobs_started"] == 0
                        })
                }),
            "BOTH_ACTUAL_OWNER_TWO_FACTOR_PREFLIGHT_REFUSALS_REQUIRED",
        )?;
        let refusal: Value = ck(
            serde_json::from_slice(&read(
                &self
                    .root
                    .join("protection-later-supply-change-refusal.json"),
                65536,
            )?),
            "SUPPLY_LATE_OUTPUT_PROTECTION_REFUSAL",
        )?;
        let burn: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("supply-5-inspect-retained.json"),
                262144,
            )?),
            "SUPPLY_BURN_EXACT_CANDIDATE",
        )?;
        need(
            refusal["command"] == burn["native_command"]
                && refusal["candidate"] == burn["candidate_sha256"]
                && refusal["withheld_digest"] == burn["frames_sha256"][1]
                && refusal["note_count"] == 2
                && refusal["sender_only"] == true
                && refusal["escape_attempted"] == false
                && refusal["original_upload_retained"] == true,
            "LATER_REAL_SUPPLY_CHANGE_WITHHELD_THEN_EXACT_CANDIDATE_RESTORED",
        )?;
        save(
            &self.root.join("result.json"),
            &json!({"status":"PASS","operations":10,"monetary_operations":7,"real_outputs":associations.len(),"consumed_inputs":consumed,"final_unspent_new_notes":7,"fee_holding":"7","tree_size":snapshots[0]["tree_size"],"tree_root":snapshots[0]["tree_root"],"state_hash":snapshots[0]["state_hash"],"supplies":snapshots[0]["supplies"],"genesis_preservation":snapshots[0]["genesis_preservation"],"output_associations":associations,"exact_reopen_candidates_unchanged":true,"ordinary_imported_mints_spent":true,"later_supply_output_protection_refusal_exact_continuation":true,"actual_holder_only_and_issuer_only_preflight_refusals":true,"scope":"isolated_synthetic_native_supply_journey"}),
        )
    }
    fn supply_keys(&self) -> Check<Value> {
        ck(
            serde_json::from_slice(&read(&self.root.join("supply-authorities.json"), 65536)?),
            "PUBLIC_SUPPLY_AUTHORITIES",
        )
    }
    fn supply_provision(&self) -> Check {
        if self.s12_journey() {
            return self.s12_provision();
        }
        need(
            self.supply_journey() || self.monetary_journey(),
            "SUPPLY_FIXTURE_REQUIRED",
        )?;
        let keys = self.supply_keys()?;
        need(
            self.genesis.ledger().registry().admission_key()
                == hash(keys["admission"].as_str().ok_or("ADMISSION_KEY")?)?,
            "PRESELECTED_ADMISSION_ANCHOR",
        )?;
        let mut owner = self.published(0, &self.config(0, 1, false)?)?;
        for role in ["admission", "issuer_k0", "issuer_k1"] {
            let seed = supply_authority_seed(&self.root, role)?;
            let purpose = if role == "admission" {
                crate::NamAuthorityPurpose::Admission
            } else {
                crate::NamAuthorityPurpose::Issuer
            };
            let public = ck(
                owner.wallet.provision_nam_authority(purpose, *seed),
                "PROVISION_PRIVATE_AUTHORITY",
            )?;
            need(
                hex::encode(public) == keys[role].as_str().ok_or("SELECTED_AUTHORITY")?,
                "SELECTED_AUTHORITY_MATCH",
            )?;
        }
        save(
            &self.root.join("supply-provisioned.json"),
            &json!({"status":"PASS","owner":"p","public_keys":keys,"encrypted_private_authorities":3,"ordinary_holder_authorities":0,"preselected_admission_anchor_matched":true}),
        )
    }
    fn supply_request(&self, stage: usize) -> Check<Option<api::SupplyRequest>> {
        let c = "03".repeat(32);
        let d = "04".repeat(32);
        let keys = self.supply_keys()?;
        let key = |role: &str| {
            keys[role]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "SUPPLY_KEY".to_owned())
        };
        let mint = |asset_hex: String, amount| -> Check<_> {
            Ok(api::SupplyRequest::Mint {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                legs: vec![api::PaymentLeg {
                    root_hex: self.card(1, false)?.0,
                    asset_hex: asset_hex.clone(),
                    amount,
                }],
                asset_hex,
            })
        };
        Ok(Some(match stage {
            0 => api::SupplyRequest::Register {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                asset_hex: c,
                precision: 0,
                policy: api::SupplyPolicy::LifetimeCap { cap: 100 },
                issuer_hex: key("issuer_k0")?,
            },
            1 => api::SupplyRequest::Register {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                asset_hex: d,
                precision: 0,
                policy: api::SupplyPolicy::IssuerManaged,
                issuer_hex: key("issuer_k0")?,
            },
            2 => mint(c, 80)?,
            3 => mint(d, 80)?,
            4 => return Ok(None),
            5 => api::SupplyRequest::Burn {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                asset_hex: c,
                amount: 20,
                fee: 7,
            },
            6 => api::SupplyRequest::Burn {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                asset_hex: d,
                amount: 20,
                fee: 0,
            },
            7 => api::SupplyRequest::Rotate {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                asset_hex: c,
                new_issuer_hex: key("issuer_k1")?,
            },
            8 => mint(c, 20)?,
            9 => mint(d, 50)?,
            _ => return Err("EXACT_TEN_SUPPLY_STAGES".into()),
        }))
    }
    fn supply_sender(stage: usize) -> usize {
        if stage == 4 { 1 } else { 0 }
    }
    fn supply_outputs(stage: usize) -> usize {
        match stage {
            0 | 1 | 7 => 0,
            2 | 3 | 6 | 8 | 9 => 1,
            4 => 4,
            5 => 2,
            _ => usize::MAX,
        }
    }
    fn supply_return_legs(&self) -> Check<Vec<api::PaymentLeg>> {
        let root_hex = self.card(0, false)?.0;
        Ok(["03", "04"]
            .map(|a| api::PaymentLeg {
                root_hex: root_hex.clone(),
                asset_hex: a.repeat(32),
                amount: 30,
            })
            .to_vec())
    }
    /// Retain once while production is paused; submit/continue only that original
    /// command after the supervisor resumes the same native signing stores.
    fn supply_prepared_readback(&self, stage: usize, target: u64, native_paused: bool) -> Check {
        let record: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("supply-operation-{stage}.json")),
                65536,
            )?),
            "ORIGINAL_PREPARED_OPERATION",
        )?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(record["command"].as_str().ok_or("PREPARED_COMMAND")?),
                "PREPARED_COMMAND_HEX",
            )?
            .try_into(),
            "PREPARED_COMMAND_LENGTH",
        )?;
        let sender = Self::supply_sender(stage);
        let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "PREPARED_ORIGINAL_INTENT",
        )?
        .ok_or("PREPARED_INTENT_MISSING")?;
        need(
            operation.supply().map(|s| s.request.clone()) == self.supply_request(stage)?,
            "PREPARED_ORIGINAL_REQUEST",
        )?;
        need(
            ck(
                owner
                    .wallet
                    .store
                    .pndr_workflow_initial_protection(&operation.native_command),
                "PREPARED_AUTHENTICATED_INITIAL_PROTECTION",
            )?,
            "ORIGINAL_FULL_INITIAL_PROTECTION_REQUIRED",
        )?;
        let outbox = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "PREPARED_EXACT_OUTBOX",
        )?
        .ok_or("PREPARED_OUTBOX_MISSING")?;
        let tx = hex::encode(outbox.tx);
        let dispatch = ck(
            owner
                .wallet
                .pndr_owner_proof_dispatched(operation.native_command),
            "PREPARED_ORIGINAL_DISPATCH",
        )?;
        need(dispatch, "ORIGINAL_DISPATCH_MARKER_REQUIRED")?;
        let services = self.services(&self.config(sender, target, true)?)?;
        let authority = ck(
            services.connect(),
            "PREPARED_ORIGINAL_PUBLICATION_AUTHORITY",
        )?;
        let exposure = ck(
            owner
                .wallet
                .store
                .pndr_recovered_exposure(&operation.native_command, &authority),
            "PREPARED_EXISTING_ESCAPE_ASSOCIATION",
        )?;
        let exposure = match exposure {
            crate::wallet_store::pndr_send_store::ExposureObservation::Unknown => {
                json!({"state":"unknown","locks_and_possible_exposure_retained":true})
            }
            crate::wallet_store::pndr_send_store::ExposureObservation::AuthenticatedPossible {
                decisions,
            } => {
                json!({"state":"authenticated_possible","decisions":decisions,"locks_and_possible_exposure_retained":true})
            }
        };
        drop(owner);
        save(
            &self.root.join(format!("supply-prepared-{stage}.json")),
            &json!({"command":hex::encode(command),"transaction":tx,"full_initial_protection":true,"proof_or_signing_dispatch_retained":dispatch,"existing_exposure":exposure,"native_paused":native_paused,"scope":if native_paused {"authenticated_retained_readback_no_actor_or_dispatch"} else {"immutable_candidate_readback_after_node_hint_before_authenticated_receipt"}}),
        )?;
        // Includes exact dispatch/intent/nullifiers/frames. Opening the original
        // publication may reconcile it; no proof, signature, ESCAPE or release
        // routine is called, and existing exposure is never cleared.
        self.supply_capture(stage, target, "prepared")
    }
    fn supply_owner_recovery(
        &self,
        target: u64,
        deadline: Instant,
    ) -> Check<OwnerAuthorizedProofRecovery> {
        const COMMAND: &str = "bf4a8b921b1f90dcff271e9dc348d41e";
        const NATIVE: &str = "44380526a2394d2415f0a95a50b15e9f0a6c329cfbe548979072aeab8fbff41e";
        const REQUEST: &str = "c918aee7a935b1b74f080df757ed7ef35b1097d57a350af43b76b7e0cb222df8";
        const DECISION: &str = "d555db256c0478d3e1ae0e0244378f2c2e087be05b5370ae139827ac0e5e2170";
        const EVIDENCE: &str = "a296b124edd1259425a95fb6d2e8dd41ec0eae19dc89196b7f71a712bba93cc4";
        need(
            self.root == Path::new(FRESH_SUPPLY_ROOT) && target == 6 && Instant::now() < deadline,
            "EXACT_OWNER_RECOVERY_SCOPE",
        )?;
        let decision = read(
            &self.root.join("owner-authorized-recovery-decision.json"),
            65536,
        )?;
        let evidence = read(
            &self.root.join("owner-authorized-recovery-evidence.json"),
            65536,
        )?;
        need(
            hex::encode(Sha256::digest(&decision)) == DECISION
                && hex::encode(Sha256::digest(&evidence)) == EVIDENCE,
            "EXACT_OWNER_DECISION_AND_HISTORICAL_EVIDENCE",
        )?;
        let evidence_data: Value =
            ck(serde_json::from_slice(&evidence), "OWNER_RECOVERY_EVIDENCE")?;
        let files = [
            "runtime.json",
            "supply-operation-2.json",
            "supply-submit-2-actor.json",
            "execution-outcome.json",
            "supply-diagnose-2-before.json",
            "observation-codec-diagnostic-outcome.json",
            "captures/supply-submit-2/process.json",
            "captures/supply-submit-2/stdout",
            "captures/supply-submit-2/stderr",
            "captures/supply-submit-2/wait.json",
        ];
        need(
            evidence_data["files"]
                .as_object()
                .is_some_and(|v| v.len() == files.len()),
            "OWNER_RECOVERY_EVIDENCE_FILES",
        )?;
        for name in files {
            need(
                evidence_data["files"][name].as_str()
                    == Some(
                        hex::encode(Sha256::digest(read(
                            &self.root.join(name),
                            16 * 1024 * 1024,
                        )?))
                        .as_str(),
                    ),
                "OWNER_RECOVERY_RETAINED_EVIDENCE_CHANGED",
            )?;
        }
        let manifest_sha = hex::encode(Sha256::digest(ck(
            std::fs::read(self.native.join("manifest.json")),
            "OWNER_RECOVERY_MANIFEST",
        )?));
        need(
            evidence_data["run_id"] == self.manifest["run_id"]
                && evidence_data["native_manifest_sha256"] == manifest_sha
                && evidence_data["failed_actor_sha256"]
                    == self.input["roles"]["wallet_test"]["sha256_hex"],
            "OWNER_RECOVERY_ORIGINAL_ARTIFACTS",
        )?;
        let attempt_raw = read(
            &self.root.join("owner-authorized-recovery-attempt.json"),
            65536,
        )?;
        let attempt: Value = ck(
            serde_json::from_slice(&attempt_raw),
            "OWNER_RECOVERY_ATTEMPT",
        )?;
        let issued = attempt["issued_monotonic_ns"]
            .as_u64()
            .ok_or("OWNER_RECOVERY_ISSUED")?;
        let end = attempt["deadline_monotonic_ns"]
            .as_u64()
            .ok_or("OWNER_RECOVERY_END")?;
        let inherited: u64 = std::env::var("CEC_NAM_NATIVE_READY_DEADLINE_NS")
            .map_err(|_| "OWNER_RECOVERY_PARENT")?
            .parse()
            .map_err(|_| "OWNER_RECOVERY_PARENT")?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "OWNER_RECOVERY_MONOTONIC",
        )?;
        let now = (clock.tv_sec as u128) * 1_000_000_000 + clock.tv_nsec as u128;
        let boot = ck(
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
            "OWNER_RECOVERY_BOOT",
        )?;
        need(
            attempt["schema"] == "cec-nam-owner-authorized-mint-c-recovery-attempt-v1"
                && attempt["boot_id"].as_str() == Some(boot.trim())
                && attempt["command"] == COMMAND
                && attempt["request_sha256"] == REQUEST
                && attempt["attempt_seconds"] == 7200
                && attempt["proof_seconds"] == 1800
                && attempt["decision_sha256"] == DECISION
                && attempt["evidence_sha256"] == EVIDENCE
                && attempt["runtime_sha256"] == evidence_data["files"]["runtime.json"]
                && attempt["manifest_sha256"] == manifest_sha
                && attempt["provider_build_id"] == evidence_data["provider_build"]
                && issued.checked_add(7_200_000_000_000) == Some(end)
                && end == inherited
                && u128::from(issued) <= now
                && now < u128::from(end),
            "OWNER_RECOVERY_EXACT_ABSOLUTE_ATTEMPT",
        )?;
        let correction_path = std::env::var_os("CEC_NAM_OWNER_RECOVERY_ARTIFACT_CORRECTION")
            .map(PathBuf::from)
            .ok_or("OWNER_RECOVERY_EXPLICIT_PRECONSUMPTION_CORRECTION")?;
        need(
            correction_path
                == self
                    .root
                    .join("owner-authorized-recovery-artifact-correction-2.json"),
            "OWNER_RECOVERY_CORRECTION_PATH",
        )?;
        let correction_raw = read(&correction_path, 65536)?;
        let correction: Value = ck(
            serde_json::from_slice(&correction_raw),
            "OWNER_RECOVERY_CORRECTION",
        )?;
        let verifier_build = correction["corrected_archive_verifier_build_id"]
            .as_str()
            .ok_or("OWNER_RECOVERY_VERIFIER_BUILD")?;
        hash(verifier_build)?;
        need(
            std::env::var_os("CEC_NAM_SUPPLEMENTAL_ARCHIVE_VERIFIER_SELECTION").map(PathBuf::from)
                == Some(self.root.join(format!(
                    "supplemental-archive-verifier-selection-{verifier_build}.json"
                )))
                && self.roles["verifier"]["sha256_hex"]
                    == self.input["roles"]["verifier"]["sha256_hex"]
                && self.roles["supplemental_verifier"]["sha256_hex"]
                    != self.input["roles"]["verifier"]["sha256_hex"],
            "OWNER_RECOVERY_CURRENT_WORKFLOW_AUDITOR",
        )?;
        let attempt_sha = hex::encode(Sha256::digest(&attempt_raw));
        need(
            attempt_sha == "07c78cf1dc4671399d7bccdbcb3d14f0fcfad61f2799f84be9fcbfa866ba3c53"
                && correction.as_object().is_some_and(|v| v.len() == 19)
                && correction["predecessor_artifact_correction_sha256"]
                    == "be11e30ba26b7b0e26229e76855ce233308a8bd40563a5165f206a56de69e93b"
                && hex::encode(Sha256::digest(read(
                    &self
                        .root
                        .join("owner-authorized-recovery-artifact-correction.json"),
                    65536,
                )?)) == "be11e30ba26b7b0e26229e76855ce233308a8bd40563a5165f206a56de69e93b"
                && correction["schema"]
                    == "cec-nam-owner-authorized-mint-c-recovery-artifact-correction-v1"
                && correction["original_attempt_sha256"] == attempt_sha
                && correction["original_owner_build_id"] == attempt["owner_build_id"]
                && correction["original_owner_build_id"]
                    == "db3025f55de9aba3add329235639199ace051979ea2266b22381edb3f7a28033"
                && correction["corrected_owner_build_id"] != correction["original_owner_build_id"]
                && correction["provider_build_id"] == attempt["provider_build_id"]
                && correction["archive_verifier_build_id"] == attempt["archive_verifier_build_id"]
                && correction["corrected_archive_verifier_build_id"]
                    != correction["archive_verifier_build_id"]
                && correction["primary_verifier_sha256"] == self.roles["verifier"]["sha256_hex"]
                && correction["supplemental_verifier_sha256"]
                    == self.roles["supplemental_verifier"]["sha256_hex"]
                && correction["decision_sha256"] == attempt["decision_sha256"]
                && correction["evidence_sha256"] == attempt["evidence_sha256"]
                && correction["runtime_sha256"] == attempt["runtime_sha256"]
                && correction["manifest_sha256"] == attempt["manifest_sha256"]
                && correction["boot_id"] == attempt["boot_id"]
                && correction["issued_monotonic_ns"] == attempt["issued_monotonic_ns"]
                && correction["deadline_monotonic_ns"] == attempt["deadline_monotonic_ns"]
                && correction["proof_seconds"] == 1800
                && correction["attempt_seconds"] == 7200,
            "OWNER_RECOVERY_CORRECTION_PRESERVES_ORIGINAL_AUTHORITY_AND_PARENT",
        )?;
        let build = correction["corrected_owner_build_id"]
            .as_str()
            .ok_or("OWNER_RECOVERY_OWNER_BUILD")?;
        hash(build)?;
        let selected: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("owner-selection-{build}.json")),
                65536,
            )?),
            "OWNER_RECOVERY_OWNER_SELECTION",
        )?;
        let executable = ck(std::env::current_exe(), "OWNER_RECOVERY_EXECUTABLE")?;
        let actual = pin(&executable)?;
        need(
            selected["owner_build_id"] == build
                && selected["wallet_test"]["sha256_hex"] == actual.sha256_hex
                && selected["wallet_test"]["path"].as_str() == executable.to_str()
                && selected["original_runtime_sha256"] == attempt["runtime_sha256"]
                && selected["native_manifest_sha256"] == manifest_sha,
            "OWNER_RECOVERY_ACTUAL_SELECTED_EXECUTABLE",
        )?;
        let original: Value = ck(
            serde_json::from_slice(&read(&self.root.join("supply-operation-2.json"), 65536)?),
            "OWNER_RECOVERY_ORIGINAL_REQUEST",
        )?;
        need(
            original["stage"] == 2
                && original["command"] == COMMAND
                && original["local_request_id"] == COMMAND
                && original["request_sha256"] == REQUEST
                && original["supply"]
                    == ck(
                        serde_json::to_value(self.supply_request(2)?),
                        "OWNER_RECOVERY_APPROVAL",
                    )?,
            "OWNER_RECOVERY_EXACT_APPROVAL",
        )?;
        let clients = self.owner(0).join("client");
        let socket = self.root.join("owner-0.sock");
        need(
            read(&clients.join("context.json"), 4096)?
                == ck(
                    RuntimeClient::encoded_query_context(&socket, &clients),
                    "OWNER_RECOVERY_CLIENT_CONTEXT",
                )?,
            "OWNER_RECOVERY_EXISTING_CLIENT_CONTEXT",
        )?;
        let client = ck(
            RuntimeClient::open(&socket, &clients),
            "OWNER_RECOVERY_CLIENT",
        )?;
        let retained = ck(
            client.load(COMMAND),
            "OWNER_RECOVERY_RETAINED_CLIENT_REQUEST",
        )?;
        need(
            retained.command_id() == Some(COMMAND)
                && retained.local_request_id() == COMMAND
                && retained.request_sha256_hex() == REQUEST,
            "OWNER_RECOVERY_RETAINED_APPROVAL_BINDING",
        )?;
        let mut owner = self.published(0, &self.config(0, target, true)?)?;
        need(
            owner.view.height() == target,
            "OWNER_RECOVERY_AUTHENTICATED_HEIGHT",
        )?;
        let previously_prepared: OwnerAuthorizedProofRecovery = ck(
            serde_json::from_slice(&read(
                &self.root.join("owner-authorized-recovery-grant.json"),
                65536,
            )?),
            "OWNER_RECOVERY_PRIOR_UNCONSUMED_PREPARATION",
        )?;
        need(
            previously_prepared.request_sha256 == hash(REQUEST)?
                && previously_prepared.owner_decision_sha256 == hash(DECISION)?
                && previously_prepared.recovery_actor_sha256
                    == hash("ecb972ca447c53faba9f60f01aae076b9ac512fb5ea79e707d3b51bcf67f6dc2")?,
            "OWNER_RECOVERY_EXACT_PRIOR_PRECONSUMPTION_FAILURE",
        )?;
        ck(
            owner
                .wallet
                .store
                .pndr_owner_recovery_check_unconsumed(&previously_prepared),
            "OWNER_RECOVERY_AUTHENTICATED_UNCHANGED_HEAD_AND_UNCONSUMED_DISPOSITION",
        )?;
        save(
            &self
                .root
                .join("owner-authorized-recovery-preconsumption-readback.json"),
            &json!({
                "binding":previously_prepared.binding,"consumed_record_present":false,
                "authenticated_height":owner.view.height(),"scope":"normal published open, exact original selected head/preparation and explicit absence; no permit or mutation"
            }),
        )?;
        let command: [u8; 16] = ck(
            ck(hex::decode(COMMAND), "OWNER_RECOVERY_COMMAND")?.try_into(),
            "OWNER_RECOVERY_COMMAND_LENGTH",
        )?;
        let binding = ck(
            owner
                .wallet
                .store
                .pndr_owner_recovery_binding(command, hash(NATIVE)?),
            "OWNER_RECOVERY_COMPLETE_RETAINED_PREPARATION",
        )?;
        let mut evidence_hash = Sha256::new();
        evidence_hash.update(b"CEC-NAM-OWNER-RECOVERY-EVIDENCE-AND-ABSOLUTE-ATTEMPT\x01");
        evidence_hash.update(&evidence);
        evidence_hash.update(&attempt_raw);
        evidence_hash.update(&correction_raw);
        evidence_hash.update(hash(
            self.roles["verifier"]["sha256_hex"]
                .as_str()
                .ok_or("OWNER_RECOVERY_VERIFIER_PIN")?,
        )?);
        evidence_hash.update(hash(
            self.roles["supplemental_verifier"]["sha256_hex"]
                .as_str()
                .ok_or("OWNER_RECOVERY_SUPPLEMENTAL_VERIFIER_PIN")?,
        )?);
        for name in [
            "execution-outcome-1.json",
            "captures/supply-recover-2/process.json",
            "captures/supply-recover-2/stdout",
            "captures/supply-recover-2/stderr",
            "captures/supply-recover-2/wait.json",
            "execution-outcome-2.json",
            "captures/supply-recover-2-02/process.json",
            "captures/supply-recover-2-02/stdout",
            "captures/supply-recover-2-02/stderr",
            "captures/supply-recover-2-02/wait.json",
            "owner-authorized-recovery-grant.json",
            "owner-authorized-recovery-preconsumption-readback.json",
        ] {
            evidence_hash.update(Sha256::digest(read(
                &self.root.join(name),
                16 * 1024 * 1024,
            )?));
        }
        let grant = OwnerAuthorizedProofRecovery {
            binding,
            request_sha256: hash(REQUEST)?,
            native_manifest_sha256: hash(&manifest_sha)?,
            owner_decision_sha256: hash(DECISION)?,
            evidence_sha256: evidence_hash.finalize().into(),
            failed_actor_sha256: hash(
                evidence_data["failed_actor_sha256"]
                    .as_str()
                    .ok_or("OWNER_RECOVERY_FAILED_ARTIFACT")?,
            )?,
            recovery_actor_sha256: hash(&actual.sha256_hex)?,
        };
        save(
            &self
                .root
                .join("owner-authorized-recovery-grant-correction-2.json"),
            &grant,
        )?;
        Ok(grant)
    }
    /// Exact data-only owner disposition for the consumed permit lost before
    /// the old actor started. The old records and signing uncertainty remain.
    fn rotation_startup_reissue_evidence(
        &self,
        original_proposal_raw: &[u8],
        manifest_sha: &str,
        failed_actor_sha: &str,
    ) -> Check<(Vec<u8>, OwnerAuthorizedProofRecovery, Id)> {
        let proposal_raw = read(
            &self
                .root
                .join("owner-authorized-rotation7-startup-reissue-proposal.json"),
            65536,
        )?;
        let proposal: Value = ck(
            serde_json::from_slice(&proposal_raw),
            "ROTATION_STARTUP_REISSUE_PROPOSAL",
        )?;
        need(
            hex::encode(Sha256::digest(&proposal_raw)) == ROTATION_REISSUE_PROPOSAL_SHA
                && proposal["schema"] == "cec-nam-exact-rotation7-startup-reissue-proposal-v1"
                && proposal["command"] == ROTATION_RECOVERY_COMMAND
                && proposal["native_command"] == ROTATION_RECOVERY_NATIVE
                && proposal["request_sha256"] == ROTATION_RECOVERY_REQUEST
                && proposal["predecessor_grant_sha256"] == ROTATION_REISSUE_PREDECESSOR_SHA
                && proposal["failed_start_stop_sha256"] == ROTATION_REISSUE_STOP_SHA
                && proposal["proof_seconds"] == 1800
                && proposal["prospective_attempt_seconds"] == 7200
                && proposal["original_signing_uncertainty_preserved"] == true
                && proposal["new_signing_worker_in_failed_start"] == false
                && proposal["limited_by_original_signed_policy_horizons"] == true,
            "ROTATION_STARTUP_REISSUE_EXACT_PROPOSAL",
        )?;
        let receipt_raw = read(
            &self
                .root
                .join("owner-authorized-rotation7-startup-reissue-owner-receipt.json"),
            65536,
        )?;
        need(
            hex::encode(Sha256::digest(&receipt_raw))
                == "63c522e1e39ccaec40e853b8b6bf91c8376e0a4b26d1f6bdf66060660cab1097",
            "ROTATION_STARTUP_REISSUE_OWNER_RECEIPT",
        )?;
        let predecessor_raw = read(
            &self
                .root
                .join("owner-authorized-rotation7-recovery-grant.json"),
            65536,
        )?;
        let predecessor: OwnerAuthorizedProofRecovery = ck(
            serde_json::from_slice(&predecessor_raw),
            "ROTATION_STARTUP_REISSUE_PREDECESSOR",
        )?;
        need(
            hex::encode(Sha256::digest(&predecessor_raw)) == ROTATION_REISSUE_PREDECESSOR_SHA
                && hex::encode(predecessor.binding.command) == ROTATION_RECOVERY_COMMAND
                && hex::encode(predecessor.binding.native_command) == ROTATION_RECOVERY_NATIVE
                && hex::encode(predecessor.request_sha256) == ROTATION_RECOVERY_REQUEST
                && hex::encode(predecessor.native_manifest_sha256) == manifest_sha
                && hex::encode(predecessor.failed_actor_sha256) == failed_actor_sha,
            "ROTATION_STARTUP_REISSUE_EXACT_PREDECESSOR",
        )?;
        let old_decision_raw = read(
            &self
                .root
                .join("owner-authorized-rotation7-recovery-decision.json"),
            65536,
        )?;
        let old_attempt_raw = read(
            &self
                .root
                .join("owner-authorized-rotation7-recovery-attempt.json"),
            65536,
        )?;
        let old_decision: RotationRecoveryDecision = ck(
            serde_json::from_slice(&old_decision_raw),
            "ROTATION_STARTUP_REISSUE_OLD_DECISION",
        )?;
        let old_attempt: RotationRecoveryAttempt = ck(
            serde_json::from_slice(&old_attempt_raw),
            "ROTATION_STARTUP_REISSUE_OLD_ATTEMPT",
        )?;
        let old_decision_sha = hex::encode(Sha256::digest(&old_decision_raw));
        let old_attempt_sha = hex::encode(Sha256::digest(&old_attempt_raw));
        let original_proposal_sha = hex::encode(Sha256::digest(original_proposal_raw));
        let mut original_evidence = Sha256::new();
        original_evidence.update(b"CEC-NAM-EXACT-ROTATION7-RECOVERY-EVIDENCE-AND-ATTEMPT\x01");
        original_evidence.update(original_proposal_raw);
        original_evidence.update(&old_attempt_raw);
        let original_evidence: Id = original_evidence.finalize().into();
        need(
            proposal["retained_decision_sha256"] == old_decision_sha
                && proposal["retained_attempt_sha256"] == old_attempt_sha
                && proposal["retained_attempt_deadline_monotonic_ns"] == old_attempt.deadline_monotonic_ns
                && old_decision_sha == hex::encode(predecessor.owner_decision_sha256)
                && old_decision.schema == "cec-nam-exact-rotation7-recovery-decision-v1"
                && old_decision.proposal_sha256 == original_proposal_sha
                && old_decision.authorization == RotationRecoveryAuthorization::OneExactRotationResignAcceptingPriorSigningUncertainty
                && old_attempt.schema == "cec-nam-exact-rotation7-recovery-attempt-v1"
                && old_attempt.command == ROTATION_RECOVERY_COMMAND
                && old_attempt.native_command == ROTATION_RECOVERY_NATIVE
                && old_attempt.request_sha256 == ROTATION_RECOVERY_REQUEST
                && old_attempt.proposal_sha256 == original_proposal_sha
                && old_attempt.decision_sha256 == old_decision_sha
                && old_attempt.proof_seconds == 1800
                && old_attempt.attempt_seconds == 7200
                && old_attempt.owner_executable_sha256 == hex::encode(predecessor.recovery_actor_sha256)
                && predecessor.evidence_sha256 == original_evidence,
            "ROTATION_STARTUP_REISSUE_RETAINED_DECISION_ATTEMPT_UNCHANGED",
        )?;
        let stopped = read(
            Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S08/integration-checks/rotation7-owner-authorized-signing-continuation-02-stop.json",
            ),
            65536,
        )?;
        need(
            hex::encode(Sha256::digest(&stopped)) == ROTATION_REISSUE_STOP_SHA,
            "ROTATION_STARTUP_REISSUE_FAILED_START_STOP_UNCHANGED",
        )?;
        let mut evidence = Sha256::new();
        evidence.update(b"CEC-NAM-EXACT-ROTATION7-STARTUP-REISSUE-RETAINED-EVIDENCE\x01");
        for raw in [
            original_proposal_raw,
            &proposal_raw,
            &receipt_raw,
            &predecessor_raw,
            &old_decision_raw,
            &old_attempt_raw,
            &stopped,
        ] {
            evidence.update(Sha256::digest(raw));
        }
        Ok((proposal_raw, predecessor, evidence.finalize().into()))
    }
    fn supply_rotation_recovery(
        &self,
        target: u64,
        deadline: Instant,
        reissue: bool,
    ) -> Check<OwnerProofRecoveryRequest> {
        let (attempt_env, stem) = if reissue {
            (
                "CEC_NAM_ROTATION_STARTUP_REISSUE_ATTEMPT",
                "owner-authorized-rotation7-startup-reissue",
            )
        } else {
            (
                "CEC_NAM_ROTATION_RECOVERY_ATTEMPT",
                "owner-authorized-rotation7-recovery",
            )
        };
        let (decision_schema, attempt_schema, authorization) = if reissue {
            ("cec-nam-exact-rotation7-startup-reissue-decision-v1", "cec-nam-exact-rotation7-startup-reissue-attempt-v1", RotationRecoveryAuthorization::OneExactStartupPermitReissueAcceptingRetainedConsumptionAndPriorSigningUncertainty)
        } else {
            ("cec-nam-exact-rotation7-recovery-decision-v1", "cec-nam-exact-rotation7-recovery-attempt-v1", RotationRecoveryAuthorization::OneExactRotationResignAcceptingPriorSigningUncertainty)
        };
        need(
            self.root == Path::new(FRESH_SUPPLY_ROOT)
                && target == 30
                && Instant::now() < deadline
                && std::env::var_os(attempt_env).map(PathBuf::from)
                    == Some(self.root.join(format!("{stem}-attempt.json")))
                && std::env::var_os(if reissue {
                    "CEC_NAM_ROTATION_RECOVERY_ATTEMPT"
                } else {
                    "CEC_NAM_ROTATION_STARTUP_REISSUE_ATTEMPT"
                })
                .is_none(),
            "EXACT_ROTATION_RECOVERY_SCOPE",
        )?;
        let proposal_raw = read(
            &self
                .root
                .join("owner-authorized-rotation7-recovery-proposal.json"),
            65536,
        )?;
        let proposal: RotationRecoveryProposal = ck(
            serde_json::from_slice(&proposal_raw),
            "ROTATION_RECOVERY_PROPOSAL",
        )?;
        need(
            proposal.schema == "cec-nam-exact-rotation7-recovery-proposal-v1"
                && proposal.command == ROTATION_RECOVERY_COMMAND
                && proposal.native_command == ROTATION_RECOVERY_NATIVE
                && proposal.request_sha256 == ROTATION_RECOVERY_REQUEST
                && proposal.proof_seconds == 1800
                && proposal.attempt_seconds == 7200,
            "EXACT_ROTATION_RECOVERY_PROPOSAL",
        )?;
        let files = [
            ("runtime.json", None),
            (
                "supply-operation-7.json",
                Some("b6136e2cad8712698570d606ccdccfa92e9e39fcc444cc30fa24820794f3ff72"),
            ),
            (
                "supply-diagnose-7-before.json",
                Some("cd9a5a59fbb14c342c2183a70e49b7325b5f4bc10a258efd471e67fe1d0a3865"),
            ),
            (
                "captures/supply-submit-7/process.json",
                Some("302fbbf495e8ebe506324094f059f8e0380c6133a9c619fe75d26f75d2d7b9af"),
            ),
            (
                "captures/supply-submit-7/stdout",
                Some("91f777bc0ff16071fa2badde2f3a4977a04af48443034c09ed68fbf89bca9336"),
            ),
            (
                "captures/supply-submit-7/stderr",
                Some("03e534d7c0a52f84ba166e169ad6340773d398211518651d1a5c0c6964022227"),
            ),
            (
                "captures/supply-submit-7/native-ready-parent.json",
                Some("5aa5abaf96cf33acc802d2db58dc63814f29adbef3ec89478d4fd83558af7b5c"),
            ),
        ];
        need(
            proposal.files.len() == files.len() + 2,
            "ROTATION_RECOVERY_EXACT_EVIDENCE_FILES",
        )?;
        for (name, fixed) in files {
            let actual = hex::encode(Sha256::digest(read(&self.root.join(name), 65536)?));
            need(
                proposal.files.get(name) == Some(&actual)
                    && fixed.is_none_or(|expected| actual == expected),
                "ROTATION_RECOVERY_ORIGINAL_EVIDENCE_CHANGED",
            )?;
        }
        let stopped = read(
            Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S08/integration-checks/nam-staging-provider-readiness-03-stop.json",
            ),
            65536,
        )?;
        let stop_sha = hex::encode(Sha256::digest(&stopped));
        let manifest_sha = hex::encode(Sha256::digest(ck(
            std::fs::read(self.native.join("manifest.json")),
            "ROTATION_RECOVERY_MANIFEST",
        )?));
        need(
            stop_sha == "f285f12ff726710a8dfdd652aac83091dc24154c30662ffdaa62b04be233e09f"
                && proposal.files.get("readiness-stop") == Some(&stop_sha)
                && proposal.files.get("native-manifest") == Some(&manifest_sha),
            "ROTATION_RECOVERY_CLEAN_STOP_AND_MANIFEST",
        )?;
        let original: Value = ck(
            serde_json::from_slice(&read(&self.root.join("supply-operation-7.json"), 65536)?),
            "ROTATION_RECOVERY_ORIGINAL",
        )?;
        need(
            original["stage"] == 7
                && original["command"] == ROTATION_RECOVERY_COMMAND
                && original["local_request_id"] == ROTATION_RECOVERY_COMMAND
                && original["request_sha256"] == ROTATION_RECOVERY_REQUEST
                && original["supply"]
                    == ck(
                        serde_json::to_value(self.supply_request(7)?),
                        "ROTATION_RECOVERY_APPROVAL",
                    )?,
            "ROTATION_RECOVERY_EXACT_RETAINED_APPROVAL",
        )?;
        let failed: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("captures/supply-submit-7/process.json"),
                65536,
            )?),
            "ROTATION_RECOVERY_FAILED_PROCESS",
        )?;
        let failed_executable = Path::new(
            failed["argv"][0]
                .as_str()
                .ok_or("ROTATION_RECOVERY_FAILED_EXECUTABLE")?,
        );
        need(
            pin(failed_executable)?.sha256_hex == proposal.failed_actor_sha256,
            "ROTATION_RECOVERY_FAILED_EXECUTABLE_CHANGED",
        )?;
        let reissue_data = if reissue {
            Some(self.rotation_startup_reissue_evidence(
                &proposal_raw,
                &manifest_sha,
                &proposal.failed_actor_sha256,
            )?)
        } else {
            None
        };
        let authority_proposal_raw = reissue_data
            .as_ref()
            .map_or(proposal_raw.as_slice(), |(raw, _, _)| raw.as_slice());
        let proposal_sha = hex::encode(Sha256::digest(authority_proposal_raw));
        let decision_raw = read(&self.root.join(format!("{stem}-decision.json")), 65536)?;
        let decision: RotationRecoveryDecision = ck(
            serde_json::from_slice(&decision_raw),
            "ROTATION_RECOVERY_FRESH_OWNER_DECISION",
        )?;
        need(
            decision.schema == decision_schema
                && decision.proposal_sha256 == proposal_sha
                && decision.authorization == authorization,
            "ROTATION_RECOVERY_FRESH_EXACT_OWNER_AUTHORIZATION",
        )?;
        let decision_sha = hex::encode(Sha256::digest(&decision_raw));
        need(
            !reissue || decision_sha == ROTATION_REISSUE_DECISION_SHA,
            "ROTATION_STARTUP_REISSUE_EXACT_DECISION",
        )?;
        let attempt_raw = read(&self.root.join(format!("{stem}-attempt.json")), 65536)?;
        let attempt: RotationRecoveryAttempt = ck(
            serde_json::from_slice(&attempt_raw),
            "ROTATION_RECOVERY_PROSPECTIVE_ATTEMPT",
        )?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "ROTATION_RECOVERY_MONOTONIC",
        )?;
        let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
        let inherited: u64 = std::env::var("CEC_NAM_NATIVE_READY_DEADLINE_NS")
            .map_err(|_| "ROTATION_RECOVERY_PARENT")?
            .parse()
            .map_err(|_| "ROTATION_RECOVERY_PARENT")?;
        let boot = ck(
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
            "ROTATION_RECOVERY_BOOT",
        )?;
        let actual = pin(&ck(
            std::env::current_exe(),
            "ROTATION_RECOVERY_EXECUTABLE",
        )?)?;
        hash(&attempt.owner_build_id)?;
        let selected: Value = ck(
            serde_json::from_slice(&read(
                &self
                    .root
                    .join(format!("owner-selection-{}.json", attempt.owner_build_id)),
                65536,
            )?),
            "ROTATION_RECOVERY_SELECTED_OWNER",
        )?;
        need(
            attempt.schema == attempt_schema
                && attempt.command == ROTATION_RECOVERY_COMMAND
                && attempt.native_command == ROTATION_RECOVERY_NATIVE
                && attempt.request_sha256 == ROTATION_RECOVERY_REQUEST
                && attempt.proposal_sha256 == proposal_sha
                && attempt.decision_sha256 == decision_sha
                && attempt.boot_id == boot.trim()
                && attempt.proof_seconds == 1800
                && attempt.attempt_seconds == 7200
                && attempt.issued_monotonic_ns.checked_add(7_200_000_000_000)
                    == Some(attempt.deadline_monotonic_ns)
                && u128::from(attempt.issued_monotonic_ns) <= now
                && now < u128::from(attempt.deadline_monotonic_ns)
                && attempt.deadline_monotonic_ns == inherited
                && attempt.owner_executable_sha256 == actual.sha256_hex
                && selected["owner_build_id"] == attempt.owner_build_id
                && selected["wallet_test"]["sha256_hex"] == actual.sha256_hex
                && selected["wallet_test"]["path"].as_str() == actual.path.to_str()
                && selected["original_runtime_sha256"].as_str()
                    == proposal.files.get("runtime.json").map(String::as_str)
                && selected["native_manifest_sha256"] == manifest_sha
                && self.roles["verifier"]["sha256_hex"] == attempt.original_verifier_sha256
                && self.input["roles"]["verifier"]["sha256_hex"]
                    == attempt.original_verifier_sha256
                && self.roles["supplemental_verifier"]["sha256_hex"]
                    == attempt.supplemental_verifier_sha256
                && attempt.original_verifier_sha256 != attempt.supplemental_verifier_sha256,
            "ROTATION_RECOVERY_EXACT_PARENT_AND_SELECTED_ARTIFACTS",
        )?;
        let clients = self.owner(0).join("client");
        let socket = self.root.join("owner-0.sock");
        need(
            read(&clients.join("context.json"), 4096)?
                == ck(
                    RuntimeClient::encoded_query_context(&socket, &clients),
                    "ROTATION_RECOVERY_CLIENT_CONTEXT",
                )?,
            "ROTATION_RECOVERY_EXISTING_CLIENT_CONTEXT",
        )?;
        let client = ck(
            RuntimeClient::open(&socket, &clients),
            "ROTATION_RECOVERY_CLIENT",
        )?;
        let retained = ck(
            client.load(ROTATION_RECOVERY_COMMAND),
            "ROTATION_RECOVERY_RETAINED_CLIENT",
        )?;
        need(
            retained.command_id() == Some(ROTATION_RECOVERY_COMMAND)
                && retained.request_sha256_hex() == ROTATION_RECOVERY_REQUEST,
            "ROTATION_RECOVERY_RETAINED_REQUEST_BINDING",
        )?;
        let mut owner = self.published(0, &self.config(0, target, true)?)?;
        need(
            owner.view.height() == target,
            "ROTATION_RECOVERY_AUTHENTICATED_HEIGHT",
        )?;
        let command = ck(
            hex::decode(ROTATION_RECOVERY_COMMAND),
            "ROTATION_RECOVERY_COMMAND",
        )?
        .try_into()
        .map_err(|_| "ROTATION_RECOVERY_COMMAND_LENGTH")?;
        let binding = ck(
            owner
                .wallet
                .store
                .pndr_owner_recovery_binding(command, hash(ROTATION_RECOVERY_NATIVE)?),
            "ROTATION_RECOVERY_EXACT_UNSIGNED_PREPARATION",
        )?;
        let mut evidence = Sha256::new();
        if let Some((_, _, retained_evidence)) = &reissue_data {
            evidence.update(b"CEC-NAM-EXACT-ROTATION7-STARTUP-REISSUE-EVIDENCE-AND-ATTEMPT\x01");
            evidence.update(retained_evidence);
            evidence.update(Sha256::digest(&decision_raw));
            evidence.update(Sha256::digest(&attempt_raw));
        } else {
            evidence.update(b"CEC-NAM-EXACT-ROTATION7-RECOVERY-EVIDENCE-AND-ATTEMPT\x01");
            evidence.update(&proposal_raw);
            evidence.update(&attempt_raw);
        }
        let grant = OwnerAuthorizedProofRecovery {
            binding,
            request_sha256: hash(ROTATION_RECOVERY_REQUEST)?,
            native_manifest_sha256: hash(&manifest_sha)?,
            owner_decision_sha256: hash(&decision_sha)?,
            evidence_sha256: evidence.finalize().into(),
            failed_actor_sha256: hash(&proposal.failed_actor_sha256)?,
            recovery_actor_sha256: hash(&actual.sha256_hex)?,
        };
        if let Some((_, predecessor, _)) = reissue_data {
            ck(
                owner
                    .wallet
                    .store
                    .pndr_owner_recovery_check_reissue(&predecessor, &grant),
                "ROTATION_STARTUP_REISSUE_EXACT_CONSUMED_PREDECESSOR_AND_UNSIGNED_PREPARATION",
            )?;
            save(&self.root.join(format!("{stem}-grant.json")), &grant)?;
            Ok(OwnerProofRecoveryRequest::StartupReissue { predecessor, grant })
        } else {
            ck(
                owner
                    .wallet
                    .store
                    .pndr_owner_recovery_check_unconsumed(&grant),
                "ROTATION_RECOVERY_UNCONSUMED_EXACT_PREPARATION",
            )?;
            save(&self.root.join(format!("{stem}-grant.json")), &grant)?;
            Ok(OwnerProofRecoveryRequest::Initial(grant))
        }
    }
    fn supply_stage(&self, stage: usize, target: u64, submit: bool) -> Check {
        self.supply_stage_inner(stage, target, submit, None)
    }
    fn supply_stage_inner(
        &self,
        stage: usize,
        target: u64,
        submit: bool,
        recover: Option<SupplyProofRecovery>,
    ) -> Check {
        need(self.supply_journey() && stage < 10, "SELECTED_SUPPLY_STAGE")?;
        if !submit {
            return self.supply_prepared_readback(stage, target, true);
        }
        let handoff = native_ready_handoff()?;
        let gated = handoff.is_some();
        let (deadline, ready) = match handoff {
            Some((end, ready)) => (Some(end), Some(ready)),
            None => (None, None),
        };
        let sender = Self::supply_sender(stage);
        let request = self.supply_request(stage)?;
        let path = self.root.join(format!("supply-operation-{stage}.json"));
        need(gated || path.exists(), "SUPPLY_ORIGINAL_OPERATION_REQUIRED")?;
        let label = self.unused_label(&format!(
            "supply-{}-{stage}",
            if recover == Some(SupplyProofRecovery::StartupReissue) {
                "reissue"
            } else if recover.is_some() {
                "recover"
            } else if submit {
                "submit"
            } else {
                "prepare"
            }
        ))?;
        let recovery = if let Some(recover) = recover {
            need(
                matches!(stage, 2 | 7)
                    && submit
                    && gated
                    && (recover != SupplyProofRecovery::StartupReissue || stage == 7),
                "OWNER_RECOVERY_EXACT_FIRST_PROOF_PHASE",
            )?;
            let deadline = deadline.ok_or("OWNER_RECOVERY_PARENT")?;
            Some(if stage == 7 {
                self.supply_rotation_recovery(
                    target,
                    deadline,
                    recover == SupplyProofRecovery::StartupReissue,
                )?
            } else {
                OwnerProofRecoveryRequest::Initial(self.supply_owner_recovery(target, deadline)?)
            })
        } else {
            None
        };
        let refusal_path = self
            .root
            .join("protection-later-supply-change-refusal.json");
        let _withhold = if stage == 5 && gated && !refusal_path.exists() {
            Some(TestEnvironment::set(
                "CEC_NAM_SUPPLY_WITHHOLD_LATER_OUTPUT",
                &refusal_path,
            ))
        } else {
            None
        };
        self.actor_until_with_recovery(sender,target,true,&label,deadline,ready,recovery,None,|client,actor| {
            let (command, retained) = if path.exists() {
                let previous: Value = ck(serde_json::from_slice(&read(&path,65536)?),"SUPPLY_RETAINED_OPERATION")?;
                let retained = ck(client.load(previous["local_request_id"].as_str().ok_or("SUPPLY_LOCAL_REQUEST")?),"SUPPLY_RETAINED_CLIENT")?;
                need(retained.request_sha256_hex() == previous["request_sha256"].as_str().ok_or("SUPPLY_REQUEST_HASH")?,"EXACT_SUPPLY_RETAINED_BYTES")?;
                (previous["command"].as_str().ok_or("SUPPLY_COMMAND")?.to_owned(),retained)
            } else {
                let command = ck(client.new_contact_command_id(),"SUPPLY_NEW_COMMAND")?;
                let approval = if let Some(request) = request.clone() {
                    Command::Supply {command_id:command.clone(),request}
                } else {
                    let quote_command = Command::Quote {legs:self.supply_return_legs()?,fee:0,memo:"ordinary return of actually imported minted notes".into(),request_id:None};
                    let end=Instant::now()+Duration::from_secs(120);
                    let response=loop {
                        match client.contact_payment(quote_command.clone()) {
                            Ok(response)=>break response,
                            Err(ClientError::UnknownQueryOriginal) if Instant::now()<end=>std::thread::sleep(Duration::from_millis(200)),
                            Err(error)=>return Err(format!("SUPPLY_RETURN_QUOTE_{error}")),
                        }
                    };
                    need(response.valid_for(&quote_command),"EXACT_ORDINARY_RETURN_QUOTE")?;
                    let Response::Quote {quote}=response else {return Err("RETURN_QUOTE".into())};
                    Command::Confirm {command_id:command.clone(),quote}
                };
                let retained=ck(client.retain(crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {operation:approval}),"SUPPLY_RETAIN_APPROVAL")?;
                save(&path,&json!({"stage":stage,"command":command,"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex(),"supply":request,"ordinary_return_legs":if stage==4 {Some(self.supply_return_legs()?)} else {None}}))?;
                (command,retained)
            };
            let receipt=ck(client.receipt_file(&retained),"SUPPLY_DELIVERY_RECORD")?;
            let (action, admission) = if !receipt.exists() {
                ("deliver",client.deliver_once(&retained))
            } else {
                ("continue",client.continue_original_contact_payment(&retained))
            };
            let admission = match admission {
                Ok(response) => response,
                Err(ClientError::UnknownQueryOriginal) => {
                    let mut response=crate::runtime_ipc::RuntimeResponse::new(ResponseStatus::Unknown);
                    response.error_code=Some(crate::runtime_ipc::ResponseCode::QueryCommand);
                    response
                }
                Err(error) => {
                    eprintln!("NAM_SUPPLY_ADMISSION action={action} client_error={error}");
                    return Err("SUPPLY_ADMISSION_CLIENT_ERROR".into());
                }
            };
            // Only closed enums are logged. Unknown permits observation of this
            // exact original command, never another delivery or proof request.
            eprintln!("NAM_SUPPLY_ADMISSION {}",json!({"action":action,"status":admission.status,"error_code":admission.error_code}));
            match admission.status {
                ResponseStatus::Refused => return Err("SUPPLY_ADMISSION_REFUSED".into()),
                ResponseStatus::Deferred => return Err("SUPPLY_ADMISSION_DEFERRED".into()),
                ResponseStatus::Stopped => return Err("SUPPLY_ADMISSION_STOPPED".into()),
                ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Unknown => {}
            }
            let end=deadline.unwrap_or_else(||Instant::now()+Duration::from_secs(1800));
            loop {
                need(!actor.is_finished(),"SUPPLY_OWNER_ACTOR_TERMINATED")?;
                need(Instant::now()<end,"SUPPLY_ORIGINAL_OBSERVATION_DEADLINE")?;
                if let Ok(reply)=client.query_original(&retained) {
                    if let Some(Response::Operation {operation})=reply.contact_payment {
                        need(operation.command_id.as_deref()==Some(command.as_str()) && operation.supply==request,"SUPPLY_WHOLE_ORIGINAL_OPERATION")?;
                        if let Some(tx)=operation.transaction_id_hex {
                            if submit {
                                let address=ck(self.manifest["validators"][sender]["api_address"].as_str().ok_or("SUPPLY_API")?.parse(),"SUPPLY_API")?;
                                if let Ok(reply)=cec_api::http::post_blocking(address,&cec_api::Request::GetPaymentStatus {tx_id_hex:tx.clone()},65536,Duration::from_secs(3)) {
                                    if reply.into_result().is_ok_and(|data|data["status"]=="CHECKPOINTED") {
                                        save(&self.root.join(format!("supply-submitted-{stage}.json")),&json!({"command":command,"transaction":tx,"scope":"node_hint_authenticated_receipt_follows"}))?;
                                        return Ok(());
                                    }
                                }
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })?;
        self.supply_capture(stage, target, "submitted")?;
        if gated {
            self.supply_prepared_readback(stage, target, false)?;
        }
        Ok(())
    }
    /// Use only while the runtime writer is stopped. The normal exclusive,
    /// authenticated published open may reconcile its retained publication;
    /// subsequent reads neither admit work nor prepare protection or release.
    fn supply_diagnose(&self, stage: usize, target: u64, capacity: bool) -> Check {
        need(self.supply_journey() && stage < 10, "SELECTED_SUPPLY_STAGE")?;
        let original: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("supply-operation-{stage}.json")),
                65536,
            )?),
            "SUPPLY_DIAGNOSTIC_ORIGINAL",
        )?;
        need(
            original["stage"].as_u64() == Some(stage as u64),
            "SUPPLY_DIAGNOSTIC_STAGE",
        )?;
        let command = original["command"].as_str().ok_or("SUPPLY_COMMAND")?;
        let command_bytes: [u8; 16] = ck(
            ck(hex::decode(command), "SUPPLY_COMMAND_HEX")?.try_into(),
            "SUPPLY_COMMAND_LENGTH",
        )?;
        let sender = Self::supply_sender(stage);
        let clients = self.owner(sender).join("client");
        let socket = self.root.join(format!("owner-{sender}.sock"));
        // Require the existing context before opening the ordinary loader: no
        // context creation, receipt write or socket exchange is needed here.
        need(
            read(&clients.join("context.json"), 4096)?
                == ck(
                    RuntimeClient::encoded_query_context(&socket, &clients),
                    "SUPPLY_DIAGNOSTIC_CLIENT_CONTEXT",
                )?,
            "SUPPLY_DIAGNOSTIC_EXISTING_CLIENT_CONTEXT",
        )?;
        let client = ck(
            RuntimeClient::open(&socket, &clients),
            "SUPPLY_DIAGNOSTIC_CLIENT",
        )?;
        let retained = ck(
            client.load(
                original["local_request_id"]
                    .as_str()
                    .ok_or("SUPPLY_LOCAL_REQUEST")?,
            ),
            "SUPPLY_DIAGNOSTIC_RETAINED_REQUEST",
        )?;
        need(
            retained.command_id() == Some(command)
                && retained.local_request_id() == command
                && Some(retained.request_sha256_hex()) == original["request_sha256"].as_str(),
            "SUPPLY_DIAGNOSTIC_EXACT_ORIGINAL_REQUEST",
        )?;
        let expected = self.supply_request(stage)?;
        need(
            original["supply"] == ck(serde_json::to_value(&expected), "SUPPLY_DIAGNOSTIC_REQUEST")?,
            "SUPPLY_DIAGNOSTIC_SELECTED_REQUEST",
        )?;
        let config = self.config(sender, target, true)?;
        let mut owner = self.published(sender, &config)?;
        need(
            owner.view.height() == target,
            "SUPPLY_DIAGNOSTIC_AUTHENTICATED_HEIGHT",
        )?;
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command_bytes),
            "SUPPLY_DIAGNOSTIC_WORKFLOW",
        )?;
        let mut summary = json!({
            "stage":stage,"command":command,"request_sha256":retained.request_sha256_hex(),"original_request_bound":true,
            "scope":"authenticated_published_open_then_retained_observation",
            "authenticated_history_height":owner.view.height(),"workflow_exists":operation.is_some(),
            "native_command":null,"proof_or_signing_dispatch_retained":null,"outbox_exists":null,
            "transaction":null,"candidate_sha256":null,"intent_state":null,"state":null,
            "retained_frame_count":null,"retained_any_purpose_frame_count":null,"initial_protection_observed":null,
            "owner_recovery_predecessor_grant_sha256":null,"owner_recovery_consumed_predecessor_matches":null,
            "owner_recovery_preparation_matches_predecessor":null,"owner_recovery_source_head_sha256":null
        });
        if let Some(operation) = operation {
            need(
                operation.supply().map(|s| &s.request) == expected.as_ref(),
                "SUPPLY_DIAGNOSTIC_WORKFLOW_REQUEST",
            )?;
            if stage == 4 {
                need(
                    operation.delivery().payments() == self.supply_return_legs()?
                        && operation.delivery().fee == 0,
                    "SUPPLY_DIAGNOSTIC_RETURN_REQUEST",
                )?;
            }
            let native = operation.native_command;
            let dispatched = ck(
                owner.wallet.pndr_owner_proof_dispatched(native),
                "SUPPLY_DIAGNOSTIC_DISPATCH",
            )?;
            let outbox = ck(
                owner.wallet.store.pndr_outbox(&native),
                "SUPPLY_DIAGNOSTIC_OUTBOX",
            )?;
            let intent = ck(
                owner.wallet.store.intent_state(&native),
                "SUPPLY_DIAGNOSTIC_INTENT",
            )?;
            let (intent_state, transaction) = match intent {
                None => (None, outbox.as_ref().map(|row| row.tx)),
                Some(crate::wallet_store::IntentState::Prepared) => {
                    (Some("prepared"), outbox.as_ref().map(|row| row.tx))
                }
                Some(crate::wallet_store::IntentState::Proved { tx }) => {
                    need(
                        outbox.as_ref().is_none_or(|row| row.tx == tx),
                        "SUPPLY_DIAGNOSTIC_INTENT_OUTBOX",
                    )?;
                    (Some("proved"), Some(tx))
                }
            };
            let state = match transaction {
                Some(tx) => ck(
                    owner.wallet.store.state_data(&tx),
                    "SUPPLY_DIAGNOSTIC_STATE",
                )?
                .map(|row| row.state),
                None => None,
            };
            let mut frames = 0;
            for output in 0..outbox.as_ref().map_or(0, |row| row.outputs.len()) {
                frames += usize::from(
                    ck(
                        owner.wallet.store.pndr_frame(
                            &native,
                            output,
                            cec_crypto::pndr_nd1::Purpose::Delivery,
                        ),
                        "SUPPLY_DIAGNOSTIC_FRAME",
                    )?
                    .is_some(),
                );
            }
            let protected = ck(
                owner.wallet.store.pndr_workflow_initial_protection(&native),
                "SUPPLY_DIAGNOSTIC_INITIAL_PROTECTION",
            )?;
            // Outbox-only enumeration misses partial delivery/recovery sets.
            let mut all_frames = 0;
            for output in 0..cec_nam::note::OUTPUTS {
                for purpose in [
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                    cec_crypto::pndr_nd1::Purpose::Recovery,
                ] {
                    all_frames += usize::from(
                        ck(
                            owner.wallet.store.pndr_frame(&native, output, purpose),
                            "SUPPLY_DIAGNOSTIC_ANY_FRAME",
                        )?
                        .is_some(),
                    );
                }
            }
            if stage == 7 && self.root == Path::new(FRESH_SUPPLY_ROOT) {
                let predecessor_path = self
                    .root
                    .join("owner-authorized-rotation7-recovery-grant.json");
                if predecessor_path.exists() {
                    let raw = read(&predecessor_path, 65536)?;
                    need(
                        hex::encode(Sha256::digest(&raw)) == ROTATION_REISSUE_PREDECESSOR_SHA,
                        "SUPPLY_DIAGNOSTIC_EXACT_RECOVERY_PREDECESSOR",
                    )?;
                    let predecessor: OwnerAuthorizedProofRecovery = ck(
                        serde_json::from_slice(&raw),
                        "SUPPLY_DIAGNOSTIC_RECOVERY_PREDECESSOR",
                    )?;
                    summary["owner_recovery_predecessor_grant_sha256"] =
                        json!(ROTATION_REISSUE_PREDECESSOR_SHA);
                    summary["owner_recovery_consumed_predecessor_matches"] = json!(ck(
                        owner
                            .wallet
                            .store
                            .pndr_owner_recovery_predecessor_matches(&predecessor),
                        "SUPPLY_DIAGNOSTIC_SELECTED_RECOVERY_PREDECESSOR"
                    )?);
                    if intent_state == Some("prepared")
                        && dispatched
                        && outbox.is_none()
                        && all_frames == 0
                        && !protected
                    {
                        let binding = ck(
                            owner
                                .wallet
                                .store
                                .pndr_owner_recovery_binding(command_bytes, native),
                            "SUPPLY_DIAGNOSTIC_UNSIGNED_RECOVERY_BINDING",
                        )?;
                        summary["owner_recovery_preparation_matches_predecessor"] =
                            json!(binding.preparation == predecessor.binding.preparation);
                        summary["owner_recovery_source_head_sha256"] =
                            json!(hex::encode(binding.source_head));
                    }
                }
            }
            summary["native_command"] = json!(hex::encode(native));
            summary["proof_or_signing_dispatch_retained"] = json!(dispatched);
            summary["outbox_exists"] = json!(outbox.is_some());
            summary["transaction"] = json!(transaction.map(hex::encode));
            summary["candidate_sha256"] = json!(
                outbox
                    .as_ref()
                    .map(|row| hex::encode(Sha256::digest(&row.bytes)))
            );
            summary["intent_state"] = json!(intent_state);
            summary["state"] = json!(state);
            summary["retained_frame_count"] = json!(frames);
            summary["retained_any_purpose_frame_count"] = json!(all_frames);
            summary["initial_protection_observed"] = json!(protected);
        }
        if capacity {
            need(
                stage == 5
                    && summary["workflow_exists"] == true
                    && summary["intent_state"] == "prepared"
                    && summary["proof_or_signing_dispatch_retained"] == false
                    && summary["outbox_exists"] == false,
                "CAPACITY_PROBE_REQUIRES_ORIGINAL_UNDISPATCHED_PREPARED_BURN",
            )?;
            let native = hash(
                summary["native_command"]
                    .as_str()
                    .ok_or("CAPACITY_PROBE_NATIVE")?,
            )?;
            let before_generation = owner.wallet.store.generation();
            let before_selection = ck(
                ck(owner.wallet.store.joint_head(), "CAPACITY_PROBE_HEAD")?.selection_hash(),
                "CAPACITY_PROBE_SELECTION",
            )?;
            let before_state = owner.view.state_hash();
            let services = self.services(&config)?;
            let started = Instant::now();
            // This calls only the maintained observation/projection preflight.
            // No actor, approval, proof preparation/dispatch or native handoff.
            let result = services.preflight_full_workflow(
                &mut owner.wallet,
                native,
                services.send_publication_bound(),
            );
            let probe = match result {
                Ok(result) => {
                    json!({"accepted":true,"service_credit_authorization_verified":result.service_credit_authorization_verified})
                }
                Err(error) => json!({"accepted":false,"error_class":error.to_string()}),
            };
            need(
                owner.wallet.store.generation() == before_generation
                    && ck(
                        ck(owner.wallet.store.joint_head(), "CAPACITY_PROBE_AFTER_HEAD")?
                            .selection_hash(),
                        "CAPACITY_PROBE_AFTER_SELECTION",
                    )? == before_selection
                    && owner.view.state_hash() == before_state
                    && !ck(
                        owner.wallet.pndr_owner_proof_dispatched(native),
                        "CAPACITY_PROBE_AFTER_DISPATCH",
                    )?
                    && ck(
                        owner.wallet.store.pndr_outbox(&native),
                        "CAPACITY_PROBE_AFTER_OUTBOX",
                    )?
                    .is_none(),
                "CAPACITY_PROBE_CHANGED_RETAINED_STATE",
            )?;
            summary["capacity_probe"] = probe;
            summary["capacity_probe_elapsed_ms"] = json!(started.elapsed().as_millis());
            summary["retained_wallet_state_unchanged"] = json!(true);
            summary["scope"] = json!(
                "read_only_original_preproof_capacity_probe_no_actor_approval_proof_or_native_handoff"
            );
            let label = self.unused_label(&format!("supply-capacity-diagnose-{stage}"))?;
            save(&self.root.join(format!("{label}-result.json")), &summary)
        } else {
            let label = self.unused_label(&format!("supply-diagnose-{stage}"))?;
            save(&self.root.join(format!("{label}-before.json")), &summary)
        }
    }
    fn supply_query(&self, stage: usize, target: u64) -> Check {
        let original: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("supply-operation-{stage}.json")),
                65536,
            )?),
            "SUPPLY_QUERY_ORIGINAL",
        )?;
        let prepared: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("supply-prepared-{stage}.json")),
                65536,
            )?),
            "SUPPLY_QUERY_PREPARED",
        )?;
        let label = self.unused_label(&format!("supply-query-{stage}"))?;
        // This is the existing read-only observation allowance, not a new
        // financial parent. Fresh S08 startup and queries share one deadline.
        let started = Instant::now();
        let observation_end = if self.root == Path::new(FRESH_SUPPLY_ROOT) {
            let seconds = self.input["native_ready_parent_seconds"]
                .as_u64()
                .filter(|seconds| *seconds == 7200)
                .ok_or("FRESH_PROSPECTIVE_OBSERVATION_TIMEOUT_REQUIRED")?;
            Some(started + Duration::from_secs(seconds))
        } else {
            None
        };
        self.actor_until(
            Self::supply_sender(stage),
            target,
            true,
            &label,
            observation_end,
            None,
            |client, actor| {
                let retained = ck(
                    client.load(
                        original["local_request_id"]
                            .as_str()
                            .ok_or("QUERY_LOCAL_ID")?,
                    ),
                    "QUERY_RETAINED_BYTES",
                )?;
                need(
                    retained.request_sha256_hex()
                        == original["request_sha256"]
                            .as_str()
                            .ok_or("QUERY_REQUEST_HASH")?,
                    "QUERY_EXACT_ORIGINAL_CLIENT_BYTES",
                )?;
                // Preserve the original non-S08 startup and query allowances.
                let end = observation_end
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(120));
                let mut attempts = 0u64;
                let mut changes = 0u8;
                let mut last_class = "not_started".to_owned();
                loop {
                    if actor.is_finished() || Instant::now() >= end {
                        // Closed enum classes only; never request/operation DATA.
                        eprintln!(
                            "NAM_SUPPLY_QUERY stage=TIMEOUT class={} attempts={} elapsed_ms={} actor_finished={}",
                            last_class, attempts, started.elapsed().as_millis(), actor.is_finished(),
                        );
                        return Err("SUPPLY_QUERY_REOPEN_DEADLINE".into());
                    }
                    attempts += 1;
                    let queried = client.query_original(&retained);
                    let class = match &queried {
                        Ok(reply) => json!({"status":reply.status,"error_code":reply.error_code,"client_class":"none"}).to_string(),
                        Err(error) => json!({"status":"none","error_code":"none","client_class":error.to_string()}).to_string(),
                    };
                    if class != last_class {
                        // Bound repeated transient class oscillation. A timeout
                        // always records the final class even after this cap.
                        if changes < 16 {
                            eprintln!(
                                "NAM_SUPPLY_QUERY stage=RESPONSE class={} attempts={} elapsed_ms={}",
                                class, attempts, started.elapsed().as_millis(),
                            );
                            changes += 1;
                        }
                        last_class = class;
                    }
                    if Instant::now() >= end {
                        eprintln!(
                            "NAM_SUPPLY_QUERY stage=TIMEOUT class={} attempts={} elapsed_ms={} actor_finished={}",
                            last_class, attempts, started.elapsed().as_millis(), actor.is_finished(),
                        );
                        return Err("SUPPLY_QUERY_REOPEN_DEADLINE".into());
                    }
                    match queried {
                        Ok(reply) => match reply.status {
                            ResponseStatus::Observed => {
                                need(reply.error_code.is_none(), "SUPPLY_QUERY_OBSERVED_ERROR")?;
                                let Some(Response::Operation { operation }) = reply.contact_payment else {
                                    return Err("SUPPLY_QUERY_INVALID_OPERATION_DTO".into());
                                };
                                need(
                                    operation.command_id.as_deref() == original["command"].as_str()
                                        && operation.transaction_id_hex.as_deref()
                                            == prepared["transaction"].as_str()
                                        && operation.supply == self.supply_request(stage)?
                                        && operation.financial == api::FinancialState::VerifiedFinal
                                        && operation.initial_protection
                                            == api::InitialProtection::Established,
                                    "SUPPLY_QUERY_EXACT_SETTLED_OPERATION",
                                )?;
                                return Ok(());
                            }
                            ResponseStatus::Unknown | ResponseStatus::Deferred => {
                                need(reply.contact_payment.is_none(), "SUPPLY_QUERY_TRANSIENT_DTO")?;
                                need(
                                    matches!(reply.error_code,
                                        None | Some(crate::runtime_ipc::ResponseCode::QueryCommand
                                            | crate::runtime_ipc::ResponseCode::TransportBusy
                                            | crate::runtime_ipc::ResponseCode::TransportFailure
                                            | crate::runtime_ipc::ResponseCode::HistoryNotReady)),
                                    "SUPPLY_QUERY_NONTRANSIENT_RESPONSE",
                                )?;
                            }
                            ResponseStatus::Refused
                                if matches!(reply.error_code,
                                    Some(crate::runtime_ipc::ResponseCode::TransportBusy
                                        | crate::runtime_ipc::ResponseCode::HistoryNotReady)) =>
                            {
                                need(reply.contact_payment.is_none(), "SUPPLY_QUERY_TRANSIENT_DTO")?;
                            }
                            ResponseStatus::Refused => return Err("SUPPLY_QUERY_REFUSED".into()),
                            ResponseStatus::Stopped => return Err("SUPPLY_QUERY_STOPPED".into()),
                            ResponseStatus::Accepted => return Err("SUPPLY_QUERY_INVALID_STATUS".into()),
                        },
                        Err(ClientError::UnknownQueryOriginal | ClientError::Deferred | ClientError::Busy) => (),
                        Err(error) => return Err(format!("SUPPLY_QUERY_CLIENT_{error}")),
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            },
        )?;
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("{label}-actor.json")),
                65536,
            )?),
            "SUPPLY_QUERY_ACTOR_REPORT",
        )?;
        need(
            report["proof_jobs_started"] == 0 && report["network_jobs_started"] == 0,
            "SUPPLY_SETTLED_QUERY_REOPEN_CREATES_NO_WORK",
        )?;
        self.supply_capture(stage, target, "inspect")?;
        save(
            &self
                .root
                .join(format!("supply-{stage}-verified-final-query.json")),
            &json!({"stage":stage,"height":target,"command":original["command"],"transaction":prepared["transaction"],"financial":"verified_final","initial_protection":"established","proof_jobs_started":0,"network_jobs_started":0}),
        )
    }

    fn supply_capture(&self, stage: usize, target: u64, suffix: &str) -> Check {
        need(stage < 10, "EXACT_SUPPLY_STAGE")?;
        let record: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("supply-operation-{stage}.json")),
                65536,
            )?),
            "SUPPLY_CAPTURE_COMMAND",
        )?;
        let command: [u8; 16] = ck(
            ck(
                hex::decode(record["command"].as_str().ok_or("SUPPLY_COMMAND")?),
                "SUPPLY_COMMAND_HEX",
            )?
            .try_into(),
            "SUPPLY_COMMAND_LENGTH",
        )?;
        let sender = Self::supply_sender(stage);
        let mut owner = self.published(sender, &self.config(sender, target, true)?)?;
        if stage == 2 && suffix == "inspect" && self.root == Path::new(FRESH_SUPPLY_ROOT) {
            let grant: OwnerAuthorizedProofRecovery = ck(
                serde_json::from_slice(&read(
                    &self
                        .root
                        .join("owner-authorized-recovery-grant-correction-2.json"),
                    65536,
                )?),
                "OWNER_RECOVERY_REOPEN_GRANT",
            )?;
            need(
                grant.binding.command == command,
                "OWNER_RECOVERY_REOPEN_EXACT_COMMAND",
            )?;
            ck(
                owner
                    .wallet
                    .store
                    .pndr_owner_recovery_check_consumed(&grant),
                "OWNER_RECOVERY_DURABLE_REOPEN_DUPLICATE_REFUSAL",
            )?;
            save(
                &self.root.join("owner-authorized-recovery-reopen.json"),
                &json!({
                    "command":hex::encode(command),"authenticated_height":owner.view.height(),
                    "selected_consumption_retained":true,"second_consumption_refused":true,
                    "scope":"normal authenticated reopened financial history; duplicate refusal leaves head unchanged"
                }),
            )?;
        }
        if stage == 7
            && suffix == "inspect"
            && self.root == Path::new(FRESH_SUPPLY_ROOT)
            && self
                .root
                .join("owner-authorized-rotation7-startup-reissue-grant.json")
                .exists()
        {
            let predecessor: OwnerAuthorizedProofRecovery = ck(
                serde_json::from_slice(&read(
                    &self
                        .root
                        .join("owner-authorized-rotation7-recovery-grant.json"),
                    65536,
                )?),
                "ROTATION_STARTUP_REISSUE_REOPEN_PREDECESSOR",
            )?;
            let grant: OwnerAuthorizedProofRecovery = ck(
                serde_json::from_slice(&read(
                    &self
                        .root
                        .join("owner-authorized-rotation7-startup-reissue-grant.json"),
                    65536,
                )?),
                "ROTATION_STARTUP_REISSUE_REOPEN_GRANT",
            )?;
            need(
                grant.binding.command == command && predecessor.binding.command == command,
                "ROTATION_STARTUP_REISSUE_REOPEN_EXACT_COMMAND",
            )?;
            ck(
                owner
                    .wallet
                    .store
                    .pndr_owner_recovery_check_reissued(&predecessor, &grant),
                "ROTATION_STARTUP_REISSUE_DURABLE_REOPEN_PREDECESSOR_AND_DUPLICATE_REFUSAL",
            )?;
            save(
                &self
                    .root
                    .join("owner-authorized-rotation7-startup-reissue-reopen.json"),
                &json!({
                    "command":hex::encode(command),"authenticated_height":owner.view.height(),
                    "predecessor_consumption_retained":true,"selected_reissue_retained":true,
                    "ordinary_consumption_refused":true,"duplicate_reissue_refused":true,
                    "scope":"normal authenticated reopen; original signing uncertainty retained; no permit reconstructed"
                }),
            )?;
        }
        let operation = ck(
            owner.wallet.store.pndr_workflow_operation(&command),
            "SUPPLY_RETAINED_INTENT",
        )?
        .ok_or("SUPPLY_INTENT_MISSING")?;
        let row = ck(
            owner.wallet.store.pndr_outbox(&operation.native_command),
            "SUPPLY_OUTBOX",
        )?
        .ok_or("SUPPLY_OUTBOX_MISSING")?;
        let request = ck(
            owner
                .wallet
                .store
                .pndr_send_request(&operation.native_command),
            "SUPPLY_SEND_REQUEST",
        )?
        .ok_or("SUPPLY_SEND_REQUEST_MISSING")?;
        let intent = ck(
            owner.wallet.store.intent_data(&operation.native_command),
            "SUPPLY_MONETARY_INTENT",
        )?;
        let dispatched = ck(
            owner
                .wallet
                .pndr_owner_proof_dispatched(operation.native_command),
            "SUPPLY_RETAINED_DISPATCH",
        )?;
        let frames = ck(
            owner.wallet.store.pndr_frames(&operation.native_command),
            "SUPPLY_FRAMES",
        )?
        .unwrap_or_default();
        need(
            row.outputs.len() == Self::supply_outputs(stage) && frames.len() == row.outputs.len(),
            "EXACT_REAL_SUPPLY_OUTPUTS",
        )?;
        let outputs=row.outputs.iter().map(|output| {
            let payload=ck(cec_nam::private::Payload::decode(&output.payload),"SUPPLY_PRIVATE_PAYLOAD")?;
            Ok(json!({"index":payload.output_index,"commitment":hex::encode(ck(payload.opening.commitment(),"SUPPLY_COMMITMENT")?.bytes()),"asset":hex::encode(payload.opening.asset),"amount":payload.opening.amount.to_string(),"role":output.role,"leg":output.leg}))
        }).collect::<Check<Vec<_>>>()?;
        let candidate = ck(
            cec_nam::operation::Candidate::decode(&row.bytes),
            "SUPPLY_CANONICAL_CANDIDATE",
        )?;
        let (kind, nonce) = match candidate.body.kind {
            cec_nam::operation::Kind::Register { nonce, .. } => ("register", Some(nonce)),
            cec_nam::operation::Kind::Mint { nonce, .. } => ("mint", Some(nonce)),
            cec_nam::operation::Kind::Burn { nonce, .. } => ("burn", Some(nonce)),
            cec_nam::operation::Kind::Rotate { nonce, .. } => ("rotate", Some(nonce)),
            cec_nam::operation::Kind::Transfer => ("transfer", None),
            _ => return Err("SUPPLY_JOURNEY_KIND".into()),
        };
        save(
            &self
                .root
                .join(format!("supply-{stage}-{suffix}-retained.json")),
            &json!({"stage":stage,"command":hex::encode(command),"native_command":hex::encode(operation.native_command),"transaction":hex::encode(row.tx),"candidate_sha256":hex::encode(Sha256::digest(&row.bytes)),"kind":kind,"issuer_nonce":nonce,"monetary_proof":!candidate.proof.is_empty(),"proof_or_signing_dispatch_retained":dispatched,"inputs":intent.inputs.iter().map(hex::encode).collect::<Vec<_>>(),"fee":request.fee.to_string(),"outputs":outputs,"frames_sha256":frames.iter().map(|f|hex::encode(Sha256::digest(&f.note))).collect::<Vec<_>>()}),
        )
    }
}

// The inherited socket is an ephemeral scheduling channel from the owned
// supervisor. It grants no signing/release authority; the maintained native
// ready hook runs only after initial authorization and before fresh write guards.
fn native_ready_fd_cloexec(fd: i32) -> Check {
    need(fd >= 3, "NATIVE_READY_FD")?;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    need(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
        "NATIVE_READY_NO_WORKER_INHERITANCE",
    )
}

fn native_ready_bwrap_root(root: &Path) -> bool {
    root == Path::new(RECOVERY_ROOT)
        || cec_core::pndr_nam_s12_binding::is_fixture_root(root)
        || cec_core::pndr_dpos_s06_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s04_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s05_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s06_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s07_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s09_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s18_binding::is_fixture_root(root)
}

fn native_ready_repeats(root: &Path) -> bool {
    cec_core::pndr_dpos_s06_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s04_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s05_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s06_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s07_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s09_binding::is_fixture_root(root)
        || cec_core::pndr_swaps_s18_binding::is_fixture_root(root)
}

fn native_ready_maximum_parent_ns(root: Option<&std::ffi::OsStr>) -> u128 {
    if root.is_some_and(|root| cec_core::pndr_swaps_s18_binding::is_fixture_root(Path::new(root))) {
        return 28_800_000_000_000;
    }
    if root.is_some_and(|root| cec_core::pndr_swaps_s09_binding::is_fixture_root(Path::new(root))) {
        return 21_600_000_000_000;
    }
    let extended = root.is_some_and(|root| {
        let root = Path::new(root);
        root == Path::new(FRESH_SUPPLY_ROOT)
            || native_ready_bwrap_root(root)
            || cec_core::pndr_nam_s10_binding::is_fixture_root(root)
    });
    if extended {
        7_200_000_000_000
    } else {
        1_800_000_000_000
    }
}

// This module is cfg(test). Only the finite S07 loss sandbox can use a
// kernel-hidden host PID. The inherited socketpair and its nonce/sequence
// exchange remain the scheduling capability; this is never signing authority.
fn native_ready_w03_private_pid_scope(
    root: &Path,
    offline: bool,
    launcher: Option<&std::ffi::OsStr>,
    peer_pid: libc::pid_t,
    peer_uid: libc::uid_t,
    own_uid: libc::uid_t,
    declared: Option<libc::pid_t>,
) -> bool {
    cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS
        .iter()
        .any(|selected| root == Path::new(selected))
        && offline
        && launcher == Some(std::ffi::OsStr::new("bwrap-private-pid"))
        && peer_pid == 0
        && peer_uid == own_uid
        && declared.is_some_and(|pid| pid > 1)
}
fn native_ready_w03_loss_parent(marker: &Value, now: u128, end: u128, phase: u128) -> bool {
    let original = &marker["original_deadline"];
    let Some(start) = original["started_monotonic_ns"].as_u64().map(u128::from) else {
        return false;
    };
    let Some(limit) = original["deadline_monotonic_ns"].as_u64().map(u128::from) else {
        return false;
    };
    marker["schema"] == "cec-wallet-w03-s07-device-loss-v1"
        && marker["original_owner_processes_stopped"] == true
        && original["schema"] == "cec-wallet-w03-s07-original-deadline-v1"
        && limit.checked_sub(start) == Some(10_800_000_000_000)
        && start <= now
        && now < end
        && end <= phase
        && limit
            .checked_sub(600_000_000_000)
            .is_some_and(|admission| phase <= admission)
}

// Only S18's exact source-denied saved-material view may hide this host PID.
// The inherited same-UID socket and nonce/sequence exchange schedule existing
// native work; this branch supplies no signing, release or continuation grant.
fn native_ready_swaps_s18_private_pid_scope(
    root: &Path,
    offline: bool,
    launcher: Option<&std::ffi::OsStr>,
    peer_pid: libc::pid_t,
    peer_uid: libc::uid_t,
    own_uid: libc::uid_t,
    declared: Option<libc::pid_t>,
) -> bool {
    cec_core::pndr_swaps_s18_binding::is_fixture_root(root)
        && offline
        && launcher == Some(std::ffi::OsStr::new("bwrap-private-pid"))
        && peer_pid == 0
        && peer_uid == own_uid
        && declared.is_some_and(|pid| pid > 1)
}

fn native_ready_swaps_s18_loss_parent(
    root: &Path,
    marker: &Value,
    parent: &Value,
    parent_sha256: &str,
    boot: &str,
    now: u128,
    end: u128,
    phase: u128,
    operational: Option<&swaps_s18::OperationalWindow>,
) -> bool {
    let Some(route) = cec_core::pndr_swaps_s18_binding::for_root(root) else {
        return false;
    };
    if route == cec_core::pndr_swaps_s18_binding::FRESH_R3
        && (parent["root"] != route.root
            || !parent["fresh_instance_authorization_sha256"]
                .as_str()
                .is_some_and(|pin| hash(pin).is_ok_and(|id| hex::encode(id) == pin))
            || operational
                .is_some_and(|selected| selected.window.is_some() && !selected.fresh_r3_schedule())
            || marker.get("operational_window").is_some()
            || marker.get("operational_window_sha256").is_some())
    {
        return false;
    }
    if operational.is_some_and(|selected| {
        selected.parent != *parent || selected.parent_sha256 != parent_sha256
    }) {
        return false;
    }
    let window = operational.and_then(|selected| {
        selected
            .window
            .as_ref()
            .zip(selected.window_sha256.as_deref())
    });
    let original_primary_marker = operational.is_some_and(|selected| selected.primary_schedule())
        && marker.get("operational_window").is_none()
        && marker.get("operational_window_sha256").is_none();
    let fresh_r3_schedule = route == cec_core::pndr_swaps_s18_binding::FRESH_R3
        && operational.is_some_and(|selected| selected.fresh_r3_schedule());
    let mut fields = vec![
        "schema",
        "root",
        "restored_owner",
        "original_owner_processes_stopped",
        "original_private_sources_excluded",
        "original_deadline",
        "controller_parent_sha256",
    ];
    if window.is_some() && !original_primary_marker && !fresh_r3_schedule {
        fields.extend(["operational_window", "operational_window_sha256"]);
    }
    let exact = cec_core::cj::exact_fields(marker, &fields).is_ok();
    let number = |name: &str| parent[name].as_u64().map(u128::from);
    let (Some(start), Some(deadline), Some(work)) = (
        number("started_monotonic_ns"),
        number("deadline_monotonic_ns"),
        number("work_deadline_monotonic_ns"),
    ) else {
        return false;
    };
    let (active_start, active_work) =
        if let Some(selected) = operational.filter(|_| fresh_r3_schedule) {
            // The R3 factory has authenticated the independent reset pin, full
            // scheduling chain and consumed selection/use. Reuse those immutable
            // bounds without interpreting an R3 reset as the distinct R2 codec or
            // rewriting the original device-loss/financial parent.
            if window.is_none()
                || u128::from(selected.start) < start
                || selected.start.checked_add(28_800_000_000_000) != Some(selected.end)
                || selected.end.checked_sub(1_800_000_000_000) != Some(selected.work)
            {
                return false;
            }
            (u128::from(selected.start), u128::from(selected.work))
        } else if let Some((window, digest)) = window {
            if !original_primary_marker
                && (marker["operational_window"] != *window
                    || marker["operational_window_sha256"] != digest)
            {
                return false;
            }
            let Ok((selected_start, selected_work, _)) =
                swaps_s18::checked_window_bounds(window, parent_sha256, boot)
            else {
                return false;
            };
            if u128::from(selected_start) < start {
                return false;
            }
            (u128::from(selected_start), u128::from(selected_work))
        } else {
            (start, work)
        };
    exact
        && marker["schema"] == "cec-swaps-s18-device-loss-v1"
        && marker["root"] == route.root
        && marker["restored_owner"] == route.restored
        && marker["original_owner_processes_stopped"] == true
        && marker["original_private_sources_excluded"] == true
        && marker["original_deadline"] == *parent
        && marker["controller_parent_sha256"] == parent_sha256
        && parent["schema"] == "cec-swaps-s18-parent-v1"
        && parent["boot_id"] == boot
        && parent["budget_seconds"] == 28800
        && parent["cleanup_reserve_seconds"] == 1800
        && parent["funded_journeys_max"] == 1
        && parent["maximum_handovers"] == 50
        && start.checked_add(28_800_000_000_000) == Some(deadline)
        && deadline.checked_sub(1_800_000_000_000) == Some(work)
        && active_start <= now
        && now < end
        && end <= phase
        && phase <= active_work
}

// Bubblewrap retains one monitor between the socketpair creator and this owner.
// The authenticated controller attests its actual Popen PID on the same channel;
// kernel parent/UID metadata must independently match that single S09 hop.
// A kernel-hidden controller is accepted only in the one fresh S08 loss
// sandbox. This authenticates the fixture parent, never ledger authority.
fn native_ready_swaps_s08_loss_parent(marker: &Value, now: u128, end: u128, phase: u128) -> bool {
    let parent = &marker["original_deadline"];
    let Some(start) = parent["started_monotonic_ns"].as_u64().map(u128::from) else {
        return false;
    };
    let Some(deadline) = parent["deadline_monotonic_ns"].as_u64().map(u128::from) else {
        return false;
    };
    let Some(budget) = parent["budget_seconds"].as_u64().map(u128::from) else {
        return false;
    };
    let Some(reserve) = parent["cleanup_reserve_seconds"].as_u64().map(u128::from) else {
        return false;
    };
    marker["schema"] == "cec-swaps-s08-device-loss-v1"
        && marker["original_owner_processes_stopped"] == true
        && marker["original_private_sources_excluded"] == true
        && parent["schema"] == "cec-swaps-s08-parent-v1"
        && parent["boot_id"].as_str().is_some_and(|boot| {
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .is_ok_and(|actual| actual.trim() == boot)
        })
        && (14_400..=21_600).contains(&budget)
        && reserve >= 480
        && reserve < budget
        && start.checked_add(budget * 1_000_000_000) == Some(deadline)
        && start <= now
        && now < end
        && end <= phase
        && deadline
            .checked_sub(reserve * 1_000_000_000)
            .is_some_and(|limit| phase <= limit)
}

#[derive(Clone, Copy)]
enum SwapsS08CompletionParent {
    Ordinary,
    Recovery,
    StartupReissue,
    UnknownReissue,
    Unit4Reissue,
    Unit4CompletionAllowance,
    RetainedCandidate,
    ProtectedCandidate,
}

fn native_ready_swaps_s08_startup_reissue_parent(
    marker: &Value,
    selected: &Value,
    supplement: &Value,
    now: u128,
    end: u128,
    phase: u128,
) -> bool {
    selected["context"]["startup_reissue"] == true
        && native_ready_swaps_s08_selected_completion_parent(
            marker,
            selected,
            supplement,
            now,
            end,
            phase,
            SwapsS08CompletionParent::StartupReissue,
        )
}

fn native_ready_swaps_s08_c2_parent(
    marker: &Value,
    selection: &Value,
    supplement: &Value,
    now: u128,
    end: u128,
    phase: u128,
) -> bool {
    native_ready_swaps_s08_completion_parent(marker, selection, supplement, now, end, phase, false)
}

fn native_ready_swaps_s08_completion_parent(
    marker: &Value,
    selection: &Value,
    supplement: &Value,
    now: u128,
    end: u128,
    phase: u128,
    recovery: bool,
) -> bool {
    native_ready_swaps_s08_selected_completion_parent(
        marker,
        selection,
        supplement,
        now,
        end,
        phase,
        if recovery {
            SwapsS08CompletionParent::Recovery
        } else {
            SwapsS08CompletionParent::Ordinary
        },
    )
}

fn native_ready_swaps_s08_selected_completion_parent(
    marker: &Value,
    selection: &Value,
    supplement: &Value,
    now: u128,
    end: u128,
    phase: u128,
    kind: SwapsS08CompletionParent,
) -> bool {
    let recovery = !matches!(kind, SwapsS08CompletionParent::Ordinary);
    let selection_schema = match kind {
        SwapsS08CompletionParent::Ordinary => "cec-swaps-s08-c2-selection-v1",
        SwapsS08CompletionParent::Recovery => "cec-swaps-s08-c2r-selection-v1",
        SwapsS08CompletionParent::StartupReissue => {
            "cec-swaps-s08-c2r-startup-reissue-selection-v1"
        }
        SwapsS08CompletionParent::UnknownReissue => "cec-swaps-s08-unit3-selection-v1",
        SwapsS08CompletionParent::Unit4Reissue => "cec-swaps-s08-unit4-selection-v1",
        SwapsS08CompletionParent::Unit4CompletionAllowance => {
            "cec-swaps-s08-unit4-completion-allowance-selection-v1"
        }
        SwapsS08CompletionParent::RetainedCandidate => {
            "cec-swaps-s08-retained-completion-selection-v1"
        }
        SwapsS08CompletionParent::ProtectedCandidate => {
            "cec-swaps-s08-protected-claim-selection-v1"
        }
    };
    let supplement_schema = match kind {
        SwapsS08CompletionParent::Ordinary => "cec-swaps-s08-c2-local-supplement-v1",
        SwapsS08CompletionParent::Recovery => "cec-swaps-s08-c2r-local-supplement-v1",
        SwapsS08CompletionParent::StartupReissue => {
            "cec-swaps-s08-c2r-startup-reissue-local-supplement-v1"
        }
        SwapsS08CompletionParent::UnknownReissue => "cec-swaps-s08-unit3-local-supplement-v1",
        SwapsS08CompletionParent::Unit4Reissue => "cec-swaps-s08-unit4-local-supplement-v1",
        SwapsS08CompletionParent::Unit4CompletionAllowance => {
            "cec-swaps-s08-unit4-completion-allowance-local-supplement-v1"
        }
        SwapsS08CompletionParent::RetainedCandidate => {
            "cec-swaps-s08-retained-completion-local-supplement-v1"
        }
        SwapsS08CompletionParent::ProtectedCandidate => {
            crate::pndr_owner_backend::claim_continuation::S08_PROTECTED_CLOCK_SCHEMA
        }
    };
    let amendment = matches!(kind, SwapsS08CompletionParent::ProtectedCandidate)
        && selection["handover_time_amendment"] == true;
    let (action_seconds, budget_seconds): (u128, u128) = if amendment {
        (8400, 9000)
    } else {
        (6600, 7200)
    };
    let number = |name: &str| supplement[name].as_u64().map(u128::from);
    let (Some(start), Some(action), Some(deadline), Some(start_unix)) = (
        number("started_monotonic_ns"),
        number("action_deadline_monotonic_ns"),
        number("deadline_monotonic_ns"),
        number("start_unix"),
    ) else {
        return false;
    };
    let context = &selection["context"];
    marker["schema"] == "cec-swaps-s08-device-loss-v1"
        && marker["original_owner_processes_stopped"] == true
        && marker["original_private_sources_excluded"] == true
        && marker["original_deadline"]["schema"] == "cec-swaps-s08-parent-v1"
        && selection["schema"] == selection_schema
        && selection["offline_complete"] == true
        && context["schema"]
            == if recovery {
                "cec-swaps-s08-c2r-context-v1"
            } else {
                "cec-swaps-s08-c2-context-v1"
            }
        && supplement["schema"] == supplement_schema
        && if matches!(kind, SwapsS08CompletionParent::RetainedCandidate) {
            context["retained_completion"] == true
                && selection["mode"] == "ORDINARY_RETAINED_OUTBOX_ONLY"
                && selection["scope"] == "RETAINED_PROVED_ORIGINAL_TIME_ONLY"
                && supplement["scope"] == selection["scope"]
                && supplement["owner_decision_sha256"] == selection["owner_decision_sha256"]
                && supplement["time_owner_decision_sha256"]
                    == selection["time_owner_decision_sha256"]
                && supplement["financial_owner_decision_sha256"]
                    == selection["financial_owner_decision_sha256"]
                && selection["owner_decision_sha256"]
                    != selection["financial_owner_decision_sha256"]
        } else {
            true
        }
        && if matches!(kind, SwapsS08CompletionParent::Unit4CompletionAllowance) {
            selection["financial_slot"] == 4
                && selection["existing_unit4_slot_only"] == true
                && supplement["financial_slot"] == 4
                && supplement["existing_unit4_slot_only"] == true
                && selection["financial_owner_decision_sha256"]
                    == selection["owner_decision_sha256"]
                && supplement["owner_decision_sha256"] == selection["owner_decision_sha256"]
                && supplement["time_owner_decision_sha256"]
                    == selection["time_owner_decision_sha256"]
                && selection["time_owner_decision_sha256"] != selection["owner_decision_sha256"]
        } else {
            true
        }
        && if matches!(kind, SwapsS08CompletionParent::ProtectedCandidate) {
            context["protected_claim"] == true
                && selection["scope"] == "PROTECTED_ORIGINAL_CLAIM_ONLY"
                && supplement["scope"] == selection["scope"]
                && selection["mode"] == "PROTECTED_RETAINED_CANDIDATE_ONLY"
                && supplement["mode"] == selection["mode"]
                && (selection["release_successor"] == true)
                    == (context["release_successor"] == true)
                && (selection["release_successor"] == true)
                    == (supplement["release_successor"] == true)
                && (selection["release_execution_successor"] == true)
                    == (context["release_execution_successor"] == true)
                && (selection["release_execution_successor"] == true)
                    == (supplement["release_execution_successor"] == true)
                && (selection["handover_successor"] == true)
                    == (context["handover_successor"] == true)
                && (selection["handover_successor"] == true)
                    == (supplement["handover_successor"] == true)
                && (selection["handover_time_amendment"] == true)
                    == (context["handover_time_amendment"] == true)
                && (selection["handover_time_amendment"] == true)
                    == (supplement["handover_time_amendment"] == true)
                && (selection["handover_time_startup_execution"] == true)
                    == (context["handover_time_startup_execution"] == true)
                && (selection["handover_time_startup_execution"] == true)
                    == (supplement["handover_time_startup_execution"] == true)
                && (selection["handover_time_startup_execution"] != true
                    || (selection["handover_time_amendment"] == true
                        && [
                            "previous_time_selection_sha256",
                            "previous_time_clock_sha256",
                            "previous_time_owner_decision_sha256",
                        ]
                        .iter()
                        .all(|field| {
                            supplement[*field].is_string()
                                && supplement[*field] == selection[*field]
                        })))
                && (selection["handover_time_amendment"] != true
                    || (selection["handover_successor"] == true
                        && [
                            "previous_handover_selection_sha256",
                            "previous_handover_clock_sha256",
                            "previous_handover_owner_decision_sha256",
                            "previous_handover_query_sha256",
                            "previous_handover_pin_sha256",
                        ]
                        .iter()
                        .all(|field| {
                            supplement[*field].is_string()
                                && supplement[*field] == selection[*field]
                        })))
                && (selection["handover_successor"] != true
                    || (selection["release_successor"] == false
                        && context["release_successor"] == false
                        && supplement["release_successor"] == false
                        && selection["release_execution_successor"] == false
                        && context["release_execution_successor"] == false
                        && supplement["release_execution_successor"] == false
                        && selection["readiness_correction"] == false
                        && context["readiness_correction"] == false
                        && supplement["readiness_correction"] == false
                        && [
                            "previous_release_selection_sha256",
                            "previous_release_clock_sha256",
                            "previous_release_owner_decision_sha256",
                            "previous_release_query_sha256",
                            "previous_release_pin_sha256",
                            "previous_release_used_sha256",
                        ]
                        .iter()
                        .all(|field| {
                            supplement[*field].is_string()
                                && supplement[*field] == selection[*field]
                        })))
                && (selection["release_execution_successor"] != true
                    || (selection["release_successor"] == true
                        && [
                            "previous_release_selection_sha256",
                            "previous_release_clock_sha256",
                            "previous_release_owner_decision_sha256",
                        ]
                        .iter()
                        .all(|field| {
                            supplement[*field].is_string()
                                && supplement[*field] == selection[*field]
                        })))
                && (selection["release_successor"] != true
                    || (context["readiness_correction"] != true
                        && supplement["readiness_correction"] != true))
        } else {
            true
        }
        && supplement["root"] == cec_core::pndr_swaps_s08_binding::RUN_ROOT
        && supplement["restored_owner"] == cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT
        && context["root"] == supplement["root"]
        && context["restored_owner"] == supplement["restored_owner"]
        && if recovery {
            context["stopped"]["native_records"]
                .as_u64()
                .is_some_and(|n| n >= 152)
                && supplement["current_stopped_verification"]["native_records"]
                    == context["stopped"]["native_records"]
        } else {
            context["stopped"]["native_records"] == 104
        }
        && context["original_ticks"] == supplement["original_ticks"]
        && supplement["original_ticks"] == 3
        && context["effective_ticks"] == supplement["effective_ticks"]
        && supplement["effective_ticks"] == 4
        && context["expected"] == supplement["expected"]
        && supplement["boot_id"].as_str().is_some_and(|boot| {
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .is_ok_and(|actual| actual.trim() == boot)
        })
        && supplement["budget_seconds"].as_u64().map(u128::from) == Some(budget_seconds)
        && supplement["cleanup_reserve_seconds"] == 600
        && supplement["maximum_height"] == 4096
        && supplement["monitor_max_height"] == 4095
        && supplement["max_ticks"] == 64
        && start.checked_add(action_seconds * 1_000_000_000) == Some(action)
        && start.checked_add(budget_seconds * 1_000_000_000) == Some(deadline)
        && start_unix.checked_add(action_seconds) == number("action_deadline_unix")
        && start_unix.checked_add(budget_seconds) == number("deadline_unix")
        && start <= now
        && now < end
        && end <= phase
        && phase <= action
}

#[test]
fn swaps_s08_c2_native_ready_preserves_c1_and_uses_distinct_current_bounds() {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let marker = json!({"schema":"cec-swaps-s08-device-loss-v1", "original_owner_processes_stopped":true,
        "original_private_sources_excluded":true,"original_deadline":{"schema":"cec-swaps-s08-parent-v1","deadline_monotonic_ns":1}});
    let selection = json!({"schema":"cec-swaps-s08-c2-selection-v1","offline_complete":true,
        "context":{"schema":"cec-swaps-s08-c2-context-v1","root":cec_core::pndr_swaps_s08_binding::RUN_ROOT,
        "restored_owner":cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT,"stopped":{"native_records":104},
        "original_ticks":3,"effective_ticks":4,"expected":{"command":"same-original"}}});
    let start = 10_000_000_000u128;
    let supplement = json!({"schema":"cec-swaps-s08-c2-local-supplement-v1","root":cec_core::pndr_swaps_s08_binding::RUN_ROOT,
        "restored_owner":cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT,"original_ticks":3,"effective_ticks":4,
        "expected":{"command":"same-original"},"boot_id":boot.trim(),"budget_seconds":7200,"cleanup_reserve_seconds":600,
        "maximum_height":4096,"monitor_max_height":4095,"max_ticks":64,"started_monotonic_ns":start as u64,
        "action_deadline_monotonic_ns":(start+6_600_000_000_000) as u64,"deadline_monotonic_ns":(start+7_200_000_000_000) as u64,
        "start_unix":100,"action_deadline_unix":6700,"deadline_unix":7300});
    let end = start + 60_000_000_000;
    assert!(native_ready_swaps_s08_c2_parent(
        &marker,
        &selection,
        &supplement,
        start + 1,
        end,
        end
    ));
    for (name, value) in [
        ("effective_ticks", json!(0)),
        ("original_ticks", json!(4)),
        ("boot_id", json!("crossed")),
        ("monitor_max_height", json!(4096)),
        (
            "action_deadline_monotonic_ns",
            json!((start + 7_200_000_000_000) as u64),
        ),
    ] {
        let mut crossed = supplement.clone();
        crossed[name] = value;
        assert!(!native_ready_swaps_s08_c2_parent(
            &marker,
            &selection,
            &crossed,
            start + 1,
            end,
            end
        ));
    }
    assert!(!native_ready_swaps_s08_c2_parent(
        &marker,
        &selection,
        &supplement,
        start + 6_600_000_000_000,
        end,
        end
    ));
    assert_eq!(marker["original_deadline"]["deadline_monotonic_ns"], 1);
    let mut recovery_selection = selection.clone();
    recovery_selection["schema"] = json!("cec-swaps-s08-c2r-selection-v1");
    recovery_selection["context"]["schema"] = json!("cec-swaps-s08-c2r-context-v1");
    recovery_selection["context"]["stopped"]["native_records"] = json!(152);
    let mut recovery = supplement.clone();
    recovery["schema"] = json!("cec-swaps-s08-c2r-local-supplement-v1");
    recovery["current_stopped_verification"] = json!({"native_records":152});
    assert!(native_ready_swaps_s08_completion_parent(
        &marker,
        &recovery_selection,
        &recovery,
        start + 1,
        end,
        end,
        true
    ));
    assert!(!native_ready_swaps_s08_completion_parent(
        &marker,
        &recovery_selection,
        &recovery,
        start + 1,
        end,
        end,
        false
    ));
    recovery["current_stopped_verification"]["native_records"] = json!(104);
    assert!(!native_ready_swaps_s08_completion_parent(
        &marker,
        &recovery_selection,
        &recovery,
        start + 1,
        end,
        end,
        true
    ));
    // A separately selected startup child has its actual new schemas and a
    // current clock. Its predecessor is retained DATA, not a renewed deadline.
    recovery["current_stopped_verification"]["native_records"] = json!(152);
    let old_deadline = start + 7_200_000_000_000;
    let new_start = start + 1_000_000_000_000;
    assert!(new_start < old_deadline);
    let expected = json!({"command_id_hex":"11".repeat(16),"native_command_hex":"22".repeat(32),
        "trade_id_hex":"33".repeat(32),"escrow_hex":"44".repeat(32),
        "consumption_hex":"55".repeat(32),"condition_hex":"66".repeat(32)});
    let mut startup_selection = recovery_selection.clone();
    startup_selection["schema"] = json!("cec-swaps-s08-c2r-startup-reissue-selection-v1");
    startup_selection["context"]["startup_reissue"] = json!(true);
    startup_selection["context"]["stopped"]["native_records"] = json!(184);
    startup_selection["context"]["expected"] = expected.clone();
    let mut startup = recovery.clone();
    startup["schema"] = json!("cec-swaps-s08-c2r-startup-reissue-local-supplement-v1");
    startup["current_stopped_verification"]["native_records"] = json!(184);
    startup["expected"] = expected;
    startup["started_monotonic_ns"] = json!(new_start as u64);
    startup["action_deadline_monotonic_ns"] = json!((new_start + 6_600_000_000_000) as u64);
    startup["deadline_monotonic_ns"] = json!((new_start + 7_200_000_000_000) as u64);
    startup["start_unix"] = json!(1100);
    startup["action_deadline_unix"] = json!(7700);
    startup["deadline_unix"] = json!(8300);
    let future_ready = |selected: &Value, current: &Value, now: u128, end: u128, phase: u128| {
        native_ready_swaps_s08_startup_reissue_parent(&marker, selected, current, now, end, phase)
    };
    let new_end = new_start + 60_000_000_000;
    assert!(future_ready(
        &startup_selection,
        &startup,
        new_start + 1,
        new_end,
        new_end
    ));
    // Expiring the original recovery clock neither expires nor supplies the
    // separately selected future clock; no wait for old expiry is imposed.
    let after_old_expiry = old_deadline + 1;
    let after_old_end = old_deadline + 60_000_000_000;
    assert!(!native_ready_swaps_s08_completion_parent(
        &marker,
        &recovery_selection,
        &recovery,
        after_old_expiry,
        after_old_end,
        after_old_end,
        true
    ));
    assert!(future_ready(
        &startup_selection,
        &startup,
        after_old_expiry,
        after_old_end,
        after_old_end
    ));
    assert!(!native_ready_swaps_s08_completion_parent(
        &marker,
        &startup_selection,
        &startup,
        new_start + 1,
        new_end,
        new_end,
        true
    ));
    for (name, value) in [
        ("schema", json!("cec-swaps-s08-c2r-selection-v1")),
        ("offline_complete", json!(false)),
    ] {
        let mut crossed = startup_selection.clone();
        crossed[name] = value;
        assert!(!future_ready(
            &crossed,
            &startup,
            new_start + 1,
            new_end,
            new_end
        ));
    }
    for (name, value) in [
        ("schema", json!("cec-swaps-s08-c2-context-v1")),
        ("startup_reissue", json!(false)),
        ("root", json!("/wrong-original-root")),
        ("restored_owner", json!("/wrong-owner")),
        ("original_ticks", json!(4)),
        ("effective_ticks", json!(3)),
        ("stopped", json!({"native_records":152})),
    ] {
        let mut crossed = startup_selection.clone();
        crossed["context"][name] = value;
        assert!(!future_ready(
            &crossed,
            &startup,
            new_start + 1,
            new_end,
            new_end
        ));
    }
    for name in [
        "command_id_hex",
        "native_command_hex",
        "trade_id_hex",
        "escrow_hex",
        "consumption_hex",
        "condition_hex",
    ] {
        let mut crossed = startup_selection.clone();
        crossed["context"]["expected"][name] = json!("crossed-original");
        assert!(!future_ready(
            &crossed,
            &startup,
            new_start + 1,
            new_end,
            new_end
        ));
    }
    for (name, value) in [
        ("schema", json!("cec-swaps-s08-c2r-local-supplement-v1")),
        ("boot_id", json!("crossed-boot")),
        ("original_ticks", json!(4)),
        ("effective_ticks", json!(3)),
        ("budget_seconds", json!(7201)),
        ("cleanup_reserve_seconds", json!(599)),
        ("maximum_height", json!(4097)),
        ("monitor_max_height", json!(4096)),
        ("max_ticks", json!(65)),
        (
            "current_stopped_verification",
            json!({"native_records":152}),
        ),
        (
            "action_deadline_monotonic_ns",
            json!((new_start + 6_600_000_000_001) as u64),
        ),
        (
            "deadline_monotonic_ns",
            json!((new_start + 7_200_000_000_001) as u64),
        ),
        ("action_deadline_unix", json!(7701)),
        ("deadline_unix", json!(8301)),
    ] {
        let mut crossed = startup.clone();
        crossed[name] = value;
        assert!(!future_ready(
            &startup_selection,
            &crossed,
            new_start + 1,
            new_end,
            new_end
        ));
    }
    let action = new_start + 6_600_000_000_000;
    assert!(!future_ready(
        &startup_selection,
        &startup,
        new_start + 1,
        action + 1,
        action + 1
    ));
    assert!(!future_ready(
        &startup_selection,
        &startup,
        new_start + 1,
        new_end,
        action + 1
    ));
    assert!(!future_ready(
        &startup_selection,
        &startup,
        action,
        action,
        action
    ));
    assert_eq!(marker["original_deadline"]["deadline_monotonic_ns"], 1);
}

#[test]
fn unused_label_preserves_existing_plain_json_capture() {
    use std::os::unix::fs::DirBuilderExt;
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let scratch = Scratch(
        std::env::temp_dir().join(format!("cec-native-capture-label-{}", hex::encode(nonce))),
    );
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch.0)
        .unwrap();
    let root = &scratch.0;
    let base = "unit4-consumption-reconciliation";
    assert_eq!(unused_capture_label(root, base).unwrap(), base);
    let original = root.join(format!("{base}.json"));
    save(&original, &json!({"current_height":1614})).unwrap();
    let retained = std::fs::read(&original).unwrap();
    let next = unused_capture_label(root, base).unwrap();
    assert_eq!(next, format!("{base}-attempt-1"));
    save(
        &root.join(format!("{next}.json")),
        &json!({"current_height":1615}),
    )
    .unwrap();
    assert_eq!(std::fs::read(&original).unwrap(), retained);
    assert!(root.join(format!("{base}-attempt-1.json")).exists());
    save(
        &root.join(format!("{base}-attempt-2-config.json")),
        &json!({}),
    )
    .unwrap();
    assert_eq!(
        unused_capture_label(root, base).unwrap(),
        format!("{base}-attempt-3")
    );
    for attempt in 0..256 {
        let label = if attempt == 0 {
            base.to_owned()
        } else {
            format!("{base}-attempt-{attempt}")
        };
        let path = root.join(format!("{label}.json"));
        if !path.exists() {
            save(&path, &json!({})).unwrap();
        }
    }
    assert_eq!(
        unused_capture_label(root, base).unwrap_err(),
        "FINITE_CAPTURE_LIMIT"
    );
    assert_eq!(std::fs::read(&original).unwrap(), retained);
}

#[test]
fn swaps_s08_retained_candidate_uses_only_prospective_time_bounds() {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let root = cec_core::pndr_swaps_s08_binding::RUN_ROOT;
    let restored = cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT;
    let marker = json!({"schema":"cec-swaps-s08-device-loss-v1","original_owner_processes_stopped":true,"original_private_sources_excluded":true,"original_deadline":{"schema":"cec-swaps-s08-parent-v1","deadline_monotonic_ns":1}});
    let selected = json!({"schema":"cec-swaps-s08-retained-completion-selection-v1","mode":"ORDINARY_RETAINED_OUTBOX_ONLY","scope":"RETAINED_PROVED_ORIGINAL_TIME_ONLY","offline_complete":true,"owner_decision_sha256":"11".repeat(32),"time_owner_decision_sha256":"11".repeat(32),"financial_owner_decision_sha256":"22".repeat(32),"context":{"schema":"cec-swaps-s08-c2r-context-v1","retained_completion":true,"root":root,"restored_owner":restored,"stopped":{"native_records":256},"original_ticks":3,"effective_ticks":4,"expected":{"native_command_hex":"33".repeat(32)}}});
    let start = 100_000_000_000u128;
    let end = start + 60_000_000_000;
    let current = json!({"schema":"cec-swaps-s08-retained-completion-local-supplement-v1","scope":"RETAINED_PROVED_ORIGINAL_TIME_ONLY","root":root,"restored_owner":restored,"owner_decision_sha256":selected["owner_decision_sha256"],"time_owner_decision_sha256":selected["time_owner_decision_sha256"],"financial_owner_decision_sha256":selected["financial_owner_decision_sha256"],"expected":selected["context"]["expected"],"original_ticks":3,"effective_ticks":4,"current_stopped_verification":{"native_records":256},"boot_id":boot.trim(),"budget_seconds":7200,"cleanup_reserve_seconds":600,"maximum_height":4096,"monitor_max_height":4095,"max_ticks":64,"started_monotonic_ns":start as u64,"action_deadline_monotonic_ns":(start+6_600_000_000_000) as u64,"deadline_monotonic_ns":(start+7_200_000_000_000) as u64,"start_unix":1000,"action_deadline_unix":7600,"deadline_unix":8200});
    let check = |selection: &Value, supplement: &Value, now, end| {
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            selection,
            supplement,
            now,
            end,
            end,
            SwapsS08CompletionParent::RetainedCandidate,
        )
    };
    assert!(check(&selected, &current, start + 1, end));
    assert!(!check(
        &selected,
        &current,
        start + 6_600_000_000_000,
        start + 6_600_000_000_000
    ));
    for (key, value) in [
        ("boot_id", json!("crossed")),
        ("action_deadline_unix", json!(7601)),
        ("time_owner_decision_sha256", json!("crossed")),
        (
            "current_stopped_verification",
            json!({"native_records":255}),
        ),
    ] {
        let mut crossed = current.clone();
        crossed[key] = value;
        assert!(!check(&selected, &crossed, start + 1, end));
    }
    let mut crossed = selected.clone();
    crossed["context"]["retained_completion"] = json!(false);
    assert!(!check(&crossed, &current, start + 1, end));
    assert_eq!(marker["original_deadline"]["deadline_monotonic_ns"], 1);
}

#[test]
fn s08_protected_release_clock_is_separate_and_preserves_protected_scope() {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let root = cec_core::pndr_swaps_s08_binding::RUN_ROOT;
    let owner = cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT;
    let marker = json!({"schema":"cec-swaps-s08-device-loss-v1","original_owner_processes_stopped":true,"original_private_sources_excluded":true,"original_deadline":{"schema":"cec-swaps-s08-parent-v1","deadline_monotonic_ns":1}});
    let selected = json!({"schema":"cec-swaps-s08-protected-claim-selection-v1","offline_complete":true,"scope":"PROTECTED_ORIGINAL_CLAIM_ONLY","mode":"PROTECTED_RETAINED_CANDIDATE_ONLY","release_successor":true,"context":{"schema":"cec-swaps-s08-c2r-context-v1","protected_claim":true,"release_successor":true,"readiness_correction":false,"root":root,"restored_owner":owner,"stopped":{"native_records":288},"original_ticks":3,"effective_ticks":4,"expected":{"native_command_hex":"33".repeat(32)}}});
    let start = 100_000_000_000u128;
    let end = start + 60_000_000_000;
    let current = json!({"schema":crate::pndr_owner_backend::claim_continuation::S08_PROTECTED_CLOCK_SCHEMA,"scope":selected["scope"],"mode":selected["mode"],"release_successor":true,"readiness_correction":false,"root":root,"restored_owner":owner,"expected":selected["context"]["expected"],"original_ticks":3,"effective_ticks":4,"current_stopped_verification":{"native_records":288},"boot_id":boot.trim(),"budget_seconds":7200,"cleanup_reserve_seconds":600,"maximum_height":4096,"monitor_max_height":4095,"max_ticks":64,"started_monotonic_ns":start as u64,"action_deadline_monotonic_ns":(start+6_600_000_000_000) as u64,"deadline_monotonic_ns":(start+7_200_000_000_000) as u64,"start_unix":1000,"action_deadline_unix":7600,"deadline_unix":8200});
    let check = |s: &Value, c: &Value| {
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            s,
            c,
            start + 1,
            end,
            end,
            SwapsS08CompletionParent::ProtectedCandidate,
        )
    };
    assert!(check(&selected, &current)); // The old parent clock is already expired.
    for (key, value) in [
        ("release_successor", json!(false)),
        ("readiness_correction", json!(true)),
        ("boot_id", json!("crossed")),
        ("action_deadline_unix", json!(7601)),
        ("scope", json!("ORDINARY_RETAINED_OUTBOX_ONLY")),
    ] {
        let mut crossed = current.clone();
        crossed[key] = value;
        assert!(!check(&selected, &crossed));
    }
    let mut crossed = selected.clone();
    crossed["context"]["release_successor"] = json!(false);
    assert!(!check(&crossed, &current));
    assert!(!native_ready_swaps_s08_selected_completion_parent(
        &marker,
        &selected,
        &current,
        start + 6_600_000_000_000,
        start + 6_600_000_000_000,
        start + 6_600_000_000_000,
        SwapsS08CompletionParent::ProtectedCandidate
    ));
    // Startup-only execution chooses a separately recorded current clock for
    // the still-unused RELEASE slot. Old packet hashes are lineage, not time.
    let execution_clock =
        crate::pndr_owner_backend::claim_continuation::S08_RELEASE_EXECUTION_CLOCK;
    assert_eq!(
        protected_claim_clock_for_selection(
            Path::new(root),
            &Path::new(root).join(PROTECTED_RELEASE_EXECUTION_SELECTION)
        ),
        Some(execution_clock)
    );
    assert_eq!(
        protected_claim_clock_for_selection(
            Path::new(root),
            &Path::new(root).join(PROTECTED_RELEASE_SELECTION)
        ),
        Some(crate::pndr_owner_backend::claim_continuation::S08_RELEASE_CLOCK)
    );
    assert!(
        protected_claim_clock_for_selection(
            Path::new(root),
            &Path::new(root).join("unselected-execution.json")
        )
        .is_none()
    );
    let mut execution_selection = selected.clone();
    execution_selection["release_execution_successor"] = json!(true);
    execution_selection["context"]["release_execution_successor"] = json!(true);
    let mut execution = current.clone();
    execution["release_execution_successor"] = json!(true);
    for (index, field) in [
        "previous_release_selection_sha256",
        "previous_release_clock_sha256",
        "previous_release_owner_decision_sha256",
    ]
    .iter()
    .enumerate()
    {
        execution_selection[*field] = json!(format!("{:02x}", index + 1).repeat(32));
        execution[*field] = execution_selection[*field].clone();
    }
    assert!(check(&execution_selection, &execution));
    assert!(!check(&execution_selection, &current));
    assert!(!check(&selected, &execution));
    for field in [
        "release_execution_successor",
        "previous_release_selection_sha256",
        "previous_release_clock_sha256",
        "previous_release_owner_decision_sha256",
    ] {
        let mut crossed = execution.clone();
        crossed.as_object_mut().unwrap().remove(field);
        assert!(!check(&execution_selection, &crossed));
        crossed[field] = json!("crossed");
        assert!(!check(&execution_selection, &crossed));
    }
    assert_eq!(
        protected_claim_clock_for_selection(
            Path::new(root),
            &Path::new(root).join(PROTECTED_HANDOVER_SELECTION)
        ),
        Some(crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_CLOCK)
    );
    let mut handover_selection = selected.clone();
    let mut handover = current.clone();
    handover_selection["handover_successor"] = json!(true);
    handover_selection["context"]["handover_successor"] = json!(true);
    handover["handover_successor"] = json!(true);
    for field in [
        "release_successor",
        "release_execution_successor",
        "readiness_correction",
    ] {
        handover_selection[field] = json!(false);
        handover_selection["context"][field] = json!(false);
        handover[field] = json!(false);
    }
    for (index, field) in [
        "previous_release_selection_sha256",
        "previous_release_clock_sha256",
        "previous_release_owner_decision_sha256",
        "previous_release_query_sha256",
        "previous_release_pin_sha256",
        "previous_release_used_sha256",
    ]
    .iter()
    .enumerate()
    {
        handover_selection[*field] = json!(format!("{:02x}", index + 11).repeat(32));
        handover[*field] = handover_selection[*field].clone();
    }
    assert!(check(&handover_selection, &handover));
    assert!(!check(&handover_selection, &execution));
    assert!(!check(&execution_selection, &handover));
    for field in [
        "handover_successor",
        "previous_release_clock_sha256",
        "previous_release_query_sha256",
        "previous_release_pin_sha256",
        "previous_release_used_sha256",
    ] {
        let mut crossed = handover.clone();
        crossed.as_object_mut().unwrap().remove(field);
        assert!(!check(&handover_selection, &crossed));
    }
    for field in [
        "release_successor",
        "release_execution_successor",
        "readiness_correction",
    ] {
        let mut crossed = handover.clone();
        crossed[field] = json!(true);
        assert!(!check(&handover_selection, &crossed));
    }
    assert_eq!(
        protected_claim_clock_for_selection(
            Path::new(root),
            &Path::new(root).join(PROTECTED_HANDOVER_TIME_SELECTION)
        ),
        Some(crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_TIME_CLOCK)
    );
    let mut time_selection = handover_selection.clone();
    let mut time = handover.clone();
    time_selection["handover_time_amendment"] = json!(true);
    time_selection["context"]["handover_time_amendment"] = json!(true);
    time["handover_time_amendment"] = json!(true);
    time["budget_seconds"] = json!(9000);
    time["action_deadline_monotonic_ns"] = json!((start + 8_400_000_000_000) as u64);
    time["deadline_monotonic_ns"] = json!((start + 9_000_000_000_000) as u64);
    time["action_deadline_unix"] = json!(9400);
    time["deadline_unix"] = json!(10000);

    for (index, field) in [
        "previous_handover_selection_sha256",
        "previous_handover_clock_sha256",
        "previous_handover_owner_decision_sha256",
        "previous_handover_query_sha256",
        "previous_handover_pin_sha256",
    ]
    .iter()
    .enumerate()
    {
        time_selection[*field] = json!(format!("{:02x}", index + 21).repeat(32));
        time[*field] = time_selection[*field].clone();
    }
    assert!(check(&time_selection, &time));
    let mut historical_outer = time.clone();
    historical_outer["handover_time_amendment"] = json!(false);
    assert!(!check(&handover_selection, &historical_outer));

    assert!(!check(&time_selection, &handover));
    assert!(!check(&handover_selection, &time));
    for field in [
        "handover_time_amendment",
        "previous_handover_clock_sha256",
        "previous_handover_query_sha256",
        "previous_handover_pin_sha256",
    ] {
        let mut crossed = time.clone();
        crossed.as_object_mut().unwrap().remove(field);
        assert!(!check(&time_selection, &crossed));
    }
    assert_eq!(
        protected_claim_clock_for_selection(
            Path::new(root),
            &Path::new(root).join(PROTECTED_HANDOVER_TIME_STARTUP_SELECTION)
        ),
        Some(crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_TIME_STARTUP_CLOCK)
    );
    let mut startup_selection = time_selection.clone();
    let mut startup = time.clone();
    startup_selection["handover_time_startup_execution"] = json!(true);
    startup_selection["context"]["handover_time_startup_execution"] = json!(true);
    startup["handover_time_startup_execution"] = json!(true);
    for (index, field) in [
        "previous_time_selection_sha256",
        "previous_time_clock_sha256",
        "previous_time_owner_decision_sha256",
    ]
    .iter()
    .enumerate()
    {
        startup_selection[*field] = json!(format!("{:02x}", index + 31).repeat(32));
        startup[*field] = startup_selection[*field].clone();
    }
    assert!(check(&startup_selection, &startup));
    assert!(!check(&startup_selection, &time));
    assert!(!check(&time_selection, &startup));
    for field in [
        "handover_time_startup_execution",
        "previous_time_selection_sha256",
        "previous_time_clock_sha256",
        "previous_time_owner_decision_sha256",
    ] {
        let mut crossed = startup.clone();
        crossed.as_object_mut().unwrap().remove(field);
        assert!(!check(&startup_selection, &crossed));
    }
}

#[test]
fn swaps_s08_unit4_completion_clock_keeps_existing_financial_slot() {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let root = cec_core::pndr_swaps_s08_binding::RUN_ROOT;
    let restored = cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT;
    let marker = json!({"schema":"cec-swaps-s08-device-loss-v1","original_owner_processes_stopped":true,"original_private_sources_excluded":true,"original_deadline":{"schema":"cec-swaps-s08-parent-v1","deadline_monotonic_ns":1}});
    let selected = json!({"schema":"cec-swaps-s08-unit4-completion-allowance-selection-v1","offline_complete":true,"financial_slot":4,"existing_unit4_slot_only":true,"financial_owner_decision_sha256":"11".repeat(32),"owner_decision_sha256":"11".repeat(32),"time_owner_decision_sha256":"22".repeat(32),"context":{"schema":"cec-swaps-s08-c2r-context-v1","root":root,"restored_owner":restored,"stopped":{"native_records":248},"original_ticks":3,"effective_ticks":4,"expected":{"native_command_hex":"33".repeat(32)}}});
    let start = 100_000_000_000u128;
    let end = start + 60_000_000_000;
    let current = json!({"schema":"cec-swaps-s08-unit4-completion-allowance-local-supplement-v1","root":root,"restored_owner":restored,"financial_slot":4,"existing_unit4_slot_only":true,"owner_decision_sha256":selected["owner_decision_sha256"],"time_owner_decision_sha256":selected["time_owner_decision_sha256"],"expected":selected["context"]["expected"],"original_ticks":3,"effective_ticks":4,"current_stopped_verification":{"native_records":248},"boot_id":boot.trim(),"budget_seconds":7200,"cleanup_reserve_seconds":600,"maximum_height":4096,"monitor_max_height":4095,"max_ticks":64,"started_monotonic_ns":start as u64,"action_deadline_monotonic_ns":(start+6_600_000_000_000)as u64,"deadline_monotonic_ns":(start+7_200_000_000_000)as u64,"start_unix":1000,"action_deadline_unix":7600,"deadline_unix":8200});
    let check = |s: &Value, v: &Value, now| {
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            s,
            v,
            now,
            end,
            end,
            SwapsS08CompletionParent::Unit4CompletionAllowance,
        )
    };
    assert!(check(&selected, &current, start + 1));
    for (key, value) in [
        ("schema", json!("cec-swaps-s08-unit4-local-supplement-v1")),
        ("financial_slot", json!(5)),
        ("existing_unit4_slot_only", json!(false)),
        (
            "time_owner_decision_sha256",
            selected["owner_decision_sha256"].clone(),
        ),
    ] {
        let mut crossed = current.clone();
        crossed[key] = value;
        assert!(!check(&selected, &crossed, start + 1));
    }
    assert!(!check(&selected, &current, start + 6_600_000_000_000));
}

#[test]
fn swaps_s08_unit4_clock_is_distinct_from_expired_unit3() {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let root = cec_core::pndr_swaps_s08_binding::RUN_ROOT;
    let restored = cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT;
    let marker = json!({"schema":"cec-swaps-s08-device-loss-v1","original_owner_processes_stopped":true,"original_private_sources_excluded":true,"original_deadline":{"schema":"cec-swaps-s08-parent-v1","deadline_monotonic_ns":1}});
    let selected = json!({"schema":"cec-swaps-s08-unit4-selection-v1","offline_complete":true,"context":{"schema":"cec-swaps-s08-c2r-context-v1","root":root,"restored_owner":restored,"stopped":{"native_records":232},"original_ticks":3,"effective_ticks":4,"expected":{"native_command_hex":"11".repeat(32)}}});
    let start = 100_000_000_000u128;
    let end = start + 60_000_000_000;
    let current = json!({"schema":"cec-swaps-s08-unit4-local-supplement-v1","root":root,"restored_owner":restored,"expected":selected["context"]["expected"],"original_ticks":3,"effective_ticks":4,"current_stopped_verification":{"native_records":232},"boot_id":boot.trim(),"budget_seconds":7200,"cleanup_reserve_seconds":600,"maximum_height":4096,"monitor_max_height":4095,"max_ticks":64,"started_monotonic_ns":start as u64,"action_deadline_monotonic_ns":(start+6_600_000_000_000)as u64,"deadline_monotonic_ns":(start+7_200_000_000_000)as u64,"start_unix":1000,"action_deadline_unix":7600,"deadline_unix":8200});
    let check = |selection: &Value, value: &Value, now| {
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            selection,
            value,
            now,
            end,
            end,
            SwapsS08CompletionParent::Unit4Reissue,
        )
    };
    assert!(check(&selected, &current, start + 1));
    let mut crossed = current.clone();
    crossed["schema"] = json!("cec-swaps-s08-unit3-local-supplement-v1");
    assert!(!check(&selected, &crossed, start + 1));
    crossed = current.clone();
    crossed["deadline_monotonic_ns"] = json!((start + 7_200_000_000_001) as u64);
    assert!(!check(&selected, &crossed, start + 1));
    crossed = current.clone();
    crossed["effective_ticks"] = json!(0);
    assert!(!check(&selected, &crossed, start + 1));
    assert!(!check(&selected, &current, start + 6_600_000_000_000));
}

#[test]
fn swaps_s08_unit3_clock_is_distinct_from_unknown_predecessor() {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let marker = json!({"schema":"cec-swaps-s08-device-loss-v1","original_owner_processes_stopped":true,
        "original_private_sources_excluded":true,"original_deadline":{"schema":"cec-swaps-s08-parent-v1","deadline_monotonic_ns":1}});
    let root = cec_core::pndr_swaps_s08_binding::RUN_ROOT;
    let restored = cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT;
    let selection = json!({"schema":"cec-swaps-s08-unit3-selection-v1","offline_complete":true,
        "context":{"schema":"cec-swaps-s08-c2r-context-v1","root":root,"restored_owner":restored,"unit3_amendment":true,
        "stopped":{"native_records":216},"original_ticks":3,"effective_ticks":4,"expected":{"consumption_hex":"11".repeat(32)}}});
    let start = 100_000_000_000u128;
    let current = json!({"schema":"cec-swaps-s08-unit3-local-supplement-v1","root":root,"restored_owner":restored,
        "original_ticks":3,"effective_ticks":4,"expected":selection["context"]["expected"],"boot_id":boot.trim(),
        "current_stopped_verification":{"native_records":216},"budget_seconds":7200,"cleanup_reserve_seconds":600,
        "maximum_height":4096,"monitor_max_height":4095,"max_ticks":64,"started_monotonic_ns":start as u64,
        "action_deadline_monotonic_ns":(start+6_600_000_000_000) as u64,"deadline_monotonic_ns":(start+7_200_000_000_000) as u64,
        "start_unix":1000,"action_deadline_unix":7600,"deadline_unix":8200});
    let end = start + 60_000_000_000;
    let check = |selected: &Value, value: &Value, now, end, phase| {
        native_ready_swaps_s08_selected_completion_parent(
            &marker,
            selected,
            value,
            now,
            end,
            phase,
            SwapsS08CompletionParent::UnknownReissue,
        )
    };
    assert!(check(&selection, &current, start + 1, end, end));
    assert_eq!(marker["original_deadline"]["deadline_monotonic_ns"], 1);
    let mut crossed = selection.clone();
    crossed["schema"] = json!("cec-swaps-s08-c2r-startup-reissue-selection-v1");
    assert!(!check(&crossed, &current, start + 1, end, end));
    crossed = selection.clone();
    crossed["context"]["expected"]["consumption_hex"] = json!("crossed");
    assert!(!check(&crossed, &current, start + 1, end, end));
    for (key, value) in [
        ("schema", json!("cec-swaps-s08-unit2-local-supplement-v1")),
        ("boot_id", json!("crossed")),
        ("cleanup_reserve_seconds", json!(599)),
        ("effective_ticks", json!(3)),
        ("original_ticks", json!(4)),
        (
            "current_stopped_verification",
            json!({"native_records":208}),
        ),
        (
            "action_deadline_monotonic_ns",
            json!((start + 6_600_000_000_001) as u64),
        ),
    ] {
        let mut crossed = current.clone();
        crossed[key] = value;
        assert!(!check(&selection, &crossed, start + 1, end, end));
    }
    assert!(!check(
        &selection,
        &current,
        start + 1,
        end,
        start + 6_600_000_000_001
    ));
    assert!(!check(
        &selection,
        &current,
        start + 6_600_000_000_000,
        start + 6_600_000_000_000,
        start + 6_600_000_000_000
    ));
}

fn native_ready_swaps_s08_c1_parent(
    marker: &Value,
    selection: &Value,
    supplement: &Value,
    now: u128,
    end: u128,
    phase: u128,
) -> bool {
    let number = |key: &str| supplement[key].as_u64().map(u128::from);
    let Some(start) = number("started_monotonic_ns") else {
        return false;
    };
    let Some(action) = number("action_deadline_monotonic_ns") else {
        return false;
    };
    let Some(deadline) = number("deadline_monotonic_ns") else {
        return false;
    };
    let Some(start_unix) = number("start_unix") else {
        return false;
    };
    let context = &selection["context"];
    marker["schema"] == "cec-swaps-s08-device-loss-v1"
        && marker["original_owner_processes_stopped"] == true
        && marker["original_private_sources_excluded"] == true
        && marker["original_deadline"]["schema"] == "cec-swaps-s08-parent-v1"
        && selection["schema"] == "cec-swaps-s08-c1-selection-v1"
        && selection["offline_complete"] == true
        && context["schema"] == "cec-swaps-s08-c1-context-v1"
        && supplement["schema"] == "cec-swaps-s08-c1-local-supplement-v1"
        && supplement["root"] == cec_core::pndr_swaps_s08_binding::RUN_ROOT
        && supplement["restored_owner"] == cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT
        && context["root"] == supplement["root"]
        && context["restored_owner"] == supplement["restored_owner"]
        && context["stopped"]["native_records"] == 72
        && context["expected"] == supplement["expected"]
        && supplement["boot_id"] == marker["original_deadline"]["boot_id"]
        && supplement["boot_id"].as_str().is_some_and(|boot| {
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .is_ok_and(|actual| actual.trim() == boot)
        })
        && supplement["budget_seconds"] == 7200
        && supplement["cleanup_reserve_seconds"] == 600
        && supplement["maximum_height"] == 4096
        && supplement["monitor_max_height"] == 4095
        && supplement["max_ticks"] == 64
        && supplement["prior_ticks"] == 3
        && start.checked_add(6_600_000_000_000) == Some(action)
        && start.checked_add(7_200_000_000_000) == Some(deadline)
        && start_unix.checked_add(6600) == number("action_deadline_unix")
        && start_unix.checked_add(7200) == number("deadline_unix")
        && start <= now
        && now < end
        && end <= phase
        && phase <= action
}

#[test]
fn swaps_s08_c1_native_ready_keeps_original_parent_and_bounds() {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let old_start = 1_000_000_000u128;
    let old_end = old_start + 18_000_000_000_000;
    let marker = json!({"schema":"cec-swaps-s08-device-loss-v1",
        "original_owner_processes_stopped":true,"original_private_sources_excluded":true,
        "original_deadline":{"schema":"cec-swaps-s08-parent-v1","boot_id":boot.trim(),
            "started_monotonic_ns":old_start as u64,"deadline_monotonic_ns":old_end as u64,
            "budget_seconds":18000,"cleanup_reserve_seconds":600}});
    let start = old_end + 1_000_000_000;
    let selection = json!({"schema":"cec-swaps-s08-c1-selection-v1","offline_complete":true,
        "context":{"schema":"cec-swaps-s08-c1-context-v1",
            "root":cec_core::pndr_swaps_s08_binding::RUN_ROOT,
            "restored_owner":cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT,
            "stopped":{"native_records":72},"expected":{"trade":"original"}}});
    let supplement = json!({"schema":"cec-swaps-s08-c1-local-supplement-v1",
        "root":cec_core::pndr_swaps_s08_binding::RUN_ROOT,
        "restored_owner":cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT,
        "boot_id":boot.trim(),"budget_seconds":7200,"cleanup_reserve_seconds":600,
        "maximum_height":4096,"monitor_max_height":4095,"max_ticks":64,"prior_ticks":3,
        "started_monotonic_ns":start as u64,"action_deadline_monotonic_ns":(start+6_600_000_000_000) as u64,
        "deadline_monotonic_ns":(start+7_200_000_000_000) as u64,
        "start_unix":100,"action_deadline_unix":6700,"deadline_unix":7300,
        "expected":{"trade":"original"}});
    let now = start + 1_000_000_000;
    let end = now + 1_000_000_000;
    let phase = start + 6_600_000_000_000;
    assert!(!native_ready_swaps_s08_loss_parent(
        &marker, now, end, phase
    ));
    assert!(native_ready_swaps_s08_c1_parent(
        &marker,
        &selection,
        &supplement,
        now,
        end,
        phase
    ));
    assert!(!native_ready_swaps_s08_c1_parent(
        &marker,
        &selection,
        &supplement,
        now,
        end,
        phase + 1
    ));
    assert!(!native_ready_swaps_s08_c1_parent(
        &marker,
        &selection,
        &supplement,
        phase,
        phase + 1,
        phase + 1
    ));
    for (field, value) in [
        ("boot_id", json!("other-boot")),
        ("prior_ticks", json!(0)),
        ("monitor_max_height", json!(4096)),
        ("expected", json!({"trade":"other"})),
        ("action_deadline_monotonic_ns", json!(phase as u64 + 1)),
    ] {
        let mut crossed = supplement.clone();
        crossed[field] = value;
        assert!(!native_ready_swaps_s08_c1_parent(
            &marker, &selection, &crossed, now, end, phase
        ));
    }
}

// Operational scheduling cannot fall back to any older clock family, even
// when only a selection/clock variable survived the launcher environment.
fn native_ready_swaps_s08_operational_env(
    names: impl IntoIterator<Item = std::ffi::OsString>,
) -> Check<bool> {
    let expected = [
        "CEC_SWAPS_S08_OPERATIONAL_EXTENSION",
        "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION",
        "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK",
    ];
    let mut present = [false; 3];
    let mut operational = false;
    let mut mixed = false;
    for name in names {
        let name = name.to_string_lossy();
        if name.starts_with("CEC_SWAPS_S08_OPERATIONAL_EXTENSION") {
            operational = true;
            if let Some(index) = expected.iter().position(|expected| *expected == name) {
                present[index] = true;
            } else {
                mixed = true;
            }
        }
        mixed |= [
            "CEC_SWAPS_S08_C1_",
            "CEC_SWAPS_S08_C2_",
            "CEC_SWAPS_S08_C2R_",
            "CEC_SWAPS_S08_UNIT2_",
            "CEC_SWAPS_S08_UNIT3_",
            "CEC_SWAPS_S08_UNIT4_",
            "CEC_SWAPS_S08_STARTUP_REISSUE_",
            "CEC_SWAPS_S08_RETAINED_COMPLETION_",
            "CEC_SWAPS_S08_PROTECTED_",
            "CEC_W03_S07_CONTINUATION",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix));
    }
    need(
        !operational || (present.into_iter().all(|present| present) && !mixed),
        "S08_OPERATIONAL_NATIVE_READY_ENVIRONMENT",
    )?;
    Ok(operational)
}

fn native_ready_swaps_s08_operational_parent(
    marker: &Value,
    permit: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    clock: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock,
    now: u128,
    end: u128,
    phase: u128,
) -> Check<bool> {
    ck(
        clock.check_live(permit),
        "S08_OPERATIONAL_NATIVE_READY_LIVE_CLOCK",
    )?;
    // Read bounds only from the already verified typed clock, never a legacy
    // expected object or an unchecked environment-provided numeric allowance.
    let bounds: Value = ck(
        serde_json::from_slice(clock.canonical_bytes()),
        "S08_OPERATIONAL_NATIVE_READY_CLOCK",
    )?;
    let start = bounds["started_monotonic_ns"]
        .as_u64()
        .ok_or("S08_OPERATIONAL_NATIVE_READY_CLOCK")? as u128;
    let action = bounds["action_deadline_monotonic_ns"]
        .as_u64()
        .ok_or("S08_OPERATIONAL_NATIVE_READY_CLOCK")? as u128;
    Ok(marker["schema"] == "cec-swaps-s08-device-loss-v1"
        && marker["original_owner_processes_stopped"] == true
        && marker["original_private_sources_excluded"] == true
        && marker["original_deadline"]["schema"] == "cec-swaps-s08-parent-v1"
        && start <= now
        && now < end
        && end <= phase
        && phase <= action)
}

#[test]
fn swaps_s08_operational_native_ready_requires_complete_unmixed_environment() {
    let family = [
        "CEC_SWAPS_S08_OPERATIONAL_EXTENSION",
        "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION",
        "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK",
    ];
    let check = |names: Vec<&str>| {
        native_ready_swaps_s08_operational_env(names.into_iter().map(std::ffi::OsString::from))
    };
    assert!(!check(vec![]).unwrap());
    assert!(!check(vec![PROTECTED_CLAIM_ENV]).unwrap());
    assert!(check(family.to_vec()).unwrap());
    for omitted in 0..family.len() {
        assert!(
            check(
                family
                    .iter()
                    .enumerate()
                    .filter_map(|(i, name)| { (i != omitted).then_some(*name) })
                    .collect()
            )
            .is_err()
        );
    }
    for legacy in [
        PROTECTED_CLAIM_ENV,
        PROTECTED_CLOCK_ENV,
        "CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT",
        "CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION",
        "CEC_SWAPS_S08_UNIT3_SELECTION",
        "CEC_SWAPS_S08_STARTUP_REISSUE_SELECTION",
        "CEC_SWAPS_S08_C2R_SUPPLEMENT",
        "CEC_SWAPS_S08_C2_SELECTION",
        "CEC_SWAPS_S08_C1_SUPPLEMENT",
        "CEC_W03_S07_CONTINUATION",
        "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_OTHER",
    ] {
        let mut names = family.to_vec();
        names.push(legacy);
        assert!(check(names).is_err(), "{legacy}");
    }
}

#[test]
fn swaps_s08_operational_native_ready_uses_live_typed_clock_and_action_bound() {
    use cec_core::pndr_swaps_s08_extension::{
        CLOCK_LEASE_SCHEMA, DECISION_SHA256, EFFECT_CHECKPOINT_BLOCK_HEX, EFFECT_CHECKPOINT_HEIGHT,
        EFFECT_CHECKPOINT_STATE_HEX, EFFECT_MASTER_SHA256, RUN_ROOT, VerifiedOperationalExtension,
        approved_permit_bytes,
    };
    let permit = VerifiedOperationalExtension::verify(&approved_permit_bytes().unwrap()).unwrap();
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) },
        0
    );
    let mono = time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64;
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let selection = [42; 32];
    let action = mono + 10_200_000_000_000;
    let wire = json!({"schema":CLOCK_LEASE_SCHEMA,"root":RUN_ROOT,
        "owner_decision_sha256":DECISION_SHA256,"time_owner_decision_sha256":hex::encode([43;32]),
        "selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(permit.permit_sha256()),
        "boot_id":boot.trim(),"started_monotonic_ns":mono,"action_deadline_monotonic_ns":action,
        "deadline_monotonic_ns":mono+10_800_000_000_000u64,"start_unix":unix,
        "action_deadline_unix":unix+10200,"deadline_unix":unix+10800,
        "budget_seconds":10800,"cleanup_reserve_seconds":600,
        "master_authorization_sha256":EFFECT_MASTER_SHA256,"run_ordinal":2,
        "predecessor_clock_sha256":hex::encode([44;32]),"checkpoint_height":EFFECT_CHECKPOINT_HEIGHT,
        "checkpoint_block_hash_hex":EFFECT_CHECKPOINT_BLOCK_HEX,"checkpoint_state_hash_hex":EFFECT_CHECKPOINT_STATE_HEX});
    let clock = permit
        .verify_clock_binding(&cec_core::cj::encode(&wire).unwrap(), selection)
        .unwrap();
    // The original deadline is deliberately expired. It is retained history,
    // while the separately selected operational clock bounds this child.
    let marker = json!({"schema":"cec-swaps-s08-device-loss-v1",
        "original_owner_processes_stopped":true,"original_private_sources_excluded":true,
        "original_deadline":{"schema":"cec-swaps-s08-parent-v1","deadline_monotonic_ns":1}});
    let now = u128::from(mono);
    let action = u128::from(action);
    let check = |marker: &Value, now, end, phase| {
        native_ready_swaps_s08_operational_parent(marker, &permit, &clock, now, end, phase).unwrap()
    };
    assert!(check(&marker, now, now + 1, action));
    for (at, end, phase) in [
        (now - 1, now + 1, action),
        (now, now, action),
        (now, now + 2, now + 1),
        (now, now + 1, action + 1),
    ] {
        assert!(!check(&marker, at, end, phase));
    }
    for field in [
        "schema",
        "original_owner_processes_stopped",
        "original_private_sources_excluded",
        "original_deadline",
    ] {
        let mut bad = marker.clone();
        bad[field] = Value::Null;
        assert!(!check(&bad, now, now + 1, action));
    }
    for expired in [false, true] {
        let mut bad = wire.clone();
        if expired {
            bad["start_unix"] = json!(unix - 10800);
            bad["action_deadline_unix"] = json!(unix - 600);
            bad["deadline_unix"] = json!(unix);
        } else {
            bad["boot_id"] = json!("different-boot");
        }
        let stale = permit
            .verify_clock_binding(&cec_core::cj::encode(&bad).unwrap(), selection)
            .unwrap();
        assert!(
            native_ready_swaps_s08_operational_parent(
                &marker,
                &permit,
                &stale,
                now,
                now + 1,
                action
            )
            .is_err()
        );
    }
    assert_eq!(
        native_ready_maximum_parent_ns(Some(Path::new(RUN_ROOT).as_os_str())),
        7_200_000_000_000
    );
}

fn native_ready_owned_supervisor(
    peer_pid: libc::pid_t,
    peer_uid: libc::uid_t,
    stream: &mut UnixStream,
    deadline: Instant,
) -> Check<bool> {
    let operational =
        native_ready_swaps_s08_operational_env(std::env::vars_os().map(|(name, _)| name))?;
    let declared = std::env::var("CEC_NAM_NATIVE_READY_CONTROLLER_PID")
        .ok()
        .map(|value| {
            value
                .parse::<libc::pid_t>()
                .map_err(|_| "NATIVE_READY_CONTROLLER_PID".to_owned())
        })
        .transpose()?;
    let launcher = std::env::var_os("CEC_NAM_NATIVE_READY_LAUNCHER");
    if launcher.as_deref() == Some(std::ffi::OsStr::new("bwrap-private-pid")) {
        let Some(root) = std::env::var_os("CEC_NAM_PAYMENTS_ROOT").map(PathBuf::from) else {
            return Ok(false);
        };
        let offline = root.join("original-owner-offline.json");
        let swaps_s08 = cec_core::pndr_swaps_s08_binding::is_fixture_root(&root)
            && offline.is_file()
            && peer_pid == 0
            && peer_uid == unsafe { libc::geteuid() }
            && declared.is_some_and(|pid| pid > 1);
        let swaps_s18 = native_ready_swaps_s18_private_pid_scope(
            &root,
            offline.is_file(),
            launcher.as_deref(),
            peer_pid,
            peer_uid,
            unsafe { libc::geteuid() },
            declared,
        );
        if operational && !swaps_s08 {
            return Ok(false);
        }
        if !swaps_s08
            && !swaps_s18
            && !native_ready_w03_private_pid_scope(
                &root,
                offline.is_file(),
                launcher.as_deref(),
                peer_pid,
                peer_uid,
                unsafe { libc::geteuid() },
                declared,
            )
        {
            return Ok(false);
        }
        // Read the actual owner-private marker through the checked no-symlink
        // reader. It supplies only the original experiment bound and loss fact.
        let marker_bytes = read(&offline, 262144)?;
        let marker: Value = if swaps_s18 {
            ck(
                cec_core::cj::parse_unique(&marker_bytes, 262144),
                "S18_NATIVE_READY_LOSS_MARKER",
            )?
        } else {
            ck(
                serde_json::from_slice(&marker_bytes),
                "NATIVE_READY_W03_LOSS_MARKER",
            )?
        };
        let number = |name: &str| -> Check<u128> {
            std::env::var(name)
                .map_err(|_| "NATIVE_READY_W03_PARENT".to_owned())?
                .parse()
                .map_err(|_| "NATIVE_READY_W03_PARENT".to_owned())
        };
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "NATIVE_READY_W03_PARENT",
        )?;
        let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
        let end = number("CEC_NAM_NATIVE_READY_DEADLINE_NS")?;
        let phase = number("CEC_NAM_PHASE_DEADLINE_NS")?;
        if swaps_s18 {
            let selected = std::env::var("CEC_SWAPS_S18_NATIVE_READY_PARENT_SHA256")
                .map_err(|_| "S18_NATIVE_READY_INDEPENDENT_PARENT_PIN")?;
            let digest = hash(&selected)?;
            need(
                hex::encode(digest) == selected,
                "S18_NATIVE_READY_CANONICAL_PARENT_PIN",
            )?;
            let operational = swaps_s18::operational_window(&root)?;
            need(
                operational.parent_sha256 == selected && hex::encode(digest) == selected,
                "S18_NATIVE_READY_ORIGINAL_PARENT_SHA256",
            )?;
            let boot = ck(
                std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
                "S18_NATIVE_READY_BOOT",
            )?;
            // Validate here as well as at the following channel construction;
            // no hidden-PID branch can accept a missing/malformed nonce.
            native_ready_nonce(
                &std::env::var("CEC_NAM_NATIVE_READY_NONCE").map_err(|_| "NATIVE_READY_NONCE")?,
            )?;
            return Ok(native_ready_swaps_s18_loss_parent(
                &root,
                &marker,
                &operational.parent,
                &selected,
                boot.trim(),
                now,
                end,
                phase,
                Some(&operational),
            ));
        }
        if swaps_s08 {
            if operational {
                let selected = ck(
                    crate::pndr_owner_backend::claim_continuation::load_selected_operational_runtime(),
                    "S08_OPERATIONAL_NATIVE_READY_SELECTION",
                )?
                .ok_or("S08_OPERATIONAL_NATIVE_READY_SELECTION_REQUIRED")?;
                let clock = selected
                    .clock
                    .as_ref()
                    .ok_or("S08_OPERATIONAL_NATIVE_READY_CLOCK_REQUIRED")?;
                need(
                    marker["original_deadline"]
                        == ck(
                            serde_json::from_slice::<Value>(&read(
                                &root.join("controller-parent.json"),
                                4096,
                            )?),
                            "S08_OPERATIONAL_NATIVE_READY_ORIGINAL_PARENT",
                        )?,
                    "S08_OPERATIONAL_NATIVE_READY_PRESERVED_PARENT",
                )?;
                return native_ready_swaps_s08_operational_parent(
                    &marker,
                    &selected.permit,
                    clock,
                    now,
                    end,
                    phase,
                );
            }
            if std::env::var_os(PROTECTED_CLAIM_ENV).is_some() {
                let (selected, _, current, _) = swaps_s08_protected_claim_context(&root)?;
                return Ok(native_ready_swaps_s08_selected_completion_parent(
                    &marker,
                    &selected,
                    &current,
                    now,
                    end,
                    phase,
                    SwapsS08CompletionParent::ProtectedCandidate,
                ));
            }
            if std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION").is_some() {
                let (selected, _, current, _) = swaps_s08_retained_completion_context(&root)?;
                return Ok(native_ready_swaps_s08_selected_completion_parent(
                    &marker,
                    &selected,
                    &current,
                    now,
                    end,
                    phase,
                    SwapsS08CompletionParent::RetainedCandidate,
                ));
            }
            if std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_some()
                || std::env::var_os("CEC_SWAPS_S08_UNIT4_SELECTION").is_some()
            {
                let (selected, _, current, _) = swaps_s08_unit4_context(&root)?;
                return Ok(native_ready_swaps_s08_selected_completion_parent(
                    &marker,
                    &selected,
                    &current,
                    now,
                    end,
                    phase,
                    if std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION").is_some() {
                        SwapsS08CompletionParent::Unit4CompletionAllowance
                    } else {
                        SwapsS08CompletionParent::Unit4Reissue
                    },
                ));
            }
            if std::env::var_os("CEC_SWAPS_S08_UNIT3_SELECTION").is_some() {
                let (selected, _, current, _) = swaps_s08_unit3_context(&root)?;
                return Ok(native_ready_swaps_s08_selected_completion_parent(
                    &marker,
                    &selected,
                    &current,
                    now,
                    end,
                    phase,
                    SwapsS08CompletionParent::UnknownReissue,
                ));
            }
            if std::env::var_os("CEC_SWAPS_S08_STARTUP_REISSUE_SELECTION").is_some() {
                let (raw, selected) = swaps_s08_startup_reissue_selection(&root)?;
                need(
                    marker["original_deadline"]
                        == ck(
                            serde_json::from_slice::<Value>(&read(
                                &root.join("controller-parent.json"),
                                4096,
                            )?),
                            "S08_STARTUP_REISSUE_ORIGINAL_PARENT",
                        )?,
                    "S08_STARTUP_REISSUE_ORIGINAL_PARENT_RETAINED",
                )?;
                return swaps_s08_startup_reissue_clock(
                    &root, &raw, &selected, &marker, now, end, phase,
                );
            }
            if std::env::var_os("CEC_SWAPS_S08_C2R_SUPPLEMENT").is_some() {
                let (raw, selected) = swaps_s08_c2r_selection(&root)?;
                need(
                    marker["original_deadline"]
                        == ck(
                            serde_json::from_slice::<Value>(&read(
                                &root.join("controller-parent.json"),
                                4096,
                            )?),
                            "S08_C2R_NATIVE_READY_ORIGINAL_PARENT",
                        )?,
                    "S08_C2R_NATIVE_READY_PRESERVED_PARENT",
                )?;
                return swaps_s08_c2r_clock(&root, &raw, &selected, &marker, now, end, phase);
            }
            if let Some(path) = std::env::var_os("CEC_SWAPS_S08_C2_SUPPLEMENT") {
                need(
                    Path::new(&path) == root.join("s08-c2-started.json"),
                    "S08_C2_NATIVE_READY_SELECTION",
                )?;
                let supplement_bytes = read(Path::new(&path), 65536)?;
                let selected_path = std::env::var_os("CEC_SWAPS_S08_C2_SELECTION")
                    .ok_or("S08_C2_NATIVE_READY_EXPLICIT_SELECTION")?;
                need(
                    Path::new(&selected_path) == root.join("s08-c2-selection.json"),
                    "S08_C2_NATIVE_READY_EXACT_SELECTION",
                )?;
                let selection_bytes = read(Path::new(&selected_path), 1 << 20)?;
                let selection: Value = ck(
                    serde_json::from_slice(&selection_bytes),
                    "S08_C2_NATIVE_READY_CONTEXT",
                )?;
                let supplement: Value = ck(
                    serde_json::from_slice(&supplement_bytes),
                    "S08_C2_NATIVE_READY_SUPPLEMENT",
                )?;
                let digest = |name: &str, cap: usize| -> Check<String> {
                    Ok(hex::encode(Sha256::digest(read(&root.join(name), cap)?)))
                };
                need(
                    marker["original_deadline"]
                        == ck(
                            serde_json::from_slice::<Value>(&read(
                                &root.join("controller-parent.json"),
                                4096,
                            )?),
                            "S08_C2_NATIVE_READY_ORIGINAL_PARENT",
                        )?
                        && supplement["selection_sha256"]
                            == hex::encode(Sha256::digest(&selection_bytes))
                        && supplement["original_parent_sha256"]
                            == digest("controller-parent.json", 4096)?
                        && supplement["captured_policy_sha256"]
                            == digest("recovery-inputs/monitor-policy.json", 16384)?
                        && supplement["previous_supplement_sha256"]
                            == digest("s08-c1-started.json", 65536)?
                        && supplement["prior_activation_sha256"]
                            == digest("c1-monitor-activation.json", 65536)?
                        && selection["context"]["retained_files"]["original-owner-offline.json"]
                            == hex::encode(Sha256::digest(&marker_bytes)),
                    "S08_C2_NATIVE_READY_PRESERVED_CONTEXT",
                )?;
                return Ok(native_ready_swaps_s08_c2_parent(
                    &marker,
                    &selection,
                    &supplement,
                    now,
                    end,
                    phase,
                ));
            }
            if let Some(path) = std::env::var_os("CEC_SWAPS_S08_C1_SUPPLEMENT") {
                need(
                    Path::new(&path) == root.join("s08-c1-started.json"),
                    "S08_C1_NATIVE_READY_SELECTION",
                )?;
                let supplement_bytes = read(Path::new(&path), 65536)?;
                let selection_bytes = read(&root.join("s08-c1-selection.json"), 1 << 20)?;
                let parent_bytes = read(&root.join("controller-parent.json"), 4096)?;
                let policy_bytes = read(&root.join("recovery-inputs/monitor-policy.json"), 16384)?;
                let supplement: Value = ck(
                    serde_json::from_slice(&supplement_bytes),
                    "S08_C1_NATIVE_READY_SUPPLEMENT",
                )?;
                let selection: Value = ck(
                    serde_json::from_slice(&selection_bytes),
                    "S08_C1_NATIVE_READY_CONTEXT",
                )?;
                let parent: Value = ck(
                    serde_json::from_slice(&parent_bytes),
                    "S08_C1_NATIVE_READY_ORIGINAL_PARENT",
                )?;
                let retained = &selection["context"]["retained_files"];
                let parent_digest = hex::encode(Sha256::digest(&parent_bytes));
                let policy_digest = hex::encode(Sha256::digest(&policy_bytes));
                need(
                    marker["original_deadline"] == parent
                        && supplement["original_parent_sha256"] == parent_digest
                        && supplement["captured_policy_sha256"] == policy_digest
                        && supplement["selection_sha256"]
                            == hex::encode(Sha256::digest(&selection_bytes))
                        && retained["controller-parent.json"] == parent_digest
                        && retained["recovery-inputs/monitor-policy.json"] == policy_digest
                        && retained["original-owner-offline.json"]
                            == hex::encode(Sha256::digest(&marker_bytes)),
                    "S08_C1_NATIVE_READY_RETAINED_BINDINGS",
                )?;
                return Ok(native_ready_swaps_s08_c1_parent(
                    &marker,
                    &selection,
                    &supplement,
                    now,
                    end,
                    phase,
                ));
            }
            return Ok(native_ready_swaps_s08_loss_parent(&marker, now, end, phase));
        }
        if std::env::var_os("CEC_W03_S07_CONTINUATION").is_some() {
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            return wallet_w03_s07::retained_readiness_parent(&root, &marker, now, end, phase);
            #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
            return Ok(false);
        }
        return Ok(native_ready_w03_loss_parent(&marker, now, end, phase));
    }
    if operational {
        return Ok(false);
    }
    if declared.is_some_and(|pid| pid <= 1 || pid != peer_pid) {
        return Ok(false);
    }
    let parent = unsafe { libc::getppid() };
    if peer_pid == parent {
        return Ok(launcher.is_none());
    }
    if declared != Some(peer_pid)
        || peer_uid != unsafe { libc::geteuid() }
        || !std::env::var_os("CEC_NAM_PAYMENTS_ROOT")
            .is_some_and(|root| native_ready_bwrap_root(Path::new(&root)))
        || launcher.as_deref() != Some(std::ffi::OsStr::new("bwrap"))
        || parent <= 1
    {
        return Ok(false);
    }
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or("NATIVE_READY_PARENT_EXPIRED")?;
    ck(
        stream.set_read_timeout(Some(left)),
        "NATIVE_READY_LAUNCHER_TIMEOUT",
    )?;
    let mut attested = [0u8; 12];
    ck(
        stream.read_exact(&mut attested),
        "NATIVE_READY_LAUNCHER_PREFACE",
    )?;
    if &attested[..8] != b"S09BWRP1"
        || u32::from_be_bytes(
            attested[8..]
                .try_into()
                .map_err(|_| "NATIVE_READY_LAUNCHER_PID")?,
        ) != parent as u32
    {
        return Ok(false);
    }
    let status = ck(
        std::fs::read_to_string(format!("/proc/{parent}/status")),
        "NATIVE_READY_LAUNCHER_STATUS",
    )?;
    let actual_parent = status.lines().find_map(|line| {
        line.strip_prefix("PPid:")
            .and_then(|value| value.trim().parse::<libc::pid_t>().ok())
    });
    let effective_uid = status.lines().find_map(|line| {
        line.strip_prefix("Uid:")
            .and_then(|value| value.split_whitespace().nth(1))
            .and_then(|value| value.parse::<libc::uid_t>().ok())
    });
    Ok(actual_parent == Some(peer_pid) && effective_uid == Some(peer_uid))
}

fn native_ready_nonce(value: &str) -> Check<Id> {
    need(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "NATIVE_READY_NONCE",
    )?;
    hash(value)
}
fn native_ready_handoff() -> Check<Option<(Instant, NativeReadyHook)>> {
    let fd = std::env::var("CEC_NAM_NATIVE_READY_FD").ok();
    let end = std::env::var("CEC_NAM_NATIVE_READY_DEADLINE_NS").ok();
    if fd.is_none() && end.is_none() {
        return Ok(None);
    }
    let fd: i32 = fd
        .ok_or("NATIVE_READY_FD")?
        .parse()
        .map_err(|_| "NATIVE_READY_FD")?;
    let end: u128 = end
        .ok_or("NATIVE_READY_PARENT")?
        .parse()
        .map_err(|_| "NATIVE_READY_PARENT")?;
    need(fd >= 3, "NATIVE_READY_FD")?;
    let mut kind: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&kind) as libc::socklen_t;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut peer_size = std::mem::size_of_val(&peer) as libc::socklen_t;
    need(
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut kind as *mut libc::c_int).cast(),
                &mut size,
            )
        } == 0
            && kind == libc::SOCK_STREAM
            && unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut peer as *mut libc::ucred).cast(),
                    &mut peer_size,
                )
            } == 0
            && peer.uid == unsafe { libc::geteuid() },
        "NATIVE_READY_OWNED_SOCKETPAIR",
    )?;
    native_ready_fd_cloexec(fd)?;
    let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
    let start = Instant::now();
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
            && clock.tv_sec >= 0
            && clock.tv_nsec >= 0,
        "NATIVE_READY_MONOTONIC_PARENT",
    )?;
    let now = (clock.tv_sec as u128) * 1_000_000_000 + clock.tv_nsec as u128;
    let maximum_parent_ns =
        native_ready_maximum_parent_ns(std::env::var_os("CEC_NAM_PAYMENTS_ROOT").as_deref());
    let remaining = end
        .checked_sub(now)
        .filter(|left| *left > 0 && *left <= maximum_parent_ns)
        .ok_or("NATIVE_READY_PARENT_EXPIRED")?;
    let deadline =
        start + Duration::from_nanos(u64::try_from(remaining).map_err(|_| "NATIVE_READY_PARENT")?);
    need(
        native_ready_owned_supervisor(peer.pid, peer.uid, &mut stream, deadline)?,
        "NATIVE_READY_OWNED_SUPERVISOR",
    )?;
    // S06/S04 repeat only after an explicit native NOT_READY response. Bind every
    // scheduling message to this inherited channel and original parent; no
    // reply can authorize another invocation or extend the deadline.
    let repeats = std::env::var_os("CEC_NAM_PAYMENTS_ROOT")
        .is_some_and(|root| native_ready_repeats(Path::new(&root)));
    // S09 keeps one resident owner across its selected financial commands.
    // Six readiness messages remain bound to this channel and original parent.
    let maximum_requests = if std::env::var_os("CEC_NAM_PAYMENTS_ROOT").is_some_and(|root| {
        let root = Path::new(&root);
        cec_core::pndr_swaps_s09_binding::is_fixture_root(root)
            || cec_core::pndr_swaps_s18_binding::is_fixture_root(root)
    }) {
        6
    } else if repeats {
        3
    } else {
        1
    };
    let nonce = if repeats {
        let value =
            std::env::var("CEC_NAM_NATIVE_READY_NONCE").map_err(|_| "NATIVE_READY_NONCE")?;
        Some(native_ready_nonce(&value)?)
    } else {
        None
    };
    let channel = Arc::new(Mutex::new((stream, 0u8)));
    let ready: NativeReadyHook = Arc::new(move || {
        let mut state = channel.lock().map_err(|_| cec_api::Code::Unavailable)?;
        let (stream, sequence) = &mut *state;
        if *sequence >= maximum_requests {
            return Err(cec_api::Code::Unavailable);
        }
        *sequence += 1;
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(cec_api::Code::Unavailable)?;
        stream
            .set_write_timeout(Some(left))
            .map_err(|_| cec_api::Code::Unavailable)?;
        let mut request = vec![b'R'];
        if let Some(nonce) = nonce {
            request.extend_from_slice(&nonce);
            request.push(*sequence);
        }
        stream
            .write_all(&request)
            .map_err(|_| cec_api::Code::Unavailable)?;
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(cec_api::Code::Unavailable)?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| cec_api::Code::Unavailable)?;
        let mut go = vec![0; request.len()];
        stream
            .read_exact(&mut go)
            .map_err(|_| cec_api::Code::Unavailable)?;
        request[0] = b'G';
        if go != request || Instant::now() >= deadline {
            return Err(cec_api::Code::Unavailable);
        }
        Ok(())
    });
    Ok(Some((deadline, ready)))
}

/// One prospective finite workload using the maintained per-command reserve.
/// The setup allowance includes provisioning, contacts, incoming imports and
/// history installations; it is not a fabricated count of actual generations.
fn supply_fixture_preflight(root: &Path) -> Check<Value> {
    use cec_core::pndr_publication::S28Local as Limits;
    need(supply_root(root), "EXACT_SUPPLY_PREFLIGHT_ROOT")?;
    let proof_timeout_seconds = if root == Path::new(FRESH_SUPPLY_ROOT) {
        let input: Value = ck(
            serde_json::from_slice(&read(&root.join("runtime.json"), 65536)?),
            "FRESH_RUNTIME_PREFLIGHT",
        )?;
        need(
            input["proof_timeout_seconds"].as_u64() == Some(1800)
                && input["native_ready_parent_seconds"].as_u64() == Some(7200),
            "FRESH_PROSPECTIVE_PROOF_TIMEOUT_REQUIRED",
        )?;
        1800
    } else {
        180
    };
    let mut owners = Vec::new();
    for (owner, commands, outputs, received) in
        [("p", 9u64, 7u64, 5u64), ("q", 1, 4, 6), ("r", 0, 0, 0)]
    {
        let private_generations = 96u64
            .checked_add(
                commands
                    .checked_mul(Limits::MAX_SEND_GENERATIONS)
                    .ok_or("PREFLIGHT_GENERATIONS")?,
            )
            .ok_or("PREFLIGHT_GENERATIONS")?;
        let publications = 64usize
            .checked_add(
                usize::try_from(commands)
                    .map_err(|_| "PREFLIGHT_COMMANDS")?
                    .checked_mul(Limits::MAX_SEND_PUBLICATIONS)
                    .ok_or("PREFLIGHT_PUBLICATIONS")?,
            )
            .ok_or("PREFLIGHT_PUBLICATIONS")?;
        need(
            private_generations < Limits::MAX_PRIVATE_GENERATIONS as u64
                && publications <= Limits::MAX_PUBLICATIONS,
            "PROSPECTIVE_SUPPLY_CAPACITY_REQUIRED_BEFORE_IDENTITIES",
        )?;
        let budget = ck(
            crate::pndr_owner_services::workflow_capacity_budget(
                cec_abci::pndr_transport::ArchiveCodec::S28LocalV1,
                publications,
            ),
            "PREFLIGHT_MAINTAINED_ARCHIVE_BUDGET",
        )?;
        let ciphertext = Limits::INITIAL_CIPHERTEXT_BYTES
            .checked_add(
                private_generations
                    .checked_mul(Limits::GENERATION_GROWTH_BYTES)
                    .ok_or("PREFLIGHT_BYTES")?,
            )
            .ok_or("PREFLIGHT_BYTES")?;
        let objects = Limits::INITIAL_CIPHERTEXT_OBJECTS
            .checked_add(
                private_generations
                    .checked_mul(Limits::GENERATION_GROWTH_OBJECTS)
                    .ok_or("PREFLIGHT_OBJECTS")?,
            )
            .ok_or("PREFLIGHT_OBJECTS")?;
        need(
            ciphertext <= Limits::CIPHERTEXT_ANCESTRY_BYTES
                && objects <= Limits::MAX_EXPORT_MARKS as u64
                && budget.sender_members_upper <= Limits::MAX_MEMBERS
                && budget.sender_sets_upper <= Limits::MAX_SETS
                && budget.sender_bytes_upper <= Limits::PROTECTED_BYTES,
            "PROSPECTIVE_SUPPLY_ARCHIVE_OBJECT_QUOTAS",
        )?;
        owners.push(json!({"owner":owner,"commands":commands,"created_outputs":outputs,"final_or_spent_received_outputs":received,"private_generation_bound":private_generations,"setup_keys_contacts_import_history_allowance":96,"publication_bound":publications,"base_publication_allowance":64,"ciphertext_ancestry_bytes_bound":ciphertext.to_string(),"ciphertext_objects_bound":objects,"sender_members_bound":budget.sender_members_upper,"sender_sets_bound":budget.sender_sets_upper,"sender_protected_bytes_bound":budget.sender_bytes_upper.to_string()}));
    }
    need(
        Limits::ARCHIVE_CHUNK_BYTES <= Limits::MAX_OBJECT_BYTES && Limits::MAX_NATIVE_HEIGHT >= 48,
        "PROSPECTIVE_SUPPLY_OBJECT_AND_NATIVE_BUDGET",
    )?;
    Ok(
        json!({"stages":10,"proof_timeout_seconds":proof_timeout_seconds,"native_ready_parent_seconds":if root==Path::new(FRESH_SUPPLY_ROOT) {7200} else {1800},"parent_includes_startup_proof_protection_and_native_start":true,"monetary_operations":7,"real_outputs":11,"recipient_outputs":6,"change_outputs":5,"consumed_inputs":5,"final_unspent_new_notes":7,"native_checkpoint_budget":48,"max_native_height":Limits::MAX_NATIVE_HEIGHT,"funded_seconds":Limits::FUNDED_SECONDS,"pause_during_proof_and_receipts":true,"issuer_private_authorities":3,"ordinary_holder_authorities":0,"per_owner":owners,"selected_capacity_identity":hex::encode(Limits::identity()),"private_generation_capacity":Limits::MAX_PRIVATE_GENERATIONS,"publication_capacity":Limits::MAX_PUBLICATIONS,"raw_archive_bytes":Limits::RAW_ARCHIVE_BYTES,"sealed_archive_bytes":Limits::SEALED_ARCHIVE_BYTES,"archive_chunk_bytes":Limits::ARCHIVE_CHUNK_BYTES,"max_object_bytes":Limits::MAX_OBJECT_BYTES,"all_limits_selected_before_identities_and_native_initialization":true}),
    )
}

// Existing retained random setup master, distinct authority domains and key types.
// Only public keys leave this trusted adapter; the owner runtime never sees seeds.
fn supply_authority_seed(root: &Path, role: &str) -> Check<zeroize::Zeroizing<Id>> {
    if cec_core::pndr_nam_s10_binding::is_fixture_root(&root)
        || cec_core::pndr_nam_s12_binding::is_fixture_root(&root)
    {
        return fees::authority_seed(root, role);
    }
    need(
        ["admission", "issuer_k0", "issuer_k1"].contains(&role),
        "AUTHORITY_PURPOSE",
    )?;
    let master = zeroize::Zeroizing::new(read(&root.join("w/p/setup-secrets"), 224)?);
    need(master.len() == 224, "SETUP_MASTER_LENGTH")?;
    let mut hash = Sha256::new();
    hash.update(b"CEC-NAM-S08-LOCAL-AUTHORITY-SEED-v1\0");
    hash.update(role.as_bytes());
    hash.update(&master[..96]);
    Ok(zeroize::Zeroizing::new(hash.finalize().into()))
}

fn identities() -> Check {
    let root = selected_root()?;
    if cec_core::pndr_nam_s10_binding::is_fixture_root(&root)
        || cec_core::pndr_nam_s12_binding::is_fixture_root(&root)
    {
        return fees::identities(&root);
    }
    if root == Path::new(RECOVERY_ROOT) {
        save(
            &root.join("recovery-capacity-preflight.json"),
            &recovery::fixture_preflight(&root)?,
        )?;
    }
    if supply_root(&root) {
        save(
            &root.join("supply-preflight.json"),
            &supply_fixture_preflight(&root)?,
        )?;
    }
    new_dir(&root.join("w"))?;
    let mut owners = serde_json::Map::new();
    for (name, label) in NAMES.iter().zip(["alice", "bob", "carol"]) {
        let path = root.join("w").join(name);
        new_dir(&path)?;
        owners.insert(
            label.into(),
            Value::String(hex::encode(ck(
                setup::prepare_wallet_identity(&path),
                "PREPARE_IDENTITY",
            )?)),
        );
    }
    let seed_path = root.join("reserve-seed");
    if !seed_path.exists() {
        let mut seed = [0; 32];
        OsRng.fill_bytes(&mut seed);
        ck(setup::write_new(&seed_path, &seed), "RESERVE_IDENTITY")?;
    }
    let seed: Id = read(&seed_path, 32)?
        .try_into()
        .map_err(|_| "RESERVE_SEED")?;
    owners.insert(
        "reserve".into(),
        Value::String(hex::encode(ck(
            crate::nam_owner_from_seed(&seed),
            "RESERVE_OWNER",
        )?)),
    );
    save(&root.join("owners.json"), &owners)?;
    if supply_root(&root) || root == Path::new(RECOVERY_ROOT) {
        let mut authorities = serde_json::Map::new();
        for role in ["admission", "issuer_k0", "issuer_k1"] {
            let seed = supply_authority_seed(&root, role)?;
            authorities.insert(
                role.into(),
                json!(hex::encode(
                    ed25519_dalek::SigningKey::from_bytes(&seed)
                        .verifying_key()
                        .to_bytes()
                )),
            );
        }
        save(&root.join("supply-authorities.json"), &authorities)?;
    }
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":cec_core::pndr_publication::S28Local::MAX_NATIVE_HEIGHT,"funded_seconds":cec_core::pndr_publication::S28Local::FUNDED_SECONDS}),
    )
}

#[test]
fn native_ready_root_scope_and_prospective_parent() {
    for root in [
        cec_core::pndr_dpos_s06_binding::RUN_ROOT,
        cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
    ]
    .into_iter()
    .chain(cec_core::pndr_swaps_s04_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s05_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s06_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s08_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s07_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s09_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s18_binding::ROOTS)
    {
        assert!(native_ready_repeats(Path::new(root)));
        assert!(!native_ready_repeats(Path::new(&format!("{root}/other"))));
    }
    for root in [
        RECOVERY_ROOT,
        cec_core::pndr_nam_s12_binding::RUN_ROOT,
        ROOT,
    ] {
        assert!(!native_ready_repeats(Path::new(root)));
    }
    for root in [
        RECOVERY_ROOT,
        cec_core::pndr_nam_s12_binding::RUN_ROOT,
        cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT,
    ]
    .into_iter()
    .chain(cec_core::pndr_swaps_s04_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s05_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s06_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s08_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s07_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s09_binding::ROOTS)
    .chain(cec_core::pndr_swaps_s18_binding::ROOTS)
    {
        assert!(native_ready_bwrap_root(Path::new(root)));
        assert_eq!(
            native_ready_maximum_parent_ns(Some(std::ffi::OsStr::new(root))),
            if cec_core::pndr_swaps_s18_binding::is_fixture_root(Path::new(root)) {
                28_800_000_000_000
            } else if cec_core::pndr_swaps_s09_binding::is_fixture_root(Path::new(root)) {
                21_600_000_000_000
            } else {
                7_200_000_000_000
            }
        );
        let foreign = format!("{root}/other");
        assert!(!native_ready_bwrap_root(Path::new(&foreign)));
        assert_eq!(
            native_ready_maximum_parent_ns(Some(std::ffi::OsStr::new(&foreign))),
            1_800_000_000_000
        );
    }
    for root in [FRESH_SUPPLY_ROOT, FEE_ROOT, FEE_PREFLIGHT_ROOT] {
        assert!(!native_ready_bwrap_root(Path::new(root)));
        assert_eq!(
            native_ready_maximum_parent_ns(Some(std::ffi::OsStr::new(root))),
            7_200_000_000_000
        );
    }
    assert_eq!(native_ready_maximum_parent_ns(None), 1_800_000_000_000);
    assert!(!native_ready_bwrap_root(Path::new(ROOT)));
}

#[test]
fn native_ready_w03_private_pid_contract() {
    let root = Path::new(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[0]);
    let launcher = Some(std::ffi::OsStr::new("bwrap-private-pid"));
    let accepted = |root: &Path, offline, launcher, peer, uid, declared| {
        native_ready_w03_private_pid_scope(root, offline, launcher, peer, uid, 1234, declared)
    };
    assert!(accepted(root, true, launcher, 0, 1234, Some(500)));
    assert!(!accepted(root, false, launcher, 0, 1234, Some(500)));
    assert!(!accepted(
        &root.join("other"),
        true,
        launcher,
        0,
        1234,
        Some(500)
    ));
    assert!(!accepted(
        Path::new(RECOVERY_ROOT),
        true,
        launcher,
        0,
        1234,
        Some(500)
    ));
    for wrong in [
        None,
        Some(std::ffi::OsStr::new("bwrap")),
        Some(std::ffi::OsStr::new("other")),
    ] {
        assert!(!accepted(root, true, wrong, 0, 1234, Some(500)));
    }
    for peer in [-1, 1, 500] {
        assert!(!accepted(root, true, launcher, peer, 1234, Some(500)));
    }
    assert!(!accepted(root, true, launcher, 0, 4321, Some(500)));
    for declared in [None, Some(-1), Some(0), Some(1)] {
        assert!(!accepted(root, true, launcher, 0, 1234, declared));
    }
    assert!(native_ready_nonce(&"ab".repeat(32)).is_ok());
    for nonce in [
        "".to_owned(),
        "ab".repeat(31),
        "AB".repeat(32),
        "gg".repeat(32),
    ] {
        assert!(native_ready_nonce(&nonce).is_err());
    }
}

#[test]
fn native_ready_swaps_s18_r3_requires_its_fresh_parent_and_destination() {
    use cec_core::pndr_swaps_s18_binding::{FRESH_R3, PRIMARY};
    let root = Path::new(FRESH_R3.root);
    let start = 100_000_000_000u64;
    let parent = json!({"schema":"cec-swaps-s18-parent-v1","root":FRESH_R3.root,
        "fresh_instance_authorization_sha256":"cd".repeat(32),"boot_id":"boot",
        "started_monotonic_ns":start,"deadline_monotonic_ns":start+28_800_000_000_000,
        "work_deadline_monotonic_ns":start+27_000_000_000_000,
        "budget_seconds":28800,"cleanup_reserve_seconds":1800,
        "funded_journeys_max":1,"maximum_handovers":50});
    let digest = "ab".repeat(32);
    let marker = json!({"schema":"cec-swaps-s18-device-loss-v1","root":FRESH_R3.root,
        "restored_owner":FRESH_R3.restored,"original_owner_processes_stopped":true,
        "original_private_sources_excluded":true,"original_deadline":parent,
        "controller_parent_sha256":digest});
    let valid = |root: &Path, marker: &Value, parent: &Value| {
        native_ready_swaps_s18_loss_parent(
            root,
            marker,
            parent,
            &digest,
            "boot",
            u128::from(start) + 1,
            u128::from(start) + 2,
            u128::from(start) + 3,
            None,
        )
    };
    assert!(valid(root, &marker, &parent));
    assert!(!valid(Path::new(PRIMARY.root), &marker, &parent));
    let mut crossed = marker.clone();
    crossed["restored_owner"] = json!(PRIMARY.restored);
    assert!(!valid(root, &crossed, &parent));
    for field in ["root", "fresh_instance_authorization_sha256"] {
        let mut old_parent = parent.clone();
        old_parent.as_object_mut().unwrap().remove(field);
        let mut matching = marker.clone();
        matching["original_deadline"] = old_parent.clone();
        assert!(!valid(root, &matching, &old_parent));
    }
    for field in ["operational_window", "operational_window_sha256"] {
        let mut renewed = marker.clone();
        renewed[field] = json!(true);
        assert!(!valid(root, &renewed, &parent));
    }
    let mut wrong_root = parent.clone();
    wrong_root["root"] = json!(PRIMARY.root);
    assert!(!valid(root, &marker, &wrong_root));
    assert!(native_ready_swaps_s18_private_pid_scope(
        root,
        true,
        Some(std::ffi::OsStr::new("bwrap-private-pid")),
        0,
        1234,
        1234,
        Some(500)
    ));
    // DATA context above cannot activate R3: the operational factory is still
    // independently closed until the new immutable authority reader is supplied.
}

#[test]
fn native_ready_swaps_s18_private_pid_original_parent_contract() {
    let root = Path::new(cec_core::pndr_swaps_s18_binding::RUN_ROOT);
    let launcher = Some(std::ffi::OsStr::new("bwrap-private-pid"));
    let scope = |root: &Path, offline, launcher, peer, uid, declared| {
        native_ready_swaps_s18_private_pid_scope(root, offline, launcher, peer, uid, 1234, declared)
    };
    assert!(scope(root, true, launcher, 0, 1234, Some(500)));
    for denied in [
        root.join("."),
        root.join("other"),
        PathBuf::from(cec_core::pndr_swaps_s09_binding::RUN_ROOT),
    ] {
        assert!(!scope(&denied, true, launcher, 0, 1234, Some(500)));
    }
    assert!(!scope(root, false, launcher, 0, 1234, Some(500)));
    assert!(!scope(
        root,
        true,
        Some(std::ffi::OsStr::new("bwrap")),
        0,
        1234,
        Some(500)
    ));
    assert!(!scope(root, true, launcher, 500, 1234, Some(500)));
    assert!(!scope(root, true, launcher, 0, 4321, Some(500)));
    assert!(!scope(root, true, launcher, 0, 1234, Some(1)));
    let start = 100_000_000_000u64;
    let parent = json!({"schema":"cec-swaps-s18-parent-v1","started_monotonic_ns":start,
        "deadline_monotonic_ns":start+28_800_000_000_000,"work_deadline_monotonic_ns":start+27_000_000_000_000,
        "budget_seconds":28800,"cleanup_reserve_seconds":1800,"funded_journeys_max":1,"maximum_handovers":50,"boot_id":"current-boot"});
    let digest = "ab".repeat(32);
    let marker = json!({"schema":"cec-swaps-s18-device-loss-v1","root":root,
        "restored_owner":cec_core::pndr_swaps_s18_binding::RESTORED_OWNER_ROOT,
        "original_owner_processes_stopped":true,"original_private_sources_excluded":true,
        "original_deadline":parent,"controller_parent_sha256":digest});
    let valid = |marker: &Value, parent: &Value, now, end, phase| {
        native_ready_swaps_s18_loss_parent(
            root,
            marker,
            parent,
            &digest,
            "current-boot",
            now,
            end,
            phase,
            None,
        )
    };
    assert!(valid(
        &marker,
        &parent,
        start as u128 + 1,
        start as u128 + 100,
        start as u128 + 200
    ));
    for field in [
        "schema",
        "root",
        "restored_owner",
        "original_owner_processes_stopped",
        "original_private_sources_excluded",
        "original_deadline",
        "controller_parent_sha256",
    ] {
        let mut bad = marker.clone();
        bad[field] = Value::Null;
        assert!(!valid(
            &bad,
            &parent,
            start as u128 + 1,
            start as u128 + 100,
            start as u128 + 200
        ));
    }
    for field in [
        "boot_id",
        "budget_seconds",
        "cleanup_reserve_seconds",
        "work_deadline_monotonic_ns",
        "deadline_monotonic_ns",
        "funded_journeys_max",
        "maximum_handovers",
    ] {
        let mut bad_parent = parent.clone();
        bad_parent[field] = Value::Null;
        let mut bad_marker = marker.clone();
        bad_marker["original_deadline"] = bad_parent.clone();
        assert!(!valid(
            &bad_marker,
            &bad_parent,
            start as u128 + 1,
            start as u128 + 100,
            start as u128 + 200
        ));
    }
    for (now, end, phase) in [
        (start as u128 - 1, start as u128 + 100, start as u128 + 200),
        (
            start as u128 + 100,
            start as u128 + 100,
            start as u128 + 200,
        ),
        (start as u128 + 1, start as u128 + 201, start as u128 + 200),
        (
            start as u128 + 1,
            start as u128 + 100,
            start as u128 + 27_000_000_000_001,
        ),
    ] {
        assert!(!valid(&marker, &parent, now, end, phase));
    }
    let renewed_start = start + 30_000_000_000_000;
    let window = json!({"schema":"cec-swaps-s18-operational-window-v1","root":root,
        "parent_sha256":digest,"authorization_sha256":"cd".repeat(32),"boot_id":"current-boot",
        "first_sequence":6,"maximum_continuations":10,"started_monotonic_ns":renewed_start,
        "started_unix_seconds":1,"deadline_monotonic_ns":renewed_start+28_800_000_000_000,
        "work_deadline_monotonic_ns":renewed_start+27_000_000_000_000,
        "budget_seconds":28800,"cleanup_reserve_seconds":1800,"first_selection_sha256":"ef".repeat(32)});
    let window_digest = hex::encode(Sha256::digest(serde_json::to_vec(&window).unwrap()));
    let mut renewed_marker = marker.clone();
    renewed_marker["operational_window"] = window.clone();
    renewed_marker["operational_window_sha256"] = json!(window_digest);
    let renewed = |marker: &Value, window: &Value, now, end, phase| {
        let Ok(operational) = swaps_s18::checked_native_ready_test_window(
            &parent,
            &digest,
            "current-boot",
            &Path::new(root).join("continuations/window-0002.json"),
            window,
            &window_digest,
        ) else {
            return false;
        };
        native_ready_swaps_s18_loss_parent(
            root,
            marker,
            &parent,
            &digest,
            "current-boot",
            now,
            end,
            phase,
            Some(&operational),
        )
    };
    let now = u128::from(renewed_start) + 1;
    let end = now + 1;
    let work = u128::from(renewed_start) + 27_000_000_000_000;
    assert!(renewed(&renewed_marker, &window, now, end, work));
    assert!(!valid(&renewed_marker, &parent, now, end, work));
    assert!(!renewed(&marker, &window, now, end, work));
    assert!(!renewed(
        &renewed_marker,
        &window,
        u128::from(renewed_start) - 1,
        end,
        work
    ));
    assert!(!renewed(&renewed_marker, &window, now, end, work + 1));
    assert!(!renewed(&renewed_marker, &window, work, work + 1, work + 1));
    for (field, value) in [
        ("parent_sha256", json!("00".repeat(32))),
        ("boot_id", json!("other-boot")),
        ("first_sequence", json!(5)),
        ("maximum_continuations", json!(11)),
        ("authorization_sha256", json!("CD".repeat(32))),
        ("work_deadline_monotonic_ns", json!(work as u64 + 1)),
        (
            "deadline_monotonic_ns",
            json!(renewed_start + 28_800_000_000_001),
        ),
        ("started_monotonic_ns", json!(u64::MAX)),
        ("unexpected", json!(true)),
    ] {
        let mut crossed_window = window.clone();
        crossed_window[field] = value;
        let mut crossed_marker = renewed_marker.clone();
        crossed_marker["operational_window"] = crossed_window.clone();
        assert!(
            !renewed(&crossed_marker, &crossed_window, now, end, work),
            "{field}"
        );
    }
    // The immutable r2 loss marker predates its separately approved scheduling
    // windows. Only a factory-validated primary family may retain those seven
    // original fields while checking readiness against the current schedule.
    for (number, first, maximum, authorization) in [
        (
            2,
            8,
            10,
            "9447e519bb3be6426d7a6125a21ad6b46b6e91e24409fbd7bce51dcdadb01a0c",
        ),
        (
            3,
            11,
            20,
            "7acc5664e91854ab1bd10cc038c985cf75663c74b9019fcbf909b1db72766638",
        ),
        (
            4,
            20,
            20,
            "7acc5664e91854ab1bd10cc038c985cf75663c74b9019fcbf909b1db72766638",
        ),
    ] {
        let mut primary = window.clone();
        primary["first_sequence"] = json!(first);
        primary["maximum_continuations"] = json!(maximum);
        primary["authorization_sha256"] = json!(authorization);
        let pin = hex::encode(Sha256::digest(serde_json::to_vec(&primary).unwrap()));
        let path = Path::new(root).join(format!("primary-continuations/window-{number:04}.json"));
        let operational = swaps_s18::checked_native_ready_test_window(
            &parent,
            &digest,
            "current-boot",
            &path,
            &primary,
            &pin,
        )
        .unwrap();
        let ready = |marker: &Value, now, end, phase| {
            native_ready_swaps_s18_loss_parent(
                root,
                marker,
                &parent,
                &digest,
                "current-boot",
                now,
                end,
                phase,
                Some(&operational),
            )
        };
        assert!(ready(&marker, now, end, work));
        assert!(!ready(&marker, now - 2, end, work));
        assert!(!ready(&marker, now, end, work + 1));
        assert!(!ready(&renewed_marker, now, end, work));
        let mut embedded = marker.clone();
        embedded["operational_window"] = primary.clone();
        embedded["operational_window_sha256"] = json!(pin);
        assert!(ready(&embedded, now, end, work));
        embedded["operational_window_sha256"] = json!("00".repeat(32));
        assert!(!ready(&embedded, now, end, work));
        for field in [
            "unexpected",
            "operational_window",
            "operational_window_sha256",
        ] {
            let mut bad = marker.clone();
            bad[field] = json!(true);
            assert!(!ready(&bad, now, end, work));
        }
        let mut crossed = marker.clone();
        crossed["controller_parent_sha256"] = json!("00".repeat(32));
        assert!(!ready(&crossed, now, end, work));
        assert!(!native_ready_swaps_s18_loss_parent(
            root,
            &marker,
            &parent,
            &digest,
            "other-boot",
            now,
            end,
            work,
            Some(&operational),
        ));
        assert!(
            swaps_s18::checked_native_ready_test_window(
                &parent,
                &digest,
                "current-boot",
                &path,
                &primary,
                &"00".repeat(32),
            )
            .is_err()
        );
        let mut wrong_authorization = primary.clone();
        wrong_authorization["authorization_sha256"] = json!("00".repeat(32));
        let wrong_pin = hex::encode(Sha256::digest(
            serde_json::to_vec(&wrong_authorization).unwrap(),
        ));
        assert!(
            swaps_s18::checked_native_ready_test_window(
                &parent,
                &digest,
                "current-boot",
                &path,
                &wrong_authorization,
                &wrong_pin,
            )
            .is_err()
        );
    }
}

#[test]
#[ignore = "parent-owned disposable exact-S18 private-PID socketpair probe; no wallet or services"]
fn inherited_swaps_s18_private_pid_handoff_probe() {
    let expected = std::env::var("CEC_NAM_NATIVE_READY_EXPECT").expect("probe expectation");
    let fd: i32 = std::env::var("CEC_NAM_NATIVE_READY_FD")
        .unwrap()
        .parse()
        .unwrap();
    let channel = native_ready_handoff();
    if let Some(class) = expected.strip_prefix("refused:") {
        match channel {
            Err(actual) => assert_eq!(actual, class),
            Ok(_) => panic!("probe must refuse"),
        }
        return;
    }
    let (_, ready) = channel
        .expect("valid inherited original parent")
        .expect("required channel");
    assert_eq!(
        std::env::var("CEC_NAM_NATIVE_READY_LAUNCHER").unwrap(),
        "bwrap-private-pid"
    );
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(
        flags >= 0 && flags & libc::FD_CLOEXEC != 0,
        "no helper inheritance"
    );
    if expected == "error" {
        assert!(ready().is_err());
        return;
    }
    assert_eq!(expected, "go-six");
    for _ in 0..6 {
        assert!(ready().is_ok(), "same original parent, nonce and sequence");
    }
    assert!(ready().is_err(), "seventh scheduling attempt forbidden");
}
#[test]
fn native_ready_w03_original_parent_contract() {
    let start = 1_000_000_000u128;
    let marker = json!({"schema":"cec-wallet-w03-s07-device-loss-v1",
        "original_owner_processes_stopped":true,
        "original_deadline":{"schema":"cec-wallet-w03-s07-original-deadline-v1",
            "started_monotonic_ns":start as u64,"deadline_monotonic_ns":(start+10_800_000_000_000) as u64}});
    assert!(native_ready_w03_loss_parent(
        &marker,
        start + 1,
        start + 100,
        start + 200
    ));
    for (now, end, phase) in [
        (start - 1, start + 100, start + 200),
        (start + 100, start + 100, start + 200),
        (start + 1, start + 201, start + 200),
        (start + 1, start + 100, start + 10_200_000_000_001),
    ] {
        assert!(!native_ready_w03_loss_parent(&marker, now, end, phase));
    }
    for pointer in [
        "/schema",
        "/original_owner_processes_stopped",
        "/original_deadline/schema",
        "/original_deadline/started_monotonic_ns",
        "/original_deadline/deadline_monotonic_ns",
    ] {
        let mut bad = marker.clone();
        *bad.pointer_mut(pointer).unwrap() = Value::Null;
        assert!(!native_ready_w03_loss_parent(
            &bad,
            start + 1,
            start + 100,
            start + 200
        ));
    }
}
#[test]
#[ignore = "disposable private-PID bwrap and inherited controller socketpair only; no wallet or services"]
fn inherited_w03_private_pid_handoff_probe() {
    let expected = std::env::var("CEC_NAM_NATIVE_READY_EXPECT").expect("probe expectation");
    let fd: i32 = std::env::var("CEC_NAM_NATIVE_READY_FD")
        .expect("probe socket")
        .parse()
        .unwrap();
    // Exercise the real kernel peer-credential branch and same exchange, without
    // Run::load, genesis, root identity, wallet or any service launch.
    let channel = native_ready_handoff();
    if let Some(class) = expected.strip_prefix("refused:") {
        match channel {
            Err(actual) => assert_eq!(actual, class),
            Ok(_) => panic!("probe must refuse"),
        }
        return;
    }
    assert_eq!(
        std::env::var("CEC_NAM_NATIVE_READY_LAUNCHER").unwrap(),
        "bwrap-private-pid"
    );
    let (_, ready) = channel
        .expect("valid inherited channel")
        .expect("required inherited channel");
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(
        flags >= 0 && flags & libc::FD_CLOEXEC != 0,
        "no helper inheritance"
    );
    if expected == "error" {
        assert!(ready().is_err());
        return;
    }
    assert_eq!(expected, "go-three");
    for _ in 0..3 {
        assert!(ready().is_ok(), "same original parent, nonce and sequence");
    }
    assert!(ready().is_err(), "fourth scheduling attempt forbidden");
}

#[test]
#[ignore = "disposable private-PID bwrap with synthetic exact-root operational metadata and inherited socketpair; no wallet or services"]
fn inherited_swaps_s08_operational_private_pid_handoff_probe() {
    // Reuse the real SO_PEERCRED/supervisor/nonce/CLOEXEC probe. The launcher
    // masks RUN_ROOT with disposable fixture metadata; it must not use retained
    // wallet data or create a clock in the actual run directory.
    inherited_w03_private_pid_handoff_probe();
}

#[test]
#[ignore = "parent-owned inherited socketpair component; no wallet or native state"]
fn inherited_native_ready_socket_component() {
    let expected = std::env::var("CEC_NAM_NATIVE_READY_EXPECT").expect("expected component result");
    let channel = native_ready_handoff();
    if let Some(class) = expected.strip_prefix("refused:") {
        match channel {
            Err(actual) => assert_eq!(actual, class, "exact scheduling refusal"),
            Ok(_) => panic!("scheduling channel must refuse"),
        }
        return;
    }
    let (_, ready) = channel
        .expect("valid inherited scheduling channel")
        .expect("parent scheduling channel required");
    if expected == "go-three" {
        for _ in 0..3 {
            assert!(
                ready().is_ok(),
                "same original parent, nonce and next sequence"
            );
        }
        assert!(ready().is_err(), "fourth scheduling attempt forbidden");
        return;
    }
    let succeeds = match expected.as_str() {
        "go" => true,
        "error" => false,
        _ => panic!("unknown component expectation"),
    };
    assert_eq!(ready().is_ok(), succeeds, "first scheduling result");
    assert!(ready().is_err(), "scheduling channel must be one-shot");
}

#[test]
#[ignore = "authorized isolated current NAM owner/native fixture and pinned providers required"]
fn native_two_payment_phase() {
    let result = (|| -> Check {
        let phase = std::env::var("CEC_NAM_PAYMENTS_PHASE").map_err(|_| "PHASE")?;
        need(
            (phase == "supply-reissue-7")
                == std::env::var_os("CEC_NAM_ROTATION_STARTUP_REISSUE_ATTEMPT").is_some(),
            "ROTATION_STARTUP_REISSUE_EXPLICIT_PHASE_ONLY",
        )?;
        // pass_fds crosses only the phase exec. Restore CLOEXEC before profile
        // or history loading can spawn any unrelated helper.
        if let Ok(fd) = std::env::var("CEC_NAM_NATIVE_READY_FD") {
            native_ready_fd_cloexec(fd.parse().map_err(|_| "NATIVE_READY_FD")?)?;
        }
        if phase == "identity" {
            return identities();
        }
        let run = Run::load()?;
        let target = std::env::var("CEC_NAM_PAYMENTS_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "HEIGHT")?;
        if phase.starts_with("fee-") {
            return run.fee_phase(&phase, target);
        }
        if phase.starts_with("recovery-") {
            return run.recovery_phase(&phase, target);
        }
        match phase.as_str() {
            "create" => run.create(),
            "supply-provision" => run.supply_provision(),
            "supply-accounting" => run.supply_accounting(target),
            "supply-two-factor-refusals" => run.supply_two_factor_refusals(target),
            "supply-issuer-observe" => run.observe(0, target, &format!("supply-issuer-{target}")),
            "supply-issuer-reconcile" => {
                need(
                    run.root == Path::new(FRESH_SUPPLY_ROOT),
                    "FRESH_SUPPLY_ISSUER_RECONCILIATION_ONLY",
                )?;
                let label = run.unused_label(&format!("supply-issuer-reconcile-{target}"))?;
                run.observe(0, target, &label)
            }
            "supply-carol-observe" => run.observe(2, target, "supply-carol-final"),
            name if name.starts_with("supply-refusals-") => run.supply_refusals(
                name.trim_start_matches("supply-refusals-")
                    .parse()
                    .map_err(|_| "SUPPLY_STAGE")?,
                target,
            ),
            "supply-holder-observe" => run.observe(1, target, &format!("supply-holder-{target}")),
            "supply-recover-2" => {
                run.supply_stage_inner(2, target, true, Some(SupplyProofRecovery::Initial))
            }
            "supply-recover-7" => {
                run.supply_stage_inner(7, target, true, Some(SupplyProofRecovery::Initial))
            }
            "supply-reissue-7" => {
                run.supply_stage_inner(7, target, true, Some(SupplyProofRecovery::StartupReissue))
            }
            name if name.starts_with("supply-prepare-") => run.supply_stage(
                name.trim_start_matches("supply-prepare-")
                    .parse()
                    .map_err(|_| "SUPPLY_STAGE")?,
                target,
                false,
            ),
            name if name.starts_with("supply-submit-") => run.supply_stage(
                name.trim_start_matches("supply-submit-")
                    .parse()
                    .map_err(|_| "SUPPLY_STAGE")?,
                target,
                true,
            ),
            name if name.starts_with("supply-inspect-") => run.supply_query(
                name.trim_start_matches("supply-inspect-")
                    .parse()
                    .map_err(|_| "SUPPLY_STAGE")?,
                target,
            ),
            "supply-capacity-diagnose-5" => run.supply_diagnose(5, target, true),
            name if name.starts_with("supply-diagnose-") => run.supply_diagnose(
                name.trim_start_matches("supply-diagnose-")
                    .parse()
                    .map_err(|_| "SUPPLY_STAGE")?,
                target,
                false,
            ),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "initial" => run.initial(),
            "financial-state" => run.diagnose_financial(0, target, false),
            "financial-state-onward" => run.diagnose_financial(1, target, false),
            "protection-check-onward" => run.diagnose_onward_protection(target),
            "capacity-check" => run.diagnose_financial(0, target, true),
            "preparation-check" => run.diagnose_preparation(target),
            "alice-send" => run.send(0, target, false),
            "alice-continue" => run.send(0, target, true),
            "alice-inspect" => run.inspect_retained(0, target),
            "carol-send" => run.send(1, target, false),
            "carol-continue" => run.send(1, target, true),
            "carol-inspect" => run.inspect_retained(1, target),
            "checks-after-first" => super::nam_payments_checks::after_first(&run, target),
            "checks-after-receive" => super::nam_payments_checks::after_receive(&run, target),
            "alice-finish" => run.observe(0, target, "alice-finish"),
            "bob-receive" => run.observe(1, target, "bob-receive"),
            "carol-receive" => run.observe(2, target, "carol-receive"),
            "carol-finish" => run.observe(2, target, "carol-finish"),
            "bob-onward-receive" => run.observe(1, target, "bob-onward-receive"),
            "alice-update" => run.observe(0, target, "alice-update"),
            "accounting" => run.accounting(target),
            _ => Err("PHASE".into()),
        }
    })();
    if let Err(class) = &result {
        eprintln!("NAM_S07_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "NAM_S07_PHASE_FAILED");
    println!("NAM_S07_PHASE_PASS");
}

#[test]
fn swaps_s08_retained_execution_override_changes_only_sdk() {
    let prior = json!({"wallet_test":{"sha256_hex":"old-sdk"},"wallet":{"sha256_hex":"same-cli"},"verifier":{"sha256_hex":"primary"},"supplemental_verifier":{"sha256_hex":"same-auditor"},"history":{"sha256_hex":"history"}});
    let mut correction =
        json!({"roles":prior.clone(),"supplemental_verifier":prior["supplemental_verifier"]});
    assert!(swaps_s08_retained_execution_roles(&prior, &correction).is_err());
    correction["roles"]["wallet_test"]["sha256_hex"] = json!("new-sdk");
    assert!(swaps_s08_retained_execution_roles(&prior, &correction).is_ok());
    for role in ["wallet", "verifier", "supplemental_verifier", "history"] {
        let mut crossed = correction.clone();
        crossed["roles"][role]["sha256_hex"] = json!("crossed");
        assert!(swaps_s08_retained_execution_roles(&prior, &crossed).is_err());
    }
    let mut crossed = correction.clone();
    crossed["roles"]["extra"] = json!({"sha256_hex":"extra"});
    assert!(swaps_s08_retained_execution_roles(&prior, &crossed).is_err());
}

#[test]
fn swaps_s08_retained_worker_override_allows_actual_wallet_and_sdk_only() {
    let prior = json!({"wallet_test":{"sha256_hex":"old-sdk"},"wallet":{"sha256_hex":"old-cli"},"verifier":{"sha256_hex":"primary"},"supplemental_verifier":{"sha256_hex":"audit"},"history":{"sha256_hex":"history"}});
    let mut selected =
        json!({"roles":prior.clone(),"supplemental_verifier":prior["supplemental_verifier"]});
    selected["roles"]["wallet_test"]["sha256_hex"] = json!("new-sdk");
    // A reproducibly identical CLI remains valid; its digest need not change.
    assert!(swaps_s08_retained_worker_roles(&prior, &selected).is_ok());
    selected["roles"]["wallet"]["sha256_hex"] = json!("new-cli");
    assert!(swaps_s08_retained_worker_roles(&prior, &selected).is_ok());
    assert!(swaps_s08_postproof_worker_roles(&prior, &selected).is_err());
    let mut old_without_wallet = prior.clone();
    old_without_wallet.as_object_mut().unwrap().remove("wallet");
    assert!(swaps_s08_retained_worker_roles(&old_without_wallet, &selected).is_ok());
    let mut extra = selected.clone();
    extra["roles"]["extra"] = json!({"sha256_hex":"unselected"});
    assert!(swaps_s08_retained_worker_roles(&old_without_wallet, &extra).is_err());
    for role in ["verifier", "history"] {
        let mut crossed = selected.clone();
        crossed["roles"][role]["sha256_hex"] = json!("crossed");
        assert!(swaps_s08_retained_worker_roles(&prior, &crossed).is_err());
    }
}

#[test]
fn swaps_s08_postproof_worker_override_preserves_all_other_roles() {
    let prior = json!({"wallet_test":{"sha256_hex":"old"},"verifier":{"sha256_hex":"primary"},"supplemental_verifier":{"sha256_hex":"auditor"},"history":{"sha256_hex":"history"}});
    let mut selected =
        json!({"roles":prior.clone(),"supplemental_verifier":prior["supplemental_verifier"]});
    selected["roles"]["wallet_test"]["sha256_hex"] = json!("new");
    assert!(swaps_s08_postproof_worker_roles(&prior, &selected).is_ok());
    for role in ["verifier", "history"] {
        let mut crossed = selected.clone();
        crossed["roles"][role]["sha256_hex"] = json!("crossed");
        assert!(swaps_s08_postproof_worker_roles(&prior, &crossed).is_err());
    }
    selected["roles"]["wallet_test"] = prior["wallet_test"].clone();
    assert!(swaps_s08_postproof_worker_roles(&prior, &selected).is_err());
}

// Guarded NS4 DATA inspection is separate from live Run construction.
include!("swaps_s08_ns4_data.rs");
