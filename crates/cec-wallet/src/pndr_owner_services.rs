//! Enrolled PNDR services for the sole durable wallet owner.
//!
//! Configuration selects owner-private paths and immutable worker roles, never
//! protection verdicts, archive objects or financial status. Remote catalog and
//! object authentication remains in the pinned original-kit provider worker;
//! archive opening, challenged protection and native history are verified again
//! at their ordinary wallet boundaries. Callers schedule these bounded stages
//! away from IPC admission and retain the same wallet writer across each stage.

use crate::{
    Result, WalletError,
    pndr_envelope::{self, PinnedWorker},
    pndr_import_history::{self, HistoryPaths},
    pndr_send_protection::{
        self as protection, Dependency, Obligation, OutputBinding, ProtectionSource, Role, Scope,
    },
    wallet_store::{
        IntentState,
        pndr_import::ImportDisposition,
        pndr_recovery::{self, CheckedSenderArchive, Original, PinnedArchiveWorker},
        pndr_send_store::{ExposureObservation, SendRequestData},
        pndr_workflow_store::WorkflowOperation,
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::VerifiedIncremental,
    pndr_publication::{Authority, Floor, Transport},
    pndr_transport::{ArchiveCodec, UnixTransport},
};
use cec_core::{
    Id,
    pndr_publication::{Capacity, S28Local},
};
use cec_crypto::pndr_nd1::{self as nd1, Purpose};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
#[path = "pndr_owner_services/stopped_s05_receipts.rs"]
mod stopped_s05_receipts;

const DPOS_I5_RUN: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01";

fn installed_provider_role(owner: &Path) -> Option<&'static str> {
    use cec_core::pndr_dpos_s06_binding::financial_owner_root;
    let root = Path::new(cec_core::pndr_wallet_installed_binding::RUN_ROOT);
    ["p", "q", "r"].into_iter().find(|role| {
        owner.as_os_str() == financial_owner_root(root, role).as_os_str()
    })
}

/// The selected operational owner can read the issuer's and provider's
/// finite signed/public projection from its owned durable backing. Plaintext
/// bootstrap and temporary worker paths are absent from this allowance.
pub(crate) fn installed_provider_projection(owner: &Path, path: &Path) -> bool {
    let Some(role) = installed_provider_role(owner) else { return false };
    let root = Path::new(cec_core::pndr_wallet_installed_binding::RUN_ROOT);
    let endpoint = root.join(role);
    if path.as_os_str() == root.join("provider-setup-plan").as_os_str()
        || (role == "q" && path.as_os_str() == root.join("admission/history-trust").as_os_str())
    {
        return true;
    }
    if [
        "enrollment", "own-receive-enrollment", "own-receive-original", "sender-original",
        "writer-context",
    ]
    .into_iter()
    .any(|leaf| path.as_os_str() == endpoint.join(leaf).as_os_str())
    {
        return true;
    }
    if role != "q" && ["original-recovery-kit", "sa/config", "sb/config", "ra/config", "rb/config"]
        .into_iter()
        .any(|leaf| path.as_os_str() == endpoint.join(leaf).as_os_str())
    {
        return true;
    }
    let route = path.parent().and_then(Path::file_name).and_then(|name| name.to_str());
    route.is_some_and(|route| {
        route.len() == 64
            && route.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
            && path.as_os_str() == endpoint.join("routes").join(route).join("enrollment").as_os_str()
    })
}

fn service_workspace(owner: &Path, stage: &str) -> Result<PathBuf> {
    if installed_provider_role(owner).is_some() {
        let scratch = Path::new(cec_core::pndr_wallet_installed_binding::RUN_ROOT).join("runtime/work");
        crate::protected_worker::require_tmpfs(&scratch)?;
        workspace(&scratch, stage)
    } else {
        workspace(owner, stage)
    }
}

fn local_codec_capacity(codec: ArchiveCodec) -> Capacity {
    match codec {
        ArchiveCodec::S28LocalV1 => Capacity::S28LocalV1,
        ArchiveCodec::DposI5LocalV1 => Capacity::DposI5LocalV1,
    }
}

// The selected descriptor and original service bindings have already been
// authenticated by the caller. Keep the distinct S18 four-owner plan family
// exact instead of admitting its predecessor as an alternate S18 encoding.
fn check_selected_original_plan_family(raw: &[u8], swaps_s18: bool) -> Result<()> {
    let prefix: &[u8] = if swaps_s18 {
        b"PNDRSWAPS18D\x01\x01"
    } else {
        b"PNDRCURRENTD\x01\x01"
    };
    if !raw.starts_with(prefix) {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

/// Join only the original default NAM recipient association to its already
/// authenticated selected sender. The caller must authenticate the selection
/// against the original bootstrap and independently check the key ciphertext.
fn nam_selected_route_enrollment<'a>(
    configured: &[u8],
    selected: &'a [u8],
    original: &[u8],
    route: Id,
    original_locator: Option<Id>,
) -> Result<&'a [u8]> {
    if route == [0; 32] || original_locator != Some(route) || configured != original {
        return Err(WalletError::RecoveryGuarded);
    }
    let (original_sender, original_recipient, _) =
        guarded(protection::enrollment_context(original))?;
    let (selected_sender, selected_recipient, _) =
        guarded(protection::enrollment_context(selected))?;
    if original_sender.capacity != Capacity::S28LocalV1
        || selected_sender.capacity != Capacity::S28LocalV1
        || original_sender.original != selected_sender.original
        || original_recipient != selected_recipient
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(selected)
}

/// Authenticate the payment's immutable route against the actual enrolled
/// receiving references and retained receive-key ciphertext, after the caller
/// has read those bytes through the selected service custody boundary.
fn check_recipient_service_binding(
    enrollment: &[u8],
    recipient: &crate::wallet_store::pndr_send_store::RecipientData,
    key_cipher: &[u8],
) -> Result<()> {
    let (_, refs, _) = guarded(protection::enrollment_context(enrollment))?;
    if recipient.recovery_locator == [0; 32]
        || <Id>::from(Sha256::digest(key_cipher)) != recipient.recovery_locator
        || (
            recipient.directory,
            recipient.arrangement,
            recipient.receiving_policy,
        ) != (refs.directory, refs.arrangement, refs.policy)
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn nam_original_history_config(
    source: &crate::pndr_owner_restore::NamHistorySourceV1,
    original: &Original,
    cache: &Path,
) -> Result<crate::runtime_history::HistoryConfig> {
    let source = crate::pndr_owner_restore::NamHistorySourceV1::decode(
        &serde_json::to_vec(source).map_err(|_| WalletError::Artifact)?,
        &original.0,
    )?;
    if cache != Path::new(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT).join("history-cache") {
        return Err(WalletError::Network);
    }
    Ok(crate::runtime_history::HistoryConfig {
        address: source.history.source.address,
        private_network: None,
        cache: cache.to_path_buf(),
        request_timeout: Duration::from_secs(30),
    })
}

fn nam_history_tip_covers(observed: u64, requested: u64) -> Result<()> {
    if observed < requested {
        return Err(WalletError::History);
    }
    Ok(())
}

/// An immutable executable role. The descriptor is held through execution.
#[derive(Clone)]
pub(crate) struct WorkerPin {
    pub(crate) path: PathBuf,
    pub(crate) sha256: Id,
}

fn selected_service_worker_pin(
    role: &str,
    actual: &WorkerPin,
    enrolled: &cec_core::pndr_p6_binding::Worker,
    operational_roles: Option<&serde_json::Value>,
) -> Result<()> {
    if matches!(role, "provider" | "current_discovery") {
        if let Some(roles) = operational_roles {
            let selected: crate::pndr_owner_runtime::PinnedFile =
                serde_json::from_value(roles[role].clone()).map_err(|_| WalletError::Artifact)?;
            return if selected.path == actual.path
                && selected.sha256_hex == hex::encode(actual.sha256)
            {
                Ok(())
            } else {
                Err(WalletError::Artifact)
            };
        }
    }
    if actual.path == enrolled.path && actual.sha256 == enrolled.sha256 {
        Ok(())
    } else {
        Err(WalletError::Artifact)
    }
}

fn execution_digest(value: &serde_json::Value) -> Result<Id> {
    let text = value.as_str().ok_or(WalletError::Artifact)?;
    let digest: Id = hex::decode(text)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    if hex::encode(digest) != text {
        return Err(WalletError::Artifact);
    }
    Ok(digest)
}

fn execution_file(value: &serde_json::Value) -> Result<crate::pndr_owner_runtime::PinnedFile> {
    let pin: crate::pndr_owner_runtime::PinnedFile =
        serde_json::from_value(value.clone()).map_err(|_| WalletError::Artifact)?;
    execution_digest(&serde_json::json!(pin.sha256_hex))?;
    Ok(pin)
}

// The scheduler and selected-worker admission share this reset codec. Both
// callers pass their checked original context and read only the reset chain.
fn s18_scheduling_digest(value: &Value) -> bool {
    execution_digest(value).is_ok()
}
fn s18_scheduling_need(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn s18_scheduling_checked<T, E>(value: std::result::Result<T, E>) -> Result<T> {
    value.map_err(|_| WalletError::Artifact)
}

fn selected_s18_r3_scheduling_reference(
    selection: &Value,
    path: Option<&std::ffi::OsStr>,
    pin: Option<&std::ffi::OsStr>,
) -> Result<Option<Value>> {
    match (path, pin) {
        (None, None) if selection.get("scheduling_window").is_none() => Ok(None),
        (Some(path), Some(pin)) => {
            let reference = json!({"path":path.to_str().ok_or(WalletError::Artifact)?,
                "sha256":pin.to_str().ok_or(WalletError::Artifact)?});
            s18_scheduling_need(selection["scheduling_window"] == reference)?;
            Ok(Some(reference))
        }
        _ => Err(WalletError::Artifact),
    }
}

pub(crate) fn checked_s18_r3_scheduling_reference(
    root: &Path,
    reference: &Value,
) -> Result<(PathBuf, String, u64)> {
    s18_scheduling_checked(cec_core::cj::exact_fields(reference, &["path", "sha256"]))?;
    let path = PathBuf::from(reference["path"].as_str().ok_or(WalletError::Artifact)?);
    let pin = reference["sha256"]
        .as_str()
        .filter(|_| s18_scheduling_digest(&reference["sha256"]))
        .ok_or(WalletError::Artifact)?;
    let sequence = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("window-"))
        .and_then(|name| name.strip_suffix(".json"))
        .and_then(|name| name.parse::<u64>().ok())
        .filter(|sequence| *sequence > 0)
        .ok_or(WalletError::Artifact)?;
    s18_scheduling_need(
        root.as_os_str() == Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.root).as_os_str()
            && path.as_os_str()
                == root
                    .join(format!("operational-windows/window-{sequence:04}.json"))
                    .as_os_str(),
    )?;
    Ok((path, pin.to_owned(), sequence))
}
pub(crate) fn checked_s18_r3_reset(
    reset: &Value,
    sequence: u64,
    parent_sha256: &str,
    original_window_sha256: &str,
    previous: &Value,
    previous_reference: &Value,
    boot: &str,
) -> Result<(u64, u64, u64)> {
    s18_scheduling_checked(cec_core::cj::exact_fields(
        reset,
        &[
            "schema",
            "root",
            "authorization_sha256",
            "sequence",
            "original_parent_sha256",
            "original_window_sha256",
            "previous_window",
            "first_combined_invocation",
            "boot_id",
            "started_monotonic_ns",
            "started_unix_seconds",
            "work_deadline_monotonic_ns",
            "deadline_monotonic_ns",
            "budget_seconds",
            "cleanup_reserve_seconds",
        ],
    ))?;
    let root = Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.root);
    let (_, _, previous_sequence) = checked_s18_r3_scheduling_reference(root, previous_reference)?;
    let start = reset["started_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    let work = reset["work_deadline_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    let end = reset["deadline_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    s18_scheduling_need(
        sequence >= 2
            && previous_sequence.checked_add(1) == Some(sequence)
            && previous["sequence"] == previous_sequence
            && reset["schema"] == "cec-swaps-s18-r3-operational-reset-v1"
            && reset["root"] == json!(root)
            && reset["authorization_sha256"] == S18_R3_STANDING_SHA256
            && reset["sequence"] == sequence
            && s18_scheduling_digest(&json!(parent_sha256))
            && s18_scheduling_digest(&json!(original_window_sha256))
            && reset["original_parent_sha256"] == parent_sha256
            && reset["original_window_sha256"] == original_window_sha256
            && reset["previous_window"] == *previous_reference
            && reset["first_combined_invocation"]
                .as_u64()
                .is_some_and(|first| {
                    first >= 22
                        && previous["first_combined_invocation"]
                            .as_u64()
                            .is_some_and(|old| first > old)
                })
            && reset["boot_id"] == boot
            && reset["budget_seconds"] == 28800
            && reset["cleanup_reserve_seconds"] == 1800
            && start > 0
            && previous["started_monotonic_ns"]
                .as_u64()
                .is_some_and(|old| start >= old)
            && start.checked_add(28_800_000_000_000) == Some(end)
            && end.checked_sub(1_800_000_000_000) == Some(work)
            && reset["started_unix_seconds"]
                .as_u64()
                .is_some_and(|v| v > 0),
    )?;
    Ok((start, work, end))
}
pub(crate) fn checked_s18_r3_scheduling_use(
    root: &Path,
    path: &Path,
    pin: &str,
    selected: &Value,
    used: &Value,
    reference: &Value,
    active: &Value,
    parent: &Value,
    parent_sha256: &str,
    original_window_sha256: &str,
) -> Result<()> {
    let sequence = selected["sequence"]
        .as_u64()
        .filter(|sequence| *sequence >= 22)
        .ok_or(WalletError::Artifact)?;
    let start = active["started_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    let work = active["work_deadline_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    s18_scheduling_need(
        s18_scheduling_digest(&json!(pin))
            && path.as_os_str()
                == root
                    .join(format!(
                        "live-continuations/selection-{sequence:04}-{}.json",
                        pin.get(..16).ok_or(WalletError::Artifact)?
                    ))
                    .as_os_str()
            && selected["schema"] == "cec-swaps-s18-r3-funded-continuation-v1"
            && selected["root"] == json!(root)
            && selected["authorization_sha256"] == S18_R3_STANDING_SHA256
            && selected["parent_sha256"] == parent_sha256
            && selected["window_sha256"] == original_window_sha256
            && selected["prelaunch_selection"] == parent["prelaunch_selection"]
            && selected["scheduling_window"] == *reference
            && active["first_combined_invocation"]
                .as_u64()
                .is_some_and(|first| sequence >= first)
            && used["schema"] == "cec-swaps-s18-r3-funded-use-v1"
            && used["root"] == json!(root)
            && used["ordinal"] == sequence
            && used["authorization_sha256"] == S18_R3_STANDING_SHA256
            && used["parent_sha256"] == parent_sha256
            && used["window_sha256"] == original_window_sha256
            && used["selection"] == json!({"path":path,"sha256":pin})
            && used["scheduling_window"] == *reference
            && selected["selected_monotonic_ns"]
                .as_u64()
                .is_some_and(|selected_at| {
                    selected_at >= start
                        && used["admitted_monotonic_ns"]
                            .as_u64()
                            .is_some_and(|admitted| admitted >= selected_at && admitted < work)
                }),
    )
}

pub(crate) fn checked_s18_r3_scheduling_reset(
    root: &Path,
    parent: &Value,
    parent_sha256: &str,
    original: &Value,
    original_sha256: &str,
    boot: &str,
    reference: &Value,
    selected_path: &Path,
    selected_pin: &str,
    selected: &Value,
    used: &Value,
    mut load: impl FnMut(&Path, usize) -> Result<Vec<u8>>,
) -> Result<(Value, String, (u64, u64, u64))> {
    let (_, pin, sequence) = checked_s18_r3_scheduling_reference(root, reference)?;
    s18_scheduling_need(sequence >= 2)?;
    let mut next_reference = reference.clone();
    let mut chain = Vec::new();
    loop {
        let (path, pin, sequence) = checked_s18_r3_scheduling_reference(root, &next_reference)?;
        if sequence == 1 {
            s18_scheduling_need(pin == original_sha256)?;
            break;
        }
        let raw = load(&path, 65536)?;
        s18_scheduling_need(raw.len() <= 65536 && hex::encode(Sha256::digest(&raw)) == pin)?;
        let reset = cec_core::cj::parse_unique(&raw, 65536).map_err(|_| WalletError::Artifact)?;
        let previous_reference = reset["previous_window"].clone();
        let (_, _, previous_sequence) =
            checked_s18_r3_scheduling_reference(root, &previous_reference)?;
        s18_scheduling_need(previous_sequence.checked_add(1) == Some(sequence))?;
        chain.push((sequence, reset, next_reference));
        next_reference = previous_reference;
    }
    let mut previous = original;
    let mut previous_reference =
        json!({"path":root.join("operational-windows/window-0001.json"),"sha256":original_sha256});
    let mut bounds = None;
    for (sequence, reset, reset_reference) in chain.iter().rev() {
        bounds = Some(checked_s18_r3_reset(
            reset,
            *sequence,
            parent_sha256,
            original_sha256,
            previous,
            &previous_reference,
            boot,
        )?);
        previous = reset;
        previous_reference = reset_reference.clone();
    }
    let (_, active, _) = chain.first().ok_or(WalletError::Artifact)?;
    checked_s18_r3_scheduling_use(
        root,
        selected_path,
        selected_pin,
        selected,
        used,
        reference,
        active,
        parent,
        parent_sha256,
        original_sha256,
    )?;
    Ok((active.clone(), pin, bounds.ok_or(WalletError::Artifact)?))
}

fn s18_discovery_stage(sequence: u64, stage: &serde_json::Value) -> bool {
    ((9..=10).contains(&sequence) && stage == "owner-protection")
        || (sequence == 10 && stage == "owner-contacts")
        || ((11..=20).contains(&sequence)
            && matches!(
                stage.as_str(),
                Some("owner-protection" | "owner-contacts" | "initial-snapshot")
            ))
        || ((12..=20).contains(&sequence) && stage == "dpos-preparation")
}

const S18_DISCOVERY_AUTHORIZATION_3_SHA256: &str =
    "29d004927c3521d1d11495a63f83637ab12182870f656235f644bfc6110c09da";

fn s18_discovery_window_selection(
    root: &Path,
    sequence: u64,
    selection: &serde_json::Value,
    window_path: Option<&str>,
) -> Result<(u64, bool)> {
    if (9..=10).contains(&sequence) {
        let expected = root.join("continuations/window-0002.json");
        if window_path.is_some_and(|path| Some(path) != expected.to_str())
            || selection.get("operational_window").is_some()
            || selection.get("reset_deadline").is_some()
        {
            return Err(WalletError::Artifact);
        }
        return Ok((2, false));
    }
    if !(11..=20).contains(&sequence) {
        return Err(WalletError::Artifact);
    }
    let selected = selection["operational_window"]
        .as_str()
        .ok_or(WalletError::Artifact)?;
    if window_path != Some(selected) {
        return Err(WalletError::Artifact);
    }
    let number = (2..=4)
        .find(|number| {
            root.join(format!("continuations/window-{number:04}.json"))
                .to_str()
                == Some(selected)
        })
        .ok_or(WalletError::Artifact)?;
    let reset = selection["reset_deadline"]
        .as_bool()
        .ok_or(WalletError::Artifact)?;
    if reset && (number == 2 || selection.get("operational_window_sha256").is_some()) {
        return Err(WalletError::Artifact);
    }
    if reset {
        execution_digest(&selection["previous_operational_window_sha256"])?;
    } else {
        execution_digest(&selection["operational_window_sha256"])?;
    }
    Ok((number, reset))
}

/// A predecessor's expiry is historical; only the selected current window owns
/// current admission. Explicit resets keep the same original parent and budget.
fn checked_s18_discovery_window_limits(
    number: u64,
    window: &serde_json::Value,
    root: &Path,
    parent_sha256: &str,
    boot: &str,
    authorization_sha256: &str,
    previous: Option<(u64, u64)>,
) -> Result<(u64, u64, u64)> {
    let start = window["started_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    let work = window["work_deadline_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    let end = window["deadline_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    let first = window["first_sequence"]
        .as_u64()
        .ok_or(WalletError::Artifact)?;
    if window["schema"] != "cec-swaps-s18-operational-window-v1"
        || window["root"].as_str() != root.to_str()
        || window["parent_sha256"] != parent_sha256
        || window["boot_id"] != boot
        || window["authorization_sha256"] != authorization_sha256
        || window["budget_seconds"].as_u64() != Some(28800)
        || window["cleanup_reserve_seconds"].as_u64() != Some(1800)
        || start.checked_add(28_800_000_000_000) != Some(end)
        || end.checked_sub(1_800_000_000_000) != Some(work)
        || match number {
            2 => {
                first != 6
                    || window["maximum_continuations"].as_u64() != Some(10)
                    || previous.is_some()
            }
            3 | 4 => {
                !(11..=20).contains(&first)
                    || window["maximum_continuations"].as_u64() != Some(20)
                    || previous.is_none_or(|(old_start, old_first)| {
                        start < old_start || first <= old_first
                    })
            }
            _ => true,
        }
    {
        return Err(WalletError::RecoveryGuarded);
    }
    execution_digest(&window["first_selection_sha256"])?;
    Ok((start, work, first))
}

fn checked_s18_discovery_implementation(
    selection: &serde_json::Value,
    build: &serde_json::Value,
    configured: &WorkerPin,
    parent_sha256: &str,
    runtime_sha256: &str,
) -> Result<WorkerPin> {
    let original = execution_file(&selection["original_current_discovery"])?;
    let selected = execution_file(&selection["current_discovery"])?;
    let provenance = &build["provenance"];
    let recorded_original = execution_file(&provenance["original_current_discovery"])?;
    let role = &build["roles"]["current_discovery"];
    let sha256 = execution_digest(&role["sha256"])?;
    let store =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256");
    if build["schema"] != "cec-artifact-build-v1"
        || build["roles"]
            .as_object()
            .is_none_or(|roles| roles.len() != 1)
        || role["bytes"]
            .as_u64()
            .is_none_or(|size| size == 0 || size > 2 * 1024 * 1024 * 1024)
        || selected.path != store.join(hex::encode(sha256))
        || selected.sha256_hex != hex::encode(sha256)
        || original.path != configured.path
        || original.sha256_hex != hex::encode(configured.sha256)
        || recorded_original.path != original.path
        || recorded_original.sha256_hex != original.sha256_hex
        || provenance["parent_sha256"] != parent_sha256
        || provenance["original_runtime_sha256"] != runtime_sha256
    {
        return Err(WalletError::Artifact);
    }
    for source in [
        "crates/cec-core/src/pndr_s28_grant.rs",
        "experiments/pndr-mailbox/src/bin/s17_coordinator/delivery.rs",
    ] {
        let expected = &selection["corrected_source"]["source_files"][source];
        let actual = &provenance["source_files"][source];
        if execution_digest(&expected["sha256"])? != execution_digest(&actual["sha256"])?
            || expected["bytes"].as_u64().is_none()
            || actual["bytes"] != expected["bytes"]
        {
            return Err(WalletError::Artifact);
        }
    }
    Ok(WorkerPin {
        path: selected.path,
        sha256,
    })
}

const S18_R3_STANDING_SHA256: &str =
    "6e7df53d7747be8727140c2744d63e66145d8c4bfc2fd63c10ae45ad12089b82";
const S18_R3_PROVIDER_SOURCE: [&str; 7] = [
    "crates/cec-core/src/pndr_s28_grant.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/delivery.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/publication.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/s19.rs",
    "experiments/pndr-mailbox/src/bin/s17_coordinator/s26.rs",
    "experiments/pndr-mailbox/src/laboratory.rs",
];

#[test]
fn s18_r3_discovery_execution_keeps_two_roles_and_original_context() {
    let old = WorkerPin {
        path: "/original/coordinator".into(),
        sha256: [1; 32],
    };
    let old_pin = serde_json::json!({"path":old.path,"sha256_hex":hex::encode(old.sha256)});
    let selected_sha = hex::encode([2; 32]);
    let worker = serde_json::json!({"path":format!("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256/{selected_sha}"),"sha256_hex":selected_sha});
    let locks = serde_json::json!({"Cargo.lock":hex::encode([3;32]),"experiments/pndr-mailbox/Cargo.lock":hex::encode([3;32]),"experiments/pndr-private/Cargo.lock":hex::encode([3;32])});
    let sources = S18_R3_PROVIDER_SOURCE
        .into_iter()
        .map(|name| {
            (
                name.to_owned(),
                serde_json::json!({"sha256":hex::encode([4;32]),"bytes":100}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let expected = serde_json::json!({"native_manifest_sha256":hex::encode([5;32]),"run_id":"same-original-r3",
        "original_generator_sha256":hex::encode([6;32]),"original_driver_sha256":hex::encode([7;32]),"original_runtime_sha256":hex::encode([8;32]),
        "standing_authority_sha256":S18_R3_STANDING_SHA256,"parent_sha256":hex::encode([9;32]),"prelaunch_selection_sha256":hex::encode([10;32]),
        "original_worker_build":hex::encode([11;32]),"original_provider":old_pin,"original_current_discovery":old_pin,"original_coordinator":old_pin});
    let mut provenance = expected.clone();
    provenance["cargo_locks"] = locks.clone();
    provenance["source_files"] = serde_json::json!(sources);
    let selection = serde_json::json!({"provider_correction":{"build_id":hex::encode([12;32]),"worker":worker,
        "original_provider":old_pin,"original_current_discovery":old_pin},"corrected_source":{"source_files":sources}});
    let build = serde_json::json!({"schema":"cec-artifact-build-v1","roles":{"provider":{"sha256":selected_sha,"bytes":100},
        "current_discovery":{"sha256":selected_sha,"bytes":100}},"provenance":provenance});
    for role in ["provider", "current_discovery"] {
        let pin = checked_s18_r3_discovery_implementation(
            &selection, &build, &old, role, &expected, &locks,
        )
        .unwrap();
        assert_eq!(pin.sha256, [2; 32]);
    }
    assert_eq!(old.sha256, [1; 32]);
    for pointer in [
        "/provenance/standing_authority_sha256",
        "/provenance/parent_sha256",
        "/provenance/prelaunch_selection_sha256",
        "/provenance/original_worker_build",
        "/provenance/original_provider/sha256_hex",
        "/provenance/original_current_discovery/sha256_hex",
        "/provenance/original_coordinator/sha256_hex",
        "/provenance/cargo_locks/Cargo.lock",
        "/provenance/source_files/experiments~1pndr-mailbox~1src~1bin~1s17_coordinator~1current_local.rs/sha256",
        "/roles/provider/sha256",
    ] {
        let mut changed = build.clone();
        *changed.pointer_mut(pointer).unwrap() = serde_json::json!(hex::encode([0; 32]));
        assert!(
            checked_s18_r3_discovery_implementation(
                &selection, &changed, &old, "provider", &expected, &locks
            )
            .is_err(),
            "{pointer}"
        );
    }
    let mut changed = build.clone();
    changed["roles"]["extra"] = changed["roles"]["provider"].clone();
    assert!(
        checked_s18_r3_discovery_implementation(
            &selection, &changed, &old, "provider", &expected, &locks
        )
        .is_err()
    );
    let mut changed = selection.clone();
    changed["provider_correction"]["worker"]["path"] = serde_json::json!("/unchecked/provider");
    assert!(
        checked_s18_r3_discovery_implementation(
            &changed, &build, &old, "provider", &expected, &locks
        )
        .is_err()
    );
    assert!(
        checked_s18_r3_discovery_implementation(
            &selection, &build, &old, "archive", &expected, &locks
        )
        .is_err()
    );
}

fn checked_s18_r3_discovery_implementation(
    selection: &serde_json::Value,
    build: &serde_json::Value,
    configured: &WorkerPin,
    logical_role: &str,
    expected_context: &serde_json::Value,
    cargo_locks: &serde_json::Value,
) -> Result<WorkerPin> {
    let correction = &selection["provider_correction"];
    cec_core::cj::exact_fields(
        correction,
        &[
            "build_id",
            "worker",
            "original_provider",
            "original_current_discovery",
        ],
    )
    .map_err(|_| WalletError::Artifact)?;
    let original_field = match logical_role {
        "provider" => "original_provider",
        "current_discovery" => "original_current_discovery",
        _ => return Err(WalletError::Artifact),
    };
    let original = execution_file(&correction[original_field])?;
    let selected = execution_file(&correction["worker"])?;
    let provider = &build["roles"]["provider"];
    let discovery = &build["roles"]["current_discovery"];
    let sha256 = execution_digest(&discovery["sha256"])?;
    let store =
        Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256");
    let provenance = &build["provenance"];
    if build["schema"] != "cec-artifact-build-v1"
        || build["roles"]
            .as_object()
            .is_none_or(|roles| roles.len() != 2)
        || provider != discovery
        || discovery["bytes"]
            .as_u64()
            .is_none_or(|bytes| bytes == 0 || bytes > 2 * 1024 * 1024 * 1024)
        || selected.path.as_os_str() != store.join(hex::encode(sha256)).as_os_str()
        || selected.sha256_hex != hex::encode(sha256)
        || original.path.as_os_str() != configured.path.as_os_str()
        || original.sha256_hex != hex::encode(configured.sha256)
        || correction["original_provider"] != expected_context["original_provider"]
        || correction["original_current_discovery"]
            != expected_context["original_current_discovery"]
        || provenance["cargo_locks"] != *cargo_locks
        || cargo_locks.as_object().is_none_or(|locks| locks.len() != 3)
    {
        return Err(WalletError::Artifact);
    }
    for (name, expected) in expected_context.as_object().ok_or(WalletError::Artifact)? {
        if provenance[name.as_str()] != *expected {
            return Err(WalletError::Artifact);
        }
    }
    for name in [
        "Cargo.lock",
        "experiments/pndr-mailbox/Cargo.lock",
        "experiments/pndr-private/Cargo.lock",
    ] {
        execution_digest(&cargo_locks[name])?;
    }
    for source in S18_R3_PROVIDER_SOURCE {
        let expected = &selection["corrected_source"]["source_files"][source];
        let actual = &provenance["source_files"][source];
        if execution_digest(&expected["sha256"])? != execution_digest(&actual["sha256"])?
            || expected["bytes"].as_u64().is_none_or(|bytes| bytes == 0)
            || actual["bytes"] != expected["bytes"]
        {
            return Err(WalletError::Artifact);
        }
    }
    Ok(WorkerPin {
        path: selected.path,
        sha256,
    })
}

/// Local configuration is established before the owner starts. The original
/// catalog kit contains scoped read/discovery capabilities, not latest locators.
pub(crate) struct RecipientServiceConfig {
    pub(crate) enrollment: PathBuf,
    pub(crate) key_cipher: PathBuf,
}

pub(crate) struct OwnerServiceConfig {
    pub(crate) archive_codec: ArchiveCodec,
    pub(crate) owner_root: PathBuf,
    pub(crate) original: PathBuf,
    pub(crate) receive_enrollment: PathBuf,
    pub(crate) replacement_bootstrap: Option<PathBuf>,
    pub(crate) recovery_backend: PathBuf,
    pub(crate) endpoint_root: PathBuf,
    pub(crate) writer_context: PathBuf,
    pub(crate) clock: PathBuf,
    pub(crate) recipients: BTreeMap<Id, RecipientServiceConfig>,
    pub(crate) sender_key_cipher: PathBuf,
    pub(crate) discovery_original: PathBuf,
    pub(crate) discovery_key_cipher: PathBuf,
    pub(crate) archive_worker: WorkerPin,
    pub(crate) archive_verifier: WorkerPin,
    pub(crate) envelope_worker: WorkerPin,
    pub(crate) provider_worker: WorkerPin,
    pub(crate) current_discovery_worker: Option<WorkerPin>,
    pub(crate) directory_floor: Option<PathBuf>,
    pub(crate) history_helper: WorkerPin,
    pub(crate) engine_genesis: PathBuf,
    pub(crate) history_blocks: PathBuf,
    pub(crate) public_pages: PathBuf,
    pub(crate) required_until: u64,
    pub(crate) current_local_plan: Option<crate::pndr_owner_runtime::PinnedFile>,
}

/// Scoped custody supplied after the coordinator has authenticated one account.
/// It grants neither password/root access nor permission to select another account.
pub(crate) struct SelectedServiceCustody {
    pub(crate) financial_identity: age::x25519::Identity,
    pub(crate) backend: crate::protected_worker::OriginalBackendCredential,
    pub(crate) records: crate::protected_records::SelectedRecordKey,
    pub(crate) encrypted_paths: BTreeSet<PathBuf>,
}

struct ProtectedServiceState {
    financial_identity: age::x25519::Identity,
    records: crate::protected_records::SelectedRecordKey,
    encrypted_paths: BTreeSet<PathBuf>,
    public_paths: BTreeSet<PathBuf>,
}

// The selected NS8-R1, OBS2, OBS3, OBS5 and OBS6 Bob readers share the bounded 120-second
// watchdog. Other selections retain their original 60-second helper contract.
fn publication_archive_budget(
    ordinal: Option<u8>,
    owner_root: &Path,
    action_deadline: Option<Instant>,
) -> Result<(u64, Option<Instant>)> {
    if !matches!(ordinal, Some(20 | 21 | 22 | 23 | 24)) {
        return Ok((60, None));
    }
    if owner_root != Path::new(cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT) {
        return Err(WalletError::RecoveryGuarded);
    }
    let deadline = action_deadline
        .filter(|end| *end > Instant::now())
        .ok_or(WalletError::RecoveryGuarded)?;
    Ok((120, Some(deadline)))
}

/// Selected assurance from the authenticated original kit and card.
pub(crate) struct EnrolledProtectionAssurance {
    pub(crate) until: u64,
    pub(crate) own_receive_enrollment: Id,
    pub(crate) service_kit: Id,
}

#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) struct GuiS18ReceiverDiscovery {
    pub(crate) worker: WorkerPin,
    pub(crate) evidence: Arc<Zeroizing<Vec<u8>>>,
    pub(crate) evidence_digest: Id,
}

pub(crate) struct PndrOwnerServices {
    pub(crate) config: OwnerServiceConfig,
    pub(crate) genesis: Arc<ApplicationGenesis>,
    archive: PinnedArchiveWorker,
    envelope: PinnedWorker,
    supplemental_archive_verifier: Option<WorkerPin>,
    reviewed_change: bool,
    protected: Option<ProtectedServiceState>,
    pinned_writer: Option<[u8; 40]>,
    enrolled_protection_assurance: Option<EnrolledProtectionAssurance>,
    reader_adoption: Option<cec_core::pndr_swaps_s08_extension::VerifiedReaderAdoption>,
    receiver_evidence: Option<crate::receiver_endpoint::Evidence>,
    #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
    s22_initial_funding: Option<crate::pndr_owner_runtime::s22_funding::CheckedInitialFunding>,
    #[cfg(feature = "pndr-local-network-candidate")]
    gui_s18_receiver_discovery: Option<(WorkerPin, crate::receiver_endpoint::Evidence)>,
}

/// Constructed from real provider inventory and the selected sender archive.
pub(crate) struct ProtectedCommand {
    command: Id,
    archive: CheckedSenderArchive,
    source: protection::SocketProtectionSource,
    original_sender: Option<NamOriginalSenderBinding>,
}

/// Detached diagnostics only receive checked encrypted material and an exact
/// enrolled current writer to revalidate. They own no wallet or release job.
pub(crate) struct ProtectionDiagnostics {
    snapshot: ProtectionSnapshot,
    source: protection::SocketProtectionSource,
    writer: Arc<Authority>,
    publication: Id,
    current: [u8; 72],
    pub(crate) required_until: u64,
}

impl ProtectionDiagnostics {
    pub(crate) fn generation(&self) -> u64 {
        self.snapshot.generation
    }

    pub(crate) fn check_wallet(&self, wallet: &mut WalletV2) -> Result<()> {
        self.snapshot.check_current(wallet, self.snapshot.command)?;
        self.check_writer()
    }

    pub(crate) fn check_writer(&self) -> Result<()> {
        let current = self
            .writer
            .escape_context(self.snapshot.selection)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if current.0 != self.publication
            || current.1.to_be_bytes() != self.current[32..40]
            || current.2 != self.current[40..]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub(crate) fn refresh(
        &mut self,
        dispatch: &protection::CopyDispatch<'_>,
    ) -> protection::Result<protection::CheckedProtection> {
        self.source.refresh_passive(dispatch)
    }

    pub(crate) fn inspect_copy(
        &self,
        dispatch: &protection::CopyDispatch<'_>,
    ) -> protection::Result<protection::CheckedCopy> {
        self.source.inspect_copy(&self.current, dispatch)
    }

    pub(crate) fn restore(
        &self,
        target: &protection::CheckedCopy,
        ciphertext: &[u8],
        repair_id: Id,
        dispatch: &protection::CopyDispatch<'_>,
    ) -> protection::Result<()> {
        self.source.restore_copy(&self.current, target, ciphertext, repair_id, dispatch)
    }

    pub(crate) fn exact_ciphertext(
        &self,
        wallet: &mut WalletV2,
        target: &protection::CheckedCopy,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.check_wallet(wallet)?;
        let frames = wallet
            .store
            .pndr_frames(&self.snapshot.command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let mut matches = frames.into_iter().filter(|frame| {
            frame.note.len() == target.length
                && <Id>::from(Sha256::digest(&frame.note)) == target.digest
        });
        let mut frame = matches.next().ok_or(WalletError::RecoveryGuarded)?;
        if matches.next().is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(Zeroizing::new(std::mem::take(&mut frame.note)))
    }
}

/// Original policy provenance for one immutable NAM operation. Only this
/// module's verified restored-service path constructs it; raw selected catalog
/// references and current writer/ESCAPE authority remain unchanged.
#[derive(Clone)]
pub(crate) struct NamOriginalSenderBinding {
    original: protection::EnrolledContactReferences,
    selected: protection::EnrolledContactReferences,
    pair: cec_core::pndr_publication::Pair,
    command: Id,
    candidate: Id,
    local_state: Id,
}
impl NamOriginalSenderBinding {
    fn new(
        source: &crate::pndr_owner_restore::NamHistorySourceV1,
        original: &Original,
        selection: &crate::pndr_owner_replacement::SelectedArrangement,
        request: &SendRequestData,
        sender_key: &[u8],
        obligation: &Obligation,
    ) -> Result<Self> {
        // The caller obtained this exact source from nam_restored_source(),
        // which also checks actual owner paths, native permit and worker pins.
        // Recheck its complete context, never a profile flag alone.
        crate::pndr_owner_restore::NamHistorySourceV1::decode(
            &serde_json::to_vec(source).map_err(|_| WalletError::Artifact)?,
            &original.0,
        )?;
        let proof = cec_core::pndr_arrangement::AnchorProof::parse(&selection.proof)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let anchor = &selection.anchor;
        let (base_pair, base_recipient, base_sender) = guarded(protection::enrollment_context(
            &selection.original_enrollment,
        ))?;
        let (pair, recipient, selected_sender) =
            guarded(protection::enrollment_context(&selection.enrollment))?;
        let genesis_pair = cec_core::pndr_arrangement::Arrangement::genesis(&proof.enrollment)
            .and_then(|arrangement| arrangement.pair(&proof.enrollment))
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let locator: Id = Sha256::digest(sender_key).into();
        if anchor.arrangement_generation() == 0
            || pair.capacity != Capacity::S28LocalV1
            || base_pair.capacity != Capacity::S28LocalV1
            || pair.original != original.0
            || base_pair.original != original.0
            || anchor.original() != &original.0
            || &pair != anchor.pair()
            || genesis_pair != base_pair
            || proof
                .enrollment
                .identity()
                .map_err(|_| WalletError::RecoveryGuarded)?
                != anchor.enrollment_identity()
            || base_recipient != recipient
            || selection.original_sender_locator != Some(locator)
            || request.sender_recovery_locator != locator
            || locator == [0; 32]
            || request.sender_directory != base_sender.directory
            || request.sender_arrangement != base_sender.arrangement
            || request.sender_receiving_policy != base_sender.policy
            || request.command != obligation.command
            || obligation.command == [0; 32]
            || obligation.candidate == [0; 32]
            || obligation.local_state == [0; 32]
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(Self {
            original: base_sender,
            selected: selected_sender,
            pair,
            command: obligation.command,
            candidate: obligation.candidate,
            local_state: obligation.local_state,
        })
    }

    pub(crate) fn authorize<'a>(
        &'a self,
        pair: &cec_core::pndr_publication::Pair,
        obligation: &Obligation,
        raw_selected: &protection::EnrolledContactReferences,
    ) -> protection::Result<&'a protection::EnrolledContactReferences> {
        // Registered coverage already commits the obligation identity, whose
        // local_state includes the exact immutable request. No new wire or
        // weaker coverage identity is introduced by this local policy join.
        if pair != &self.pair
            || *raw_selected != self.selected
            || obligation.command != self.command
            || obligation.candidate != self.candidate
            || obligation.local_state != self.local_state
        {
            return Err(protection::Error::Changed);
        }
        Ok(&self.original)
    }
}

/// Actor-captured binding, never a serialized caller assertion or a writer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProtectionSnapshot {
    command: Id,
    candidate: Id,
    local_state: Id,
    selection: Id,
    generation: u64,
    wallet: Id,
    context: [Id; 4],
}
impl ProtectionSnapshot {
    pub(crate) fn capture(wallet: &mut WalletV2, command: Id) -> Result<Self> {
        #[cfg(test)]
        let started = Instant::now();
        let (candidate, local_state, selection, generation) =
            wallet.store.pndr_send_protection_snapshot(&command)?;
        let (identity, context) = Self::identity(wallet)?;
        #[cfg(test)]
        eprintln!(
            "PNDR_PROTECTION_SNAPSHOT elapsed_ms={}",
            started.elapsed().as_millis()
        );
        Ok(Self {
            command,
            candidate,
            local_state,
            selection,
            generation,
            wallet: identity,
            context,
        })
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    fn identity(wallet: &WalletV2) -> Result<(Id, [Id; 4])> {
        let head = wallet.store.joint_head()?;
        let context = head.expected_context();
        Ok((
            head.wallet_identity().map_err(|_| WalletError::History)?,
            [
                context.network,
                context.config,
                context.profile,
                context.genesis,
            ],
        ))
    }
    /// Reuse only the immutable DATA inside one observation. The live writer,
    /// selected generation, wallet and context are checked at every old edge.
    pub(crate) fn check_current(self, wallet: &mut WalletV2, command: Id) -> Result<()> {
        wallet.store.check_native_writable()?;
        wallet.store.check_joint_selection(self.selection)?;
        let (identity, context) = Self::identity(wallet)?;
        self.check(Self {
            command,
            generation: wallet.store.generation(),
            wallet: identity,
            context,
            ..self
        })
    }
    fn check(self, current: Self) -> Result<()> {
        if self != current {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    fn capture_partial_seal(wallet: &mut WalletV2, command: Id) -> Result<Self> {
        let outbox = wallet
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::Artifact)?;
        let mut frames = Vec::with_capacity(outbox.outputs.len());
        for output in 0..outbox.outputs.len() {
            frames.push(
                wallet
                    .store
                    .pndr_frame(&command, output, Purpose::Delivery)?,
            );
        }
        // In-process race binding only, never a complete ESCAPE local state.
        // The authenticated selected head binds all remaining financial rows.
        let mut hash = Sha256::new();
        hash.update(b"CEC-PNDR-PARTIAL-SEAL-FRAMES-v1\0");
        hash.update(serde_json::to_vec(&frames).map_err(|_| WalletError::Artifact)?);
        let (identity, context) = Self::identity(wallet)?;
        Ok(Self {
            command,
            candidate: Sha256::digest(&outbox.bytes).into(),
            local_state: hash.finalize().into(),
            selection: wallet
                .store
                .joint_head()?
                .selection_hash()
                .map_err(|_| WalletError::History)?,
            generation: wallet.store.generation(),
            wallet: identity,
            context,
        })
    }
}

/// Detached remote work owns ciphertext and checked archive DATA, no wallet.
pub(crate) struct ProtectionUpload {
    endpoint: PathBuf,
    capacity: Capacity,
    route: Id,
    command: Id,
    upload: Zeroizing<Vec<u8>>,
    receiver_evidence: Option<crate::receiver_endpoint::Evidence>,
}

pub(crate) enum ProtectionJob {
    Upload {
        snapshot: ProtectionSnapshot,
        uploads: Vec<ProtectionUpload>,
        protected: ProtectedCommand,
    },
    Refresh {
        snapshot: ProtectionSnapshot,
        protected: ProtectedCommand,
    },
    #[cfg(test)]
    BlockedRemote {
        entered: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    },
}
pub(crate) struct ProtectionResult {
    snapshot: ProtectionSnapshot,
    protected: ProtectedCommand,
    checked: protection::CheckedProtection,
}
impl ProtectionResult {
    pub(crate) fn command(&self) -> Id {
        self.snapshot.command
    }
    pub(crate) fn into_refresh(self) -> ProtectionJob {
        ProtectionJob::Refresh {
            snapshot: self.snapshot,
            protected: self.protected,
        }
    }
}
pub(crate) enum ProtectionNext {
    Reprotect(ProtectionJob),
    ReleaseRefresh(ProtectionJob),
}

// An existing initial marker is historical provenance, never current protection.
// This additional stage authenticates its completed private publication; the
// caller must still challenge providers and pass the ordinary release gate.
fn protected_binding_matches(
    binding: &cec_core::pndr_publication::NativeBinding,
    head: Id,
) -> bool {
    let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    command.extend(binding.parent);
    command.extend(binding.private_manifest);
    command.extend(binding.public_record);
    command.push(1);
    binding.command_kind == 1
        && binding.parent != [0; 32]
        && binding.head == head
        && binding.command == <[u8; 32]>::from(Sha256::digest(command))
}

fn bootstrap_binding_matches(
    binding: &cec_core::pndr_publication::NativeBinding,
    head: Id,
) -> bool {
    binding.command_kind == 3 && binding.parent == [0; 32] && binding.head == head
}

fn is_shared_destination(path: &Path) -> bool {
    cec_core::pndr_wallet_s08_binding::is_destination(path)
        || cec_core::pndr_wallet_w06_s09_binding::is_shared_destination(path)
}

fn is_recovered_master(restored: &Path) -> bool {
    if cec_core::pndr_wallet_w06_s09_binding::for_destination(restored).is_some() {
        return true;
    }
    (restored.as_os_str()
        == Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT).as_os_str())
        || cec_core::pndr_swaps_s18_binding::for_restored(restored).is_some()
        || restored == Path::new(cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT)
        || restored == Path::new(cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT)
        || restored == Path::new(cec_core::pndr_wallet_s10_binding::RESTORED_OWNER_ROOT)
        || restored == Path::new(cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT)
        || restored == Path::new(cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT)
        || cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(restored)
        || restored == Path::new(cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT)
        || cec_core::pndr_wallet_w06_s06_r2_binding::for_destination(restored).is_some()
}

fn restored_service_inputs(restored: &Path) -> PathBuf {
    if is_recovered_master(restored)
        || restored == Path::new(cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT)
        || cec_core::pndr_dpos_s02_binding::run_for_restored(restored).is_some()
        || is_shared_destination(restored)
    {
        restored.join("owner")
    } else {
        restored.join("original-inputs")
    }
}

/// During original-factor restoration the service owner is the nested inputs
/// directory; ordinary runtime uses the restored root. Both must read only the
/// same exact signed public FENCE after the existing layout check.
fn protected_restore_fence_path(
    original: &Path,
    endpoint: &Path,
    writer: &Path,
    owner: &Path,
) -> Option<PathBuf> {
    let restored = recovery_same_pair_restore_layout(original, endpoint, writer, owner)?;
    (is_recovered_master(&restored)
        || cec_core::pndr_dpos_s02_binding::run_for_restored(&restored).is_some()
        || is_shared_destination(&restored))
    .then(|| restored.join("same-pair-fence"))
}

#[cfg(test)]
#[test]
fn recovered_public_fence_uses_validated_root_for_nested_inputs_and_runtime() {
    use cec_core::pndr_wallet_s09_binding as s09;
    let root = Path::new(s09::RESTORED_OWNER_ROOT);
    let inputs = root.join("owner");
    let original = inputs.join("original");
    let endpoint = Path::new(s09::RUN_ROOT).join("p");
    let writer = root.join("writer-context");
    for owner in [root, inputs.as_path()] {
        assert_eq!(
            protected_restore_fence_path(&original, &endpoint, &writer, owner),
            Some(root.join("same-pair-fence"))
        );
    }
    assert!(
        protected_restore_fence_path(&original, &endpoint, &writer, &root.join("unselected"))
            .is_none()
    );
    assert!(
        protected_restore_fence_path(&original, &endpoint.with_file_name("q"), &writer, root)
            .is_none()
    );
    assert!(
        protected_restore_fence_path(&original, &endpoint, &root.join("other-writer"), root)
            .is_none()
    );
}

fn original_discovery_endpoint(restored: &Path) -> Result<Option<PathBuf>> {
    if let Some(root) = cec_core::pndr_wallet_w06_s09_binding::shared_run_root(restored) {
        return Ok(Some(root.join("p")));
    }
    if is_shared_destination(restored) {
        return Ok(Some(
            Path::new(cec_core::pndr_wallet_s08_binding::RUN_ROOT).join("p"),
        ));
    }
    let profile = crate::pndr_owner_restore::RecoveryProfile::from_destination(restored)?;
    Ok((profile.is_wallet_w03_s07()
        || profile.is_dpos_s02()
        || is_recovered_master(restored)
        || profile == crate::pndr_owner_restore::RecoveryProfile::WalletW04W05S01b)
        .then(|| profile.run_root().join(profile.coordinator_role())))
}

/// Route only identical imported scope bytes through the original worker's
/// existing current-local descriptor names. This supplies no new authority.
fn w03_discovery_descriptor(
    restored: &Path,
    endpoint: &Path,
    imported: (&Path, &[u8]),
    descriptor: (&Path, &[u8]),
) -> Result<PathBuf> {
    if original_discovery_endpoint(restored)?.as_deref() != Some(endpoint)
        || imported.1.is_empty()
        || imported.1 != descriptor.1
        || ![
            ("receive-discovery", "own-receive-original"),
            ("change-discovery", "sender-original"),
        ]
        .into_iter()
        .any(|(original, public)| {
            imported.0 == restored_service_inputs(restored).join(original)
                && descriptor.0 == endpoint.join(public)
        })
    {
        return Err(WalletError::Network);
    }
    Ok(descriptor.0.to_path_buf())
}

#[cfg(test)]
#[test]
fn s08_discovery_descriptor_keeps_exact_peer_and_original_scopes() {
    use cec_core::pndr_wallet_s08_binding as s08;
    let endpoint = Path::new(s08::RUN_ROOT).join("p");
    for restored in [
        PathBuf::from(s08::IMPORT_ROOT),
        PathBuf::from(s08::RETURN_ROOT),
        s08::operation_destination(s08::IMPORT_ROOT, [7; 32], 3).unwrap(),
    ] {
        assert_eq!(
            original_discovery_endpoint(&restored).unwrap().as_deref(),
            Some(endpoint.as_path()),
        );
        for (name, public) in [
            ("receive-discovery", "own-receive-original"),
            ("change-discovery", "sender-original"),
        ] {
            let imported = restored.join("owner").join(name);
            let descriptor = endpoint.join(public);
            let bytes = b"authenticated original scope";
            assert_eq!(
                w03_discovery_descriptor(
                    &restored,
                    &endpoint,
                    (&imported, bytes),
                    (&descriptor, bytes),
                )
                .unwrap(),
                descriptor,
            );
            assert!(
                w03_discovery_descriptor(
                    &restored,
                    &endpoint,
                    (&imported, bytes),
                    (&descriptor, b"changed scope"),
                )
                .is_err()
            );
            assert!(
                w03_discovery_descriptor(
                    &restored,
                    &Path::new(s08::RUN_ROOT).join("q"),
                    (&imported, bytes),
                    (&descriptor, bytes),
                )
                .is_err()
            );
            assert!(
                w03_discovery_descriptor(
                    &restored,
                    &endpoint,
                    (&restored.join("original-inputs").join(name), bytes),
                    (&descriptor, bytes),
                )
                .is_err()
            );
        }
    }
}

#[cfg(test)]
#[test]
fn w03_discovery_descriptor_keeps_imported_scope_and_exact_owner() {
    let run = Path::new(cec_core::pndr_s28_grant::WALLET_W03_S07_ROOTS[1]);
    let restored = run.join("restored/p");
    let endpoint = run.join("p");
    for (name, public) in [
        ("receive-discovery", "own-receive-original"),
        ("change-discovery", "sender-original"),
    ] {
        let imported = restored.join("original-inputs").join(name);
        let descriptor = endpoint.join(public);
        let original = (imported.as_path(), b"original signed scopes".as_slice());
        assert_eq!(
            w03_discovery_descriptor(&restored, &endpoint, original, (&descriptor, original.1))
                .unwrap(),
            descriptor
        );
        assert!(
            w03_discovery_descriptor(
                &restored,
                &endpoint,
                original,
                (&descriptor, b"changed scopes")
            )
            .is_err()
        );
        assert!(
            w03_discovery_descriptor(
                &restored,
                &run.join("q"),
                original,
                (&run.join("q").join(public), original.1)
            )
            .is_err()
        );
        assert!(
            w03_discovery_descriptor(
                &restored,
                &endpoint,
                (
                    &run.join("restored/q/original-inputs").join(name),
                    original.1
                ),
                (&descriptor, original.1)
            )
            .is_err()
        );
        assert!(
            w03_discovery_descriptor(
                &restored,
                &endpoint,
                original,
                (&endpoint.join("unselected-original"), original.1)
            )
            .is_err()
        );
        let foreign = Path::new(cec_core::pndr_s28_grant::S06_ROOTS[0]);
        assert!(
            w03_discovery_descriptor(
                &foreign.join("restored/bob"),
                &foreign.join("q"),
                original,
                (&descriptor, original.1)
            )
            .is_err()
        );
    }
}

fn check_workflow_horizon(
    now: u64,
    required_until: u64,
    recipient_until: u64,
    sender_until: u64,
) -> Result<()> {
    // Equal half-open endpoints cover the same interval. Actual creation and
    // release must still happen strictly before the signed policy expiry.
    if now == 0
        || now >= required_until
        || required_until > recipient_until
        || required_until > sender_until
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

#[cfg(test)]
mod workflow_horizon_tests {
    use super::*;

    #[test]
    fn equal_coverage_endpoints_are_valid_but_short_policy_or_expiry_refuses() {
        assert!(check_workflow_horizon(100, 200, 200, 200).is_ok());
        assert!(check_workflow_horizon(100, 200, 201, 300).is_ok());
        for (now, required, recipient, sender) in [
            (100, 201, 200, 300),
            (100, 201, 300, 200),
            (200, 200, 200, 200),
            (201, 200, 300, 300),
            (0, 200, 200, 200),
        ] {
            assert!(matches!(
                check_workflow_horizon(now, required, recipient, sender),
                Err(WalletError::RecoveryGuarded)
            ));
        }
    }
}

pub(crate) fn history_binding_matches(
    binding: &cec_core::pndr_publication::NativeBinding,
    head: Id,
    private_manifest: Id,
    public_record: Id,
) -> bool {
    let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    command.extend(binding.parent);
    command.extend(binding.private_manifest);
    command.extend(binding.public_record);
    command.push(2);
    binding.command_kind == 2
        && binding.parent != [0; 32]
        && binding.head == head
        && binding.private_manifest == private_manifest
        && binding.public_record == public_record
        && binding.command == <Id>::from(Sha256::digest(command))
}

fn retained_stage_binding_matches(
    binding: &cec_core::pndr_publication::NativeBinding,
    head: Id,
    private_manifest: Id,
    public_record: Id,
    initial_observed: bool,
) -> bool {
    history_binding_matches(binding, head, private_manifest, public_record)
        || if initial_observed {
            protected_binding_matches(binding, head)
        } else {
            bootstrap_binding_matches(binding, head)
                // Sealing selects private state before first protection. A
                // successor FENCE can inherit that exact signed selection.
                || (protected_binding_matches(binding, head)
                    && binding.private_manifest == private_manifest
                    && binding.public_record == public_record)
        }
}

fn partial_seal_binding_matches(
    binding: &cec_core::pndr_publication::NativeBinding,
    head: Id,
    private_manifest: Id,
    public_record: Id,
) -> bool {
    binding.private_manifest == private_manifest
        && binding.public_record == public_record
        && retained_stage_binding_matches(binding, head, private_manifest, public_record, false)
}

/// Resolve one observation's historical heads along a single checked prefix.
/// These generations are DATA only; each target still needs its full projection
/// audit, and the caller retains fresh current checks around the observation.
fn retained_escape_ancestor_generations(
    selected: Id,
    mut generation: u64,
    targets: &[Id],
    mut read_parent: impl FnMut(Id) -> Result<(u64, Id)>,
) -> Result<Vec<u64>> {
    let mut ancestor = selected;
    let mut known = BTreeMap::from([(selected, generation)]);
    let mut generations = Vec::with_capacity(targets.len());
    for target in targets {
        while !known.contains_key(target) {
            // The selected head occupies one entry before any parent is read.
            if known.len() > S28Local::MAX_PRIVATE_GENERATIONS || generation <= 1 {
                return Err(WalletError::RecoveryGuarded);
            }
            let (actual_generation, parent) = read_parent(ancestor)?;
            if actual_generation != generation || known.contains_key(&parent) {
                return Err(WalletError::RecoveryGuarded);
            }
            ancestor = parent;
            generation -= 1;
            known.insert(ancestor, generation);
        }
        generations.push(known[target]);
    }
    Ok(generations)
}

/// A current successor FENCE keeps the inherited owned head, but normalizes
/// its parent to that head. Only its authenticated anchor retains the original
/// private/history command binding. This projection grants no release permit.
pub(crate) fn retained_publication_binding(
    statement: &cec_core::pndr_publication::Statement,
    generation: u64,
    session: Id,
    anchor: Option<&cec_core::pndr_arrangement::NativeAnchor>,
) -> Result<cec_core::pndr_publication::NativeBinding> {
    use cec_core::pndr_publication::{FENCE, PUBLISH};
    if statement.kind == PUBLISH
        && statement.generation == generation
        && statement.session == session
    {
        return Ok(statement.native.clone());
    }
    let anchor = anchor.ok_or(WalletError::RecoveryGuarded)?;
    let mut inherited = anchor.native_binding().clone();
    inherited.parent = inherited.head;
    if statement.kind != FENCE
        || statement.pair
            != anchor
                .pair()
                .identity()
                .map_err(|_| WalletError::Artifact)?
        || statement.native != inherited
        || statement.generation != anchor.writer_generation()
        || statement.session != anchor.session()
        || statement.generation.checked_add(1) != Some(generation)
        || statement.next_session != session
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(anchor.native_binding().clone())
}

fn partial_seal_exposure_allowed(initial_observed: bool, exposure: &ExposureObservation) -> bool {
    !initial_observed && matches!(exposure, ExposureObservation::Unknown)
}

fn current_output_frame(frame: &[u8], role: u8) -> Result<()> {
    match role {
        1 | 2
            if nd1::parse_frame(frame, Purpose::Delivery)
                .map_err(|_| WalletError::Artifact)?
                .policy
                == nd1::EnvelopePolicy::Current =>
        {
            Ok(())
        }
        3 if cec_crypto::pndr_escrow::valid_envelope(frame) => Ok(()),
        _ => Err(WalletError::RecoveryGuarded),
    }
}
fn check_partial_seal_frames(frames: &[(Purpose, Option<Vec<u8>>)], roles: &[u8]) -> Result<usize> {
    if frames.is_empty() || frames.len() > cec_nam::note::OUTPUTS || frames.len() != roles.len() {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut missing = 0;
    for ((purpose, frame), role) in frames.iter().zip(roles) {
        if *purpose != Purpose::Delivery || !matches!(role, 1 | 2 | 3) {
            return Err(WalletError::Artifact);
        }
        match frame {
            Some(frame) => {
                current_output_frame(frame, *role)?;
            }
            None => missing += 1,
        }
    }
    if missing == 0 {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(missing)
}
impl ProtectionJob {
    pub(crate) fn run(self) -> Result<ProtectionResult> {
        #[cfg(test)]
        let started = Instant::now();
        #[cfg(test)]
        let kind = match &self {
            Self::Upload { .. } => "UPLOAD",
            Self::Refresh { .. } => "REFRESH",
            Self::BlockedRemote { .. } => "BLOCKED_TEST",
        };
        #[cfg(test)]
        eprintln!("PNDR_PROTECTION_JOB kind={kind} event=START");
        let (snapshot, mut protected) = match self {
            Self::Upload {
                snapshot,
                uploads,
                mut protected,
            } => {
                #[cfg(test)]
                test_withhold_later_recipient(&uploads, &mut protected, &snapshot)?;
                for (_ordinal, upload) in uploads.iter().enumerate() {
                    let response = guarded(protection::coordinator_route_request_with_receiver_evidence(
                        &upload.endpoint,
                        upload.route,
                        upload.command,
                        34,
                        &upload.upload,
                        upload.capacity,
                    upload.receiver_evidence.as_ref(),).inspect_err(|_error| { #[cfg(test)] eprintln!("PNDR_PROTECTION_FAILURE stage=UPLOAD ordinal={_ordinal} subop=34 class={_error:?}"); }))?;
                    if response != b"PNDRS23UPLOAD\x01" {
                        #[cfg(test)]
                        eprintln!(
                            "PNDR_PROTECTION_FAILURE stage=UPLOAD_ACK ordinal={_ordinal} subop=34"
                        );
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
                (snapshot, protected)
            }
            Self::Refresh {
                snapshot,
                protected,
            } => (snapshot, protected),
            #[cfg(test)]
            Self::BlockedRemote { entered, release } => {
                entered.send(()).map_err(|_| WalletError::Io)?;
                release
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| WalletError::Io)?;
                return Err(WalletError::RecoveryGuarded);
            }
        };
        // Upload ACK alone is never evidence. Every job, including the final
        // release refresh, independently challenges the original providers.
        let mut checked = guarded(protected.source.refresh().inspect_err(|_error| {
            #[cfg(test)]
            eprintln!("PNDR_PROTECTION_FAILURE stage=SOURCE_REFRESH class={_error:?}");
        }))?;
        if let Some(binding) = &protected.original_sender {
            guarded(checked.attach_original_nam_sender(binding.clone()))?;
        }
        #[cfg(test)]
        eprintln!(
            "PNDR_PROTECTION_JOB kind={kind} event=END status=PASS elapsed_ms={}",
            started.elapsed().as_millis()
        );
        Ok(ProtectionResult {
            snapshot,
            protected,
            checked,
        })
    }
}

/// Current native fixture boundary fault: omit one real later change object
/// from a valid upload, keep its exact expected obligation, then repair using
/// the unchanged original upload below. Production has no fault-control path.
#[cfg(test)]
fn test_withhold_later_recipient(
    uploads: &[ProtectionUpload],
    protected: &mut ProtectedCommand,
    snapshot: &ProtectionSnapshot,
) -> Result<()> {
    let supply = std::env::var_os("CEC_NAM_SUPPLY_WITHHOLD_LATER_OUTPUT").map(PathBuf::from);
    let sender_only = supply.is_some();
    let Some(path) = supply.or_else(|| {
        std::env::var_os("CEC_NAM_PAYMENTS_WITHHOLD_LATER_RECIPIENT").map(PathBuf::from)
    }) else {
        return Ok(());
    };
    match fs::symlink_metadata(&path) {
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(WalletError::Io),
    }
    let obligation = protected.source.test_obligation();
    let later = obligation
        .nodes
        .iter()
        .filter(|node| {
            node.role == Role::Note
                && if sender_only {
                    node.scope == Scope::Sender
                } else {
                    matches!(node.scope, Scope::Recipient(_))
                }
        })
        .collect::<Vec<_>>();
    if later.len() != if sender_only { 2 } else { 4 }
        || obligation.command != snapshot.command
        || obligation.candidate != snapshot.candidate
    {
        return Err(WalletError::Artifact);
    }
    let omitted = later.last().ok_or(WalletError::Artifact)?.digest;
    let route = match later.last().ok_or(WalletError::Artifact)?.scope {
        Scope::Recipient(route) => route,
        Scope::Sender if sender_only => [0; 32],
        _ => return Err(WalletError::Artifact),
    };
    let recipient_note_count = later.len();
    let mut sparse_digest = None;
    let mut original_digest = None;
    for upload in uploads {
        {}
        let mut sparse = Vec::new();
        let body = if upload.route == route {
            let mut decoder = pndr_recovery::Decoder::new(&upload.upload);
            if decoder.take(10)? != b"PNDRS28UP\x01"
                || decoder.array::<32>()? != upload.capacity.identity()
            {
                return Err(WalletError::Artifact);
            }
            let count = u32::from_be_bytes(decoder.array()?) as usize;
            sparse.extend(b"PNDRS28UP\x01");
            sparse.extend(upload.capacity.identity());
            sparse.extend(
                u32::try_from(count.checked_sub(1).ok_or(WalletError::Artifact)?)
                    .map_err(|_| WalletError::Limit)?
                    .to_be_bytes(),
            );
            let mut found = 0;
            for _ in 0..count {
                let scope = decoder.take(1)?[0];
                let slot = decoder.array::<4>()?;
                let bytes = decoder.blob(upload.capacity.max_object())?;
                if scope == u8::from(sender_only) && <Id>::from(Sha256::digest(bytes)) == omitted {
                    found += 1;
                    continue;
                }
                sparse.push(scope);
                sparse.extend(slot);
                blob(&mut sparse, bytes)?;
            }
            decoder.end()?;
            if found != 1 {
                return Err(WalletError::Artifact);
            }
            sparse_digest = Some(hex::encode(Sha256::digest(&sparse)));
            original_digest = Some(hex::encode(Sha256::digest(&upload.upload)));
            &sparse
        } else {
            &upload.upload
        };
        let ack = guarded(
            protection::coordinator_route_request_with_receiver_evidence(
                &upload.endpoint,
                upload.route,
                upload.command,
                34,
                body,
                upload.capacity,
                upload.receiver_evidence.as_ref(),
            ),
        )?;
        if ack != b"PNDRS23UPLOAD\x01" {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    let refusal = match protected.source.refresh() {
        Ok(_) => return Err(WalletError::Artifact),
        Err(
            error @ (protection::Error::Incomplete
            | protection::Error::Readback
            | protection::Error::Catalog),
        ) => error,
        Err(_) => return Err(WalletError::Artifact),
    };
    let receipt = serde_json::json!({"schema":if sender_only {"cec-nam-later-supply-output-protection-refusal-v1"} else {"cec-nam-later-recipient-protection-refusal-v1"},"command":hex::encode(snapshot.command),"candidate":hex::encode(snapshot.candidate),"upload_sha256":original_digest.ok_or(WalletError::Artifact)?,"withheld_upload_sha256":sparse_digest.ok_or(WalletError::Artifact)?,"withheld_digest":hex::encode(omitted),"note_count":recipient_note_count,"sender_only":sender_only,"refusal":format!("{refusal:?}"),"escape_attempted":false,"original_upload_retained":true});
    write_new(
        &path,
        &serde_json::to_vec_pretty(&receipt).map_err(|_| WalletError::Artifact)?,
    )
}

#[cfg(test)]
mod protection_snapshot_tests {
    use super::*;

    #[test]
    fn retained_escape_ancestors_share_only_one_checked_prefix() {
        let head = |generation: u64| -> Id {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&generation.to_be_bytes());
            id
        };
        let mut reads = Vec::new();
        let targets = [head(2), head(4), head(2), head(5)];
        let actual = retained_escape_ancestor_generations(head(5), 5, &targets, |id| {
            let generation = u64::from_be_bytes(id[..8].try_into().unwrap());
            reads.push(generation);
            Ok((generation, head(generation - 1)))
        })
        .unwrap();
        assert_eq!(actual, vec![2, 4, 2, 5]);
        assert_eq!(reads, vec![5, 4, 3]);

        // Wrong generation, a cycle and a nonancestor cannot supply a target.
        for parents in [
            [(4, head(4)), (4, head(3))],
            [(5, head(4)), (4, head(5))],
            [(5, head(4)), (4, head(4))],
        ] {
            let mut parents = parents.into_iter();
            assert!(matches!(
                retained_escape_ancestor_generations(head(5), 5, &[head(3)], |_| {
                    Ok(parents.next().unwrap())
                }),
                Err(WalletError::RecoveryGuarded)
            ));
        }
        assert!(matches!(
            retained_escape_ancestor_generations(head(2), 2, &[head(9)], |_| Ok((2, head(1)))),
            Err(WalletError::RecoveryGuarded)
        ));
        assert!(matches!(
            retained_escape_ancestor_generations(head(2), 2, &[head(1)], |_| {
                Err(WalletError::History)
            }),
            Err(WalletError::History)
        ));

        let limit = S28Local::MAX_PRIVATE_GENERATIONS as u64;
        let mut reads = 0;
        assert!(matches!(
            retained_escape_ancestor_generations(head(limit + 2), limit + 2, &[head(0)], |id| {
                let generation = u64::from_be_bytes(id[..8].try_into().unwrap());
                reads += 1;
                Ok((generation, head(generation - 1)))
            }),
            Err(WalletError::RecoveryGuarded)
        ));
        assert_eq!(reads, limit);
    }

    #[test]
    fn stale_protection_snapshot_refuses_before_any_selection() {
        // C: immutable actor-binding regression, not provider/finality evidence.
        let expected = ProtectionSnapshot {
            command: [1; 32],
            candidate: [2; 32],
            local_state: [3; 32],
            selection: [4; 32],
            generation: 5,
            wallet: [7; 32],
            context: [[8; 32]; 4],
        };
        assert!(expected.check(expected).is_ok());
        let mut changed = [expected; 7];
        changed[0].command = [6; 32];
        changed[1].candidate = [6; 32];
        changed[2].local_state = [6; 32];
        changed[3].selection = [6; 32];
        changed[4].generation += 1;
        changed[5].wallet = [6; 32];
        changed[6].context[0] = [6; 32];
        for current in changed {
            let before = current;
            assert!(matches!(
                expected.check(current),
                Err(WalletError::RecoveryGuarded)
            ));
            // This guard only compares captured DATA. It neither changes the
            // observation nor owns an API capable of selecting a native head.
            assert!(current == before);
        }
    }

    #[test]
    fn protected_reentry_requires_exact_private_publication_binding() {
        let mut binding = cec_core::pndr_publication::NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [0; 32],
            command_kind: 1,
            archive_digest: [5; 32],
            archive_length: 1,
        };
        let mut raw = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        raw.extend(binding.parent);
        raw.extend(binding.private_manifest);
        raw.extend(binding.public_record);
        raw.push(1);
        binding.command = Sha256::digest(raw).into();
        assert!(protected_binding_matches(&binding, binding.head));
        assert!(!protected_binding_matches(&binding, [6; 32]));
        let mut changed = binding.clone();
        changed.parent = [0; 32];
        assert!(!protected_binding_matches(&changed, changed.head));
        let mut changed = binding.clone();
        changed.command_kind = 3;
        assert!(!protected_binding_matches(&changed, changed.head));
        binding.command = [7; 32];
        assert!(!protected_binding_matches(&binding, binding.head));
    }

    #[test]
    fn before_initial_protection_requires_exact_private_selection_content() {
        let mut binding = cec_core::pndr_publication::NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [0; 32],
            command_kind: 1,
            archive_digest: [5; 32],
            archive_length: 1,
        };
        let canonical = |b: &cec_core::pndr_publication::NativeBinding| -> Id {
            let mut raw = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
            raw.extend(b.parent);
            raw.extend(b.private_manifest);
            raw.extend(b.public_record);
            raw.push(1);
            Sha256::digest(raw).into()
        };
        binding.command = canonical(&binding);
        assert!(retained_stage_binding_matches(
            &binding, [2; 32], [3; 32], [4; 32], false,
        ));
        for field in 0..6 {
            let mut changed = binding.clone();
            match field {
                0 => changed.parent = [0; 32],
                1 => changed.head = [6; 32],
                2 => changed.private_manifest = [6; 32],
                3 => changed.public_record = [6; 32],
                4 => changed.command_kind = 3,
                _ => changed.command = [6; 32],
            }
            if field == 2 || field == 3 {
                changed.command = canonical(&changed);
            }
            assert!(!retained_stage_binding_matches(
                &changed, [2; 32], [3; 32], [4; 32], false,
            ));
        }
    }

    #[test]
    fn signed_resume_stage_requires_exact_original_bootstrap_binding() {
        // C: this predicate is used only AFTER the genuine certificate and
        // current-provider checks. These fields do not construct authority.
        let binding = cec_core::pndr_publication::NativeBinding {
            parent: [0; 32],
            head: [1; 32],
            private_manifest: [2; 32],
            public_record: [3; 32],
            command: [4; 32],
            command_kind: 3,
            archive_digest: [5; 32],
            archive_length: 1,
        };
        assert!(bootstrap_binding_matches(&binding, binding.head));
        assert!(!bootstrap_binding_matches(&binding, [6; 32]));
        for kind in [1, 2] {
            let mut changed = binding.clone();
            changed.command_kind = kind;
            assert!(!bootstrap_binding_matches(&changed, binding.head));
        }
        let mut changed = binding;
        changed.parent = [6; 32];
        assert!(!bootstrap_binding_matches(&changed, changed.head));
    }
    #[test]
    fn history_reentry_requires_canonical_selected_metadata() {
        let mut binding = cec_core::pndr_publication::NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [0; 32],
            command_kind: 2,
            archive_digest: [5; 32],
            archive_length: 1,
        };
        let canonical = |binding: &cec_core::pndr_publication::NativeBinding| -> Id {
            let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
            command.extend(binding.parent);
            command.extend(binding.private_manifest);
            command.extend(binding.public_record);
            command.push(2);
            Sha256::digest(command).into()
        };
        binding.command = canonical(&binding);
        for initial in [false, true] {
            assert!(retained_stage_binding_matches(
                &binding, [2; 32], [3; 32], [4; 32], initial
            ));
        }
        for field in 0..6 {
            let mut changed = binding.clone();
            match field {
                0 => changed.command_kind = 1,
                1 => changed.parent = [0; 32],
                2 => changed.head = [6; 32],
                3 => changed.private_manifest = [6; 32],
                4 => changed.public_record = [6; 32],
                _ => changed.command = [6; 32],
            }
            // A matching command for forged metadata still cannot substitute
            // for the actual selected private manifest or public record.
            if field == 3 || field == 4 {
                changed.command = canonical(&changed);
            }
            assert!(!history_binding_matches(
                &changed, [2; 32], [3; 32], [4; 32]
            ));
        }
        assert!(!history_binding_matches(
            &binding, [6; 32], [3; 32], [4; 32]
        ));
        assert!(!history_binding_matches(
            &binding, [2; 32], [6; 32], [4; 32]
        ));
        assert!(!history_binding_matches(
            &binding, [2; 32], [3; 32], [6; 32]
        ));
    }

    #[test]
    #[ignore = "retained genuine public certificate and pinned real envelope worker; no providers or native effects"]
    fn genuine_partial_seal_stage_preserves_frames_and_refuses_changed_binding_or_exposure() {
        let path = |name| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .expect("PARTIAL_SEAL_INPUT")
        };
        let enrollment = read(&path("CEC_PNDR_S30_PARTIAL_SEAL_ENROLLMENT"), 262144).unwrap();
        let (pair, _, _) = protection::enrollment_context(&enrollment).unwrap();
        let raw = read(
            &path("CEC_PNDR_S30_PARTIAL_SEAL_CERTIFICATE"),
            pair.capacity.max_body(),
        )
        .unwrap();
        let publication = cec_abci::pndr_transport::publication(&raw, pair.capacity).unwrap();
        let statement = cec_core::pndr_publication::Statement::parse_for_capacity(
            &publication.statement,
            pair.capacity,
        )
        .unwrap();
        let committed = cec_core::pndr_publication::Committed::verify(
            &pair,
            statement,
            publication.records.each_ref().map(|r| r.as_slice()),
        )
        .unwrap();
        let binding = &committed.statement().native;
        assert_eq!(binding.command_kind, 1);
        // The same authenticated private selection also covers fully sealed
        // signed state whose first protection has not yet completed.
        assert!(retained_stage_binding_matches(
            binding,
            binding.head,
            binding.private_manifest,
            binding.public_record,
            false,
        ));
        assert!(partial_seal_binding_matches(
            binding,
            binding.head,
            binding.private_manifest,
            binding.public_record
        ));
        for (head, private, public) in [
            ([0; 32], binding.private_manifest, binding.public_record),
            (binding.head, [0; 32], binding.public_record),
            (binding.head, binding.private_manifest, [0; 32]),
        ] {
            assert!(!partial_seal_binding_matches(
                binding, head, private, public
            ));
            assert!(!retained_stage_binding_matches(
                binding, head, private, public, false,
            ));
        }
        let mut changed = binding.clone();
        changed.command[0] ^= 1;
        assert!(!partial_seal_binding_matches(
            &changed,
            binding.head,
            binding.private_manifest,
            binding.public_record
        ));
        let mut records = publication.records.clone();
        *records[0].last_mut().unwrap() ^= 1;
        assert!(
            cec_core::pndr_publication::Committed::verify(
                &pair,
                committed.statement().clone(),
                records.each_ref().map(|r| r.as_slice()),
            )
            .is_err()
        );
        assert!(partial_seal_exposure_allowed(
            false,
            &ExposureObservation::Unknown
        ));
        assert!(!partial_seal_exposure_allowed(
            true,
            &ExposureObservation::Unknown
        ));
        assert!(!partial_seal_exposure_allowed(
            false,
            &ExposureObservation::AuthenticatedPossible { decisions: 1 }
        ));

        // Structural partial-envelope continuation is independent of retained
        // certificate inputs; current genuine HPKE is covered at its worker boundary.
        let mut frame = nd1::frame_header(&[7; 1120], Purpose::Delivery).unwrap();
        frame.resize(nd1::NOTE_FRAME_LEN, 7);
        let mut frames = vec![
            (Purpose::Delivery, None),
            (Purpose::Delivery, Some(frame)),
            (Purpose::Delivery, None),
        ];
        let before = frames.clone();
        assert_eq!(check_partial_seal_frames(&frames, &[1, 1, 1]).unwrap(), 2);
        assert!(frames == before);
        frames[1].1.as_mut().unwrap()[0] ^= 1;
        assert!(check_partial_seal_frames(&frames, &[1, 1, 1]).is_err());
        assert!(check_partial_seal_frames(&[], &[]).is_err());
    }
}

/// Select owning finalization records before effects. Restricted review uses an
/// exact native lookup and never visits a sibling's financial finalizer.
pub(crate) fn history_reconciliation_operations(
    store: &mut crate::wallet_store::WalletStore,
    original: Option<Id>,
    after: Option<[u8; 16]>,
) -> Result<Vec<crate::wallet_store::pndr_workflow_store::WorkflowOperation>> {
    if let Some(original) = original {
        if after.is_some() {
            return Ok(Vec::new());
        }
        return Ok(vec![
            store
                .pndr_workflow_native_operation(original)?
                .ok_or(WalletError::RecoveryGuarded)?,
        ]);
    }
    store.pndr_workflow_operations(after, 32)
}

/// Authenticated discovery DATA, still requiring native financial validation.
/// No public constructor or financial-status field is exposed.
pub(crate) struct DiscoveredDeliveries {
    frames: Vec<(Id, Vec<u8>)>,
    recovered_key: Option<pndr_recovery::RecoveredDeliveryKey>,
}
impl DiscoveredDeliveries {
    /// Intake for one reviewed original cannot import sibling candidates.
    pub(crate) fn retain_original(mut self, transaction: Id) -> Self {
        self.frames.retain(|(id, _)| *id == transaction);
        self
    }
    pub(crate) fn len(&self) -> usize {
        self.frames.len()
    }
}

pub(crate) struct ImportedDelivery {
    pub(crate) sequence: u64,
    pub(crate) transaction: Id,
    pub(crate) disposition: ImportDisposition,
    pub(crate) nullifier: Option<Id>,
    pub(crate) spendable: bool,
    pub(crate) new_note: bool,
}

/// Conservative construction bounds, not a spending or provider-credit grant.
/// The original enrollment wire authenticates namespace/profile associations;
/// it does not carry the PUT grants, prepaid balance or outstanding usage.
pub(crate) struct WorkflowCapacityPreflight {
    pub(crate) admitted_head: Option<Id>,
    pub(crate) admission_commitment: Option<Id>,
    pub(crate) native_publications_observed: usize,
    pub(crate) native_publications_planned: usize,
    pub(crate) sender_members_upper: usize,
    pub(crate) sender_sets_upper: usize,
    pub(crate) sender_bytes_upper: u64,
    pub(crate) recipient_members: usize,
    pub(crate) recipient_bytes: u64,
    pub(crate) completion_reserve: u64,
    pub(crate) service_credit_authorization_verified: bool,
    pub(crate) service_prepaid: [u64; 4],
    pub(crate) service_charge_upper: [u64; 4],
}

/// Captured only from this wallet's exact retained outbox and verified head.
struct RetainedCompletionBinding {
    transaction: Id,
    head: Id,
    digests: BTreeMap<Id, [Vec<Id>; 2]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CapacityStage {
    Fresh,
    Checkpointed,
    SignedPendingProtected,
}
impl CapacityStage {
    fn mode(self) -> Option<u8> {
        match self {
            Self::Fresh => None,
            Self::Checkpointed => Some(1),
            Self::SignedPendingProtected => Some(2),
        }
    }
}
enum WorkflowAdmission {
    Fresh,
    Checkpointed(RetainedCompletionBinding),
    SignedPendingProtected {
        binding: RetainedCompletionBinding,
        snapshot: ProtectionSnapshot,
        locks: Id,
    },
}

fn pending_signed_state_matches(
    command: Id,
    transaction: Id,
    outbox_command: Id,
    intent: Option<&IntentState>,
    state: Option<&crate::wallet_store::StateData>,
    proof_dispatched: bool,
    applied: bool,
) -> bool {
    command == outbox_command
        && proof_dispatched
        && !applied
        && matches!(intent,Some(IntentState::Proved {tx}) if *tx == transaction)
        && state.is_some_and(|state| state.state == crate::wallet_store::CurrentState::Pending)
}
fn pending_input_matches(
    transaction: Id,
    lock: Option<&crate::wallet_store::LockData>,
    spent: Option<Id>,
) -> bool {
    spent.is_none() && lock.is_some_and(|lock| lock.original == transaction)
}
impl WorkflowAdmission {
    fn stage(&self) -> CapacityStage {
        match self {
            Self::Fresh => CapacityStage::Fresh,
            Self::Checkpointed(_) => CapacityStage::Checkpointed,
            Self::SignedPendingProtected { .. } => CapacityStage::SignedPendingProtected,
        }
    }
    fn binding(&self) -> Option<&RetainedCompletionBinding> {
        match self {
            Self::Fresh => None,
            Self::Checkpointed(binding) | Self::SignedPendingProtected { binding, .. } => {
                Some(binding)
            }
        }
    }
}

fn retained_completion_digests(
    recipient_key: Id,
    sender_key: Id,
    frames: &[crate::wallet_store::pndr_send_store::DeliveryFrames],
    outputs: &[crate::wallet_store::pndr_send_store::RetainedOutput],
    leg_indices: &std::collections::BTreeSet<usize>,
) -> Result<[Vec<Id>; 2]> {
    if frames.len() > cec_nam::note::OUTPUTS || frames.len() != outputs.len() {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut digests = [vec![recipient_key], vec![sender_key]];
    for (frame, output) in frames.iter().zip(outputs) {
        current_output_frame(&frame.note, output.role)?;
        match (output.role, output.leg) {
            (1 | 3, Some(leg)) if leg_indices.contains(&leg) => {
                digests[0].push(Sha256::digest(&frame.note).into())
            }
            (1 | 3, Some(_)) => (),
            (2, None) => digests[1].push(Sha256::digest(&frame.note).into()),
            _ => return Err(WalletError::Artifact),
        }
    }
    if !leg_indices.is_empty() && digests[0].len() < 2 {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(digests)
}

fn retained_request_digests(
    request: &crate::wallet_store::pndr_send_store::SendRequestData,
    frames: &[crate::wallet_store::pndr_send_store::DeliveryFrames],
    outputs: &[crate::wallet_store::pndr_send_store::RetainedOutput],
) -> Result<BTreeMap<Id, [Vec<Id>; 2]>> {
    let mut routes = BTreeMap::<Id, std::collections::BTreeSet<usize>>::new();
    for (index, leg) in request.legs.iter().enumerate() {
        routes
            .entry(leg.recipient.recovery_locator)
            .or_default()
            .insert(index);
    }
    if routes.is_empty() {
        if outputs.iter().any(|o| o.role != 2 || o.leg.is_some()) {
            return Err(WalletError::Artifact);
        }
        let mut digests = retained_completion_digests(
            [0; 32],
            request.sender_recovery_locator,
            frames,
            outputs,
            &Default::default(),
        )?;
        digests[0].clear();
        return Ok(BTreeMap::from([([0; 32], digests)]));
    }
    routes
        .into_iter()
        .map(|(route, indices)| {
            Ok((
                route,
                retained_completion_digests(
                    route,
                    request.sender_recovery_locator,
                    frames,
                    outputs,
                    &indices,
                )?,
            ))
        })
        .collect()
}

fn capacity_request_prefix(
    capacity: Capacity,
    current_local: bool,
    stage: CapacityStage,
) -> Result<Vec<u8>> {
    if (capacity == Capacity::DposI5LocalV1 && !current_local)
        || (stage != CapacityStage::Fresh && (!current_local))
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok({
        let mut bytes = match stage {
            CapacityStage::Checkpointed => b"PNDRCURRENTCAP\x03".to_vec(),
            CapacityStage::SignedPendingProtected => b"PNDRCURRENTCAP\x04".to_vec(),
            CapacityStage::Fresh => b"PNDRCURRENTCAP\x02".to_vec(),
        };
        bytes.extend(capacity.identity());
        if let Some(mode) = stage.mode() {
            bytes.push(mode);
        }
        bytes
    })
}

/// A delivery cursor names exact catalog DATA, never import authority.
pub(crate) fn catalog_delivery_cursor(transaction: Id, note: &[u8]) -> Vec<u8> {
    let mut cursor = b"pndr-owner-catalog-nam-v1".to_vec();
    cursor.extend(transaction);
    cursor.extend(<Id>::from(Sha256::digest(note)));
    cursor
}

fn retained_response_header(
    response: &mut pndr_recovery::Decoder<'_>,
    stage: CapacityStage,
) -> Result<()> {
    // These counters describe NEW recipient work, never total retained usage.
    let mode = stage.mode().ok_or(WalletError::Artifact)?;
    if response.take(3)? != [mode, 0, 0] {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

fn completion_recipient_usage(
    objects: u64,
    sets: u64,
    bytes: u64,
    expected_bytes: u64,
    expected_members: u64,
) -> bool {
    (expected_members..=Capacity::S28LocalV1.max_members() as u64).contains(&objects)
        && (1..=Capacity::S28LocalV1.max_sets() as u64).contains(&sets)
        && (expected_bytes..=S28Local::PROTECTED_BYTES).contains(&bytes)
}

/// Conservative finite service admission for the explicitly selected codec.
/// Fixed completion/key/control margins are retained across all profiles.
pub(crate) struct WorkflowCapacityBudget {
    pub(crate) sender_members_upper: usize,
    pub(crate) sender_sets_upper: usize,
    pub(crate) sender_bytes_upper: u64,
}
fn s28_capacity_budget(publications: usize) -> Result<WorkflowCapacityBudget> {
    capacity_budget_selected(
        S28Local::SEALED_ARCHIVE_BYTES,
        publications,
        S28Local::MAX_PUBLICATIONS,
        S28Local::ARCHIVE_CHUNK_BYTES as u64,
        S28Local::CONTROL_SEALED_BYTES as u64,
    )
}

/// Current S28 counts use finite u16 public serial/limit fields; the bounded
/// per-command remaining-publication allowance stays u8.
fn check_current_capacity_counts(
    decoder: &mut pndr_recovery::Decoder<'_>,
    observed: usize,
    remaining: usize,
    dpos_diagnostic: bool,
) -> Result<()> {
    let serial = { usize::from(u16::from_be_bytes(decoder.array()?)) };
    let planned = usize::from(decoder.take(1)?[0]);
    let stream = u32::from_be_bytes(decoder.array()?);
    let limit = { usize::from(u16::from_be_bytes(decoder.array()?)) };
    if serial != observed
        || planned != remaining
        || stream != S28Local::SEALED_ARCHIVE_BYTES as u32
        || limit != S28Local::MAX_PUBLICATIONS
    {
        if dpos_diagnostic {
            eprintln!(
                "PNDR_CAPACITY stage=CAPACITY_COUNTS_FIELDS class=ARTIFACT serial_mismatch={} planned_mismatch={} stream_mismatch={} limit_mismatch={}",
                serial != observed,
                planned != remaining,
                stream != S28Local::SEALED_ARCHIVE_BYTES as u32,
                limit != S28Local::MAX_PUBLICATIONS,
            );
        }
        return Err(WalletError::Artifact);
    }
    Ok(())
}

pub(crate) fn workflow_capacity_budget(
    _codec: ArchiveCodec,
    publications: usize,
) -> Result<WorkflowCapacityBudget> {
    s28_capacity_budget(publications)
}
fn capacity_budget_selected(
    stream: u64,
    publications: usize,
    maximum: usize,
    chunk: u64,
    control: u64,
) -> Result<WorkflowCapacityBudget> {
    if !(1..=maximum).contains(&publications) {
        return Err(WalletError::Limit);
    }
    let chunks = stream.div_ceil(chunk);
    let members_per_publication = chunks.checked_add(2).ok_or(WalletError::Arithmetic)?;
    let sets_per_publication = chunks
        .checked_add(1)
        .ok_or(WalletError::Arithmetic)?
        .div_ceil(8)
        .checked_add(1)
        .ok_or(WalletError::Arithmetic)?;
    let count = u64::try_from(publications).map_err(|_| WalletError::Arithmetic)?;
    let sender_members_upper = usize::try_from(
        count
            .checked_mul(members_per_publication)
            .and_then(|n| n.checked_add(4))
            .ok_or(WalletError::Arithmetic)?,
    )
    .map_err(|_| WalletError::Arithmetic)?;
    let sender_sets_upper = usize::try_from(
        count
            .checked_mul(sets_per_publication)
            .and_then(|n| n.checked_add(2))
            .ok_or(WalletError::Arithmetic)?,
    )
    .map_err(|_| WalletError::Arithmetic)?;
    let sender_bytes_upper = stream
        .checked_add(5623 + control)
        .and_then(|n| n.checked_mul(count))
        .and_then(|n| n.checked_add(3 * chunk + control))
        .ok_or(WalletError::Arithmetic)?;
    Ok(WorkflowCapacityBudget {
        sender_members_upper,
        sender_sets_upper,
        sender_bytes_upper,
    })
}

fn guarded<T>(result: protection::Result<T>) -> Result<T> {
    result.map_err(|_| WalletError::RecoveryGuarded)
}

fn read(path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(crate::secret_store::read_private(
        path, maximum,
    )?))
}

fn private_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|_| WalletError::Io)?;
    if !path.is_absolute()
        || path.canonicalize().map_err(|_| WalletError::Io)? != path
        || !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

fn workspace(parent: &Path, stage: &str) -> Result<PathBuf> {
    private_directory(parent)?;
    let mut nonce = [0; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| WalletError::Entropy)?;
    let path = parent.join(format!("{stage}-{}", hex::encode(nonce)));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| WalletError::Io)?;
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| WalletError::Io)?;
    Ok(path)
}
pub(crate) fn handoff_verifier_workspace(parent: &Path) -> Result<PathBuf> {
    Ok(workspace(parent, "handoff-verifier")?.join("authority"))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    private_directory(path.parent().ok_or(WalletError::Permissions)?)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| WalletError::Io)?;
    File::open(path.parent().ok_or(WalletError::Io)?)
        .and_then(|file| file.sync_all())
        .map_err(|_| WalletError::Io)
}

fn blob(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(bytes.len())
            .map_err(|_| WalletError::Limit)?
            .to_be_bytes(),
    );
    out.extend(bytes);
    Ok(())
}

fn read_service_record(
    selected: Option<&ProtectedServiceState>,
    path: &Path,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(selected) = selected {
        if selected.encrypted_paths.contains(path) {
            return crate::private_authority_store::read_selected_protected(
                path,
                maximum,
                &selected.records,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?
            .map(Zeroizing::new)
            .ok_or(WalletError::RecoveryGuarded);
        }
        // All remaining private service inputs must be on authenticated tmpfs.
        // The finite public set contains only clocks, native public history and
        // already-encrypted delivery factors, never a credential or selector.
        if !selected.public_paths.contains(path) {
            if !installed_provider_projection(selected.records.root(), path) {
                crate::protected_worker::require_tmpfs(path.parent().ok_or(WalletError::Permissions)?)?;
            }
        }
    }
    read(path, maximum)
}

impl WorkerPin {
    fn open(&self) -> Result<File> {
        if !self.path.is_absolute()
            || self.path.canonicalize().map_err(|_| WalletError::Io)? != self.path
        {
            return Err(WalletError::Permissions);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&self.path)
            .map_err(|_| WalletError::Io)?;
        let metadata = file.metadata().map_err(|_| WalletError::Io)?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o222 != 0
            || metadata.mode() & 0o111 == 0
            || metadata.mode() & 0o7000 != 0
            || metadata.len() == 0
            || metadata.len() > 2 * 1024 * 1024 * 1024
        {
            return Err(WalletError::Permissions);
        }
        let mut digest = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            let count = file.read(&mut buffer).map_err(|_| WalletError::Io)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
        if <Id>::from(digest.finalize()) != self.sha256 {
            return Err(WalletError::Artifact);
        }
        Ok(file)
    }
}

fn original_operator_self_route(
    recipients: &BTreeMap<Id, RecipientServiceConfig>,
    owner_root: &Path,
    endpoint_root: &Path,
    route: Id,
) -> bool {
    recipients.len() == 1
        && recipients.get(&route).is_some_and(|recipient| {
            recipient.enrollment == endpoint_root.join("own-receive-enrollment")
                && recipient.key_cipher == owner_root.join("receive-key.cipher")
        })
}

fn reader_adoption_pins(
    adoption: &cec_core::pndr_swaps_s08_extension::VerifiedReaderAdoption,
    extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    enrolled: Id,
    supplemental: Id,
) -> Result<()> {
    if adoption.permit_identity() != extension.identity()
        || adoption.enrolled_identity() != enrolled
        || adoption.reader_identity() != supplemental
        || adoption.supplemental_identity() != supplemental
        || enrolled == supplemental
    {
        return Err(WalletError::Artifact);
    }
    Ok(())
}

impl PndrOwnerServices {
    pub(crate) fn reviewed_change(&self) -> bool {
        self.reviewed_change
    }

    pub(crate) fn enable_reviewed_change(&mut self, deadline: Instant) -> Result<()> {
        if self.reader_adoption.is_some() || self.supplemental_archive_verifier.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let scratch = crate::protected_worker::MemoryWorkspace::new()?;
        let pin = &self.config.archive_verifier;
        let verifier =
            cec_abci::pndr_archive::Verifier::pin(&pin.path, pin.sha256, scratch.path(), 5)
                .map_err(|_| WalletError::RecoveryGuarded)?;
        if !verifier.supports_reviewed_change(deadline) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.reviewed_change = true;
        Ok(())
    }

    pub(crate) fn transport(
        &self,
        capacity: Capacity,
    ) -> std::result::Result<UnixTransport, cec_abci::pndr_publication::Error> {
        let endpoint = self.config.endpoint_root.join("c.sock");
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(root) = self
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .and_then(|permit| {
                cec_core::pndr_dpos_s06_binding::installed_payment_root(permit.manifest())
            })
            && matches!(
                self.config.endpoint_root.file_name().and_then(|part| part.to_str()),
                Some("p" | "q")
            )
        {
            use cec_abci::pndr_publication::Error;
            use cec_core::pndr_wallet_gui_s25_binding as s25;

            if cec_core::pndr_wallet_installed_binding::is_root(root)
                && self.config.owner_root == root.join("desktop/source/account")
            {
                let evidence = self.receiver_evidence.as_ref().ok_or(Error::Guarded)?;
                return evidence.owner_transport(
                    &endpoint, capacity, self.config.archive_codec, Some(&self.genesis),
                );
            }

            if root == Path::new(s25::RUN_ROOT)
                && selected_recovery_layout(
                    crate::pndr_owner_restore::RecoveryProfile::WalletGuiS25,
                    &self.config.original,
                    &self.config.endpoint_root,
                    &self.config.writer_context,
                    &self.config.owner_root,
                )
                .is_some()
            {
                // Restore uses the nested input owner. Both recovered owner paths
                // require the reduced receiver evidence authenticated by new_inner.
                let evidence = self.receiver_evidence.as_ref().ok_or(Error::Guarded)?;
                return evidence.owner_transport(
                    &endpoint,
                    capacity,
                    self.config.archive_codec,
                    Some(&self.genesis),
                );
            }
            if self.protected.is_none()
                || self.receiver_evidence.is_some()
                || self.config.current_local_plan.is_none()
                || self.config.replacement_bootstrap.is_some()
            {
                return Err(Error::Guarded);
            }
            let original = self.original().map_err(|_| Error::Guarded)?;
            return UnixTransport::new_gui_installed_for_capacity_with_archive_codec(
                &endpoint,
                capacity,
                self.config.archive_codec,
                &self.genesis,
                &self.config.owner_root,
                &original.0,
            );
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if self.genesis.ledger().descriptor().dpos_s02_candidate() {
            if self.protected.is_none() || self.receiver_evidence.is_some() {
                return Err(cec_abci::pndr_publication::Error::Guarded);
            }
            return UnixTransport::new_s02_for_capacity_with_archive_codec(
                &endpoint,
                capacity,
                self.config.archive_codec,
                &self.genesis,
            );
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if (self.genesis.ledger().descriptor().dpos_b06_local()
            || self.genesis.ledger().descriptor().dpos_b04_local())
        {
            if self.receiver_evidence.is_some() {
                return Err(cec_abci::pndr_publication::Error::Guarded);
            }
            return if self.genesis.ledger().descriptor().dpos_b04_local() {
                UnixTransport::new_b04_for_capacity_with_archive_codec(
                    &endpoint,
                    capacity,
                    self.config.archive_codec,
                    &self.genesis,
                )
            } else {
                UnixTransport::new_b06_for_capacity_with_archive_codec(
                    &endpoint,
                    capacity,
                    self.config.archive_codec,
                    &self.genesis,
                )
            };
        }
        match &self.receiver_evidence {
            Some(evidence) => evidence.owner_transport(
                &endpoint,
                capacity,
                self.config.archive_codec,
                Some(&self.genesis),
            ),
            None => UnixTransport::new_for_capacity_with_archive_codec(
                &endpoint,
                capacity,
                self.config.archive_codec,
            ),
        }
    }
    pub(crate) fn verify_endpoint_authority(&self) -> Result<()> {
        match &self.receiver_evidence {
            Some(evidence) => evidence.verify(),
            None => pndr_recovery::verify_s28_endpoint_authority(
                &self.config.endpoint_root.join("c.sock"),
            ),
        }
    }

    pub(crate) fn operational_receiver_proof(&self) -> Option<&crate::receiver_endpoint::Evidence> {
        crate::receiver_endpoint::operational_owner(&self.config.owner_root)
            .then_some(self.receiver_evidence.as_ref()).flatten()
    }

    /// Exact native enrollment source only. Other custody layouts do not fall
    /// back to a raw public file when the protected original is unavailable.
    pub(crate) fn native_receiving_bundle(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.native_delivery_bundle("receive-bundle")
    }

    pub(crate) fn native_change_bundle(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.native_delivery_bundle("change-bundle")
    }

    fn native_delivery_bundle(&self, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        let path = self.config.owner_root.join(name);
        let protected = self
            .protected
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if !protected.encrypted_paths.contains(&path) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.read_record(&path, cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64)
    }

    pub(crate) fn read_record(&self, path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
        let raw = read_service_record(self.protected.as_ref(), path, maximum)?;
        if path == self.config.writer_context
            && self
                .pinned_writer
                .is_some_and(|expected| raw.as_slice() != expected)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(raw)
    }

    pub(crate) fn with_pinned_writer(mut self, epoch: [u8; 40]) -> Result<Self> {
        if self.protected.is_none()
            || self
                .read_record(&self.config.writer_context, 40)?
                .as_slice()
                != epoch
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.pinned_writer = Some(epoch);
        Ok(self)
    }

    pub(crate) fn financial_identity(&self) -> Option<&age::x25519::Identity> {
        self.protected
            .as_ref()
            .map(|selected| &selected.financial_identity)
    }

    pub(crate) fn record_key(&self) -> Option<&crate::protected_records::SelectedRecordKey> {
        self.protected.as_ref().map(|selected| &selected.records)
    }

    fn private_workspace(&self, stage: &str) -> Result<crate::protected_worker::WorkerRoot> {
        if let Some(selected) = &self.protected {
            if stage == "catalog-discovery"
                && (self.genesis.ledger().descriptor().swaps_s18_local()
                    || self.genesis.ledger().descriptor().swaps_s09_local()
                    || self
                    .genesis
                    .ledger()
                    .descriptor()
                    .local_pndr_authorization()
                    .is_some_and(|permit| {
                        matches!(
                            permit.manifest()["pndr_binding"]["schema_version"].as_str(),
                            Some(
                                cec_core::pndr_dpos_b04_binding::SCHEMA
                                    | cec_core::pndr_dpos_b06_binding::SCHEMA
                                    | cec_core::pndr_dpos_s02_binding::SCHEMA
                                    | cec_core::pndr_dpos_s06_binding::FINANCIAL_BINDING_SCHEMA
                                    | cec_core::pndr_dpos_s06_binding::LIFECYCLE_BINDING_SCHEMA
                                    | cec_core::pndr_dpos_s06_binding::LIFECYCLE_R2_BINDING_SCHEMA
                                    | cec_core::pndr_dpos_s06_binding::LIFECYCLE_R3_BINDING_SCHEMA
                                    | cec_core::pndr_wallet_s01b_binding::SCHEMA
                                    | cec_core::pndr_wallet_s02_binding::SCHEMA
                                    | cec_core::pndr_wallet_s08_binding::SCHEMA
                                    | cec_core::pndr_wallet_s09_binding::SCHEMA
                                    | cec_core::pndr_wallet_s10_binding::SCHEMA
                                    | cec_core::pndr_wallet_s05b_binding::SCHEMA
                                    | cec_core::pndr_wallet_gui_s11_binding::SCHEMA
                                    | cec_core::pndr_wallet_gui_s25_binding::SCHEMA
                                    | cec_core::pndr_wallet_s07r1_binding::SCHEMA
                                    | cec_core::pndr_wallet_w06_s10_binding::SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_binding::SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_r2_binding::R3_SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_SCHEMA
                                    | cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_SCHEMA
                                    | cec_core::pndr_wallet_w06_s09_binding::PRIMARY_SCHEMA
                                    | cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_SCHEMA
                                    | cec_core::pndr_wallet_w06_s09_binding::FINAL_SCHEMA
                                    | cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_SCHEMA
                                    | cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_SCHEMA
                            )
                        )
                    }))
            {
                // The independently authenticated original permit selects the
                // exact owning endpoint. Supplying another tmpfs path is not an
                // alternate namespace or a plaintext disk fallback.
                let permit = self
                    .genesis
                    .ledger()
                    .descriptor()
                    .local_pndr_authorization()
                    .ok_or(WalletError::Network)?;
                let binding = if self.genesis.ledger().descriptor().swaps_s18_local() {
                    cec_core::pndr_swaps_s18_binding::verify(&permit.manifest()["pndr_binding"])
                } else if self.genesis.ledger().descriptor().swaps_s09_local() {
                    cec_core::pndr_swaps_s09_binding::verify(&permit.manifest()["pndr_binding"])
                } else if self.genesis.ledger().descriptor().dpos_b04_local() {
                    cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
                } else if self.genesis.ledger().descriptor().dpos_b06_local() {
                    cec_core::pndr_dpos_b06_binding::verify(&permit.manifest()["pndr_binding"])
                } else if self.genesis.ledger().descriptor().dpos_s02_candidate() {
                    cec_core::pndr_dpos_s02_binding::verify_manifest(permit.manifest())
                } else {
                    cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"])
                }
                        .map_err(|_| WalletError::Network)?;
                let owner = binding.owners.iter().find(|owner| owner.endpoint_root == self.config.endpoint_root).ok_or(WalletError::Network)?;
                let source = self.config.owner_root == owner.owner_root
                    && self.config.original.parent() == Some(owner.owner_root.as_path());
                let restored = !self.genesis.ledger().descriptor().swaps_s09_local()
                    && recovery_same_pair_restore_layout(
                    &self.config.original,
                    &self.config.endpoint_root,
                    &self.config.writer_context,
                    &self.config.owner_root,
                )
                .is_some_and(|path| {
                    is_recovered_master(&path)
                        || cec_core::pndr_dpos_s02_binding::run_for_restored(&path).is_some()
                        || path
                            == Path::new(cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT)
                        || is_shared_destination(&path)
                });
                if owner.endpoint_root != self.config.endpoint_root || (!source && !restored) {
                    return Err(WalletError::RecoveryGuarded);
                }
                selected
                    .records
                    .validate_path(&self.config.original, 160)
                    .map_err(|_| WalletError::RecoveryGuarded)?;
                self.original()?;
                return Ok(crate::protected_worker::WorkerRoot::Memory(
                    crate::protected_worker::MemoryWorkspace::new_under_selected_endpoint(
                        &self.config.endpoint_root,
                    )?,
                ));
            }
        }
        match self.protected {
            Some(_) => Ok(crate::protected_worker::WorkerRoot::Memory(
                crate::protected_worker::MemoryWorkspace::new()?,
            )),
            None => Ok(crate::protected_worker::WorkerRoot::Retained(workspace(
                &self.config.owner_root,
                stage,
            )?)),
        }
    }

    pub(crate) fn fee_estimate(
        &self,
        view: &mut VerifiedIncremental,
        legs: &[crate::pndr_api::PaymentLeg],
        max_age_seconds: u64,
        allow_local: bool,
        parent: Option<Instant>,
    ) -> Result<crate::fee_estimator::FeeEstimate> {
        crate::fee_estimator::estimate_current(
            view,
            &self.genesis,
            legs,
            max_age_seconds,
            allow_local,
            parent,
        )
    }
    pub(crate) fn fee_supply_estimate(
        &self,
        view: &mut VerifiedIncremental,
        request: &crate::pndr_api::SupplyRequest,
        max_age_seconds: u64,
        allow_local: bool,
        parent: Option<Instant>,
    ) -> Result<crate::fee_estimator::FeeEstimate> {
        let amounts = request.estimate_amounts().ok_or(WalletError::Request)?;
        let nonce = if matches!(request, crate::pndr_api::SupplyRequest::Register { .. }) {
            0
        } else {
            let registry = view.nam_registry().map_err(|_| WalletError::History)?;
            let asset: Id = hex::decode(request.asset_hex())
                .map_err(|_| WalletError::Request)?
                .try_into()
                .map_err(|_| WalletError::Request)?;
            registry
                .tokens()
                .get(&asset)
                .ok_or(WalletError::Request)?
                .next_nonce()
                .map_err(|_| WalletError::Arithmetic)?
        };
        let kind = request.kind(nonce)?;
        let usage = cec_ledger::fee_market::conservative_operation_resources(
            view.network_descriptor(),
            &kind,
            request.fee(),
        )
        .map_err(|_| WalletError::Limit)?;
        crate::fee_estimator::estimate_current_for_usage(
            view,
            &self.genesis,
            usage,
            amounts,
            max_age_seconds,
            allow_local,
            parent,
        )
    }
    pub(crate) fn fee_contribution_estimate(
        &self,
        view: &mut VerifiedIncremental,
        request: &crate::pndr_api::ContributionRequest,
        max_age_seconds: u64,
        allow_local: bool,
        parent: Option<Instant>,
    ) -> Result<crate::fee_estimator::FeeEstimate> {
        request.selected_admission(view.network_descriptor())?;
        let target = request.target()?;
        let reserve = request.reserve()?;
        view.validate_fee_target(
            &target.encode().map_err(|_| WalletError::Request)?,
            &reserve,
        )
        .map_err(|_| WalletError::History)?;
        let usage = cec_ledger::fee_market::conservative_contribution_resources(
            view.network_descriptor(),
            &target,
            &reserve,
            request.fee,
        )
        .map_err(|_| WalletError::Limit)?;
        let mut estimate = crate::fee_estimator::estimate_current_for_usage(
            view,
            &self.genesis,
            usage,
            Vec::new(),
            max_age_seconds,
            allow_local,
            parent,
        )?;
        if let crate::fee_estimator::Advice::Recent { suggested_fee, .. } = &mut estimate.advice {
            let group_offer: u64 = suggested_fee.parse().map_err(|_| WalletError::Artifact)?;
            // The observed rate prices the entire group. Only the additional
            // offer is advice to this contributor; the target's immutable fee
            // is already included. Zero means no additional offer is advised.
            *suggested_fee = if group_offer > target.body.fee {
                (group_offer - target.body.fee).to_string()
            } else {
                "0".into()
            };
        }
        Ok(estimate)
    }
    /// A claim's openings, approvals and exact candidate must all be
    /// in the currently provider-protected private/public snapshot before escape.
    pub(crate) fn dpos_claim_release_preflight(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        plan: Id,
    ) -> Result<()> {
        wallet.store.check_native_writable()?;
        wallet.store.audit_dpos_owner()?;
        let row = wallet.store.dpos_plan(&plan)?;
        if row.fee == 0
            && !(self.genesis.ledger().descriptor().dpos_s06_local()
                || (self.genesis.ledger().descriptor().dpos_b06_local()
                    || self.genesis.ledger().descriptor().dpos_b04_local()))
        {
            return Err(WalletError::Request);
        }
        let retained = wallet
            .store
            .dpos_candidate(&plan)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let bytes = cec_api::decode(&retained.bytes, cec_nam::operation::MAX_CANDIDATE)
            .map_err(|_| WalletError::Artifact)?;
        let candidate =
            cec_nam::operation::Candidate::decode(&bytes).map_err(|_| WalletError::Artifact)?;
        row.check_candidate(&candidate)?;
        if view
            .applied(&retained.id)
            .map_err(|_| WalletError::History)?
            .is_some()
        {
            return Err(WalletError::TerminalOperation);
        }
        let head = wallet.store.joint_head()?;
        if !head.requires_publication_archive() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = head.selection_hash().map_err(|_| WalletError::History)?;
        let private_manifest = head
            .private_manifest_hash()
            .map_err(|_| WalletError::History)?;
        let public_record = head
            .public_record_hash()
            .map_err(|_| WalletError::History)?;
        let (authority, statement) = self.checked_retained_publication(selected)?;
        let binding = retained_publication_binding(
            &statement,
            authority.generation(),
            authority.session(),
            authority.successor_anchor(),
        )?;
        if binding.head != selected
            || binding.private_manifest != private_manifest
            || binding.public_record != public_record
        {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.store.check_joint_selection(selected)?;
        if selected != view.selection_hash() {
            return Err(WalletError::JournalRollback);
        }
        Ok(())
    }
    /// Check the admitted claim lifecycle against real current archive/grant
    /// usage before release. S06 also requires this for zero-fee/no-output work;
    /// no recipient output or ordinary send request is created for this check.
    pub(crate) fn dpos_completion_preflight(
        &self,
        wallet: &mut WalletV2,
        command: Id,
    ) -> Result<Id> {
        const PUBLICATIONS: usize = S28Local::MAX_SEND_PUBLICATIONS;
        const GENERATIONS: u64 = 2 * S28Local::MAX_SEND_GENERATIONS;
        const HISTORY_BYTES: u64 = 32 * 1024 * 1024;
        if !(self.genesis.ledger().descriptor().dpos_reserve_capture()
            || self.genesis.ledger().descriptor().dpos_s06_local()
            || (self.genesis.ledger().descriptor().dpos_b06_local()
                || self.genesis.ledger().descriptor().dpos_b04_local()))
            || !self.check_selected_original_services()?
            || command == [0; 32]
        {
            return Err(WalletError::Network);
        }
        if self.genesis.ledger().descriptor().dpos_reserve_recovery() {
            if let Some(restored) = recovery_same_pair_restore_layout(
                &self.config.original,
                &self.config.endpoint_root,
                &self.config.writer_context,
                &self.config.owner_root,
            ) {
                let key = restored_service_inputs(&restored).join("receive-key-cipher");
                let route = <Id>::from(Sha256::digest(self.read_record(&key, 65536)?.as_slice()));
                if self.config.recipients.len() != 1
                    || self.config.recipients.get(&route).is_none_or(|recipient| {
                        recipient.enrollment
                            != self.config.endpoint_root.join("own-receive-enrollment")
                            || recipient.key_cipher != key
                    })
                {
                    return Err(WalletError::Network);
                }
            }
        }
        let enrollment = self.original_enrollment()?;
        let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
        if pair.capacity != Capacity::DposI5LocalV1 {
            return Err(WalletError::Network);
        }
        let now = self.trusted_now()?;
        check_workflow_horizon(
            now,
            self.config.required_until,
            self.config.required_until,
            self.config.required_until,
        )?;
        #[cfg(test)]
        let capacity_stage_started = Instant::now();
        let inventory = guarded(protection::coordinator_request_with_receiver_evidence(
            &self.config.endpoint_root.join("c.sock"),
            24,
            &[],
            pair.capacity,
            self.receiver_evidence.as_ref(),
        ))?;
        let mut inventory = pndr_recovery::Decoder::new(&inventory);
        let count = inventory_count(&mut inventory, pair.capacity)?;
        if count > pair.capacity.max_members() {
            return Err(WalletError::Limit);
        }
        let mut observed = 0usize;
        for _ in 0..count {
            let kind = inventory.take(1)?[0];
            if kind > 2 {
                return Err(WalletError::Artifact);
            }
            observed += usize::from(kind == 0);
            inventory.blob(pair.capacity.max_object())?;
        }
        inventory.end()?;
        #[cfg(test)]
        eprintln!(
            "DPOS_COMPLETION_COST stage=INVENTORY elapsed_ms={}",
            capacity_stage_started.elapsed().as_millis()
        );
        let planned = observed
            .checked_add(PUBLICATIONS)
            .ok_or(WalletError::Limit)?;
        let budget = s28_capacity_budget(planned)?;
        let sender_key = self.read_record(&self.config.sender_key_cipher, 65536)?;
        let mut request = capacity_request_prefix(pair.capacity, true, CapacityStage::Fresh)?;
        request.push(u8::try_from(PUBLICATIONS).map_err(|_| WalletError::Limit)?);
        request.extend(0u32.to_be_bytes());
        request.extend(
            u32::try_from(sender_key.len())
                .map_err(|_| WalletError::Limit)?
                .to_be_bytes(),
        );
        request.extend(self.config.required_until.to_be_bytes());
        request.extend(32768u64.to_be_bytes());
        request.extend([0, 0]);
        #[cfg(test)]
        let capacity_stage_started = Instant::now();
        let response = guarded(
            protection::coordinator_route_request_with_receiver_evidence(
                &self.config.endpoint_root.join("c.sock"),
                [0; 32],
                command,
                35,
                &request,
                pair.capacity,
                self.receiver_evidence.as_ref(),
            ),
        )?;
        let mut parsed = pndr_recovery::Decoder::new(&response);
        if parsed.take(b"PNDRCURRENTCAPR\x02".len())? != b"PNDRCURRENTCAPR\x02"
            || parsed.array::<32>()? != pair.capacity.identity()
        {
            return Err(WalletError::Artifact);
        }
        let origin = parsed.u64()?;
        if !checked_s28_funding_coverage(origin, self.config.required_until)
            || parsed.array::<32>()? != pair.identity().map_err(|_| WalletError::Artifact)?
        {
            return Err(WalletError::Network);
        }
        let reported_now = parsed.u64()?;
        if !checked_s28_admission_time(origin, now, reported_now, self.trusted_now()?)
            || parsed.u64()? != self.config.required_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        check_current_capacity_counts(&mut parsed, observed, PUBLICATIONS, true)?;
        for index in 0..4 {
            let prepaid = parsed.u64()?;
            let charge = parsed.u64()?;
            let objects = parsed.u64()?;
            let sets = parsed.u64()?;
            let bytes = parsed.u64()?;
            let completion = parsed.u64()?;
            if index % 2 == 1 {
                if [prepaid, charge, objects, sets, bytes, completion] != [0; 6] {
                    return Err(WalletError::Artifact);
                }
            } else if prepaid == 0
                || charge > prepaid
                || completion < 64
                || objects == 0
                || objects > budget.sender_members_upper as u64
                || sets == 0
                || sets > budget.sender_sets_upper as u64
                || bytes > budget.sender_bytes_upper
            {
                return Err(WalletError::Limit);
            }
        }
        parsed.end()?;
        #[cfg(test)]
        eprintln!(
            "DPOS_COMPLETION_COST stage=CAPACITY elapsed_ms={}",
            capacity_stage_started.elapsed().as_millis()
        );
        #[cfg(test)]
        let capacity_stage_started = Instant::now();
        let head = wallet.store.joint_head()?;
        let selected = head.selection_hash().map_err(|_| WalletError::History)?;
        let authority = head
            .publication_authority()
            .ok_or(WalletError::RecoveryGuarded)?;
        if authority
            .verified_current_head()
            .map_err(|_| WalletError::RecoveryGuarded)?
            != selected
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // verified_current_head already challenged both providers at this head.
        // Keep the fresh check below after the potentially long reserve audit.
        let reserve = wallet
            .store
            .prepare_export()?
            .check_s28_completion_reserve(
                GENERATIONS,
                GENERATIONS * S28Local::GENERATION_GROWTH_OBJECTS,
            )?;
        if reserve.selected_head != selected
            || reserve
                .usage
                .archive_bytes
                .checked_add(reserve.reserved_ciphertext_bytes)
                .and_then(|bytes| bytes.checked_add(HISTORY_BYTES))
                .is_none_or(|bytes| bytes > S28Local::RAW_ARCHIVE_BYTES)
        {
            return Err(WalletError::Limit);
        }
        authority
            .check_current(selected)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        #[cfg(test)]
        eprintln!(
            "DPOS_COMPLETION_COST stage=RESERVE_AND_CURRENT elapsed_ms={}",
            capacity_stage_started.elapsed().as_millis()
        );
        let mut hash = Sha256::new();
        if (self.genesis.ledger().descriptor().dpos_b06_local()
            || self.genesis.ledger().descriptor().dpos_b04_local())
        {
            if self.genesis.ledger().descriptor().dpos_b04_local() {
                hash.update(b"CEC-DPOS-B04-ORIGINAL-COMPLETION-v1\0");
            } else {
                hash.update(b"CEC-DPOS-B06-F1-ORIGINAL-COMPLETION-v1\0");
            }
        } else if self.genesis.ledger().descriptor().dpos_s06_local() {
            hash.update(b"CEC-DPOS-S06-ORIGINAL-COMPLETION-v1\0");
        } else {
            hash.update(b"CEC-DPOS-S05-P9-ORIGINAL-COMPLETION-v1\0");
        }
        hash.update(command);
        hash.update(selected);
        hash.update(reserve.commitment);
        hash.update(HISTORY_BYTES.to_be_bytes());
        hash.update(request);
        hash.update(response);
        Ok(hash.finalize().into())
    }

    /// Preserve enrolled worker identities. Only the two explicitly selected
    /// operational implementations may differ; this DATA check grants no live
    /// effect authority and keeps historical opens possible after clock expiry.
    fn check_selected_service_worker_pins(
        &self,
        binding: &cec_core::pndr_p6_binding::Binding,
    ) -> Result<()> {
        let workers = [
            ("archive", &self.config.archive_worker),
            ("verifier", &self.config.archive_verifier),
            ("envelope", &self.config.envelope_worker),
            ("provider", &self.config.provider_worker),
        ];
        let expected = |role: &str| binding.workers.get(role).ok_or(WalletError::Artifact);
        for (role, worker) in &workers[..3] {
            selected_service_worker_pin(role, worker, expected(role)?, None)?;
        }
        let provider_matches = selected_service_worker_pin(
            "provider",
            &self.config.provider_worker,
            expected("provider")?,
            None,
        )
        .is_ok();
        let discovery_matches = match &self.config.current_discovery_worker {
            Some(worker) => selected_service_worker_pin(
                "current_discovery",
                worker,
                expected("current_discovery")?,
                None,
            )
            .is_ok(),
            None => true,
        };
        if provider_matches && discovery_matches && self.genesis.operational_extension().is_none() {
            return Ok(());
        }
        if !self.genesis.ledger().descriptor().swaps_s08_local() {
            return Err(WalletError::Artifact);
        }
        let extension = self
            .genesis
            .operational_extension()
            .ok_or(WalletError::Artifact)?;
        let selected =
            crate::pndr_owner_backend::claim_continuation::load_selected_operational_runtime()?
                .ok_or(WalletError::RecoveryGuarded)?;
        if &selected.permit != extension
            || self.genesis.engine_sha256() != extension.engine_genesis_sha256()
        {
            return Err(WalletError::Network);
        }
        let original = self.original()?;
        let enrollment = self.original_enrollment()?;
        let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
        if pair.capacity != Capacity::DposI5LocalV1 || pair.original != original.0 {
            return Err(WalletError::Network);
        }
        let pair_id = pair.identity().map_err(|_| WalletError::Network)?;
        if pair_id != extension.publication_pair_identity() {
            cec_core::pndr_swaps_s08_extension::VerifiedOperationalTailParticipant::verify(
                extension,
                &original.0,
                pair_id,
            )
            .map_err(|_| WalletError::Network)?;
        }
        let root = Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT);
        // Derive provenance before with_supplemental_archive_verifier is called:
        // OwnerServices::new itself performs the own-receive service check.
        let adoption = cec_core::pndr_swaps_s08_extension::VerifiedReaderAdoption::verify(
            &read(
                &root.join(
                    cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected()
                        .map_err(|_| WalletError::RecoveryGuarded)?
                        .reader_adoption,
                ),
                16384,
            )?,
            extension,
        )
        .map_err(|_| WalletError::Artifact)?;
        adoption
            .check_original(&original.0)
            .map_err(|_| WalletError::Network)?;
        adoption
            .check_current()
            .map_err(|_| WalletError::Artifact)?;
        let selection_raw = read(selected.selection_path(), 262144)?;
        if <Id>::from(Sha256::digest(selection_raw.as_slice())) != selected.selection_digest()? {
            return Err(WalletError::Artifact);
        }
        let selection = cec_core::cj::parse_unique(&selection_raw, 262144)
            .map_err(|_| WalletError::Artifact)?;
        let roles_pin: crate::pndr_owner_runtime::PinnedFile =
            serde_json::from_value(selection["roles"].clone())
                .map_err(|_| WalletError::Artifact)?;
        if roles_pin.path != selected.roles_path() {
            return Err(WalletError::Artifact);
        }
        let roles_raw = roles_pin
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        let roles =
            cec_core::cj::parse_unique(&roles_raw, 262144).map_err(|_| WalletError::Artifact)?;
        // Executable bytes are pinned at service construction and execution;
        // do not repeat full artifact hashing for each current DATA observation.
        for (role, worker) in workers {
            selected_service_worker_pin(role, worker, expected(role)?, Some(&roles))?;
        }
        if let Some(worker) = &self.config.current_discovery_worker {
            selected_service_worker_pin(
                "current_discovery",
                worker,
                expected("current_discovery")?,
                Some(&roles),
            )?;
        }
        roles_pin
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        adoption
            .check_current()
            .map_err(|_| WalletError::Artifact)?;
        let current =
            crate::pndr_owner_backend::claim_continuation::load_selected_operational_runtime()?
                .ok_or(WalletError::RecoveryGuarded)?;
        if current.selection_digest()? != selected.selection_digest()?
            || current.permit != selected.permit
            || current.clock != selected.clock
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    /// Recheck original service authority independently from the native permit.
    /// The permit pins prospective owner keys and roles; these signed original
    /// enrollments supply the actual namespace/grant and context bindings.
    fn check_selected_original_services(&self) -> Result<bool> {
        self.selected_original_service_authority()
            .map(|(selected, _)| selected)
    }

    fn selected_original_service_authority(
        &self,
    ) -> Result<(bool, Option<cec_core::pndr_s28_grant::AuthoritySummary>)> {
        let descriptor = self.genesis.ledger().descriptor();
        let value: serde_json::Value =
            serde_json::from_slice(descriptor.bytes()).map_err(|_| WalletError::Network)?;
        let s10 = value["schema_version"] == "cec-network-nam-s10-local-v1";
        let s12 = value["schema_version"] == "cec-network-nam-s12-local-v1";
        let s06 = value["schema_version"] == "cec-network-dpos-s06-local-v3";
        let b04 = descriptor.dpos_b04_local();
        let b06 = descriptor.dpos_b06_local();
        let s02 = descriptor.dpos_s02_candidate();
        let swaps_s04 = value["schema_version"] == "cec-network-swaps-s04-local-v1";
        let swaps_s05 = value["schema_version"] == "cec-network-swaps-s05-local-v1";
        let swaps_s08 = value["schema_version"] == "cec-network-swaps-s08-local-v1";
        let swaps_s09 = value["schema_version"] == "cec-network-swaps-s09-local-v1";
        let swaps_s18 = value["schema_version"] == "cec-network-swaps-s18-local-v1";
        let swaps_s07 = value["schema_version"] == "cec-network-swaps-s07-local-v1";
        let swaps_s06 = value["schema_version"] == "cec-network-swaps-s06-local-v1";
        let p7 = value["schema_version"] == "cec-network-dpos-s05-p7-local-v1";
        let p9 = value["schema_version"] == "cec-network-dpos-s05-p9-local-v1";
        let p10 = value["schema_version"] == "cec-network-dpos-s05-p10-local-v1";
        let p11 = value["schema_version"] == "cec-network-dpos-s05-p11-local-v1";
        let recovery = p10
            || p11
            || s02
            || s12
            || s06
            || b04
            || b06
            || swaps_s04
            || swaps_s05
            || swaps_s06
            || swaps_s08
            || swaps_s09
            || swaps_s18
            || swaps_s07;
        if !s10
            && !p7
            && !p9
            && !s02
            && !recovery
            && value["schema_version"] != "cec-network-dpos-s05-p6-local-v1"
        {
            return Ok((false, None));
        }
        if !cfg!(feature = "pndr-local-network-candidate")
            || !descriptor.network_admission_allowed()
            || self.config.archive_codec != ArchiveCodec::DposI5LocalV1
            || self.config.replacement_bootstrap.is_some()
            || self.config.directory_floor.is_some()
            || s02 && self.protected.is_none()
        {
            return Err(WalletError::Network);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = if swaps_s18 {
            cec_core::pndr_swaps_s18_binding::verify(&permit.manifest()["pndr_binding"])
        } else if swaps_s08 {
            cec_core::pndr_swaps_s08_binding::verify(&permit.manifest()["pndr_binding"])
        } else if swaps_s09 {
            cec_core::pndr_swaps_s09_binding::verify(&permit.manifest()["pndr_binding"])
        } else if swaps_s07 {
            cec_core::pndr_swaps_s07_binding::verify(&permit.manifest()["pndr_binding"])
        } else if swaps_s06 {
            cec_core::pndr_swaps_s06_binding::verify(&permit.manifest()["pndr_binding"])
        } else if swaps_s05 {
            cec_core::pndr_swaps_s05_binding::verify(&permit.manifest()["pndr_binding"])
        } else if swaps_s04 {
            cec_core::pndr_swaps_s04_binding::verify(&permit.manifest()["pndr_binding"])
        } else if b04 {
            cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
        } else if b06 {
            cec_core::pndr_dpos_b06_binding::verify(&permit.manifest()["pndr_binding"])
        } else if s02 {
            cec_core::pndr_dpos_s02_binding::verify_manifest(permit.manifest())
        } else if s06 {
            cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"])
        } else if s12 {
            cec_core::pndr_nam_s12_binding::verify(&permit.manifest()["pndr_binding"])
        } else if s10 {
            cec_core::pndr_nam_s10_binding::verify(&permit.manifest()["pndr_binding"])
        } else if p11 {
            cec_core::pndr_p11_binding::verify(&permit.manifest()["pndr_binding"])
        } else if p10 {
            cec_core::pndr_p10_binding::verify(&permit.manifest()["pndr_binding"])
        } else if p9 {
            cec_core::pndr_p9_binding::verify(&permit.manifest()["pndr_binding"])
        } else if p7 {
            cec_core::pndr_p7_binding::verify(&permit.manifest()["pndr_binding"])
        } else {
            cec_core::pndr_p6_binding::verify(&permit.manifest()["pndr_binding"])
        }
        .map_err(|_| WalletError::Network)?;
        let s10_root = binding
            .owners
            .first()
            .and_then(|o| o.endpoint_root.parent())
            .and_then(Path::to_str)
            .ok_or(WalletError::Network)?;
        let run_root = if swaps_s18 {
            if !cec_core::pndr_swaps_s18_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if swaps_s08 {
            if !cec_core::pndr_swaps_s08_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if swaps_s09 {
            if !cec_core::pndr_swaps_s09_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if swaps_s07 {
            if !cec_core::pndr_swaps_s07_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if swaps_s06 {
            if !cec_core::pndr_swaps_s06_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if swaps_s05 {
            if !cec_core::pndr_swaps_s05_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if swaps_s04 {
            if !cec_core::pndr_swaps_s04_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if b04 {
            if !cec_core::pndr_dpos_b04_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if b06 {
            if !cec_core::pndr_dpos_b06_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if s02 {
            s10_root
        } else if s06 {
            if !cec_core::pndr_dpos_s06_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if s12 {
            if !cec_core::pndr_nam_s12_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if s10 {
            if !cec_core::pndr_nam_s10_binding::is_fixture_root(Path::new(s10_root)) {
                return Err(WalletError::Network);
            }
            s10_root
        } else if p11 {
            cec_core::pndr_p11_binding::RUN_ROOT
        } else if p10 {
            cec_core::pndr_p10_binding::RUN_ROOT
        } else if p9 {
            cec_core::pndr_p9_binding::RUN_ROOT
        } else if p7 {
            cec_core::pndr_p7_binding::RUN_ROOT
        } else {
            cec_core::pndr_p6_binding::RUN_ROOT
        };
        let selected = binding
            .owners
            .iter()
            .find(|owner| owner.endpoint_root == self.config.endpoint_root)
            .ok_or(WalletError::Network)?;
        if recovery && self.config.current_local_plan.is_none() {
            let layout = recovery_same_pair_restore_layout;
            let restored = layout(
                &self.config.original,
                &self.config.endpoint_root,
                &self.config.writer_context,
                &self.config.owner_root,
            )
            .ok_or(WalletError::Network)?;
            let original = self.original()?;
            let context = self.genesis.ledger().context();
            if original.0[..128]
                != [
                    context.network,
                    context.config,
                    context.profile,
                    self.genesis.ledger().genesis_hash(),
                ]
                .concat()
            {
                return Err(WalletError::Network);
            }
            let raw_history = self.read_record(
                &restored_service_inputs(&restored).join("history-trust"),
                crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
            )?;
            let (helper_path, helper_sha256) = if is_shared_destination(&restored) {
                let saved = crate::pndr_owner_restore::decode_protected_wallet_history(
                    &raw_history,
                    &original.0,
                )?;
                (saved.history_helper_path, saved.history_helper_sha256_hex)
            } else {
                let saved =
                    crate::pndr_owner_restore::RecoveryProfile::from_destination(&restored)?
                        .history(&raw_history, &original.0)?;
                (saved.history_helper_path, saved.history_helper_sha256_hex)
            };
            if self.config.history_helper.path != helper_path
                || hex::encode(self.config.history_helper.sha256) != helper_sha256
            {
                return Err(WalletError::Network);
            }
            self.check_selected_service_worker_pins(&binding)
                .inspect_err(|error| {
                    eprintln!("PNDR_OWNER_CONFIG stage=SERVICE_WORKER_PINS class={error}");
                })?;
            // The separate restored capacity check authenticates imported kit,
            // original grants and actual FENCE/current writer. No old owner path
            // is reopened, and this service selection grants no financial proof.
            return self.current_local_capacity().map(|selected| (selected, None));
        }
        if p9 || p10 || p11 {
            let receive =
                self.read_record(&selected.owner_root.join("receive-key.cipher"), 65536)?;
            let route = <Id>::from(Sha256::digest(receive.as_slice()));
            if !original_operator_self_route(
                &self.config.recipients,
                &selected.owner_root,
                &selected.endpoint_root,
                route,
            ) {
                return Err(WalletError::Network);
            }
        }
        let original = self.original()?;
        let c = self.genesis.ledger().context();
        let expected_context = [
            c.network,
            c.config,
            c.profile,
            self.genesis.ledger().genesis_hash(),
        ]
        .concat();
        let s08 = cec_core::pndr_wallet_s08_binding::is_fixture_root(Path::new(run_root));
        let retained_fixture_writer = cec_core::pndr_dpos_s06_binding::is_financial_fixture_root(Path::new(run_root))
            && self.protected.is_some()
            && self.config.owner_root == selected.owner_root
            && self.config.writer_context == selected.owner_root.join("writer-context");
        let expected_plan = if b04 {
            let role = self
                .config
                .endpoint_root
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or(WalletError::Network)?;
            Path::new(run_root).join(format!("provider-setup-plan-{role}"))
        } else if s08
            || s02
            || cec_core::pndr_dpos_b06_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_s09_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_s10_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_s05b_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_gui_s11_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_s07r1_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_w06_s10_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_w06_s06_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_w06_s06_r2_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_w06_s09_binding::is_fixture_root(Path::new(run_root))
            || cec_core::pndr_wallet_s01b_binding::is_fixture_root(Path::new(run_root))
        {
            Path::new(run_root).join("provider-setup-plan-p")
        } else if cec_core::pndr_s28_grant::WALLET_W03_S07_ROOTS
            .iter()
            .chain(cec_core::pndr_s28_grant::WALLET_W03_S08_ROOTS.iter())
            .any(|root| Path::new(run_root) == Path::new(root))
        {
            let role = selected
                .endpoint_root
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(WalletError::Network)?;
            if !matches!(role, "p" | "q") {
                return Err(WalletError::Network);
            }
            Path::new(run_root).join(format!("provider-setup-plan-{role}"))
        } else {
            Path::new(run_root).join("provider-setup-plan")
        };
        if self.config.original != selected.owner_root.join("original")
            || self.config.recovery_backend != selected.owner_root.join("recovery-backend")
            || self.config.sender_key_cipher != selected.owner_root.join("change-key.cipher")
            || self.config.receive_enrollment
                != selected.endpoint_root.join("own-receive-enrollment")
            || (!retained_fixture_writer && self.config.writer_context
                != if s08 {
                    selected.owner_root.join("writer-context")
                } else {
                    selected.endpoint_root.join("writer-context")
                })
            || ![
                ("own-receive-original", "receive-key.cipher"),
                ("sender-original", "change-key.cipher"),
            ]
            .into_iter()
            .any(|(discovery, key)| {
                self.config.discovery_original == selected.endpoint_root.join(discovery)
                    && self.config.discovery_key_cipher == selected.owner_root.join(key)
            })
            || (self.config.owner_root.as_os_str() != selected.owner_root.as_os_str()
                && (s02 || self.config.owner_root.as_os_str() != Path::new(run_root).as_os_str()))
            || self
                .config
                .current_local_plan
                .as_ref()
                .is_none_or(|plan| plan.path != expected_plan)
        {
            eprintln!("PNDR_OWNER_CONFIG stage=ORIGINAL_SERVICE_LAYOUT reason=OWNER_BINDING");
            return Err(WalletError::Network);
        }
        let secrets = self.read_record(&selected.owner_root.join("setup-secrets"), 224)?;
        if secrets.len() != 224 {
            return Err(WalletError::Artifact);
        }
        let secret = crate::nam_spending_secret(
            secrets[..32]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        )?;
        let owner = cec_nam::note::FieldBytes::from_field(
            cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
        )
        .bytes();
        let expected_context: [u8; 128] = expected_context
            .try_into()
            .map_err(|_| WalletError::Network)?;
        binding
            .original_owner(
                &self.config.endpoint_root,
                owner,
                &original.0,
                &expected_context,
            )
            .map_err(|_| WalletError::Network)?;
        self.check_selected_service_worker_pins(&binding)
            .inspect_err(|error| {
                eprintln!("PNDR_OWNER_CONFIG stage=SERVICE_WORKER_PINS class={error}");
            })?;
        let enrollment = self.original_enrollment()?;
        let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
        if pair.capacity.identity() != binding.capacity || pair.original != original.0 {
            return Err(WalletError::Network);
        }
        if crate::receiver_endpoint::operational_owner(&self.config.owner_root) {
            let evidence = self.operational_receiver_proof().ok_or(WalletError::RecoveryGuarded)?;
            if evidence.expected.original != original.0 || evidence.enrollment()? != enrollment.as_slice() {
                return Err(WalletError::RecoveryGuarded);
            }
            let authority = cec_core::pndr_s28_grant::verify_dpos_receiver_endpoint_evidence(
                &evidence.bytes, &evidence.expected,
            ).map_err(|_| WalletError::RecoveryGuarded)?;
            if !within_half_open_provider_term(self.config.required_until, authority.max_funded_until) {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok((true, Some(authority)));
        }
        let kit = self.read_record(&selected.endpoint_root.join("original-recovery-kit"), 16384)
            .inspect_err(|error| eprintln!("PNDR_OWNER_CONFIG stage=ORIGINAL_ARCHIVE_AUTHORITY reason=RECOVERY_KIT_READ class={error}"))?;
        let a = self.read_record(&selected.endpoint_root.join("sa/config"), 16384)?;
        let b = self.read_record(&selected.endpoint_root.join("sb/config"), 16384)?;
        let authority = cec_core::pndr_s28_grant::verify_local_archive_authority(
            &original.0,
            &enrollment,
            &kit,
            [&a, &b],
            binding.capacity,
        )
        .map_err(|_| WalletError::Artifact)?;
        if [
            cec_core::pndr_dpos_s06_binding::GUI_S03_R1_ROOT,
            cec_core::pndr_dpos_s06_binding::GUI_S04_R1_ROOT,
            cec_core::pndr_dpos_s06_binding::GUI_S05_R1_ROOT,
            cec_core::pndr_dpos_s06_binding::GUI_S05_R2_ROOT,
            cec_core::pndr_dpos_s06_binding::GUI_S05_R3_ROOT,
            cec_core::pndr_dpos_s06_binding::GUI_S07_R1_ROOT,
            cec_core::pndr_dpos_s06_binding::GUI_S07_R2_ROOT,
            cec_core::pndr_dpos_s06_binding::GUI_S07_R3_ROOT,
            cec_core::pndr_dpos_s06_binding::GUI_S18_R1_ROOT,
            cec_core::pndr_wallet_gui_s25_binding::RUN_ROOT,
            cec_core::pndr_wallet_installed_binding::RUN_ROOT,
        ].contains(&run_root)
            && self.config.required_until > authority.max_funded_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok((true, Some(authority)))
    }

    /// The ordinary desktop's startup clock bounds opening only. The exact
    /// selected original provider grants bound subsequent protected work.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn gui_swap_service_deadline(&self) -> Result<Instant> {
        if self.protected.is_none()
            || !self.genesis.ledger().descriptor().swaps_s09_local()
            || self.config.owner_root
                != Path::new(cec_core::pndr_swaps_s09_binding::GUI_S09_ROOT).join("w/q/account")
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let (_, authority) = self.selected_original_service_authority()?;
        let authority = authority.ok_or(WalletError::RecoveryGuarded)?;
        self.resident_service_deadline(authority)
    }

    /// Use only the protected receiver projection for the recovered actor.
    /// Its configured term has already been checked against the original kit.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn gui_s25_recovered_service_deadline(&self) -> Result<Instant> {
        use cec_core::{
            pndr_s28_grant::verify_dpos_receiver_endpoint_evidence,
            pndr_wallet_gui_s25_binding as s25,
        };
        if !self.gui_s25_recovered_history()
            || self.config.archive_codec != ArchiveCodec::DposI5LocalV1
            || self.config.current_local_plan.is_some()
            || self.config.replacement_bootstrap.is_some()
            || self.config.clock.as_os_str() != Path::new(s25::RUN_ROOT).join("clock").as_os_str()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let evidence = self
            .receiver_evidence
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let authority = verify_dpos_receiver_endpoint_evidence(&evidence.bytes, &evidence.expected)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if !within_half_open_provider_term(self.config.required_until, authority.max_funded_until) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.resident_service_deadline(authority)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn resident_service_deadline(
        &self,
        authority: cec_core::pndr_s28_grant::AuthoritySummary,
    ) -> Result<Instant> {
        let now = Instant::now();
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| WalletError::RecoveryGuarded)?
            .as_secs();
        resident_service_deadline_at(
            authority,
            self.config.required_until,
            self.trusted_now()?,
            wall,
            now,
        )
    }
    /// Require the additional audit. Ordinary archives execute the enrolled
    /// primary; only checked operational reader adoption can change execution
    /// attribution while preserving its enrollment and marker identity.
    pub(crate) fn with_supplemental_archive_verifier(
        mut self,
        verifier: WorkerPin,
    ) -> Result<Self> {
        if self.supplemental_archive_verifier.is_some()
            || verifier.sha256 == self.config.archive_verifier.sha256
        {
            return Err(WalletError::Request);
        }
        verifier.open()?;
        if let Some(extension) = self.genesis.operational_extension() {
            let raw = read(
                &Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT).join(
                    cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected()
                        .map_err(|_| WalletError::RecoveryGuarded)?
                        .reader_adoption,
                ),
                16384,
            )?;
            let adoption =
                cec_core::pndr_swaps_s08_extension::VerifiedReaderAdoption::verify(&raw, extension)
                    .map_err(|_| WalletError::Artifact)?;
            reader_adoption_pins(
                &adoption,
                extension,
                self.config.archive_verifier.sha256,
                verifier.sha256,
            )?;
            adoption
                .check_original(&self.original()?.0)
                .map_err(|_| WalletError::Network)?;
            adoption
                .check_current()
                .map_err(|_| WalletError::Artifact)?;
            self.reader_adoption = Some(adoption);
        }
        self.supplemental_archive_verifier = Some(verifier);
        Ok(self)
    }
    pub(crate) fn send_publication_bound(&self) -> usize {
        S28Local::MAX_SEND_PUBLICATIONS
    }
    pub(crate) fn new(
        config: OwnerServiceConfig,
        genesis: Arc<ApplicationGenesis>,
    ) -> Result<Self> {
        Self::new_inner(config, genesis, None)
    }

    pub(crate) fn new_protected(
        config: OwnerServiceConfig,
        genesis: Arc<ApplicationGenesis>,
        custody: SelectedServiceCustody,
    ) -> Result<Self> {
        Self::new_inner(config, genesis, Some(custody))
    }

    fn new_inner(
        config: OwnerServiceConfig,
        genesis: Arc<ApplicationGenesis>,
        custody: Option<SelectedServiceCustody>,
    ) -> Result<Self> {
        let receiver_evidence = if let Some(custody) = &custody {
            if crate::receiver_endpoint::operational_owner(custody.records.root()) {
                let original = read_service_record(
                    Some(&ProtectedServiceState {
                        financial_identity: custody.financial_identity.clone(),
                        records: custody.records.clone(),
                        encrypted_paths: custody.encrypted_paths.clone(),
                        public_paths: BTreeSet::new(),
                    }),
                    &config.original,
                    160,
                )?;
                Some(crate::receiver_endpoint::reopen_custody(
                    &custody.records,
                    Sha256::digest(original.as_slice()).into(),
                )?)
            } else if crate::receiver_endpoint::selected(custody.records.root()) {
                if let Some(endpoint) = crate::receiver_endpoint::installed_recovery_endpoint(custody.records.root())
                    && (config.endpoint_root.as_os_str() != endpoint.as_os_str()
                        || config.original != custody.records.root().join("owner/original"))
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                let original = read_service_record(
                    Some(&ProtectedServiceState {
                        financial_identity: custody.financial_identity.clone(),
                        records: custody.records.clone(),
                        encrypted_paths: custody.encrypted_paths.clone(),
                        public_paths: BTreeSet::new(),
                    }),
                    &config.original,
                    160,
                )?;
                let original = original
                    .as_slice()
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?;
                let kit_path = config
                    .original
                    .parent()
                    .ok_or(WalletError::Permissions)?
                    .join("service-recovery");
                let kit = crate::private_authority_store::read_selected_protected(
                    &kit_path,
                    16384,
                    &custody.records,
                )
                .map_err(|_| WalletError::RecoveryGuarded)?
                .ok_or(WalletError::RecoveryGuarded)?;
                Some(
                    crate::receiver_endpoint::reopen(&custody.records, &original, &kit)?
                        .ok_or(WalletError::RecoveryGuarded)?,
                )
            } else {
                None
            }
        } else {
            None
        };
        let (protected, archive) = match custody {
            Some(custody) => {
                // The owner-local original is an encrypted selected record.
                // External signed service state can instead live only in the
                // admitted isolated tmpfs used by the actual service fixture.
                if !custody.encrypted_paths.contains(&config.original) {
                    return Err(WalletError::RecoveryGuarded);
                }
                for path in [
                    &config.receive_enrollment,
                    &config.writer_context,
                    &config.endpoint_root.join("enrollment"),
                ] {
                    if !custody.encrypted_paths.contains(path)
                        && !installed_provider_projection(&config.owner_root, path)
                    {
                        crate::protected_worker::require_tmpfs(
                            path.parent().ok_or(WalletError::Permissions)?,
                        )?;
                    }
                }
                let mut public_paths: BTreeSet<PathBuf> = [
                    config.clock.clone(),
                    config.engine_genesis.clone(),
                    config.history_blocks.clone(),
                    config.public_pages.clone(),
                    config.sender_key_cipher.clone(),
                    config.discovery_key_cipher.clone(),
                ]
                .into_iter()
                .collect();
                public_paths.extend(config.recipients.values().map(|r| r.key_cipher.clone()));
                // Public signed takeover certificate; current capacity parsing
                // independently authenticates its original pair and FENCE.
                public_paths.insert(
                    Path::new(cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT)
                        .join("same-pair-fence"),
                );
                if let Some(fence) = protected_restore_fence_path(
                    &config.original,
                    &config.endpoint_root,
                    &config.writer_context,
                    &config.owner_root,
                ) {
                    public_paths.insert(fence);
                }
                let verifier_root = service_workspace(&config.owner_root, "selected-import-verifier")?;
                let import_verifier = cec_abci::pndr_archive::Verifier::pin(
                    &config.archive_verifier.path,
                    config.archive_verifier.sha256,
                    &verifier_root,
                    60,
                )
                .and_then(|v| {
                    v.with_public_dependency(
                        &config.history_helper.path,
                        config.history_helper.sha256,
                    )
                })
                .and_then(|v| {
                    v.with_public_dependency(&config.engine_genesis, genesis.engine_sha256())
                })
                .and_then(|v| {
                    let descriptor = genesis.ledger().descriptor();
                    if descriptor.dpos_s02_candidate() {
                        v.with_s02_contribution_scratch(descriptor)
                    } else {
                        Ok(v.with_wallet_financial_scratch(descriptor))
                    }
                })
                .map_err(|_| WalletError::RecoveryGuarded)?;
                let marker = custody.records.vault_id();
                let archive = PinnedArchiveWorker::pin_protected(
                    &config.archive_worker.path,
                    config.archive_worker.sha256,
                    &config.endpoint_root,
                )?
                .select_protected_backend(custody.backend)?
                .select_protected_archive_identity(custody.financial_identity.clone())?
                .select_protected_import_verifier(Arc::new(import_verifier), marker)?;
                (
                    Some(ProtectedServiceState {
                        financial_identity: custody.financial_identity,
                        records: custody.records,
                        encrypted_paths: custody.encrypted_paths,
                        public_paths,
                    }),
                    archive,
                )
            }
            None => {
                for path in [&config.owner_root, &config.original, &config.writer_context] {
                    crate::secret_store::refuse_managed(path)?;
                }
                (
                    None,
                    PinnedArchiveWorker::pin(
                        &config.archive_worker.path,
                        config.archive_worker.sha256,
                    )?,
                )
            }
        };
        let record = |path: &Path, max: usize| read_service_record(protected.as_ref(), path, max);
        private_directory(&config.owner_root)?;
        private_directory(&config.endpoint_root)?;
        if config.required_until == 0
            || [
                &config.original,
                &config.receive_enrollment,
                &config.writer_context,
                &config.recovery_backend,
                &config.clock,
                &config.sender_key_cipher,
                &config.discovery_original,
                &config.discovery_key_cipher,
                &config.engine_genesis,
                &config.history_blocks,
                &config.public_pages,
            ]
            .iter()
            .any(|path| {
                !path.is_absolute()
                    || path.components().any(|part| {
                        matches!(
                            part,
                            std::path::Component::ParentDir | std::path::Component::CurDir
                        )
                    })
            })
        {
            return Err(WalletError::Request);
        }
        if config.recipients.len() > cec_nam::note::OUTPUTS {
            return Err(WalletError::Limit);
        }
        for (route, recipient) in &config.recipients {
            if *route == [0; 32]
                || [&recipient.enrollment, &recipient.key_cipher]
                    .iter()
                    .any(|path| {
                        !path.is_absolute()
                            || path.components().any(|part| {
                                matches!(
                                    part,
                                    std::path::Component::ParentDir | std::path::Component::CurDir
                                )
                            })
                    })
            {
                return Err(WalletError::Request);
            }
            let key = record(&recipient.key_cipher, 65536)?;
            if <Id>::from(Sha256::digest(key.as_slice())) != *route {
                return Err(WalletError::Artifact);
            }
            let base = if let Some(evidence) = &receiver_evidence {
                evidence.verify()?;
                Zeroizing::new(evidence.enrollment()?.to_vec())
            } else {
                record(&config.endpoint_root.join("enrollment"), 16384)?
            };
            let enrolled = record(&recipient.enrollment, 16384)?;
            let (base_pair, _, base_sender) = guarded(protection::enrollment_context(&base))?;
            let (pair, _, sender) = guarded(protection::enrollment_context(&enrolled))?;
            if pair != base_pair || base_sender != sender {
                return Err(WalletError::Network);
            }
        }
        let envelope =
            PinnedWorker::pin(&config.envelope_worker.path, config.envelope_worker.sha256)
                .map_err(|_| WalletError::Artifact)?;
        config.archive_verifier.open()?;
        config.provider_worker.open()?;
        match (&config.current_discovery_worker, &config.directory_floor) {
            (Some(worker), Some(floor)) if config.replacement_bootstrap.is_some() => {
                worker.open()?;
                record(floor, 32_768)?;
            }
            (Some(worker), None) if config.replacement_bootstrap.is_none() => {
                worker.open()?;
            }
            (None, None) => (),
            _ => return Err(WalletError::Request),
        }
        config.history_helper.open()?;
        let archive = if let Some(evidence) = &receiver_evidence {
            archive.select_receiver_endpoint_evidence(evidence.clone())?
        } else {
            archive
        };
        #[cfg(feature = "pndr-local-network-candidate")]
        let archive = if cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(&config.owner_root) {
            use cec_core::pndr_wallet_gui_s25_binding as s25;
            let permit = genesis.ledger().descriptor().local_pndr_authorization().ok_or(WalletError::Network)?;
            let binding = s25::verify_manifest(permit.manifest()).map_err(|_| WalletError::Network)?;
            let writer = &binding.workers["archive"];
            let reader = &binding.workers["receiver_archive_opener"];
            if binding.owners[1].endpoint_root != config.endpoint_root
                || writer.path != config.archive_worker.path
                || writer.sha256 != config.archive_worker.sha256
                || config.archive_codec != ArchiveCodec::DposI5LocalV1
            {
                return Err(WalletError::RecoveryGuarded);
            }
            archive.select_gui_s25_sender_opener(&reader.path, reader.sha256, &config.owner_root)?
        } else {
            archive
        };
        let services = Self {
            receiver_evidence,
            config,
            genesis,
            archive,
            envelope,
            supplemental_archive_verifier: None,
            reviewed_change: false,
            pinned_writer: None,
            enrolled_protection_assurance: None,
            protected,
            reader_adoption: None,
            #[cfg(feature = "pndr-local-network-candidate")]
            gui_s18_receiver_discovery: None,
            #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
            s22_initial_funding: None,
        };
        let original = services.original()?;
        let own_receiving = services.read_record(&services.config.receive_enrollment, 16384)?;
        let (own_sender, _, _) = guarded(protection::enrollment_context(&own_receiving))?;
        let outgoing = if services.nam_restored_source()?.is_some() {
            services
                .selection()?
                .ok_or(WalletError::RecoveryGuarded)?
                .original_enrollment
        } else {
            services.enrollment()?.to_vec()
        };
        let (outgoing_sender, _, _) = guarded(protection::enrollment_context(&outgoing))?;
        let mut own = pndr_recovery::Decoder::new(&own_receiving);
        if own.take(10)? != b"PNDRS17EN\x01" {
            return Err(WalletError::Artifact);
        }
        own.blob(4096)?;
        let own_recipient = cec_core::pndr_publication::Pair::parse_any(own.blob(4096)?)
            .map_err(|_| WalletError::Network)?;
        if own_sender != outgoing_sender
            || own_sender.original != original.0
            || own_recipient.original != original.0
        {
            eprintln!("PNDR_OWNER_CONFIG stage=ENROLLMENT_JOIN reason=ORIGINAL_PAIR");
            return Err(WalletError::Network);
        }
        if services.config.current_discovery_worker.is_some()
            && services.config.replacement_bootstrap.is_none()
            && !services.current_nam_own_receive().inspect_err(|error| {
                eprintln!("PNDR_OWNER_CONFIG stage=OWN_RECEIVE class={error}");
            })?
        {
            return Err(WalletError::Request);
        }
        Ok(services)
    }

    #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub(crate) fn with_s22_initial_funding(
        mut self,
        config: &crate::pndr_owner_runtime::OwnerRuntimeConfig,
        pin: &crate::pndr_owner_runtime::PinnedFile,
        context: &cec_crypto::pndr_contacts::RequestContext,
    ) -> Result<Self> {
        use cec_core::{
            pndr_dpos_s06_binding as route, pndr_wallet_gui_s25_binding as s25,
            pndr_wallet_installed_binding as operational,
        };
        use cec_crypto::{pndr_contacts::ContactPublicKey, pndr_nd1::{Context, Purpose}};
        use crate::pndr_owner_runtime::s22_funding::{
            BODY_FILE, CheckedInitialFunding, INITIAL_ACTION_SECONDS, SIGNATURE_FILE,
            validate_s25_selection_qualification, validate_selection_qualification,
        };
        let descriptor = self.genesis.ledger().descriptor();
        let permit = descriptor.local_pndr_authorization()
            .ok_or(WalletError::Network)?.manifest();
        let is_s25 = permit["schema_version"] == s25::AUTHORIZATION_SCHEMA;
        let is_operational = permit["schema_version"] == operational::AUTHORIZATION_SCHEMA;
        let run = Path::new(if is_operational {
            operational::RUN_ROOT
        } else if is_s25 {
            s25::RUN_ROOT
        } else {
            route::GUI_S18_R1_ROOT
        });
        let expected_p = route::financial_owner_root(run, "p");
        if config.owner_root != expected_p
            || pin.path != run.join(BODY_FILE)
            || self.config.replacement_bootstrap.is_some()
            || self.protected.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let digest = |raw: &[u8]| -> Id { Sha256::digest(raw).into() };
        let binding = &permit["pndr_binding"];
        if binding["runtime_roles"]["p"] != "ordinary"
            || (!is_s25 && !is_operational
                && (permit["schema_version"] != route::GUI_S18_AUTHORIZATION_SCHEMA
                    || binding["schema_version"] != route::GUI_S18_R1_BINDING_SCHEMA))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let binding = if is_operational {
            operational::verify_manifest(permit)
        } else if is_s25 {
            s25::verify_manifest(permit)
        } else {
            route::verify(binding)
        }
        .map_err(|_| WalletError::Network)?;
        let selection = read(&run.join("selection.json"), 1024 * 1024)?;
        let selected: serde_json::Value = serde_json::from_slice(&selection)
            .map_err(|_| WalletError::Artifact)?;
        let installation = read(&run.join("public-retained/installation.json"), 65536)?;
        let installed: serde_json::Value = serde_json::from_slice(&installation)
            .map_err(|_| WalletError::Artifact)?;
        let initial_action_seconds = if is_operational {
            use crate::pndr_owner_runtime::s22_funding::PAYER_ACTION_SECONDS;
            let directory = run.join("public-retained");
            private_directory(&directory)?;
            let bootstrap = crate::pndr_owner_setup::read(
                &directory.join("pndr-local-authorization.json"), 262_144,
            )?;
            let authorized = cec_core::cj::encode(permit).map_err(|_| WalletError::Artifact)?;
            let instance = selected["instance_id_hex"].as_str().ok_or(WalletError::Artifact)?;
            let instance_id = cec_api::id(instance).map_err(|_| WalletError::Artifact)?;
            let payer = &binding.owners[0];
            if !descriptor.dpos_s06_local()
                || !descriptor.network_admission_allowed()
                || bootstrap.as_slice() != authorized
                || selected["schema"] != "cec-wallet-installed-local-selection-v1"
                || selected["fixture"].as_str() != Some(operational::RUN_ROOT)
                || instance_id == [0; 32] || hex::encode(instance_id) != instance
                || installed["instance_id_hex"].as_str() != Some(instance)
                || selected["funding_authorized"].as_bool() != Some(true)
                || selected["initial_action_seconds"].as_u64() != Some(INITIAL_ACTION_SECONDS)
                || selected["funded_seconds"].as_u64() != Some(PAYER_ACTION_SECONDS)
                || selected["amounts"]["funding_atoms"].as_u64() != Some(50)
                || selected["amounts"]["funding_fee_atoms"].as_u64() != Some(1)
                || installed["bootstrap_permit_sha256"] != hex::encode(digest(&bootstrap))
                || installed["initial_action_seconds"].as_u64() != Some(INITIAL_ACTION_SECONDS)
                || installed["history_helper"] != selected["history_helper"]
                || config.owner_root.as_os_str() != payer.owner_root.as_os_str()
                || config.services.endpoint_root.as_os_str() != payer.endpoint_root.as_os_str()
                || self.config.owner_root.as_os_str() != payer.owner_root.as_os_str()
                || self.config.endpoint_root.as_os_str() != payer.endpoint_root.as_os_str()
                || pin.path.as_os_str() != run.join(BODY_FILE).as_os_str()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            INITIAL_ACTION_SECONDS
        } else if is_s25 {
            let profile = s25::initial_action_profile(permit).map_err(|_| WalletError::Network)?;
            let qualified = validate_s25_selection_qualification(&selected["qualification"])?;
            if !descriptor.network_admission_allowed()
                || qualified != profile
                || selected["fixture"].as_str() != Some(s25::RUN_ROOT)
                || config.owner_root.as_os_str() != expected_p.as_os_str()
                || pin.path.as_os_str() != run.join(BODY_FILE).as_os_str()
                || binding.owners[0].owner_root.as_os_str() != expected_p.as_os_str()
                || config.services.endpoint_root.as_os_str()
                    != binding.owners[0].endpoint_root.as_os_str()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            profile.seconds()
        } else {
            validate_selection_qualification(&selected["qualification"])?;
            INITIAL_ACTION_SECONDS
        };
        let body = read(&pin.path, 8192)?;
        if hex::encode(digest(&body)) != pin.sha256_hex {
            return Err(WalletError::Artifact);
        }
        let signature = read(&run.join(SIGNATURE_FILE), 64)?;
        let checked = CheckedInitialFunding::verify(
            &body,
            &signature,
            binding.owners[1].owner_key,
            digest(&selection),
            digest(&installation),
            binding.owners[0].owner_key,
            &self.original()?.0,
            context,
            config.services.required_until,
            initial_action_seconds,
        )?;
        let terms = checked.terms();
        let expected_schema = if is_operational {
            "cec-isolated-linux-operational-installation-v1"
        } else {
            "cec-isolated-linux-managed-installation-v2"
        };
        if installed["schema"] != expected_schema
            || installed["clock_seconds"] != terms.origin
            || installed["funded_until"] != terms.required_until
            || installed["admission_public_key"] != hex::encode(binding.owners[1].owner_key)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if is_s25 {
            let bootstrap = cec_core::cj::encode(permit).map_err(|_| WalletError::Artifact)?;
            if installed["bootstrap_permit_sha256"] != hex::encode(digest(&bootstrap))
                || installed["initial_action_seconds"].as_u64() != Some(initial_action_seconds)
                || binding.owners.iter().any(|owner| owner.owner_key == terms.q_destination)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if is_operational && binding.owners.iter().any(|owner| owner.owner_key == terms.q_destination) {
            return Err(WalletError::RecoveryGuarded);
        }
        crate::installed_setup::verify_managed_funding_recipient(
            run,
            terms.installation,
            binding.owners[1].owner_key,
            terms.q_destination,
            terms.q_root,
            terms.required_until,
        )?;
        let provider = self.selected_original_service_authority()?.1
            .ok_or(WalletError::RecoveryGuarded)?;
        let now = self.trusted_now()?;
        checked.check_horizon(now, provider.max_funded_until)?;
        let delivery = |role| Context::new(
            context.network, context.config, context.profile, context.genesis,
            Purpose::Delivery, role, 1,
        ).map_err(|_| WalletError::Artifact);
        let package = read(&run.join("exchange/receiving-share.bin"), 32768)?;
        let q = crate::native_share::verify_complete_receiving(
            &package,
            ContactPublicKey::parse(terms.q_root).map_err(|_| WalletError::Artifact)?,
            &delivery(1)?,
            terms.q_destination,
            now,
        ).map_err(|_| WalletError::RecoveryGuarded)?;
        let q = q.receiving();
        let change = self.native_change_bundle()?;
        let p = crate::pndr_send_contact::CheckedReceivingPolicy::verify(
            &change,
            cec_api::id(&config.own_change_root_hex).map_err(|_| WalletError::Artifact)?,
            &delivery(2)?,
            now,
        )?;
        if digest(&package) != terms.q_package
            || digest(q.signed_bundle()) != terms.q_signed
            || q.bundle_id() != terms.q_bundle
            || q.generation() != 1
            || q.policy_commitment() != terms.q_policy
            || q.valid_until() != terms.required_until
            || digest(&change) != terms.p_change_signed
            || p.bundle_id() != terms.p_change_bundle
            || p.generation() != 1
            || p.policy_commitment() != terms.p_change_policy
            || p.destination() != terms.p_owner
            || p.valid_until() != terms.payer_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.s22_initial_funding = Some(checked);
        Ok(self)
    }

    #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub(crate) fn has_s22_funding(&self) -> bool {
        self.s22_initial_funding.is_some()
    }

    #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub(crate) fn check_s22_funding_confirm(
        &self,
        command: &str,
        quote: &crate::pndr_api::Quote,
        now: u64,
    ) -> Result<()> {
        if let Some(mandate) = &self.s22_initial_funding {
            mandate.check_confirm(command, quote, now)?;
        }
        Ok(())
    }

    fn effective_service_until(
        &self,
        wallet: Option<&mut WalletV2>,
        request: &SendRequestData,
    ) -> Result<u64> {
        #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
        if let Some(mandate) = &self.s22_initial_funding {
            let operation = wallet
                .ok_or(WalletError::RecoveryGuarded)?
                .store
                .pndr_workflow_native_operation(request.command)?
                .ok_or(WalletError::RecoveryGuarded)?;
            return mandate.effective_until(request, &operation, self.trusted_now()?);
        }
        let _ = (wallet, request);
        Ok(self.config.required_until)
    }

    pub(crate) fn genesis(&self) -> &ApplicationGenesis {
        &self.genesis
    }
    pub(crate) fn envelope_worker(&self) -> &PinnedWorker {
        &self.envelope
    }

    pub(crate) fn trusted_now(&self) -> Result<u64> {
        let raw = self.read_record(&self.config.clock, 8)?;
        let now = u64::from_be_bytes(
            raw.as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        if now == 0 {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(now)
    }

    fn original(&self) -> Result<Original> {
        let raw = self.read_record(&self.config.original, 160)?;
        let original = Original(
            raw.as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        check_protection_original(&self.genesis, &original)?;
        Ok(original)
    }

    fn enrollment(&self) -> Result<Zeroizing<Vec<u8>>> {
        match self.selection()? {
            Some(selected) => Ok(Zeroizing::new(selected.enrollment)),
            None => self.original_enrollment(),
        }
    }

    fn original_enrollment(&self) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(evidence) = &self.receiver_evidence {
            return Ok(Zeroizing::new(evidence.enrollment()?.to_vec()));
        }
        self.read_record(&self.config.endpoint_root.join("enrollment"), 16384)
    }

    pub(crate) fn selection(
        &self,
    ) -> Result<Option<crate::pndr_owner_replacement::SelectedArrangement>> {
        self.config
            .replacement_bootstrap
            .as_ref()
            .map(|bootstrap| match &self.config.directory_floor {
                Some(floor) => crate::pndr_owner_replacement::selection_with_directory_floor(
                    bootstrap,
                    &self.config.endpoint_root.join("c.sock"),
                    &self.config.clock,
                    floor,
                ),
                None => crate::pndr_owner_replacement::selection(
                    bootstrap,
                    &self.config.endpoint_root.join("c.sock"),
                    &self.config.clock,
                ),
            })
            .transpose()
    }

    fn nam_restored_source(&self) -> Result<Option<crate::pndr_owner_restore::NamHistorySourceV1>> {
        let Some(restored) = nam_restore_layout(
            &self.config.original,
            &self.config.endpoint_root,
            &self.config.writer_context,
            &self.config.owner_root,
        ) else {
            return Ok(None);
        };
        if !cfg!(feature = "pndr-local-network-candidate")
            || self.config.archive_codec != ArchiveCodec::S28LocalV1
            || self.config.current_local_plan.is_some()
            || self.config.directory_floor.is_some()
            || self.genesis.ledger().descriptor().dpos_enabled()
        {
            return Err(WalletError::Network);
        }
        let inputs = restored_service_inputs(&restored);
        if self.config.recovery_backend != inputs.join("software-backend")
            || self.config.receive_enrollment != inputs.join("enrollment")
            || self.config.sender_key_cipher != inputs.join("change-key-cipher")
            || self.config.replacement_bootstrap.as_ref()
                != Some(&inputs.join("replacement-bootstrap"))
            || ![
                ("receive-discovery", "receive-key-cipher"),
                ("change-discovery", "change-key-cipher"),
            ]
            .iter()
            .any(|(d, k)| {
                self.config.discovery_original == inputs.join(d)
                    && self.config.discovery_key_cipher == inputs.join(k)
            })
        {
            return Err(WalletError::Network);
        }
        let original = self.original()?;
        let saved = crate::pndr_owner_restore::NamHistorySourceV1::decode(
            &self.read_record(
                &inputs.join("history-trust"),
                crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
            )?,
            &original.0,
        )?;
        let trust = saved.history.initialization_trust()?;
        let descriptor = self.genesis.ledger().descriptor();
        let context = self.genesis.ledger().context();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        if original.0[..128]
            != [
                context.network,
                context.config,
                context.profile,
                self.genesis.ledger().genesis_hash(),
            ]
            .concat()
            || trust.genesis.artifact != descriptor.nam_genesis().artifact_identity()
            || trust.genesis.proof != descriptor.profile_id()
            || trust.genesis.policy != descriptor.nam_context().policy
            || trust.descriptor != cec_ledger::descriptor_digest(descriptor.bytes())
            || saved.history.source.engine_genesis_sha256_hex
                != hex::encode(self.genesis.engine_sha256())
            || saved.history.authorization()?
                != cec_core::cj::encode(permit.manifest()).map_err(|_| WalletError::Artifact)?
            || saved.history_helper_path != self.config.history_helper.path
            || saved.history_helper_sha256_hex != hex::encode(self.config.history_helper.sha256)
        {
            return Err(WalletError::Network);
        }
        let binding =
            cec_core::pndr_nam_binding::verify(&saved.binding).map_err(|_| WalletError::Network)?;
        for (role, selected) in [
            ("archive", &self.config.archive_worker),
            ("verifier", &self.config.archive_verifier),
            ("envelope", &self.config.envelope_worker),
            ("provider", &self.config.provider_worker),
        ] {
            let expected = &binding.workers[role];
            if selected.path != expected.path || selected.sha256 != expected.sha256 {
                return Err(WalletError::Artifact);
            }
        }
        if let Some(selected) = &self.config.current_discovery_worker {
            let expected = &binding.workers["current_discovery"];
            if selected.path != expected.path || selected.sha256 != expected.sha256 {
                return Err(WalletError::Artifact);
            }
        }
        let enrollment = self.read_record(&inputs.join("enrollment"), 16384)?;
        let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
        crate::pndr_owner_replacement::check_original(
            &self.read_record(
                &inputs.join("replacement-bootstrap"),
                crate::pndr_owner_replacement::MAX_BOOTSTRAP,
            )?,
            &pair,
            self.config.required_until,
        )?;
        Ok(Some(saved))
    }

    fn current_nam_own_receive(&self) -> Result<bool> {
        if self.nam_restored_source()?.is_some() {
            return self.current_local_capacity();
        }
        if self.check_selected_original_services()? {
            if let Some(restored) = recovery_same_pair_restore_layout(
                &self.config.original,
                &self.config.endpoint_root,
                &self.config.writer_context,
                &self.config.owner_root,
            ) {
                return Ok(self.config.discovery_original
                    == restored_service_inputs(&restored).join("receive-discovery")
                    && self.config.receive_enrollment
                        == restored_service_inputs(&restored).join("enrollment"));
            }
            return Ok(self.config.discovery_original
                == self.config.endpoint_root.join("own-receive-original")
                && self.config.receive_enrollment
                    == self.config.endpoint_root.join("own-receive-enrollment"));
        }
        if self.config.archive_codec == ArchiveCodec::DposI5LocalV1
            && self.config.current_local_plan.is_none()
            && self.config.replacement_bootstrap.is_none()
        {
            return self.current_local_capacity();
        }
        let Some(plan) = &self.config.current_local_plan else {
            return Ok(false);
        };
        let root = plan.path.parent().ok_or(WalletError::Network)?;
        let nam = [
            cec_core::pndr_nam_binding::RUN_ROOT,
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03",
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01",
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-02",
        ]
        .iter()
        .any(|allowed| root == Path::new(allowed));
        let i5 = root == Path::new(DPOS_I5_RUN);
        if !(nam || i5)
            || self.config.owner_root != root
            || self.config.replacement_bootstrap.is_some()
            || self.config.directory_floor.is_some()
            || !["p", "q", "r"]
                .iter()
                .any(|name| self.config.endpoint_root == root.join(name))
            || self.config.discovery_original
                != self.config.endpoint_root.join("own-receive-original")
            || self.config.receive_enrollment
                != self.config.endpoint_root.join("own-receive-enrollment")
        {
            return Ok(false);
        }
        self.current_local_capacity()
    }

    fn check_dpos_i5_profile(&self) -> Result<()> {
        let descriptor = self.genesis.ledger().descriptor();
        let json: serde_json::Value =
            serde_json::from_slice(descriptor.bytes()).map_err(|_| WalletError::Network)?;
        if json
            .get("schema_version")
            .and_then(serde_json::Value::as_str)
            != Some("cec-network-dpos-i5-local-v1")
            || !descriptor.dpos_enabled()
            || !descriptor.nam_genesis().partition().is_dpos()
            || !descriptor.network_admission_allowed()
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }

    fn current_local_capacity(&self) -> Result<bool> {
        macro_rules! capacity_stage {
            ($name:literal, $result:expr) => {
                $result.inspect_err(|error| {
                    eprintln!(
                        concat!("PNDR_OWNER_CAPACITY stage=", $name, " class={}"),
                        error
                    )
                })
            };
        }
        if capacity_stage!("NAM_SOURCE", self.nam_restored_source())?.is_some() {
            let selected = self.selection()?.ok_or(WalletError::RecoveryGuarded)?;
            if selected.anchor.arrangement_generation() == 0
                || selected.anchor.original() != &self.original()?.0
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let pair = selected.anchor.pair();
            let restored = Path::new(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT);
            let fence = crate::pndr_owner_restore::committed(
                &self.read_record(&restored.join("same-pair-fence"), pair.capacity.max_body())?,
                pair,
            )?;
            let f = fence.statement();
            if f.kind != cec_core::pndr_publication::FENCE || f.native.head != f.native.parent {
                return Err(WalletError::RecoveryGuarded);
            }
            let writer = self.read_record(&self.config.writer_context, 40)?;
            i5_fenced_writer_epoch(f.generation, f.next_session, &writer)?;
            self.verify_endpoint_authority()?;
            return Ok(true);
        }
        if self.config.current_local_plan.is_some() && self.check_selected_original_services()? {
            let plan = self
                .config
                .current_local_plan
                .as_ref()
                .ok_or(WalletError::Network)?;
            let raw = plan
                .private_bytes(16384)
                .map_err(|_| WalletError::Artifact)?;
            check_selected_original_plan_family(
                &raw,
                self.genesis.ledger().descriptor().swaps_s18_local(),
            )?;
            self.verify_endpoint_authority()?;
            return Ok(true);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if self.config.archive_codec == ArchiveCodec::DposI5LocalV1
            && self.config.current_local_plan.is_none()
            && self.config.replacement_bootstrap.is_none()
        {
            let descriptor = self.genesis.ledger().descriptor();
            let recovery = descriptor.dpos_reserve_recovery()
                || descriptor.dpos_share_recovery()
                || descriptor.dpos_s02_candidate()
                || descriptor.nam_s12_local()
                || descriptor.dpos_s06_local()
                || (descriptor.dpos_b06_local() || descriptor.dpos_b04_local())
                || descriptor.swaps_local();
            if !recovery {
                self.check_dpos_i5_profile()?;
            }
            let restored = i5_same_pair_restore_layout(
                &self.config.original,
                &self.config.endpoint_root,
                &self.config.writer_context,
                &self.config.owner_root,
            )
            .or_else(|| {
                if recovery {
                    recovery_same_pair_restore_layout(
                        &self.config.original,
                        &self.config.endpoint_root,
                        &self.config.writer_context,
                        &self.config.owner_root,
                    )
                } else {
                    None
                }
            })
            .ok_or(WalletError::Network)?;
            let inputs = restored_service_inputs(&restored);
            if self.config.recovery_backend != inputs.join("software-backend")
                || self.config.sender_key_cipher != inputs.join("change-key-cipher")
                || self.config.receive_enrollment != inputs.join("enrollment")
                || self.config.directory_floor.is_some()
                || ![
                    ("receive-discovery", "receive-key-cipher"),
                    ("change-discovery", "change-key-cipher"),
                ]
                .into_iter()
                .any(|(discovery, key)| {
                    self.config.discovery_original == inputs.join(discovery)
                        && self.config.discovery_key_cipher == inputs.join(key)
                })
            {
                return Err(WalletError::Network);
            }
            let original = self.original()?;
            let history = crate::pndr_owner_restore::CurrentHistorySourceV2::decode(
                &self.read_record(
                    &inputs.join("history-trust"),
                    crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
                )?,
                &original.0,
            )?;
            let trust = history.initialization_trust()?;
            let descriptor = self.genesis.ledger().descriptor();
            let permit = descriptor
                .local_pndr_authorization()
                .ok_or(WalletError::Network)?;
            if trust.genesis.artifact != descriptor.nam_genesis().artifact_identity()
                || trust.genesis.proof != descriptor.profile_id()
                || trust.genesis.policy != descriptor.nam_context().policy
                || trust.descriptor != cec_ledger::descriptor_digest(descriptor.bytes())
                || history.source.engine_genesis_sha256_hex
                    != hex::encode(self.genesis.engine_sha256())
                || history.authorization()?.as_slice()
                    != cec_core::cj::encode(permit.manifest())
                        .map_err(|_| WalletError::Artifact)?
                        .as_slice()
            {
                return Err(WalletError::Network);
            }
            let imported = self.read_record(&inputs.join("enrollment"), 16384)?;
            let expected_own = if let Some(evidence) = &self.receiver_evidence {
                evidence.verify()?;
                Zeroizing::new(
                    cec_core::pndr_s28_grant::parse_dpos_receiver_endpoint_evidence(
                        &evidence.bytes,
                    )
                    .map_err(|_| WalletError::RecoveryGuarded)?
                    .own_receive_enrollment
                    .to_vec(),
                )
            } else {
                self.read_record(
                    &self.config.endpoint_root.join("own-receive-enrollment"),
                    16384,
                )?
            };
            if imported.as_slice() != expected_own.as_slice() {
                return Err(WalletError::Network);
            }
            let (pair, _, sender) = guarded(protection::enrollment_context(&imported))?;
            let base = self.original_enrollment()?;
            let (base_pair, _, base_sender) = guarded(protection::enrollment_context(&base))?;
            if pair.capacity != Capacity::DposI5LocalV1
                || pair.original != original.0
                || pair != base_pair
                || sender != base_sender
            {
                return Err(WalletError::Network);
            }
            if let Some(evidence) = &self.receiver_evidence {
                evidence.verify()?;
                if evidence.expected.original != original.0
                    || evidence.enrollment()? != base.as_slice()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            } else {
                let kit = self.read_record(&inputs.join("service-recovery"), 16384)?;
                if kit.as_slice()
                    != self
                        .read_record(
                            &self.config.endpoint_root.join("original-recovery-kit"),
                            16384,
                        )?
                        .as_slice()
                {
                    return Err(WalletError::Network);
                }
                let a = self.read_record(&self.config.endpoint_root.join("sa/config"), 16384)?;
                let b = self.read_record(&self.config.endpoint_root.join("sb/config"), 16384)?;
                cec_core::pndr_s28_grant::verify_local_archive_authority(
                    &original.0,
                    &base,
                    &kit,
                    [&a, &b],
                    Capacity::DposI5LocalV1.identity(),
                )
                .map_err(|_| WalletError::Artifact)?;
            }
            // This certificate is retained at the actual successful takeover;
            // a writer-context DATA file alone cannot assert that a FENCE ran.
            let fence = crate::pndr_owner_restore::committed(
                &self.read_record(&restored.join("same-pair-fence"), pair.capacity.max_body())?,
                &pair,
            )?;
            let f = fence.statement();
            if f.kind != cec_core::pndr_publication::FENCE || f.native.parent != f.native.head {
                return Err(WalletError::RecoveryGuarded);
            }
            let writer = capacity_stage!(
                "WRITER_CONTEXT",
                self.read_record(&self.config.writer_context, 40)
            )?;
            let expected = capacity_stage!(
                "FENCE_EPOCH",
                i5_fenced_writer_epoch(f.generation, f.next_session, &writer)
            )?;
            use cec_abci::pndr_publication::Transport;
            let transport = self
                .transport(pair.capacity)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let publication = capacity_stage!(
                "CURRENT_PUBLICATION",
                transport
                    .current_publication()
                    .map_err(|_| WalletError::RecoveryGuarded)
            )?;
            let statement = cec_core::pndr_publication::Statement::parse_for_capacity(
                &publication.statement,
                pair.capacity,
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
            let current = cec_core::pndr_publication::Committed::verify(
                &pair,
                statement,
                publication.records.each_ref().map(Vec::as_slice),
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
            if crate::pndr_owner_restore::epoch(&current)? != expected {
                eprintln!(
                    "PNDR_OWNER_CAPACITY stage=CURRENT_EPOCH_MATCH class=RECOVERY_NOT_AUTHORIZED_OR_GUARDED"
                );
                return Err(WalletError::RecoveryGuarded);
            }
            // connect()/write-time guards still independently challenge both
            // domains and enforce current head/epoch; this is capacity selection.
            return Ok(true);
        }
        let Some(plan) = &self.config.current_local_plan else {
            return Ok(false);
        };
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            let _ = plan;
            return Err(WalletError::Network);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let root = plan.path.parent().ok_or(WalletError::Network)?;
            let nam = [
                cec_core::pndr_nam_binding::RUN_ROOT,
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-NAM/S07/run-03",
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-01",
                "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-s08-dpos-i1-source/.local/CEC-NAM/S08/integration-run-02",
            ]
            .iter()
            .chain(cec_core::pndr_s28_grant::W16_W20_FINANCIAL_ROOTS.iter())
            .any(|allowed| root == Path::new(allowed));
            let i5 = root == Path::new(DPOS_I5_RUN);
            if i5 {
                self.check_dpos_i5_profile()?;
            }
            if !(nam || i5)
                || plan.path != root.join("provider-setup-plan")
                || !["p", "q", "r"]
                    .iter()
                    .any(|name| self.config.endpoint_root == root.join(name))
                || !matches!(
                    self.config.archive_codec,
                    ArchiveCodec::S28LocalV1 | ArchiveCodec::DposI5LocalV1
                )
            {
                return Err(WalletError::Network);
            }
            let raw = plan
                .private_bytes(16384)
                .map_err(|_| WalletError::Artifact)?;
            if !raw.starts_with(b"PNDRCURRENTD\x01\x01") {
                return Err(WalletError::Artifact);
            }
            if (i5 && self.config.archive_codec != ArchiveCodec::DposI5LocalV1)
                || (!i5 && self.config.archive_codec == ArchiveCodec::DposI5LocalV1)
            {
                return Err(WalletError::Network);
            }
            self.verify_endpoint_authority()?;
            Ok(true)
        }
    }

    /// The already published owner keeps its exact authority and ancestry.
    /// Current checks, fresh provider challenges and marker attachment remain
    /// required; an unreadable marker never becomes permission to bootstrap.
    pub(crate) fn operation_authority(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
    ) -> Result<Arc<Authority>> {
        let current_local = self.current_local_capacity()?;
        if current_local && wallet.store.joint_head()?.requires_publication_archive() {
            wallet.store.check_native_writable()?;
            let selected = wallet
                .store
                .joint_head()?
                .selection_hash()
                .map_err(|_| WalletError::History)?;
            let authority = self.connect()?;
            authority
                .verify_existing(selected)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            if current_local {
                wallet
                    .store
                    .activate_private_reopen(authority.clone(), view)?;
            }
            wallet.refresh_view(view)?;
            Ok(authority)
        } else {
            self.bootstrap(wallet, view)
        }
    }

    /// Run after durable begin and before proving. The selected current capacity
    /// covers every remaining snapshot, provenance and terminal completion.
    /// The coordinator checks actual signed funding, PUT/sponsor grants and
    /// authenticated catalogs. Fresh admission cannot ignore partial work;
    /// retained pending/completion stages use their exact current projection.
    pub(crate) fn preflight_full_workflow(
        &self,
        wallet: &mut WalletV2,
        command: Id,
        remaining_native_publications: usize,
    ) -> Result<WorkflowCapacityPreflight> {
        self.preflight_workflow(
            wallet,
            command,
            remaining_native_publications,
            WorkflowAdmission::Fresh,
        )
    }

    /// Read the proposed immutable payment's real enrolled routes and current
    /// service capacity before retaining any command or reserving inputs. This
    /// does not install capacity or create an admission capability; Continue
    /// still performs its original fresh preflight at the effect boundary.
    pub(crate) fn preflight_proposed_payment(
        &self,
        command: Id,
        request: &crate::NamPaymentRequest,
        recipients: &[crate::pndr_send_contact::CheckedReceivingPolicy],
        sender: &crate::pndr_send_contact::CheckedReceivingPolicy,
        planned_changes: usize,
    ) -> Result<WorkflowCapacityPreflight> {
        let now = self.trusted_now()?;
        let context = self.genesis.ledger().context();
        if command == [0; 32]
            || request.network != context.network
            || request.legs.is_empty()
            || request.legs.len() != recipients.len()
            || request
                .legs
                .len()
                .checked_add(planned_changes)
                .is_none_or(|count| count > cec_nam::note::OUTPUTS)
        {
            return Err(WalletError::Request);
        }
        for policy in recipients.iter().chain(std::iter::once(sender)) {
            policy.valid_at(now)?;
            let delivery = policy.context();
            if delivery.network() != context.network
                || delivery.config() != context.config
                || delivery.profile() != context.profile
                || delivery.genesis() != self.genesis.ledger().genesis_hash()
            {
                return Err(WalletError::Network);
            }
        }
        if request
            .legs
            .iter()
            .zip(recipients)
            .any(|(leg, policy)| leg.receiver.bytes() != policy.destination())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut proposed =
            WalletV2::pndr_creation_data(command, [0; 16], request, recipients, sender, now, &[]);
        // Capacity depends on the count, not speculative change values. Nothing
        // in this transient proposal is written to the wallet or used to sign.
        proposed.changes.resize(planned_changes, ([0; 32], 0));
        self.preflight_request(
            None,
            &proposed,
            self.send_publication_bound(),
            WorkflowAdmission::Fresh,
        )
    }

    /// Admit only the remaining recovery/completion work of an included outbox.
    /// The provider must verify the exact retained output collection without adding new
    /// delivery objects or recipient protection sets.
    pub(crate) fn preflight_retained_completion(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        command: Id,
        remaining_native_publications: usize,
    ) -> Result<WorkflowCapacityPreflight> {
        let binding = (|| {
            if !self.current_local_capacity()? {
                return Err(WalletError::RecoveryGuarded);
            }
            wallet.store.check_joint_selection(view.selection_hash())?;
            let outbox = wallet
                .store
                .pndr_outbox(&command)?
                .ok_or(WalletError::UnknownOperation)?;
            if outbox.command != command
                || !wallet.store.state_data(&outbox.tx)?.is_some_and(|state| {
                    state.state == crate::wallet_store::CurrentState::Checkpointed
                })
                || view
                    .applied(&outbox.tx)
                    .map_err(|_| WalletError::History)?
                    .is_none()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let request = wallet
                .store
                .pndr_send_request(&command)?
                .ok_or(WalletError::UnknownOperation)?;
            if request.command != command {
                return Err(WalletError::RecoveryGuarded);
            }
            let frames = wallet
                .store
                .pndr_frames(&command)?
                .ok_or(WalletError::RecoveryGuarded)?;
            Ok(RetainedCompletionBinding {
                transaction: outbox.tx,
                head: view.selection_hash(),
                digests: retained_request_digests(&request, &frames, &outbox.outputs)?,
            })
        })()
        .inspect_err(|error| {
            eprintln!("PNDR_COMPLETION_PREFLIGHT stage=RETAINED_STATE class={error}");
        })?;
        let result = self
            .preflight_workflow(
                wallet,
                command,
                remaining_native_publications,
                WorkflowAdmission::Checkpointed(binding),
            )
            .inspect_err(|error| {
                eprintln!("PNDR_COMPLETION_PREFLIGHT stage=CAPACITY_ADMISSION class={error}");
            })?;
        wallet.store.check_joint_selection(view.selection_hash())?;
        Ok(result)
    }

    /// Exact signed, still-unapplied continuation whose delivery objects
    /// already exist at both providers. This never substitutes for current
    /// publication/exposure checks or the subsequent fresh protection job.
    pub(crate) fn preflight_retained_pending_protected(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
    ) -> Result<WorkflowCapacityPreflight> {
        if !self.current_local_capacity()? {
            return Err(WalletError::RecoveryGuarded);
        }
        let command = operation.native_command;
        wallet.store.check_joint_selection(view.selection_hash())?;
        wallet.store.check_native_writable()?;
        wallet.store.audit_pndr_send()?;
        if wallet
            .store
            .pndr_workflow_operation(&operation.command)?
            .as_ref()
            != Some(operation)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let outbox = wallet
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let intent_state = wallet.store.intent_state(&command)?;
        let state = wallet.store.state_data(&outbox.tx)?;
        if !pending_signed_state_matches(
            command,
            outbox.tx,
            outbox.command,
            intent_state.as_ref(),
            state.as_ref(),
            wallet.pndr_owner_proof_dispatched(command)?,
            view.applied(&outbox.tx)
                .map_err(|_| WalletError::History)?
                .is_some(),
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        let request = wallet
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let intent = wallet.store.intent_data(&command)?;
        if request.command != command || (intent.inputs.is_empty() && !request.allows_no_inputs()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let input_fingerprint =
            |wallet: &mut WalletV2, view: &mut VerifiedIncremental| -> Result<Id> {
                let mut locks = Vec::with_capacity(intent.inputs.len());
                for input in &intent.inputs {
                    let lock = wallet.store.lock_data(input)?;
                    if !pending_input_matches(
                        outbox.tx,
                        lock.as_ref(),
                        view.spend(input).map_err(|_| WalletError::History)?,
                    ) {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    locks.push((*input, lock.ok_or(WalletError::RecoveryGuarded)?));
                }
                Ok(
                    Sha256::digest(serde_json::to_vec(&locks).map_err(|_| WalletError::Artifact)?)
                        .into(),
                )
            };
        let locks = input_fingerprint(wallet, view)?;
        let frames = wallet
            .store
            .pndr_frames(&command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let digests = retained_request_digests(&request, &frames, &outbox.outputs)?;
        let parsed = cec_nam::operation::Candidate::decode(&outbox.bytes)
            .map_err(|_| WalletError::Crypto)?;
        let root = parsed.body.root.bytes();
        let control = !parsed.body.needs_proof();
        if !control
            && !view
                .accepted_root(&root)
                .map_err(|_| WalletError::History)?
        {
            return Err(WalletError::History);
        }
        let checked = self
            .genesis
            .crypto()
            .verify_nam_operation(
                &outbox.bytes,
                self.genesis.ledger().descriptor().nam_context(),
                self.genesis.ledger().descriptor().nam_artifacts(),
                &[root],
                &view.nam_registry().map_err(|_| WalletError::History)?,
            )
            .map_err(|_| WalletError::Crypto)?;
        let native = wallet
            .store
            .operation(&outbox.tx)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if *checked.tx_id() != outbox.tx
            || checked.nullifiers() != native.candidate_scope.as_slice()
            || native.owned_real_inputs != intent.inputs
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let snapshot = ProtectionSnapshot::capture(wallet, command)?;
        let binding = RetainedCompletionBinding {
            transaction: outbox.tx,
            head: view.selection_hash(),
            digests,
        };
        let result = self.preflight_workflow(
            wallet,
            command,
            self.send_publication_bound(),
            WorkflowAdmission::SignedPendingProtected {
                binding,
                snapshot,
                locks,
            },
        )?;
        snapshot.check(ProtectionSnapshot::capture(wallet, command)?)?;
        wallet.store.check_joint_selection(view.selection_hash())?;
        let intent_state = wallet.store.intent_state(&command)?;
        let state = wallet.store.state_data(&outbox.tx)?;
        if !pending_signed_state_matches(
            command,
            outbox.tx,
            outbox.command,
            intent_state.as_ref(),
            state.as_ref(),
            wallet.pndr_owner_proof_dispatched(command)?,
            view.applied(&outbox.tx)
                .map_err(|_| WalletError::History)?
                .is_some(),
        ) || input_fingerprint(wallet, view)? != locks
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(result)
    }

    fn preflight_workflow(
        &self,
        wallet: &mut WalletV2,
        command: Id,
        remaining_native_publications: usize,
        admission: WorkflowAdmission,
    ) -> Result<WorkflowCapacityPreflight> {
        let request = wallet
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::UnknownOperation)?;
        self.preflight_request(
            Some(wallet),
            &request,
            remaining_native_publications,
            admission,
        )
    }

    fn preflight_request(
        &self,
        mut wallet: Option<&mut WalletV2>,
        request: &SendRequestData,
        remaining_native_publications: usize,
        admission: WorkflowAdmission,
    ) -> Result<WorkflowCapacityPreflight> {
        let command = request.command;
        let mut routes = request
            .legs
            .iter()
            .map(|leg| leg.recipient.recovery_locator)
            .collect::<std::collections::BTreeSet<_>>();
        if routes.is_empty() {
            routes.insert([0; 32]);
        }
        if routes.len() > cec_nam::note::OUTPUTS {
            eprintln!(
                "PNDR_CAPACITY stage=ROUTE_COUNT class=LIMIT count={}",
                routes.len()
            );
            return Err(WalletError::Limit);
        }
        let mut combined: Option<WorkflowCapacityPreflight> = None;
        let mut commitment = Sha256::new();
        commitment.update(b"CEC-NAM-ALL-ROUTE-CAPACITY-v1\0");
        commitment.update(command);
        for (_route_index, route) in routes.into_iter().enumerate() {
            let result = self
                .preflight_route(
                    wallet.as_deref_mut(),
                    request,
                    remaining_native_publications,
                    &admission,
                    route,
                )
                .inspect_err(|_| {
                    eprintln!(
                        "PNDR_CAPACITY stage=ROUTE_PREFLIGHT route_index={_route_index} class=REFUSED"
                    );
                })?;
            commitment.update(route);
            if let Some(binding) = result.admission_commitment {
                commitment.update(binding);
            }
            if let Some(total) = combined.as_mut() {
                if total.admitted_head != result.admitted_head
                    || total.native_publications_observed != result.native_publications_observed
                    || total.native_publications_planned != result.native_publications_planned
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                total.recipient_members = total
                    .recipient_members
                    .checked_add(result.recipient_members)
                    .ok_or(WalletError::Arithmetic)?;
                total.recipient_bytes = total
                    .recipient_bytes
                    .checked_add(result.recipient_bytes)
                    .ok_or(WalletError::Arithmetic)?;
                for index in [1, 3] {
                    total.service_prepaid[index] = total.service_prepaid[index]
                        .checked_add(result.service_prepaid[index])
                        .ok_or(WalletError::Arithmetic)?;
                    total.service_charge_upper[index] = total.service_charge_upper[index]
                        .checked_add(result.service_charge_upper[index])
                        .ok_or(WalletError::Arithmetic)?;
                }
            } else {
                combined = Some(result);
            }
        }
        let mut result = combined.ok_or(WalletError::Artifact)?;
        if result.admission_commitment.is_some() {
            result.admission_commitment = Some(commitment.finalize().into());
        }
        Ok(result)
    }
    fn preflight_route(
        &self,
        mut wallet: Option<&mut WalletV2>,
        request: &SendRequestData,
        remaining_native_publications: usize,
        admission: &WorkflowAdmission,
        route: Id,
    ) -> Result<WorkflowCapacityPreflight> {
        let command = request.command;
        let required_until = self.effective_service_until(wallet.as_deref_mut(), request)?;
        let stage = admission.stage();
        let completion = admission.binding();
        let current_local = self.current_local_capacity()?;
        let selection = self.selection()?;
        let enrollment = match &selection {
            Some(selected) => Zeroizing::new(selected.enrollment.clone()),
            None => self.original_enrollment()?,
        };
        let nam_selection = if self.nam_restored_source()?.is_some() {
            Some(selection.as_ref().ok_or(WalletError::RecoveryGuarded)?)
        } else {
            None
        };
        let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
        let dpos_diagnostic = pair.capacity == Capacity::DposI5LocalV1;
        if pair.capacity == Capacity::DposI5LocalV1 && !current_local {
            return Err(WalletError::Network);
        }
        if completion.is_some() && (!current_local) {
            return Err(WalletError::RecoveryGuarded);
        }
        if pair.original != self.original()?.0
            || !matches!(
                pair.capacity,
                Capacity::S28LocalV1 | Capacity::DposI5LocalV1
            )
            || (local_codec_capacity(self.config.archive_codec) != pair.capacity)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if request.completion_reserve < 32768
            || remaining_native_publications == 0
            || remaining_native_publications > S28Local::MAX_SEND_PUBLICATIONS
        {
            eprintln!(
                "PNDR_CAPACITY stage=REQUEST_BUDGET class=LIMIT reserve_insufficient={} remaining_publications={remaining_native_publications}",
                request.completion_reserve < 32768
            );
            return Err(WalletError::Limit);
        }
        let sender_only = route == [0; 32];
        if sender_only && (!request.legs.is_empty()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let setting = self.config.recipients.get(&route);
        let route_enrollment = if sender_only {
            enrollment.clone()
        } else {
            let configured = self.read_record(
                &setting.ok_or(WalletError::RecoveryGuarded)?.enrollment,
                16384,
            )?;
            if let Some(selected) = nam_selection {
                Zeroizing::new(
                    nam_selected_route_enrollment(
                        &configured,
                        &enrollment,
                        &selected.original_enrollment,
                        route,
                        selected.original_recipient_locator,
                    )?
                    .to_vec(),
                )
            } else {
                configured
            }
        };
        let (route_pair, _, route_sender) =
            guarded(protection::enrollment_context(&route_enrollment))?;
        let (_, _, base_sender) = guarded(protection::enrollment_context(&enrollment))?;
        if route_pair != pair || route_sender != base_sender {
            return Err(WalletError::Network);
        }
        let selected = request
            .legs
            .iter()
            .filter(|leg| leg.recipient.recovery_locator == route)
            .collect::<Vec<_>>();
        if !sender_only && selected.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        let recipient_key = if sender_only {
            Zeroizing::new(Vec::new())
        } else {
            self.read_record(
                &setting.ok_or(WalletError::RecoveryGuarded)?.key_cipher,
                65536,
            )?
        };
        let sender_key = self.read_record(&self.config.sender_key_cipher, 65536)?;
        for leg in &selected {
            check_recipient_service_binding(&route_enrollment, &leg.recipient, &recipient_key)?;
        }
        if <Id>::from(Sha256::digest(sender_key.as_slice())) != request.sender_recovery_locator {
            return Err(WalletError::RecoveryGuarded);
        }
        let clock = self.read_record(&self.config.clock, 8)?;
        let now = u64::from_be_bytes(
            clock
                .as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        check_workflow_horizon(
            now,
            required_until,
            selected
                .iter()
                .map(|leg| leg.recipient.until)
                .min()
                .unwrap_or(request.sender_until),
            request.sender_until,
        )?;
        let copies = Zeroizing::new(
            guarded(protection::coordinator_request_with_receiver_evidence(
                &self.config.endpoint_root.join("c.sock"),
                24,
                &[],
                pair.capacity,
                self.receiver_evidence.as_ref(),
            ))
            .inspect_err(|_| {
                eprintln!(
                    "PNDR_CAPACITY stage=PUBLICATION_INVENTORY op=24 class=REFUSED_OR_TRANSPORT"
                );
            })?,
        );
        let mut decoder = pndr_recovery::Decoder::new(&copies);
        let count = inventory_count(&mut decoder, pair.capacity).inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=INVENTORY_HEADER_DECODE class=DECODE");
            }
        })?;
        if count > pair.capacity.max_members() {
            eprintln!("PNDR_CAPACITY stage=INVENTORY_COUNT class=LIMIT count={count}");
            return Err(WalletError::Limit);
        }
        let mut observed = 0usize;
        for _ in 0..count {
            let kind = decoder.take(1).inspect_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=INVENTORY_KIND_DECODE class=DECODE");
                }
            })?[0];
            if kind > 2 {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=INVENTORY_KIND class=ARTIFACT");
                }
                return Err(WalletError::Artifact);
            }
            if kind == 0 {
                observed = observed.checked_add(1).ok_or(WalletError::Arithmetic)?;
            }
            decoder.blob(pair.capacity.max_object()).inspect_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=INVENTORY_OBJECT_DECODE class=DECODE");
                }
            })?;
        }
        decoder.end().inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=INVENTORY_END_DECODE class=DECODE");
            }
        })?;
        let planned = observed
            .checked_add(remaining_native_publications)
            .ok_or(WalletError::Arithmetic)?;
        if planned > S28Local::MAX_PUBLICATIONS {
            eprintln!(
                "PNDR_CAPACITY stage=PUBLICATION_COUNT class=LIMIT observed={observed} remaining={remaining_native_publications} planned={planned}"
            );
            return Err(WalletError::Limit);
        }
        let WorkflowCapacityBudget {
            sender_members_upper,
            sender_sets_upper,
            sender_bytes_upper,
        } = s28_capacity_budget(planned)?;
        let recipient_bytes = (recipient_key.len() as u64)
            .checked_add(
                (selected.len() as u64)
                    .checked_mul(2048)
                    .ok_or(WalletError::Arithmetic)?,
            )
            .ok_or(WalletError::Arithmetic)?;
        if sender_members_upper > pair.capacity.max_members()
            || sender_sets_upper > pair.capacity.max_sets()
            || sender_bytes_upper > S28Local::PROTECTED_BYTES
            || recipient_bytes > 3 * 65536
        {
            eprintln!(
                "PNDR_CAPACITY stage=PROJECTED_WORKLOAD class=LIMIT members={sender_members_upper} sets={sender_sets_upper} bytes={sender_bytes_upper} recipient_bytes={recipient_bytes}"
            );
            return Err(WalletError::Limit);
        }
        let mut request_body = capacity_request_prefix(pair.capacity, current_local, stage)?;
        request_body.push(
            u8::try_from(if current_local {
                remaining_native_publications
            } else {
                planned
            })
            .map_err(|_| WalletError::Limit)?,
        );
        request_body.extend(
            u32::try_from(recipient_key.len())
                .map_err(|_| WalletError::Limit)?
                .to_be_bytes(),
        );
        request_body.extend(
            u32::try_from(sender_key.len())
                .map_err(|_| WalletError::Limit)?
                .to_be_bytes(),
        );
        request_body.extend(required_until.to_be_bytes());
        request_body.extend(request.completion_reserve.to_be_bytes());
        request_body.push(u8::try_from(selected.len()).map_err(|_| WalletError::Limit)?);
        request_body.push(u8::try_from(request.changes.len()).map_err(|_| WalletError::Limit)?);
        if let Some(binding) = &completion {
            for group in binding
                .digests
                .get(&route)
                .ok_or(WalletError::RecoveryGuarded)?
            {
                for digest in group {
                    request_body.extend(digest);
                }
            }
        }
        let request_binding: Id = Sha256::digest(&request_body).into();
        let response = protection::coordinator_route_request_with_receiver_evidence(
            &self.config.endpoint_root.join("c.sock"),
            route,
            command,
            35,
            &request_body,
            pair.capacity,
            self.receiver_evidence.as_ref(),
        )
        .map_err(|_| {
            eprintln!(
                "PNDR_CAPACITY stage=PROVIDER_CAPACITY op=35 mode={} class=REFUSED_OR_TRANSPORT",
                stage as u8
            );
            if stage == CapacityStage::SignedPendingProtected {
                eprintln!(
                    "PNDR_PENDING_PREFLIGHT stage=PROVIDER_CAP_V4 class=REFUSED_OR_TRANSPORT"
                );
            } else if completion.is_some() {
                eprintln!(
                    "PNDR_COMPLETION_PREFLIGHT stage=PROVIDER_CAP_V3 class=REFUSED_OR_TRANSPORT"
                );
            }
            WalletError::Limit
        })?;
        let response_binding: Id = Sha256::digest(&response).into();
        let mut response = pndr_recovery::Decoder::new(&response);
        let tag: &[u8] = if stage == CapacityStage::SignedPendingProtected {
            b"PNDRCURRENTCAPR\x04"
        } else if stage == CapacityStage::Checkpointed {
            b"PNDRCURRENTCAPR\x03"
        } else {
            b"PNDRCURRENTCAPR\x02"
        };
        if response.take(tag.len()).inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_TAG_DECODE class=DECODE");
            }
        })? != tag
        {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_TAG class=ARTIFACT");
            }
            return Err(WalletError::Artifact);
        }
        let funding_origin;
        {
            if response.array::<32>().inspect_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_PROFILE_DECODE class=DECODE");
                }
            })? != pair.capacity.identity()
            {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_PROFILE class=ARTIFACT");
                }
                return Err(WalletError::Artifact);
            }
            if completion.is_some() {
                retained_response_header(&mut response, stage).inspect_err(|_| {
                    if dpos_diagnostic {
                        eprintln!(
                            "PNDR_CAPACITY stage=CAPACITY_RETAINED_HEADER_DECODE class=DECODE"
                        );
                    }
                })?;
            }
            let origin = response.u64().inspect_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_ORIGIN_DECODE class=DECODE");
                }
            })?;
            if !checked_s28_funding_coverage(origin, required_until) {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_ORIGIN class=ARTIFACT");
                }
                return Err(WalletError::Artifact);
            }
            funding_origin = Some(origin);
        }
        if response.array::<32>().inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_PAIR_DECODE class=DECODE");
            }
        })? != pair.identity().map_err(|_| {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_PAIR_IDENTITY class=ARTIFACT");
            }
            WalletError::Artifact
        })? {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_PAIR class=ARTIFACT");
            }
            return Err(WalletError::Artifact);
        }
        let reported_now = response.u64().inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_CLOCK_DECODE class=DECODE");
            }
        })?;
        let actual_now = self.trusted_now().inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_TRUSTED_NOW class=REFUSED");
            }
        })?;
        if if let Some(origin) = funding_origin {
            !checked_s28_admission_time(origin, now, reported_now, actual_now)
        } else {
            reported_now != now
        } {
            return Err(WalletError::RecoveryGuarded);
        }
        if response.u64().inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_UNTIL_DECODE class=DECODE");
            }
        })? != required_until
        {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_UNTIL class=ARTIFACT");
            }
            return Err(WalletError::Artifact);
        }
        if current_local {
            check_current_capacity_counts(
                &mut response,
                observed,
                remaining_native_publications,
                dpos_diagnostic,
            )
            .inspect_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_COUNTS class=DECODE");
                }
            })?;
        } else if usize::from(response.take(1)?[0]) != planned {
            return Err(WalletError::Artifact);
        }
        let (prepaid, charge_upper) = check_capacity_services(
            &mut response,
            pair.capacity,
            current_local,
            completion.is_some(),
            sender_only,
            selected.len(),
            recipient_bytes,
            WorkflowCapacityBudget {
                sender_members_upper,
                sender_sets_upper,
                sender_bytes_upper,
            },
            dpos_diagnostic,
        )?;
        response.end().inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!("PNDR_CAPACITY stage=CAPACITY_END_DECODE class=DECODE");
            }
        })?;
        let admitted_head;
        let admission_commitment;
        if let Some(wallet) = wallet {
            let authority = self.connect().inspect_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_CONNECT class=REFUSED");
                }
            })?;
            wallet
                .store
                .install_local_capacity(&authority, local_codec_capacity(self.config.archive_codec))
                .inspect_err(|_| {
                    if dpos_diagnostic {
                        eprintln!("PNDR_CAPACITY stage=CAPACITY_INSTALL class=REFUSED");
                    }
                })?;
            let reserve = wallet
                .store
                .prepare_export()
                .inspect_err(|_| {
                    eprintln!("PNDR_CAPACITY stage=PREPARE_EXPORT class=REFUSED");
                })?
                .check_s28_completion_reserve(
                    S28Local::MAX_SEND_GENERATIONS,
                    S28Local::MAX_SEND_GENERATIONS * S28Local::GENERATION_GROWTH_OBJECTS,
                )
                .inspect_err(|_| {
                    eprintln!("PNDR_CAPACITY stage=EXPORT_RESERVE class=REFUSED");
                })?;
            let mut hash = Sha256::new();
            if let Some(binding) = &completion {
                if reserve.selected_head != binding.head {
                    return Err(WalletError::RecoveryGuarded);
                }
                hash.update(if stage == CapacityStage::SignedPendingProtected {
                    &b"CEC-S28-SIGNED-PENDING-PROTECTED-ADMISSION-v1\0"[..]
                } else {
                    &b"CEC-S28-RETAINED-COMPLETION-ADMISSION-v1\0"[..]
                });
                hash.update(command);
                hash.update(binding.transaction);
                hash.update(binding.head);
                hash.update(request_binding);
                if let WorkflowAdmission::SignedPendingProtected {
                    snapshot, locks, ..
                } = &admission
                {
                    hash.update(snapshot.candidate);
                    hash.update(snapshot.local_state);
                    hash.update(snapshot.selection);
                    hash.update(snapshot.generation.to_be_bytes());
                    hash.update(locks);
                }
            } else {
                hash.update(b"CEC-S28-HEAD-FUNDING-WORKLOAD-ADMISSION-v1\0");
            }
            hash.update(pair.identity().map_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_BINDING_IDENTITY class=ARTIFACT");
                }
                WalletError::Artifact
            })?);
            hash.update(response_binding);
            hash.update(reserve.commitment);
            hash.update((planned as u64).to_be_bytes());
            admitted_head = Some(reserve.selected_head);
            admission_commitment = Some(hash.finalize().into());
        } else {
            // This read-only projection is deliberately unusable as live
            // admission: no wallet capacity, export reserve or head binding.
            admitted_head = None;
            admission_commitment = None;
        }
        Ok(WorkflowCapacityPreflight {
            admitted_head,
            admission_commitment,
            native_publications_observed: observed,
            native_publications_planned: planned,
            sender_members_upper,
            sender_sets_upper,
            sender_bytes_upper,
            recipient_members: if sender_only { 0 } else { selected.len() + 1 },
            recipient_bytes,
            completion_reserve: request.completion_reserve,
            service_credit_authorization_verified: true,
            service_prepaid: prepaid,
            service_charge_upper: charge_upper,
        })
    }

    pub(crate) fn connect(&self) -> Result<Arc<Authority>> {
        if self.genesis.operational_extension().is_some() && self.reader_adoption.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(adoption) = &self.reader_adoption {
            adoption
                .check_current()
                .map_err(|_| WalletError::RecoveryGuarded)?;
        }
        // Select once: the authenticated anchor and service enrollment must be
        // from the same proof, even if remote state advances between requests.
        let selected = self.selection()?;
        let enrollment = match &selected {
            Some(selected) => Zeroizing::new(selected.enrollment.clone()),
            None => self.original_enrollment()?,
        };
        let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
        let original = self.original()?.0;
        if pair.original != original
            || selected
                .as_ref()
                .is_some_and(|selected| &pair != selected.anchor.pair())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        {
            if local_codec_capacity(self.config.archive_codec) != pair.capacity
                || !self.current_local_capacity()?
            {
                return Err(WalletError::RecoveryGuarded);
            }
            self.verify_endpoint_authority()?;
        }
        let writer = self.read_record(&self.config.writer_context, 40)?;
        if writer.len() != 40 {
            return Err(WalletError::Artifact);
        }
        let operational =
            crate::pndr_owner_backend::claim_continuation::load_selected_operational_runtime()?;
        let action_deadline = match &operational {
            Some(selected) if matches!(selected.paths.ordinal, 20 | 21 | 22 | 23 | 24) => {
                let extension = self
                    .genesis
                    .operational_extension()
                    .ok_or(WalletError::RecoveryGuarded)?;
                if selected.permit.identity() != extension.identity()
                    || self.reader_adoption.as_ref().is_none_or(|adoption| {
                        adoption.permit_identity() != selected.permit.identity()
                    })
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                Some(selected.action_deadline()?)
            }
            _ => None,
        };
        let (archive_seconds, archive_deadline) = publication_archive_budget(
            operational.as_ref().map(|selected| selected.paths.ordinal),
            &self.config.owner_root,
            action_deadline,
        )?;
        let verifier_root = service_workspace(&self.config.owner_root, "publication-verifier")?;
        let actual_primary = if self.reader_adoption.is_some() {
            self.supplemental_archive_verifier
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?
        } else {
            &self.config.archive_verifier
        };
        let mut verifier = cec_abci::pndr_archive::Verifier::pin(
            &actual_primary.path,
            actual_primary.sha256,
            &verifier_root,
            archive_seconds,
        )
        .and_then(|v| {
            v.with_public_dependency(
                &self.config.history_helper.path,
                self.config.history_helper.sha256,
            )
        })
        .and_then(|v| {
            v.with_public_dependency(&self.config.engine_genesis, self.genesis.engine_sha256())
        })
        .and_then(|v| {
            let descriptor = self.genesis.ledger().descriptor();
            if self.protected.is_some() && descriptor.dpos_s02_candidate() {
                v.with_s02_contribution_scratch(descriptor)
            } else if self.protected.is_some() {
                Ok(v.with_wallet_financial_scratch(descriptor))
            } else {
                Ok(v)
            }
        })
        .map_err(|_| WalletError::RecoveryGuarded)?;
        if let Some(extra) = &self.supplemental_archive_verifier {
            let root = service_workspace(&self.config.owner_root, "publication-supplemental-verifier")?;
            let extra = cec_abci::pndr_archive::Verifier::pin(
                &extra.path,
                extra.sha256,
                &root,
                archive_seconds,
            )
            .and_then(|v| {
                v.with_public_dependency(
                    &self.config.history_helper.path,
                    self.config.history_helper.sha256,
                )
            })
            .and_then(|v| {
                v.with_public_dependency(&self.config.engine_genesis, self.genesis.engine_sha256())
            })
            .map_err(|_| WalletError::RecoveryGuarded)?;
            verifier = match &self.reader_adoption {
                Some(adoption) => verifier.with_reader_adoption(extra, adoption.clone()),
                None => verifier.with_supplemental(extra),
            }
            .map_err(|_| WalletError::RecoveryGuarded)?;
        }
        if let Some(deadline) = archive_deadline {
            verifier = verifier.with_deadline_limit(deadline);
        }
        let verifier = Arc::new(verifier);
        let transport = Arc::new(
            self.transport(pair.capacity)
                .map_err(|_| WalletError::RecoveryGuarded)?,
        );
        let generation =
            u64::from_be_bytes(writer[..8].try_into().map_err(|_| WalletError::Artifact)?);
        let session = writer[8..].try_into().map_err(|_| WalletError::Artifact)?;
        let authority = match selected {
            Some(selected) if selected.anchor.arrangement_generation() > 0 => {
                let floors = selected.anchor.floors().map(|floor| Floor {
                    revision: floor.revision,
                    cut: floor.cut,
                });
                Authority::connect_successor(
                    selected.anchor,
                    generation,
                    session,
                    floors,
                    transport,
                    verifier,
                )
            }
            _ => {
                let floor = Floor::genesis(&pair).map_err(|_| WalletError::RecoveryGuarded)?;
                Authority::connect(pair, generation, session, [floor; 2], transport, verifier)
            }
        }
        .map_err(|_| WalletError::RecoveryGuarded)?;
        let authority = match operational {
            Some(selected) => {
                // Expired activation stays readable as historical DATA.
                // Authority refuses every new effect without a live clock.
                let live_clock = selected
                    .clock
                    .filter(|clock| clock.check_live(&selected.permit).is_ok());
                let pair = authority
                    .pair_identity()
                    .map_err(|_| WalletError::RecoveryGuarded)?;
                let authority = if pair == selected.permit.publication_pair_identity() {
                        authority.with_operational_extension(selected.permit)
                    } else {
                        let participant = cec_core::pndr_swaps_s08_extension::VerifiedOperationalTailParticipant::verify(
                            &selected.permit, &original, pair,
                        ).map_err(|_| WalletError::RecoveryGuarded)?;
                        authority.with_operational_tail_participant(selected.permit, participant)
                    }.map_err(|_| WalletError::RecoveryGuarded)?;
                match live_clock {
                    Some(clock) => authority
                        .with_operational_effect_clock(clock)
                        .map_err(|_| WalletError::RecoveryGuarded)?,
                    None => authority,
                }
            }
            None => authority,
        };
        Ok(Arc::new(authority))
    }

    /// Initial enrollment only. Reopening an existing publication uses connect
    /// and the ordinary publication-aware wallet opener, never a new bootstrap.
    pub(crate) fn bootstrap(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
    ) -> Result<Arc<Authority>> {
        let authority = self.connect()?;
        {
            wallet.store.install_local_capacity(
                &authority,
                local_codec_capacity(self.config.archive_codec),
            )?;
        }
        let root = self.private_workspace("publication-bootstrap")?;
        let archive = root.join("native.archive");
        pndr_recovery::export_joint(&mut wallet.store, &self.original()?, &archive)?;
        wallet.store.bootstrap_pndr_publication(
            authority.clone(),
            self.read_record(
                &archive,
                usize::try_from(self.config.archive_codec.raw_archive_limit())
                    .map_err(|_| WalletError::Limit)?,
            )?
            .to_vec(),
        )?;
        wallet.refresh_view(view)?;
        Ok(authority)
    }

    // Reused by the retained guard and the bounded genuine-history binding
    // observer. A verified certificate here is not protection or release.
    pub(crate) fn checked_retained_publication(
        &self,
        selected: Id,
    ) -> Result<(Arc<Authority>, cec_core::pndr_publication::Statement)> {
        let (authority, _, committed) = self.checked_retained_writer(selected)?;
        Ok((authority, committed.statement().clone()))
    }

    pub(crate) fn checked_retained_writer(
        &self,
        selected: Id,
    ) -> Result<(
        Arc<Authority>,
        cec_core::pndr_publication::Pair,
        cec_core::pndr_publication::Committed,
    )> {
        let authority = self.connect()?;
        let enrollment = self.enrollment()?;
        let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
        let transport = self
            .transport(pair.capacity)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let raw = transport
            .current_publication()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let statement = cec_core::pndr_publication::Statement::parse_for_capacity(
            &raw.statement,
            pair.capacity,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        let committed = cec_core::pndr_publication::Committed::verify(
            &pair,
            statement,
            raw.records.each_ref().map(|record| record.as_slice()),
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        let statement = committed.statement();
        // A same-pair device FENCE can be the current writer certificate even
        // without a migration anchor. Handoff needs that exact current owner,
        // not the original command binding projected for financial release.
        // escape_context verifies the full certificate, effective writer epoch,
        // exact native head and fresh agreement from both selected providers;
        // comparing identities also binds it to the certificate retained here.
        if authority
            .escape_context(selected)
            .map_err(|_| WalletError::RecoveryGuarded)?
            .0
            != statement.identity().map_err(|_| WalletError::Artifact)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok((authority, pair, committed))
    }

    /// Classify only this same immutable pending payment. Positive exposure is
    /// preserved; every outward attempt still obtains fresh current protection
    /// and a current shared ESCAPE decision through the ordinary release path.
    pub(crate) fn retained_exposure(
        &self,
        wallet: &mut WalletV2,
        operation: &WorkflowOperation,
        native: &Authority,
    ) -> Result<ExposureObservation> {
        let command = operation.native_command;
        let snapshot = ProtectionSnapshot::capture(wallet, command)?;
        self.retained_exposure_with_snapshot(wallet, operation, native, snapshot)
    }
    fn retained_exposure_with_snapshot(
        &self,
        wallet: &mut WalletV2,
        operation: &WorkflowOperation,
        native: &Authority,
        snapshot: ProtectionSnapshot,
    ) -> Result<ExposureObservation> {
        let command = operation.native_command;
        snapshot.check_current(wallet, command)?;
        let decisions = native
            .lookup_escapes(command, snapshot.candidate)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if decisions.len() > 16 {
            return Err(WalletError::Limit);
        }
        if decisions.is_empty() {
            snapshot.check_current(wallet, command)?;
            return Ok(ExposureObservation::Unknown);
        }
        if !wallet.store.pndr_workflow_initial_protection(&command)? {
            return Err(WalletError::RecoveryGuarded);
        }
        let current = pndr_recovery::retained_pending_projection(&mut wallet.store, command)?;
        let pair = native
            .pair_identity()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        for decision in &decisions {
            let intent = decision.intent();
            if intent.command != command
                || intent.candidate != snapshot.candidate
                || intent.pair != pair
                || intent.generation != native.generation()
                || intent.session != native.session()
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        wallet.store.check_native_writable()?;
        let head = wallet.store.joint_head()?;
        let context = head.expected_context().clone();
        let identity = head.wallet_identity().map_err(|_| WalletError::History)?;
        let targets = decisions
            .iter()
            .map(|decision| decision.intent().native_head)
            .collect::<Vec<_>>();
        // No effect or history refresh occurs within this observation. Reuse
        // only this checked ancestry prefix, never a historical release permit.
        let generations = retained_escape_ancestor_generations(
            snapshot.selection,
            snapshot.generation,
            &targets,
            |ancestor| {
                let (_, private, _) = wallet
                    .store
                    .joint_head()?
                    .retained_private_backup(ancestor)
                    .map_err(|_| WalletError::History)?;
                Ok((private.generation, private.source_selection_sha))
            },
        )?;
        let mut projections = BTreeMap::new();
        for (decision, generation) in decisions.iter().zip(generations) {
            let intent = decision.intent();
            let key = (intent.native_head, generation);
            // Several authenticated decisions may name the same ancestor. Its
            // complete immutable DATA needs one audit in this observation;
            // every decision still has its own intent/state comparison.
            if let std::collections::btree_map::Entry::Vacant(entry) = projections.entry(key) {
                let frozen = wallet.store.resume_export(intent.native_head, generation)?;
                entry.insert(frozen.retained_escape_projection(&context, identity, operation)?);
            }
            let (state, pending) = projections.get(&key).ok_or(WalletError::Artifact)?;
            if *state != intent.local_state || pending.as_slice() != current.as_slice() {
                return Err(WalletError::Artifact);
            }
        }
        snapshot.check_current(wallet, command)?;
        Ok(ExposureObservation::AuthenticatedPossible {
            decisions: decisions.len(),
        })
    }

    /// Continue this exact signed operation under its authenticated bootstrap,
    /// protected private stage, or canonical current history selection. History
    /// selection never establishes initial protection. Every path still checks
    /// possible exposure, refreshes actual protection and passes ordinary native
    /// escape/write gates before releasing the exact retained bytes.
    pub(crate) fn prepare_retained_protection(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
    ) -> Result<(Arc<Authority>, ProtectionJob, bool)> {
        let (authority, snapshot, initial_observed) =
            self.check_retained_signed_stage(wallet, view, operation, false)?;
        let job = self.prepare_protection(wallet, operation.native_command)?;
        snapshot.check(ProtectionSnapshot::capture(
            wallet,
            operation.native_command,
        )?)?;
        Ok((authority, job, initial_observed))
    }

    /// Only missing encryption may resume before initial protection. Every
    /// retained frame and the original signed outbox remain immutable.
    pub(crate) fn check_partial_seal_resume(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
    ) -> Result<()> {
        self.check_retained_signed_stage(wallet, view, operation, true)?;
        Ok(())
    }

    /// Fixture observation only: execute the ordinary retained signed-stage
    /// guards without preparing protection, bootstrapping or queuing work.
    #[cfg(test)]
    pub(crate) fn observe_retained_signed_stage(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
    ) -> Result<bool> {
        self.check_retained_signed_stage(wallet, view, operation, false)
            .map(|(_, _, initial_observed)| initial_observed)
    }

    fn check_retained_signed_stage(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        partial_seal: bool,
    ) -> Result<(Arc<Authority>, ProtectionSnapshot, bool)> {
        #[cfg(test)]
        eprintln!("PNDR_RETAINED_PREPARE local-guards");
        let command = operation.native_command;
        let initial_observed = wallet.store.pndr_workflow_initial_protection(&command)?;
        if partial_seal && initial_observed
            || !wallet.store.joint_head()?.requires_publication_archive()
            || wallet
                .store
                .pndr_workflow_operation(&operation.command)?
                .as_ref()
                != Some(operation)
            || !wallet.pndr_owner_proof_dispatched(command)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.store.check_native_writable()?;
        wallet.store.audit_pndr_send()?;
        let outbox = wallet
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if !matches!(wallet.store.intent_state(&command)?, Some(IntentState::Proved { tx }) if tx == outbox.tx)
            || view
                .applied(&outbox.tx)
                .map_err(|_| WalletError::History)?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if partial_seal || !initial_observed {
            let intent_state = wallet.store.intent_state(&command)?;
            let state = wallet.store.state_data(&outbox.tx)?;
            if !pending_signed_state_matches(
                command,
                outbox.tx,
                outbox.command,
                intent_state.as_ref(),
                state.as_ref(),
                wallet.pndr_owner_proof_dispatched(command)?,
                view.applied(&outbox.tx)
                    .map_err(|_| WalletError::History)?
                    .is_some(),
            ) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if partial_seal {
            if outbox.outputs.is_empty()
                || outbox.outputs.len() > cec_nam::note::OUTPUTS
                || wallet.store.pndr_frames(&command)?.is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let mut frames = Vec::with_capacity(outbox.outputs.len());
            for output in 0..outbox.outputs.len() {
                frames.push((
                    Purpose::Delivery,
                    wallet
                        .store
                        .pndr_frame(&command, output, Purpose::Delivery)?,
                ));
            }
            check_partial_seal_frames(
                &frames,
                &outbox
                    .outputs
                    .iter()
                    .map(|output| output.role)
                    .collect::<Vec<_>>(),
            )?;
        } else {
            let frames = wallet
                .store
                .pndr_frames(&command)?
                .ok_or(WalletError::RecoveryGuarded)?;
            if frames.len() != outbox.outputs.len() {
                return Err(WalletError::RecoveryGuarded);
            }
            for (frame, output) in frames.iter().zip(&outbox.outputs) {
                current_output_frame(&frame.note, output.role)?;
            }
        }

        let intent = wallet.store.intent_data(&command)?;
        for nf in &intent.inputs {
            if view.spend(nf).map_err(|_| WalletError::History)?.is_some()
                || wallet
                    .store
                    .lock_data(nf)?
                    .is_none_or(|lock| lock.original != outbox.tx)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let snapshot = if partial_seal {
            ProtectionSnapshot::capture_partial_seal(wallet, command)?
        } else {
            ProtectionSnapshot::capture(wallet, command)?
        };
        wallet.store.check_joint_selection(view.selection_hash())?;
        #[cfg(test)]
        eprintln!("PNDR_RETAINED_PREPARE current-publication");
        let (authority, statement) = self.checked_retained_publication(snapshot.selection)?;
        let binding = retained_publication_binding(
            &statement,
            authority.generation(),
            authority.session(),
            authority.successor_anchor(),
        )?;
        let head = wallet.store.joint_head()?;
        let private_manifest = head
            .private_manifest_hash()
            .map_err(|_| WalletError::History)?;
        let public_record = head
            .public_record_hash()
            .map_err(|_| WalletError::History)?;
        let binding_matches = if partial_seal {
            partial_seal_binding_matches(
                &binding,
                snapshot.selection,
                private_manifest,
                public_record,
            )
        } else {
            retained_stage_binding_matches(
                &binding,
                snapshot.selection,
                private_manifest,
                public_record,
                initial_observed,
            )
        };
        if !binding_matches {
            return Err(WalletError::RecoveryGuarded);
        }
        #[cfg(test)]
        eprintln!(
            "PNDR_RETAINED_PREPARE verified-binding-kind={}",
            binding.command_kind
        );
        // Lookup supplies no negative certificate and no release permit. A
        // positive decision must bind actual ancestor DATA and the unchanged
        // pending operation; it remains possible exposure, never replacement
        // eligibility. Fresh current protection/ESCAPE is mandatory below.
        let exposure = if partial_seal {
            let decisions = authority
                .lookup_escapes(command, snapshot.candidate)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            if decisions.is_empty() {
                ExposureObservation::Unknown
            } else {
                ExposureObservation::AuthenticatedPossible {
                    decisions: decisions.len(),
                }
            }
        } else {
            self.retained_exposure_with_snapshot(wallet, operation, &authority, snapshot)?
        };
        if partial_seal && !partial_seal_exposure_allowed(initial_observed, &exposure) {
            return Err(WalletError::RecoveryGuarded);
        }
        #[cfg(test)]
        match exposure {
            ExposureObservation::Unknown => eprintln!("PNDR_RETAINED_PREPARE exposure=UNKNOWN"),
            ExposureObservation::AuthenticatedPossible { decisions } => eprintln!(
                "PNDR_RETAINED_PREPARE exposure=AUTHENTICATED_POSSIBLE_EXACT_ANCESTOR decisions={decisions}"
            ),
        }
        #[cfg(not(test))]
        let _ = exposure;
        #[cfg(test)]
        eprintln!("PNDR_RETAINED_PREPARE archive-protection");
        if partial_seal {
            snapshot.check(ProtectionSnapshot::capture_partial_seal(wallet, command)?)?;
        } else {
            snapshot.check_current(wallet, command)?;
        }
        Ok((authority, snapshot, initial_observed))
    }

    pub(crate) fn check_protection_result(
        &self,
        wallet: &mut WalletV2,
        result: &ProtectionResult,
    ) -> Result<()> {
        result
            .snapshot
            .check(ProtectionSnapshot::capture(wallet, result.command())?)
    }

    /// Only the actor may install the historical observation. Recheck the exact
    /// selected state first; a stale remote result cannot select another head.
    pub(crate) fn observe_protection(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        result: ProtectionResult,
        record_initial: bool,
    ) -> Result<ProtectionNext> {
        self.check_protection_result(wallet, &result)?;
        let command = result.command();
        let generation = wallet.store.generation();
        let local_state = wallet.store.pndr_send_local_state(&command)?;
        if record_initial {
            wallet
                .store
                .pndr_workflow_protected(&command, &result.checked)?;
        } else if !wallet.store.pndr_workflow_initial_protection(&command)? {
            return Err(WalletError::RecoveryGuarded);
        }
        if wallet.store.pndr_send_local_state(&command)? != local_state {
            return Err(WalletError::RecoveryGuarded);
        }
        if wallet.store.generation() != generation {
            wallet.refresh_view(view)?;
            Ok(ProtectionNext::Reprotect(
                self.prepare_protection(wallet, command)?,
            ))
        } else {
            Ok(ProtectionNext::ReleaseRefresh(result.into_refresh()))
        }
    }

    /// Inventory and archive association come from the real provider protocol;
    /// a caller cannot supply a hand-built dependency list or coverage verdict.
    pub(crate) fn prepare_protection(
        &self,
        wallet: &mut WalletV2,
        command: Id,
    ) -> Result<ProtectionJob> {
        let (snapshot, protected, uploads, _) =
            self.prepare_protection_with_material(wallet, command, true)?;
        Ok(ProtectionJob::Upload {
            snapshot,
            uploads,
            protected,
        })
    }

    pub(crate) fn with_enrolled_protection_assurance(
        mut self,
        assurance: Option<EnrolledProtectionAssurance>,
    ) -> Self {
        self.enrolled_protection_assurance = assurance;
        self
    }

    /// Join the originally selected assurance to the exact still enrolled
    /// service kit. The signed provider maximum is only an upper bound.
    pub(crate) fn original_protection_assurance_until(&self) -> Result<u64> {
        let assurance = self
            .enrolled_protection_assurance
            .as_ref()
            .filter(|value| value.until != 0 && value.until == self.config.required_until)
            .ok_or(WalletError::RecoveryGuarded)?;
        if self.record_key().is_none()
            || self.config.replacement_bootstrap.is_some()
            || self.receiver_evidence.is_some()
            || local_codec_capacity(self.config.archive_codec) != Capacity::S28LocalV1
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let original = self.original()?;
        let enrollment = self.original_enrollment()?;
        let endpoint = &self.config.endpoint_root;
        let kit = self.read_record(&endpoint.join("original-recovery-kit"), 16384)?;
        let receiving = self.read_record(&self.config.receive_enrollment, 16384)?;
        if <Id>::from(Sha256::digest(kit.as_slice())) != assurance.service_kit
            || <Id>::from(Sha256::digest(receiving.as_slice())) != assurance.own_receive_enrollment
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let a = self.read_record(&endpoint.join("sa/config"), 16384)?;
        let b = self.read_record(&endpoint.join("sb/config"), 16384)?;
        let authority = cec_core::pndr_s28_grant::verify_s28_archive_authority(
            &original.0,
            &enrollment,
            &kit,
            [&a, &b],
        )
        .map_err(|_| WalletError::Artifact)?;
        if assurance.until > authority.max_funded_until {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(assurance.until)
    }

    pub(crate) fn prepare_protection_diagnostics(
        &self,
        wallet: &mut WalletV2,
        command: Id,
    ) -> Result<ProtectionDiagnostics> {
        if self.record_key().is_none()
            || self.config.replacement_bootstrap.is_some()
            || local_codec_capacity(self.config.archive_codec) != Capacity::S28LocalV1
            || self.trusted_now()? >= self.config.required_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let (snapshot, protected, _, required_until) =
            self.prepare_protection_with_material(wallet, command, false)?;
        let writer = self.connect()?;
        let (publication, generation, session) = writer
            .escape_context(snapshot.selection)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let mut current = [0; 72];
        current[..32].copy_from_slice(&snapshot.selection);
        current[32..40].copy_from_slice(&generation.to_be_bytes());
        current[40..].copy_from_slice(&session);
        let selected = ProtectionDiagnostics {
            snapshot,
            source: protected.source,
            writer,
            publication,
            current,
            required_until,
        };
        selected.snapshot.check_current(wallet, command)?;
        Ok(selected)
    }

    /// Build the exact same checked obligation for inspection without preparing
    /// a deposit/protection request or granting financial release authority.
    fn prepare_protection_with_material(
        &self,
        wallet: &mut WalletV2,
        command: Id,
        prepare_upload: bool,
    ) -> Result<(ProtectionSnapshot, ProtectedCommand, Vec<ProtectionUpload>, u64)> {
        let required_until = self.config.required_until;
        #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
        let required_until = if self.has_s22_funding() {
            let request = wallet.store.pndr_send_request(&command)?
                .ok_or(WalletError::UnknownOperation)?;
            self.effective_service_until(Some(wallet), &request)?
        } else {
            required_until
        };
        #[cfg(test)]
        eprintln!("PNDR_PROTECTION_PREPARE inventory");
        let snapshot = ProtectionSnapshot::capture(wallet, command)?;
        let selection = self.selection()?;
        let enrollment = match &selection {
            Some(selected) => Zeroizing::new(selected.enrollment.clone()),
            None => self.original_enrollment()?,
        };
        let nam_source = self.nam_restored_source()?;
        let nam_selection = if nam_source.is_some() {
            Some(selection.as_ref().ok_or(WalletError::RecoveryGuarded)?)
        } else {
            None
        };
        let original = self.original()?;
        let material = prepare_protection_material(
            &ProtectionMaterialContext {
                archive: &self.archive,
                genesis: &self.genesis,
                original: &original,
                endpoint: &self.config.endpoint_root.join("c.sock"),
                recovery_backend: &self.config.recovery_backend,
                owner_root: &self.config.owner_root,
                archive_codec: self.config.archive_codec,
                recipients: &self.config.recipients,
                sender_key_cipher: &self.config.sender_key_cipher,
                protected: self.protected.as_ref(),
                receiver_evidence: self.receiver_evidence.as_ref(),
            },
            wallet,
            command,
            snapshot,
            &enrollment,
            nam_source.as_ref(),
            nam_selection,
            prepare_upload,
        )?;
        let PreparedProtectionMaterial {
            snapshot,
            archive,
            obligation,
            enrollments,
            uploads,
            original_sender,
            ..
        } = material;
        let source = guarded(protection::SocketProtectionSource::enrolled_routes(
            self.config.endpoint_root.join("c.sock"),
            &enrollments,
            obligation,
            archive.clone(),
            self.config.clock.clone(),
            required_until,
        ))?
        .with_receiver_endpoint_evidence(self.receiver_evidence.clone())?;
        Ok((
            snapshot,
            ProtectedCommand {
                command,
                archive,
                source,
                original_sender,
            },
            uploads,
            required_until,
        ))
    }

    pub(crate) fn release_to(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        native: &Authority,
        refreshed: ProtectionResult,
        sink: &mut dyn Write,
    ) -> Result<()> {
        self.check_protection_result(wallet, &refreshed)?;
        let protected = refreshed.protected;
        let mut escape = protection::NativeEscapeAuthority { authority: native };
        wallet.pndr_release_to(
            view,
            &self.genesis.crypto(),
            protected.command,
            &refreshed.checked,
            &protected.archive,
            native,
            &mut escape,
            sink,
            &|| self.trusted_now(),
        )
    }

    pub(crate) fn submit_private(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        native: &Authority,
        refreshed: ProtectionResult,
        selection: &crate::private_network::CheckedSelection,
        maximum: usize,
        timeout: Duration,
    ) -> Result<cec_api::Response> {
        self.check_protection_result(wallet, &refreshed)?;
        let protected = refreshed.protected;
        wallet.pndr_submit_private(
            view,
            &self.genesis,
            protected.command,
            &refreshed.checked,
            &protected.archive,
            native,
            selection,
            maximum,
            timeout,
            &|| self.trusted_now(),
        )
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn submit_local(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        native: &Authority,
        refreshed: ProtectionResult,
        selection: &crate::pndr_owner_runtime::CheckedLocalSelection,
        maximum: usize,
        timeout: Duration,
        observation_deadline: Option<Instant>,
        owner_current: &dyn Fn() -> bool,
    ) -> Result<cec_api::Response> {
        self.check_protection_result(wallet, &refreshed)?;
        let protected = refreshed.protected;
        let join_fee_history = |wallet: &mut WalletV2, view: &mut VerifiedIncremental, height| {
            self.join_w16_w20_s06_fee_authority(
                wallet, view, protected.command, height, observation_deadline,
            )
        };
        let fee_history: Option<&crate::wallet_v2::pndr_send::FeeReleaseHistory<'_>> =
            self.is_w16_w20_s06_history().then_some(&join_fee_history);
        wallet.pndr_submit_transport(
            view,
            &self.genesis,
            protected.command,
            &refreshed.checked,
            &protected.archive,
            native,
            crate::wallet_v2::pndr_send::SubmissionTransport::Local(selection, owner_current),
            maximum,
            timeout,
            &|| self.trusted_now(),
            fee_history,
        )
    }

    /// Reopen the selected wallet through the existing history recovery path.
    /// An interrupted public change still needs a genuine CompletedReplay;
    /// archive validity alone never authorizes selecting its public state.
    pub(crate) fn reopen_published(
        &self,
        indexed: &Path,
        keyring: &Path,
        wallet: Id,
        deadline: Option<Instant>,
    ) -> Result<(WalletV2, VerifiedIncremental)> {
        self.reopen_published_inner(indexed, keyring, wallet, deadline, None, None)
            .map(|(opened, _)| opened)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn reopen_b06_for_start(
        self: &Arc<Self>,
        indexed: &Path,
        keyring: &Path,
        wallet: Id,
        deadline: Instant,
        chain: crate::pndr_owner_backend::ChainDispatch,
    ) -> Result<(
        (WalletV2, VerifiedIncremental),
        cec_abci::pndr_publication::B06NativeUseGuard,
    )> {
        let check = self.b06_startup_check(chain.clone(), deadline)?;
        let completed: Arc<
            dyn Fn(&cec_abci::incremental::CompletedReplay) -> Result<()> + Send + Sync,
        > = Arc::new(move |completed| chain.check_completed(completed));
        let (opened, guard) = self.reopen_published_inner(
            indexed,
            keyring,
            wallet,
            Some(deadline),
            Some(check),
            Some(completed),
        )?;
        Ok((opened, guard.ok_or(WalletError::RecoveryGuarded)?))
    }

    fn reopen_published_inner(
        &self,
        indexed: &Path,
        keyring: &Path,
        wallet: Id,
        deadline: Option<Instant>,
        native_check: Option<Arc<dyn Fn() -> cec_abci::pndr_publication::Result<()> + Send + Sync>>,
        native_completed: Option<
            Arc<dyn Fn(&cec_abci::incremental::CompletedReplay) -> Result<()> + Send + Sync>,
        >,
    ) -> Result<(
        (WalletV2, VerifiedIncremental),
        Option<cec_abci::pndr_publication::B06NativeUseGuard>,
    )> {
        let _scope = match deadline {
            Some(deadline) => {
                if Instant::now() >= deadline {
                    return Err(WalletError::History);
                }
                Some(cec_abci::pndr_transport::request_deadline_scope(deadline))
            }
            None => None,
        };
        let authority = self.connect()?;
        authority
            .check_retained_epoch(keyring)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        // Install before any opener can resume retained private/history WAL.
        // ReadOnlyOpen permits observation but refuses every effect until the
        // actual clean opened head activates this same native-owned scope.
        let native_use = native_check
            .as_ref()
            .map(|check| {
                let descriptor = self.genesis.ledger().descriptor();
                let result = match (descriptor.dpos_s02_candidate(), descriptor.dpos_b04_local()) {
                    #[cfg(feature = "pndr-local-network-candidate")]
                    (true, false) => authority.set_dpos_s02_native_use_guard(
                        &self.genesis,
                        keyring,
                        wallet,
                        check.clone(),
                    ),
                    (false, true) => authority.set_b04_native_use_guard(
                        &self.genesis,
                        keyring,
                        wallet,
                        check.clone(),
                    ),
                    _ => authority.set_b06_native_use_guard(
                        &self.genesis,
                        keyring,
                        wallet,
                        check.clone(),
                    ),
                };
                result.map_err(|_| WalletError::RecoveryGuarded)
            })
            .transpose()?;
        // new() already pinned this startup's actual helper bytes. Reuse its
        // trusted paths; no caller-supplied replay verdict or new timeout exists.
        let paths = HistoryPaths {
            helper: &self.config.history_helper.path,
            engine_genesis: &self.config.engine_genesis,
            blocks: &self.config.history_blocks,
            pages: &self.config.public_pages,
        };
        let opened = if let Some(selected) = &self.protected {
            let deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(600));
            if self.genesis.ledger().descriptor().dpos_b04_local()
                && keyring.as_os_str()
                    == Path::new(cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT)
                        .join("keyring")
                        .as_os_str()
                && let (Some(guard), Some(completed)) =
                    (native_use.as_ref(), native_completed.as_ref())
            {
                pndr_import_history::reopen_b04_native_history_with_identity(
                    indexed,
                    keyring,
                    wallet,
                    &self.genesis,
                    &paths,
                    authority,
                    deadline,
                    &selected.financial_identity,
                    guard,
                    completed.as_ref(),
                )
            } else {
                pndr_import_history::reopen_publication_with_history_until_with_identity(
                    indexed,
                    keyring,
                    wallet,
                    &self.genesis,
                    &paths,
                    authority,
                    deadline,
                    &selected.financial_identity,
                )
            }
        } else {
            match deadline {
                Some(deadline) => pndr_import_history::reopen_publication_with_history_until(
                    indexed,
                    keyring,
                    wallet,
                    &self.genesis,
                    &paths,
                    authority,
                    deadline,
                ),
                None => pndr_import_history::reopen_publication_with_history(
                    indexed,
                    keyring,
                    wallet,
                    &self.genesis,
                    &paths,
                    authority,
                ),
            }
        }?;
        if let Some(check) = native_check {
            check().map_err(|_| WalletError::RecoveryGuarded)?;
        }
        Ok((opened, native_use))
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn b06_startup_check(
        self: &Arc<Self>,
        chain: crate::pndr_owner_backend::ChainDispatch,
        deadline: Instant,
    ) -> Result<Arc<dyn Fn() -> cec_abci::pndr_publication::Result<()> + Send + Sync>> {
        let descriptor = self.genesis.ledger().descriptor();
        if !(descriptor.dpos_b06_local()
            || descriptor.dpos_b04_local()
            || descriptor.dpos_s02_candidate())
            || !descriptor.network_admission_allowed()
            || self.protected.is_none()
            || self.pinned_writer.is_none()
            || !self.current_local_capacity()?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        if descriptor.dpos_s02_candidate() {
            cec_core::pndr_dpos_s02_binding::verify_manifest(permit.manifest())
                .map_err(|_| WalletError::Network)?;
        } else if descriptor.dpos_b04_local() {
            if permit.manifest()["schema_version"]
                != cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
            {
                return Err(WalletError::Network);
            }
            cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        } else {
            if permit.manifest()["schema_version"]
                != cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
            {
                return Err(WalletError::Network);
            }
            cec_core::pndr_dpos_b06_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| WalletError::Network)?;
        }
        let services = self.clone();
        let check = Arc::new(move || {
            let result = (|| -> Result<()> {
                if Instant::now() >= deadline {
                    return Err(WalletError::RecoveryGuarded);
                }
                chain.check()?;
                services.read_record(&services.config.writer_context, 40)?;
                chain.check()
            })();
            result.map_err(|_| cec_abci::pndr_publication::Error::Guarded)
        });
        check().map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(check)
    }

    /// Join the selected owner history to this session's sealed native F before
    /// starting its actor. No caller-supplied height selects this target.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn advance_b06_startup_history(
        self: &Arc<Self>,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        chain: crate::pndr_owner_backend::ChainDispatch,
        deadline: Instant,
        native_use: &cec_abci::pndr_publication::B06NativeUseGuard,
    ) -> Result<()> {
        let check = self.b06_startup_check(chain.clone(), deadline)?;
        check().map_err(|_| WalletError::RecoveryGuarded)?;
        wallet
            .store
            .joint_head()?
            .activate_b06_native_use_guard(native_use)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if view.height() > chain.height() {
            return Err(WalletError::History);
        }
        if view.height() == chain.height() {
            chain.check_selected_view(view)?;
            return check().map_err(|_| WalletError::RecoveryGuarded);
        }
        // Keep the existing bounded importer turn; no intermediate prefix is
        // installed in place of the exact independently trusted native F.
        if chain.height() - view.height() > crate::runtime_history::MAX_TURN {
            return Err(WalletError::History);
        }
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
        let publication = wallet
            .store
            .joint_head()?
            .publication_authority()
            .ok_or(WalletError::RecoveryGuarded)?;
        publication
            .check_retained_epoch(wallet.store.joint_head()?.keyring_directory())
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.config.history_helper.open()?;
        if (self.genesis.ledger().descriptor().dpos_b04_local()
            || self.genesis.ledger().descriptor().dpos_s02_candidate())
            && self
                .genesis
                .ledger()
                .descriptor()
                .network_admission_allowed()
            && let Some(restored) = recovery_same_pair_restore_layout(
                &self.config.original,
                &self.config.endpoint_root,
                &self.config.writer_context,
                &self.config.owner_root,
            )
            && (restored.as_os_str()
                == Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT).as_os_str()
                || cec_core::pndr_dpos_s02_binding::run_for_restored(&restored).is_some())
        {
            // Recovery retained its then-current public corpus. Fill this same
            // selected cache from the authenticated original history source;
            // the sealed native F below remains the exact replay target.
            let observed =
                self.download_protected_restored_history(&restored, view.height(), deadline)?;
            nam_history_tip_covers(observed, chain.height())?;
            check().map_err(|_| WalletError::RecoveryGuarded)?;
        }
        let advanced = pndr_import_history::advance_until_checked(
            wallet,
            &self.genesis,
            &HistoryPaths {
                helper: &self.config.history_helper.path,
                engine_genesis: &self.config.engine_genesis,
                blocks: &self.config.history_blocks,
                pages: &self.config.public_pages,
            },
            chain.height(),
            deadline,
            &|completed| chain.check_completed(completed),
        )?;
        // Keep the guard alive through the asynchronous return and final exact
        // selected-snapshot check. Failure leaves existing publication WAL and
        // recovery duties intact; no actor or new payment is started.
        if Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        self.read_record(&self.config.writer_context, 40)?;
        chain.check_selected_view(&advanced)?;
        *view = advanced;
        Ok(())
    }

    /// This only activates independently replayed history. The target height is
    /// a bound to verify, never a supplied paid/finality assertion.
    pub(crate) fn advance_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        height: u64,
        deadline: Instant,
    ) -> Result<()> {
        self.advance_history_input(wallet, view, height, deadline, true, None)
    }

    pub(crate) fn is_w16_w20_s05_history(&self) -> bool {
        use cec_core::pndr_s28_grant::{W16_W20_FINANCIAL_ROOTS, WALLET_W16_W20_S03_ROOT};
        self.protected.is_some()
            && W16_W20_FINANCIAL_ROOTS.into_iter().any(|root| {
                root != WALLET_W16_W20_S03_ROOT
                    && self.config.endpoint_root == Path::new(root).join("p")
                    && self.config.history_blocks == Path::new(root).join("native/blocks")
            })
    }

    pub(crate) fn is_w16_w20_s06_history(&self) -> bool {
        use cec_core::pndr_dpos_s06_binding::{FINANCIAL_BINDING_SCHEMA, is_financial_fixture_root};
        let Some(root) = self.config.endpoint_root.parent().filter(|root| is_financial_fixture_root(root)) else {
            return false;
        };
        let descriptor = self.genesis.ledger().descriptor();
        self.protected.is_some()
            && self.config.endpoint_root == root.join("p")
            && self.config.owner_root == root.join("custody/p/account")
            && self.config.history_blocks == root.join("history")
            && descriptor.dpos_s06_local()
            && descriptor.local_pndr_authorization().is_some_and(|permit| {
                permit.manifest()["pndr_binding"]["schema_version"] == FINANCIAL_BINDING_SCHEMA
            })
    }

    pub(crate) fn is_w16_w20_s07_history(&self) -> bool {
        let Some(root) = self.config.endpoint_root.parent() else {
            return false;
        };
        let Some(schema) = cec_core::pndr_dpos_s06_binding::lifecycle_binding_schema(root) else {
            return false;
        };
        let descriptor = self.genesis.ledger().descriptor();
        let ordinary_role = ["p", "q"].into_iter().any(|role| {
            self.config.endpoint_root == root.join(role)
                && self.config.owner_root
                    == cec_core::pndr_dpos_s06_binding::financial_owner_root(root, role)
        });
        let third_desktop_role = [
            cec_core::pndr_dpos_s06_binding::GUI_S03_R1_BINDING_SCHEMA,
            cec_core::pndr_dpos_s06_binding::GUI_S04_R1_BINDING_SCHEMA,
            cec_core::pndr_dpos_s06_binding::GUI_S05_R1_BINDING_SCHEMA,
            cec_core::pndr_dpos_s06_binding::GUI_S05_R2_BINDING_SCHEMA,
            cec_core::pndr_dpos_s06_binding::GUI_S05_R3_BINDING_SCHEMA,
            cec_core::pndr_dpos_s06_binding::GUI_S07_R1_BINDING_SCHEMA,
            cec_core::pndr_dpos_s06_binding::GUI_S07_R2_BINDING_SCHEMA,
            cec_core::pndr_dpos_s06_binding::GUI_S07_R3_BINDING_SCHEMA,
            cec_core::pndr_dpos_s06_binding::GUI_S18_R1_BINDING_SCHEMA,
            cec_core::pndr_wallet_gui_s25_binding::SCHEMA,
            cec_core::pndr_wallet_installed_binding::BINDING_SCHEMA,
        ].contains(&schema)
            && self.config.endpoint_root == root.join("r")
            && self.config.owner_root == root.join("custody/r/account");
        self.protected.is_some()
            && (ordinary_role || third_desktop_role)
            && self.config.history_blocks == root.join("history")
            && descriptor.dpos_s06_local()
            && descriptor.local_pndr_authorization().is_some_and(|permit| {
                permit.manifest()["pndr_binding"]["schema_version"] == schema
            })
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn is_gui_receive_history(&self) -> bool {
        use cec_core::pndr_dpos_s06_binding::{
            GUI_S02_R2_ROOT, GUI_S02_R3_ROOT, GUI_S03_R1_ROOT, GUI_S04_R1_ROOT, GUI_S05_R1_ROOT,
            GUI_S05_R2_ROOT, GUI_S05_R3_ROOT, GUI_S07_R1_ROOT, GUI_S07_R2_ROOT, GUI_S07_R3_ROOT,
            GUI_S18_R1_ROOT,
        };
        self.is_w16_w20_s07_history()
            && ([GUI_S03_R1_ROOT, GUI_S04_R1_ROOT, GUI_S05_R1_ROOT, GUI_S05_R2_ROOT, GUI_S05_R3_ROOT,
                GUI_S07_R1_ROOT, GUI_S07_R2_ROOT, GUI_S07_R3_ROOT, GUI_S18_R1_ROOT,
                cec_core::pndr_wallet_gui_s25_binding::RUN_ROOT,
                cec_core::pndr_wallet_installed_binding::RUN_ROOT]
                .into_iter()
                .any(|root| self.config.endpoint_root.parent() == Some(Path::new(root)))
                || [GUI_S02_R2_ROOT, GUI_S02_R3_ROOT].into_iter().any(|root| {
                    self.config.endpoint_root.as_os_str() == Path::new(root).join("q").as_os_str()
                }))
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn advance_gui_receive_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        deadline: Instant,
    ) -> Result<()> {
        if !self.is_gui_receive_history() {
            return Err(WalletError::RecoveryGuarded);
        }
        let height = self.available_w16_w20_s06_history(view.height());
        // Import the checked signed mirror and update the recipient scan.
        self.advance_history_prefix(wallet, view, height, deadline, false)
    }

    /// The live fixture mirrors the selected node's canonical signed DATA.
    /// Coverage is only a replay target. Existing protected history admission
    /// verifies signatures, current authority and durable reconciliation.
    pub(crate) fn advance_w16_w20_local_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        deadline: Instant,
    ) -> Result<()> {
        if !(self.is_w16_w20_s06_history() || self.is_w16_w20_s07_history()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let height = self.available_w16_w20_s06_history(view.height());
        self.advance_history(wallet, view, height, deadline)
    }

    /// Catch up to the independently selected native F before extending it.
    /// Use the existing signed mirror and protected coherent history installer.
    pub(crate) fn advance_installed_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        chain: &crate::pndr_owner_backend::ChainDispatch,
        deadline: Instant,
    ) -> Result<()> {
        self.advance_installed_history_prefix(wallet, view, chain, deadline)?;
        self.reconcile_history_inclusions(wallet, view, deadline, None, Some(chain))
    }

    /// A reopened S25 owner's Start review may need a newer exact signed cut.
    /// Only an already acknowledged original with matching signed inclusion
    /// can finish its private change and input accounting before Start.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn catch_up_gui_s25_start_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        chain: &crate::pndr_owner_backend::ChainDispatch,
        deadline: Instant,
        contact: Id,
        original: [u8; 16],
    ) -> Result<()> {
        if !self.gui_s25_recovered_history() || view.height() > chain.height() {
            return Err(WalletError::RecoveryGuarded);
        }
        if view.height() == chain.height() {
            chain.check_installed_sync_base(view)?;
        } else {
            self.advance_installed_history_prefix(wallet, view, chain, deadline)?;
        }
        if let Some((command, candidate)) =
            crate::pndr_owner_backend::gui_s25_acknowledged_original(&mut wallet.store, original)?
        {
            crate::pndr_owner_backend::recovered_observation_checkpoint(
                &mut wallet.store, view, contact,
            )?;
            if view.applied(&candidate).map_err(|_| WalletError::History)?.is_none() {
                return Err(WalletError::RecoveryGuarded);
            }
            self.reconcile_history_inclusions(wallet, view, deadline, Some(command), Some(chain))?;
        }
        Ok(())
    }

    fn advance_installed_history_prefix(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        chain: &crate::pndr_owner_backend::ChainDispatch,
        deadline: Instant,
    ) -> Result<()> {
        #[cfg(feature = "pndr-local-network-candidate")]
        let recovered = if self.gui_s25_recovered_history() {
            chain.check()?;
            let observed = self.download_protected_restored_history(
                &self.config.owner_root, view.height(), deadline,
            )?;
            nam_history_tip_covers(observed, chain.height())?;
            chain.check()?;
            true
        } else {
            false
        };
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let recovered = false;
        if !recovered && !self.is_w16_w20_s07_history() {
            return Err(WalletError::RecoveryGuarded);
        }
        let catch_up = view.height() < chain.height();
        let target = if catch_up {
            chain.check()?;
            chain.height()
        } else {
            chain.check_installed_sync_base(view)?;
            self.available_w16_w20_s06_history(view.height())
        };
        if target > view.height() {
            self.config.history_helper.open()?;
            *view = pndr_import_history::advance_until_checked(
                wallet,
                &self.genesis,
                &HistoryPaths {
                    helper: &self.config.history_helper.path,
                    engine_genesis: &self.config.engine_genesis,
                    blocks: &self.config.history_blocks,
                    pages: &self.config.public_pages,
                },
                target,
                deadline,
                &|completed| {
                    if catch_up {
                        chain.check_completed(completed)
                    } else {
                        chain.check()
                    }
                },
            )?;
        } else {
            wallet.refresh_view(view)?;
        }
        chain.check_installed_sync_base(view)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn gui_s25_recovered_history(&self) -> bool {
        use cec_core::pndr_wallet_gui_s25_binding as s25;
        let descriptor = self.genesis.ledger().descriptor();
        self.protected.is_some()
            && self.receiver_evidence.is_some()
            && s25::is_restored_owner_root(&self.config.owner_root)
            && self.config.endpoint_root.as_os_str() == Path::new(s25::RUN_ROOT).join("q").as_os_str()
            && self.config.history_blocks == self.config.owner_root.join("history-cache")
            && descriptor.dpos_s06_local()
            && descriptor.network_admission_allowed()
            && descriptor.local_pndr_authorization().is_some_and(|permit| {
                s25::verify_manifest(permit.manifest()).is_ok()
            })
    }

    fn available_w16_w20_s06_history(&self, mut height: u64) -> u64 {
        let maximum = cec_core::pndr_s28_capacity::DposS06Local::MAX_NATIVE_HEIGHT;
        while height + 1 < maximum
            && self.config.history_blocks.join(format!("block-{}.json", height + 2)).is_file()
            && self.config.history_blocks.join(format!("commit-{}.json", height + 2)).is_file()
        {
            height += 1;
        }
        height
    }

    /// An untrusted fee QC tag identifies the minimum needed signed successor.
    /// Never change a wallet selection based on the tag alone.
    #[cfg(feature = "pndr-local-network-candidate")]
    fn join_w16_w20_s06_fee_authority(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        original: Id,
        effective_height: u64,
        observation_deadline: Option<Instant>,
    ) -> Result<()> {
        if !self.is_w16_w20_s06_history() {
            return Err(WalletError::RecoveryGuarded);
        }
        let required = effective_height.saturating_sub(1);
        if view.height() >= required {
            return Ok(());
        }
        let maximum = cec_core::pndr_s28_capacity::DposS06Local::MAX_NATIVE_HEIGHT;
        if effective_height > maximum {
            return Err(WalletError::History);
        }
        let local_deadline = |now| now + Duration::from_secs(120);
        let deadline = match (observation_deadline, cec_abci::pndr_transport::current_request_deadline()) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => local_deadline(Instant::now()),
        };
        // The existing mirror is sequential. The successor required for this
        // authority can have been signed just after its latest complete cut.
        let block = self.config.history_blocks.join(format!("block-{effective_height}.json"));
        let commit = self.config.history_blocks.join(format!("commit-{effective_height}.json"));
        while !block.is_file() || !commit.is_file() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(WalletError::NotSynchronized);
            }
            std::thread::sleep(remaining.min(Duration::from_millis(250)));
        }
        eprintln!("PNDR_SUBMIT stage=FEE_AUTHORITY_HISTORY");
        // A fee receipt observation has no sibling finalization scope.
        self.advance_history_input(wallet, view, required, deadline, true, Some(original))
    }

    /// Observe the immutable selected network artifact for the already
    /// protected original. Every failure leaves the old guards in place.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn recover_w16_w20_s06_reserve(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        selection: &crate::pndr_owner_runtime::CheckedLocalSelection,
        timeout: Duration,
        deadline: Instant,
    ) -> Result<()> {
        if !self.is_w16_w20_s06_history()
            || !operation.reserve_only()
            || !selection.matches_genesis(&self.genesis)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let command = operation.native_command;
        wallet.pndr_context(view)?;
        let outbox = wallet.store.pndr_outbox(&command)?.ok_or(WalletError::RecoveryGuarded)?;
        if !wallet.store.pndr_workflow_initial_protection(&command)? {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.store.private_transport_pin(Some(selection.durable_pin()))?;
        let existing = wallet.store.pndr_fee_release_evidence(&command)?;
        let already_retained = existing.is_some();
        let evidence = if let Some(old) = existing {
            old
        } else {
            let id = hex::encode(outbox.tx);
            let observed = {
                // Only this read inherits the synthesized observation scope.
                // A genuine outer effect parent remains in force for the
                // standard protected publication below.
                let _read_deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
                selection.read_fee_group(id.clone(), timeout)
                    .map_err(|_| WalletError::NotSynchronized)?
            };
            let encoded = observed["group_b64"].as_str().ok_or(WalletError::Receipt)?;
            let raw = cec_api::decode(encoded, cec_core::conditional::MAX_GROUP_BYTES)
                .map_err(|_| WalletError::Receipt)?;
            let group = cec_core::conditional::FeeGroup::decode(&raw)
                .map_err(|_| WalletError::Receipt)?;
            if observed["tx_id_hex"] != id || observed["target_id_hex"] != id
                || cec_api::encode(&raw) != encoded
                || group.encode().map_err(|_| WalletError::Receipt)? != raw
                || group.target != outbox.bytes
            {
                return Err(WalletError::Receipt);
            }
            crate::pndr_api::FeeReleaseEvidence {
                transaction_id_hex: id,
                reserve_b64: Some(cec_api::encode(&group.reserve)),
                group_b64: None,
            }
        };
        self.join_w16_w20_s06_fee_authority(
            wallet, view, command,
            crate::wallet_v2::pndr_send::fee_release_authority_height(&evidence)?,
            Some(deadline),
        )?;
        let reserve = cec_api::decode(
            evidence.reserve_b64.as_deref().ok_or(WalletError::Receipt)?,
            cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES,
        ).map_err(|_| WalletError::Receipt)?;
        let target_state = view.fee_target_state(&outbox.bytes)
            .map_err(|_| WalletError::History)?;
        let verified = match target_state {
            cec_ledger::fee_market::TargetState::Pending => view.validate_fee_target(&outbox.bytes, &reserve),
            _ if already_retained => {
                let group = cec_core::conditional::FeeGroup {
                    target: outbox.bytes.clone(), reserve, publish: None, additions: Vec::new(),
                }.encode().map_err(|_| WalletError::Receipt)?;
                view.verify_fee_group_evidence(&group)
            }
            _ => return Err(WalletError::TerminalOperation),
        }.map_err(|_| WalletError::History)?;
        if verified != outbox.tx {
            return Err(WalletError::Receipt);
        }
        if !already_retained {
            if Instant::now() >= deadline {
                return Err(WalletError::NotSynchronized);
            }
            wallet.store.check_joint_selection(view.selection_hash())?;
            wallet.store.pndr_retain_fee_release_evidence(command, &evidence)?;
            wallet.refresh_view(view)?;
        }
        Ok(())
    }

    /// The selected signed-component fixture has no resident consensus daemon.
    /// A contiguous local successor supplies a target hint only. The ordinary
    /// history path verifies signatures, inclusion and authenticated ownership.
    pub(crate) fn advance_w16_w20_s05_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        deadline: Instant,
    ) -> Result<()> {
        let descriptor = self.genesis.ledger().descriptor();
        if !self.is_w16_w20_s05_history()
            || descriptor.dpos_enabled()
            || descriptor.local_pndr_authorization().is_none_or(|permit| {
                permit.manifest()["schema_version"] != "cec-nam-local-network-authorization-v1"
            })
            || !self.current_local_capacity()?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut height = view.height();
        let blocks = &self.config.history_blocks;
        // The exact signer selection ends at H5 or H7, each an independent successor.
        use cec_core::pndr_s28_grant::{
            WALLET_W16_W20_S05_SPLIT_REPAIR_ROOT, WALLET_W16_W20_S05_SPLIT_ROOT,
        };
        let split = [WALLET_W16_W20_S05_SPLIT_ROOT, WALLET_W16_W20_S05_SPLIT_REPAIR_ROOT]
            .into_iter()
            .any(|root| self.config.history_blocks == Path::new(root).join("native/blocks"));
        let limit = if split { 6 } else { 4 };
        while height < limit
            && blocks.join(format!("block-{}.json", height + 2)).is_file()
            && blocks.join(format!("commit-{}.json", height + 2)).is_file()
        {
            height += 1;
        }
        self.advance_history(wallet, view, height, deadline)
    }

    /// Use the independent native history endpoint authenticated by the live
    /// shared-account permit. The downloaded height is a hint until the
    /// ordinary replay and private reconciliation commit it.
    pub(crate) fn refresh_shared_account_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        deadline: Instant,
    ) -> Result<()> {
        self.refresh_shared_account_history_scoped(wallet, view, deadline, None)
    }
    /// Authenticated replay is shared DATA; original financial finalization is
    /// restricted before any sibling owning record or lock can be advanced.
    pub(crate) fn refresh_recovered_original_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        deadline: Instant,
        original: Id,
    ) -> Result<()> {
        let operation = wallet
            .store
            .pndr_workflow_native_operation(original)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if !matches!(
            operation.intent,
            crate::wallet_store::pndr_workflow_store::WorkflowIntent::Payment(_)
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.refresh_shared_account_history_scoped(wallet, view, deadline, Some(original))
    }
    fn refresh_shared_account_history_scoped(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        deadline: Instant,
        original: Option<Id>,
    ) -> Result<()> {
        let descriptor = self.genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let manifest = permit.manifest();
        if manifest["schema_version"]
            .as_str()
            .and_then(cec_core::pndr_wallet_w06_s09_binding::for_authorization)
            .is_none()
            && manifest["schema_version"] != cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
            && manifest["schema_version"]
                != cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
            && manifest["schema_version"]
                .as_str()
                .and_then(cec_core::pndr_wallet_w06_s06_r2_binding::for_authorization)
                .is_none()
        {
            return Err(WalletError::Network);
        }
        if self.protected.is_none()
            || !descriptor.dpos_s06_local()
            || !self.check_selected_original_services()?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let address: std::net::SocketAddr = manifest["nodes"][1]["api_address"]
            .as_str()
            .ok_or(WalletError::Network)?
            .parse()
            .map_err(|_| WalletError::Network)?;
        if !address.ip().is_loopback() || address.port() == 0 {
            return Err(WalletError::Network);
        }
        let history = crate::runtime_history::HistoryConfig {
            address,
            private_network: None,
            cache: self.config.history_blocks.clone(),
            request_timeout: Duration::from_secs(30),
        };
        let tip = crate::runtime_history::download_p10_snapshot(
            &history,
            view.height(),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| WalletError::History)?;
        if original.is_some() {
            // Reconcile the selected original even when this verified prefix
            // was already present at cold open and the native tip is unchanged.
            self.advance_history_input(wallet, view, tip, deadline, false, original)?;
        } else if tip > view.height() {
            self.advance_downloaded_history(wallet, view, tip, deadline)?;
        }
        Ok(())
    }

    /// Resolve an uncertain selected local Swap candidate from independently authenticated
    /// original history before considering another outward release. The source
    /// tip selects bounded DATA; exact native replay and normal outbox joins
    /// establish inclusion and retire only its original owned inputs.
    pub(crate) fn refresh_swaps_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        deadline: Instant,
    ) -> Result<u64> {
        let tip = self.download_swaps_history(view.height(), deadline, false)?;
        self.advance_downloaded_history(wallet, view, tip, deadline)?;
        Ok(view.height())
    }

    /// The informational Abort route only verifies a public suffix. Financial
    /// callers above retain their normal durable selected-history path.
    pub(crate) fn observe_swaps_history(
        &self,
        wallet: &WalletV2,
        deadline: Instant,
    ) -> Result<cec_abci::incremental::ObservedIncremental> {
        self.config.history_helper.open()?;
        pndr_import_history::observe_with(
            wallet,
            &self.genesis,
            &HistoryPaths {
                helper: &self.config.history_helper.path,
                engine_genesis: &self.config.engine_genesis,
                blocks: &self.config.history_blocks,
                pages: &self.config.public_pages,
            },
            deadline,
            |from, parent| self.download_swaps_history(from, parent, true),
        )
    }

    fn download_swaps_history(
        &self,
        from: u64,
        deadline: Instant,
        observation_only: bool,
    ) -> Result<u64> {
        let descriptor = self.genesis.ledger().descriptor();
        if !descriptor.swaps_local() || !self.check_selected_original_services()? {
            return Err(WalletError::Network);
        }
        let original = self.original()?;
        let raw = self.read_record(
            &self
                .config
                .original
                .parent()
                .ok_or(WalletError::Network)?
                .join("history-trust"),
            crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
        )?;
        let source: crate::pndr_owner_restore::NamS12HistorySourceV1 = if descriptor
            .swaps_s08_local()
        {
            crate::pndr_owner_restore::SwapsS08HistorySourceV1::decode(&raw, &original.0)?.into()
        } else if descriptor.swaps_s18_local() {
            crate::pndr_owner_restore::SwapsS18HistorySourceV1::decode(&raw, &original.0)?.into()
        } else if descriptor.swaps_s09_local() {
            crate::pndr_owner_restore::SwapsS09HistorySourceV1::decode(&raw, &original.0)?.into()
        } else if descriptor.swaps_s07_local() {
            crate::pndr_owner_restore::SwapsS07HistorySourceV1::decode(&raw, &original.0)?.into()
        } else if descriptor.swaps_s06_local() {
            crate::pndr_owner_restore::SwapsS06HistorySourceV1::decode(&raw, &original.0)?.into()
        } else if descriptor.swaps_s05_local() {
            crate::pndr_owner_restore::SwapsS05HistorySourceV1::decode(&raw, &original.0)?.into()
        } else {
            crate::pndr_owner_restore::SwapsS04HistorySourceV1::decode(&raw, &original.0)?.into()
        };
        let trust = source.history.initialization_trust()?;
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        if source.history_helper_path != self.config.history_helper.path
            || source.history_helper_sha256_hex != hex::encode(self.config.history_helper.sha256)
            || source.history.source.engine_genesis_sha256_hex
                != hex::encode(self.genesis.engine_sha256())
            || trust.genesis.artifact != descriptor.nam_genesis().artifact_identity()
            || trust.genesis.proof != descriptor.profile_id()
            || trust.genesis.policy != descriptor.nam_context().policy
            || trust.descriptor != cec_ledger::descriptor_digest(descriptor.bytes())
            || source.history.authorization()?
                != cec_core::cj::encode(permit.manifest()).map_err(|_| WalletError::Artifact)?
        {
            return Err(WalletError::Network);
        }
        let history = crate::runtime_history::HistoryConfig {
            address: source.history.source.address,
            private_network: None,
            cache: self.config.history_blocks.clone(),
            request_timeout: Duration::from_secs(30),
        };
        let download = if observation_only {
            crate::runtime_history::download_p10_observation
        } else {
            crate::runtime_history::download_p10_snapshot
        };
        let tip = download(
            &history,
            from,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| WalletError::History)?;
        Ok(tip)
    }

    /// Obtain later public DATA from the selected encrypted original source.
    /// The returned tip is coverage only; callers still replay and authenticate
    /// every byte before selecting any financial or native history successor.
    fn download_protected_restored_history(
        &self,
        restored: &Path,
        after: u64,
        deadline: Instant,
    ) -> Result<u64> {
        // Read the selected encrypted original history input;
        // no legacy original-inputs directory is mounted.
        if self.protected.is_none() || !self.current_local_capacity()? {
            return Err(WalletError::RecoveryGuarded);
        }
        let raw_history = self.read_record(
            &restored_service_inputs(restored).join("history-trust"),
            crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
        )?;
        let original = self.original()?;
        let history = if is_shared_destination(restored) {
            crate::pndr_owner_restore::decode_protected_wallet_history(&raw_history, &original.0)?
                .history
        } else {
            crate::pndr_owner_restore::RecoveryProfile::from_destination(restored)?
                .history(&raw_history, &original.0)?
                .history
        };
        let config = crate::runtime_history::HistoryConfig {
            address: history.source.address,
            private_network: None,
            cache: self.config.history_blocks.clone(),
            request_timeout: Duration::from_secs(30),
        };
        crate::runtime_history::download_p10_snapshot(
            &config,
            after,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| WalletError::History)
    }

    /// Restore has already fetched its original-source snapshot into the bound
    /// cache while the incomplete guard remains required. Skip that duplicate
    /// fetch only; the same native replay, publication and reconciliation below
    /// must authenticate every cached byte before changing the selected state.
    pub(crate) fn advance_downloaded_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        height: u64,
        deadline: Instant,
    ) -> Result<()> {
        self.advance_history_input(wallet, view, height, deadline, false, None)
    }

    pub(crate) fn advance_recovered_original_history(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        height: u64,
        deadline: Instant,
        original: Id,
    ) -> Result<()> {
        let operation = wallet
            .store
            .pndr_workflow_native_operation(original)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if !matches!(
            operation.intent,
            crate::wallet_store::pndr_workflow_store::WorkflowIntent::Payment(_)
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.advance_history_input(wallet, view, height, deadline, true, Some(original))
    }

    fn advance_history_prefix(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        height: u64,
        deadline: Instant,
        fetch_original: bool,
    ) -> Result<()> {
        if height < view.height() {
            return Err(WalletError::History);
        }
        self.config.history_helper.open()?;
        if height > view.height() {
            if fetch_original {
                if let Some(source) = self.nam_restored_source()? {
                    // Restore retained only its then-current public corpus. The
                    // ordinary restored owner obtains later DATA from that same
                    // original-kit source before the unchanged native verifier
                    // can replay it. Neither source tip nor download is authority.
                    let config = nam_original_history_config(
                        &source,
                        &self.original()?,
                        &self.config.history_blocks,
                    )?;
                    let observed = crate::runtime_history::download_p10_snapshot(
                        &config,
                        view.height(),
                        Arc::new(std::sync::atomic::AtomicBool::new(false)),
                        deadline,
                    )
                    .map_err(|failure| {
                        eprintln!(
                            "PNDR_OWNER_HISTORY stage=ORIGINAL_NAM_SUFFIX class={:?}",
                            failure.error
                        );
                        WalletError::History
                    })?;
                    nam_history_tip_covers(observed, height)?;
                }
                if self.genesis.ledger().descriptor().nam_s12_local()
                    || self.genesis.ledger().descriptor().dpos_s06_local()
                    || self.genesis.ledger().descriptor().dpos_s02_candidate()
                    || (self.genesis.ledger().descriptor().dpos_b06_local()
                        || self.genesis.ledger().descriptor().dpos_b04_local())
                    || self.genesis.ledger().descriptor().swaps_local()
                {
                    let restored = recovery_same_pair_restore_layout(
                        &self.config.original,
                        &self.config.endpoint_root,
                        &self.config.writer_context,
                        &self.config.owner_root,
                    );
                    if let Some(restored) = restored {
                        let observed = if is_recovered_master(&restored)
                            || cec_core::pndr_dpos_s02_binding::run_for_restored(&restored)
                                .is_some()
                            || restored
                                == Path::new(
                                    cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT,
                                )
                            || is_shared_destination(&restored)
                        {
                            self.download_protected_restored_history(
                                &restored,
                                view.height(),
                                deadline,
                            )?
                        } else {
                            crate::pndr_owner_restore::recovery_refresh_restored_history(
                                &restored,
                                view.height(),
                                deadline,
                            )?
                        };
                        nam_history_tip_covers(observed, height)?;
                    }
                }
            }
            while view.height() < height {
                let from = view.height();
                let end = from
                    .checked_add((height - from).min(crate::runtime_history::MAX_TURN))
                    .ok_or(WalletError::Arithmetic)?;
                if end <= from {
                    return Err(WalletError::History);
                }
                // Each genuine coherent prefix uses the same original parent;
                // another turn never renews the caller's history allowance.
                let advanced = pndr_import_history::advance_until(
                    wallet,
                    &self.genesis,
                    &HistoryPaths {
                        helper: &self.config.history_helper.path,
                        engine_genesis: &self.config.engine_genesis,
                        blocks: &self.config.history_blocks,
                        pages: &self.config.public_pages,
                    },
                    end,
                    deadline,
                )?;
                if advanced.height() != end {
                    return Err(WalletError::History);
                }
                *view = advanced;
            }
        } else {
            // The requested prefix is already independently verified. Rebind
            // its view to the current selected wallet head; the suffix helper
            // requires a strictly positive advance and cannot perform a no-op.
            wallet.refresh_view(view)?;
        }
        Ok(())
    }

    fn advance_history_input(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        height: u64,
        deadline: Instant,
        fetch_original: bool,
        original: Option<Id>,
    ) -> Result<()> {
        self.advance_history_prefix(wallet, view, height, deadline, fetch_original)?;
        self.reconcile_history_inclusions(wallet, view, deadline, original, None)
    }

    fn reconcile_history_inclusions(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        deadline: Instant,
        original: Option<Id>,
        chain: Option<&crate::pndr_owner_backend::ChainDispatch>,
    ) -> Result<()> {
        // Replay establishes genuine native inclusion, but does not itself
        // retire a sender's private operation/input locks. Obtain the ordinary
        // checked token for each exact S25 outbox that the verified view applied.
        // Page by immutable command identity so committing one retirement does
        // not invalidate a snapshot cursor or impose a lifetime command limit.
        let mut after = None;
        loop {
            // One bounded page may establish that the selected history needs
            // no sender work. A completed empty/terminal page is not a new
            // operation whose admission depends on leftover replay time.
            let operations = if original.is_some() {
                // Restricted recovery selects the exact original before looking
                // up its outbox; it must never read a sibling finalizer page.
                history_reconciliation_operations(&mut wallet.store, original, after)?
                    .into_iter()
                    .map(|operation| {
                        let pending_tx = match wallet
                            .store
                            .pndr_outbox(&operation.native_command)?
                        {
                            Some(outbox)
                                if !wallet.store.state_data(&outbox.tx)?.is_some_and(|state| {
                                    state.state == crate::wallet_store::CurrentState::Checkpointed
                                }) =>
                            {
                                Some(outbox.tx)
                            }
                            _ => None,
                        };
                        Ok(
                            crate::wallet_store::pndr_workflow_store::WorkflowReconciliationData {
                                operation,
                                pending_tx,
                            },
                        )
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                wallet.store.pndr_workflow_reconciliation_page(after, 32)?
            };
            let complete = operations.len() < 32;
            let pending = operations
                .iter()
                .filter_map(|row| row.pending_tx)
                .collect::<Vec<_>>();
            let applied = if pending.is_empty() {
                Vec::new()
            } else {
                view.applied_batch(&pending)
                    .map_err(|_| WalletError::History)?
            };
            let mut applied = applied.into_iter();
            for row in operations {
                let operation = row.operation;
                after = Some(operation.command);
                let Some(tx) = row.pending_tx else {
                    continue;
                };
                if applied.next().ok_or(WalletError::Artifact)?.is_none() {
                    continue;
                }
                // A previous inclusion in this page may have committed a
                // private update. Recheck current state before retiring this
                // one; the ordinary inspection below also validates its exact
                // outbox and selected public view after every refresh.
                if wallet
                    .store
                    .state_data(&tx)?
                    .is_some_and(|s| s.state == crate::wallet_store::CurrentState::Checkpointed)
                {
                    continue;
                }
                if Instant::now() >= deadline {
                    eprintln!("PNDR_OWNER_HISTORY stage=RECONCILE_OPERATION class=DEADLINE");
                    return Err(WalletError::History);
                }
                let included = wallet.pndr_inspect_inclusion(
                    view,
                    &self.genesis.crypto(),
                    operation.native_command,
                )?;
                if let Some(chain) = chain {
                    chain.check_installed_sync_base(view)?;
                }
                wallet.pndr_complete_nam_changes(
                    view,
                    included,
                    operation.native_command,
                    &self.envelope,
                )?;
                wallet.refresh_view(view)?;
            }
            if complete {
                break;
            }
            if Instant::now() >= deadline {
                eprintln!("PNDR_OWNER_HISTORY stage=RECONCILE_PAGE class=DEADLINE");
                return Err(WalletError::History);
            }
        }
        Ok(())
    }

    /// Notification-independent original-kit catalog/read flow. The pinned
    /// worker verifies catalog signatures, read responses and receipt equality.
    fn s18_r3_execution_selected(&self) -> bool {
        let route = cec_core::pndr_swaps_s18_binding::FRESH_R3;
        self.config.owner_root.as_os_str() == Path::new(route.restored).as_os_str()
            && self.config.endpoint_root.as_os_str() == Path::new(route.root).join("q").as_os_str()
            && (std::env::var_os("CEC_SWAPS_S18_OPERATION_SELECTION").is_some()
                || std::env::var_os("CEC_SWAPS_S18_OPERATION_SELECTION_SHA256").is_some())
    }

    fn s18_r3_discovery_execution(&self, configured: &WorkerPin) -> Result<WorkerPin> {
        let route = cec_core::pndr_swaps_s18_binding::FRESH_R3;
        let root = Path::new(route.root);
        let descriptor = self.genesis.ledger().descriptor();
        let protected = self
            .protected
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        if !descriptor.swaps_s18_local()
            || self.config.replacement_bootstrap.is_some()
            || self.config.owner_root.as_os_str() != Path::new(route.restored).as_os_str()
            || protected.records.root().as_os_str() != Path::new(route.restored).as_os_str()
            || self.config.original.as_os_str()
                != Path::new(route.restored).join("owner/original").as_os_str()
            || self.config.endpoint_root.as_os_str() != root.join("q").as_os_str()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        if cec_core::pndr_swaps_s18_binding::route_for_binding(&permit.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?
            != route
        {
            return Err(WalletError::Network);
        }
        let binding = cec_core::pndr_swaps_s18_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?;
        let logical_role = if self.config.current_discovery_worker.is_some() {
            "current_discovery"
        } else {
            "provider"
        };
        selected_service_worker_pin(
            logical_role,
            configured,
            binding
                .workers
                .get(logical_role)
                .ok_or(WalletError::Artifact)?,
            None,
        )?;
        let path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S18_OPERATION_SELECTION").ok_or(WalletError::Artifact)?,
        );
        let pin = std::env::var("CEC_SWAPS_S18_OPERATION_SELECTION_SHA256")
            .map_err(|_| WalletError::Artifact)?;
        execution_digest(&serde_json::json!(pin))?;
        let suffix = format!("-{}.json", &pin[..16]);
        let sequence = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("selection-"))
            .and_then(|name| name.strip_suffix(&suffix))
            .and_then(|name| name.parse::<u64>().ok())
            .filter(|sequence| *sequence >= 27)
            .ok_or(WalletError::Artifact)?;
        if path.as_os_str()
            != root
                .join(format!(
                    "live-continuations/selection-{sequence:04}-{}.json",
                    &pin[..16]
                ))
                .as_os_str()
        {
            return Err(WalletError::Artifact);
        }
        let parse = |raw: &[u8]| {
            cec_core::cj::parse_unique(raw, 2 * 1024 * 1024).map_err(|_| WalletError::Artifact)
        };
        let raw = read(&path, 2 * 1024 * 1024)?;
        if hex::encode(Sha256::digest(raw.as_slice())) != pin {
            return Err(WalletError::Artifact);
        }
        let selection = parse(&raw)?;
        if selection["schema"] != "cec-swaps-s18-r3-funded-continuation-v1"
            || selection["root"] != serde_json::json!(root)
            || selection["sequence"] != sequence
            || selection["stage"] != "accepted-native-claim-uncertain-before-payout"
            || selection["native_claim"]["command_id_hex"] != "8a5cbf94f599df1c70838bfba9640856"
            || selection["native_claim"]["local_request_id"]
                != selection["native_claim"]["command_id_hex"]
            || selection["native_claim"]["original_label"] != "native-claim"
        {
            return Err(WalletError::RecoveryGuarded);
        }
        execution_digest(&selection["native_claim"]["command_request_sha256"])?;
        let parent_raw = read(&root.join("controller-parent.json"), 2 * 1024 * 1024)?;
        let parent_sha256 = hex::encode(Sha256::digest(parent_raw.as_slice()));
        let parent = parse(&parent_raw)?;
        let runtime_raw = read(&root.join("runtime.json"), 262144)?;
        let runtime_sha256 = hex::encode(Sha256::digest(runtime_raw.as_slice()));
        let runtime = parse(&runtime_raw)?;
        let prelaunch_raw = read(&root.join("prelaunch-selection-0001.json"), 2 * 1024 * 1024)?;
        let prelaunch_sha256 = hex::encode(Sha256::digest(prelaunch_raw.as_slice()));
        let prelaunch = parse(&prelaunch_raw)?;
        let manifest_raw = read(&root.join("native/manifest.json"), 2 * 1024 * 1024)?;
        let manifest_sha256 = hex::encode(Sha256::digest(manifest_raw.as_slice()));
        let manifest = parse(&manifest_raw)?;
        let standing = read(
            &root
                .parent()
                .ok_or(WalletError::Artifact)?
                .join("authority/standing-0001.json"),
            2 * 1024 * 1024,
        )?;
        let plan = read(&root.join("provider-plan"), 16384)?;
        if selection["authorization_sha256"] != S18_R3_STANDING_SHA256
            || hex::encode(Sha256::digest(standing.as_slice())) != S18_R3_STANDING_SHA256
            || parent["fresh_instance_authorization_sha256"] != S18_R3_STANDING_SHA256
            || selection["parent_sha256"] != parent_sha256
            || selection["retained"]["controller-parent.json"] != parent_sha256
            || selection["retained"]["runtime.json"] != runtime_sha256
            || selection["retained"]["provider-plan"]
                != hex::encode(Sha256::digest(plan.as_slice()))
            || selection["retained"]["native/manifest.json"] != manifest_sha256
            || selection["retained"]["native/engine-genesis.json"]
                != hex::encode(self.genesis.engine_sha256())
            || selection["prelaunch_selection"]
                != serde_json::json!({"path":root.join("prelaunch-selection-0001.json"),"sha256":prelaunch_sha256})
            || parent["prelaunch_selection"] != selection["prelaunch_selection"]
            || parent["prelaunch_selection_sha256"] != prelaunch_sha256
            || prelaunch["schema"] != "cec-swaps-s18-r3-prelaunch-selection-v1"
            || prelaunch["root"] != serde_json::json!(root)
            || prelaunch["authority_sha256"] != S18_R3_STANDING_SHA256
            || prelaunch["original"]["runtime_sha256"] != runtime_sha256
            || prelaunch["original"]["manifest_sha256"] != manifest_sha256
            || prelaunch["original"]["engine_genesis_sha256"]
                != hex::encode(self.genesis.engine_sha256())
            || prelaunch["original"]["worker_build"] != runtime["worker_build"]
            || runtime["schema"] != "cec-swaps-s18-runtime-v1"
            || runtime["current_discovery"] != runtime["roles"]["current_discovery"]
            || runtime["coordinator"] != runtime["roles"]["provider"]
            || prelaunch["corrected_source"]["cargo_locks"] != parent["source"]["cargo_locks"]
            || selection["corrected_source"]["cargo_locks"] != parent["source"]["cargo_locks"]
        {
            return Err(WalletError::Artifact);
        }
        for role in [
            "archive",
            "verifier",
            "envelope",
            "provider",
            "current_discovery",
        ] {
            let enrolled = binding.workers.get(role).ok_or(WalletError::Artifact)?;
            let pin = execution_file(&runtime["roles"][role])?;
            if pin.path.as_os_str() != enrolled.path.as_os_str()
                || pin.sha256_hex != hex::encode(enrolled.sha256)
            {
                return Err(WalletError::Artifact);
            }
        }
        let window_raw = read(&root.join("operational-windows/window-0001.json"), 65536)?;
        let window_sha256 = hex::encode(Sha256::digest(window_raw.as_slice()));
        let window = parse(&window_raw)?;
        let used = parse(&read(
            &root.join(format!("live-uses/use-{sequence:04}.json")),
            65536,
        )?)?;
        let boot =
            fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| WalletError::Io)?;
        let mut now: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0
            || now.tv_sec < 0
            || now.tv_nsec < 0
        {
            return Err(WalletError::Io);
        }
        let now = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
        let start = window["started_monotonic_ns"]
            .as_u64()
            .ok_or(WalletError::Artifact)?;
        let work = window["work_deadline_monotonic_ns"]
            .as_u64()
            .ok_or(WalletError::Artifact)?;
        let end = window["deadline_monotonic_ns"]
            .as_u64()
            .ok_or(WalletError::Artifact)?;
        let admitted = used["admitted_monotonic_ns"]
            .as_u64()
            .ok_or(WalletError::Artifact)?;
        if parent["schema"] != "cec-swaps-s18-parent-v1"
            || parent["boot_id"] != boot.trim()
            || parent["funded_journeys_max"] != 1
            || parent["maximum_handovers"] != 50
            || window["schema"] != "cec-swaps-s18-r3-operational-window-v1"
            || window["root"] != serde_json::json!(root)
            || window["authorization_sha256"] != S18_R3_STANDING_SHA256
            || window["boot_id"] != boot.trim()
            || window["budget_seconds"] != 28800
            || window["cleanup_reserve_seconds"] != 1800
            || window["prelaunch_selection_sha256"] != prelaunch_sha256
            || start.checked_add(28_800_000_000_000) != Some(end)
            || end.checked_sub(1_800_000_000_000) != Some(work)
            || parent["started_monotonic_ns"] != start
            || parent["work_deadline_monotonic_ns"] != work
            || parent["deadline_monotonic_ns"] != end
            || parent["fresh_attempt_authority"]["window_sha256"] != window_sha256
            || selection["window_sha256"] != window_sha256
            || admitted < start
            || u128::from(admitted) > now
            || selection["selected_monotonic_ns"]
                .as_u64()
                .is_none_or(|selected| selected == 0 || selected > admitted)
            || used["schema"] != "cec-swaps-s18-r3-funded-use-v1"
            || used["root"] != serde_json::json!(root)
            || used["ordinal"] != sequence
            || used["parent_sha256"] != parent_sha256
            || used["authorization_sha256"] != S18_R3_STANDING_SHA256
            || used["window_sha256"] != window_sha256
            || used["selection"] != serde_json::json!({"path":path,"sha256":pin})
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let scheduling_path = std::env::var_os("CEC_SWAPS_S18_SCHEDULING_WINDOW_PATH");
        let scheduling_pin = std::env::var_os("CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256");
        let scheduling = selected_s18_r3_scheduling_reference(
            &selection,
            scheduling_path.as_deref(),
            scheduling_pin.as_deref(),
        )?;
        let (active_start, active_work, _) = if let Some(reference) = scheduling {
            checked_s18_r3_scheduling_reset(
                root,
                &parent,
                &parent_sha256,
                &window,
                &window_sha256,
                boot.trim(),
                &reference,
                &path,
                &pin,
                &selection,
                &used,
                |path, maximum| Ok(read(path, maximum)?.to_vec()),
            )?
            .2
        } else {
            (start, work, end)
        };
        if now < u128::from(active_start) || now >= u128::from(active_work) {
            return Err(WalletError::RecoveryGuarded);
        }
        let build_id = selection["provider_correction"]["build_id"]
            .as_str()
            .ok_or(WalletError::Artifact)?;
        execution_digest(&selection["provider_correction"]["build_id"])?;
        let build_raw = read(
            &Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/builds")
                .join(format!("{build_id}.json")),
            2 * 1024 * 1024,
        )?;
        if hex::encode(Sha256::digest(build_raw.as_slice())) != build_id {
            return Err(WalletError::Artifact);
        }
        let build = parse(&build_raw)?;
        let expected = serde_json::json!({
            "native_manifest_sha256":manifest_sha256,"run_id":manifest["run_id"],
            "original_generator_sha256":manifest["binaries"]["generator"]["sha256"],
            "original_driver_sha256":manifest["binaries"]["driver"]["sha256"],
            "original_runtime_sha256":runtime_sha256,"standing_authority_sha256":S18_R3_STANDING_SHA256,
            "parent_sha256":parent_sha256,"prelaunch_selection_sha256":prelaunch_sha256,
            "original_worker_build":runtime["worker_build"],"original_provider":runtime["roles"]["provider"],
            "original_current_discovery":runtime["roles"]["current_discovery"],"original_coordinator":runtime["coordinator"]});
        let selected = checked_s18_r3_discovery_implementation(
            &selection,
            &build,
            configured,
            logical_role,
            &expected,
            &parent["source"]["cargo_locks"],
        )?;
        if fs::metadata(&selected.path)
            .map_err(|_| WalletError::Io)?
            .len()
            != build["roles"]["current_discovery"]["bytes"]
                .as_u64()
                .ok_or(WalletError::Artifact)?
        {
            return Err(WalletError::Artifact);
        }
        Ok(selected)
    }

    fn s18_discovery_execution(&self, configured: &WorkerPin) -> Result<WorkerPin> {
        if self.s18_r3_execution_selected() {
            return self.s18_r3_discovery_execution(configured);
        }
        let path = std::env::var_os("CEC_SWAPS_S18_DISCOVERY_SELECTION");
        let digest = std::env::var("CEC_SWAPS_S18_DISCOVERY_SELECTION_SHA256").ok();
        if path.is_none() && digest.is_none() {
            return Ok(configured.clone());
        }
        if !self.genesis.ledger().descriptor().swaps_s18_local()
            || self.protected.is_none()
            || self.config.replacement_bootstrap.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let route = self
            .config
            .endpoint_root
            .parent()
            .and_then(cec_core::pndr_swaps_s18_binding::for_root)
            .ok_or(WalletError::Network)?;
        let root = Path::new(route.root);
        let path = PathBuf::from(path.ok_or(WalletError::Artifact)?);
        let digest = digest.ok_or(WalletError::Artifact)?;
        execution_digest(&serde_json::json!(digest))?;
        if path.parent() != Some(root.join("continuations").as_path()) {
            return Err(WalletError::Artifact);
        }
        let parse = |bytes: &[u8]| {
            cec_core::cj::parse_unique(bytes, 262144).map_err(|_| WalletError::Artifact)
        };
        let raw = read(&path, 262144)?;
        if hex::encode(Sha256::digest(raw.as_slice())) != digest {
            return Err(WalletError::Artifact);
        }
        let selection = parse(&raw)?;
        let sequence = selection["sequence"]
            .as_u64()
            .ok_or(WalletError::Artifact)?;
        if !s18_discovery_stage(sequence, &selection["stage"])
            || selection["schema"] != "cec-swaps-s18-controller-continuation-v1"
            || selection["root"] != root.to_str().ok_or(WalletError::Artifact)?
            || path
                != root.join(format!(
                    "continuations/selection-{sequence:04}-{}.json",
                    &digest[..16]
                ))
        {
            return Err(WalletError::Artifact);
        }
        let parent_raw = read(&root.join("controller-parent.json"), 262144)?;
        let parent_sha256 = hex::encode(Sha256::digest(parent_raw.as_slice()));
        let parent = parse(&parent_raw)?;
        let runtime_raw = read(&root.join("runtime.json"), 262144)?;
        let runtime_sha256 = hex::encode(Sha256::digest(runtime_raw.as_slice()));
        let runtime = parse(&runtime_raw)?;
        let plan = read(&root.join("provider-plan"), 16384)?;
        if selection["parent_sha256"] != parent_sha256
            || selection["retained"]["controller-parent.json"] != parent_sha256
            || selection["retained"]["runtime.json"] != runtime_sha256
            || selection["retained"]["provider-plan"]
                != hex::encode(Sha256::digest(plan.as_slice()))
            || selection["retained"]["native/engine-genesis.json"]
                != hex::encode(self.genesis.engine_sha256())
            || runtime["schema"] != "cec-swaps-s18-runtime-v1"
            || runtime["current_discovery"] != selection["original_current_discovery"]
            || runtime["roles"]["current_discovery"] != selection["original_current_discovery"]
        {
            return Err(WalletError::Artifact);
        }
        let permit = self
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?;
        let binding = cec_core::pndr_swaps_s18_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| WalletError::Network)?;
        if !binding.owners.iter().any(|owner| {
            owner.owner_root == self.config.owner_root
                && owner.endpoint_root == self.config.endpoint_root
                && self.config.original == owner.owner_root.join("original")
        }) {
            return Err(WalletError::Network);
        }
        for role in [
            "archive",
            "verifier",
            "envelope",
            "provider",
            "current_discovery",
        ] {
            let expected = binding.workers.get(role).ok_or(WalletError::Artifact)?;
            let pin = execution_file(&runtime["roles"][role])?;
            if pin.path != expected.path || pin.sha256_hex != hex::encode(expected.sha256) {
                return Err(WalletError::Artifact);
            }
        }
        let expected = binding
            .workers
            .get("current_discovery")
            .ok_or(WalletError::Artifact)?;
        selected_service_worker_pin("current_discovery", configured, expected, None)?;
        let window_pin =
            std::env::var("CEC_SWAPS_S18_WINDOW_SHA256").map_err(|_| WalletError::Artifact)?;
        execution_digest(&serde_json::json!(window_pin))?;
        let window_path = std::env::var("CEC_SWAPS_S18_WINDOW_PATH").ok();
        let (window_number, resetting) =
            s18_discovery_window_selection(root, sequence, &selection, window_path.as_deref())?;
        let authorization_1_raw = read(&root.join("continuations/authorization.json"), 65536)?;
        let authorization_1_sha256 = hex::encode(Sha256::digest(authorization_1_raw.as_slice()));
        let authorization_2_raw = read(&root.join("continuations/authorization-0002.json"), 65536)?;
        let authorization_2_sha256 = hex::encode(Sha256::digest(authorization_2_raw.as_slice()));
        let authorization_2 = parse(&authorization_2_raw)?;
        if authorization_2["schema"] != "cec-swaps-s18-owner-renewal-v1"
            || authorization_2["root"] != selection["root"]
            || authorization_2["parent_sha256"] != parent_sha256
            || authorization_2["previous_authorization_sha256"] != authorization_1_sha256
            || authorization_2["first_sequence"].as_u64() != Some(6)
            || authorization_2["maximum_continuations"].as_u64() != Some(10)
        {
            return Err(WalletError::Artifact);
        }
        let authorization_3 = if sequence >= 11 {
            let raw = read(&root.join("continuations/authorization-0003.json"), 65536)?;
            if hex::encode(Sha256::digest(raw.as_slice())) != S18_DISCOVERY_AUTHORIZATION_3_SHA256 {
                return Err(WalletError::Artifact);
            }
            let grant = parse(&raw)?;
            if grant["schema"] != "cec-swaps-s18-owner-renewal-v2"
                || grant["root"] != selection["root"]
                || grant["parent_sha256"] != parent_sha256
                || grant["previous_authorization_sha256"] != authorization_2_sha256
                || grant["first_sequence"].as_u64() != Some(11)
                || grant["maximum_continuations"].as_u64() != Some(20)
                || grant["additional_continuations"].as_u64() != Some(10)
                || grant["additional_deadline_resets"].as_u64() != Some(2)
                || grant["maximum_operational_window_sequence"].as_u64() != Some(4)
                || grant["budget_seconds"].as_u64() != Some(28800)
                || grant["cleanup_reserve_seconds"].as_u64() != Some(1800)
                || grant["deadline_reset_used"].as_bool() != Some(false)
                || selection["authorization_sha256"] != S18_DISCOVERY_AUTHORIZATION_3_SHA256
            {
                return Err(WalletError::Artifact);
            }
            Some(grant)
        } else {
            if selection["authorization_sha256"] != authorization_2_sha256 {
                return Err(WalletError::Artifact);
            }
            None
        };
        let boot =
            fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| WalletError::Io)?;
        let mut now: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0
            || now.tv_sec < 0
            || now.tv_nsec < 0
        {
            return Err(WalletError::Io);
        }
        let now = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
        if parent["boot_id"] != boot.trim()
            || parent["funded_journeys_max"] != 1
            || parent["maximum_handovers"] != 50
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let used = parse(&read(
            &root.join(format!("continuations/use-{sequence:04}.json")),
            65536,
        )?)?;
        let admitted = used["admitted_monotonic_ns"]
            .as_u64()
            .ok_or(WalletError::Artifact)?;
        if used["schema"] != "cec-swaps-s18-continuation-use-v1"
            || used["sequence"] != sequence
            || used["parent_sha256"] != parent_sha256
            || used["selection_sha256"] != digest
            || used["selection"].as_str() != path.to_str()
            || u128::from(admitted) > now
            || authorization_3.as_ref().is_some_and(|grant| {
                grant["recorded_monotonic_ns"]
                    .as_u64()
                    .is_none_or(|recorded| admitted < recorded)
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut previous: Option<(u64, u64, String)> = None;
        for number in 2..=window_number {
            let current_path = root.join(format!("continuations/window-{number:04}.json"));
            let raw = read(&current_path, 65536)?;
            let current_pin = hex::encode(Sha256::digest(raw.as_slice()));
            let window = parse(&raw)?;
            let expected_authorization = if number == 2 {
                authorization_2_sha256.as_str()
            } else {
                S18_DISCOVERY_AUTHORIZATION_3_SHA256
            };
            let (start, work, first) = checked_s18_discovery_window_limits(
                number,
                &window,
                root,
                &parent_sha256,
                boot.trim(),
                expected_authorization,
                previous.as_ref().map(|(start, first, _)| (*start, *first)),
            )?;
            if first > sequence {
                return Err(WalletError::RecoveryGuarded);
            }
            if number == 2
                && authorization_3
                    .as_ref()
                    .is_some_and(|grant| grant["current_operational_window_sha256"] != current_pin)
            {
                return Err(WalletError::Artifact);
            }
            let first_use = if first == sequence {
                used.clone()
            } else {
                parse(&read(
                    &root.join(format!("continuations/use-{first:04}.json")),
                    65536,
                )?)?
            };
            let first_digest = first_use["selection_sha256"]
                .as_str()
                .ok_or(WalletError::Artifact)?;
            execution_digest(&first_use["selection_sha256"])?;
            let first_path = root.join(format!(
                "continuations/selection-{first:04}-{}.json",
                &first_digest[..16]
            ));
            if first_use["schema"] != "cec-swaps-s18-continuation-use-v1"
                || first_use["sequence"] != first
                || first_use["parent_sha256"] != parent_sha256
                || first_use["selection"].as_str() != first_path.to_str()
                || window["first_selection_sha256"] != first_digest
                || first_use["admitted_monotonic_ns"]
                    .as_u64()
                    .is_none_or(|at| at > start)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let first_selection = if first == sequence {
                selection.clone()
            } else {
                let raw = read(&first_path, 262144)?;
                if hex::encode(Sha256::digest(raw.as_slice())) != first_digest {
                    return Err(WalletError::Artifact);
                }
                parse(&raw)?
            };
            if first_selection["schema"] != "cec-swaps-s18-controller-continuation-v1"
                || first_selection["root"] != selection["root"]
                || first_selection["parent_sha256"] != parent_sha256
                || first_selection["sequence"] != first
                || first_selection["authorization_sha256"] != expected_authorization
            {
                return Err(WalletError::Artifact);
            }
            if number > 2
                && (first_selection["reset_deadline"].as_bool() != Some(true)
                    || first_selection["operational_window"].as_str() != current_path.to_str()
                    || first_selection.get("operational_window_sha256").is_some()
                    || previous.as_ref().is_none_or(|(_, _, old_pin)| {
                        first_selection["previous_operational_window_sha256"].as_str()
                            != Some(old_pin.as_str())
                    }))
            {
                return Err(WalletError::RecoveryGuarded);
            }
            if number == window_number {
                if current_pin != window_pin
                    || (!resetting && selection["operational_window_sha256"] != window_pin)
                    || (resetting && (first != sequence || first_digest != digest))
                    || now < u128::from(start)
                    || now >= u128::from(work)
                    || (sequence != first && admitted < start)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            previous = Some((start, first, current_pin));
        }
        let build_id = selection["discovery_build"]
            .as_str()
            .ok_or(WalletError::Artifact)?;
        execution_digest(&selection["discovery_build"])?;
        let build_raw = read(
            &Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/builds")
                .join(format!("{build_id}.json")),
            262144,
        )?;
        if hex::encode(Sha256::digest(build_raw.as_slice())) != build_id {
            return Err(WalletError::Artifact);
        }
        let build = parse(&build_raw)?;
        if build["provenance"]["original_worker_build"] != runtime["worker_build"] {
            return Err(WalletError::Artifact);
        }
        let selected = checked_s18_discovery_implementation(
            &selection,
            &build,
            configured,
            &parent_sha256,
            &runtime_sha256,
        )?;
        if fs::metadata(&selected.path)
            .map_err(|_| WalletError::Io)?
            .len()
            != build["roles"]["current_discovery"]["bytes"]
                .as_u64()
                .ok_or(WalletError::Artifact)?
        {
            return Err(WalletError::Artifact);
        }
        Ok(selected)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn gui_s18_receiver_scope(&self) -> bool {
        use cec_core::pndr_dpos_s06_binding as s06;
        let descriptor = self.genesis.ledger().descriptor();
        let Some(root) = descriptor.local_pndr_authorization()
            .and_then(|permit| s06::installed_payment_root(permit.manifest()))
        else {
            return false;
        };
        let endpoint = root.join("q");
        let owner = s06::financial_owner_root(root, "q");
        descriptor.dpos_s06_local()
            && descriptor.network_admission_allowed()
            && self.config.owner_root == owner
            && self.config.original == owner.join("original")
            && self.config.endpoint_root == endpoint
            && self.config.discovery_original == endpoint.join("own-receive-original")
            && self.config.receive_enrollment == endpoint.join("own-receive-enrollment")
            && self.config.replacement_bootstrap.is_none()
            && self.config.archive_codec == ArchiveCodec::DposI5LocalV1
            && self.receiver_evidence.is_none()
            && self.record_key().is_some()
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn with_gui_s18_receiver_discovery(
        mut self,
        discovery: &GuiS18ReceiverDiscovery,
    ) -> Result<Self> {
        use cec_core::pndr_s28_grant as grant;
        if !self.gui_s18_receiver_scope()
            || !self.current_nam_own_receive()?
            || self.config.current_discovery_worker.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let enrollment = self.original_enrollment()?;
        let kit = self.read_record(
            &self.config.endpoint_root.join("original-recovery-kit"),
            16384,
        )?;
        let expected = grant::ReceiverEndpointExpectations {
            original: self.original()?.0,
            original_kit_digest: Sha256::digest(kit.as_slice()).into(),
            enrollment_digest: Sha256::digest(enrollment.as_slice()).into(),
            evidence_digest: discovery.evidence_digest,
        };
        let evidence = crate::receiver_endpoint::Evidence {
            bytes: discovery.evidence.clone(),
            expected,
        };
        evidence.verify()?;
        discovery.worker.open()?;
        self.gui_s18_receiver_discovery = Some((discovery.worker.clone(), evidence));
        Ok(self)
    }

    fn discover_catalog(
        &self,
        deadline: Option<Instant>,
    ) -> Result<Option<(pndr_recovery::RecoveredDeliveryKey, Vec<Vec<u8>>)>> {
        macro_rules! stage {
            ($name:literal, $result:expr) => {
                $result.inspect_err(|error| {
                    eprintln!(
                        concat!("PNDR_OWNER_DISCOVERY stage=", $name, " class={}"),
                        error
                    )
                })
            };
        }
        check_discovery_deadline(deadline)?;
        #[cfg(feature = "pndr-local-network-candidate")]
        let installed_receiver = if self.gui_s18_receiver_scope() {
            Some(
                self.gui_s18_receiver_discovery
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?,
            )
        } else {
            None
        };
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let installed_receiver: Option<&(WorkerPin, crate::receiver_endpoint::Evidence)> = None;
        let receiver_evidence = installed_receiver
            .map(|(_, evidence)| evidence)
            .or(self.receiver_evidence.as_ref());
        let operational = self.operational_receiver_proof();
        let root = stage!("WORKSPACE", self.private_workspace("catalog-discovery"))?;
        struct CiphertextTransport(PathBuf);
        impl Drop for CiphertextTransport {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        // The original provider worker requires its output under the selected
        // fixture root. Only the path-only request and encrypted catalog
        // objects cross this transport boundary. Opening keys stays in root.
        #[cfg(feature = "pndr-local-network-candidate")]
        let transport = if self.is_gui_receive_history()
            && self.config.discovery_original
                == self.config.endpoint_root.join("own-receive-original")
            && self.config.receive_enrollment
                == self.config.endpoint_root.join("own-receive-enrollment")
            && self.config.replacement_bootstrap.is_none()
            && self.receiver_evidence.is_none()
        {
            Some(CiphertextTransport(stage!(
                "CIPHERTEXT_TRANSPORT",
                if installed_provider_role(&self.config.owner_root).is_some() {
                    service_workspace(&self.config.owner_root, "catalog-ciphertext")
                } else {
                    workspace(&self.config.endpoint_root, "catalog-ciphertext")
                }
            )?))
        } else {
            None
        };
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let transport: Option<CiphertextTransport> = None;
        let provider_root = transport.as_ref().map_or(&*root, |work| work.0.as_path());
        let output = provider_root.join("objects");
        let mut request = Zeroizing::new(Vec::new());
        if let Some(evidence) = operational {
            evidence.verify()?;
            request.extend(b"PNDRWIDR\x01");
            request.extend(evidence.expectations_bytes());
            blob(&mut request, &evidence.bytes)?;
            blob(&mut request, &self.read_record(&self.config.discovery_original, 4096)?)?;
        } else if let Some(bootstrap) = &self.config.replacement_bootstrap {
            // The pinned worker authenticates all scope proofs against the
            // original kit, then independently challenges and reads both
            // selected catalogs. A coordinator copy list is never sufficient.
            request.extend(b"PNDRS30PLAN\x01");
            request.push(4);
            for path in [
                bootstrap,
                &self.config.clock,
                &self.config.endpoint_root.join("c.sock"),
                &self.config.discovery_original,
                &output,
            ] {
                blob(
                    &mut request,
                    path.to_str().ok_or(WalletError::Request)?.as_bytes(),
                )?;
            }
        } else {
            request.extend(b"PNDRS17D\x01");
            request.push(3);
            let mut discovery = self.config.discovery_original.clone();
            if let Some(restored) = recovery_same_pair_restore_layout(
                &self.config.original,
                &self.config.endpoint_root,
                &self.config.writer_context,
                &self.config.owner_root,
            ) {
                if self.receiver_evidence.is_none()
                    && original_discovery_endpoint(&restored)?.is_some()
                {
                    // Preserve the complete original kit/context/enrollment,
                    // worker, FENCE and current-writer checks before routing.
                    if !stage!("CAPACITY", self.current_local_capacity())? {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    let name = match self
                        .config
                        .discovery_original
                        .file_name()
                        .and_then(|name| name.to_str())
                    {
                        Some("receive-discovery") => "own-receive-original",
                        Some("change-discovery") => "sender-original",
                        _ => return Err(WalletError::Network),
                    };
                    let descriptor = self.config.endpoint_root.join(name);
                    discovery = stage!(
                        "DESCRIPTOR_BINDING",
                        w03_discovery_descriptor(
                            &restored,
                            &self.config.endpoint_root,
                            (
                                &self.config.discovery_original,
                                &stage!(
                                    "IMPORTED_DESCRIPTOR",
                                    self.read_record(&self.config.discovery_original, 4096)
                                )?,
                            ),
                            (
                                &descriptor,
                                &stage!(
                                    "ENDPOINT_DESCRIPTOR",
                                    self.read_record(&descriptor, 4096)
                                )?
                            ),
                        )
                    )?;
                }
            }
            for path in [&discovery, &output] {
                blob(
                    &mut request,
                    path.to_str().ok_or(WalletError::Request)?.as_bytes(),
                )?;
            }
            if let Some(evidence) = receiver_evidence {
                evidence.verify()?;
                request.extend(b"PNDRW09DR1");
                blob(&mut request, &evidence.expectations_bytes())?;
                blob(&mut request, &evidence.bytes)?;
                blob(
                    &mut request,
                    &self.read_record(&self.config.receive_enrollment, 16384)?,
                )?;
                blob(
                    &mut request,
                    &self.read_record(&self.config.discovery_original, 4096)?,
                )?;
            }
        }
        let request_path = provider_root.join("request");
        let input = if operational.is_some() {
            ProviderRequest::Installed(request)
        } else {
            write_new(&request_path, &request)?;
            ProviderRequest::File(&request_path)
        };
        let original_current_discovery = self.config.current_discovery_worker.is_some()
            && self.config.replacement_bootstrap.is_none();
        let worker = if original_current_discovery {
            if !self.current_nam_own_receive()? {
                return Err(WalletError::RecoveryGuarded);
            }
            self.config
                .current_discovery_worker
                .as_ref()
                .ok_or(WalletError::Artifact)?
        } else if self.config.replacement_bootstrap.is_some() {
            self.config
                .current_discovery_worker
                .as_ref()
                .unwrap_or(&self.config.provider_worker)
        } else {
            &self.config.provider_worker
        };
        let execution = if original_current_discovery || self.s18_r3_execution_selected() {
            Some(stage!(
                "EXECUTION_SELECTION",
                self.s18_discovery_execution(worker)
            )?)
        } else {
            None
        };
        let worker = installed_receiver
            .map(|(worker, _)| worker)
            .or(execution.as_ref())
            .unwrap_or(worker);
        stage!(
            "PROVIDER",
            invoke_provider(worker, input, provider_root, deadline)
        )?;
        check_discovery_deadline(deadline)?;
        let enrollment = self.enrollment()?;
        let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
        let bound = {
            stage!("ENDPOINT_AUTHORITY", self.verify_endpoint_authority())?;
            S28Local::MAX_INVENTORY_BYTES
        };
        let raw = stage!(
            "OBJECTS",
            if let Some(transport) = &transport {
                private_directory(&transport.0).and_then(|()| read(&output, bound))
            } else {
                self.read_record(&output, bound)
            }
        )?;
        // These coordinators upload and check the selected receiving
        // recovery key in both catalogs before publishing provider readiness.
        let s25_receiver = receiver_evidence.is_some()
            && self.config.endpoint_root.as_os_str()
                == Path::new(cec_core::pndr_wallet_gui_s25_binding::RUN_ROOT).join("q").as_os_str();
        let require_enrolled_key = operational.is_some() || s25_receiver || transport.is_some()
            && [
                cec_core::pndr_dpos_s06_binding::GUI_S02_R3_ROOT,
                cec_core::pndr_dpos_s06_binding::GUI_S03_R1_ROOT,
                cec_core::pndr_dpos_s06_binding::GUI_S04_R1_ROOT,
                cec_core::pndr_dpos_s06_binding::GUI_S05_R1_ROOT,
                cec_core::pndr_dpos_s06_binding::GUI_S05_R2_ROOT,
                cec_core::pndr_dpos_s06_binding::GUI_S05_R3_ROOT,
                cec_core::pndr_dpos_s06_binding::GUI_S07_R1_ROOT,
                cec_core::pndr_dpos_s06_binding::GUI_S07_R2_ROOT,
                cec_core::pndr_dpos_s06_binding::GUI_S07_R3_ROOT,
                cec_core::pndr_dpos_s06_binding::GUI_S18_R1_ROOT,
                cec_core::pndr_wallet_gui_s25_binding::RUN_ROOT,
                cec_core::pndr_wallet_installed_binding::RUN_ROOT,
            ]
            .into_iter()
            .any(|root| self.config.endpoint_root.parent() == Some(Path::new(root)));
        drop(transport);
        let copies = stage!("DECODE_OBJECTS", decode_discovery(&raw, pair.capacity))?;
        if copies[0].len() != copies[1].len()
            || copies[0]
                .iter()
                .any(|value| copies[1].iter().filter(|other| *other == value).count() != 1)
        {
            eprintln!(
                "PNDR_OWNER_DISCOVERY stage=OBJECTS_AGREEMENT class=RECOVERY_NOT_AUTHORIZED_OR_GUARDED"
            );
            return Err(WalletError::RecoveryGuarded);
        }
        if copies[0].is_empty() {
            if require_enrolled_key {
                return stage!("KEY_MEMBERSHIP", Err(WalletError::RecoveryGuarded));
            }
            check_discovery_deadline(deadline)?;
            return Ok(None);
        }
        let key = stage!(
            "KEY_CIPHER",
            self.read_record(&self.config.discovery_key_cipher, 65536)
        )?;
        if copies[0]
            .iter()
            .filter(|value| value.as_slice() == key.as_slice())
            .count()
            != 1
        {
            eprintln!(
                "PNDR_OWNER_DISCOVERY stage=KEY_MEMBERSHIP class=RECOVERY_NOT_AUTHORIZED_OR_GUARDED"
            );
            return Err(WalletError::RecoveryGuarded);
        }
        let recovered = stage!(
            "RECOVER_KEY",
            self.archive.recover_delivery_key(
                &self.original()?,
                &self.config.recovery_backend,
                &key,
                &root,
            )
        )?;
        check_discovery_deadline(deadline)?;
        Ok(Some((recovered, copies[0].clone())))
    }

    /// Recover the original contact signer through its protected software kit.
    /// The current wallet publication and expected contact identity are checked
    /// before any signature can leave the sole owner actor.
    pub(crate) fn escrow_contact_authority(
        &self,
        wallet: &mut WalletV2,
        own_contact_root: Id,
    ) -> Result<cec_crypto::pndr_contacts::OwnerRecoveryMaterial> {
        if !self.genesis.ledger().descriptor().swaps_local()
            || !self.check_selected_original_services()?
        {
            return Err(WalletError::Network);
        }
        wallet.store.check_native_writable()?;
        let selected = wallet
            .store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        self.checked_retained_publication(selected)?;
        wallet.store.check_joint_selection(selected)?;
        let original = self.original()?;
        if pndr_recovery::joint_enrollment(&mut wallet.store)?.0 != original.0 {
            return Err(WalletError::Network);
        }
        let parent = self.config.original.parent().ok_or(WalletError::Network)?;
        let bootstrap = if self.config.current_local_plan.is_none() {
            let restored = recovery_same_pair_restore_layout(
                &self.config.original,
                &self.config.endpoint_root,
                &self.config.writer_context,
                &self.config.owner_root,
            )
            .ok_or(WalletError::Network)?;
            restored_service_inputs(&restored).join("owner-bootstrap")
        } else {
            parent.join("owner-authorities")
        };
        let root = self.private_workspace("escrow-contact-authority")?;
        let plaintext = self.archive.open_owner_record(
            &original,
            &self.config.recovery_backend,
            &self.read_record(&bootstrap, 65536)?,
            &root,
        )?;
        let issuers = crate::pndr_owner_setup::contact_issuers(&original, &plaintext)?;
        if issuers[0].public_key().contact_exchange_bytes() != own_contact_root {
            return Err(WalletError::Network);
        }
        wallet.store.check_joint_selection(selected)?;
        Ok(issuers[0].export_owner_recovery())
    }

    /// Escrow DATA is independently delivered; ordinary note discovery never
    /// imports it or projects its value into the spendable note inventory.
    pub(crate) fn discover_escrows(
        &self,
        deadline: Option<Instant>,
    ) -> Result<(pndr_envelope::DeliveryGrant, Vec<Vec<u8>>)> {
        if !self.genesis.ledger().descriptor().swaps_local()
            || !self.check_selected_original_services()?
        {
            return Err(WalletError::Network);
        }
        let (recovered, objects) = self
            .discover_catalog(deadline)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let grant = recovered.grant();
        if grant.context().role() != 1 {
            return Err(WalletError::Artifact);
        }
        let mut frames = Vec::new();
        for bytes in objects {
            if bytes.starts_with(b"PNDRS04E") {
                if !cec_crypto::pndr_escrow::valid_envelope(&bytes) {
                    return Err(WalletError::Artifact);
                }
                frames.push(bytes);
            }
        }
        check_discovery_deadline(deadline)?;
        Ok((grant, frames))
    }

    pub(crate) fn discover(&self, deadline: Option<Instant>) -> Result<DiscoveredDeliveries> {
        let Some((recovered, objects)) = self.discover_catalog(deadline)? else {
            return Ok(DiscoveredDeliveries {
                frames: Vec::new(),
                recovered_key: None,
            });
        };
        let grant = recovered.grant();
        let context = grant.context();
        if !matches!(context.role(), 1 | 2) {
            return Err(WalletError::Artifact);
        }
        let mut notes = BTreeMap::new();
        for frame in &objects {
            check_discovery_deadline(deadline)?;
            if !payment_frame_candidate(frame).inspect_err(|error| {
                eprintln!("PNDR_OWNER_DISCOVERY stage=FRAME_CLASS class={error}");
            })? {
                continue;
            }
            let opened = pndr_envelope::open(
                &self.envelope,
                &grant,
                frame,
                Duration::from_secs(30),
            )
            .map_err(|error| {
                eprintln!(
                    "PNDR_OWNER_DISCOVERY stage=ENVELOPE_OPEN kind={:?} exit_code={:?} signal={:?}",
                    error.kind(),
                    error.exit_code(),
                    error.signal(),
                );
                WalletError::Artifact
            })?;
            let payload = opened.payload().map_err(|_| WalletError::Artifact)?;
            if payload.association.generation != context.generation() {
                return Err(WalletError::Artifact);
            }
            notes
                .entry((payload.transaction, payload.output_index))
                .or_insert_with(|| frame.clone());
        }
        let frames = notes
            .into_iter()
            .map(|((transaction, _), frame)| (transaction, frame))
            .collect();
        check_discovery_deadline(deadline)?;
        Ok(DiscoveredDeliveries {
            frames,
            recovered_key: Some(recovered),
        })
    }

    pub(crate) fn import_discovered(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        deliveries: DiscoveredDeliveries,
    ) -> Result<Vec<ImportedDelivery>> {
        // Fixed stage labels and WalletError's closed public class only. No
        // note, transaction, owner path, memo, witness or frame is formatted.
        let timed = self.genesis.ledger().descriptor().dpos_b04_local();
        macro_rules! import_result {
            ($stage:literal, $action:expr) => {{
                let started = timed.then(Instant::now);
                if started.is_some() {
                    eprintln!(concat!("PNDR_OWNER_IMPORT stage=", $stage, " phase=BEGIN"));
                }
                let result = $action;
                if let Some(started) = started {
                    eprintln!(
                        concat!(
                            "PNDR_OWNER_IMPORT stage=",
                            $stage,
                            " phase=COMPLETE elapsed_ms={} outcome={}"
                        ),
                        started.elapsed().as_millis(),
                        if result.is_ok() { "OK" } else { "ERR" }
                    );
                }
                result
            }};
        }
        macro_rules! import_stage {
            ($stage:literal, $action:expr) => {
                import_result!($stage, $action).inspect_err(|error| {
                    eprintln!(
                        concat!("PNDR_OWNER_IMPORT stage=", $stage, " class={}"),
                        error
                    );
                })?
            };
        }
        let mut result = Vec::new();
        if let Some(key) = &deliveries.recovered_key {
            // The enrollment method refreshes this view itself after any
            // selection change; an exact already-enrolled grant writes nothing.
            import_stage!(
                "ENROLL_NOTE",
                wallet.pndr_enroll_delivery(view, &key.grant())
            );
        }
        for (transaction, note) in deliveries.frames {
            // Re-observation may be nonconsecutive or retain a historical
            // constant cursor. Reuse only the exact immutable ciphertext pair;
            // every reuse still runs ordinary authenticated/native preparation.
            let sequence =
                match import_stage!("RETAINED_DELIVERY", wallet.store.pndr_find_delivery(&note)) {
                    Some(sequence) => sequence,
                    None => {
                        let cursor = catalog_delivery_cursor(transaction, &note);
                        import_stage!(
                            "INTAKE",
                            wallet.pndr_intake(view, &cursor, &note, &self.envelope)
                        )
                    }
                };
            let plan = import_stage!(
                "PREPARE",
                wallet.pndr_prepare(view, sequence, &self.envelope, &self.genesis.crypto())
            );
            let new_note = match plan.nullifier() {
                Some(nf) => {
                    import_stage!("ASSOCIATION", wallet.store.pndr_association(&nf)).is_none()
                }
                None => false,
            };
            let disposition = import_stage!("COMMIT", wallet.pndr_commit(plan));
            import_stage!("REFRESH", wallet.refresh_view(view));
            let state = import_stage!("DELIVERY_STATE", wallet.store.pndr_delivery_state(sequence));
            let spendable = if disposition == ImportDisposition::Imported {
                let nf = import_stage!("NULLIFIER", state.nullifier.ok_or(WalletError::Artifact));
                match import_result!("ELIGIBILITY", wallet.pndr_eligible(view, nf)) {
                    Ok(_) => true,
                    Err(WalletError::RecoveryGuarded) => false,
                    Err(error) => return Err(error),
                }
            } else {
                false
            };
            result.push(ImportedDelivery {
                sequence,
                transaction,
                disposition,
                nullifier: state.nullifier,
                spendable,
                new_note: new_note && disposition == ImportDisposition::Imported,
            });
        }
        Ok(result)
    }
}

/// Catalogs also retain opaque recovery/control dependencies. Payment intake
/// selects only its explicit outer family AFTER full catalog authentication and
/// two-copy equality. No nonpayment object is deleted or marked consumed.
fn payment_frame_candidate(bytes: &[u8]) -> Result<bool> {
    if bytes.starts_with(b"PNDRS04E") {
        return if cec_crypto::pndr_escrow::valid_envelope(bytes) {
            Ok(false)
        } else {
            Err(WalletError::Artifact)
        };
    }
    if bytes.starts_with(b"PNDRND1E") {
        return Err(WalletError::Artifact);
    }
    if !bytes.starts_with(b"PNDRNAME") {
        return Ok(false);
    }
    // Recognized but malformed/unsupported payment encodings never fall back
    // to opaque recovery data. HPKE/final-payload checks follow below.
    if nd1::parse_frame(bytes, Purpose::Delivery).is_err() {
        return Err(WalletError::Artifact);
    }
    Ok(true)
}
#[cfg(test)]
mod mixed_catalog_tests {
    use super::*;
    fn padded_frame() -> Vec<u8> {
        let mut bytes = vec![0; nd1::NOTE_FRAME_LEN];
        bytes[..16].copy_from_slice(nd1::FRAME_PREFIX);
        bytes[16..18].copy_from_slice(&1120u16.to_be_bytes());
        bytes[18..22]
            .copy_from_slice(&((nd1::NOTE_FRAME_LEN - nd1::HEADER_LEN) as u32).to_be_bytes());
        bytes
    }
    #[test]
    fn mixed_catalog_retains_opaque_objects_outside_payment_selection() {
        let objects = [
            b"PNDRS12J\x03".to_vec(),
            b"PNDRS12J\x04".to_vec(),
            vec![0x52; 65536],
            padded_frame(),
        ];
        let original = objects.clone();
        let selected = objects
            .iter()
            .map(|bytes| payment_frame_candidate(bytes).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(selected, [false, false, false, true]);
        assert_eq!(objects, original);
    }
    #[test]
    fn s04_escrow_catalog_data_stays_outside_ordinary_payment_intake() {
        let mut frame = cec_crypto::pndr_escrow::ENVELOPE_PREFIX.to_vec();
        frame.resize(cec_crypto::pndr_escrow::ENVELOPE_LEN, 1);
        frame[16..18].copy_from_slice(&1120u16.to_be_bytes());
        frame[18..22].copy_from_slice(&906u32.to_be_bytes());
        assert!(!payment_frame_candidate(&frame).unwrap());
        frame[10] ^= 1;
        assert!(payment_frame_candidate(&frame).is_err());
        assert!(payment_frame_candidate(b"PNDRS04E").is_err());
    }
    #[test]
    fn malformed_nd1_family_never_falls_back_to_opaque_data() {
        for bytes in [
            b"PNDRND1E\x02".to_vec(),
            b"PNDRNAME".to_vec(),
            b"PNDRNAME\xff".to_vec(),
            {
                let mut bytes = padded_frame();
                bytes[16] = 0;
                bytes
            },
        ] {
            assert!(matches!(
                payment_frame_candidate(&bytes),
                Err(WalletError::Artifact)
            ));
        }
        // Structurally valid data always reaches authenticated opening: even
        // an invalid encrypted body cannot be silently treated as nonpayment.
        let mut bytes = padded_frame();
        *bytes.last_mut().unwrap() = 1;
        assert!(payment_frame_candidate(&bytes).unwrap());
    }
}

fn decode_discovery(bytes: &[u8], capacity: Capacity) -> Result<[Vec<Vec<u8>>; 2]> {
    if bytes.len() > S28Local::MAX_INVENTORY_BYTES {
        return Err(WalletError::Limit);
    }
    let mut decoder = pndr_recovery::Decoder::new(bytes);
    if decoder.take(10)? != { b"PNDRS17RD\x02" } {
        return Err(WalletError::Artifact);
    }
    let mut copies: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
    for copy in &mut copies {
        let count = { u16::from_be_bytes(decoder.array()?) as usize };
        if count > capacity.max_members() {
            return Err(WalletError::Limit);
        }
        for _ in 0..count {
            decoder.take(140)?;
            copy.push(decoder.blob(capacity.max_object())?.to_vec());
        }
    }
    decoder.end()?;
    {
        // The pinned worker verified every physical association and GET receipt.
        // Fresh associations may retain identical ciphertext; payment selection
        // consumes the logical payload set only after all raw bounds pass.
        for copy in &mut copies {
            copy.sort();
            copy.dedup();
        }
    }
    Ok(copies)
}

#[cfg(test)]
mod discovery_payload_tests {
    use super::*;

    fn response(_capacity: Capacity, copies: [&[&[u8]]; 2]) -> Vec<u8> {
        let mut raw = { b"PNDRS17RD\x02".to_vec() };
        for copy in copies {
            {
                raw.extend((copy.len() as u16).to_be_bytes());
            }
            for (index, payload) in copy.iter().enumerate() {
                // Separate physical associations can name the same ciphertext.
                raw.extend([index as u8; 140]);
                blob(&mut raw, payload).unwrap();
            }
        }
        raw
    }

    #[test]
    fn s28_discovery_uses_exact_payload_sets_after_complete_bounded_decode() {
        let key = b"key-cipher".as_slice();
        let note = b"note-cipher".as_slice();
        let reference = b"reference-cipher".as_slice();
        let raw = response(
            Capacity::S28LocalV1,
            [&[key, key, note, reference], &[reference, note, key]],
        );
        let copies = decode_discovery(&raw, Capacity::S28LocalV1).unwrap();
        assert_eq!(copies[0], copies[1]);
        assert_eq!(copies[0].len(), 3);
        assert_eq!(copies[0].iter().filter(|v| v.as_slice() == key).count(), 1);

        for second in [&[key, note][..], &[key, note, b"different-reference"][..]] {
            let raw = response(Capacity::S28LocalV1, [&[key, key, note, reference], second]);
            let copies = decode_discovery(&raw, Capacity::S28LocalV1).unwrap();
            assert_ne!(copies[0], copies[1]);
        }

        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(decode_discovery(&trailing, Capacity::S28LocalV1).is_err());
        assert!(decode_discovery(&raw[..raw.len() - 1], Capacity::S28LocalV1).is_err());

        // Deduplication cannot turn an over-limit physical inventory into a
        // permitted one, even when every payload would have been identical.
        let mut count = b"PNDRS17RD\x02".to_vec();
        count.extend(((Capacity::S28LocalV1.max_members() + 1) as u16).to_be_bytes());
        assert!(matches!(
            decode_discovery(&count, Capacity::S28LocalV1),
            Err(WalletError::Limit)
        ));
        let mut object = b"PNDRS17RD\x02\x00\x01".to_vec();
        object.extend([0; 140]);
        object.extend(((Capacity::S28LocalV1.max_object() + 1) as u32).to_be_bytes());
        assert!(decode_discovery(&object, Capacity::S28LocalV1).is_err());
    }
}

fn check_protection_original(genesis: &ApplicationGenesis, original: &Original) -> Result<()> {
    let context = genesis.ledger().context();
    if original.0[..32] != context.network
        || original.0[32..64] != context.config
        || original.0[64..96] != context.profile
        || original.0[96..128] != genesis.ledger().genesis_hash()
    {
        return Err(WalletError::Network);
    }
    Ok(())
}

// Shared decoder and capacity bounds for routed and in-process scalar admission.
fn check_capacity_services(
    response: &mut pndr_recovery::Decoder<'_>,
    capacity: Capacity,
    current_local: bool,
    completing: bool,
    sender_only: bool,
    recipient_count: usize,
    recipient_bytes: u64,
    budget: WorkflowCapacityBudget,
    dpos_diagnostic: bool,
) -> Result<([u64; 4], [u64; 4])> {
    let WorkflowCapacityBudget {
        sender_members_upper,
        sender_sets_upper,
        sender_bytes_upper,
    } = budget;
    let mut prepaid = [0u64; 4];
    let mut charge_upper = [0u64; 4];
    for index in 0..4 {
        prepaid[index] = response.u64().inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!(
                    "PNDR_CAPACITY stage=CAPACITY_PREPAID_DECODE class=DECODE scope_index={index}"
                );
            }
        })?;
        charge_upper[index] = response.u64().inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!(
                    "PNDR_CAPACITY stage=CAPACITY_CHARGE_DECODE class=DECODE scope_index={index}"
                );
            }
        })?;
        let objects = response.u64().inspect_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_OBJECT_COUNT_DECODE class=DECODE scope_index={index}");
                }
            })?;
        let sets = response.u64().inspect_err(|_| {
            if dpos_diagnostic {
                eprintln!(
                    "PNDR_CAPACITY stage=CAPACITY_SET_COUNT_DECODE class=DECODE scope_index={index}"
                );
            }
        })?;
        let bytes = response.u64().inspect_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_BYTE_COUNT_DECODE class=DECODE scope_index={index}");
                }
            })?;
        let completion_records = response.u64().inspect_err(|_| {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_COMPLETION_COUNT_DECODE class=DECODE scope_index={index}");
                }
            })?;
        let sender = index % 2 == 0;
        if sender_only && !sender {
            if [
                prepaid[index],
                charge_upper[index],
                objects,
                sets,
                bytes,
                completion_records,
            ] != [0; 6]
            {
                if dpos_diagnostic {
                    eprintln!("PNDR_CAPACITY stage=CAPACITY_UNUSED_SCOPE class=ARTIFACT");
                }
                return Err(WalletError::Artifact);
            }
            continue;
        }
        if prepaid[index] == 0
            || charge_upper[index] > prepaid[index]
            || completion_records < 64
            || if current_local && sender {
                objects == 0 || objects > sender_members_upper as u64
            } else {
                if sender {
                    objects != sender_members_upper as u64
                } else {
                    objects < (recipient_count + 1) as u64
                        || objects > capacity.max_members() as u64
                }
            }
            || if completing && !sender {
                !completion_recipient_usage(
                    objects,
                    sets,
                    bytes,
                    recipient_bytes,
                    (recipient_count + 1) as u64,
                )
            } else if current_local && sender {
                sets == 0 || sets > sender_sets_upper as u64
            } else {
                if sender {
                    sets != sender_sets_upper as u64
                } else {
                    sets == 0 || sets > capacity.max_sets() as u64
                }
            }
            || bytes
                > if sender {
                    sender_bytes_upper
                } else {
                    S28Local::PROTECTED_BYTES
                }
            || (!sender && bytes < recipient_bytes)
        {
            eprintln!(
                "PNDR_CAPACITY stage=SERVICE_BUDGET class=LIMIT scope_index={index} prepaid_missing={} charge_exceeds_prepaid={} objects={objects} sets={sets} bytes={bytes} completion_records={completion_records} members_upper={sender_members_upper} sets_upper={sender_sets_upper} bytes_upper={sender_bytes_upper} recipient_members={} recipient_bytes={recipient_bytes}",
                prepaid[index] == 0,
                charge_upper[index] > prepaid[index],
                recipient_count + 1,
            );
            return Err(WalletError::Limit);
        }
    }
    Ok((prepaid, charge_upper))
}
/// Explicit inputs for one ordinary recipient under an already authenticated
/// original enrollment. This selects DATA and workers, never a protection verdict.
pub(crate) struct ScalarProtectionInputs<'a> {
    pub(crate) genesis: &'a ApplicationGenesis,
    pub(crate) original: &'a Original,
    pub(crate) enrollment: &'a Path,
    pub(crate) endpoint: &'a Path,
    pub(crate) recipient_key_cipher: &'a Path,
    pub(crate) sender_key_cipher: &'a Path,
    pub(crate) archive_worker: &'a PinnedArchiveWorker,
    pub(crate) recovery_backend: &'a Path,
    pub(crate) owner_root: &'a Path,
    pub(crate) archive_codec: ArchiveCodec,
    pub(crate) clock: &'a Path,
    pub(crate) required_until: u64,
}

/// Shares the maintained inventory/archive/key/frame/obligation builder with
/// routed services, then uploads and independently challenges the scalar pair.
pub(crate) fn prepare_scalar_protection(
    wallet: &mut WalletV2,
    command: Id,
    inputs: ScalarProtectionInputs<'_>,
) -> Result<(CheckedSenderArchive, protection::CheckedProtection)> {
    check_protection_original(inputs.genesis, inputs.original)?;
    let request = wallet
        .store
        .pndr_send_request(&command)?
        .ok_or(WalletError::UnknownOperation)?;
    if request.legs.len() != 1 || request.swap.is_some() {
        return Err(WalletError::RecoveryGuarded);
    }
    let route = request.legs[0].recipient.recovery_locator;
    if route == [0; 32] {
        return Err(WalletError::RecoveryGuarded);
    }
    let enrollment = read(inputs.enrollment, 16384)?;
    let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
    if pair.capacity != Capacity::DposI5LocalV1
        || local_codec_capacity(inputs.archive_codec) != pair.capacity
    {
        return Err(WalletError::Network);
    }
    let clock = read(inputs.clock, 8)?;
    let now = u64::from_be_bytes(
        clock
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    check_workflow_horizon(
        now,
        inputs.required_until,
        request.legs[0].recipient.until,
        request.sender_until,
    )?;
    let recipients = BTreeMap::from([(
        route,
        RecipientServiceConfig {
            enrollment: inputs.enrollment.to_path_buf(),
            key_cipher: inputs.recipient_key_cipher.to_path_buf(),
        },
    )]);
    let snapshot = ProtectionSnapshot::capture(wallet, command)?;
    let material = prepare_protection_material(
        &ProtectionMaterialContext {
            archive: inputs.archive_worker,
            genesis: inputs.genesis,
            original: inputs.original,
            endpoint: inputs.endpoint,
            recovery_backend: inputs.recovery_backend,
            owner_root: inputs.owner_root,
            archive_codec: inputs.archive_codec,
            recipients: &recipients,
            sender_key_cipher: inputs.sender_key_cipher,
            protected: None,
            receiver_evidence: None,
        },
        wallet,
        command,
        snapshot,
        &enrollment,
        None,
        None,
        true,
    )?;
    if material.enrollments.len() != 1
        || material.uploads.len() != 1
        || material.original_sender.is_some()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut source = guarded(protection::ScalarProtectionSource::enrolled(
        inputs.endpoint.to_path_buf(),
        &enrollment,
        material.obligation,
        material.archive.clone(),
        inputs.clock.to_path_buf(),
        inputs.required_until,
    ))?;
    let upload = &material.uploads[0];
    if upload.route != route {
        return Err(WalletError::RecoveryGuarded);
    }
    let response = guarded(protection::coordinator_request_for_capacity(
        inputs.endpoint,
        34,
        &upload.upload,
        material.capacity,
    ))?;
    if response != b"PNDRS23UPLOAD\x01" {
        return Err(WalletError::RecoveryGuarded);
    }
    // A successful upload is only an ACK. Genuine challenged catalogs, signed
    // protection receipts, both ciphertext copies and archive closure are checked.
    let checked = guarded(source.refresh())?;
    material
        .snapshot
        .check(ProtectionSnapshot::capture(wallet, command)?)?;
    Ok((material.archive, checked))
}

struct ProtectionMaterialContext<'a> {
    archive: &'a PinnedArchiveWorker,
    genesis: &'a ApplicationGenesis,
    original: &'a Original,
    endpoint: &'a Path,
    recovery_backend: &'a Path,
    owner_root: &'a Path,
    archive_codec: ArchiveCodec,
    recipients: &'a BTreeMap<Id, RecipientServiceConfig>,
    sender_key_cipher: &'a Path,
    protected: Option<&'a ProtectedServiceState>,
    receiver_evidence: Option<&'a crate::receiver_endpoint::Evidence>,
}
struct PreparedProtectionMaterial {
    snapshot: ProtectionSnapshot,
    archive: CheckedSenderArchive,
    obligation: Obligation,
    enrollments: BTreeMap<Id, Vec<u8>>,
    uploads: Vec<ProtectionUpload>,
    original_sender: Option<NamOriginalSenderBinding>,
    capacity: Capacity,
}

#[allow(clippy::too_many_arguments)]
fn prepare_protection_material(
    ctx: &ProtectionMaterialContext<'_>,
    wallet: &mut WalletV2,
    command: Id,
    snapshot: ProtectionSnapshot,
    enrollment: &[u8],
    nam_source: Option<&crate::pndr_owner_restore::NamHistorySourceV1>,
    nam_selection: Option<&crate::pndr_owner_replacement::SelectedArrangement>,
    prepare_upload: bool,
) -> Result<PreparedProtectionMaterial> {
    let (pair, _, _) = guarded(protection::enrollment_context(&enrollment))?;
    if pair.original != ctx.original.0 {
        return Err(WalletError::RecoveryGuarded);
    }
    #[cfg(test)]
    let stage_started = Instant::now();
    #[cfg(test)]
    eprintln!("PNDR_PROTECTION_TIMING stage=INVENTORY_FETCH_DECODE event=START");
    let endpoint = ctx.endpoint.to_path_buf();
    let copies = Zeroizing::new(guarded(
        protection::coordinator_request_with_receiver_evidence(
            &endpoint,
            24,
            &[],
            pair.capacity,
            ctx.receiver_evidence,
        ),
    )?);
    let mut decoder = pndr_recovery::Decoder::new(&copies);
    let count = inventory_count(&mut decoder, pair.capacity)?;
    if count == 0 || count > pair.capacity.max_members() {
        return Err(WalletError::Limit);
    }
    let mut inventory = Vec::new();
    for _ in 0..count {
        let kind = decoder.take(1)?[0];
        if kind > 2 {
            return Err(WalletError::Artifact);
        }
        let maximum = if kind == 1 {
            S28Local::ARCHIVE_CHUNK_BYTES
        } else {
            pair.capacity.max_object()
        };
        inventory.push((kind, decoder.blob(maximum)?.to_vec()));
    }
    decoder.end()?;
    let latest = inventory
        .iter()
        .rposition(|(kind, _)| *kind == 0)
        .ok_or(WalletError::Artifact)?;
    let parts = inventory
        .iter()
        .skip(latest + 1)
        .take_while(|(kind, _)| *kind == 1)
        .map(|(_, bytes)| bytes.clone())
        .collect::<Vec<_>>();
    #[cfg(test)]
    eprintln!(
        "PNDR_PROTECTION_TIMING stage=INVENTORY_FETCH_DECODE event=END status=PASS elapsed_ms={} members={} response_bytes={}",
        stage_started.elapsed().as_millis(),
        inventory.len(),
        copies.len()
    );
    #[cfg(test)]
    let stage_started = Instant::now();
    #[cfg(test)]
    eprintln!("PNDR_PROTECTION_TIMING stage=ARCHIVE_AUDIT event=START");
    let archive = ctx.archive.audit_existing_sender_archive_for_codec(
        &mut wallet.store,
        ctx.original,
        &ctx.recovery_backend,
        command,
        &inventory[latest].1,
        &parts,
        &ctx.owner_root,
        pair.capacity,
        ctx.archive_codec,
    )?;
    #[cfg(test)]
    eprintln!(
        "PNDR_PROTECTION_TIMING stage=ARCHIVE_AUDIT event=END status=PASS elapsed_ms={} parts={} capsule_bytes={}",
        stage_started.elapsed().as_millis(),
        parts.len(),
        inventory[latest].1.len()
    );
    #[cfg(test)]
    let stage_started = Instant::now();
    #[cfg(test)]
    eprintln!("PNDR_PROTECTION_TIMING stage=MATERIAL_ENCODE event=START");
    #[cfg(test)]
    eprintln!("PNDR_PROTECTION_PREPARE frames-and-keys");
    let outbox = wallet
        .store
        .pndr_outbox(&command)?
        .ok_or(WalletError::UnknownOperation)?;
    let frames = wallet
        .store
        .pndr_frames(&command)?
        .ok_or(WalletError::Artifact)?;
    let request = wallet
        .store
        .pndr_send_request(&command)?
        .ok_or(WalletError::Artifact)?;
    if frames.len() != outbox.outputs.len() {
        return Err(WalletError::Artifact);
    }
    let mut nodes = Vec::new();
    let mut objects = BTreeMap::<Scope, Vec<(Scope, Vec<u8>)>>::new();
    let mut add = |scope: Scope,
                   role: Role,
                   bytes: &[u8],
                   generation: u64,
                   ancestors: Vec<usize>|
     -> Result<usize> {
        let index = nodes.len();
        nodes.push(Dependency {
            scope,
            role,
            digest: Sha256::digest(bytes).into(),
            length: u32::try_from(bytes.len()).map_err(|_| WalletError::Limit)?,
            generation,
            ancestors,
        });
        if prepare_upload {
            objects
                .entry(scope)
                .or_default()
                .push((scope, bytes.to_vec()));
        }
        Ok(index)
    };
    let mut enrollments = BTreeMap::<Id, Vec<u8>>::new();
    let mut ancestors = BTreeMap::<Scope, usize>::new();
    for leg in &request.legs {
        let route = leg.recipient.recovery_locator;
        let scope = Scope::Recipient(route);
        if ancestors.contains_key(&scope) {
            continue;
        }
        let config = ctx
            .recipients
            .get(&route)
            .ok_or(WalletError::RecoveryGuarded)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_PROTECTION_PREPARE_FAILED stage=ROUTE_CONFIG class={_error:?}");
            })?;
        let configured = read_service_record(ctx.protected, &config.enrollment, 16384)?;
        let enrolled = if let Some(selected) = nam_selection {
            Zeroizing::new(
                nam_selected_route_enrollment(
                    &configured,
                    &enrollment,
                    &selected.original_enrollment,
                    route,
                    selected.original_recipient_locator,
                )
                .inspect_err(|_error| {
                    #[cfg(test)]
                    eprintln!(
                        "PNDR_PROTECTION_PREPARE_FAILED stage=ROUTE_ORIGINAL_JOIN class={_error:?}"
                    );
                })?
                .to_vec(),
            )
        } else {
            configured
        };
        let (route_pair, refs, sender_refs) = guarded(
            protection::enrollment_context(&enrolled).inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_PROTECTION_PREPARE_FAILED stage=ROUTE_CONTEXT class={_error:?}");
            }),
        )?;
        let (_, _, base_sender) = guarded(
            protection::enrollment_context(&enrollment).inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_PROTECTION_PREPARE_FAILED stage=SENDER_CONTEXT class={_error:?}");
            }),
        )?;
        if route_pair != pair
            || sender_refs != base_sender
            || refs.directory != leg.recipient.directory
            || refs.arrangement != leg.recipient.arrangement
            || refs.policy != leg.recipient.receiving_policy
        {
            #[cfg(test)]
            eprintln!("PNDR_PROTECTION_PREPARE_FAILED stage=ROUTE_REFS class=RecoveryGuarded");
            return Err(WalletError::RecoveryGuarded);
        }
        let key = read_service_record(ctx.protected, &config.key_cipher, 65536)?;
        if <Id>::from(Sha256::digest(key.as_slice())) != route {
            return Err(WalletError::Artifact);
        }
        let generation = nd1::Context::decode(&leg.recipient.context)
            .map_err(|_| WalletError::Artifact)?
            .generation();
        ancestors.insert(
            scope,
            add(scope, Role::RecoveryKey, &key, generation, vec![])?,
        );
        enrollments.insert(route, enrolled.to_vec());
    }
    let sender_generation = nd1::Context::decode(&request.change_context)
        .map_err(|_| WalletError::Artifact)?
        .generation();
    let sender_key = read_service_record(ctx.protected, ctx.sender_key_cipher, 65536)?;
    if <Id>::from(Sha256::digest(sender_key.as_slice())) != request.sender_recovery_locator {
        return Err(WalletError::Artifact);
    }
    ancestors.insert(
        Scope::Sender,
        add(
            Scope::Sender,
            Role::RecoveryKey,
            &sender_key,
            sender_generation,
            vec![],
        )?,
    );
    for (index, (frame, output)) in frames.iter().zip(&outbox.outputs).enumerate() {
        current_output_frame(&frame.note, output.role)?;
        let (scope, generation) = match (output.role, output.leg) {
            (1 | 3, Some(index)) => {
                let leg = request.legs.get(index).ok_or(WalletError::Artifact)?;
                (
                    Scope::Recipient(leg.recipient.recovery_locator),
                    nd1::Context::decode(&leg.recipient.context)
                        .map_err(|_| WalletError::Artifact)?
                        .generation(),
                )
            }
            (2, None) => (Scope::Sender, sender_generation),
            _ => return Err(WalletError::Artifact),
        };
        let role = if output.role == 3 {
            let package = cec_crypto::pndr_escrow::ParticipantPackage::decode(&output.payload)
                .map_err(|_| WalletError::Artifact)?;
            let plan = request.swap.as_ref().ok_or(WalletError::Artifact)?;
            let intent = wallet.store.intent_data(&command)?;
            let trade = wallet.store.check_swap_plan(&intent, plan)?;
            let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
                .map_err(|_| WalletError::Artifact)?;
            let leg = request
                .legs
                .get(output.leg.ok_or(WalletError::Artifact)?)
                .ok_or(WalletError::Artifact)?;
            if plan.branch()? != cec_nam::swap::Branch::Funding
                || &package.opening().intent().context
                    != ctx.genesis.ledger().descriptor().nam_context()
                || package.opening().intent().native_bindings
                    != ctx
                        .genesis
                        .ledger()
                        .descriptor()
                        .swap_native_bindings()
                        .map_err(|_| WalletError::Network)?
                || package.candidate() != outbox.tx
                || usize::from(package.output_index()) != index
                || candidate.body.outputs.get(index) != Some(&package.commitment())
                || package.commitment().bytes() != trade.escrow
                || package.consumption().bytes() != trade.consumption
                || cec_api::encode(
                    &package
                        .opening()
                        .intent()
                        .encode()
                        .map_err(|_| WalletError::Artifact)?,
                ) != trade.intent
                || package.association().recipient != leg.recipient.owner()?
                || package.association().generation != generation
                || package.association().delivery_key
                    != nd1::key_id(&leg.recipient.key).map_err(|_| WalletError::Artifact)?
                || package.association().recovery_key
                    != nd1::key_id(&leg.recipient.recovery_key)
                        .map_err(|_| WalletError::Artifact)?
            {
                return Err(WalletError::Artifact);
            }
            Role::Escrow
        } else {
            Role::Note
        };
        add(
            scope,
            role,
            &frame.note,
            generation,
            vec![*ancestors.get(&scope).ok_or(WalletError::Artifact)?],
        )?;
    }
    for (kind, bytes) in &inventory {
        add(
            Scope::Sender,
            match kind {
                0 => Role::OwnerCapsule,
                1 => Role::FinancialArchive,
                2 => Role::OwnerControl,
                _ => return Err(WalletError::Artifact),
            },
            bytes,
            1,
            vec![],
        )?;
    }
    let obligation = Obligation {
        command,
        candidate: Sha256::digest(&outbox.bytes).into(),
        local_state: archive.local_state(),
        outputs: frames
            .iter()
            .zip(&outbox.outputs)
            .enumerate()
            .map(|(index, (frame, output))| {
                let scope = match (output.role, output.leg) {
                    (1 | 3, Some(leg)) => Scope::Recipient(
                        request
                            .legs
                            .get(leg)
                            .ok_or(WalletError::Artifact)?
                            .recipient
                            .recovery_locator,
                    ),
                    (2, None) => Scope::Sender,
                    _ => return Err(WalletError::Artifact),
                };
                Ok(OutputBinding {
                    index: u16::try_from(index).map_err(|_| WalletError::Limit)?,
                    scope,
                    digest: Sha256::digest(&frame.note).into(),
                })
            })
            .collect::<Result<Vec<_>>>()?,
        nodes,
    };
    let original_sender = match (&nam_source, nam_selection) {
        (Some(source), Some(selected)) => Some(
            NamOriginalSenderBinding::new(
                source,
                ctx.original,
                selected,
                &request,
                &sender_key,
                &obligation,
            )
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!(
                    "PNDR_PROTECTION_PREPARE_FAILED stage=ORIGINAL_SENDER_BINDING class={_error:?}"
                );
            })?,
        ),
        _ => None,
    };
    guarded(
        obligation
            .identity_for_capacity(pair.capacity)
            .inspect_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_PROTECTION_PREPARE_FAILED stage=OBLIGATION class={_error:?}");
            }),
    )?;
    // Route zero explicitly selects the sender scope in the coordinator;
    // it never denotes a recipient, note, mailbox or enrollment obligation.
    if enrollments.is_empty() {
        enrollments.insert([0; 32], enrollment.to_vec());
    }
    let mut uploads = Vec::new();
    for route in enrollments.keys().filter(|_| prepare_upload) {
        let sender_objects = objects.get(&Scope::Sender).ok_or(WalletError::Artifact)?;
        let mut selected = if *route == [0; 32] {
            Vec::new()
        } else {
            objects
                .get(&Scope::Recipient(*route))
                .ok_or(WalletError::Artifact)?
                .clone()
        };
        selected.extend(sender_objects.iter().cloned());
        let upload = encode_protection_upload(&selected, pair.capacity)?;
        uploads.push(ProtectionUpload {
            endpoint: endpoint.clone(),
            capacity: pair.capacity,
            route: *route,
            command,
            upload: Zeroizing::new(upload),
            receiver_evidence: ctx.receiver_evidence.cloned(),
        });
    }
    snapshot.check(ProtectionSnapshot::capture(wallet, command)?)?;
    #[cfg(test)]
    eprintln!(
        "PNDR_PROTECTION_TIMING stage=MATERIAL_ENCODE event=END status=PASS elapsed_ms={} outputs={} dependencies={} uploads={}",
        stage_started.elapsed().as_millis(),
        frames.len(),
        obligation.nodes.len(),
        uploads.len()
    );
    Ok(PreparedProtectionMaterial {
        snapshot,
        archive,
        obligation,
        enrollments,
        uploads,
        original_sender,
        capacity: pair.capacity,
    })
}

fn encode_protection_upload(objects: &[(Scope, Vec<u8>)], capacity: Capacity) -> Result<Vec<u8>> {
    let count_limit = 3 + capacity.max_members();
    if objects.is_empty() || objects.len() > count_limit {
        return Err(WalletError::Limit);
    }
    let maximum = S28Local::MAX_INVENTORY_BYTES;
    let mut length = { b"PNDRS28UP\x01".len() + 32 + 4 };
    let mut slots = [0u32; 2];
    for (scope, bytes) in objects {
        let owner = usize::from(*scope == Scope::Sender);
        let limit = if owner == 1 {
            capacity.max_object()
        } else {
            65536
        };
        if slots[owner] as usize
            >= if owner == 0 && false {
                3
            } else {
                capacity.max_members()
            }
            || bytes.is_empty()
            || bytes.len() > limit
        {
            return Err(WalletError::Limit);
        }
        slots[owner] = slots[owner].checked_add(1).ok_or(WalletError::Limit)?;
        length = length
            .checked_add(9)
            .and_then(|n| n.checked_add(bytes.len()))
            .ok_or(WalletError::Limit)?;
        if length > maximum {
            return Err(WalletError::Limit);
        }
    }
    let mut upload = Vec::with_capacity(length);
    {
        upload.extend(b"PNDRS28UP\x01");
        upload.extend(capacity.identity());
        upload.extend(
            u32::try_from(objects.len())
                .map_err(|_| WalletError::Limit)?
                .to_be_bytes(),
        );
    }
    slots = [0; 2];
    for (scope, bytes) in objects {
        let owner = usize::from(*scope == Scope::Sender);
        upload.push(owner as u8);
        {
            upload.extend(slots[owner].to_be_bytes());
        }
        slots[owner] += 1;
        blob(&mut upload, bytes)?;
    }
    Ok(upload)
}

fn inventory_count(decoder: &mut pndr_recovery::Decoder<'_>, _capacity: Capacity) -> Result<usize> {
    {
        if decoder.take(10)? != b"PNDRS28IN\x01" {
            return Err(WalletError::Artifact);
        }
        Ok(u32::from_be_bytes(decoder.array()?) as usize)
    }
}

// The original requested term can be shorter than the signed funding window.
// Preserve the existing one-second margin without requiring equal start times.
fn checked_s28_funding_coverage(original_origin: u64, original_required_until: u64) -> bool {
    original_origin
        .checked_add(S28Local::FUNDED_SECONDS)
        .is_some_and(|until| within_half_open_provider_term(original_required_until, until))
}

pub(crate) fn within_half_open_provider_term(required_until: u64, funded_until: u64) -> bool {
    required_until < funded_until
}

fn checked_s28_admission_time(origin: u64, requested: u64, reported: u64, observed: u64) -> bool {
    origin > 0
        && origin <= requested
        && requested <= reported
        && reported <= observed
        && origin
            .checked_add(S28Local::FUNDED_SECONDS)
            .and_then(|n| n.checked_sub(S28Local::MONETARY_ADMISSION_MARGIN))
            .is_some_and(|cutoff| observed < cutoff)
}

#[cfg(feature = "pndr-local-network-candidate")]
fn resident_service_deadline_at(
    authority: cec_core::pndr_s28_grant::AuthoritySummary,
    required_until: u64,
    service_now: u64,
    wall_now: u64,
    now: Instant,
) -> Result<Instant> {
    if service_now < authority.origin || wall_now < authority.origin {
        return Err(WalletError::RecoveryGuarded);
    }
    let seconds = required_until
        .min(authority.max_funded_until)
        .checked_sub(wall_now.max(service_now))
        // Both authenticated clock samples use whole seconds. Round the
        // remaining bound down to a complete second.
        .and_then(|left| left.checked_sub(1))
        .filter(|left| *left > 0)
        .ok_or(WalletError::RecoveryGuarded)?;
    now.checked_add(Duration::from_secs(seconds))
        .ok_or(WalletError::Limit)
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn gui_swap_service_deadline_uses_signed_funding_and_both_clocks() {
    use cec_core::pndr_s28_grant::AuthoritySummary;

    let start = Instant::now();
    let signed = AuthoritySummary {
        origin: 1000,
        max_funded_until: 4000,
        prepaid: [1, 1],
    };
    assert_eq!(
        resident_service_deadline_at(signed, 5000, 1100, 1200, start).unwrap(),
        start + Duration::from_secs(2799)
    );
    assert_eq!(
        resident_service_deadline_at(signed, 2100, 1250, 1200, start).unwrap(),
        start + Duration::from_secs(849)
    );
    assert!(resident_service_deadline_at(signed, 2100, 1300, 2100, start).is_err());
    assert!(resident_service_deadline_at(signed, 5000, 4000, 3000, start).is_err());
    assert!(resident_service_deadline_at(signed, 5000, 1300, 900, start).is_err());
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn gui_s25_recovered_resident_deadline_preserves_the_original_term() {
    use cec_core::pndr_s28_grant::AuthoritySummary;
    let start = Instant::now();
    let signed = AuthoritySummary {
        origin: 1000,
        max_funded_until: 1000 + S28Local::FUNDED_SECONDS,
        prepaid: [1, 2],
    };
    let required_until = signed.origin + 1800;
    let service_now = signed.origin + 100;
    let wall_now = signed.origin + 120;
    let startup_end = start + Duration::from_secs(300);
    let deadline =
        resident_service_deadline_at(signed, required_until, service_now, wall_now, start).unwrap();
    assert!(deadline > startup_end);
    assert_eq!(deadline, start + Duration::from_secs(1679));
    for (service, wall) in [(required_until, wall_now), (service_now, required_until)] {
        assert!(resident_service_deadline_at(signed, required_until, service, wall, start).is_err());
    }
}

fn check_discovery_deadline(deadline: Option<Instant>) -> Result<()> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn provider_discovery_deadline(
    parent: Option<Instant>,
    scoped: Option<Instant>,
    now: Instant,
) -> Result<Instant> {
    let deadline = parent.unwrap_or_else(|| now + Duration::from_secs(120));
    let deadline = scoped.map_or(deadline, |scoped| scoped.min(deadline));
    if deadline <= now {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(deadline)
}

fn mailbox_failure_class(stderr: &[u8]) -> Option<u8> {
    let raw = stderr
        .strip_prefix(b"S17_MAILBOX_DRIVER FAIL ")?
        .strip_suffix(b"\n")?;
    if raw.len() != 1 || !(b'1'..=b'9').contains(&raw[0]) {
        return None;
    }
    Some(raw[0] - b'0')
}

enum ProviderRequest<'a> {
    File(&'a Path),
    Installed(Zeroizing<Vec<u8>>),
}

fn invoke_provider(
    pin: &WorkerPin,
    request: ProviderRequest<'_>,
    captures: &Path,
    parent: Option<Instant>,
) -> Result<()> {
    let executable = pin.open()?;
    let capture = |name: &str| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(captures.join(name))
            .map_err(|_| WalletError::Io)
    };
    let descriptor = executable.as_raw_fd();
    let mut command = Command::new(format!("/proc/self/fd/{descriptor}"));
    command.env_clear().stderr(capture("stderr")?);
    let (request_bytes, installed) = match &request {
        ProviderRequest::File(path) => {
            command.arg(path).stdin(Stdio::null()).stdout(capture("stdout")?);
            (fs::metadata(path).map_or(0, |meta| meta.len()), false)
        }
        ProviderRequest::Installed(raw) => {
            command.arg("--read-installed-receiver").stdin(Stdio::piped()).stdout(capture("objects")?);
            (raw.len() as u64, true)
        }
    };
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0
                || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0
                || libc::fcntl(descriptor, libc::F_SETFD, 0) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }
    let deadline = provider_discovery_deadline(
        parent,
        cec_abci::pndr_transport::current_request_deadline(),
        Instant::now(),
    )?;
    let mut child = command.spawn().map_err(|_| WalletError::Io)?;
    let input = if let ProviderRequest::Installed(raw) = request {
        let mut pipe = child.stdin.take().ok_or(WalletError::Io)?;
        Some(std::thread::spawn(move || pipe.write_all(&raw)))
    } else {
        None
    };
    #[cfg(any(
        feature = "local-fault-tests",
        feature = "pndr-local-network-candidate"
    ))]
    let _discovery_output_metric = {
        // Artifact sizes only. This does not observe subprocess provider RPCs
        // or infer internal storage reads from an outer invocation.
        struct OutputMetric(PathBuf);
        impl Drop for OutputMetric {
            fn drop(&mut self) {
                if let Ok(metadata) = fs::metadata(&self.0) {
                    cec_abci::pndr_call_metrics::discovery_output(metadata.len());
                }
            }
        }
        cec_abci::pndr_call_metrics::discovery_started(
            request_bytes,
        );
        OutputMetric(captures.join("objects"))
    };
    let status = loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let wait = unsafe {
            libc::waitid(
                libc::P_PID,
                child.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if wait == 0 && unsafe { info.si_pid() } != 0 {
            // Keep the leader unreaped until descendants are terminated.
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            break child.wait().map_err(|_| WalletError::Io)?;
        }
        if wait != 0 || Instant::now() >= deadline {
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.kill();
            let status = child.wait().map_err(|_| WalletError::Io)?;
            if let Some(input) = input {
                let _ = input.join();
            }
            write_new(&captures.join("wait.json"), &serde_json::to_vec(&serde_json::json!({
                "actual_exit":status.code(), "actual_signal":status.signal(), "deadline_or_wait_error":true
            })).map_err(|_| WalletError::Artifact)?)?;
            return Err(WalletError::RecoveryGuarded);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    write_new(&captures.join("wait.json"), &serde_json::to_vec(&serde_json::json!({
        "actual_exit":status.code(), "actual_signal":status.signal(), "deadline_or_wait_error":false
    })).map_err(|_| WalletError::Artifact)?)?;
    if let Some(input) = input {
        input.join().map_err(|_| WalletError::Io)?.map_err(|_| WalletError::Io)?;
    }
    let stderr = read(&captures.join("stderr"), 4096)?;
    let stdout_match = if installed {
        fs::metadata(captures.join("objects")).is_ok_and(|meta| {
            (1..=S28Local::MAX_INVENTORY_BYTES as u64).contains(&meta.len())
        })
    } else {
        read(&captures.join("stdout"), 4096)?.as_slice() == b"S17_MAILBOX_DRIVER PASS\n"
    };
    if status.code() != Some(0) || !stderr.is_empty() || !stdout_match {
        eprintln!(
            "PNDR_OWNER_PROVIDER stage=RESULT exit_code={:?} signal={:?} stdout_match={} stderr_len={} mailbox_failure_class={:?}",
            status.code(),
            status.signal(),
            stdout_match,
            stderr.len(),
            mailbox_failure_class(&stderr)
        );
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

#[cfg(test)]
mod current_local_capacity_tests {
    use super::*;

    #[test]
    fn s18_discovery_window_selection_requires_exact_paths_and_explicit_resets() {
        let root = Path::new(cec_core::pndr_swaps_s18_binding::RUN_ROOT);
        let window = |number| {
            root.join(format!("continuations/window-{number:04}.json"))
                .to_str()
                .unwrap()
                .to_owned()
        };
        let old = serde_json::json!({"operational_window_sha256":hex::encode([1;32])});
        assert_eq!(
            s18_discovery_window_selection(root, 10, &old, None).unwrap(),
            (2, false)
        );
        let selected = serde_json::json!({"operational_window":window(2),"reset_deadline":false,
            "operational_window_sha256":hex::encode([1;32])});
        assert_eq!(
            s18_discovery_window_selection(root, 11, &selected, Some(&window(2))).unwrap(),
            (2, false)
        );
        assert!(s18_discovery_window_selection(root, 11, &selected, None).is_err());
        assert!(s18_discovery_window_selection(root, 11, &selected, Some(&window(3))).is_err());
        assert!(s18_discovery_window_selection(root, 10, &selected, Some(&window(2))).is_err());
        for number in [3, 4] {
            let reset = serde_json::json!({"operational_window":window(number),"reset_deadline":true,
                "previous_operational_window_sha256":hex::encode([1;32])});
            assert_eq!(
                s18_discovery_window_selection(root, 11, &reset, Some(&window(number))).unwrap(),
                (number, true)
            );
            let mut crossed = reset.clone();
            crossed["operational_window_sha256"] = serde_json::Value::Null;
            assert!(
                s18_discovery_window_selection(root, 11, &crossed, Some(&window(number))).is_err()
            );
            crossed = reset.clone();
            crossed["reset_deadline"] = serde_json::json!("true");
            assert!(
                s18_discovery_window_selection(root, 11, &crossed, Some(&window(number))).is_err()
            );
        }
        for number in [2, 5] {
            let reset = serde_json::json!({"operational_window":window(number),"reset_deadline":true,
                "previous_operational_window_sha256":hex::encode([1;32])});
            assert!(
                s18_discovery_window_selection(root, 11, &reset, Some(&window(number))).is_err()
            );
        }
        let alias = format!("{}/continuations/./window-0002.json", root.display());
        let mut crossed = selected;
        crossed["operational_window"] = serde_json::json!(alias);
        assert!(s18_discovery_window_selection(root, 11, &crossed, Some(&alias)).is_err());
    }
    #[test]
    fn s18_discovery_window_limits_keep_two_resets_and_original_timing() {
        let root = Path::new(cec_core::pndr_swaps_s18_binding::RUN_ROOT);
        let grant2 = hex::encode([2; 32]);
        let window = serde_json::json!({"schema":"cec-swaps-s18-operational-window-v1","root":root,
            "parent_sha256":"parent","boot_id":"boot","authorization_sha256":grant2,
            "first_sequence":6,"maximum_continuations":10,"budget_seconds":28800,
            "cleanup_reserve_seconds":1800,"started_monotonic_ns":100,
            "deadline_monotonic_ns":28_800_000_000_100u64,
            "work_deadline_monotonic_ns":27_000_000_000_100u64,
            "first_selection_sha256":hex::encode([3;32])});
        assert_eq!(
            checked_s18_discovery_window_limits(2, &window, root, "parent", "boot", &grant2, None)
                .unwrap(),
            (100, 27_000_000_000_100, 6)
        );
        let mut reset = window.clone();
        reset["authorization_sha256"] = serde_json::json!(S18_DISCOVERY_AUTHORIZATION_3_SHA256);
        reset["first_sequence"] = serde_json::json!(11);
        reset["maximum_continuations"] = serde_json::json!(20);
        assert!(
            checked_s18_discovery_window_limits(
                3,
                &reset,
                root,
                "parent",
                "boot",
                S18_DISCOVERY_AUTHORIZATION_3_SHA256,
                Some((100, 6))
            )
            .is_ok()
        );
        assert!(
            checked_s18_discovery_window_limits(
                3,
                &reset,
                root,
                "parent",
                "boot",
                &grant2,
                Some((100, 6))
            )
            .is_err()
        );
        assert!(
            checked_s18_discovery_window_limits(
                3,
                &reset,
                root,
                "parent",
                "boot",
                S18_DISCOVERY_AUTHORIZATION_3_SHA256,
                Some((101, 6))
            )
            .is_err()
        );
        assert!(
            checked_s18_discovery_window_limits(
                4,
                &reset,
                root,
                "parent",
                "boot",
                S18_DISCOVERY_AUTHORIZATION_3_SHA256,
                Some((100, 11))
            )
            .is_err()
        );
        assert!(
            checked_s18_discovery_window_limits(
                5,
                &reset,
                root,
                "parent",
                "boot",
                S18_DISCOVERY_AUTHORIZATION_3_SHA256,
                Some((100, 6))
            )
            .is_err()
        );
        for (field, value) in [
            ("first_sequence", serde_json::json!(21)),
            ("maximum_continuations", serde_json::json!(21)),
            ("budget_seconds", serde_json::json!(28801)),
            ("cleanup_reserve_seconds", serde_json::json!(0)),
            (
                "work_deadline_monotonic_ns",
                serde_json::json!(28_800_000_000_100u64),
            ),
            (
                "deadline_monotonic_ns",
                serde_json::json!(28_800_000_000_101u64),
            ),
            ("boot_id", serde_json::json!("other-boot")),
            ("parent_sha256", serde_json::json!("other-parent")),
        ] {
            let mut crossed = reset.clone();
            crossed[field] = value;
            assert!(
                checked_s18_discovery_window_limits(
                    3,
                    &crossed,
                    root,
                    "parent",
                    "boot",
                    S18_DISCOVERY_AUTHORIZATION_3_SHA256,
                    Some((100, 6))
                )
                .is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn s18_r3_active_scheduling_requires_selected_independent_env_pair() {
        use std::ffi::OsStr;
        let path = Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.root)
            .join("operational-windows/window-0002.json");
        let pin = "ab".repeat(32);
        let reference = serde_json::json!({"path":path,"sha256":pin});
        let selected = serde_json::json!({"scheduling_window":reference});
        assert_eq!(
            selected_s18_r3_scheduling_reference(
                &selected,
                Some(path.as_os_str()),
                Some(OsStr::new(&pin)),
            )
            .unwrap(),
            Some(reference),
        );
        assert!(selected_s18_r3_scheduling_reference(&selected, None, None).is_err());
        assert!(
            selected_s18_r3_scheduling_reference(&selected, Some(path.as_os_str()), None).is_err()
        );
        assert!(
            selected_s18_r3_scheduling_reference(&selected, None, Some(OsStr::new(&pin))).is_err()
        );
        assert!(
            selected_s18_r3_scheduling_reference(
                &selected,
                Some(path.as_os_str()),
                Some(OsStr::new(&"cd".repeat(32))),
            )
            .is_err()
        );
        let historical = serde_json::json!({});
        assert!(
            selected_s18_r3_scheduling_reference(&historical, None, None)
                .unwrap()
                .is_none()
        );
        assert!(
            selected_s18_r3_scheduling_reference(
                &historical,
                Some(path.as_os_str()),
                Some(OsStr::new(&pin)),
            )
            .is_err()
        );
    }

    #[test]
    fn s18_discovery_execution_keeps_original_pins_and_exact_build_role() {
        assert!(s18_discovery_stage(
            9,
            &serde_json::json!("owner-protection")
        ));
        assert!(s18_discovery_stage(
            10,
            &serde_json::json!("owner-protection")
        ));
        assert!(s18_discovery_stage(
            10,
            &serde_json::json!("owner-contacts")
        ));
        for sequence in [11, 20] {
            for stage in ["owner-protection", "owner-contacts", "initial-snapshot"] {
                assert!(s18_discovery_stage(sequence, &serde_json::json!(stage)));
            }
        }
        for sequence in [12, 20] {
            assert!(s18_discovery_stage(
                sequence,
                &serde_json::json!("dpos-preparation")
            ));
        }
        for (sequence, stage) in [
            (11, "dpos-preparation"),
            (21, "dpos-preparation"),
            (12, "dpos-preparation-other"),
            (8, "owner-protection"),
            (9, "owner-contacts"),
            (10, "initial-snapshot"),
            (21, "owner-contacts"),
            (11, "financial-work"),
            (10, "financial-work"),
        ] {
            assert!(!s18_discovery_stage(sequence, &serde_json::json!(stage)));
        }
        let original = WorkerPin {
            path: "/objects/original-observer".into(),
            sha256: [1; 32],
        };
        let original_value =
            serde_json::json!({"path":original.path,"sha256_hex":hex::encode(original.sha256)});
        let successor = hex::encode([2; 32]);
        let parent = hex::encode([3; 32]);
        let runtime = hex::encode([4; 32]);
        let sources = serde_json::json!({
            "crates/cec-core/src/pndr_s28_grant.rs":{"sha256":hex::encode([5;32]),"bytes":10},
            "experiments/pndr-mailbox/src/bin/s17_coordinator/delivery.rs":{"sha256":hex::encode([6;32]),"bytes":20}});
        let selection = serde_json::json!({"original_current_discovery":original_value,
            "current_discovery":{"path":format!("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store/objects/sha256/{successor}"),"sha256_hex":successor},
            "corrected_source":{"source_files":sources}});
        let build = serde_json::json!({"schema":"cec-artifact-build-v1",
            "roles":{"current_discovery":{"sha256":successor,"bytes":100}},
            "provenance":{"parent_sha256":parent,"original_runtime_sha256":runtime,
                "original_current_discovery":original_value,"source_files":sources}});
        let checked =
            checked_s18_discovery_implementation(&selection, &build, &original, &parent, &runtime)
                .unwrap();
        assert_eq!(checked.sha256, [2; 32]);
        assert_eq!(original.sha256, [1; 32]);
        for pointer in [
            "/provenance/parent_sha256",
            "/provenance/original_runtime_sha256",
            "/provenance/original_current_discovery/sha256_hex",
            "/provenance/source_files/crates~1cec-core~1src~1pndr_s28_grant.rs/sha256",
        ] {
            let mut crossed = build.clone();
            *crossed.pointer_mut(pointer).unwrap() = serde_json::json!(hex::encode([9; 32]));
            assert!(
                checked_s18_discovery_implementation(
                    &selection, &crossed, &original, &parent, &runtime
                )
                .is_err(),
                "{pointer}"
            );
        }
        let mut crossed = build.clone();
        crossed["roles"]["provider"] = crossed["roles"]["current_discovery"].clone();
        assert!(
            checked_s18_discovery_implementation(
                &selection, &crossed, &original, &parent, &runtime
            )
            .is_err()
        );
        let mut crossed = selection.clone();
        crossed["current_discovery"]["path"] = serde_json::json!("/objects/unselected-successor");
        assert!(
            checked_s18_discovery_implementation(&crossed, &build, &original, &parent, &runtime)
                .is_err()
        );
        crossed = selection.clone();
        crossed["original_current_discovery"]["sha256_hex"] =
            serde_json::json!(hex::encode([8; 32]));
        assert!(
            checked_s18_discovery_implementation(&crossed, &build, &original, &parent, &runtime)
                .is_err()
        );
    }

    #[test]
    fn original_plan_family_keeps_s18_and_predecessor_separate() {
        for (s18, tag) in [
            (true, b"PNDRSWAPS18D\x01".as_slice()),
            (false, b"PNDRCURRENTD\x01".as_slice()),
        ] {
            let mut plan = tag.to_vec();
            plan.push(1);
            // The coordinator owns full plan decoding; this boundary owns the
            // pinned setup mode and descriptor-selected encoding family.
            plan.extend_from_slice(b"selected-plan-body");
            check_selected_original_plan_family(&plan, s18).unwrap();
            assert!(matches!(
                check_selected_original_plan_family(&plan, !s18),
                Err(WalletError::Artifact)
            ));
            for mode in [0, 2, 3] {
                plan[tag.len()] = mode;
                assert!(matches!(
                    check_selected_original_plan_family(&plan, s18),
                    Err(WalletError::Artifact)
                ));
            }
            assert!(check_selected_original_plan_family(tag, s18).is_err());
        }
    }
    #[test]
    fn provider_failure_diagnostic_only_accepts_closed_numeric_protocol() {
        for class in 1..=9 {
            assert_eq!(
                mailbox_failure_class(format!("S17_MAILBOX_DRIVER FAIL {class}\n").as_bytes()),
                Some(class)
            );
        }
        for refused in [
            b"S17_MAILBOX_DRIVER FAIL 0\n".as_slice(),
            b"S17_MAILBOX_DRIVER FAIL 10\n",
            b"S17_MAILBOX_DRIVER FAIL 7\nextra",
            b"S17_MAILBOX_DRIVER FAIL 07\n",
            b"private worker text",
        ] {
            assert_eq!(mailbox_failure_class(refused), None);
        }
    }
    #[test]
    fn operational_provider_implementation_preserves_enrollment_and_refuses_crossed_or_unselected_pins()
     {
        let enrolled = cec_core::pndr_p6_binding::Worker {
            path: "/objects/enrolled-worker".into(),
            sha256: [1; 32],
        };
        let old = WorkerPin {
            path: enrolled.path.clone(),
            sha256: enrolled.sha256,
        };
        let provider = WorkerPin {
            path: "/objects/selected-provider".into(),
            sha256: [2; 32],
        };
        let discovery = WorkerPin {
            path: "/objects/selected-discovery".into(),
            sha256: [3; 32],
        };
        let roles = serde_json::json!({
            "provider":{"path":provider.path,"sha256_hex":hex::encode(provider.sha256)},
            "current_discovery":{"path":discovery.path,"sha256_hex":hex::encode(discovery.sha256)},
            "archive":{"path":provider.path,"sha256_hex":hex::encode(provider.sha256)},
            "verifier":{"path":provider.path,"sha256_hex":hex::encode(provider.sha256)},
            "envelope":{"path":provider.path,"sha256_hex":hex::encode(provider.sha256)}
        });
        // Legacy exact pins stay valid without an implementation adoption.
        for role in [
            "provider",
            "current_discovery",
            "archive",
            "verifier",
            "envelope",
        ] {
            selected_service_worker_pin(role, &old, &enrolled, None).unwrap();
        }
        for (role, pin) in [("provider", &provider), ("current_discovery", &discovery)] {
            assert!(selected_service_worker_pin(role, pin, &enrolled, None).is_err());
            selected_service_worker_pin(role, pin, &enrolled, Some(&roles)).unwrap();
            assert!(selected_service_worker_pin(role, &old, &enrolled, Some(&roles)).is_err());
            assert!(
                selected_service_worker_pin(role, pin, &enrolled, Some(&serde_json::json!({})))
                    .is_err()
            );
            let crossed_path = WorkerPin {
                path: "/objects/crossed-worker".into(),
                sha256: pin.sha256,
            };
            assert!(
                selected_service_worker_pin(role, &crossed_path, &enrolled, Some(&roles)).is_err()
            );
            let crossed_hash = WorkerPin {
                path: pin.path.clone(),
                sha256: [4; 32],
            };
            assert!(
                selected_service_worker_pin(role, &crossed_hash, &enrolled, Some(&roles)).is_err()
            );
        }
        assert!(
            selected_service_worker_pin("provider", &discovery, &enrolled, Some(&roles)).is_err()
        );
        for role in ["archive", "verifier", "envelope"] {
            assert!(selected_service_worker_pin(role, &provider, &enrolled, Some(&roles)).is_err());
            selected_service_worker_pin(role, &old, &enrolled, Some(&roles)).unwrap();
        }
        assert!(enrolled.path == old.path && enrolled.sha256 == old.sha256);
    }
    #[test]
    fn provider_discovery_keeps_original_parent_and_narrows_explicit_scope() {
        let start = Instant::now();
        let parent = start + Duration::from_secs(6900);
        let turn = start + Duration::from_secs(121);
        assert_eq!(
            provider_discovery_deadline(Some(parent), None, turn).unwrap(),
            parent
        );
        let scope = turn + Duration::from_secs(30);
        assert_eq!(
            provider_discovery_deadline(Some(parent), Some(scope), turn).unwrap(),
            scope
        );
        assert_eq!(
            provider_discovery_deadline(None, None, start).unwrap(),
            start + Duration::from_secs(120)
        );
        assert!(matches!(
            provider_discovery_deadline(Some(parent), None, parent),
            Err(WalletError::RecoveryGuarded)
        ));
    }
    #[test]
    fn retained_completion_binds_every_real_output_and_rejects_partial_or_wrong_format() {
        use crate::wallet_store::pndr_send_store::DeliveryFrames;
        let frame = |marker| {
            let mut bytes = nd1::frame_header(&[marker; 1120], Purpose::Delivery).unwrap();
            bytes.resize(nd1::NOTE_FRAME_LEN, marker);
            bytes
        };
        let mut frames = vec![
            DeliveryFrames { note: frame(1) },
            DeliveryFrames { note: frame(2) },
            DeliveryFrames { note: frame(3) },
        ];
        let outputs = [1, 2, 2].map(
            |role| crate::wallet_store::pndr_send_store::RetainedOutput {
                payload: vec![],
                role,
                leg: if role == 1 { Some(0) } else { None },
            },
        );
        let digests = retained_completion_digests(
            [5; 32],
            [6; 32],
            &frames,
            &outputs,
            &std::collections::BTreeSet::from([0]),
        )
        .unwrap();
        assert_eq!(
            digests[0],
            vec![[5; 32], Sha256::digest(&frames[0].note).into()]
        );
        assert_eq!(
            digests[1],
            vec![
                [6; 32],
                Sha256::digest(&frames[1].note).into(),
                Sha256::digest(&frames[2].note).into()
            ]
        );
        *frames[2].note.last_mut().unwrap() ^= 1;
        let changed = retained_completion_digests(
            [5; 32],
            [6; 32],
            &frames,
            &outputs,
            &std::collections::BTreeSet::from([0]),
        )
        .unwrap();
        assert_eq!(digests[0], changed[0]);
        assert_eq!(digests[1][..2], changed[1][..2]);
        assert_ne!(digests[1][2], changed[1][2]);
        assert!(
            retained_completion_digests(
                [5; 32],
                [6; 32],
                &frames[..2],
                &outputs,
                &std::collections::BTreeSet::from([0])
            )
            .is_err()
        );
        frames[0].note[0] ^= 1;
        assert!(
            retained_completion_digests(
                [5; 32],
                [6; 32],
                &frames,
                &outputs,
                &std::collections::BTreeSet::from([0])
            )
            .is_err()
        );
    }

    #[test]
    fn retained_completion_wire_and_usage_refuse_new_delivery_or_wrong_mode() {
        let capacity = Capacity::S28LocalV1;
        let fresh = capacity_request_prefix(capacity, true, CapacityStage::Fresh).unwrap();
        let completion =
            capacity_request_prefix(capacity, true, CapacityStage::Checkpointed).unwrap();
        assert_eq!(&fresh[..15], b"PNDRCURRENTCAP\x02");
        assert_eq!(&completion[..15], b"PNDRCURRENTCAP\x03");
        assert_eq!(&completion[15..47], &capacity.identity());
        assert_eq!(completion[47..], [1]);
        let pending =
            capacity_request_prefix(capacity, true, CapacityStage::SignedPendingProtected).unwrap();
        assert_eq!(&pending[..15], b"PNDRCURRENTCAP\x04");
        assert_eq!(&pending[15..47], &capacity.identity());
        assert_eq!(pending[47..], [2]);
        assert!(
            capacity_request_prefix(capacity, false, CapacityStage::SignedPendingProtected)
                .is_err()
        );
        assert!(
            retained_response_header(
                &mut pndr_recovery::Decoder::new(&[2, 0, 0]),
                CapacityStage::SignedPendingProtected
            )
            .is_ok()
        );
        for (stage, response) in [
            (CapacityStage::Checkpointed, [2, 0, 0]),
            (CapacityStage::SignedPendingProtected, [1, 0, 0]),
            (CapacityStage::SignedPendingProtected, [2, 1, 0]),
            (CapacityStage::SignedPendingProtected, [2, 0, 1]),
            (CapacityStage::Fresh, [2, 0, 0]),
        ] {
            assert!(
                retained_response_header(&mut pndr_recovery::Decoder::new(&response), stage)
                    .is_err()
            );
        }
        assert!(capacity_request_prefix(capacity, false, CapacityStage::Checkpointed).is_err());
        assert!(
            retained_response_header(
                &mut pndr_recovery::Decoder::new(&[1, 0, 0]),
                CapacityStage::Checkpointed
            )
            .is_ok()
        );
        for response in [&[0, 0, 0][..], &[1, 1, 0], &[1, 0, 1], &[1, 0]] {
            assert!(
                retained_response_header(
                    &mut pndr_recovery::Decoder::new(response),
                    CapacityStage::Checkpointed
                )
                .is_err()
            );
        }
        assert!(completion_recipient_usage(3, 2, 4200, 4200, 3));
        // Already retained notes remain charged in the independently checked
        // signed provider namespace; they do not become new delivery work.
        assert!(completion_recipient_usage(5, 3, 8400, 4200, 3));
        for (objects, sets, bytes) in [
            (2, 2, 4200),
            (Capacity::S28LocalV1.max_members() as u64 + 1, 2, 4200),
            (3, 0, 4200),
            (3, Capacity::S28LocalV1.max_sets() as u64 + 1, 4200),
            (3, 2, 4199),
            (3, 2, S28Local::PROTECTED_BYTES + 1),
        ] {
            assert!(!completion_recipient_usage(objects, sets, bytes, 4200, 3));
        }
    }

    #[test]
    fn pending_admission_refuses_inclusion_changed_candidate_or_input_lock() {
        use crate::wallet_store::{CurrentState, LockData, StateData};
        let command = [1; 32];
        let transaction = [2; 32];
        let proved = IntentState::Proved { tx: transaction };
        let pending = StateData {
            state: CurrentState::Pending,
            latest_event: 7,
        };
        let valid = |intent, state, dispatched, applied| {
            pending_signed_state_matches(
                command,
                transaction,
                command,
                intent,
                state,
                dispatched,
                applied,
            )
        };
        assert!(valid(Some(&proved), Some(&pending), true, false));
        assert!(!valid(Some(&proved), Some(&pending), true, true));
        assert!(!valid(Some(&proved), Some(&pending), false, false));
        assert!(!valid(
            Some(&IntentState::Prepared),
            Some(&pending),
            true,
            false
        ));
        assert!(!valid(
            Some(&IntentState::Proved { tx: [3; 32] }),
            Some(&pending),
            true,
            false
        ));
        assert!(!valid(None, Some(&pending), true, false));
        assert!(!valid(Some(&proved), None, true, false));
        assert!(!pending_signed_state_matches(
            command,
            transaction,
            [3; 32],
            Some(&proved),
            Some(&pending),
            true,
            false
        ));
        for state in [
            CurrentState::Checkpointed,
            CurrentState::Final,
            CurrentState::Conflicted,
            CurrentState::Guarded,
        ] {
            let rejected = StateData {
                state,
                latest_event: 8,
            };
            assert!(!pending_signed_state_matches(
                command,
                transaction,
                command,
                Some(&proved),
                Some(&rejected),
                true,
                false
            ));
        }
        let mut lock = LockData {
            original: transaction,
        };
        assert!(pending_input_matches(transaction, Some(&lock), None));
        assert!(!pending_input_matches(transaction, None, None));
        assert!(!pending_input_matches(
            transaction,
            Some(&lock),
            Some(transaction)
        ));
        lock.original = [3; 32];
        assert!(!pending_input_matches(transaction, Some(&lock), None));
    }

    #[test]
    fn s28_capacity_counts_roundtrip_above_u8_and_refuse_predecessor_widths() {
        let observed = S28Local::MAX_PUBLICATIONS - S28Local::MAX_SEND_PUBLICATIONS;
        assert!(observed > u8::MAX as usize);
        let remaining = S28Local::MAX_SEND_PUBLICATIONS;
        let mut wire = Vec::new();
        wire.extend(u16::try_from(observed).unwrap().to_be_bytes());
        wire.push(u8::try_from(remaining).unwrap());
        wire.extend((S28Local::SEALED_ARCHIVE_BYTES as u32).to_be_bytes());
        wire.extend(
            u16::try_from(S28Local::MAX_PUBLICATIONS)
                .unwrap()
                .to_be_bytes(),
        );
        wire.extend([91, 92, 93]);
        let mut decoder = pndr_recovery::Decoder::new(&wire);
        check_current_capacity_counts(&mut decoder, observed, remaining, false).unwrap();
        assert_eq!(decoder.take(3).unwrap(), [91, 92, 93]);
        decoder.end().unwrap();
        for offset in [0, 8] {
            let mut bad = wire.clone();
            bad[offset] ^= 1;
            assert!(
                check_current_capacity_counts(
                    &mut pndr_recovery::Decoder::new(&bad),
                    observed,
                    remaining,
                    false
                )
                .is_err()
            );
        }
        for length in 0..9 {
            assert!(
                check_current_capacity_counts(
                    &mut pndr_recovery::Decoder::new(&wire[..length]),
                    observed,
                    remaining,
                    false
                )
                .is_err()
            );
        }
        let mut predecessor = vec![observed as u8, remaining as u8];
        predecessor.extend((S28Local::SEALED_ARCHIVE_BYTES as u32).to_be_bytes());
        predecessor.push(S28Local::MAX_PUBLICATIONS as u8);
        predecessor.extend([0; 192]);
        assert!(
            check_current_capacity_counts(
                &mut pndr_recovery::Decoder::new(&predecessor),
                observed,
                remaining,
                false
            )
            .is_err()
        );
        let mut legacy = vec![4, 2];
        legacy.extend(851_968u32.to_be_bytes());
        legacy.push(10);
        let mut decoder = pndr_recovery::Decoder::new(&legacy);
        assert!(check_current_capacity_counts(&mut decoder, 4, 2, false).is_err());
    }

    #[test]
    fn s28_actual_codec_budget_and_advancing_admission_time_are_bounded() {
        let boundary =
            S28Local::MAX_PRIVATE_GENERATIONS - S28Local::MAX_SEND_GENERATIONS as usize - 1;
        assert_eq!(boundary, S28Local::MAX_PUBLICATIONS);
        let budget = workflow_capacity_budget(ArchiveCodec::S28LocalV1, boundary).unwrap();
        assert_eq!(
            (budget.sender_members_upper, budget.sender_sets_upper),
            (S28Local::MAX_MEMBERS, S28Local::MAX_SETS)
        );
        assert!(budget.sender_bytes_upper <= S28Local::PROTECTED_BYTES);
        assert!(workflow_capacity_budget(ArchiveCodec::S28LocalV1, boundary + 1).is_err());
        // Actual public I5 origins: service 1793293660, funding 19 seconds later.
        let original_origin = 1_793_293_679;
        let original_required_until = 1_793_898_459;
        assert!(checked_s28_funding_coverage(
            original_origin,
            original_required_until
        ));
        assert!(checked_s28_funding_coverage(original_origin, 1_793_898_478));
        assert!(!checked_s28_funding_coverage(
            original_origin,
            1_793_898_479
        ));
        assert!(!checked_s28_funding_coverage(
            u64::MAX,
            original_required_until
        ));
        assert!(checked_s28_admission_time(100, 101, 103, 104));
        assert!(!checked_s28_admission_time(100, 103, 102, 104));
        assert!(!checked_s28_admission_time(100, 101, 105, 104));
        assert!(!checked_s28_admission_time(100, 101, 103, 604900));
        assert!(!checked_s28_admission_time(
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX
        ));
    }
}

#[cfg(test)]
mod dpos_i5_capacity_tests {
    use super::*;

    #[test]
    fn p9_original_operator_requires_its_actual_self_receive_route() {
        let root = Path::new(cec_core::pndr_p9_binding::RUN_ROOT);
        let owner = root.join("w/operator");
        let endpoint = root.join("p");
        let route = [8; 32];
        let selected = || {
            BTreeMap::from([(
                route,
                RecipientServiceConfig {
                    enrollment: endpoint.join("own-receive-enrollment"),
                    key_cipher: owner.join("receive-key.cipher"),
                },
            )])
        };
        assert!(original_operator_self_route(
            &selected(),
            &owner,
            &endpoint,
            route
        ));
        assert!(!original_operator_self_route(
            &BTreeMap::new(),
            &owner,
            &endpoint,
            route
        ));
        assert!(!original_operator_self_route(
            &selected(),
            &owner,
            &endpoint,
            [9; 32]
        ));
        let mut changed = selected();
        changed.get_mut(&route).unwrap().key_cipher = owner.join("change-key.cipher");
        assert!(!original_operator_self_route(
            &changed, &owner, &endpoint, route
        ));
        changed = selected();
        changed.get_mut(&route).unwrap().enrollment = endpoint.join("enrollment");
        assert!(!original_operator_self_route(
            &changed, &owner, &endpoint, route
        ));
        changed = selected();
        changed.insert(
            [9; 32],
            RecipientServiceConfig {
                enrollment: endpoint.join("own-receive-enrollment"),
                key_cipher: owner.join("receive-key.cipher"),
            },
        );
        assert!(!original_operator_self_route(
            &changed, &owner, &endpoint, route
        ));
    }
}

pub(crate) fn nam_restore_layout(
    original: &Path,
    endpoint: &Path,
    writer: &Path,
    owner_root: &Path,
) -> Option<PathBuf> {
    let restored = Path::new(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT);
    (original.as_os_str() == restored.join("original-inputs/original").as_os_str()
        && endpoint.as_os_str()
            == Path::new(cec_core::pndr_nam_binding::RUN_ROOT)
                .join("recovery/q")
                .as_os_str()
        && writer.as_os_str() == restored.join("writer-context").as_os_str()
        && (owner_root.as_os_str() == restored.as_os_str()
            || owner_root.as_os_str() == restored.join("owner").as_os_str()))
    .then(|| restored.to_path_buf())
}

pub(crate) fn p10_same_pair_restore_layout(
    original: &Path,
    endpoint: &Path,
    writer: &Path,
    owner_root: &Path,
) -> Option<PathBuf> {
    selected_recovery_layout(
        crate::pndr_owner_restore::RecoveryProfile::ReserveP10,
        original,
        endpoint,
        writer,
        owner_root,
    )
}
pub(crate) fn p11_same_pair_restore_layout(
    original: &Path,
    endpoint: &Path,
    writer: &Path,
    owner_root: &Path,
) -> Option<PathBuf> {
    selected_recovery_layout(
        crate::pndr_owner_restore::RecoveryProfile::ShareP11,
        original,
        endpoint,
        writer,
        owner_root,
    )
}
pub(crate) fn recovery_same_pair_restore_layout(
    original: &Path,
    endpoint: &Path,
    writer: &Path,
    owner_root: &Path,
) -> Option<PathBuf> {
    // Restoration runs services from the nested retained-input owner; normal
    // runtime runs them from the operation destination. Both select exactly
    // the same bound destination, original and writer context.
    let nested_owner = (owner_root.file_name() == Some(std::ffi::OsStr::new("owner")))
        .then(|| owner_root.parent())
        .flatten();
    for restored in std::iter::once(owner_root).chain(nested_owner) {
        if cec_core::pndr_dpos_s02_binding::run_for_restored(restored).is_some()
            && let Some(restored) = selected_recovery_layout(
                crate::pndr_owner_restore::RecoveryProfile::DposS02(restored),
                original,
                endpoint,
                writer,
                owner_root,
            )
        {
            return Some(restored);
        }
        if cec_core::pndr_wallet_w06_s09_binding::shared_run_root(restored)
            .is_some_and(|root| endpoint == root.join("p"))
            && original == restored.join("owner/original")
            && writer == restored.join("writer-context")
        {
            return Some(restored.to_path_buf());
        }
    }
    if cec_core::pndr_wallet_s08_binding::is_destination(owner_root)
        && original == owner_root.join("owner/original")
        && writer == owner_root.join("writer-context")
        && endpoint == Path::new(cec_core::pndr_wallet_s08_binding::RUN_ROOT).join("p")
    {
        return Some(owner_root.to_path_buf());
    }
    for profile in [
        crate::pndr_owner_restore::RecoveryProfile::SwapsS18,
        crate::pndr_owner_restore::RecoveryProfile::SwapsS18R3,
        crate::pndr_owner_restore::RecoveryProfile::WalletGuiS11,
        crate::pndr_owner_restore::RecoveryProfile::WalletGuiS25,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09Primary,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09Replacement,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09Final,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09R2Primary,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S09R2Replacement,
        crate::pndr_owner_restore::RecoveryProfile::DposB04,
        crate::pndr_owner_restore::RecoveryProfile::DposB06,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R2Primary,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R2Replacement,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R3,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R5Primary,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R4Primary,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R5Replacement,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R4Replacement,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R5Final,
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S06R4Final,
    ] {
        if let Some(restored) =
            selected_recovery_layout(profile, original, endpoint, writer, owner_root)
        {
            return Some(restored);
        }
    }
    selected_recovery_layout(
        crate::pndr_owner_restore::RecoveryProfile::WalletW06W10S05b,
        original,
        endpoint,
        writer,
        owner_root,
    )
    .or_else(|| {
        selected_recovery_layout(
            crate::pndr_owner_restore::RecoveryProfile::WalletW04W05S10,
            original,
            endpoint,
            writer,
            owner_root,
        )
    })
    .or_else(|| {
        selected_recovery_layout(
            crate::pndr_owner_restore::RecoveryProfile::WalletW04W05S09,
            original,
            endpoint,
            writer,
            owner_root,
        )
    })
    .or_else(|| {
        selected_recovery_layout(
            crate::pndr_owner_restore::RecoveryProfile::WalletW04W05S01b,
            original,
            endpoint,
            writer,
            owner_root,
        )
    })
    .or_else(|| p10_same_pair_restore_layout(original, endpoint, writer, owner_root))
    .or_else(|| p11_same_pair_restore_layout(original, endpoint, writer, owner_root))
    .or_else(|| {
        selected_recovery_layout(
            crate::pndr_owner_restore::RecoveryProfile::NamS12,
            original,
            endpoint,
            writer,
            owner_root,
        )
    })
    .or_else(|| {
        selected_recovery_layout(
            crate::pndr_owner_restore::RecoveryProfile::NamS12Preflight,
            original,
            endpoint,
            writer,
            owner_root,
        )
    })
    .or_else(|| {
        selected_recovery_layout(
            crate::pndr_owner_restore::RecoveryProfile::DposS06,
            original,
            endpoint,
            writer,
            owner_root,
        )
    })
    .or_else(|| {
        selected_recovery_layout(
            crate::pndr_owner_restore::RecoveryProfile::DposS06Preflight,
            original,
            endpoint,
            writer,
            owner_root,
        )
    })
    .or_else(|| {
        crate::pndr_owner_restore::RecoveryProfile::WALLET_W03_S07_PROFILES
            .into_iter()
            .find_map(|profile| {
                selected_recovery_layout(profile, original, endpoint, writer, owner_root)
            })
    })
    .or_else(|| {
        crate::pndr_owner_restore::RecoveryProfile::SWAPS_S04_PROFILES
            .into_iter()
            .chain([
                crate::pndr_owner_restore::RecoveryProfile::SwapsS05,
                crate::pndr_owner_restore::RecoveryProfile::SwapsS08,
                crate::pndr_owner_restore::RecoveryProfile::SwapsS07,
                crate::pndr_owner_restore::RecoveryProfile::SwapsS06,
            ])
            .find_map(|profile| {
                selected_recovery_layout(profile, original, endpoint, writer, owner_root)
            })
    })
}
fn selected_recovery_layout(
    profile: crate::pndr_owner_restore::RecoveryProfile<'_>,
    original: &Path,
    endpoint: &Path,
    writer: &Path,
    owner_root: &Path,
) -> Option<PathBuf> {
    let restored = profile.restored_root();
    (original.as_os_str()
        == restored_service_inputs(restored)
            .join("original")
            .as_os_str()
        && endpoint.as_os_str()
            == profile
                .run_root()
                .join(profile.coordinator_role())
                .as_os_str()
        && writer.as_os_str() == restored.join("writer-context").as_os_str()
        && (owner_root.as_os_str() == restored.as_os_str()
            || owner_root.as_os_str() == restored.join("owner").as_os_str()))
    .then(|| restored.to_path_buf())
}

pub(crate) fn i5_same_pair_restore_layout(
    original: &Path,
    endpoint: &Path,
    writer: &Path,
    owner_root: &Path,
) -> Option<PathBuf> {
    let run = Path::new(DPOS_I5_RUN);
    ["q", "r"].into_iter().find_map(|role| {
        let restored = run.join("recovery").join(role);
        (original == restored.join("original-inputs/original")
            && endpoint == run.join(role)
            && writer == restored.join("writer-context")
            && (owner_root == run || owner_root == restored.join("owner")))
        .then_some(restored)
    })
}
fn i5_fenced_writer_epoch(previous: u64, next_session: Id, writer: &[u8]) -> Result<(u64, Id)> {
    if writer.len() != 40 || next_session == [0; 32] {
        return Err(WalletError::RecoveryGuarded);
    }
    let generation = previous.checked_add(1).ok_or(WalletError::Arithmetic)?;
    if u64::from_be_bytes(writer[..8].try_into().map_err(|_| WalletError::Artifact)?) != generation
        || writer[8..] != next_session
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok((generation, next_session))
}
#[cfg(test)]
mod nam_original_sender_binding_tests {
    use super::*;
    use crate::pndr_owner_replacement::SelectedArrangement;
    use cec_core::{
        pndr_arrangement as a, pndr_directory as d,
        pndr_publication::{Domain, NativeBinding, Pair},
    };
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn enrollment(sender: &Pair, recipient: &Pair) -> Vec<u8> {
        let mut raw = b"PNDRS17EN\x01".to_vec();
        for pair in [sender, recipient] {
            let bytes = pair.encode().unwrap();
            raw.extend((bytes.len() as u32).to_be_bytes());
            raw.extend(bytes);
        }
        for domain in 0..2 {
            for (scope, pair) in [(0, recipient), (1, sender)] {
                for field in [
                    pair.original[..32].try_into().unwrap(),
                    pair.domains[domain].service,
                    pair.domains[domain].key,
                    [domain as u8 + 21; 32],
                    [scope + 41; 32],
                    [scope + 51; 32],
                    [scope + 61; 32],
                    [scope + 71; 32],
                    [scope + 81; 32],
                ] {
                    raw.extend(field);
                }
                raw.extend(1024u64.to_be_bytes());
            }
        }
        raw
    }

    #[test]
    fn proposed_recipient_reads_selected_enrollment_and_ciphertext_before_any_wallet() {
        use crate::wallet_store::pndr_send_store::RecipientData;
        let workspace = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let root = workspace.path();
        let enrollment_path = root.join("enrollment");
        let key_path = root.join("receive-key-cipher");
        let state = ProtectedServiceState {
            financial_identity: age::x25519::Identity::generate(),
            records: crate::protected_records::SelectedRecordKey::from_persisted(
                [41; 32], [42; 32], [43; 32], [44; 32], root,
            )
            .unwrap(),
            encrypted_paths: [enrollment_path.clone(), key_path.clone()]
                .into_iter()
                .collect(),
            public_paths: BTreeSet::new(),
        };
        let selected = selected();
        let enrolled = &selected.enrollment;
        let key_cipher = b"retained original receive-key ciphertext";
        for (path, bytes, max) in [
            (&enrollment_path, enrolled.as_slice(), 16384),
            (&key_path, key_cipher.as_slice(), 65536),
        ] {
            crate::private_authority_store::accept_protected(
                path,
                bytes,
                max,
                &state.records,
                |prior| {
                    assert!(prior.is_none());
                    Ok(())
                },
            )
            .unwrap();
        }
        let enrollment = read_service_record(Some(&state), &enrollment_path, 16384).unwrap();
        let cipher = read_service_record(Some(&state), &key_path, 65536).unwrap();
        let (_, refs, _) = protection::enrollment_context(&enrollment).unwrap();
        let recipient = RecipientData {
            policy: Vec::new(),
            context: Vec::new(),
            key: Vec::new(),
            recovery_key: Vec::new(),
            until: 1000,
            directory: refs.directory,
            arrangement: refs.arrangement,
            receiving_policy: refs.policy,
            recovery_locator: Sha256::digest(cipher.as_slice()).into(),
        };
        check_recipient_service_binding(&enrollment, &recipient, &cipher).unwrap();
        let mut wrong = recipient.clone();
        wrong.recovery_locator[0] ^= 1;
        assert!(check_recipient_service_binding(&enrollment, &wrong, &cipher).is_err());
        assert!(
            check_recipient_service_binding(&enrollment, &recipient, b"foreign ciphertext")
                .is_err()
        );
        for field in 0..3 {
            let mut wrong = recipient.clone();
            match field {
                0 => wrong.directory[0] ^= 1,
                1 => wrong.arrangement[0] ^= 1,
                _ => wrong.receiving_policy[0] ^= 1,
            }
            assert!(check_recipient_service_binding(&enrollment, &wrong, &cipher).is_err());
        }
        assert!(
            check_recipient_service_binding(b"foreign enrollment", &recipient, &cipher).is_err()
        );
        // A different protected route is not an admissible fallback reader.
        assert!(read_service_record(Some(&state), &root.join("foreign-route"), 65536).is_err());
        let sealed = read(&key_path, 65536 + crate::protected_records::OVERHEAD).unwrap();
        assert!(
            !sealed
                .windows(key_cipher.len())
                .any(|window| window == key_cipher)
        );
    }

    // A genuine signed S28 directory and complete five-record A/B -> B/C
    // transition. No test constructor can fabricate the opaque NativeAnchor.
    fn selected() -> SelectedArrangement {
        let domains: [Domain; 4] = std::array::from_fn(|i| {
            let public = key(i as u8 + 2).verifying_key().to_bytes();
            Domain {
                service: d::service_id(&public),
                key: public,
                enrollment: [i as u8 + 20; 32],
            }
        });
        let roster = d::Roster {
            network: [7; 32],
            directory_key: key(1).verifying_key().to_bytes(),
            generation: 1,
            not_before: 100,
            expires_at: 1000,
            services: std::array::from_fn(|i| d::Descriptor {
                slot: i as u8,
                service: domains[i].service,
                public_key: domains[i].key,
                protocol: d::MAILBOX_PROTOCOL,
                suite: d::ED25519_SHA256_SUITE,
                operator: "component".into(),
                failure_domain: format!("domain-{i}"),
                endpoint: format!("bootstrap-{i}"),
                limits: d::Limits {
                    objects: 256,
                    bytes: 16_777_216,
                    object_bytes: 65_536,
                    catalog_records: 4096,
                    control_records: 4096,
                    migration_records: 4096,
                    completion_objects: 256,
                    completion_bytes: 16_777_216,
                    retention_seconds: 3600,
                },
            }),
        };
        let mut directory = roster.encode_for_capacity(Capacity::S28LocalV1).unwrap();
        directory.extend(
            key(1)
                .sign(&d::signature_message(&directory).unwrap())
                .to_bytes(),
        );
        let mut original = [8; 160];
        original[..32].copy_from_slice(&roster.network);
        let e = a::Enrollment {
            capacity: Capacity::S28LocalV1,
            original,
            network: roster.network,
            directory_key: roster.directory_key,
            domains,
            namespaces: std::array::from_fn(|i| [i as u8 + 30; 32]),
            initial_slots: [0, 1],
            retention_until: 900,
            initial_native: NativeBinding {
                parent: [40; 32],
                head: [41; 32],
                private_manifest: [42; 32],
                public_record: [43; 32],
                command: [44; 32],
                command_kind: 1,
                archive_digest: [45; 32],
                archive_length: 100,
            },
            initial_writer_generation: 1,
            initial_session: [46; 32],
        };
        let mut trust = d::DirectoryTrust::new(e.network, e.directory_key).unwrap();
        let original_anchor =
            a::NativeAnchor::genesis(e.clone(), trust.verify(&directory, 150).unwrap(), 150)
                .unwrap();
        let old = a::Arrangement::genesis(&e).unwrap();
        let intent = a::MigrationIntent {
            enrollment: e.identity().unwrap(),
            request: [60; 32],
            new: old.successor(&e, [1, 2]).unwrap(),
            old,
            survivor: 1,
            target: 2,
            retention_until: 800,
        };
        let inventory = a::Inventory {
            source: 1,
            items: vec![original_anchor.freeze_anchor().inventory_entry().unwrap()],
        };
        let translation = a::Translation { entries: vec![] };
        let mut records: [Vec<u8>; 5] = std::array::from_fn(|_| Vec::new());
        for i in 0..5 {
            let fields = a::RecordFields {
                kind: i as u8 + 1,
                actor: if i == 1 || i == 3 { 1 } else { 2 },
                enrollment: e.identity().unwrap(),
                intent: intent.identity().unwrap(),
                old: intent.old.identity().unwrap(),
                new: intent.new.identity().unwrap(),
                inventory: if i == 0 {
                    [0; 32]
                } else {
                    inventory.commitment_for_capacity(e.capacity).unwrap()
                },
                mappings: if i < 2 {
                    [0; 32]
                } else {
                    translation.identity().unwrap()
                },
                reservation: if i == 0 {
                    [0; 32]
                } else {
                    a::digest(&records[0])
                },
                freeze: if i < 2 {
                    [0; 32]
                } else {
                    a::digest(&records[1])
                },
                ready: if i < 3 {
                    [0; 32]
                } else {
                    a::digest(&records[2])
                },
                selection: if i < 4 {
                    [0; 32]
                } else {
                    a::digest(&records[3])
                },
                retention_until: 800,
                counts: inventory.counts_for_capacity(e.capacity).unwrap(),
            };
            records[i] = fields.body_for_capacity(e.capacity).unwrap();
            let signature = key(fields.actor + 2).sign(&a::signature_message(&records[i]));
            records[i].extend(signature.to_bytes());
        }
        let proof = a::AnchorProof {
            enrollment: e.clone(),
            directory,
            epochs: vec![
                a::EpochProof {
                    history: vec![],
                    transition: Some(a::TransitionProof {
                        intent,
                        inventory,
                        translation,
                        records,
                    }),
                },
                a::EpochProof {
                    history: vec![],
                    transition: None,
                },
            ],
        };
        let anchor = proof
            .verify(
                &e,
                &mut d::DirectoryTrust::new(e.network, e.directory_key).unwrap(),
                150,
            )
            .unwrap();
        assert_eq!(anchor.arrangement_generation(), 1);
        let original_pair = a::Arrangement::genesis(&e).unwrap().pair(&e).unwrap();
        let mut recipient = original_pair.clone();
        recipient.original[128..].fill(9);
        SelectedArrangement {
            enrollment: enrollment(anchor.pair(), &recipient),
            original_enrollment: enrollment(&original_pair, &recipient),
            original_recipient_locator: Some([70; 32]),
            original_sender_locator: Some(Sha256::digest(b"sender-key").into()),
            proof: proof.encode().unwrap(),
            anchor,
        }
    }

    fn source(original: &[u8; 160]) -> crate::pndr_owner_restore::NamHistorySourceV1 {
        use cec_core::pndr_nam_binding::{RESTORED_OWNER_ROOT, ROLES, RUN_ROOT, abi};
        let workers = ROLES.into_iter().enumerate().map(|(i, role)| (role.to_owned(), serde_json::json!({
            "path":format!("/immutable/{role}"), "sha256_hex":hex::encode([i as u8 + 10; 32]), "abi":abi(role)
        }))).collect::<serde_json::Map<_, _>>();
        let owners = [("alice", "p"), ("bob", "q"), ("carol", "r")].into_iter().enumerate().map(|(i, (owner, role))| serde_json::json!({
            "owner":owner,"owner_key_hex":hex::encode([i as u8 + 20; 32]),"owner_root":format!("{RUN_ROOT}/w/{role}"),"endpoint_root":format!("{RUN_ROOT}/{role}")
        })).collect::<Vec<_>>();
        let permit = serde_json::json!({
            "schema_version":"cec-nam-local-network-authorization-v1", "nodes":[{}, {}, {}, {}],
            "network_id_hex":hex::encode(&original[..32]), "config_hash_hex":hex::encode(&original[32..64]),
            "proof_profile_id_hex":hex::encode(&original[64..96]), "genesis_hash_hex":hex::encode(&original[96..128]),
            "engine_genesis_sha256_hex":hex::encode([6;32]), "genesis_artifact_hex":hex::encode([7;32]),
            "resource_policy_id_hex":hex::encode([8;32]), "descriptor_id_hex":hex::encode([9;32]),
        });
        serde_json::from_value(serde_json::json!({
            "schema":"cec-pndr-original-nam-history-source-v1",
            "history":{
                "schema":"cec-pndr-original-current-history-source-v2", "profile":"nam-local-v1",
                "source":{"schema":"cec-pndr-original-history-source-v1","address":"127.0.0.1:1234","engine_genesis_sha256_hex":hex::encode([6;32])},
                "genesis_artifact_hex":hex::encode([7;32]), "proof_hex":hex::encode(&original[64..96]),
                "policy_hex":hex::encode([8;32]), "descriptor_hex":hex::encode([9;32]),
                "local_authorization_b64":cec_api::encode(&cec_core::cj::encode(&permit).unwrap()),
            },
            "history_helper_path":"/immutable/native-observer", "history_helper_sha256_hex":hex::encode([35;32]),
            "binding":{"capacity_id_hex":hex::encode(Capacity::S28LocalV1.identity()),"owners":owners,"workers":workers,"restored_owner_root":RESTORED_OWNER_ROOT},
        })).unwrap()
    }

    #[test]
    fn restored_nam_history_uses_original_source_exact_cache_and_requested_height() {
        let mut original = Original([8; 160]);
        original.0[..32].fill(7);
        let mut saved = source(&original.0);
        let cache =
            Path::new(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT).join("history-cache");
        let config = nam_original_history_config(&saved, &original, &cache).unwrap();
        assert_eq!(config.address, saved.history.source.address);
        assert_eq!(config.cache, cache);
        assert!(config.private_network.is_none());
        for path in [
            Path::new(cec_core::pndr_nam_binding::RUN_ROOT).join("history"),
            cache.join("../history-cache"),
            PathBuf::from("/tmp/foreign-history-cache"),
        ] {
            assert!(nam_original_history_config(&saved, &original, &path).is_err());
        }
        let mut foreign = Original(original.0);
        foreign.0[32] ^= 1;
        assert!(nam_original_history_config(&saved, &foreign, &cache).is_err());
        saved.history.source.address = "192.0.2.1:1234".parse().unwrap();
        assert!(nam_original_history_config(&saved, &original, &cache).is_err());
        saved.history.source.address = "127.0.0.1:0".parse().unwrap();
        assert!(nam_original_history_config(&saved, &original, &cache).is_err());
        saved.history.source.address = config.address;
        saved.history.profile = "dpos-i5-local-v1".into();
        assert!(nam_original_history_config(&saved, &original, &cache).is_err());
        // The fetched tip is coverage DATA. It cannot lower the receipt's
        // requested bound or select a later public state on the caller's behalf.
        assert!(nam_history_tip_covers(8, 8).is_ok());
        assert!(nam_history_tip_covers(9, 8).is_ok());
        assert!(nam_history_tip_covers(6, 8).is_err());
    }

    #[test]
    fn signed_nam_original_sender_policy_binding_keeps_selected_authority_and_refuses_substitution()
    {
        let mut selected = selected();
        let original = Original(*selected.anchor.original());
        let mut source = source(&original.0);
        let (_, _, original_refs) =
            protection::enrollment_context(&selected.original_enrollment).unwrap();
        let (pair, _, raw_selected) = protection::enrollment_context(&selected.enrollment).unwrap();
        assert!(original_refs != raw_selected);
        let mut request = SendRequestData {
            admission: None,
            swap: None,
            command: [1; 32],
            local_command: [2; 16],
            legs: vec![],
            supply: None,
            contribution: None,
            reserve_only: false,
            sender_policy: vec![],
            change_context: vec![],
            sender_key: vec![],
            sender_recovery_key: vec![],
            changes: vec![],
            memo: vec![],
            fee: 1,
            checked_at: 150,
            sender_until: 800,
            sender_directory: original_refs.directory,
            sender_arrangement: original_refs.arrangement,
            sender_receiving_policy: original_refs.policy,
            sender_recovery_locator: Sha256::digest(b"sender-key").into(),
            completion_reserve: 32768,
        };
        let obligation = Obligation {
            command: request.command,
            candidate: [2; 32],
            local_state: [3; 32],
            outputs: vec![],
            nodes: vec![],
        };
        let make = |source: &_, selected: &_, request: &_, key: &[u8]| {
            NamOriginalSenderBinding::new(source, &original, selected, request, key, &obligation)
        };
        let binding = make(&source, &selected, &request, b"sender-key").unwrap();
        assert!(
            binding
                .authorize(&pair, &obligation, &raw_selected)
                .unwrap()
                == &original_refs
        );
        assert!(
            binding
                .authorize(&pair, &obligation, &original_refs)
                .is_err()
        );
        // Every refresh/attachment checks the exact selected pair and operation.
        let mut changed_pair = pair.clone();
        changed_pair.domains.swap(0, 1);
        assert!(
            binding
                .authorize(&changed_pair, &obligation, &raw_selected)
                .is_err()
        );
        for field in [0, 1, 2] {
            let mut changed = obligation.clone();
            match field {
                0 => changed.command[0] ^= 1,
                1 => changed.candidate[0] ^= 1,
                _ => changed.local_state[0] ^= 1,
            }
            assert!(binding.authorize(&pair, &changed, &raw_selected).is_err());
        }
        for field in [0, 1, 2] {
            let saved = request.clone();
            match field {
                0 => request.sender_directory[0] ^= 1,
                1 => request.sender_arrangement[0] ^= 1,
                _ => request.sender_receiving_policy[0] ^= 1,
            }
            assert!(make(&source, &selected, &request, b"sender-key").is_err());
            request = saved;
        }
        assert!(make(&source, &selected, &request, b"wrong-key").is_err());
        selected.original_sender_locator = None;
        assert!(make(&source, &selected, &request, b"sender-key").is_err());
        selected.original_sender_locator = Some([99; 32]);
        assert!(make(&source, &selected, &request, b"sender-key").is_err());
        selected.original_sender_locator = Some(request.sender_recovery_locator);
        request.sender_recovery_locator[0] ^= 1;
        assert!(make(&source, &selected, &request, b"sender-key").is_err());
        request.sender_recovery_locator[0] ^= 1;
        let original_enrollment = selected.original_enrollment.clone();
        selected.original_enrollment = selected.enrollment.clone();
        assert!(make(&source, &selected, &request, b"sender-key").is_err());
        selected.original_enrollment = original_enrollment;
        let raw_enrollment = selected.enrollment.clone();
        let mut reader = pndr_recovery::Decoder::new(&raw_enrollment);
        reader.take(10).unwrap();
        reader.blob(4096).unwrap();
        let recipient = Pair::parse_any(reader.blob(4096).unwrap()).unwrap();
        let mut wrong_pair = pair.clone();
        wrong_pair.domains.swap(0, 1);
        selected.enrollment = enrollment(&wrong_pair, &recipient);
        assert!(make(&source, &selected, &request, b"sender-key").is_err());
        for offset in [0, 32, 64, 96, 128] {
            let mut foreign = pair.clone();
            foreign.original[offset] ^= 1;
            selected.enrollment = enrollment(&foreign, &recipient);
            assert!(make(&source, &selected, &request, b"sender-key").is_err());
        }
        selected.enrollment = raw_enrollment;
        source.history.profile = "dpos-i5-local-v1".into();
        assert!(make(&source, &selected, &request, b"sender-key").is_err());
    }
}

#[cfg(test)]
mod i5_same_pair_restore_tests {
    use super::*;
    #[test]
    fn nam_default_route_joins_original_recipient_to_selected_sender_only() {
        use cec_core::pndr_publication::{Domain, Pair};
        use ed25519_dalek::SigningKey;
        fn enrollment(sender: &Pair, recipient: &Pair) -> Vec<u8> {
            let mut raw = b"PNDRS17EN\x01".to_vec();
            for pair in [sender, recipient] {
                let bytes = pair.encode().unwrap();
                raw.extend((bytes.len() as u32).to_be_bytes());
                raw.extend(bytes);
            }
            for domain in 0..2 {
                for (scope, pair) in [(0, recipient), (1, sender)] {
                    for field in [
                        pair.original[..32].try_into().unwrap(),
                        pair.domains[domain].service,
                        pair.domains[domain].key,
                        [domain as u8 + 21; 32],
                        [scope + 41; 32],
                        [scope + 51; 32],
                        [scope + 61; 32],
                        [scope + 71; 32],
                        [scope + 81; 32],
                    ] {
                        raw.extend(field);
                    }
                    raw.extend(1024u64.to_be_bytes());
                }
            }
            raw
        }
        let domains = [1, 2, 3].map(|seed| Domain {
            service: [seed; 32],
            key: SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
            enrollment: [seed + 10; 32],
        });
        let original_sender = Pair {
            capacity: Capacity::S28LocalV1,
            original: [31; 160],
            domains: [domains[0].clone(), domains[1].clone()],
        };
        let mut recipient = original_sender.clone();
        recipient.original[128..].fill(32);
        let mut selected_sender = original_sender.clone();
        selected_sender.domains = [domains[1].clone(), domains[2].clone()];
        let original = enrollment(&original_sender, &recipient);
        let selected = enrollment(&selected_sender, &recipient);
        let key = b"original Alice recovery-key ciphertext";
        let route: Id = Sha256::digest(key).into();
        let join = |configured: &[u8], current: &[u8], locator: Option<Id>, route| {
            nam_selected_route_enrollment(configured, current, &original, route, locator)
                .map(|raw| raw.to_vec())
        };
        assert_eq!(
            join(&original, &selected, Some(route), route).unwrap(),
            selected
        );
        // Neither an arbitrary configured peer nor a selected enrollment may
        // replace the exact original default association in runtime config.
        assert!(join(&selected, &selected, Some(route), route).is_err());
        assert!(join(&original, &selected, None, route).is_err());
        assert!(join(&original, &selected, Some([9; 32]), route).is_err());
        assert!(join(&original, &selected, Some(route), [9; 32]).is_err());
        assert!(join(&original, &selected, Some([0; 32]), [0; 32]).is_err());
        let mut changed = selected.clone();
        let first_recipient = 10
            + 4
            + selected_sender.encode().unwrap().len()
            + 4
            + recipient.encode().unwrap().len();
        changed[first_recipient + 9 * 32 + 7] ^= 1;
        assert!(join(&original, &changed, Some(route), route).is_err());
        for offset in [0, 32, 64, 96, 128] {
            let mut foreign = selected_sender.clone();
            foreign.original[offset] ^= 1;
            assert!(
                join(
                    &original,
                    &enrollment(&foreign, &recipient),
                    Some(route),
                    route
                )
                .is_err()
            );
        }
        let mut wrong_recipient = recipient.clone();
        wrong_recipient.original[128] ^= 1;
        assert!(
            join(
                &original,
                &enrollment(&selected_sender, &wrong_recipient),
                Some(route),
                route,
            )
            .is_err()
        );
        for capacity in [Capacity::DposI5LocalV1] {
            let mut sender = selected_sender.clone();
            let mut peer = recipient.clone();
            sender.capacity = capacity;
            peer.capacity = capacity;
            assert!(join(&original, &enrollment(&sender, &peer), Some(route), route).is_err());
        }
    }

    #[test]
    fn nam_restored_layout_requires_original_factors_and_exact_replacement_endpoint() {
        let root = Path::new(cec_core::pndr_nam_binding::RUN_ROOT);
        let restored = Path::new(cec_core::pndr_nam_binding::RESTORED_OWNER_ROOT);
        let original = restored.join("original-inputs/original");
        let endpoint = root.join("recovery/q");
        let writer = restored.join("writer-context");
        assert_eq!(
            nam_restore_layout(&original, &endpoint, &writer, restored),
            Some(restored.to_path_buf())
        );
        assert!(
            nam_restore_layout(&original, &endpoint, &writer, &restored.join("owner")).is_some()
        );
        for (o, e, w, r) in [
            (
                root.join("w/q/original"),
                endpoint.clone(),
                writer.clone(),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                root.join("q"),
                writer.clone(),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                root.join("recovery/p"),
                writer.clone(),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                endpoint.clone(),
                root.join("q/writer-context"),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                endpoint.clone(),
                writer.clone(),
                root.join("w/q"),
            ),
        ] {
            assert!(nam_restore_layout(&o, &e, &w, &r).is_none());
        }
    }

    #[test]
    fn p11_restored_layout_requires_exact_share_original_successor_and_endpoint() {
        let run = Path::new(cec_core::pndr_p11_binding::RUN_ROOT);
        let restored = Path::new(cec_core::pndr_p11_binding::RESTORED_OWNER_ROOT);
        let original = restored.join("original-inputs/original");
        let endpoint = run.join("p");
        let writer = restored.join("writer-context");
        assert_eq!(
            p11_same_pair_restore_layout(&original, &endpoint, &writer, restored),
            Some(restored.to_path_buf())
        );
        assert!(p10_same_pair_restore_layout(&original, &endpoint, &writer, restored).is_none());
        assert_eq!(
            p11_same_pair_restore_layout(&original, &endpoint, &writer, &restored.join("owner")),
            Some(restored.to_path_buf())
        );
        for (o, e, w, r) in [
            (
                run.join("w/operator/original"),
                endpoint.clone(),
                writer.clone(),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                run.join("q"),
                writer.clone(),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                endpoint.clone(),
                restored.join("./writer-context"),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                endpoint.clone(),
                restored.join("../writer-context"),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                endpoint.clone(),
                writer.clone(),
                run.join("w/operator"),
            ),
            (
                original.clone(),
                endpoint.clone(),
                writer.clone(),
                PathBuf::from(cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT),
            ),
        ] {
            assert!(p11_same_pair_restore_layout(&o, &e, &w, &r).is_none());
        }
    }

    #[test]
    fn p10_restored_layout_does_not_reopen_original_or_accept_other_destination() {
        let run = Path::new(cec_core::pndr_p10_binding::RUN_ROOT);
        let restored = Path::new(cec_core::pndr_p10_binding::RESTORED_OWNER_ROOT);
        let original = restored.join("original-inputs/original");
        let endpoint = run.join("p");
        let writer = restored.join("writer-context");
        assert_eq!(
            p10_same_pair_restore_layout(&original, &endpoint, &writer, restored),
            Some(restored.to_path_buf())
        );
        assert!(i5_same_pair_restore_layout(&original, &endpoint, &writer, restored).is_none());
        assert!(
            p10_same_pair_restore_layout(
                &run.join("w/operator/original"),
                &endpoint,
                &writer,
                restored
            )
            .is_none()
        );
        assert!(
            p10_same_pair_restore_layout(&original, &run.join("q"), &writer, restored).is_none()
        );
        assert!(p10_same_pair_restore_layout(&original, &endpoint, &writer, run).is_none());
        assert!(
            p10_same_pair_restore_layout(
                &original,
                &endpoint,
                &run.join("p/writer-context"),
                restored
            )
            .is_none()
        );
    }
    #[test]
    fn swaps_s04_delivery_envelope_cannot_cross_ordinary_note_role() {
        let mut escrow = cec_crypto::pndr_escrow::ENVELOPE_PREFIX.to_vec();
        escrow.resize(cec_crypto::pndr_escrow::ENVELOPE_LEN, 1);
        escrow[16..18].copy_from_slice(&1120u16.to_be_bytes());
        escrow[18..22].copy_from_slice(&906u32.to_be_bytes());
        let mut ordinary = nd1::frame_header(&[7; 1120], Purpose::Delivery).unwrap();
        ordinary.resize(nd1::NOTE_FRAME_LEN, 7);
        assert!(current_output_frame(&escrow, 3).is_ok());
        assert!(current_output_frame(&escrow, 1).is_err());
        assert!(current_output_frame(&escrow, 2).is_err());
        assert!(current_output_frame(&ordinary, 3).is_err());
        assert!(current_output_frame(&ordinary, 1).is_ok());
        assert!(current_output_frame(&ordinary, 2).is_ok());
        let partial = vec![(Purpose::Delivery, Some(escrow)), (Purpose::Delivery, None)];
        assert_eq!(check_partial_seal_frames(&partial, &[3, 2]).unwrap(), 1);
        assert!(check_partial_seal_frames(&partial, &[1, 2]).is_err());
        assert!(check_partial_seal_frames(&partial, &[3]).is_err());
    }
    #[test]
    fn swaps_s04_restored_layout_keeps_original_pair_and_refuses_crossed_roots() {
        use cec_core::pndr_swaps_s04_binding::{PREFLIGHT_ROOT, ROOTS, RUN_ROOT};
        for root in ROOTS {
            let run = Path::new(root);
            let restored = run.join("restored/bob");
            let original = restored.join("original-inputs/original");
            let endpoint = run.join("q");
            let writer = restored.join("writer-context");
            assert_eq!(
                recovery_same_pair_restore_layout(&original, &endpoint, &writer, &restored),
                Some(restored.clone())
            );
            for other in ROOTS.into_iter().filter(|other| *other != root) {
                assert!(
                    recovery_same_pair_restore_layout(
                        &original,
                        &Path::new(other).join("q"),
                        &writer,
                        &restored,
                    )
                    .is_none()
                );
                assert!(
                    recovery_same_pair_restore_layout(
                        &original,
                        &endpoint,
                        &Path::new(other).join("restored/bob/writer-context"),
                        &restored,
                    )
                    .is_none()
                );
            }
            for (original, endpoint, writer, owner) in [
                (
                    run.join("w/q/original"),
                    endpoint.clone(),
                    writer.clone(),
                    restored.clone(),
                ),
                (
                    original.clone(),
                    run.join("p"),
                    writer.clone(),
                    restored.clone(),
                ),
                (
                    original.clone(),
                    endpoint.clone(),
                    run.join("q/writer-context"),
                    restored.clone(),
                ),
                (
                    original.clone(),
                    endpoint.clone(),
                    writer.clone(),
                    run.join("restored/alice"),
                ),
                (
                    original.clone(),
                    Path::new(if root == RUN_ROOT {
                        PREFLIGHT_ROOT
                    } else {
                        RUN_ROOT
                    })
                    .join("q"),
                    writer.clone(),
                    restored.clone(),
                ),
            ] {
                assert!(
                    recovery_same_pair_restore_layout(&original, &endpoint, &writer, &owner)
                        .is_none()
                );
            }
        }
    }
    #[test]
    fn restored_paths_require_original_endpoint_same_role_and_retained_writer() {
        let run = Path::new(DPOS_I5_RUN);
        let restored = run.join("recovery/r");
        let original = restored.join("original-inputs/original");
        let endpoint = run.join("r");
        let writer = restored.join("writer-context");
        assert!(i5_same_pair_restore_layout(&original, &endpoint, &writer, run).is_some());
        assert!(
            i5_same_pair_restore_layout(&original, &endpoint, &writer, &restored.join("owner"))
                .is_some()
        );
        for (original, endpoint, writer) in [
            (run.join("r/original"), endpoint.clone(), writer.clone()),
            (original.clone(), run.join("recovery/r"), writer.clone()),
            (original.clone(), run.join("q"), writer.clone()),
            (
                original.clone(),
                endpoint.clone(),
                run.join("r/writer-context"),
            ),
        ] {
            assert!(i5_same_pair_restore_layout(&original, &endpoint, &writer, run).is_none());
        }
    }
    #[test]
    fn missing_wrong_or_overflowing_fence_epoch_refuses() {
        let mut writer = 7u64.to_be_bytes().to_vec();
        writer.extend([8; 32]);
        assert_eq!(
            i5_fenced_writer_epoch(6, [8; 32], &writer).unwrap(),
            (7, [8; 32])
        );
        assert!(i5_fenced_writer_epoch(7, [8; 32], &writer).is_err());
        assert!(i5_fenced_writer_epoch(6, [9; 32], &writer).is_err());
        assert!(i5_fenced_writer_epoch(6, [8; 32], &writer[..39]).is_err());
        assert!(i5_fenced_writer_epoch(u64::MAX, [8; 32], &writer).is_err());
    }
}

#[cfg(test)]
mod selected_service_custody_tests {
    use super::*;

    fn state(root: &Path, path: PathBuf) -> ProtectedServiceState {
        ProtectedServiceState {
            financial_identity: age::x25519::Identity::generate(),
            records: crate::protected_records::SelectedRecordKey::from_persisted(
                [41; 32], [42; 32], [43; 32], [44; 32], root,
            )
            .unwrap(),
            encrypted_paths: [path].into_iter().collect(),
            public_paths: BTreeSet::new(),
        }
    }

    #[test]
    fn s01b_restore_routes_only_exact_selected_owner_and_original_scope() {
        let restored = Path::new(cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT);
        let endpoint = Path::new(cec_core::pndr_wallet_s01b_binding::RUN_ROOT).join("p");
        let owner = restored.join("owner");
        let writer = restored.join("writer-context");
        let original = owner.join("original");
        // The restore engine uses its private owner subdirectory; the normal
        // runtime uses the destination itself. Both are exact admitted layouts.
        for owner_root in [restored, owner.as_path()] {
            assert_eq!(
                recovery_same_pair_restore_layout(&original, &endpoint, &writer, owner_root)
                    .unwrap(),
                restored,
            );
        }
        for owner_root in [
            restored.parent().unwrap().to_path_buf(),
            owner.join("nested"),
        ] {
            assert!(
                recovery_same_pair_restore_layout(&original, &endpoint, &writer, &owner_root,)
                    .is_none()
            );
        }
        assert_eq!(
            original_discovery_endpoint(restored).unwrap().as_deref(),
            Some(endpoint.as_path()),
        );
        assert!(
            recovery_same_pair_restore_layout(
                &restored.join("original-inputs/original"),
                &endpoint,
                &writer,
                &owner,
            )
            .is_none()
        );
        let imported = owner.join("receive-discovery");
        let descriptor = endpoint.join("own-receive-original");
        let bytes = b"retained signed original delivery scopes";
        assert_eq!(
            w03_discovery_descriptor(
                restored,
                &endpoint,
                (&imported, bytes),
                (&descriptor, bytes),
            )
            .unwrap(),
            descriptor
        );
        assert!(
            w03_discovery_descriptor(
                restored,
                &endpoint,
                (&imported, bytes),
                (&descriptor, b"changed scope"),
            )
            .is_err()
        );
        assert!(
            w03_discovery_descriptor(
                restored,
                &endpoint,
                (&restored.join("original-inputs/receive-discovery"), bytes),
                (&descriptor, bytes),
            )
            .is_err()
        );
    }

    #[test]
    fn s09_r2_initial_and_shared_service_layouts_cover_runtime_and_restore_inputs() {
        use cec_core::pndr_wallet_w06_s09_binding as s09;
        for route in s09::R2_ROUTES {
            let run = Path::new(route.root);
            let endpoint = run.join("p");
            let destinations = [
                PathBuf::from(route.restored),
                s09::operation_destination(route.import_root, [41; 32], 3).unwrap(),
                s09::operation_destination(route.return_root, [42; 32], 4).unwrap(),
            ];
            for restored in destinations {
                let inputs = restored.join("owner");
                let original = inputs.join("original");
                let writer = restored.join("writer-context");
                assert_eq!(restored_service_inputs(&restored), inputs);
                for owner in [&restored, &inputs] {
                    assert_eq!(
                        recovery_same_pair_restore_layout(&original, &endpoint, &writer, owner),
                        Some(restored.clone()),
                    );
                    assert_eq!(
                        protected_restore_fence_path(&original, &endpoint, &writer, owner),
                        Some(restored.join("same-pair-fence")),
                    );
                    for crossed in s09::R2_ROUTES
                        .into_iter()
                        .filter(|other| other.root != route.root)
                    {
                        assert!(
                            recovery_same_pair_restore_layout(
                                &original,
                                &Path::new(crossed.root).join("p"),
                                &writer,
                                owner,
                            )
                            .is_none()
                        );
                    }
                    assert!(
                        recovery_same_pair_restore_layout(
                            &run.join("w/operator/original"),
                            &endpoint,
                            &writer,
                            owner,
                        )
                        .is_none()
                    );
                    assert!(
                        recovery_same_pair_restore_layout(
                            &original,
                            &endpoint,
                            &inputs.join("writer-context"),
                            owner,
                        )
                        .is_none()
                    );
                }
                assert!(
                    recovery_same_pair_restore_layout(
                        &original,
                        &endpoint,
                        &writer,
                        &inputs.join("owner"),
                    )
                    .is_none()
                );
                assert!(
                    recovery_same_pair_restore_layout(
                        &original,
                        &endpoint,
                        &writer,
                        Path::new(route.owner),
                    )
                    .is_none()
                );
            }
            // Original setup keeps its separate source route. It cannot be
            // mistaken for a recovered or shared destination by this selector.
            assert!(
                recovery_same_pair_restore_layout(
                    &Path::new(route.owner).join("original"),
                    &endpoint,
                    &endpoint.join("writer-context"),
                    Path::new(route.owner),
                )
                .is_none()
            );
        }
    }

    #[test]
    fn s18_recovery_routes_keep_both_exact_roots_and_refuse_crossed_inputs() {
        for route in cec_core::pndr_swaps_s18_binding::ROUTES {
            let root = Path::new(route.root);
            let restored = Path::new(route.restored);
            let original = restored.join("owner/original");
            let endpoint = root.join("q");
            let writer = restored.join("writer-context");
            assert!(is_recovered_master(restored));
            assert_eq!(restored_service_inputs(restored), restored.join("owner"));
            assert_eq!(
                original_discovery_endpoint(restored).unwrap(),
                Some(endpoint.clone())
            );
            for owner in [restored.to_path_buf(), restored.join("owner")] {
                assert_eq!(
                    recovery_same_pair_restore_layout(&original, &endpoint, &writer, &owner),
                    Some(restored.to_path_buf())
                );
                for other in cec_core::pndr_swaps_s18_binding::ROUTES
                    .into_iter()
                    .filter(|other| *other != route)
                {
                    assert!(
                        recovery_same_pair_restore_layout(
                            &original,
                            &Path::new(other.root).join("q"),
                            &writer,
                            &owner
                        )
                        .is_none()
                    );
                    assert!(
                        recovery_same_pair_restore_layout(
                            &original,
                            &endpoint,
                            &Path::new(other.restored).join("writer-context"),
                            &owner
                        )
                        .is_none()
                    );
                    assert!(
                        recovery_same_pair_restore_layout(
                            &Path::new(other.restored).join("owner/original"),
                            &endpoint,
                            &writer,
                            &owner
                        )
                        .is_none()
                    );
                }
            }
            for denied in [
                root.with_file_name("r4").join("restored/bob"),
                restored.join("child"),
                root.join("restored/./bob"),
            ] {
                assert!(!is_recovered_master(&denied));
                assert!(
                    recovery_same_pair_restore_layout(&original, &endpoint, &writer, &denied)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn s09_recovery_routes_only_original_factors_and_exact_destination() {
        let restored = Path::new(cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT);
        let endpoint = Path::new(cec_core::pndr_wallet_s09_binding::RUN_ROOT).join("p");
        let original = restored.join("owner/original");
        let writer = restored.join("writer-context");
        for owner in [restored.to_path_buf(), restored.join("owner")] {
            assert_eq!(
                recovery_same_pair_restore_layout(&original, &endpoint, &writer, &owner),
                Some(restored.to_path_buf())
            );
        }
        assert_eq!(
            original_discovery_endpoint(restored).unwrap(),
            Some(endpoint.clone())
        );
        for (original, endpoint, writer, owner) in [
            (
                restored.join("original-inputs/original"),
                endpoint.clone(),
                writer.clone(),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                endpoint.with_file_name("q"),
                writer.clone(),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                endpoint.clone(),
                restored.join("owner/writer-context"),
                restored.to_path_buf(),
            ),
            (
                original.clone(),
                endpoint.clone(),
                writer.clone(),
                restored.join("nested"),
            ),
            (
                original.clone(),
                Path::new(cec_core::pndr_wallet_s08_binding::RUN_ROOT).join("p"),
                writer.clone(),
                restored.to_path_buf(),
            ),
        ] {
            assert!(
                recovery_same_pair_restore_layout(&original, &endpoint, &writer, &owner).is_none()
            );
        }
    }

    #[test]
    fn gui_s11_restored_service_layout_keeps_exact_custody_and_endpoint() {
        use cec_core::pndr_wallet_gui_s11_binding::{RESTORED_OWNER_ROOT, RUN_ROOT};
        let restored = Path::new(RESTORED_OWNER_ROOT);
        let endpoint = Path::new(RUN_ROOT).join("p");
        let original = restored.join("owner/original");
        let writer = restored.join("writer-context");
        for owner in [restored.to_path_buf(), restored.join("owner")] {
            assert_eq!(
                recovery_same_pair_restore_layout(&original, &endpoint, &writer, &owner)
                    .as_deref(),
                Some(restored),
            );
        }
        assert!(
            recovery_same_pair_restore_layout(
                &original,
                &endpoint.with_file_name("q"),
                &writer,
                restored,
            )
            .is_none()
        );
        assert!(
            recovery_same_pair_restore_layout(
                &restored.join("original-inputs/original"),
                &endpoint,
                &writer,
                restored,
            )
            .is_none()
        );
    }

    #[test]
    fn gui_s25_services_keep_the_exact_q_original_and_recovered_writer() {
        use cec_core::pndr_wallet_gui_s25_binding as s25;

        let restored = Path::new(s25::RESTORED_OWNER_ROOT);
        let inputs = restored.join("owner");
        let original = inputs.join("original");
        let writer = restored.join("writer-context");
        let endpoint = Path::new(s25::COORDINATOR).parent().unwrap();
        for owner in [restored, &inputs] {
            assert_eq!(
                recovery_same_pair_restore_layout(&original, endpoint, &writer, owner).as_deref(),
                Some(restored),
            );
        }
        let run = Path::new(s25::RUN_ROOT);
        for (original, endpoint, writer) in [
            (original.clone(), run.join("p"), writer.clone()),
            (original.clone(), run.join("q/."), writer.clone()),
            (original.clone(), endpoint.to_path_buf(), endpoint.join("writer-context")),
            (Path::new(s25::OWNER_ROOT).join("original"), endpoint.to_path_buf(), writer),
        ] {
            for owner in [restored, &inputs] {
                assert!(
                    recovery_same_pair_restore_layout(&original, &endpoint, &writer, owner)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn s06_recovery_workspace_requires_exact_owning_attempt() {
        use cec_core::pndr_wallet_w06_s06_r2_binding as r2;
        let routes = [
            (
                cec_core::pndr_wallet_w06_s06_binding::RUN_ROOT,
                cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT,
            ),
            (r2::PRIMARY.root, r2::PRIMARY.restored),
            (r2::REPLACEMENT.root, r2::REPLACEMENT.restored),
            (r2::R3.root, r2::R3.restored),
            (r2::R5_PRIMARY.root, r2::R5_PRIMARY.restored),
            (r2::R4_PRIMARY.root, r2::R4_PRIMARY.restored),
            (r2::R5_REPLACEMENT.root, r2::R5_REPLACEMENT.restored),
            (r2::R4_REPLACEMENT.root, r2::R4_REPLACEMENT.restored),
            (r2::R5_FINAL.root, r2::R5_FINAL.restored),
            (r2::R4_FINAL.root, r2::R4_FINAL.restored),
        ];
        for (run, destination) in routes {
            let restored = Path::new(destination);
            let original = restored.join("owner/original");
            let endpoint = Path::new(run).join("p");
            let writer = restored.join("writer-context");
            for owner in [restored.to_path_buf(), restored.join("owner")] {
                assert_eq!(
                    recovery_same_pair_restore_layout(&original, &endpoint, &writer, &owner),
                    Some(restored.to_path_buf())
                );
            }
            assert!(is_recovered_master(restored));
            assert_eq!(
                original_discovery_endpoint(restored).unwrap(),
                Some(endpoint.clone())
            );
            assert_eq!(restored_service_inputs(restored), restored.join("owner"));
            for owner in [restored.to_path_buf(), restored.join("owner")] {
                assert_eq!(
                    protected_restore_fence_path(&original, &endpoint, &writer, &owner),
                    Some(restored.join("same-pair-fence"))
                );
            }
            let bytes = b"same retained descriptor DATA";
            for (private, public) in [
                ("receive-discovery", "own-receive-original"),
                ("change-discovery", "sender-original"),
            ] {
                let imported = restored.join("owner").join(private);
                let descriptor = endpoint.join(public);
                assert_eq!(
                    w03_discovery_descriptor(
                        restored,
                        &endpoint,
                        (&imported, bytes),
                        (&descriptor, bytes)
                    )
                    .unwrap(),
                    descriptor
                );
                assert!(
                    w03_discovery_descriptor(
                        restored,
                        &endpoint,
                        (&imported, bytes),
                        (&descriptor, b"changed descriptor DATA")
                    )
                    .is_err()
                );
            }

            for (o, e, w, owner) in [
                (
                    restored.join("original-inputs/original"),
                    endpoint.clone(),
                    writer.clone(),
                    restored.to_path_buf(),
                ),
                (
                    original.clone(),
                    endpoint.join("child"),
                    writer.clone(),
                    restored.to_path_buf(),
                ),
                (
                    original.clone(),
                    endpoint.clone(),
                    restored.join("owner/writer-context"),
                    restored.to_path_buf(),
                ),
                (
                    original.clone(),
                    endpoint.clone(),
                    writer.clone(),
                    restored.join("child"),
                ),
            ] {
                assert!(recovery_same_pair_restore_layout(&o, &e, &w, &owner).is_none());
            }
            for (other, _) in routes.into_iter().filter(|(other, _)| *other != run) {
                assert!(
                    recovery_same_pair_restore_layout(
                        &original,
                        &Path::new(other).join("p"),
                        &writer,
                        restored
                    )
                    .is_none()
                );
            }
        }
    }

    #[test]
    fn selected_service_reads_exact_authority_and_never_falls_back() {
        let mut nonce = [0; 16];
        OsRng.try_fill_bytes(&mut nonce).unwrap();
        let root =
            std::env::temp_dir().join(format!("cec-selected-services-{}", hex::encode(nonce),));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let path = root.join("original");
        let selected = state(&root, path.clone());
        let inner = b"exact selected original authority";
        crate::private_authority_store::accept_protected(
            &path,
            inner,
            160,
            &selected.records,
            |floor| {
                assert!(floor.is_none());
                Ok(())
            },
        )
        .unwrap();
        let ciphertext = read(&path, 160 + crate::protected_records::OVERHEAD).unwrap();
        assert!(!ciphertext.windows(inner.len()).any(|w| w == inner));
        assert_eq!(
            read_service_record(Some(&selected), &path, 160)
                .unwrap()
                .as_slice(),
            inner
        );
        assert!(read_service_record(Some(&selected), &path, 159).is_err());
        let wrong = ProtectedServiceState {
            records: crate::protected_records::SelectedRecordKey::from_persisted(
                [41; 32], [42; 32], [99; 32], [44; 32], &root,
            )
            .unwrap(),
            ..state(&root, path.clone())
        };
        assert!(read_service_record(Some(&wrong), &path, 160).is_err());
        fs::remove_file(&path).unwrap();
        assert!(read_service_record(Some(&selected), &path, 160).is_err());
        // An injected correct plaintext copy cannot revive the selected route.
        write_new(&path, inner).unwrap();
        assert!(read_service_record(Some(&selected), &path, 160).is_err());
        let omitted = root.join("setup-secrets");
        write_new(&omitted, b"private input on ordinary disk").unwrap();
        assert!(read_service_record(Some(&selected), &omitted, 224).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn selected_service_tmpfs_input_lives_only_with_workspace() {
        let root = crate::protected_worker::MemoryWorkspace::new().unwrap();
        let path = root.join("owner-authorities");
        write_new(&path, b"bounded private worker input").unwrap();
        let selected = state(root.path(), root.join("original"));
        assert_eq!(
            read_service_record(Some(&selected), &path, 128)
                .unwrap()
                .as_slice(),
            b"bounded private worker input",
        );
        drop(root);
        assert!(!path.exists());
    }
}

/// Fresh scalar admission uses the same provider projection and response bounds
/// as the resident owner. It reserves completion space before payment proving.
pub(crate) fn preflight_scalar_capacity(
    wallet: &mut WalletV2,
    command: Id,
    authority: &Authority,
    inputs: ScalarProtectionInputs<'_>,
) -> Result<()> {
    check_protection_original(inputs.genesis, inputs.original)?;
    let request = wallet
        .store
        .pndr_send_request(&command)?
        .ok_or(WalletError::UnknownOperation)?;
    if request.legs.len() != 1 || request.swap.is_some() || request.completion_reserve < 32768 {
        return Err(WalletError::Request);
    }
    let enrollment = read(inputs.enrollment, 16384)?;
    let (pair, refs, sender_refs) = guarded(protection::enrollment_context(&enrollment))?;
    let leg = &request.legs[0].recipient;
    let recipient_key = read(inputs.recipient_key_cipher, 65536)?;
    let sender_key = read(inputs.sender_key_cipher, 65536)?;
    if pair.original != inputs.original.0
        || pair.capacity != Capacity::DposI5LocalV1
        || local_codec_capacity(inputs.archive_codec) != pair.capacity
        || <Id>::from(Sha256::digest(&recipient_key)) != leg.recovery_locator
        || <Id>::from(Sha256::digest(&sender_key)) != request.sender_recovery_locator
        || (refs.directory, refs.arrangement, refs.policy)
            != (leg.directory, leg.arrangement, leg.receiving_policy)
        || (
            sender_refs.directory,
            sender_refs.arrangement,
            sender_refs.policy,
        ) != (
            request.sender_directory,
            request.sender_arrangement,
            request.sender_receiving_policy,
        )
    {
        #[cfg(test)]
        eprintln!("PNDR_SCALAR_CAPACITY refused=ENROLLMENT_BINDING");
        return Err(WalletError::RecoveryGuarded);
    }
    let now = u64::from_be_bytes(
        read(inputs.clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    check_workflow_horizon(now, inputs.required_until, leg.until, request.sender_until)?;
    let copies = guarded(protection::coordinator_request_for_capacity(
        inputs.endpoint,
        24,
        &[],
        pair.capacity,
    ))
    .inspect_err(|_| {
        #[cfg(test)]
        eprintln!("PNDR_SCALAR_CAPACITY refused=INVENTORY");
    })?;
    let mut decoder = pndr_recovery::Decoder::new(&copies);
    let count = inventory_count(&mut decoder, pair.capacity)?;
    if count > pair.capacity.max_members() {
        return Err(WalletError::Limit);
    }
    let mut observed = 0;
    for _ in 0..count {
        match decoder.take(1)?[0] {
            0 => observed += 1,
            1 | 2 => (),
            _ => return Err(WalletError::Artifact),
        }
        decoder.blob(pair.capacity.max_object())?;
    }
    decoder.end()?;
    let remaining = S28Local::MAX_SEND_PUBLICATIONS;
    let budget = s28_capacity_budget(observed + remaining)?;
    let mut body = capacity_request_prefix(pair.capacity, true, CapacityStage::Fresh)?;
    body.push(remaining as u8);
    body.extend((recipient_key.len() as u32).to_be_bytes());
    body.extend((sender_key.len() as u32).to_be_bytes());
    body.extend(inputs.required_until.to_be_bytes());
    body.extend(request.completion_reserve.to_be_bytes());
    body.push(1);
    body.push(u8::try_from(request.changes.len()).map_err(|_| WalletError::Limit)?);
    let raw = guarded(protection::coordinator_request_for_capacity(
        inputs.endpoint,
        35,
        &body,
        pair.capacity,
    ))
    .inspect_err(|_| {
        #[cfg(test)]
        eprintln!("PNDR_SCALAR_CAPACITY refused=WORKFLOW");
    })?;
    let mut response = pndr_recovery::Decoder::new(&raw);
    if response.take(b"PNDRCURRENTCAPR\x02".len())? != b"PNDRCURRENTCAPR\x02"
        || response.array::<32>()? != pair.capacity.identity()
    {
        return Err(WalletError::Artifact);
    }
    let origin = response.u64()?;
    if !checked_s28_funding_coverage(origin, inputs.required_until)
        || response.array::<32>()? != pair.identity().map_err(|_| WalletError::Artifact)?
    {
        return Err(WalletError::Artifact);
    }
    let reported = response.u64()?;
    let fresh = u64::from_be_bytes(
        read(inputs.clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    if !checked_s28_admission_time(origin, now, reported, fresh)
        || response.u64()? != inputs.required_until
    {
        #[cfg(test)]
        eprintln!("PNDR_SCALAR_CAPACITY refused=ADMISSION_TIME");
        return Err(WalletError::RecoveryGuarded);
    }
    check_current_capacity_counts(&mut response, observed, remaining, false)?;
    check_capacity_services(
        &mut response,
        pair.capacity,
        true,
        false,
        false,
        1,
        recipient_key.len() as u64 + 2048,
        budget,
        false,
    )?;
    response.end()?;
    wallet
        .store
        .install_local_capacity(authority, pair.capacity)?;
    wallet
        .store
        .prepare_export()?
        .check_s28_completion_reserve(
            S28Local::MAX_SEND_GENERATIONS,
            S28Local::MAX_SEND_GENERATIONS * S28Local::GENERATION_GROWTH_OBJECTS,
        )?;
    Ok(())
}

#[cfg(test)]
#[test]
fn operational_reader_config_requires_enrolled_primary_and_mandatory_current_auditor() {
    use cec_core::pndr_swaps_s08_extension::{
        self as extension, VerifiedOperationalExtension, VerifiedReaderAdoption,
    };
    // Configuration DATA only; the actual native audit remains an integration boundary.
    let permit =
        VerifiedOperationalExtension::verify(&extension::approved_permit_bytes().unwrap()).unwrap();
    let wire = serde_json::json!({"schema":extension::READER_ADOPTION_SCHEMA,"root":extension::RUN_ROOT,
        "owner_decision_sha256":extension::DECISION_SHA256,"permit_sha256":hex::encode(permit.permit_sha256()),
        "permit_digest_hex":hex::encode(permit.identity()),"enrolled_primary_sha256":extension::ENROLLED_PRIMARY_SHA256,
        "adopted_reader_sha256":"33".repeat(32),"supplemental_sha256":"33".repeat(32),
        "scope":extension::READER_ADOPTION_SCOPE,"source_head":"11".repeat(20),
        "production_compiled_source_json_sha256":"22".repeat(32),"authority_basis":extension::READER_ADOPTION_BASIS});
    let adoption =
        VerifiedReaderAdoption::verify(&cec_core::cj::encode(&wire).unwrap(), &permit).unwrap();
    let enrolled = adoption.enrolled_identity();
    let reader = adoption.reader_identity();
    assert!(reader_adoption_pins(&adoption, &permit, enrolled, reader).is_ok());
    assert!(reader_adoption_pins(&adoption, &permit, reader, reader).is_err());
    assert!(reader_adoption_pins(&adoption, &permit, enrolled, [4; 32]).is_err());
    assert!(reader_adoption_pins(&adoption, &permit, [4; 32], reader).is_err());
}

#[cfg(test)]
#[test]
fn ns8_r1_archive_budget_requires_exact_bob_and_live_action_cap() {
    let bob = Path::new(cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT);
    let end = Instant::now() + Duration::from_secs(300);
    for ordinal in [None, Some(1), Some(14), Some(18), Some(19), Some(25)] {
        assert_eq!(
            publication_archive_budget(ordinal, bob, None).unwrap(),
            (60, None)
        );
    }
    for ordinal in [Some(20), Some(21), Some(22), Some(23), Some(24)] {
        assert_eq!(
            publication_archive_budget(ordinal, bob, Some(end)).unwrap(),
            (120, Some(end))
        );
        assert!(publication_archive_budget(ordinal, bob, None).is_err());
        assert!(publication_archive_budget(ordinal, bob, Some(Instant::now())).is_err());
        assert!(
            publication_archive_budget(ordinal, Path::new("/different-owner"), Some(end)).is_err()
        );
    }
}
