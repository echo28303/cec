//! One exact S18 host. Normal protected owners and financial APIs own effects;
//! this adapter supplies only private fixture selection and finite scheduling.
use super::*;

pub(super) struct OperationalWindow {
    pub(super) parent: Value,
    pub(super) parent_sha256: String,
    pub(super) window: Option<Value>,
    pub(super) window_sha256: Option<String>,
    pub(super) start: u64,
    pub(super) work: u64,
    pub(super) end: u64,
    // Assigned only after the factory validates the independent path, hash and
    // grant. A decoded window Value alone cannot select loss-marker behavior.
    selected_path: Option<WindowPath>,
}

impl OperationalWindow {
    pub(super) fn primary_schedule(&self) -> bool {
        matches!(self.selected_path, Some(WindowPath::PrimaryReset(2..=4)))
    }
}

fn canonical_digest(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

const PRIMARY_WINDOW_AUTHORIZATION_SHA256: &str =
    "9447e519bb3be6426d7a6125a21ad6b46b6e91e24409fbd7bce51dcdadb01a0c";
const PRIMARY_RECOVERY_AUTHORIZATION_SHA256: &str =
    "7acc5664e91854ab1bd10cc038c985cf75663c74b9019fcbf909b1db72766638";
// Filled only with the separately approved, immutable fresh-instance record.
// A pin alone remains insufficient until its exact reader is implemented.
const FRESH_R3_INSTANCE_AUTHORIZATION_SHA256: Option<&str> = None;

fn checked_operational_route(
    root: &Path,
    fresh_authority: Option<&str>,
    names: impl IntoIterator<Item = std::ffi::OsString>,
) -> Check<cec_core::pndr_swaps_s18_binding::Route> {
    use cec_core::pndr_swaps_s18_binding::{FRESH_R3, for_root};
    let route = for_root(root).ok_or("S18_WINDOW_EXACT_ROOT")?;
    if route == FRESH_R3 {
        for name in names {
            need(
                ![
                    "CEC_SWAPS_S18_WINDOW_PATH",
                    "CEC_SWAPS_S18_WINDOW_SHA256",
                    "CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_PATH",
                    "CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_SHA256",
                    "CEC_SWAPS_S18_CONTINUATION_SEQUENCE",
                ]
                .into_iter()
                .any(|forbidden| name.as_os_str() == std::ffi::OsStr::new(forbidden)),
                "S18_FRESH_R3_NO_R2_CONTINUATION_AUTHORITY",
            )?;
        }
        fresh_authority.ok_or("S18_FRESH_R3_AUTHORITY_PENDING")?;
        return Err("S18_FRESH_R3_AUTHORITY_READER_REQUIRED".into());
    }
    Ok(route)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowPath {
    Renewal(u64),
    PrimaryReset(u64),
}

fn checked_window_path(root: &Path, path: &Path) -> Check<WindowPath> {
    for ordinal in 2..=4 {
        if path.as_os_str()
            == root
                .join(format!("primary-continuations/window-{ordinal:04}.json"))
                .as_os_str()
        {
            return Ok(WindowPath::PrimaryReset(ordinal));
        }
    }
    (2..=4)
        .find(|ordinal| {
            path.as_os_str()
                == root
                    .join(format!("continuations/window-{ordinal:04}.json"))
                    .as_os_str()
        })
        .map(WindowPath::Renewal)
        .ok_or_else(|| "S18_WINDOW_EXACT_PATH".into())
}

fn checked_window_family(path: WindowPath, window: &Value) -> Check {
    need(
        match path {
            WindowPath::PrimaryReset(2) => {
                window["first_sequence"] == 8 && window["maximum_continuations"] == 10
            }
            WindowPath::Renewal(2) => {
                window["first_sequence"] == 6 && window["maximum_continuations"] == 10
            }
            WindowPath::Renewal(3 | 4) => window["maximum_continuations"] == 20,
            WindowPath::PrimaryReset(3 | 4) => {
                window["first_sequence"]
                    .as_u64()
                    .is_some_and(|first| (11..=20).contains(&first))
                    && window["maximum_continuations"] == 20
            }
            _ => false,
        },
        "S18_WINDOW_PATH_FAMILY",
    )
}

fn checked_recovery_authorization(value: &Value, parent_sha256: &str, sequence: u64) -> Check {
    need(
        (11..=20).contains(&sequence)
            && value["schema"] == "cec-swaps-s18-post-fence-continuation-authorization-v1"
            && value["root"] == cec_core::pndr_swaps_s18_binding::RUN_ROOT
            && value["original_parent_sha256"] == parent_sha256
            && value["first_sequence"] == 11
            && value["maximum_combined_attempts"] == 20
            && value["additional_attempts"] == 10
            && value["additional_deadline_resets"] == 2
            && value["maximum_operational_window_sequence"] == 4
            && value["budget_seconds"] == 28800
            && value["cleanup_reserve_seconds"] == 1800
            && value["previous_recovery_authorization_sha256"]
                == "bd9f087c4f2ba9966fef858633c3fb49a2b84b495b62cc6b991a8df87443c314"
            && value["authority_message"] == "I authorize 10 more attempts and 2 deadline resets."
            && value["additional_constraints"]["no_new_payment_or_credential"] == true
            && value["additional_constraints"]["no_second_fence"] == true
            && value["additional_constraints"]["operational_resets_only"] == true
            && value["additional_constraints"]["original_clock_origin_terms_fees_services_limits_unchanged"]
                == true
            && value["additional_constraints"]["owning_locked_reconciliation_required"] == true
            && value["additional_constraints"]["preserve_uncertain_history_publication"] == true,
        "S18_RECOVERY_AUTHORIZATION_CONTEXT",
    )
}

fn recovery_authorization_metadata(raw: &[u8]) -> Check<Value> {
    need(
        raw.len() <= 2 * 1024 * 1024,
        "S18_RECOVERY_AUTHORIZATION_SIZE",
    )?;
    // Local inventory DATA contains u64 filesystem timestamps, outside CJ's
    // protocol-integer range. The sole production caller first verifies the
    // exact reviewed, unique-key grant bytes against its fixed SHA256 pin.
    ck(
        serde_json::from_slice(raw),
        "S18_RECOVERY_AUTHORIZATION_PARSE",
    )
}

fn recovery_authorization(root: &Path, parent_sha256: &str) -> Check<Option<(Value, u64)>> {
    let path = std::env::var_os("CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_PATH");
    let pin = std::env::var_os("CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_SHA256");
    let sequence = std::env::var_os("CEC_SWAPS_S18_CONTINUATION_SEQUENCE");
    if path.is_none() && pin.is_none() && sequence.is_none() {
        return Ok(None);
    }
    let path = path
        .map(PathBuf::from)
        .ok_or("S18_RECOVERY_AUTHORIZATION_PATH")?;
    let expected = root
        .parent()
        .ok_or("S18_RECOVERY_AUTHORIZATION_ROOT")?
        .join("fresh-attempts/primary-0005.json");
    need(
        path.as_os_str() == expected.as_os_str(),
        "S18_RECOVERY_AUTHORIZATION_EXACT_PATH",
    )?;
    let pin = pin
        .and_then(|value| value.into_string().ok())
        .ok_or("S18_RECOVERY_AUTHORIZATION_PIN")?;
    need(
        pin == PRIMARY_RECOVERY_AUTHORIZATION_SHA256,
        "S18_RECOVERY_AUTHORIZATION_PIN",
    )?;
    let sequence = sequence
        .and_then(|value| value.into_string().ok())
        .ok_or("S18_RECOVERY_AUTHORIZATION_SEQUENCE")?;
    let parsed = sequence
        .parse::<u64>()
        .map_err(|_| "S18_RECOVERY_AUTHORIZATION_SEQUENCE")?;
    need(
        parsed.to_string() == sequence,
        "S18_RECOVERY_AUTHORIZATION_SEQUENCE",
    )?;
    let raw = read(&path, 2 * 1024 * 1024)?;
    need(
        hex::encode(Sha256::digest(&raw)) == pin,
        "S18_RECOVERY_AUTHORIZATION_SHA256",
    )?;
    let value = recovery_authorization_metadata(&raw)?;
    checked_recovery_authorization(&value, parent_sha256, parsed)?;
    Ok(Some((value, parsed)))
}

fn checked_recovery_window(
    root: &Path,
    selected: WindowPath,
    window: &Value,
    window_sha256: &str,
    grant: &Value,
    sequence: u64,
) -> Check {
    need(
        match selected {
            WindowPath::PrimaryReset(2) => {
                grant["current_operational_window"]["path"]
                    == json!(root.join("primary-continuations/window-0002.json"))
                    && grant["current_operational_window"]["sha256"] == window_sha256
            }
            WindowPath::PrimaryReset(3 | 4) => {
                window["authorization_sha256"] == PRIMARY_RECOVERY_AUTHORIZATION_SHA256
                    && window["first_sequence"]
                        .as_u64()
                        .is_some_and(|first| (11..=sequence).contains(&first))
                    && grant["recorded_monotonic_ns"]
                        .as_u64()
                        .is_some_and(|recorded| {
                            recorded > 0
                                && window["started_monotonic_ns"]
                                    .as_u64()
                                    .is_some_and(|start| start >= recorded)
                        })
            }
            _ => false,
        },
        "S18_RECOVERY_WINDOW_CONTEXT",
    )
}

fn checked_primary_window_authorization(
    authorization: &Value,
    parent_sha256: &str,
    start: u64,
) -> Check {
    need(
        authorization["schema"] == "cec-swaps-s18-primary-operational-reset-authorization-v1"
            && authorization["root"] == cec_core::pndr_swaps_s18_binding::RUN_ROOT
            && authorization["parent_sha256"] == parent_sha256
            && authorization["attempt_authorization_sha256"]
                == "bd9f087c4f2ba9966fef858633c3fb49a2b84b495b62cc6b991a8df87443c314"
            && authorization["first_sequence"] == 8
            && authorization["maximum_combined_attempts"] == 10
            && authorization["remaining_attempts"] == 3
            && authorization["budget_seconds"] == 28800
            && authorization["cleanup_reserve_seconds"] == 1800
            && authorization["authority_answer"] == "Start a new operational window"
            && authorization["supersedes_only"] == "no_deadline_reset_for_operational_stop"
            && authorization["native_clock_origin_unchanged"] == true
            && authorization["no_new_funds_or_credentials"] == true
            && authorization["original_grants_and_parent_unchanged"] == true
            && authorization["terms_fees_service_limits_unchanged"] == true
            && canonical_digest(&authorization["previous_window_sha256"])
            && authorization["recorded_monotonic_ns"]
                .as_u64()
                .is_some_and(|recorded| recorded > 0 && recorded <= start),
        "S18_PRIMARY_WINDOW_AUTHORIZATION_CONTEXT",
    )
}

pub(super) fn checked_window_bounds(
    window: &Value,
    parent_sha256: &str,
    boot: &str,
) -> Check<(u64, u64, u64)> {
    ck(
        cec_core::cj::exact_fields(
            window,
            &[
                "schema",
                "root",
                "parent_sha256",
                "authorization_sha256",
                "boot_id",
                "first_sequence",
                "maximum_continuations",
                "started_monotonic_ns",
                "started_unix_seconds",
                "deadline_monotonic_ns",
                "work_deadline_monotonic_ns",
                "budget_seconds",
                "cleanup_reserve_seconds",
                "first_selection_sha256",
            ],
        ),
        "S18_WINDOW_FIELDS",
    )?;
    let start = window["started_monotonic_ns"]
        .as_u64()
        .ok_or("S18_WINDOW_START")?;
    let work = window["work_deadline_monotonic_ns"]
        .as_u64()
        .ok_or("S18_WINDOW_WORK")?;
    let end = window["deadline_monotonic_ns"]
        .as_u64()
        .ok_or("S18_WINDOW_END")?;
    need(
        window["schema"] == "cec-swaps-s18-operational-window-v1"
            && window["root"] == cec_core::pndr_swaps_s18_binding::RUN_ROOT
            && window["parent_sha256"] == parent_sha256
            && window["boot_id"] == boot
            && (((window["first_sequence"] == 6 || window["first_sequence"] == 8)
                && window["maximum_continuations"] == 10)
                || (window["first_sequence"]
                    .as_u64()
                    .is_some_and(|first| (11..=20).contains(&first))
                    && window["maximum_continuations"] == 20))
            && window["budget_seconds"] == 28800
            && window["cleanup_reserve_seconds"] == 1800
            && window["started_unix_seconds"]
                .as_u64()
                .is_some_and(|value| value > 0)
            && canonical_digest(&window["authorization_sha256"])
            && canonical_digest(&window["first_selection_sha256"])
            && start.checked_add(28_800_000_000_000) == Some(end)
            && end.checked_sub(1_800_000_000_000) == Some(work),
        "S18_WINDOW_BOUND_CONTEXT",
    )?;
    Ok((start, work, end))
}

/// Operational scheduling is append-only. Original fixture, proof and device
/// loss bindings continue to name the immutable controller parent.
pub(super) fn operational_window(root: &Path) -> Check<OperationalWindow> {
    checked_operational_route(
        root,
        FRESH_R3_INSTANCE_AUTHORIZATION_SHA256,
        std::env::vars_os().map(|(name, _)| name),
    )?;
    need(
        cec_core::pndr_swaps_s18_binding::is_fixture_root(root),
        "S18_WINDOW_EXACT_ROOT",
    )?;
    let raw = read(&root.join("controller-parent.json"), 262144)?;
    let parent_sha256 = hex::encode(Sha256::digest(&raw));
    let parent = ck(
        cec_core::cj::parse_unique(&raw, 262144),
        "S18_WINDOW_ORIGINAL_PARENT",
    )?;
    let boot = ck(
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
        "S18_WINDOW_BOOT",
    )?;
    let start = parent["started_monotonic_ns"]
        .as_u64()
        .ok_or("S18_WINDOW_ORIGINAL_START")?;
    let work = parent["work_deadline_monotonic_ns"]
        .as_u64()
        .ok_or("S18_WINDOW_ORIGINAL_WORK")?;
    let end = parent["deadline_monotonic_ns"]
        .as_u64()
        .ok_or("S18_WINDOW_ORIGINAL_END")?;
    need(
        parent["schema"] == "cec-swaps-s18-parent-v1"
            && parent["boot_id"] == boot.trim()
            && parent["budget_seconds"] == 28800
            && parent["cleanup_reserve_seconds"] == 1800
            && parent["funded_journeys_max"] == 1
            && parent["maximum_handovers"] == 50
            && start.checked_add(28_800_000_000_000) == Some(end)
            && end.checked_sub(1_800_000_000_000) == Some(work),
        "S18_WINDOW_ORIGINAL_CONTEXT",
    )?;
    let recovery = recovery_authorization(root, &parent_sha256)?;
    let explicit_path = std::env::var_os("CEC_SWAPS_S18_WINDOW_PATH");
    need(
        explicit_path.is_some()
            || (recovery.is_none()
                && !root
                    .join("primary-continuations/window-0002.json")
                    .try_exists()
                    .map_err(|_| "S18_WINDOW_STATE")?),
        "S18_PRIMARY_WINDOW_EXPLICIT_PATH_REQUIRED",
    )?;
    let path = explicit_path
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("continuations/window-0002.json"));
    let selected_path = checked_window_path(root, &path)?;
    let pin = std::env::var_os("CEC_SWAPS_S18_WINDOW_SHA256");
    if explicit_path.is_none()
        && pin.is_none()
        && !path.try_exists().map_err(|_| "S18_WINDOW_STATE")?
    {
        return Ok(OperationalWindow {
            parent,
            parent_sha256,
            window: None,
            window_sha256: None,
            start,
            work,
            end,
            selected_path: None,
        });
    }
    let pin = pin
        .and_then(|value| value.into_string().ok())
        .ok_or("S18_WINDOW_INDEPENDENT_PIN_REQUIRED")?;
    need(canonical_digest(&json!(pin)), "S18_WINDOW_CANONICAL_PIN")?;
    let raw = read(&path, 65536)?;
    need(
        hex::encode(Sha256::digest(&raw)) == pin,
        "S18_WINDOW_SHA256",
    )?;
    let window = ck(cec_core::cj::parse_unique(&raw, 65536), "S18_WINDOW_PARSE")?;
    let (selected_start, selected_work, selected_end) =
        checked_window_bounds(&window, &parent_sha256, boot.trim())?;
    need(selected_start >= start, "S18_WINDOW_AFTER_ORIGINAL_START")?;
    let primary = selected_path == WindowPath::PrimaryReset(2);
    let primary_reset = matches!(selected_path, WindowPath::PrimaryReset(3 | 4));
    let reset = matches!(selected_path, WindowPath::Renewal(3 | 4));
    checked_window_family(selected_path, &window)?;
    if let Some((grant, sequence)) = &recovery {
        checked_recovery_window(root, selected_path, &window, &pin, grant, *sequence)?;
    }
    if primary_reset {
        need(recovery.is_some(), "S18_RECOVERY_AUTHORIZATION_REQUIRED")?;
    } else {
        let raw = read(
            &root.join(if primary {
                "primary-continuations/authorization-window-0002.json"
            } else if reset {
                "continuations/authorization-0003.json"
            } else {
                "continuations/authorization-0002.json"
            }),
            65536,
        )?;
        need(
            hex::encode(Sha256::digest(&raw)) == window["authorization_sha256"],
            "S18_WINDOW_AUTHORIZATION_SHA256",
        )?;
        if primary {
            need(
                hex::encode(Sha256::digest(&raw)) == PRIMARY_WINDOW_AUTHORIZATION_SHA256,
                "S18_PRIMARY_WINDOW_AUTHORIZATION_PIN",
            )?;
        }
        let authorization = ck(
            cec_core::cj::parse_unique(&raw, 65536),
            "S18_WINDOW_AUTHORIZATION",
        )?;
        if primary {
            checked_primary_window_authorization(&authorization, &parent_sha256, selected_start)?;
        } else {
            need(
                authorization["schema"]
                    == (if reset {
                        "cec-swaps-s18-owner-renewal-v2"
                    } else {
                        "cec-swaps-s18-owner-renewal-v1"
                    })
                    && authorization["root"] == cec_core::pndr_swaps_s18_binding::RUN_ROOT
                    && authorization["parent_sha256"] == parent_sha256
                    && authorization["first_sequence"] == (if reset { 11 } else { 6 })
                    && authorization["maximum_continuations"] == (if reset { 20 } else { 10 })
                    && authorization["additional_continuations"] == (if reset { 10 } else { 5 })
                    && (!reset
                        || (authorization["additional_deadline_resets"] == 2
                            && authorization["maximum_operational_window_sequence"] == 4))
                    && authorization["budget_seconds"] == 28800
                    && authorization["cleanup_reserve_seconds"] == 1800,
                "S18_WINDOW_AUTHORIZATION_CONTEXT",
            )?;
        }
    }
    Ok(OperationalWindow {
        parent,
        parent_sha256,
        window: Some(window),
        window_sha256: Some(pin),
        start: selected_start,
        work: selected_work,
        end: selected_end,
        selected_path: Some(selected_path),
    })
}

#[cfg(test)]
pub(super) fn checked_native_ready_test_window(
    parent: &Value,
    parent_sha256: &str,
    boot: &str,
    path: &Path,
    window: &Value,
    pin: &str,
) -> Check<OperationalWindow> {
    let root = Path::new(cec_core::pndr_swaps_s18_binding::RUN_ROOT);
    let selected_path = checked_window_path(root, path)?;
    checked_window_family(selected_path, window)?;
    let (start, work, end) = checked_window_bounds(window, parent_sha256, boot)?;
    need(
        hex::encode(Sha256::digest(ck(
            serde_json::to_vec(window),
            "S18_TEST_WINDOW_ENCODE",
        )?)) == pin,
        "S18_WINDOW_SHA256",
    )?;
    match selected_path {
        WindowPath::PrimaryReset(2) => need(
            window["authorization_sha256"] == PRIMARY_WINDOW_AUTHORIZATION_SHA256,
            "S18_PRIMARY_WINDOW_AUTHORIZATION_PIN",
        )?,
        WindowPath::PrimaryReset(3 | 4) => need(
            window["authorization_sha256"] == PRIMARY_RECOVERY_AUTHORIZATION_SHA256,
            "S18_RECOVERY_AUTHORIZATION_PIN",
        )?,
        _ => (),
    }
    Ok(OperationalWindow {
        parent: parent.clone(),
        parent_sha256: parent_sha256.to_owned(),
        window: Some(window.clone()),
        window_sha256: Some(pin.to_owned()),
        start,
        work,
        end,
        selected_path: Some(selected_path),
    })
}

fn identity(root: &Path) -> Check {
    super::swaps_s09_resident::identity(root)?;
    let input = root.join("identity-input.json");
    save(
        &input,
        &json!({"schema":"cec-swaps-s18-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run("identity", &input, &root.join("identities.json")),
        "S18_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}

fn checked_host_route(
    root: &Path,
    native: &Path,
    binding: &Value,
) -> Check<cec_core::pndr_swaps_s18_binding::Route> {
    let route = ck(
        cec_core::pndr_swaps_s18_binding::route_for_binding(binding),
        "S18_ROUTE_BINDING",
    )?;
    need(
        root.as_os_str() == Path::new(route.root).as_os_str()
            && native.as_os_str() == Path::new(route.root).join("native").as_os_str(),
        "S18_ROUTE_ROOT_AND_NATIVE",
    )?;
    Ok(route)
}

impl Run {
    pub(super) fn s18_route(&self) -> Check<cec_core::pndr_swaps_s18_binding::Route> {
        need(
            self.genesis.ledger().descriptor().swaps_s18_local(),
            "S18_ROUTE_PROFILE",
        )?;
        let permit = self
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .ok_or("S18_ROUTE_AUTHORIZATION")?;
        checked_host_route(&self.root, &self.native, &permit.manifest()["pndr_binding"])
    }

    /// Source owners complete managed intake at the caller's one signed cut,
    /// then stop before the cold reopen. Restored Bob uses the recovered owner
    /// lifecycle; source custody remains forbidden after loss.
    pub(super) fn s18_snapshot(&self, target: u64) -> Check {
        need(self.swaps_s18_journey(), "S18_SNAPSHOT_EXACT_SCOPE")?;
        let n = std::env::var("CEC_SWAPS_S18_OWNER")
            .map_err(|_| "S18_SNAPSHOT_OWNER")?
            .parse::<usize>()
            .map_err(|_| "S18_SNAPSHOT_OWNER")?;
        let label = std::env::var("CEC_SWAPS_S18_LABEL").map_err(|_| "S18_SNAPSHOT_LABEL")?;
        need(
            n < 3
                && super::swaps_s09_resident::valid_label(&label)
                && std::env::var("CEC_SWAPS_S18_HEIGHT")
                    .ok()
                    .and_then(|h| h.parse::<u64>().ok())
                    == Some(target),
            "S18_SNAPSHOT_EXPLICIT_OWNER_CUT",
        )?;
        let restored = n == 1 && self.s18_restored_selected();
        let socket = if restored {
            ck(
                crate::protected_recovered_owner::recovered_socket(&self.s18_restored_owner()),
                "S18_SNAPSHOT_RECOVERED_SOCKET_SCOPE",
            )?
        } else {
            self.owner(n).join("owner.sock")
        };
        need(
            UnixStream::connect(socket).is_err(),
            "S18_SNAPSHOT_OWNER_MUST_BE_STOPPED",
        )?;
        if restored {
            super::swaps_s18_recovered_resident::observe(self, target, &label)?;
        } else {
            self.s09_observe_actor(n, target, &format!("s18-{label}-owner-{n}"))?;
        }
        let config = self.config(n, target, false)?;
        let mut owner = self.published(n, &config)?;
        need(
            owner.root == self.owner(n),
            "S18_SNAPSHOT_ACTUAL_SELECTED_OWNER",
        )?;
        let generation = owner
            .wallet
            .store
            .joint_head()
            .map_err(|_| "S18_SNAPSHOT_CURRENT_HEAD")?
            .publication_authority()
            .ok_or("S18_SNAPSHOT_CURRENT_PUBLICATION_AUTHORITY")?
            .generation();
        need(
            !restored || generation > 0,
            "S18_SNAPSHOT_REQUIRES_ACTUAL_CURRENT_FENCE",
        )?;
        let actual = ck(
            crate::swap_owner::native_context(&owner.view),
            "S18_SNAPSHOT_NATIVE_CONTEXT",
        )?;
        ck(
            owner.wallet.store.audit_swap_owner(),
            "S18_SNAPSHOT_TRADE_CLOSURE",
        )?;
        ck(
            owner.wallet.store.audit_swap_native_context(&actual),
            "S18_SNAPSHOT_TRADE_CONTEXT",
        )?;
        ck(
            crate::wallet_store::pndr_recovery::audit_swap_native_history(
                &mut owner.wallet.store,
                &mut owner.view,
                self.genesis.ledger().descriptor(),
            ),
            "S18_SNAPSHOT_NATIVE_ESCROW_HISTORY",
        )?;
        let ids = ck(
            owner.wallet.store.swap_trade_ids(),
            "S18_SNAPSHOT_TRADE_IDS",
        )?;
        let basename = format!("s18-{label}-reopened-owner-{n}-snapshot.json");
        let snapshot_path = if restored {
            self.swap_result_directory(n).join(&basename)
        } else {
            self.root.join(&basename)
        };
        let projection = self.snapshot_value_with_owner(
            n,
            target,
            &format!("s18-{label}-reopened-owner-{n}"),
            &mut owner,
        )?;
        new_dir(&self.swap_result_directory(n))?;
        save(&snapshot_path, &projection)?;
        save(
            &self
                .swap_result_directory(n)
                .join(format!("state-{label}-{n}.json")),
            &json!({"height":owner.view.height(),"consensus_time":owner.view.consensus_time(),
                "native_context":actual,"disk_reopened":true,"restored":restored,
                "writer_generation":generation,"snapshot":snapshot_path,
                "trade_ids":ids.iter().map(hex::encode).collect::<Vec<_>>(),"trade_closure_audited":true}),
        )
    }

    /// An independently pinned pre-loss cut chooses the trade. Current protected
    /// originals, signed Terms and native notes establish its actual closure.
    pub(super) fn s18_onward_inputs(&self, target: u64) -> Check<Value> {
        fn exact_hash(value: &str) -> Check<Id> {
            let digest = hash(value)?;
            need(
                hex::encode(digest) == value,
                "S18_CANONICAL_FINAL_SELECTION_HASH",
            )?;
            Ok(digest)
        }
        need(
            self.s18_restored_selected(),
            "S18_ONWARD_RECOVERED_OWNER_REQUIRED",
        )?;
        let path = self.root.join("recovery-inputs/final-selection.json");
        let raw = read(&path, 16384)?;
        let selected = std::env::var("CEC_SWAPS_S18_FINAL_SELECTION_SHA256")
            .map_err(|_| "S18_INDEPENDENT_FINAL_SELECTION_PIN")?;
        need(
            <Id>::from(Sha256::digest(&raw)) == exact_hash(&selected)?,
            "S18_FINAL_SELECTION_SHA256",
        )?;
        let selection = ck(
            cec_core::cj::parse_unique(&raw, 16384),
            "S18_FINAL_SELECTION_CODEC",
        )?;
        ck(
            cec_core::cj::exact_fields(
                &selection,
                &[
                    "schema",
                    "root",
                    "terms_digest_hex",
                    "native_checkpoint_hex",
                    "swap_intended_sha256",
                ],
            ),
            "S18_FINAL_SELECTION_FIELDS",
        )?;
        need(
            selection["schema"] == "cec-swaps-s18-final-selection-v1"
                && selection["root"] == json!(self.root),
            "S18_FINAL_SELECTION_SCOPE",
        )?;
        let terms = exact_hash(
            selection["terms_digest_hex"]
                .as_str()
                .ok_or("S18_FINAL_TERMS_DIGEST")?,
        )?;
        let checkpoint = exact_hash(
            selection["native_checkpoint_hex"]
                .as_str()
                .ok_or("S18_FINAL_NATIVE_CHECKPOINT")?,
        )?;
        let intended_hash = exact_hash(
            selection["swap_intended_sha256"]
                .as_str()
                .ok_or("S18_FINAL_SWAP_EXPECTATION")?,
        )?;
        let intended_raw = read(&self.root.join("checkpoints/swap-intended.json"), 262144)?;
        need(
            <Id>::from(Sha256::digest(&intended_raw)) == intended_hash,
            "S18_PRELOSS_SWAP_EXPECTATION_SHA256",
        )?;
        let intended = ck(
            cec_core::cj::parse_unique(&intended_raw, 262144),
            "S18_PRELOSS_SWAP_EXPECTATION",
        )?;
        ck(
            cec_core::cj::exact_fields(
                &intended,
                &["inputs", "selection_digest", "journal", "native_checkpoint"],
            ),
            "S18_PRELOSS_SWAP_EXPECTATION_FIELDS",
        )?;
        need(
            exact_hash(
                intended["native_checkpoint"]
                    .as_str()
                    .ok_or("S18_PRELOSS_NATIVE_CHECKPOINT")?,
            )? == checkpoint,
            "S18_INDEPENDENT_PRELOSS_CHECKPOINT",
        )?;
        let inputs: crate::swap_recovery::CaptureInputs = ck(
            serde_json::from_value(intended["inputs"].clone()),
            "S18_PRELOSS_CAPTURE_INPUTS",
        )?;
        let signed = ck(
            cec_swap_core::nam_terms::SignedTerms::from_canonical(&inputs.signed_terms),
            "S18_PRELOSS_SIGNED_TERMS",
        )?;
        need(
            inputs.backend == crate::swap_recovery::Backend::Bitcoin
                && inputs.role == cec_swap_core::nam_terms::Role::ExternalContributor
                && ck(signed.verify(), "S18_PRELOSS_TERMS_SIGNATURES")? == terms
                && signed.offer.terms.beneficiaries.native_claim == inputs.owner,
            "S18_INDEPENDENT_SELECTED_BOB_TRADE",
        )?;
        let outputs = self.swap_result_directory(1);
        let result: Value = ck(
            serde_json::from_slice(&read(&outputs.join("onward.json"), 32768)?),
            "S18_ONWARD_RESULT",
        )?;
        let claim: Value = ck(
            serde_json::from_slice(&read(&outputs.join("native-claim-financial.json"), 32768)?),
            "S18_ORIGINAL_CLAIM_CAPTURE",
        )?;
        need(
            claim["trade_id"] == hex::encode(inputs.trade),
            "S18_CHECKPOINT_ORIGINAL_CLAIM_TRADE",
        )?;
        let mut result =
            self.swaps_claim_onward_inputs(target, &result, &claim, terms, 29, Some(inputs.owner))?;
        result["preloss_native_checkpoint"] = hex::encode(checkpoint).into();
        result["final_selection_sha256"] = selected.into();
        result["terms_digest"] = hex::encode(terms).into();
        result["retained_bob_fee_change"] = 29.into();
        Ok(result)
    }

    /// Join genuine eligible owner notes to the authenticated initial commitments.
    /// S18 has independent buyer fee capital; S09's zero-buyer/bootstrap claim is
    /// deliberately absent. Validator financial custody belongs to other roots.
    pub(super) fn s18_genesis_inputs(&self, target: u64) -> Check<Value> {
        need(self.swaps_s18_journey(), "S18_GENESIS_SCOPE")?;
        let genesis = self.genesis.ledger().descriptor().nam_genesis();
        let mut selected = serde_json::Map::new();
        for (index, name, expected) in [
            (0, "alice", vec![1000]),
            (1, "bob", vec![30]),
            (2, "carol", vec![30, 40]),
        ] {
            let mut owner = self.published(index, &self.config(index, target, false)?)?;
            let notes = ck(owner.wallet.store.nam_notes(None, 128), "S18_GENESIS_NOTES")?;
            let mut rows = Vec::new();
            for note in notes {
                let opening = ck(note.opening(), "S18_GENESIS_OPENING")?;
                need(
                    opening.asset == cec_nam::note::NATIVE,
                    "S18_NATIVE_ACTOR_STOCK_ONLY",
                )?;
                ck(
                    owner.wallet.pndr_eligible(&mut owner.view, note.nullifier),
                    "S18_INITIAL_NOTE_ELIGIBLE",
                )?;
                need(
                    genesis
                        .commitments()
                        .get(note.position as usize)
                        .map(|c| c.bytes())
                        == Some(note.commitment),
                    "S18_AUTHENTICATED_GENESIS_COMMITMENT",
                )?;
                rows.push((opening.amount, note.nullifier, note.commitment));
            }
            rows.sort();
            need(
                rows.iter().map(|r| r.0).collect::<Vec<_>>() == expected,
                "S18_EXACT_INITIAL_ACTOR_INVENTORY",
            )?;
            selected.insert(name.into(), json!(rows.iter().map(|(amount,nf,cm)|
                json!({"amount":amount,"nullifier":hex::encode(nf),"commitment":hex::encode(cm)})).collect::<Vec<_>>()));
        }
        selected.insert("selected_initial_atoms".into(), 1100.into());
        selected.insert(
            "genesis_issued".into(),
            genesis
                .allocations()
                .native()
                .genesis_issued
                .to_string()
                .into(),
        );
        Ok(Value::Object(selected))
    }
}

#[test]
fn s18_host_routes_authenticate_binding_and_keep_r3_authority_pending() {
    use cec_core::pndr_swaps_s18_binding::{FRESH_R3, PRIMARY, ROLES, abi};
    let binding = |route: cec_core::pndr_swaps_s18_binding::Route| {
        let owners = [
            ("alice", "p"),
            ("bob", "q"),
            ("carol", "r"),
            ("validator3", "validator3"),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (owner, role))| {
            json!({
                "owner":owner,"owner_key_hex":hex::encode([if i==3 {7} else {i as u8+1};32]),
                "owner_root":format!("{}/w/{role}/account",route.root),
                "endpoint_root":format!("{}/{role}",route.root)
            })
        })
        .collect::<Vec<_>>();
        json!({
            "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "validator_keys_hex":([4u8,5,6,7]).map(|i|hex::encode([i;32])),
            "owners": owners,
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),json!({
                "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)
            }))).collect::<serde_json::Map<_,_>>()
        })
    };
    for (selected, other) in [(PRIMARY, FRESH_R3), (FRESH_R3, PRIMARY)] {
        let value = binding(selected);
        let root = Path::new(selected.root);
        assert_eq!(
            checked_host_route(root, &root.join("native"), &value).unwrap(),
            selected
        );
        assert!(checked_host_route(Path::new(other.root), &root.join("native"), &value).is_err());
        assert!(checked_host_route(root, &Path::new(other.root).join("native"), &value).is_err());
        assert!(checked_host_route(&root.join("."), &root.join("native"), &value).is_err());
        let mut crossed = value;
        crossed["owners"][1]["owner_root"] = json!(format!("{}/w/q/account", other.root));
        assert!(checked_host_route(root, &root.join("native"), &crossed).is_err());
    }
    assert_eq!(
        checked_operational_route(Path::new(PRIMARY.root), None, Vec::new()).unwrap(),
        PRIMARY
    );
    assert_eq!(
        checked_operational_route(Path::new(FRESH_R3.root), None, Vec::new()).unwrap_err(),
        "S18_FRESH_R3_AUTHORITY_PENDING"
    );
    // A future pin edit alone must not enable a reader that has not been reviewed.
    assert_eq!(
        checked_operational_route(Path::new(FRESH_R3.root), Some(&"ab".repeat(32)), Vec::new())
            .unwrap_err(),
        "S18_FRESH_R3_AUTHORITY_READER_REQUIRED"
    );
    for name in [
        "CEC_SWAPS_S18_WINDOW_PATH",
        "CEC_SWAPS_S18_WINDOW_SHA256",
        "CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_PATH",
        "CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_SHA256",
        "CEC_SWAPS_S18_CONTINUATION_SEQUENCE",
    ] {
        assert_eq!(
            checked_operational_route(Path::new(FRESH_R3.root), None, [name.into()]).unwrap_err(),
            "S18_FRESH_R3_NO_R2_CONTINUATION_AUTHORITY"
        );
        assert_eq!(
            checked_operational_route(Path::new(PRIMARY.root), None, [name.into()]).unwrap(),
            PRIMARY
        );
    }
}

#[test]
fn operational_window_families_keep_exact_paths_and_bounds() {
    let root = Path::new(cec_core::pndr_swaps_s18_binding::RUN_ROOT);
    let digest = "ab".repeat(32);
    let start = 100u64;
    let base = json!({"schema":"cec-swaps-s18-operational-window-v1","root":root,
        "parent_sha256":digest,"authorization_sha256":"cd".repeat(32),"boot_id":"boot",
        "first_sequence":6,"maximum_continuations":10,"started_monotonic_ns":start,
        "started_unix_seconds":1,"deadline_monotonic_ns":start+28_800_000_000_000,
        "work_deadline_monotonic_ns":start+27_000_000_000_000,
        "budget_seconds":28800,"cleanup_reserve_seconds":1800,"first_selection_sha256":"ef".repeat(32)});
    for (ordinal, first, maximum) in [(2, 6, 10), (3, 11, 20), (4, 20, 20)] {
        let mut window = base.clone();
        window["first_sequence"] = json!(first);
        window["maximum_continuations"] = json!(maximum);
        assert_eq!(
            checked_window_path(
                root,
                &root.join(format!("continuations/window-{ordinal:04}.json"))
            )
            .unwrap(),
            WindowPath::Renewal(ordinal)
        );
        checked_window_family(WindowPath::Renewal(ordinal), &window).unwrap();
        assert_eq!(
            checked_window_bounds(&window, &digest, "boot").unwrap(),
            (
                start,
                start + 27_000_000_000_000,
                start + 28_800_000_000_000
            )
        );
    }
    let mut primary = base.clone();
    primary["first_sequence"] = json!(8);
    let primary_path = root.join("primary-continuations/window-0002.json");
    assert_eq!(
        checked_window_path(root, &primary_path).unwrap(),
        WindowPath::PrimaryReset(2)
    );
    checked_window_bounds(&primary, &digest, "boot").unwrap();
    checked_window_family(WindowPath::PrimaryReset(2), &primary).unwrap();
    assert!(checked_window_family(WindowPath::Renewal(2), &primary).is_err());
    assert!(checked_window_family(WindowPath::Renewal(3), &primary).is_err());
    assert!(checked_window_family(WindowPath::PrimaryReset(2), &base).is_err());
    let authorization = json!({
        "schema":"cec-swaps-s18-primary-operational-reset-authorization-v1",
        "root":root,"parent_sha256":digest,
        "attempt_authorization_sha256":"bd9f087c4f2ba9966fef858633c3fb49a2b84b495b62cc6b991a8df87443c314",
        "first_sequence":8,"maximum_combined_attempts":10,"remaining_attempts":3,
        "budget_seconds":28800,"cleanup_reserve_seconds":1800,
        "authority_answer":"Start a new operational window",
        "supersedes_only":"no_deadline_reset_for_operational_stop",
        "native_clock_origin_unchanged":true,"no_new_funds_or_credentials":true,
        "original_grants_and_parent_unchanged":true,"terms_fees_service_limits_unchanged":true,
        "previous_window_sha256":"cd".repeat(32),"recorded_monotonic_ns":1});
    checked_primary_window_authorization(&authorization, &digest, start).unwrap();
    assert!(checked_primary_window_authorization(&authorization, &"00".repeat(32), start).is_err());
    let recovery = json!({
        "schema":"cec-swaps-s18-post-fence-continuation-authorization-v1",
        "root":root,"original_parent_sha256":digest,
        "first_sequence":11,"maximum_combined_attempts":20,"additional_attempts":10,
        "additional_deadline_resets":2,"maximum_operational_window_sequence":4,
        "budget_seconds":28800,"cleanup_reserve_seconds":1800,
        "previous_recovery_authorization_sha256":"bd9f087c4f2ba9966fef858633c3fb49a2b84b495b62cc6b991a8df87443c314",
        "authority_message":"I authorize 10 more attempts and 2 deadline resets.",
        "additional_constraints":{"no_new_payment_or_credential":true,"no_second_fence":true,
            "operational_resets_only":true,"original_clock_origin_terms_fees_services_limits_unchanged":true,
            "owning_locked_reconciliation_required":true,"preserve_uncertain_history_publication":true},
        "recorded_monotonic_ns":start-1,
        "current_operational_window":{"path":primary_path,"sha256":"ef".repeat(32)}});
    let mut inventory_data = recovery.clone();
    let timestamp = 1_790_000_000_000_000_001u64;
    inventory_data["restored_destination_inventory"] = json!({"restored/master/data":{
        "mtime_ns":timestamp,"ctime_ns":timestamp+1}});
    let decoded =
        recovery_authorization_metadata(&serde_json::to_vec(&inventory_data).unwrap()).unwrap();
    assert_eq!(decoded, inventory_data);
    assert_eq!(
        decoded["restored_destination_inventory"]["restored/master/data"]["mtime_ns"].as_u64(),
        Some(timestamp)
    );
    checked_recovery_authorization(&decoded, &digest, 11).unwrap();
    for sequence in [11, 20] {
        checked_recovery_authorization(&recovery, &digest, sequence).unwrap();
    }
    for sequence in [0, 10, 21] {
        assert!(checked_recovery_authorization(&recovery, &digest, sequence).is_err());
    }
    checked_recovery_window(
        root,
        WindowPath::PrimaryReset(2),
        &primary,
        &"ef".repeat(32),
        &recovery,
        11,
    )
    .unwrap();
    assert!(
        checked_recovery_window(
            root,
            WindowPath::PrimaryReset(2),
            &primary,
            &"00".repeat(32),
            &recovery,
            11
        )
        .is_err()
    );
    for ordinal in [3, 4] {
        let selected = WindowPath::PrimaryReset(ordinal);
        assert_eq!(
            checked_window_path(
                root,
                &root.join(format!("primary-continuations/window-{ordinal:04}.json"))
            )
            .unwrap(),
            selected
        );
        let mut next = base.clone();
        next["first_sequence"] = json!(11);
        next["maximum_continuations"] = json!(20);
        next["authorization_sha256"] = json!(PRIMARY_RECOVERY_AUTHORIZATION_SHA256);
        checked_window_bounds(&next, &digest, "boot").unwrap();
        checked_window_family(selected, &next).unwrap();
        checked_recovery_window(root, selected, &next, &"ef".repeat(32), &recovery, 11).unwrap();
        next["first_sequence"] = json!(20);
        assert!(
            checked_recovery_window(root, selected, &next, &"ef".repeat(32), &recovery, 11)
                .is_err()
        );
        checked_recovery_window(root, selected, &next, &"ef".repeat(32), &recovery, 20).unwrap();
        next["authorization_sha256"] = json!("00".repeat(32));
        assert!(
            checked_recovery_window(root, selected, &next, &"ef".repeat(32), &recovery, 20)
                .is_err()
        );
    }
    assert!(checked_recovery_authorization(&recovery, &"00".repeat(32), 11).is_err());
    for (field, value) in [
        ("first_sequence", json!(10)),
        ("maximum_combined_attempts", json!(21)),
        ("additional_deadline_resets", json!(3)),
        ("maximum_operational_window_sequence", json!(5)),
        (
            "previous_recovery_authorization_sha256",
            json!("00".repeat(32)),
        ),
    ] {
        let mut changed = recovery.clone();
        changed[field] = value;
        assert!(checked_recovery_authorization(&changed, &digest, 11).is_err());
    }
    let mut changed = recovery.clone();
    changed["additional_constraints"]["no_second_fence"] = json!(false);
    assert!(checked_recovery_authorization(&changed, &digest, 11).is_err());
    for (field, value) in [
        ("attempt_authorization_sha256", json!("00".repeat(32))),
        ("first_sequence", json!(9)),
        ("maximum_combined_attempts", json!(11)),
        ("remaining_attempts", json!(4)),
        ("recorded_monotonic_ns", json!(start + 1)),
        ("native_clock_origin_unchanged", json!(false)),
        ("no_new_funds_or_credentials", json!(false)),
        ("original_grants_and_parent_unchanged", json!(false)),
        ("terms_fees_service_limits_unchanged", json!(false)),
    ] {
        let mut changed = authorization.clone();
        changed[field] = value;
        assert!(checked_primary_window_authorization(&changed, &digest, start).is_err());
    }
    for (first, maximum) in [(6, 20), (8, 20), (10, 20), (11, 10), (21, 20)] {
        let mut window = base.clone();
        window["first_sequence"] = json!(first);
        window["maximum_continuations"] = json!(maximum);
        assert!(checked_window_bounds(&window, &digest, "boot").is_err());
    }
    for (field, value) in [
        ("budget_seconds", json!(28801)),
        ("cleanup_reserve_seconds", json!(0)),
        ("started_monotonic_ns", json!(u64::MAX)),
        ("unexpected", json!(true)),
    ] {
        let mut window = base.clone();
        window[field] = value;
        assert!(checked_window_bounds(&window, &digest, "boot").is_err());
    }
    assert!(checked_window_bounds(&base, &"00".repeat(32), "boot").is_err());
    assert!(checked_window_bounds(&base, &digest, "other-boot").is_err());
    for path in [
        root.join("continuations/window-0001.json"),
        root.join("continuations/window-0005.json"),
        root.join("continuations/./window-0003.json"),
        root.join("primary-continuations/window-0001.json"),
        root.join("primary-continuations/window-0005.json"),
        root.join("primary-continuations/./window-0002.json"),
        root.with_file_name("r1")
            .join("primary-continuations/window-0002.json"),
        root.with_file_name("r1")
            .join("continuations/window-0003.json"),
    ] {
        assert!(checked_window_path(root, &path).is_err());
    }
}

#[test]
#[ignore = "read-only exact-r2 operational-window/grant metadata preflight; requires owner-selected environment"]
fn actual_swaps_s18_post_fence_window_metadata_preflight() {
    let root = Path::new(cec_core::pndr_swaps_s18_binding::RUN_ROOT);
    assert_eq!(
        std::env::var("CEC_SWAPS_S18_CONTINUATION_SEQUENCE").unwrap(),
        "12"
    );
    let selected =
        operational_window(root).expect("exact pinned full grant and old window authority");
    assert_eq!(selected.selected_path, Some(WindowPath::PrimaryReset(2)));
    assert!(selected.primary_schedule());
    let window = selected.window.as_ref().unwrap();
    assert_eq!(window["first_sequence"], 8);
    assert_eq!(window["maximum_continuations"], 10);
    assert_eq!(
        selected.parent_sha256,
        window["parent_sha256"].as_str().unwrap()
    );
    // The factory has already read/hash-checked/decoded the full grant and its
    // old window authority; do not reread the inventory merely to restate it.
}

#[test]
#[ignore = "read-only exact S18 public genesis/profile fixture; no wallet state or services"]
fn authenticated_s18_backend_staking_configuration_contract() {
    let root = Path::new(cec_core::pndr_swaps_s18_binding::RUN_ROOT);
    let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", root);
    // Run::load authenticates the original public engine/profile/permit and
    // worker selections. It never opens a selected owner or financial store.
    let run = Run::load().expect("S18_AUTHENTICATED_PUBLIC_GENESIS");
    let descriptor = run.genesis.ledger().descriptor();
    assert!(descriptor.swaps_s18_local());
    assert!(crate::pndr_owner_backend::requires_staking_config(
        descriptor
    ));
    crate::pndr_owner_backend::check_staking_configuration(descriptor, true).unwrap();
    assert!(matches!(
        crate::pndr_owner_backend::check_staking_configuration(descriptor, false),
        Err(crate::WalletError::Network)
    ));
}

#[test]
#[ignore = "exact S18 controller, matching artifacts and actual native/Core services required"]
fn native_swaps_s18_phase() {
    let result = (|| -> Check {
        // Only this selected owner consumes the inherited scheduling channel.
        // Genesis/history loading may spawn helpers before the later handoff.
        if let Ok(fd) = std::env::var("CEC_NAM_NATIVE_READY_FD") {
            native_ready_fd_cloexec(fd.parse().map_err(|_| "NATIVE_READY_FD")?)?;
        }
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S18_ROOT").ok_or("S18_ROOT")?);
        need(
            cec_core::pndr_swaps_s18_binding::is_fixture_root(&root),
            "S18_EXACT_ROOT",
        )?;
        ck(
            crate::pndr_owner_backend::bitcoin::seal_inherited_core_process_descriptors(),
            "S18_EARLY_CORE_DESCRIPTOR_SEAL",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_SWAPS_S18_PHASE").map_err(|_| "S18_PHASE")?;
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(
            run.swaps_s18_journey()
                && run.genesis.ledger().descriptor().swaps_s18_local()
                && run
                    .genesis
                    .ledger()
                    .staking()
                    .ok_or("S18_STAKING")?
                    .config()
                    .epoch_blocks()
                    == 5,
            "S18_AUTHENTICATED_PROFILE_AND_FIVE_BLOCK_EPOCH",
        )?;
        if phase == "validate-profile" {
            return Ok(());
        }
        let window = operational_window(&root)?;
        if phase != "retain-services" {
            let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
            need(
                unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                    && clock.tv_sec >= 0
                    && clock.tv_nsec >= 0,
                "S18_WINDOW_CURRENT_CLOCK",
            )?;
            let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
            let phase_end = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
                .map_err(|_| "S18_WINDOW_PHASE_DEADLINE")?
                .parse::<u128>()
                .map_err(|_| "S18_WINDOW_PHASE_DEADLINE")?;
            need(
                u128::from(window.start) <= now
                    && now < phase_end
                    && phase_end <= u128::from(window.work),
                "S18_WINDOW_WORK_BOUND",
            )?;
        }
        let target = std::env::var("CEC_SWAPS_S18_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S18_HEIGHT")?;
        match phase.as_str() {
            "native-context" => save(
                &root.join("native-context.json"),
                &ck(
                    crate::swap_owner::native_context_for_descriptor(
                        run.genesis.ledger().descriptor(),
                    ),
                    "S18_NATIVE_CONTEXT",
                )?,
            ),
            "create" => run.create(),
            "continue-create" => run.s18_continue_create(),
            "prepare-retention" => super::swaps_s18_retention::prepare_offline(&run),
            "restore-retained-services" => super::swaps_s18_retention::restore(&run),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "config" => {
                let n = std::env::var("CEC_SWAPS_S18_OWNER")
                    .map_err(|_| "S18_OWNER")?
                    .parse::<usize>()
                    .map_err(|_| "S18_OWNER")?;
                need(n < run.protected_owner_count(), "S18_OWNER_SCOPE")?;
                save(
                    &root.join(format!("owner-{n}-config.json")),
                    &run.config(n, target, false)?,
                )
            }
            "trade-requests" => run.s09_trade_requests(target),
            "genesis-inputs" => save(
                &root.join("genesis-inputs.json"),
                &run.s18_genesis_inputs(target)?,
            ),
            "onward-inputs" => save(
                &run.swap_result_directory(1).join("onward-inputs.json"),
                &run.s18_onward_inputs(target)?,
            ),
            "capture-command" => {
                let path = PathBuf::from(
                    std::env::var_os("CEC_SWAPS_S18_REQUEST").ok_or("S18_CAPTURE_REQUEST")?,
                );
                let request: Value = ck(
                    serde_json::from_slice(&read(&path, 65536)?),
                    "S18_CAPTURE_REQUEST",
                )?;
                let label = request["label"].as_str().ok_or("S18_CAPTURE_LABEL")?;
                need(
                    !label.is_empty()
                        && label.len() <= 80
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                    "S18_CAPTURE_LABEL",
                )?;
                let owner = request["owner"]
                    .as_u64()
                    .filter(|n| *n < 3)
                    .ok_or("S18_CAPTURE_OWNER")? as usize;
                need(
                    path == root
                        .join(if run.s18_restored_selected() {
                            "recovery-inputs/requests"
                        } else {
                            "requests"
                        })
                        .join(format!("{label}.json"))
                        && request["schema"] == "cec-swaps-s18-capture-v1",
                    "S18_CAPTURE_SCOPE",
                )?;
                run.swaps_command_capture(
                    owner,
                    target,
                    label,
                    request["command"].as_str().ok_or("S18_CAPTURE_COMMAND")?,
                    request.get("native_observation"),
                )
            }
            "snapshot" => run.s18_snapshot(target),
            "retain-services" => super::swaps_s18_retention::retain(&run),
            // No legacy one-shot financial actor or S09 exception controller.
            "resident-bob" if run.s18_restored_selected() => {
                super::swaps_s18_recovered_resident::run(&run, target)
            }
            "service-bootstrap"
            | "resident-alice"
            | "resident-bob"
            | "resident-carol"
            | "resident-validator3" => super::swaps_s09_resident::dispatch(&run, &phase, target),
            "capture-native-master" | "import-native-master" | "activate-native-master" => {
                super::swaps_s18_master::dispatch(&run, &phase, target)
            }
            "dpos-prepare" | "dpos-prepare-exit" | "dpos-submit" | "dpos-capture" => {
                super::swaps_s18_dpos::dispatch(&run, &phase, target)
            }
            _ => super::swaps_s18_recovery::dispatch(&run, &phase, target),
        }
    })();
    if let Err(class) = &result {
        eprintln!("SWAPS_S18_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "SWAPS_S18_PHASE_FAILED");
    println!("SWAPS_S18_PHASE_PASS");
}
