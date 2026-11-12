//! Exact S08 operational successor. Static history and live effect authority
//! deliberately use separate checks; the consumed predecessor is never reset.
use super::*;
use crate::wallet_store::pndr_workflow_store::{
    OPERATIONAL_BASE_PIN_SHA256, OPERATIONAL_BASE_QUERY_SHA256, OperationalClaimCompletion,
    OperationalEffectLease,
};
use cec_core::pndr_swaps_s08_extension::{
    DECISION_SHA256, RUN_ROOT, VerifiedOperationalClock, VerifiedOperationalExtension,
};

pub(super) const LEASE_PIN: &str = "swap-s08-operational-effect-lease-r8.json";
const LEASE_QUERY: &str = "s08-operational-extension-query-r8.json";
const LEASE_SELECTION: &str = "s08-operational-extension-selection-r8.json";
const LEASE_CLOCK: &str = "s08-operational-extension-started-r8.json";
const PRIOR_SELECTION: &str = "s08-operational-extension-selection-r7.json";
const PRIOR_CLOCK: &str = "s08-operational-extension-started-r7.json";
pub(super) const PIN: &str = "swap-s08-operational-extension.json";
const PERMIT: &str = "s08-operational-extension-permit.json";
const SUCCESSOR_PERMIT: &str = "s08-operational-extension-run5-permit.json";
const SELECTION: &str = "s08-operational-extension-selection-r4.json";
const CLOCK: &str = "s08-operational-extension-started-r4.json";
const QUERY: &str = "s08-operational-extension-query.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionSelection {
    schema: String,
    root: PathBuf,
    owner_decision_sha256: String,
    permit: PinnedFile,
    roles: PinnedFile,
    node: PinnedFile,
    generator: PinnedFile,
    source_head: String,
    stopped_reconciliation_sha256: String,
}

pub(crate) struct SelectedOperationalRuntime {
    pub(crate) permit: VerifiedOperationalExtension,
    pub(crate) clock: Option<VerifiedOperationalClock>,
    permit_pin: PinnedFile,
    selection_pin: PinnedFile,
    clock_pin: Option<PinnedFile>,
}
impl SelectedOperationalRuntime {
    pub(crate) fn is_effect_lease(&self) -> bool {
        self.selection_pin.path.ends_with(LEASE_SELECTION)
    }
    pub(crate) fn selection_path(&self) -> &Path {
        &self.selection_pin.path
    }
    pub(crate) fn roles_path(&self) -> PathBuf {
        Path::new(RUN_ROOT).join(if self.is_effect_lease() {
            "s08-operational-extension-roles-r8.json"
        } else {
            "s08-operational-extension-roles-r4.json"
        })
    }
    pub(crate) fn selection_digest(&self) -> Result<Id> {
        full_id(&self.selection_pin.sha256_hex)
    }
}

fn private_pin(path: PathBuf) -> Result<(PinnedFile, Vec<u8>)> {
    let bytes = crate::secret_store::read_private(&path, 262144)?;
    let pin = PinnedFile {
        path,
        sha256_hex: digest(&bytes),
    };
    // Canonical paths, ownership, permissions and the bytes are checked together.
    pin.private_bytes(262144)
        .map_err(|_| WalletError::Artifact)?;
    Ok((pin, bytes))
}

/// This loader does not require a live clock: expired history remains readable.
/// An absent clock can never supply effect authority.
pub(crate) fn load_selected_operational_runtime() -> Result<Option<SelectedOperationalRuntime>> {
    let root = Path::new(RUN_ROOT);
    let names = [
        ("CEC_SWAPS_S08_OPERATIONAL_EXTENSION", PERMIT),
        ("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION", SELECTION),
        ("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK", CLOCK),
    ];
    if names
        .iter()
        .all(|(name, _)| std::env::var_os(name).is_none())
    {
        return Ok(None);
    }
    let effect_lease = std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION").as_deref()
        == Some(root.join(LEASE_SELECTION).as_os_str());
    let selection_file = if effect_lease {
        LEASE_SELECTION
    } else {
        SELECTION
    };
    let clock_file = if effect_lease { LEASE_CLOCK } else { CLOCK };
    for (name, file) in [
        (
            names[0].0,
            if effect_lease {
                SUCCESSOR_PERMIT
            } else {
                PERMIT
            },
        ),
        (names[1].0, selection_file),
        (names[2].0, clock_file),
    ] {
        require(std::env::var_os(name).as_deref() == Some(root.join(file).as_os_str()))?;
    }
    load_operational_runtime_files(selection_file, clock_file).map(Some)
}
fn load_operational_runtime_files(
    selection_file: &str,
    clock_file: &str,
) -> Result<SelectedOperationalRuntime> {
    let root = Path::new(RUN_ROOT);
    let (permit_pin, raw) = private_pin(root.join(if selection_file == LEASE_SELECTION {
        SUCCESSOR_PERMIT
    } else {
        PERMIT
    }))?;
    let permit =
        VerifiedOperationalExtension::verify(&raw).map_err(|_| WalletError::RecoveryGuarded)?;
    let (selection_pin, raw) = private_pin(root.join(selection_file))?;
    let selection: ExecutionSelection =
        serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    require(
        selection.schema == "cec-swaps-s08-operational-extension-selection-v1"
            && selection.root == root
            && selection.owner_decision_sha256 == DECISION_SHA256
            && same_pin(&selection.permit, &permit_pin)
            && selection.source_head.len() == 40
            && selection.source_head.bytes().all(|b| b.is_ascii_hexdigit())
            && full_id(&selection.stopped_reconciliation_sha256)? != [0; 32],
    )?;
    // Executable identities are checked by managed startup. Here their selected
    // identities remain bound by the immutable selection and clock, not rehashed
    // across each independent publication/effect boundary.
    for pin in [&selection.roles, &selection.node, &selection.generator] {
        require(
            pin.path.is_absolute()
                && !pin.path.components().any(|p| {
                    matches!(
                        p,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
                && full_id(&pin.sha256_hex)? != [0; 32],
        )?;
    }
    let roles_file = match selection_file {
        LEASE_SELECTION => "s08-operational-extension-roles-r8.json",
        PRIOR_SELECTION => "s08-operational-extension-roles-r7.json",
        SELECTION => "s08-operational-extension-roles-r4.json",
        _ => return Err(WalletError::RecoveryGuarded),
    };
    require(selection.roles.path == root.join(roles_file))?;
    selection
        .roles
        .private_bytes(262144)
        .map_err(|_| WalletError::Artifact)?;
    let (clock_pin, clock) = match std::fs::symlink_metadata(root.join(clock_file)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(_) => return Err(WalletError::Artifact),
        Ok(_) => {
            let (pin, raw) = private_pin(root.join(clock_file))?;
            let clock = permit
                .verify_clock_binding(&raw, full_id(&selection_pin.sha256_hex)?)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            (Some(pin), Some(clock))
        }
    };
    Ok(SelectedOperationalRuntime {
        permit,
        clock,
        permit_pin,
        selection_pin,
        clock_pin,
    })
}

fn same_pin(a: &PinnedFile, b: &PinnedFile) -> bool {
    a.path == b.path && a.sha256_hex == b.sha256_hex
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationalSelection {
    schema: String,
    clock: PinnedFile,
    query: PinnedFile,
    permit: PinnedFile,
    execution_selection: PinnedFile,
    predecessor_used: PinnedFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationalQuery {
    schema: String,
    original_command_id: String,
    native_command_hex: String,
    trade_id_hex: String,
    transaction_id_hex: String,
    candidate_sha256: String,
    proof_sha256: String,
    supplement_sha256: String,
    selection_sha256: String,
    operational_extension_identity: String,
    predecessor_consumed_marker_sha256: String,
    initial_protection: bool,
    signed_stage_verified: bool,
    retained_time_installed: bool,
    financial_command_issued: bool,
    completion_authority: crate::swap_monitor::CompletionGrant,
    observation: serde_json::Value,
    #[serde(default)]
    base_operational_completion_digest: Option<String>,
    #[serde(default)]
    base_pin_sha256: Option<String>,
    #[serde(default)]
    base_query_sha256: Option<String>,
    #[serde(default)]
    effect_lease_digest: Option<String>,
    #[serde(default)]
    master_authorization_sha256: Option<String>,
    #[serde(default)]
    run_ordinal: Option<u8>,
    #[serde(default)]
    predecessor_effect_lease_digest: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseSelection {
    schema: String,
    base_pin: PinnedFile,
    base_query: PinnedFile,
    clock: PinnedFile,
    query: PinnedFile,
    permit: PinnedFile,
    execution_selection: PinnedFile,
}

pub(crate) struct OperationalS08 {
    selected: OperationalSelection,
    pin: PinnedFile,
    base_pin: PinnedFile,
    lease: Option<LeaseSelection>,
    pub(super) deadline: Instant,
    used: bool,
    consumed_row: Option<Id>,
}
impl OperationalS08 {
    pub(super) fn load(
        config: &OwnerRuntimeConfig,
        owner: &Path,
        pin: &PinnedFile,
    ) -> Result<Self> {
        let data = owner.join("restored/data");
        require(
            config.owner_root == owner
                && config.wallet_directory == data
                && config.restored_indexed_directory.as_ref() == Some(&data)
                && config.keyring_directory == owner.join("restored/keyring")
                && matches!(
                    config.open_mode,
                    crate::pndr_owner_runtime::OpenMode::Published
                )
                && local_release(&config.release)
                && config.swap_fund_continuation.is_none(),
        )?;
        let raw = pin
            .private_bytes(32768)
            .map_err(|_| WalletError::Artifact)?;
        let lease: Option<LeaseSelection> = if pin.path == owner.join(LEASE_PIN) {
            Some(serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?)
        } else {
            None
        };
        let base_pin = lease
            .as_ref()
            .map_or_else(|| pin.clone(), |s| s.base_pin.clone());
        let selected = serde_json::from_slice(
            &base_pin
                .private_bytes(32768)
                .map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        let mut result = Self {
            selected,
            pin: pin.clone(),
            base_pin,
            lease,
            deadline: Instant::now(),
            used: false,
            consumed_row: None,
        };
        let (runtime, _) = result.check_files()?;
        let clock = runtime.clock.clone().ok_or(WalletError::RecoveryGuarded)?;
        clock
            .check_live(&runtime.permit)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let wire: serde_json::Value =
            serde_json::from_slice(clock.canonical_bytes()).map_err(|_| WalletError::Artifact)?;
        result.deadline = original_deadline(
            wire["action_deadline_monotonic_ns"]
                .as_u64()
                .ok_or(WalletError::Artifact)?,
            monotonic_ns()?,
            Instant::now(),
        )?;
        Ok(result)
    }

    fn check_files(
        &self,
    ) -> Result<(
        SelectedOperationalRuntime,
        crate::swap_monitor::CompletionGrant,
    )> {
        let root = Path::new(RUN_ROOT);
        let owner = Path::new(cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT);
        let s = &self.selected;
        require(
            s.schema == "cec-swaps-s08-operational-extension-pin-v1"
                && self.base_pin.path == owner.join(PIN)
                && s.clock.path == root.join(CLOCK)
                && s.query.path == root.join(QUERY)
                && s.permit.path == root.join(PERMIT)
                && s.execution_selection.path == root.join(SELECTION)
                && s.predecessor_used.path == owner.join(S08_HANDOVER_PIN).with_extension("used"),
        )?;
        self.pin
            .private_bytes(32768)
            .map_err(|_| WalletError::Artifact)?;
        self.base_pin
            .private_bytes(32768)
            .map_err(|_| WalletError::Artifact)?;
        let runtime = load_operational_runtime_files(SELECTION, CLOCK)?;
        require(
            same_pin(&s.permit, &runtime.permit_pin)
                && same_pin(&s.execution_selection, &runtime.selection_pin)
                && runtime
                    .clock_pin
                    .as_ref()
                    .is_some_and(|pin| same_pin(&s.clock, pin)),
        )?;
        let claim = runtime.permit.original_claim();
        require(full_id(&s.predecessor_used.sha256_hex)? == claim.consumed_marker_sha256)?;
        let marker = s
            .predecessor_used
            .private_bytes(4096)
            .map_err(|_| WalletError::Artifact)?;
        require(marker.as_slice() == hex::encode(claim.consumed_pin_sha256).as_bytes())?;
        let query: OperationalQuery = serde_json::from_slice(
            &s.query
                .private_bytes(32768)
                .map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        require(
            query.schema == "cec-swaps-s08-operational-extension-query-v1"
                && query.original_command_id == hex::encode(claim.command)
                && query.native_command_hex == hex::encode(claim.native_command)
                && query.trade_id_hex == hex::encode(claim.trade)
                && query.transaction_id_hex == hex::encode(claim.transaction)
                && query.candidate_sha256 == hex::encode(claim.candidate_sha256)
                && query.proof_sha256 == hex::encode(claim.proof_sha256)
                && query.supplement_sha256 == s.clock.sha256_hex
                && query.selection_sha256 == s.execution_selection.sha256_hex
                && query.operational_extension_identity == hex::encode(runtime.permit.identity())
                && query.predecessor_consumed_marker_sha256 == s.predecessor_used.sha256_hex
                && query.initial_protection
                && query.signed_stage_verified
                && query.retained_time_installed
                && !query.financial_command_issued
                && query.observation.is_object(),
        )?;
        // Observation is controller DATA, never permission. The separately
        // typed grant is matched to the actual current row at every live edge.
        let active = load_selected_operational_runtime()?.ok_or(WalletError::RecoveryGuarded)?;
        if let Some(lease) = &self.lease {
            require(
                lease.schema == "cec-swaps-s08-operational-effect-lease-pin-v1"
                    && self.pin.path == owner.join(LEASE_PIN)
                    && same_pin(&lease.base_pin, &self.base_pin)
                    && same_pin(&lease.base_query, &s.query)
                    && same_pin(&lease.permit, &active.permit_pin)
                    && same_pin(&lease.execution_selection, &active.selection_pin)
                    && active
                        .clock_pin
                        .as_ref()
                        .is_some_and(|pin| same_pin(&lease.clock, pin))
                    && lease.query.path == root.join(LEASE_QUERY)
                    && active.is_effect_lease()
                    && active.permit.is_successor_of(&runtime.permit)
                    && self.base_pin.sha256_hex == OPERATIONAL_BASE_PIN_SHA256
                    && s.query.sha256_hex == OPERATIONAL_BASE_QUERY_SHA256,
            )?;
            let clock = active.clock.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            let prior = load_operational_runtime_files(PRIOR_SELECTION, PRIOR_CLOCK)?;
            let prior_clock = prior.clock.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            require(
                hex::encode(prior_clock.clock_sha256())
                    == cec_core::pndr_swaps_s08_extension::RUN5_PREDECESSOR_CLOCK_SHA256,
            )?;
            clock
                .check_successor_of(prior_clock)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let next: OperationalQuery = serde_json::from_slice(
                &lease
                    .query
                    .private_bytes(32768)
                    .map_err(|_| WalletError::Artifact)?,
            )
            .map_err(|_| WalletError::Artifact)?;
            require(
                next.schema == query.schema
                    && next.original_command_id == query.original_command_id
                    && next.native_command_hex == query.native_command_hex
                    && next.trade_id_hex == query.trade_id_hex
                    && next.transaction_id_hex == query.transaction_id_hex
                    && next.candidate_sha256 == query.candidate_sha256
                    && next.proof_sha256 == query.proof_sha256
                    && next.initial_protection
                    && next.signed_stage_verified
                    && next.retained_time_installed
                    && !next.financial_command_issued
                    && next.observation.is_object()
                    && next.operational_extension_identity == hex::encode(active.permit.identity())
                    && next.predecessor_consumed_marker_sha256
                        == query.predecessor_consumed_marker_sha256
                    && next.supplement_sha256 == lease.clock.sha256_hex
                    && next.selection_sha256 == lease.execution_selection.sha256_hex
                    && next.base_pin_sha256.as_deref() == Some(self.base_pin.sha256_hex.as_str())
                    && next.base_query_sha256.as_deref() == Some(s.query.sha256_hex.as_str())
                    && next.run_ordinal == Some(5)
                    && next.master_authorization_sha256.as_deref()
                        == Some("6238f3002190fa2006536d3a7564e21f0b50c131b7ea62a70ab1eff5fc9d2da9"),
            )?;
            Ok((active, next.completion_authority))
        } else {
            require(
                !active.is_effect_lease()
                    && same_pin(&s.execution_selection, &active.selection_pin),
            )?;
            Ok((active, query.completion_authority))
        }
    }

    fn check_clock(
        &self,
        row: &OperationalClaimCompletion,
        lease: Option<&OperationalEffectLease>,
    ) -> Result<VerifiedOperationalClock> {
        let (runtime, query_completion) = self.check_files()?;
        let clock = runtime.clock.clone().ok_or(WalletError::RecoveryGuarded)?;
        clock
            .check_live(&runtime.permit)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let base_query: OperationalQuery = serde_json::from_slice(
            &self
                .selected
                .query
                .private_bytes(32768)
                .map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        require(base_query.completion_authority == row.completion)?;
        let completion = if let Some(lease) = lease {
            require(self.lease.is_some())?;
            lease.check_base(row)?;
            lease.check_clock(&clock)?;
            let selected = self.lease.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            let query: OperationalQuery = serde_json::from_slice(
                &selected
                    .query
                    .private_bytes(32768)
                    .map_err(|_| WalletError::Artifact)?,
            )
            .map_err(|_| WalletError::Artifact)?;
            require(
                lease.base_pin_sha256 == full_id(&self.base_pin.sha256_hex)?
                    && lease.base_query_sha256 == full_id(&self.selected.query.sha256_hex)?
                    && lease.execution_selection_sha256 == runtime.selection_digest()?
                    && query.base_operational_completion_digest.as_deref()
                        == Some(hex::encode(row.digest()?).as_str())
                    && query.effect_lease_digest.as_deref()
                        == Some(hex::encode(lease.digest()?).as_str())
                    && query.predecessor_effect_lease_digest
                        == lease.predecessor_effect_lease_digest.map(hex::encode),
            )?;
            &lease.completion
        } else {
            require(self.lease.is_none())?;
            &row.completion
        };
        require(
            Instant::now() < self.deadline
                && query_completion == *completion
                && row.operational_extension_identity
                    == runtime
                        .permit
                        .predecessor()
                        .unwrap_or(&runtime.permit)
                        .identity()
                && row.predecessor_consumed_marker_digest
                    == runtime.permit.original_claim().consumed_marker_sha256
                && row.native_command == runtime.permit.original_claim().native_command
                && completion.local_remaining().is_some()
                && completion_operational_interval_matches(&clock, completion),
        )?;
        Ok(clock)
    }

    pub(super) fn effect_clock(
        &self,
        row: &OperationalClaimCompletion,
        lease: Option<&OperationalEffectLease>,
    ) -> Result<VerifiedOperationalClock> {
        require(
            self.used
                && self.consumed_row
                    == Some(match lease {
                        Some(lease) => lease.digest()?,
                        None => row.digest()?,
                    }),
        )?;
        let used = PinnedFile {
            path: self.base_pin.path.with_extension("used"),
            sha256_hex: digest(self.base_pin.sha256_hex.as_bytes()),
        };
        used.private_bytes(4096)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.check_clock(row, lease)
    }

    pub(super) fn consume(
        &mut self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        now: u64,
    ) -> Result<()> {
        require(!self.used && view.network_descriptor().swaps_s08_local())?;
        let (runtime, _) = self.check_files()?;
        let claim = runtime.permit.original_claim();
        let approval = operation.swap().ok_or(WalletError::RecoveryGuarded)?;
        require(
            operation.command == claim.command
                && operation.native_command == claim.native_command
                && approval.branch == 2
                && approval.fee == 1
                && approval.trade == claim.trade,
        )?;
        let (row, previous, run3, run4, run5) = wallet
            .store
            .pndr_swap_operational_effect_data(&claim.native_command)?;
        let row = row.ok_or(WalletError::RecoveryGuarded)?;
        let lease = run5
            .as_ref()
            .or(run4.as_ref())
            .or(run3.as_ref())
            .or(previous.as_ref());
        let grant = lease.map_or(&row.completion, |lease| &lease.completion);
        wallet
            .store
            .check_operational_completion_with_grant(&row, grant, view, &runtime.permit)?;
        let request = wallet
            .store
            .pndr_send_request(&claim.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        wallet.pndr_check_saved_creation(&request, now)?;
        self.check_clock(&row, lease)?;
        consume_marker(
            &self.base_pin.path.with_extension("used"),
            self.base_pin.sha256_hex.as_bytes(),
        )?;
        // Consumed even if the final fresh check fails; never restore this slot.
        self.used = true;
        self.consumed_row = Some(match lease {
            Some(lease) => lease.digest()?,
            None => row.digest()?,
        });
        wallet
            .store
            .check_operational_completion_with_grant(&row, grant, view, &runtime.permit)?;
        self.effect_clock(&row, lease)?;
        Ok(())
    }
}

pub(crate) fn completion_operational_interval_matches(
    clock: &VerifiedOperationalClock,
    grant: &crate::swap_monitor::CompletionGrant,
) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(clock.canonical_bytes()) else {
        return false;
    };
    if !grant.valid()
        || grant.bounds.max_height != clock.monitor_max_height()
        || grant.supplement != <Id>::from(Sha256::digest(clock.canonical_bytes()))
        || v["boot_id"].as_str() != Some(grant.boot_id.as_str())
    {
        return false;
    }
    let (Some(start), Some(end), Some(unix), Some(unix_end)) = (
        v["started_monotonic_ns"].as_u64(),
        v["action_deadline_monotonic_ns"].as_u64(),
        v["start_unix"].as_u64(),
        v["action_deadline_unix"].as_u64(),
    ) else {
        return false;
    };
    let Some(delta_mono) = grant.started_monotonic_ns.checked_sub(start) else {
        return false;
    };
    let Some(delta_unix) = grant
        .bounds
        .start_unix
        .checked_sub(unix)
        .and_then(|d| d.checked_mul(1_000_000_000))
    else {
        return false;
    };
    grant.action_deadline_monotonic_ns <= end
        && grant.bounds.deadline_unix <= unix_end
        && delta_mono.abs_diff(delta_unix) <= 1_000_000_000
        && (grant.bounds.deadline_unix - grant.bounds.start_unix).checked_mul(1_000_000_000)
            == Some(grant.action_deadline_monotonic_ns - grant.started_monotonic_ns)
}

pub(crate) fn stamp_operational_inner_clock(
    grant: &mut crate::swap_monitor::CompletionGrant,
    outer: &VerifiedOperationalClock,
    now_mono: u64,
    now_unix: u64,
) -> Result<()> {
    let v: serde_json::Value =
        serde_json::from_slice(outer.canonical_bytes()).map_err(|_| WalletError::Artifact)?;
    let mono_end = v["action_deadline_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::RecoveryGuarded)?;
    let unix_end = v["action_deadline_unix"]
        .as_u64()
        .ok_or(WalletError::RecoveryGuarded)?;
    let seconds = 6600
        .min(
            mono_end
                .checked_sub(now_mono)
                .ok_or(WalletError::RecoveryGuarded)?
                / 1_000_000_000,
        )
        .min(
            unix_end
                .checked_sub(now_unix)
                .ok_or(WalletError::RecoveryGuarded)?,
        );
    require(seconds > 0)?;
    grant.boot_id = v["boot_id"]
        .as_str()
        .ok_or(WalletError::Artifact)?
        .to_owned();
    grant.supplement = Sha256::digest(outer.canonical_bytes()).into();
    grant.bounds.max_height = outer.monitor_max_height();
    grant.started_monotonic_ns = now_mono;
    grant.action_deadline_monotonic_ns = now_mono
        .checked_add(seconds * 1_000_000_000)
        .ok_or(WalletError::RecoveryGuarded)?;
    grant.bounds.start_unix = now_unix;
    grant.bounds.deadline_unix = now_unix
        .checked_add(seconds)
        .ok_or(WalletError::RecoveryGuarded)?;
    require(completion_operational_interval_matches(outer, grant))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::swap_monitor::{Bounds, CompletionGrant, RecoveredAuthority};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};

    #[test]
    fn operational_clock_contains_inner_grant_and_refuses_crossed_time() {
        let permit = VerifiedOperationalExtension::verify(
            &cec_core::pndr_swaps_s08_extension::approved_permit_bytes().unwrap(),
        )
        .unwrap();
        let mono = monotonic_ns().unwrap();
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
            .to_owned();
        let selection = [42; 32];
        let mut wire = serde_json::json!({
            "schema":cec_core::pndr_swaps_s08_extension::CLOCK_SCHEMA,
            "root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,"time_owner_decision_sha256":hex::encode([43;32]),
            "selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(permit.permit_sha256()),
            "boot_id":boot,"started_monotonic_ns":mono,"action_deadline_monotonic_ns":mono+8_400_000_000_000u64,
            "deadline_monotonic_ns":mono+9_000_000_000_000u64,"start_unix":unix,
            "action_deadline_unix":unix+8400,"deadline_unix":unix+9000,
            "budget_seconds":9000,"cleanup_reserve_seconds":600
        });
        let clock = permit
            .verify_live_clock(&serde_json::to_vec(&wire).unwrap(), selection)
            .unwrap();
        let mut grant = CompletionGrant {
            c1_progress_digest: [1; 32],
            c1_grant_digest: [2; 32],
            request_digest: [3; 32],
            intent_digest: [4; 32],
            public_preimage_digest: [5; 32],
            authority: RecoveredAuthority {
                wallet: [6; 32],
                pair: permit.publication_pair_identity(),
                generation: 2,
                session: [8; 32],
            },
            supplement: [9; 32],
            boot_id: boot,
            started_monotonic_ns: mono,
            action_deadline_monotonic_ns: mono + 1_000_000_000,
            bounds: Bounds {
                start_unix: unix,
                deadline_unix: unix + 1,
                max_height: 4095,
                max_ticks: 64,
                poll_seconds: 1,
                max_backoff_seconds: 1,
            },
        };
        stamp_operational_inner_clock(&mut grant, &clock, mono, unix).unwrap();
        assert_eq!(grant.bounds.deadline_unix - unix, 6600);
        assert!(completion_operational_interval_matches(&clock, &grant));
        let mut later = grant.clone();
        stamp_operational_inner_clock(&mut later, &clock, mono + 2_403_000_000_000, unix + 2403)
            .unwrap();
        assert_eq!(later.bounds.deadline_unix - later.bounds.start_unix, 5997);
        assert_eq!(later.action_deadline_monotonic_ns, mono + 8_400_000_000_000);
        let mut bad = grant.clone();
        bad.bounds.max_height = 4608;
        assert!(!completion_operational_interval_matches(&clock, &bad));
        bad = grant.clone();
        bad.started_monotonic_ns += 2_000_000_000;
        bad.action_deadline_monotonic_ns += 2_000_000_000;
        assert!(!completion_operational_interval_matches(&clock, &bad));
        bad = grant.clone();
        bad.supplement = [21; 32];
        assert!(!completion_operational_interval_matches(&clock, &bad));
        assert!(
            stamp_operational_inner_clock(&mut bad, &clock, mono + 8_400_000_000_000, unix + 8400)
                .is_err()
        );
        // Historical DATA survives expiry; it never becomes current effect authority.
        wire["start_unix"] = (unix - 9001).into();
        wire["action_deadline_unix"] = (unix - 601).into();
        wire["deadline_unix"] = (unix - 1).into();
        let historical = permit
            .verify_clock_binding(&serde_json::to_vec(&wire).unwrap(), selection)
            .unwrap();
        assert!(historical.check_live(&permit).is_err());
    }

    #[test]
    fn operational_private_pin_and_distinct_marker_preserve_predecessor() {
        let root = std::env::temp_dir().join(format!(
            "cec-s08-operational-pin-{}-{}",
            std::process::id(),
            monotonic_ns().unwrap()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let prior = root.join(S08_HANDOVER_PIN).with_extension("used");
        let next = root.join(PIN).with_extension("used");
        consume_marker(&prior, b"consumed-predecessor").unwrap();
        let inode = std::fs::metadata(&prior).unwrap().ino();
        consume_marker(&next, b"new-exact-pin").unwrap();
        assert!(consume_marker(&next, b"replacement").is_err());
        assert_eq!(std::fs::metadata(&prior).unwrap().ino(), inode);
        assert_eq!(std::fs::read(&prior).unwrap(), b"consumed-predecessor");
        let (pin, _) = private_pin(next.clone()).unwrap();
        std::fs::write(&next, b"changed").unwrap();
        assert!(pin.private_bytes(4096).is_err());
        std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(private_pin(next.clone()).is_err());
        let link = root.join("linked.used");
        symlink(&prior, &link).unwrap();
        assert!(private_pin(link.clone()).is_err());
        assert!(consume_marker(&link, b"replacement").is_err());
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(next).unwrap();
        std::fs::remove_file(prior).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
