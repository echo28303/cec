//! Independently selected original S05/S08 Claim and bounded S06 Fund releases.
//! Ordinary protected Continue stays guarded. No Begin, proof or replacement path.
use super::*;
use crate::pndr_owner_runtime::{OwnerRuntimeConfig, PinnedFile, ReleaseSettings};
use cec_swap_core::nam_terms::{NativeContext, Role};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

#[path = "swap_operational_continuation.rs"]
mod operational;
#[path = "swap_s18_continuation.rs"]
#[cfg(feature = "pndr-local-network-candidate")]
mod s18;
pub(crate) use operational::{
    SelectedOperationalRuntime, completion_operational_interval_matches,
    load_selected_operational_runtime, stamp_operational_inner_clock,
};

const COMMAND: &str = "08f3f999ac683faf46af2490cac9571e";
const NATIVE: &str = "60d070d29e153b1a30e9aa0bf75ad8cd0bd68c23e9fb0088f8c78f46fe6ffea1";
const TRADE: &str = "b1f9797b9f359baeceb78689293634e02e96d4720889f217b3f236261b54badf";
const SCHEMA: &str = "cec-swaps-s05-original-protected-claim-continuation-v1";
const FUND_SCHEMA: &str = "cec-swaps-s06-original-protected-fund-continuation-v1";
const FUND_COLLECTION_SCHEMA: &str =
    "cec-swaps-s06-original-protected-fund-collection-continuation-v1";
const FUND_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S06/r2";
const FUND_COMMAND: &str = "de259c8421f1ea41feddafe090b15b10";
const FUND_NATIVE: &str = "718285151cf028810dd183d3a902c6e6b16eb19473c45f4e13b106aa15c792e4";
const FUND_TRADE: &str = "4e3f995c08caa0f9d3bec4cf0a37aaf0c3fb55a5f0c165218f826373f65fd861";
const FUND_APPROVAL: &str = "a77aecc3b863a8aca1ccb08b3d87d5c578a2d2c6afdf2e445f17b7d7ef046db9";
const FUND_CLAIMANT: &str = "2e79690d4395d904d41252c92e3647a8fb260f815473851ccacab4c4d3c0dc2e";
const R3_FUND_SCHEMA: &str = "cec-swaps-s06-r3-original-protected-fund-continuation-v1";
const R3_READINESS_SCHEMA: &str =
    "cec-swaps-s06-r3-original-protected-fund-readiness-continuation-v1";
const R3_FUND_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S06/r3";
const R3_FUND_COMMAND: &str = "01fa01c769217ce8c5fd1c87f61dcba1";
const R3_FUND_NATIVE: &str = "1b3af3729c47e5e3498060750ccbb0a42714218f55cb10e953ae6f832a560d4f";
// Exact authenticated original r3 query capture; no retained payment is replaced.
const R3_FUND_TRADE: &str = "5feb9fad58bc3f6b1dc5f7f1e0a252cef826fbd8f378b8fbe357e34f574bbbc8";
const R3_FUND_APPROVAL: &str = "ed33fb7d528d62f94e163b60e5c54172120360c97646c8c028f466e34f53bad5";
const R3_FUND_CLAIMANT: &str = "4d2adccdd8d2fbf86693bc5fe4e14b9482fc1e07e72b47aa0fabc4dac80d6d35";
const R3_FUND_PHASE_DEADLINE: u64 = 494562879543840;
const R3_FUND_CONTROLLER_DEADLINE: u64 = 501227469520553;
const FUND_PHASE_DEADLINE: u64 = 485497690678974;
const FUND_CONTROLLER_DEADLINE: u64 = 492176680851346;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    S05Claim,
    S06Fund,
    S06FundCollection,
    S06R3Fund,
    S06R3Readiness,
}
impl Scope {
    fn schema(self) -> &'static str {
        match self {
            Self::S05Claim => SCHEMA,
            Self::S06Fund => FUND_SCHEMA,
            Self::S06FundCollection => FUND_COLLECTION_SCHEMA,
            Self::S06R3Fund => R3_FUND_SCHEMA,
            Self::S06R3Readiness => R3_READINESS_SCHEMA,
        }
    }
    fn root(self) -> &'static Path {
        Path::new(match self {
            Self::S05Claim => cec_core::pndr_swaps_s05_binding::RUN_ROOT,
            Self::S06Fund | Self::S06FundCollection => FUND_ROOT,
            Self::S06R3Fund | Self::S06R3Readiness => R3_FUND_ROOT,
        })
    }
    fn owner(self) -> &'static str {
        match self {
            Self::S05Claim => "w/q",
            Self::S06Fund | Self::S06FundCollection | Self::S06R3Fund | Self::S06R3Readiness => {
                "w/r"
            }
        }
    }
    fn command(self) -> &'static str {
        match self {
            Self::S06R3Fund | Self::S06R3Readiness => R3_FUND_COMMAND,
            Self::S05Claim => COMMAND,
            Self::S06Fund | Self::S06FundCollection => FUND_COMMAND,
        }
    }
    fn native(self) -> &'static str {
        match self {
            Self::S06R3Fund | Self::S06R3Readiness => R3_FUND_NATIVE,
            Self::S05Claim => NATIVE,
            Self::S06Fund | Self::S06FundCollection => FUND_NATIVE,
        }
    }
    fn trade(self) -> &'static str {
        match self {
            Self::S06R3Fund | Self::S06R3Readiness => R3_FUND_TRADE,
            Self::S05Claim => TRADE,
            Self::S06Fund | Self::S06FundCollection => FUND_TRADE,
        }
    }
    fn branch(self) -> u64 {
        match self {
            Self::S05Claim => 2,
            Self::S06Fund | Self::S06FundCollection | Self::S06R3Fund | Self::S06R3Readiness => 1,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::S05Claim => "claim",
            Self::S06Fund | Self::S06FundCollection | Self::S06R3Fund | Self::S06R3Readiness => {
                "fund"
            }
        }
    }
    fn pin_name(self) -> &'static str {
        match self {
            Self::S05Claim => "swap-claim-continuation.json",
            Self::S06Fund | Self::S06R3Fund => "swap-fund-continuation.json",
            Self::S06R3Readiness => "swap-fund-readiness-continuation.json",
            Self::S06FundCollection => "swap-fund-collection-continuation.json",
        }
    }
    fn marker(self) -> &'static str {
        match self {
            Self::S05Claim => "swap-claim-continuation.used",
            Self::S06Fund | Self::S06R3Fund => "swap-fund-continuation.used",
            Self::S06R3Readiness => "swap-fund-readiness-continuation.used",
            Self::S06FundCollection => "swap-fund-collection-continuation.used",
        }
    }
    fn capture(self) -> &'static str {
        match self {
            Self::S05Claim => "s05-command-native-claim",
            Self::S06Fund | Self::S06FundCollection | Self::S06R3Fund | Self::S06R3Readiness => {
                "s06-command-native-fund"
            }
        }
    }
    fn query_schema(self) -> &'static str {
        match self {
            Self::S05Claim => "cec-swaps-s05-original-claim-query-v1",
            Self::S06Fund | Self::S06FundCollection => "cec-swaps-s06-original-fund-query-v1",
            Self::S06R3Fund | Self::S06R3Readiness => "cec-swaps-s06-r3-original-fund-query-v1",
        }
    }
    fn phase_deadline(self) -> u64 {
        if matches!(self, Self::S06R3Fund | Self::S06R3Readiness) {
            R3_FUND_PHASE_DEADLINE
        } else {
            FUND_PHASE_DEADLINE
        }
    }
    fn controller_deadline(self) -> u64 {
        if matches!(self, Self::S06R3Fund | Self::S06R3Readiness) {
            R3_FUND_CONTROLLER_DEADLINE
        } else {
            FUND_CONTROLLER_DEADLINE
        }
    }
    fn cleanup(self) -> &'static str {
        if matches!(self, Self::S06R3Fund | Self::S06R3Readiness) {
            "cleanup-1794198773440752346.json"
        } else {
            "cleanup-1794189699895057303.json"
        }
    }
    fn readiness(self) -> &'static str {
        if matches!(self, Self::S06R3Fund | Self::S06R3Readiness) {
            "captures/s06-command-native-fund/stderr"
        } else {
            "captures/fee-assemble/stderr"
        }
    }
    fn query_actor(self) -> &'static str {
        match self {
            Self::S06R3Fund | Self::S06R3Readiness => "s06-native-fund-original-query-actor.json",
            Self::S05Claim => "s05-native-claim-original-query-attempt-1-actor.json",
            Self::S06Fund | Self::S06FundCollection => {
                "s06-native-fund-original-query-attempt-1-actor.json"
            }
        }
    }
    fn exact_original(self, command: &TypedRuntimeCommand) -> bool {
        match (self, command) {
            (
                Self::S05Claim,
                TypedRuntimeCommand::Swap {
                    operation:
                        crate::swap_owner::Command::ProtectiveClaim {
                            admission: None,
                            command_id,
                            trade_id_hex,
                            fee: 1,
                        },
                },
            ) => command_id == COMMAND && trade_id_hex == TRADE,
            (
                Self::S06Fund | Self::S06FundCollection,
                TypedRuntimeCommand::Swap {
                    operation:
                        crate::swap_owner::Command::Fund {
                            admission: None,
                            command_id,
                            approval_id_hex,
                            claimant_root_hex,
                            fee: 1,
                        },
                },
            ) => {
                command_id == FUND_COMMAND
                    && approval_id_hex == FUND_APPROVAL
                    && claimant_root_hex == FUND_CLAIMANT
            }
            (
                Self::S06R3Fund | Self::S06R3Readiness,
                TypedRuntimeCommand::Swap {
                    operation:
                        crate::swap_owner::Command::Fund {
                            admission: None,
                            command_id,
                            approval_id_hex,
                            claimant_root_hex,
                            fee: 1,
                        },
                },
            ) => {
                command_id == R3_FUND_COMMAND
                    && approval_id_hex == R3_FUND_APPROVAL
                    && claimant_root_hex == R3_FUND_CLAIMANT
            }
            _ => false,
        }
    }
    fn allows(self, command: &TypedRuntimeCommand) -> bool {
        match command {
            TypedRuntimeCommand::Status => true,
            TypedRuntimeCommand::Stop | TypedRuntimeCommand::Pause => self == Self::S05Claim,
            TypedRuntimeCommand::CommandStatus { command_id }
            | TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Continue { command_id },
            } => command_id == self.command(),
            _ => false,
        }
    }
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    index: usize,
    purpose: String,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: String,
    root: PathBuf,
    owner_hex: String,
    native_context: NativeContext,
    command_id: String,
    native_command_hex: String,
    trade_id_hex: String,
    transaction_id_hex: String,
    candidate_sha256_hex: String,
    proof_sha256_hex: String,
    frames: Vec<Frame>,
    parent_deadline_monotonic_ns: u64,
    original_request: PinnedFile,
    original_receipt: PinnedFile,
    financial_capture: PinnedFile,
    query_result: PinnedFile,
    query_actor: PinnedFile,
    failed_process: PinnedFile,
    failed_wait: PinnedFile,
    failed_ready_parent: PinnedFile,
    failed_readiness: PinnedFile,
    controller_parent: Option<PinnedFile>,
    failed_cleanup: Option<PinnedFile>,
    collection_evidence: Option<CollectionEvidence>,
    failed_native_stop: Option<PinnedFile>,
    readiness_evidence: Option<ReadinessEvidence>,
}
pub(crate) struct LegacyContinuation {
    scope: Scope,
    selected: Selection,
    pin: PinnedFile,
    deadline: Instant,
    used: bool,
}
pub(crate) const S08_PROTECTED_PIN: &str = "swap-s08-protected-claim-continuation.json";
pub(crate) const S08_PROTECTED_CLOCK: &str = "s08-protected-claim-started.json";
pub(crate) const S08_PROTECTED_QUERY: &str = "s08-protected-claim-query.json";
pub(crate) const S08_HANDOVER_TIME_PIN: &str = "swap-s08-protected-claim-handover-time.json";
pub(crate) const S08_HANDOVER_TIME_STARTUP_CLOCK: &str =
    "s08-protected-claim-handover-time-startup-started.json";
pub(crate) const S08_HANDOVER_TIME_CLOCK: &str = "s08-protected-claim-handover-time-started.json";
pub(crate) const S08_HANDOVER_TIME_QUERY: &str = "s08-protected-claim-handover-time-query.json";
pub(crate) const S08_HANDOVER_PIN: &str = "swap-s08-protected-claim-handover.json";
pub(crate) const S08_HANDOVER_CLOCK: &str = "s08-protected-claim-handover-started.json";
pub(crate) const S08_HANDOVER_QUERY: &str = "s08-protected-claim-handover-query.json";
pub(crate) const S08_RELEASE_PIN: &str = "swap-s08-protected-claim-release.json";
pub(crate) const S08_RELEASE_EXECUTION_CLOCK: &str =
    "s08-protected-claim-release-execution-started.json";
pub(crate) const S08_RELEASE_CLOCK: &str = "s08-protected-claim-release-started.json";
pub(crate) const S08_RELEASE_QUERY: &str = "s08-protected-claim-release-query.json";
pub(crate) const S08_READINESS_PIN: &str = "swap-s08-protected-claim-readiness.json";
pub(crate) const S08_READINESS_CLOCK: &str = "s08-protected-claim-readiness-started.json";
pub(crate) const S08_READINESS_QUERY: &str = "s08-protected-claim-readiness-query.json";
pub(crate) const S08_PROTECTED_CLOCK_SCHEMA: &str = "cec-swaps-s08-protected-claim-clock-v1";
pub(crate) const S08_PROTECTED_PIN_SCHEMA: &str = "cec-swaps-s08-protected-claim-pin-v1";
const S08_COMMAND: &str = "629d90668817ea2307fa1ed66ed5cc7f";
const S08_NATIVE: &str = "e14a6bb9d98e0e9d4af56a6dfbf274f58b0ad4fc0cca55f7b4e6337c4e6942de";
const S08_TRADE: &str = "ce89a486c7d35d60eac64a6d58022b333b443ed35a63939fda1205177789dd24";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedSelection {
    schema: String,
    clock: PinnedFile,
    query: PinnedFile,
}

pub(crate) struct ProtectedS08 {
    selected: ProtectedSelection,
    pin: PinnedFile,
    deadline: Instant,
    used: bool,
    readiness: bool,
    release: bool,
    release_execution: bool,
    handover: bool,
    handover_time: bool,
    time_startup: bool,
}

pub(crate) enum OriginalContinuation {
    Legacy(LegacyContinuation),
    ProtectedS08(ProtectedS08),
    OperationalS08(operational::OperationalS08),
    #[cfg(feature = "pndr-local-network-candidate")]
    S18(s18::S18Continuation),
}

impl OriginalContinuation {
    pub(crate) fn load(config: &OwnerRuntimeConfig) -> Result<Option<Self>> {
        #[cfg(feature = "pndr-local-network-candidate")]
        if config.owner_root.as_os_str()
            == Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.restored).as_os_str()
            && config.swap_claim_continuation.is_some()
        {
            return s18::S18Continuation::load(config).map(|selected| Some(Self::S18(selected)));
        }
        let owner = Path::new(cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT);
        if let Some(pin) = config.swap_claim_continuation.as_ref().filter(|pin| {
            pin.path == owner.join(operational::PIN) || operational::is_lease_pin(&pin.path)
        }) {
            return operational::OperationalS08::load(config, owner, pin)
                .map(|selected| Some(Self::OperationalS08(selected)));
        }
        if let Some(pin) = config.swap_claim_continuation.as_ref().filter(|pin| {
            pin.path == owner.join(S08_PROTECTED_PIN)
                || pin.path == owner.join(S08_READINESS_PIN)
                || pin.path == owner.join(S08_RELEASE_PIN)
                || pin.path == owner.join(S08_HANDOVER_PIN)
                || pin.path == owner.join(S08_HANDOVER_TIME_PIN)
        }) {
            return ProtectedS08::load(config, owner, pin)
                .map(|selected| Some(Self::ProtectedS08(selected)));
        }
        Ok(LegacyContinuation::load(config)?.map(Self::Legacy))
    }

    pub(crate) fn deadline(&self) -> Instant {
        match self {
            Self::Legacy(selected) => selected.deadline(),
            Self::ProtectedS08(selected) => selected.deadline,
            Self::OperationalS08(selected) => selected.deadline,
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::S18(selected) => selected.deadline(),
        }
    }

    /// Only a consumed S18 manual release narrows its subsequent worker turns.
    pub(crate) fn s18_effect_deadline(&self) -> Option<Instant> {
        match self {
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::S18(selected) => selected.effect_deadline(),
            _ => None,
        }
    }

    pub(crate) fn allows(&self, command: &TypedRuntimeCommand) -> bool {
        match self {
            Self::Legacy(selected) => selected.allows(command),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::S18(selected) => selected.allows(command),
            Self::ProtectedS08(_) | Self::OperationalS08(_) => match command {
                TypedRuntimeCommand::Status => true,
                TypedRuntimeCommand::CommandStatus { command_id }
                | TypedRuntimeCommand::ContactPayment {
                    operation: crate::pndr_api::Command::Query { command_id },
                }
                | TypedRuntimeCommand::Swap {
                    operation: crate::swap_owner::Command::Continue { command_id },
                } => command_id == S08_COMMAND,
                _ => false,
            },
        }
    }

    pub(crate) fn consume(
        &mut self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        now: u64,
    ) -> Result<()> {
        match self {
            Self::Legacy(selected) => selected.consume(wallet, view, operation, now),
            Self::ProtectedS08(selected) => selected.consume(wallet, view, operation, now),
            Self::OperationalS08(selected) => selected.consume(wallet, view, operation, now),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::S18(selected) => selected.consume(wallet, view, operation, now),
        }
    }

    pub(crate) fn operational_s08_clock(
        &self,
        row: &crate::wallet_store::pndr_workflow_store::OperationalClaimCompletion,
        lease: Option<&crate::wallet_store::pndr_workflow_store::OperationalEffectLease>,
    ) -> Result<cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock> {
        match self {
            Self::OperationalS08(selected) => selected.effect_clock(row, lease),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }

    pub(crate) fn protected_s08_clock(
        &self,
        grant: &crate::swap_monitor::CompletionGrant,
    ) -> Result<serde_json::Value> {
        let Self::ProtectedS08(selected) = self else {
            return Err(WalletError::RecoveryGuarded);
        };
        require(selected.used)?;
        selected.check_clock(grant)
    }
}

impl ProtectedS08 {
    fn load(config: &OwnerRuntimeConfig, owner: &Path, pin: &PinnedFile) -> Result<Self> {
        let root = Path::new(cec_core::pndr_swaps_s08_binding::RUN_ROOT);
        let data = owner.join("restored/data");
        let readiness = pin.path == owner.join(S08_READINESS_PIN);
        let release = pin.path == owner.join(S08_RELEASE_PIN);
        let handover_time = pin.path == owner.join(S08_HANDOVER_TIME_PIN);
        let handover = handover_time || pin.path == owner.join(S08_HANDOVER_PIN);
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
        let selected: ProtectedSelection = serde_json::from_slice(
            &pin.private_bytes(32768)
                .map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        let release_execution =
            release && selected.clock.path == root.join(S08_RELEASE_EXECUTION_CLOCK);
        let time_startup =
            handover_time && selected.clock.path == root.join(S08_HANDOVER_TIME_STARTUP_CLOCK);
        require(
            selected.schema == S08_PROTECTED_PIN_SCHEMA
                && selected.clock.path
                    == root.join(if time_startup {
                        S08_HANDOVER_TIME_STARTUP_CLOCK
                    } else if handover_time {
                        S08_HANDOVER_TIME_CLOCK
                    } else if handover {
                        S08_HANDOVER_CLOCK
                    } else if release_execution {
                        S08_RELEASE_EXECUTION_CLOCK
                    } else if release {
                        S08_RELEASE_CLOCK
                    } else if readiness {
                        S08_READINESS_CLOCK
                    } else {
                        S08_PROTECTED_CLOCK
                    })
                && selected.query.path
                    == root.join(if handover_time {
                        S08_HANDOVER_TIME_QUERY
                    } else if handover {
                        S08_HANDOVER_QUERY
                    } else if release {
                        S08_RELEASE_QUERY
                    } else if readiness {
                        S08_READINESS_QUERY
                    } else {
                        S08_PROTECTED_QUERY
                    }),
        )?;
        let clock = json(&selected.clock)?;
        require(
            (clock["release_execution_successor"] == true) == release_execution
                && (clock["handover_successor"] == true) == handover
                && (clock["handover_time_amendment"] == true) == handover_time
                && (clock["handover_time_startup_execution"] == true) == time_startup,
        )?;
        let deadline = original_deadline(
            clock["action_deadline_monotonic_ns"]
                .as_u64()
                .ok_or(WalletError::Artifact)?,
            monotonic_ns()?,
            Instant::now(),
        )?;
        Ok(Self {
            selected,
            pin: pin.clone(),
            deadline,
            used: false,
            readiness,
            release,
            release_execution,
            handover,
            handover_time,
            time_startup,
        })
    }

    fn check_clock(
        &self,
        grant: &crate::swap_monitor::CompletionGrant,
    ) -> Result<serde_json::Value> {
        require(
            Instant::now() < self.deadline
                && grant.local_remaining().is_some()
                && full_id(&self.selected.clock.sha256_hex)? == grant.supplement,
        )?;
        let clock = json(&self.selected.clock)?;
        require(
            clock["schema"] == S08_PROTECTED_CLOCK_SCHEMA
                && (clock["readiness_correction"] == true) == self.readiness
                && (clock["release_successor"] == true) == self.release
                && (clock["release_execution_successor"] == true) == self.release_execution
                && (clock["handover_successor"] == true) == self.handover
                && (clock["handover_time_amendment"] == true) == self.handover_time
                && (clock["handover_time_startup_execution"] == true) == self.time_startup
                && clock["expected"]["command_id_hex"] == S08_COMMAND
                && clock["expected"]["native_command_hex"] == S08_NATIVE
                && clock["expected"]["trade_id_hex"] == S08_TRADE
                && completion_clock_interval_matches(&clock, grant, self.handover_time),
        )?;
        Ok(clock)
    }

    fn consume(
        &mut self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        now: u64,
    ) -> Result<()> {
        require(
            !self.used
                && view.network_descriptor().swaps_s08_local()
                && hex::encode(operation.command) == S08_COMMAND
                && hex::encode(operation.native_command) == S08_NATIVE,
        )?;
        let approval = operation.swap().ok_or(WalletError::RecoveryGuarded)?;
        require(
            approval.branch == 2 && approval.fee == 1 && hex::encode(approval.trade) == S08_TRADE,
        )?;
        let native = operation.native_command;
        let (retained, completion) = if self.handover {
            let selected = wallet
                .store
                .pndr_swap_protected_handover_completion(&native)?
                .ok_or(WalletError::RecoveryGuarded)?;
            require(selected.unused_time_predecessor.is_some() == self.handover_time)?;
            (
                wallet
                    .store
                    .check_protected_handover_current(&selected, view)?,
                selected.completion,
            )
        } else if self.release {
            let selected = wallet
                .store
                .pndr_swap_protected_release_completion(&native)?
                .ok_or(WalletError::RecoveryGuarded)?;
            (
                wallet
                    .store
                    .check_protected_release_current(&selected, view)?,
                selected.completion,
            )
        } else if self.readiness {
            let selected = wallet
                .store
                .pndr_swap_protected_readiness_completion(&native)?
                .ok_or(WalletError::RecoveryGuarded)?;
            (
                wallet
                    .store
                    .check_protected_readiness_current(&selected, view)?,
                selected.completion,
            )
        } else {
            let selected = wallet
                .store
                .pndr_swap_protected_candidate_completion(&native)?
                .ok_or(WalletError::RecoveryGuarded)?;
            (
                wallet
                    .store
                    .check_protected_candidate_current(&selected, view)?,
                selected.completion,
            )
        };
        let clock = self.check_clock(&completion)?;
        self.pin
            .private_bytes(32768)
            .map_err(|_| WalletError::Artifact)?;
        let query = json(&self.selected.query)?;
        require(
            query["schema"] == "cec-swaps-s08-protected-claim-query-v1"
                && (query["readiness_correction"] == true) == self.readiness
                && (query["release_successor"] == true) == self.release
                && (query["release_execution_successor"] == true) == self.release_execution
                && (query["handover_successor"] == true) == self.handover
                && (query["handover_time_amendment"] == true) == self.handover_time
                && (query["handover_time_startup_execution"] == true) == self.time_startup
                && query["original_command_id"] == S08_COMMAND
                && query["native_command_hex"] == S08_NATIVE
                && query["trade_id_hex"] == S08_TRADE
                && query["supplement_sha256"] == self.selected.clock.sha256_hex
                && query["selection_sha256"] == clock["selection_sha256"]
                && query["initial_protection"] == true
                && query["signed_stage_verified"] == true
                && query["retained_time_installed"] == true
                && query["financial_command_issued"] == false
                && query["transaction_id_hex"] == hex::encode(retained.transaction)
                && query["candidate_sha256"] == hex::encode(retained.candidate_sha256)
                && query["proof_sha256"] == hex::encode(retained.proof_sha256),
        )?;
        if self.handover_time {
            let request = wallet
                .store
                .pndr_send_request(&native)?
                .ok_or(WalletError::RecoveryGuarded)?;
            wallet.pndr_check_saved_creation(&request, now)?;
        }
        // Current service authority remains checked at the actual protection
        // effect edge. Consuming this slot never bypasses that fresh guard.
        self.check_clock(&completion)?;
        // A time sidecar renews only completion time, never the one-use slot.
        let used = protected_s08_used_path(&self.pin.path, self.handover_time)?;
        consume_marker(&used, self.pin.sha256_hex.as_bytes())?;
        self.used = true;
        Ok(())
    }
}
/// A longer fixture allowance cannot enlarge a Claim's generic 6600-second
/// grant. Only the unused-Handover amendment may carry a contained interval.
pub(crate) fn completion_clock_interval_matches(
    clock: &serde_json::Value,
    grant: &crate::swap_monitor::CompletionGrant,
    subordinate: bool,
) -> bool {
    if !grant.valid() || clock["boot_id"].as_str() != Some(grant.boot_id.as_str()) {
        return false;
    }
    if !subordinate {
        return clock["started_monotonic_ns"].as_u64() == Some(grant.started_monotonic_ns)
            && clock["action_deadline_monotonic_ns"].as_u64()
                == Some(grant.action_deadline_monotonic_ns)
            && clock["start_unix"].as_u64() == Some(grant.bounds.start_unix)
            && clock["action_deadline_unix"].as_u64() == Some(grant.bounds.deadline_unix);
    }
    let (Some(start), Some(end), Some(total), Some(unix), Some(unix_end), Some(unix_total)) = (
        clock["started_monotonic_ns"].as_u64(),
        clock["action_deadline_monotonic_ns"].as_u64(),
        clock["deadline_monotonic_ns"].as_u64(),
        clock["start_unix"].as_u64(),
        clock["action_deadline_unix"].as_u64(),
        clock["deadline_unix"].as_u64(),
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
        .and_then(|n| n.checked_mul(1_000_000_000))
    else {
        return false;
    };
    let paired_duration =
        (grant.bounds.deadline_unix - grant.bounds.start_unix).checked_mul(1_000_000_000);
    clock["handover_time_amendment"] == true
        && clock["handover_successor"] == true
        && clock["readiness_correction"] == false
        && clock["release_successor"] == false
        && clock["release_execution_successor"] == false
        && clock["budget_seconds"] == 9000
        && clock["cleanup_reserve_seconds"] == 600
        && start.checked_add(8_400_000_000_000) == Some(end)
        && start.checked_add(9_000_000_000_000) == Some(total)
        && unix.checked_add(8400) == Some(unix_end)
        && unix.checked_add(9000) == Some(unix_total)
        && grant.action_deadline_monotonic_ns <= end
        && grant.bounds.deadline_unix <= unix_end
        && delta_mono.abs_diff(delta_unix) <= 1_000_000_000
        && paired_duration == Some(grant.action_deadline_monotonic_ns - grant.started_monotonic_ns)
}

/// Only time DATA changes here. Installation still requires the existing live
/// wallet/authority/stage guards and the original unused capability marker.
pub(crate) fn stamp_unused_handover_inner_clock(
    grant: &mut crate::swap_monitor::CompletionGrant,
    outer: &serde_json::Value,
    now_mono: u64,
    now_unix: u64,
) -> Result<()> {
    let mono_end = outer["action_deadline_monotonic_ns"]
        .as_u64()
        .ok_or(WalletError::RecoveryGuarded)?;
    let unix_end = outer["action_deadline_unix"]
        .as_u64()
        .ok_or(WalletError::RecoveryGuarded)?;
    let mono_seconds = mono_end
        .checked_sub(now_mono)
        .ok_or(WalletError::RecoveryGuarded)?
        / 1_000_000_000;
    let unix_seconds = unix_end
        .checked_sub(now_unix)
        .ok_or(WalletError::RecoveryGuarded)?;
    // Round down to a common whole-second interval; both real clocks stay
    // inside the outer action deadline, including subsecond boundary cases.
    let seconds = 6600u64.min(mono_seconds).min(unix_seconds);
    require(seconds > 0)?;
    grant.started_monotonic_ns = now_mono;
    grant.action_deadline_monotonic_ns = now_mono
        .checked_add(seconds * 1_000_000_000)
        .ok_or(WalletError::RecoveryGuarded)?;
    grant.bounds.start_unix = now_unix;
    grant.bounds.deadline_unix = now_unix
        .checked_add(seconds)
        .ok_or(WalletError::RecoveryGuarded)?;
    require(completion_clock_interval_matches(outer, grant, true))
}

fn protected_s08_used_path(pin: &Path, handover_time: bool) -> Result<std::path::PathBuf> {
    if handover_time {
        Ok(pin
            .parent()
            .ok_or(WalletError::RecoveryGuarded)?
            .join(S08_HANDOVER_PIN)
            .with_extension("used"))
    } else {
        Ok(pin.with_extension("used"))
    }
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn json(pin: &PinnedFile) -> Result<serde_json::Value> {
    serde_json::from_slice(
        &pin.private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?,
    )
    .map_err(|_| WalletError::Artifact)
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn monotonic_ns() -> Result<u64> {
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    require(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } == 0
            && time.tv_sec >= 0
            && time.tv_nsec >= 0,
    )?;
    u64::try_from((time.tv_sec as u128) * 1_000_000_000 + time.tv_nsec as u128)
        .map_err(|_| WalletError::Arithmetic)
}
fn original_deadline(end: u64, now: u64, instant: Instant) -> Result<Instant> {
    let remaining = end
        .checked_sub(now)
        .filter(|n| *n > 0)
        .ok_or(WalletError::RecoveryGuarded)?;
    instant
        .checked_add(Duration::from_nanos(remaining))
        .ok_or(WalletError::Limit)
}
fn consume_marker(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| WalletError::RecoveryGuarded)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| WalletError::PersistenceUncertain)?;
    std::fs::File::open(path.parent().ok_or(WalletError::Permissions)?)
        .and_then(|parent| parent.sync_all())
        .map_err(|_| WalletError::PersistenceUncertain)
}
/// Keep the original IPC object as borrowed JSON bytes: its lossless tagged
/// decoder intentionally cannot deserialize through serde_json::Value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginalRequest<'a> {
    schema: &'a str,
    local_request_id: &'a str,
    #[serde(rename = "socket_path_sha256_hex")]
    _socket_path_sha256_hex: &'a str,
    request_sha256_hex: &'a str,
    #[serde(borrow)]
    request: &'a serde_json::value::RawValue,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadinessEvidence {
    prior_cap: PinnedFile,
    prior_used: PinnedFile,
    failed_process: PinnedFile,
    failed_wait: PinnedFile,
    failed_stderr: PinnedFile,
    readiness_trace: PinnedFile,
    native_stop: PinnedFile,
    cleanup: PinnedFile,
}
impl ReadinessEvidence {
    fn check(&self, root: &Path) -> Result<()> {
        for (pin, name) in [
            (&self.prior_cap, "w/r/swap-fund-continuation.json"),
            (&self.prior_used, "w/r/swap-fund-continuation.used"),
            (
                &self.failed_process,
                "captures/s06-command-native-fund-continue/process.json",
            ),
            (
                &self.failed_wait,
                "captures/s06-command-native-fund-continue/wait.json",
            ),
            (
                &self.failed_stderr,
                "captures/s06-command-native-fund-continue/stderr",
            ),
            (&self.readiness_trace, "fee-s06-readiness-failure-0.json"),
            (
                &self.native_stop,
                "captures/s06-native-stop-03/lifecycle.json",
            ),
            (&self.cleanup, "cleanup-1794200649818533079.json"),
        ] {
            require(pin.path == root.join(name))?;
        }
        let cap = self
            .prior_cap
            .private_bytes(32768)
            .map_err(|_| WalletError::Artifact)?;
        require(
            digest(&cap) == "6af6a079ecdaeda83b7f698ebb49954d296529ba13e4ac6f2f3cce1d532c7f3b"
                && self
                    .prior_used
                    .private_bytes(64)
                    .map_err(|_| WalletError::Artifact)?
                    .as_slice()
                    == b"6af6a079ecdaeda83b7f698ebb49954d296529ba13e4ac6f2f3cce1d532c7f3b",
        )?;
        let process = json(&self.failed_process)?;
        let wait = json(&self.failed_wait)?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| WalletError::Io)?;
        require(
            process["capture"] == "s06-command-native-fund-continue"
                && process["boot_id"] == boot.trim()
                && wait["actual_exit"] == -15
                && wait["timed_out"] == false
                && wait["native_ready_handoff"] == true,
        )?;
        let stderr = self
            .failed_stderr
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        require(
            stderr
                .windows(b"write_guard_count=0".len())
                .any(|s| s == b"write_guard_count=0"),
        )?;
        let trace = json(&self.readiness_trace)?;
        const WINDOW: &str =
            "7000000000000000b9ba04a12364a4faf4c01b449edafec23acf90618d809e961f23a8d4f2e38d11";
        require(trace["failure"] == "S06_WINDOW_STILL_CURRENT" && trace["window"] == WINDOW)?;
        let before = trace["before_handover_statuses"]
            .as_array()
            .ok_or(WalletError::Artifact)?;
        let window = trace["window_statuses"]
            .as_array()
            .ok_or(WalletError::Artifact)?;
        let baseline = trace["baseline_statuses"]
            .as_array()
            .ok_or(WalletError::Artifact)?;
        require(baseline.len() == 4)?;
        require(before.len() == 4 && window.len() == 4)?;
        for (i, (before, window)) in before.iter().zip(window).enumerate() {
            require(
                before["effective_authority_hex"] == WINDOW
                    && window["effective_authority_hex"] == WINDOW
                    && before["financial_authority_hex"] == window["financial_authority_hex"]
                    && window["financial_authority_hex"] == baseline[i]["financial_authority_hex"]
                    && window["consensus_ready"] == true
                    && before["consensus_ready"] == (i != 0)
                    && [before, window].iter().all(|s| {
                        s["financial_ready"] == false
                            && s["sealed"] == false
                            && s["installed_root_hex"].is_null()
                            && s["pending_transition_id_hex"].is_null()
                    }),
            )?;
        }
        let stop = json(&self.native_stop)?;
        let cleanup = json(&self.cleanup)?;
        require(
            stop["success"] == true
                && stop["same_validated_run"] == true
                && stop["operation"] == "stop"
                && stop["result"]["status"] == "STOPPED"
                && stop["result"]["history_preserved"] == true
                && cleanup["scope"] == "r3-original-fund-continue"
                && cleanup["success"] == false
                && cleanup["native_stop_complete"] == true
                && cleanup["cleanup_overrun_seconds"] == 0
                && cleanup["original_parent_deadline_ns"] == R3_FUND_CONTROLLER_DEADLINE
                && cleanup["owned_children"].as_array().is_some_and(|rows| {
                    rows.iter().any(|r| {
                        r["label"] == "s06-command-native-fund-continue" && r["actual_signal"] == 15
                    })
                }),
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionEvidence {
    post_query: PinnedFile,
    post_query_cleanup: PinnedFile,
}
impl CollectionEvidence {
    fn check(&self, root: &Path, original: &serde_json::Value) -> Result<()> {
        require(
            self.post_query.path == root.join("results/native-fund-post-admission-query.json")
                && self.post_query_cleanup.path == root.join("cleanup-1794194060075972206.json"),
        )?;
        let query = json(&self.post_query)?;
        require(
            query["schema"] == "cec-swaps-s06-native-fund-post-admission-query-v1"
                && query["observation_only"] == true
                && query["verified_history_height"] == 131
                && query["local_request_id"] == FUND_COMMAND
                && query["request_sha256"]
                    == "f0238e1f070b0c6833f23e6eab2ca0dc6de7d2cd40b9f23521b382071ea4bcdc"
                && query["transaction"] == original["transaction"]
                && query["response"]["status"] == "observed"
                && query["response"]["command_id"] == FUND_COMMAND
                && query["response"]["contact_payment"]["operation"]["transaction_id_hex"]
                    == original["transaction"]
                && query["response"]["contact_payment"]["operation"]["financial"]
                    == "outcome_uncertain",
        )?;
        let pinned = |value: &serde_json::Value, name: &str| -> Result<Vec<u8>> {
            let pin: PinnedFile =
                serde_json::from_value(value.clone()).map_err(|_| WalletError::Artifact)?;
            require(pin.path == root.join(name))?;
            Ok(pin
                .private_bytes(262144)
                .map_err(|_| WalletError::Artifact)?
                .to_vec())
        };
        let parse = |raw: Vec<u8>| -> Result<serde_json::Value> {
            serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)
        };
        let prior =
            |name: &str| -> Result<Vec<u8>> { pinned(&query["retained_evidence"][name], name) };
        let healthy = |actor: &serde_json::Value, network: u64| -> Result<()> {
            require(
                actor["outcome"] == "stopped"
                    && actor["terminal_error"].is_null()
                    && actor["proof_jobs_started"] == 0
                    && actor["network_jobs_started"] == network
                    && actor["worker_failures"] == 0,
            )
        };
        healthy(
            &parse(pinned(
                &query["actor"],
                "s06-native-fund-post-admission-query-actor.json",
            )?)?,
            0,
        )?;
        let current = parse(pinned(
            &query["financial_capture"],
            "results/native-fund-post-admission-query-financial.json",
        )?)?;
        let failed = parse(prior("results/native-fund-continue-financial.json")?)?;
        for field in [
            "command_id",
            "native_command",
            "trade_id",
            "branch",
            "fee",
            "transaction",
            "candidate_sha256",
            "proof_sha256",
            "frames",
            "inputs",
            "locks",
            "proof_dispatched",
        ] {
            require(current[field] == original[field] && failed[field] == original[field])?;
        }
        require(
            failed["native_observation"]["status"] == "PENDING_UNKNOWN"
                && failed["native_observation"]["last_error"] == "UNAVAILABLE",
        )?;
        let cap = prior("w/r/swap-fund-continuation.json")?;
        require(
            digest(&cap) == "8a58f4faa996b57ed0005f51e8a9d99ec2e25e0039479c3ada508ea05e4f0494"
                && prior("w/r/swap-fund-continuation.used")?
                    == b"8a58f4faa996b57ed0005f51e8a9d99ec2e25e0039479c3ada508ea05e4f0494",
        )?;
        healthy(&parse(prior("s06-native-fund-continue-actor.json")?)?, 2)?;
        let process = parse(prior(
            "captures/s06-command-native-fund-continue/process.json",
        )?)?;
        let wait = parse(prior(
            "captures/s06-command-native-fund-continue/wait.json",
        )?)?;
        require(
            process["capture"] == "s06-command-native-fund-continue"
                && wait["actual_exit"] == 101
                && wait["timed_out"] == false,
        )?;
        let stderr = prior("captures/s06-command-native-fund-continue/stderr")?;
        require(
            stderr
                .windows(b"POST_READY_WRITE_AUTH returned".len())
                .any(|v| v == b"POST_READY_WRITE_AUTH returned")
                && stderr
                    .windows(b"authorized=true".len())
                    .any(|v| v == b"authorized=true"),
        )?;
        let manifest = parse(prior("fee-assemble-2-output.json")?)?;
        let completion = parse(prior("fee-assemble-3-output.json")?)?;
        let statuses = parse(prior(
            "continuation-handover-after-native-fund-continue.json",
        )?)?;
        require(
            manifest["target_authority"]["effective_height"] == 122
                && completion["completion_hex"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty())
                && statuses["statuses"].as_array().is_some_and(|rows| {
                    rows.len() == 4
                        && rows.iter().all(|r| {
                            r["financial_ready"] == true
                                && r["consensus_ready"] == true
                                && r["sealed"] == false
                                && r["installed_root_hex"] == manifest["root_hex"]
                        })
                }),
        )?;
        let cleanup = parse(prior("cleanup-1794192925955194623.json")?)?;
        let query_cleanup = json(&self.post_query_cleanup)?;
        require(
            cleanup["scope"] == "continuation-original-fund"
                && cleanup["success"] == false
                && cleanup["native_stop_complete"] == true
                && cleanup["original_parent_deadline_ns"] == FUND_CONTROLLER_DEADLINE
                && query_cleanup["scope"] == "continuation-original-fund-post-admission-query"
                && query_cleanup["success"] == true
                && query_cleanup["native_stop_complete"] == true
                && query_cleanup["original_parent_deadline_ns"] == FUND_CONTROLLER_DEADLINE,
        )
    }
}

/// The first read-only query never started its actor. Bind that failed read
/// separately from the selected successful retry; it grants no financial use.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FundQueryFailure {
    config: PinnedFile,
    process: PinnedFile,
    wait: PinnedFile,
    started: PinnedFile,
    stderr: PinnedFile,
    native_stop: PinnedFile,
    cleanup: PinnedFile,
}
impl FundQueryFailure {
    fn check(&self, root: &Path) -> Result<()> {
        for (pin, path) in [
            (
                &self.config,
                root.join("s06-native-fund-original-query-config.json"),
            ),
            (
                &self.process,
                root.join("captures/s06-query-original-fund/process.json"),
            ),
            (
                &self.wait,
                root.join("captures/s06-query-original-fund/wait.json"),
            ),
            (
                &self.started,
                root.join("results/native-fund-original-query-started.json"),
            ),
            (
                &self.stderr,
                root.join("captures/s06-query-original-fund/stderr"),
            ),
            (
                &self.native_stop,
                root.join("captures/s06-native-stop-03/lifecycle.json"),
            ),
            (&self.cleanup, root.join("cleanup-1794191181159196281.json")),
        ] {
            require(pin.path == path)?;
        }
        require(
            matches!(std::fs::symlink_metadata(root.join("s06-native-fund-original-query-actor.json")),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        )?;
        let bytes = self
            .config
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        let config: OwnerRuntimeConfig =
            serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        require(
            config.schema == crate::pndr_owner_runtime::SCHEMA
                && config.owner_root == root
                && config.wallet_directory == root.join("w/r/wallet")
                && config.keyring_directory == root.join("w/r/keyring")
                && config.socket == root.join("owner-2.sock")
                && config.swap_claim_continuation.is_none()
                && config.swap_fund_continuation.is_none()
                && local_release(&config.release),
        )?;
        let process = json(&self.process)?;
        let wait = json(&self.wait)?;
        let started = json(&self.started)?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| WalletError::Io)?;
        require(
            process["capture"] == "s06-query-original-fund"
                && process["boot_id"] == boot.trim()
                && wait["actual_exit"] == 101
                && wait["timed_out"] == false
                && started["schema"] == "cec-swaps-s06-original-fund-query-started-v1"
                && started["command_id"] == FUND_COMMAND
                && started["owner"] == 2
                && started["controller_deadline_monotonic_ns"] == FUND_CONTROLLER_DEADLINE
                && started["original_phase_deadline_monotonic_ns"] == FUND_PHASE_DEADLINE,
        )?;
        let stderr = self
            .stderr
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        require(
            stderr
                .windows(b"SWAPS_S06_PHASE_FAIL class=ACTOR_START".len())
                .any(|v| v == b"SWAPS_S06_PHASE_FAIL class=ACTOR_START"),
        )?;
        let stop = json(&self.native_stop)?;
        let cleanup = json(&self.cleanup)?;
        require(
            stop["success"] == true
                && stop["same_validated_run"] == true
                && stop["operation"] == "stop"
                && stop["result"]["status"] == "STOPPED"
                && stop["result"]["history_preserved"] == true
                && cleanup["scope"] == "continuation-original-fund-query-startup-correction"
                && cleanup["success"] == false
                && cleanup["native_stop_complete"] == true
                && cleanup["original_parent_deadline_ns"] == FUND_CONTROLLER_DEADLINE
                && cleanup["owned_children"].as_array().is_some_and(|rows| {
                    rows.iter().any(|r| {
                        r["label"] == "s06-query-original-fund"
                            && r["actual_exit"] == 101
                            && r["actual_signal"].is_null()
                    })
                }),
        )
    }
}
impl Selection {
    fn evidence(&self, scope: Scope) -> Result<()> {
        let root = scope.root();
        let owner = root.join(scope.owner());
        require(
            self.schema == scope.schema()
                && self.root == root
                && self.command_id == scope.command()
                && self.native_command_hex == scope.native()
                && self.trade_id_hex == scope.trade()
                && self.frames.len() > 0
                && self.frames.len() <= 8,
        )?;
        for value in [
            &self.owner_hex,
            &self.transaction_id_hex,
            &self.candidate_sha256_hex,
            &self.proof_sha256_hex,
        ] {
            full_id(value)?;
        }
        for (pin, expected) in [
            (
                &self.original_request,
                owner
                    .join("client")
                    .join(format!("{}.request.json", scope.command())),
            ),
            (
                &self.original_receipt,
                owner
                    .join("client")
                    .join(format!("{}.receipt.json", scope.command())),
            ),
            (
                &self.financial_capture,
                root.join(format!(
                    "results/native-{}-original-query-financial.json",
                    scope.name()
                )),
            ),
            (
                &self.query_result,
                root.join(format!(
                    "results/native-{}-original-query.json",
                    scope.name()
                )),
            ),
            // Attempt zero stopped at IPC bind and produced no actor report.
            // Bind only this selected successful retry; never relabel failure.
            (&self.query_actor, root.join(scope.query_actor())),
            (
                &self.failed_process,
                root.join(format!("captures/{}/process.json", scope.capture())),
            ),
            (
                &self.failed_wait,
                root.join(format!("captures/{}/wait.json", scope.capture())),
            ),
            (
                &self.failed_ready_parent,
                root.join(format!(
                    "captures/{}/native-ready-parent.json",
                    scope.capture()
                )),
            ),
            (&self.failed_readiness, root.join(scope.readiness())),
        ] {
            require(pin.path == expected)?;
        }
        let request_bytes = self
            .original_request
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        let request: OriginalRequest<'_> =
            serde_json::from_slice(&request_bytes).map_err(|_| WalletError::Artifact)?;
        let typed = crate::runtime_ipc::decode_request(request.request.get().as_bytes())
            .map_err(|_| WalletError::Artifact)?;
        require(
            request.schema == "cec-wallet-runtime-client-request-v1"
                && request.local_request_id == scope.command()
                && typed.schema == crate::runtime_ipc::SCHEMA
                && scope.exact_original(&typed.command),
        )?;
        let request_hash = digest(&serde_json::to_vec(&typed).map_err(|_| WalletError::Artifact)?);
        require(request.request_sha256_hex == request_hash)?;
        if matches!(scope, Scope::S06Fund | Scope::S06FundCollection) {
            require(
                request_hash == "f0238e1f070b0c6833f23e6eab2ca0dc6de7d2cd40b9f23521b382071ea4bcdc",
            )?;
        }
        if matches!(scope, Scope::S06R3Fund | Scope::S06R3Readiness) {
            require(
                request_hash == "4384dd348799e3273b0d84b663f544982ae1c12417c6003fae052e438de235a6",
            )?;
        }
        let receipt = json(&self.original_receipt)?;
        require(
            receipt["schema"] == "cec-wallet-runtime-client-receipt-v1"
                && receipt["local_request_id"] == scope.command()
                && receipt["request_sha256_hex"] == request_hash
                && receipt["phase"] == "reply_observed"
                && receipt["response"]["status"] == "accepted"
                && receipt["response"]["command_id"] == scope.command(),
        )?;
        let query = json(&self.query_result)?;
        require(
            query["schema"] == scope.query_schema()
                && query["local_request_id"] == scope.command()
                && query["request_sha256"] == request_hash
                && query["response"]["status"] == "observed"
                && query["response"]["command_id"] == scope.command()
                && query["response"]["contact_payment"]["operation"]["transaction_id_hex"]
                    == self.transaction_id_hex
                && query["response"]["contact_payment"]["operation"]["financial"]
                    == "outcome_uncertain",
        )?;
        if matches!(scope, Scope::S06Fund | Scope::S06FundCollection) {
            require(query["attempt"] == 1)?;
            let prior: FundQueryFailure =
                serde_json::from_value(query["prior_query_failure"].clone())
                    .map_err(|_| WalletError::Artifact)?;
            prior.check(root)?;
        }
        let actor = json(&self.query_actor)?;
        require(
            actor["outcome"] == "stopped"
                && actor["terminal_error"].is_null()
                && actor["proof_jobs_started"] == 0
                && actor["network_jobs_started"] == 0
                && actor["worker_failures"] == 0,
        )?;
        let financial = json(&self.financial_capture)?;
        let frames: Vec<Frame> = serde_json::from_value(financial["frames"].clone())
            .map_err(|_| WalletError::Artifact)?;
        require(
            financial["command_id"] == scope.command()
                && financial["native_command"] == scope.native()
                && financial["trade_id"] == scope.trade()
                && financial["branch"] == scope.branch()
                && financial["fee"] == 1
                && financial["transaction"] == self.transaction_id_hex
                && financial["candidate_sha256"] == self.candidate_sha256_hex
                && financial["proof_sha256"] == self.proof_sha256_hex
                && frames == self.frames
                && financial["proof_dispatched"] == true
                && financial["possibly_exposed"] == (scope == Scope::S05Claim),
        )?;
        if scope == Scope::S06FundCollection {
            self.collection_evidence
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?
                .check(root, &financial)?;
        } else {
            require(self.collection_evidence.is_none())?;
        }
        if matches!(scope, Scope::S06R3Fund | Scope::S06R3Readiness) {
            require(
                query
                    .get("prior_query_failure")
                    .is_none_or(serde_json::Value::is_null),
            )?;
            let stop = self
                .failed_native_stop
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            require(stop.path == root.join("captures/s06-native-stop/lifecycle.json"))?;
            let stop = json(stop)?;
            require(
                stop["success"] == true
                    && stop["same_validated_run"] == true
                    && stop["operation"] == "stop"
                    && stop["result"]["status"] == "STOPPED"
                    && stop["result"]["history_preserved"] == true,
            )?;
        } else {
            require(self.failed_native_stop.is_none())?;
        }
        if scope == Scope::S06R3Readiness {
            self.readiness_evidence
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?
                .check(root)?;
        } else {
            require(self.readiness_evidence.is_none())?;
        }
        let failed = json(&self.failed_wait)?;
        require(
            failed["actual_exit"] == -15
                && failed["timed_out"] == false
                && failed["native_ready_handoff"] == true,
        )?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| WalletError::Io)?;
        let process = json(&self.failed_process)?;
        let parent = json(&self.failed_ready_parent)?;
        require(
            process["capture"] == scope.capture()
                && process["boot_id"] == boot.trim()
                && parent["schema"] == "cec-nam-native-ready-parent-v1"
                && parent["capture"] == scope.capture()
                && parent["boot_id"] == boot.trim()
                && parent["deadline_monotonic_ns"] == self.parent_deadline_monotonic_ns,
        )?;
        let failed_readiness = self
            .failed_readiness
            .private_bytes(262144)
            .map_err(|_| WalletError::Artifact)?;
        if scope == Scope::S05Claim {
            require(self.controller_parent.is_none() && self.failed_cleanup.is_none())?;
            require(
                failed_readiness
                    .windows(b"P5_PRIVATE_SCOPE".len())
                    .any(|w| w == b"P5_PRIVATE_SCOPE"),
            )
        } else {
            // This actor was controller-stopped before Gate G. Retain the
            // successful assembler's empty stderr and the original failed run;
            // neither this fact nor a missing inclusion grants release authority.
            require(
                (if matches!(scope, Scope::S06R3Fund | Scope::S06R3Readiness) {
                    failed_readiness
                        .windows(b"write_guard_count=0".len())
                        .any(|v| v == b"write_guard_count=0")
                } else {
                    failed_readiness.is_empty()
                }) && self.parent_deadline_monotonic_ns == scope.phase_deadline(),
            )?;
            let controller = self
                .controller_parent
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            let cleanup = self
                .failed_cleanup
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            require(
                controller.path == root.join("controller-parent.json")
                    && cleanup.path == root.join(scope.cleanup()),
            )?;
            let controller = json(controller)?;
            let cleanup = json(cleanup)?;
            require(
                controller["schema"] == "cec-swaps-s06-parent-v1"
                    && controller["boot_id"] == boot.trim()
                    && controller["deadline_monotonic_ns"] == scope.controller_deadline()
                    && controller["budget_seconds"] == 14400
                    && controller["cleanup_reserve_seconds"] == 480
                    && cleanup["scope"] == "s06-pair"
                    && cleanup["success"] == false
                    && cleanup["original_parent_deadline_ns"] == scope.controller_deadline()
                    && cleanup["native_stop_complete"] == true
                    && cleanup["owned_children"].as_array().is_some_and(|rows| {
                        rows.iter()
                            .any(|r| r["label"] == scope.capture() && r["actual_signal"] == 15)
                    }),
            )
        }
    }
}
fn local_release(selected: &ReleaseSettings) -> bool {
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        matches!(selected, ReleaseSettings::Local { .. })
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    {
        let _ = selected;
        false
    }
}
fn require_retained_stage(
    has_outbox: bool,
    proof_dispatched: bool,
    initially_protected: bool,
    complete_frames: bool,
) -> Result<()> {
    require(has_outbox && proof_dispatched && initially_protected && complete_frames)
}
#[cfg(test)]
fn exact_original(command: &TypedRuntimeCommand) -> bool {
    Scope::S05Claim.exact_original(command)
}
fn selected_pin<'a>(
    claim: Option<&'a PinnedFile>,
    fund: Option<&'a PinnedFile>,
) -> Result<Option<(Scope, &'a PinnedFile)>> {
    match (claim, fund) {
        (None, None) => Ok(None),
        (Some(pin), None) => Ok(Some((Scope::S05Claim, pin))),
        (None, Some(pin))
            if pin.path
                == Path::new(FUND_ROOT).join("w/r/swap-fund-collection-continuation.json") =>
        {
            Ok(Some((Scope::S06FundCollection, pin)))
        }
        (None, Some(pin))
            if pin.path == Path::new(R3_FUND_ROOT).join("w/r/swap-fund-continuation.json") =>
        {
            Ok(Some((Scope::S06R3Fund, pin)))
        }
        (None, Some(pin))
            if pin.path
                == Path::new(R3_FUND_ROOT).join("w/r/swap-fund-readiness-continuation.json") =>
        {
            Ok(Some((Scope::S06R3Readiness, pin)))
        }
        (None, Some(pin)) => Ok(Some((Scope::S06Fund, pin))),
        (Some(_), Some(_)) => Err(WalletError::RecoveryGuarded),
    }
}
fn exact_admission(
    scope: Scope,
    root: &Path,
    wallet: &Path,
    keyring: &Path,
    pin: &Path,
    local: bool,
) -> Result<()> {
    let owner = scope.root().join(scope.owner());
    require(
        cfg!(feature = "pndr-local-network-candidate")
            && root == scope.root()
            && wallet == owner.join("wallet")
            && keyring == owner.join("keyring")
            && local
            && pin == owner.join(scope.pin_name()),
    )
}
impl LegacyContinuation {
    pub(crate) fn load(config: &OwnerRuntimeConfig) -> Result<Option<Self>> {
        let Some((scope, pin)) = selected_pin(
            config.swap_claim_continuation.as_ref(),
            config.swap_fund_continuation.as_ref(),
        )?
        else {
            return Ok(None);
        };
        exact_admission(
            scope,
            &config.owner_root,
            &config.wallet_directory,
            &config.keyring_directory,
            &pin.path,
            local_release(&config.release),
        )?;
        let selected: Selection = serde_json::from_slice(
            &pin.private_bytes(32768)
                .map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        selected.evidence(scope)?;
        let sampled_instant = Instant::now();
        let deadline = original_deadline(
            selected.parent_deadline_monotonic_ns,
            monotonic_ns()?,
            sampled_instant,
        )?;
        Ok(Some(Self {
            scope,
            selected,
            pin: pin.clone(),
            deadline,
            used: false,
        }))
    }
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }
    pub(crate) fn allows(&self, command: &TypedRuntimeCommand) -> bool {
        self.scope.allows(command)
    }
    pub(crate) fn consume(
        &mut self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        trusted_now: u64,
    ) -> Result<()> {
        require(
            !self.used
                && Instant::now() < self.deadline
                && monotonic_ns()? < self.selected.parent_deadline_monotonic_ns,
        )?;
        self.selected.evidence(self.scope)?;
        // Re-read the immutable selection before consuming its one use.
        self.pin
            .private_bytes(32768)
            .map_err(|_| WalletError::Artifact)?;
        let actual = crate::swap_owner::native_context(view)?;
        require(
            (match self.scope {
                Scope::S05Claim => view.network_descriptor().swaps_s05_local(),
                Scope::S06Fund
                | Scope::S06FundCollection
                | Scope::S06R3Fund
                | Scope::S06R3Readiness => view.network_descriptor().swaps_s06_local(),
            }) && actual == self.selected.native_context
                && wallet.nam_owner()?.bytes() == full_id(&self.selected.owner_hex)?
                && hex::encode(operation.command) == self.scope.command()
                && hex::encode(operation.native_command) == self.scope.native(),
        )?;
        let approval = operation.swap().ok_or(WalletError::Request)?;
        require(
            approval.branch as u64 == self.scope.branch()
                && approval.fee == 1
                && hex::encode(approval.trade) == self.scope.trade(),
        )?;
        let trade = wallet.store.swap_trade(&approval.trade)?;
        let (approved, _) = trade.restore(&actual, wallet.nam_owner()?.bytes())?;
        match self.scope {
            Scope::S05Claim => require(
                trade.role == Role::ExternalContributor
                    && approved.intent().claim_owner.bytes() == trade.owner,
            )?,
            Scope::S06Fund
            | Scope::S06FundCollection
            | Scope::S06R3Fund
            | Scope::S06R3Readiness => {
                require(
                    trade.role == Role::NativeContributor
                        && approved.intent().refund_owner.bytes() == trade.owner,
                )?;
                approved
                    .check_new_funding(approved.intent(), trusted_now)
                    .map_err(|_| WalletError::RecoveryGuarded)?;
            }
        }
        require_retained_stage(
            wallet
                .store
                .pndr_outbox(&operation.native_command)?
                .is_some(),
            wallet.pndr_owner_proof_dispatched(operation.native_command)?,
            wallet
                .store
                .pndr_workflow_initial_protection(&operation.native_command)?,
            wallet
                .store
                .pndr_frames(&operation.native_command)?
                .is_some(),
        )?;
        let outbox = wallet
            .store
            .pndr_outbox(&operation.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
            .map_err(|_| WalletError::Artifact)?;
        require(
            outbox.command == operation.native_command
                && hex::encode(outbox.tx) == self.selected.transaction_id_hex
                && candidate.identity().map_err(|_| WalletError::Artifact)? == outbox.tx
                && digest(&outbox.bytes) == self.selected.candidate_sha256_hex
                && digest(&candidate.proof) == self.selected.proof_sha256_hex
                && matches!(wallet.store.intent_state(&operation.native_command)?, Some(crate::wallet_store::IntentState::Proved{tx}) if tx==outbox.tx)
                && view
                    .applied(&outbox.tx)
                    .map_err(|_| WalletError::History)?
                    .is_none(),
        )?;
        let request = wallet
            .store
            .pndr_send_request(&operation.native_command)?
            .ok_or(WalletError::Artifact)?;
        let plan = request.swap.as_ref().ok_or(WalletError::Artifact)?;
        let intent = wallet.store.intent_data(&operation.native_command)?;
        wallet.store.check_swap_reservation(&intent, plan)?;
        plan.check_candidate(&trade, &intent, &candidate)?;
        let financial = json(&self.selected.financial_capture)?;
        require(
            financial["inputs"]
                == serde_json::to_value(intent.inputs.iter().map(hex::encode).collect::<Vec<_>>())
                    .map_err(|_| WalletError::Artifact)?,
        )?;
        for nf in &intent.inputs {
            require(
                view.spend(nf).map_err(|_| WalletError::History)?.is_none()
                    && wallet
                        .store
                        .lock_data(nf)?
                        .is_some_and(|lock| lock.original == outbox.tx),
            )?;
        }
        require(
            view.spend(&trade.consumption)
                .map_err(|_| WalletError::History)?
                .is_none(),
        )?;
        let mut frames = Vec::new();
        for index in 0..outbox.outputs.len() {
            for (purpose, name) in [
                (Purpose::Delivery, "delivery"),
                (Purpose::Recovery, "recovery"),
            ] {
                if let Some(frame) =
                    wallet
                        .store
                        .pndr_frame(&operation.native_command, index, purpose)?
                {
                    frames.push(Frame {
                        index,
                        purpose: name.into(),
                        sha256: digest(&frame),
                    });
                }
            }
        }
        require(frames == self.selected.frames && !frames.is_empty())?;
        wallet.store.check_native_writable()?;
        wallet.store.check_joint_selection(view.selection_hash())?;
        require(
            Instant::now() < self.deadline
                && monotonic_ns()? < self.selected.parent_deadline_monotonic_ns,
        )?;
        let marker = self
            .selected
            .root
            .join(self.scope.owner())
            .join(self.scope.marker());
        consume_marker(&marker, self.pin.sha256_hex.as_bytes())?;
        self.used = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "explicit retained config-only check; no wallet, services, queue or marker consumption"]
    fn retained_original_claim_config_loads_without_wallet_or_consumption() {
        let path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S05_CLAIM_CONFIG_TEST")
                .expect("explicit private config path"),
        );
        let root = Path::new(cec_core::pndr_swaps_s05_binding::RUN_ROOT);
        assert_eq!(path, root.join("s05-native-claim-continue-config.json"));
        let raw = crate::secret_store::read_private(&path, 262144).expect("private config bytes");
        let config: OwnerRuntimeConfig =
            serde_json::from_slice(&raw).expect("original runtime config codec");
        let marker = root.join("w/q/swap-claim-continuation.used");
        assert!(std::fs::symlink_metadata(&marker).is_err());
        let selected = LegacyContinuation::load(&config)
            .expect("retained exact continuation evidence")
            .expect("explicit selection");
        assert_eq!(
            selected.selected.parent_deadline_monotonic_ns,
            474342269359297
        );
        assert!(selected.deadline() > Instant::now());
        assert!(!selected.used);
        assert!(std::fs::symlink_metadata(&marker).is_err());
        config
            .swap_claim_continuation
            .as_ref()
            .unwrap()
            .private_bytes(32768)
            .expect("selection bytes remain immutable");
    }
    #[test]
    fn original_claim_record_uses_lossless_ipc_bytes() {
        let command = TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::ProtectiveClaim {
                admission: None,
                command_id: COMMAND.into(),
                trade_id_hex: TRADE.into(),
                fee: 1,
            },
        };
        let request = RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command,
        };
        let bytes = serde_json::to_vec(&request).unwrap();
        let record = serde_json::json!({"schema":"cec-wallet-runtime-client-request-v1", "local_request_id":COMMAND,
            "socket_path_sha256_hex":"11".repeat(32),"request_sha256_hex":digest(&bytes),"request":request});
        let record_bytes = serde_json::to_vec(&record).unwrap();
        let decoded: OriginalRequest<'_> = serde_json::from_slice(&record_bytes).unwrap();
        let typed = crate::runtime_ipc::decode_request(decoded.request.get().as_bytes()).unwrap();
        assert!(exact_original(&typed.command));
        assert_eq!(
            decoded.request_sha256_hex,
            digest(&serde_json::to_vec(&typed).unwrap())
        );
    }
    #[test]
    fn original_claim_selection_rejects_other_commands_and_expired_parent() {
        let exact = TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::ProtectiveClaim {
                admission: None,
                command_id: COMMAND.into(),
                trade_id_hex: TRADE.into(),
                fee: 1,
            },
        };
        assert!(exact_original(&exact));
        for operation in [
            crate::swap_owner::Command::ProtectiveClaim {
                admission: None,
                command_id: "11".repeat(16),
                trade_id_hex: TRADE.into(),
                fee: 1,
            },
            crate::swap_owner::Command::ProtectiveClaim {
                admission: None,
                command_id: COMMAND.into(),
                trade_id_hex: "22".repeat(32),
                fee: 1,
            },
            crate::swap_owner::Command::ProtectiveClaim {
                admission: None,
                command_id: COMMAND.into(),
                trade_id_hex: TRADE.into(),
                fee: 2,
            },
            crate::swap_owner::Command::Refund {
                admission: None,
                command_id: COMMAND.into(),
                trade_id_hex: TRADE.into(),
                fee: 1,
            },
        ] {
            assert!(!exact_original(&TypedRuntimeCommand::Swap { operation }));
        }
        let now = Instant::now();
        assert_eq!(
            original_deadline(200, 100, now).unwrap(),
            now + Duration::from_nanos(100)
        );
        assert!(original_deadline(200, 200, now).is_err());
        assert!(original_deadline(200, 201, now).is_err());
    }
    #[test]
    fn original_claim_selection_refuses_missing_outbox_or_unprotected_stage() {
        assert!(require_retained_stage(true, true, true, true).is_ok());
        assert!(require_retained_stage(false, true, true, true).is_err());
        assert!(require_retained_stage(true, true, false, true).is_err());
        assert!(require_retained_stage(true, false, true, true).is_err());
        assert!(require_retained_stage(false, false, false, false).is_err());
        assert!(require_retained_stage(true, true, true, false).is_err());
    }
    #[test]
    fn original_claim_selection_consumes_one_use_without_overwrite() {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!(
            "cec-s05-claim-use-{}-{}",
            std::process::id(),
            monotonic_ns().unwrap()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let marker = path.join("used");
        consume_marker(&marker, b"first").unwrap();
        assert!(consume_marker(&marker, b"second").is_err());
        assert_eq!(std::fs::read(&marker).unwrap(), b"first");
        // A fixed release successor consumes a distinct pin without resetting
        // the original/readiness consumption markers.
        let readiness = path.join("swap-s08-protected-claim-readiness.used");
        let release = path.join("swap-s08-protected-claim-release.used");
        consume_marker(&readiness, b"readiness").unwrap();
        consume_marker(&release, b"release").unwrap();
        assert!(consume_marker(&release, b"replacement").is_err());
        assert_eq!(std::fs::read(&readiness).unwrap(), b"readiness");
        assert_eq!(std::fs::read(&release).unwrap(), b"release");
        let base_pin = path.join(S08_HANDOVER_PIN);
        let amended_pin = path.join(S08_HANDOVER_TIME_PIN);
        let handover = protected_s08_used_path(&base_pin, false).unwrap();
        let amended_use = protected_s08_used_path(&amended_pin, true).unwrap();
        assert_eq!(handover, amended_use);
        let amended_pin_sha256 = digest(b"fixed-handover-time-sidecar");
        consume_marker(&amended_use, amended_pin_sha256.as_bytes()).unwrap();
        assert!(consume_marker(&amended_use, b"second-amendment").is_err());
        assert!(consume_marker(&handover, b"prior-base-pin").is_err());
        assert_eq!(
            std::fs::read(&handover).unwrap(),
            amended_pin_sha256.as_bytes()
        );
        assert_eq!(std::fs::read(&release).unwrap(), b"release");
        assert!(!amended_pin.with_extension("used").exists());
        // Exercise the actual capability clock check, with a current inner
        // Claim interval. This is timing DATA, not a wallet/proof capability.
        let mono = monotonic_ns().unwrap();
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
            .to_owned();
        let clock = serde_json::json!({"schema":S08_PROTECTED_CLOCK_SCHEMA,
            "handover_time_amendment":true,"handover_successor":true,"readiness_correction":false,"release_successor":false,"release_execution_successor":false,
            "budget_seconds":9000,"cleanup_reserve_seconds":600,"boot_id":boot,
            "started_monotonic_ns":mono,"action_deadline_monotonic_ns":mono+8_400_000_000_000u64,"deadline_monotonic_ns":mono+9_000_000_000_000u64,
            "start_unix":unix,"action_deadline_unix":unix+8400,"deadline_unix":unix+9000,
            "expected":{"command_id_hex":S08_COMMAND,"native_command_hex":S08_NATIVE,"trade_id_hex":S08_TRADE}});
        let mut grant = crate::swap_monitor::CompletionGrant {
            c1_progress_digest: [1; 32],
            c1_grant_digest: [2; 32],
            request_digest: [3; 32],
            intent_digest: [4; 32],
            public_preimage_digest: [5; 32],
            authority: crate::swap_monitor::RecoveredAuthority {
                wallet: [6; 32],
                pair: [7; 32],
                generation: 2,
                session: [8; 32],
            },
            supplement: [9; 32],
            boot_id: boot,
            started_monotonic_ns: mono,
            action_deadline_monotonic_ns: mono + 6_600_000_000_000u64,
            bounds: crate::swap_monitor::Bounds {
                start_unix: unix,
                deadline_unix: unix + 6600,
                max_height: 4095,
                max_ticks: 64,
                poll_seconds: 1,
                max_backoff_seconds: 1,
            },
        };
        stamp_unused_handover_inner_clock(&mut grant, &clock, mono, unix).unwrap();
        assert!(grant.valid());
        assert_eq!(
            grant.action_deadline_monotonic_ns - grant.started_monotonic_ns,
            6_600_000_000_000
        );
        let mut later = grant.clone();
        stamp_unused_handover_inner_clock(
            &mut later,
            &clock,
            mono + 2_403_000_000_000,
            unix + 2403,
        )
        .unwrap();
        assert_eq!(later.bounds.deadline_unix - later.bounds.start_unix, 5997);
        assert_eq!(later.action_deadline_monotonic_ns, mono + 8_400_000_000_000);
        assert!(completion_clock_interval_matches(&clock, &later, true));
        assert!(!completion_clock_interval_matches(&clock, &later, false));
        let mut original_clock = clock.clone();
        original_clock["started_monotonic_ns"] = serde_json::json!(grant.started_monotonic_ns);
        original_clock["action_deadline_monotonic_ns"] =
            serde_json::json!(grant.action_deadline_monotonic_ns);
        original_clock["start_unix"] = serde_json::json!(grant.bounds.start_unix);
        original_clock["action_deadline_unix"] = serde_json::json!(grant.bounds.deadline_unix);
        assert!(completion_clock_interval_matches(
            &original_clock,
            &grant,
            false
        ));
        for field in 0..5 {
            let mut crossed = grant.clone();
            match field {
                0 => {
                    crossed.started_monotonic_ns = mono - 1;
                    crossed.bounds.start_unix = unix - 1;
                }
                1 => {
                    crossed.started_monotonic_ns = mono + 2_000_000_000;
                }
                2 => {
                    crossed.action_deadline_monotonic_ns += 1;
                }
                3 => {
                    crossed.action_deadline_monotonic_ns += 1_000_000_000;
                    crossed.bounds.deadline_unix += 1;
                }
                _ => {
                    crossed.boot_id = "crossed".into();
                }
            }
            assert!(!completion_clock_interval_matches(&clock, &crossed, true));
            if field == 3 {
                assert!(!crossed.valid());
            } // Generic >6600 remains refused.
        }
        let mut outside = later.clone();
        outside.action_deadline_monotonic_ns += 1_000_000_000;
        outside.bounds.deadline_unix += 1;
        assert!(!completion_clock_interval_matches(&clock, &outside, true));
        assert!(
            stamp_unused_handover_inner_clock(
                &mut later,
                &clock,
                mono + 8_400_000_000_000,
                unix + 8400
            )
            .is_err()
        );
        let raw = serde_json::to_vec(&clock).unwrap();
        let clock_path = path.join("actual-inner-clock.json");
        consume_marker(&clock_path, &raw).unwrap();
        grant.supplement = full_id(&digest(&raw)).unwrap();
        let clock_pin = PinnedFile {
            path: clock_path,
            sha256_hex: digest(&raw),
        };
        let mut checked = ProtectedS08 {
            selected: ProtectedSelection {
                schema: S08_PROTECTED_PIN_SCHEMA.into(),
                clock: clock_pin.clone(),
                query: clock_pin.clone(),
            },
            pin: clock_pin,
            deadline: Instant::now() + Duration::from_secs(60),
            used: false,
            readiness: false,
            release: false,
            release_execution: false,
            handover: true,
            handover_time: true,
            time_startup: false,
        };
        checked.check_clock(&grant).unwrap();
        later.supplement = grant.supplement;
        assert!(completion_clock_interval_matches(&clock, &later, true));
        assert!(checked.check_clock(&later).is_err()); // Not started yet.
        let mut startup_clock = clock.clone();
        startup_clock["handover_time_startup_execution"] = serde_json::json!(true);
        let raw = serde_json::to_vec(&startup_clock).unwrap();
        let startup_path = path.join("startup-inner-clock.json");
        consume_marker(&startup_path, &raw).unwrap();
        let mut startup_grant = grant.clone();
        startup_grant.supplement = full_id(&digest(&raw)).unwrap();
        checked.selected.clock = PinnedFile {
            path: startup_path,
            sha256_hex: digest(&raw),
        };
        assert!(checked.check_clock(&startup_grant).is_err());
        checked.time_startup = true;
        checked.check_clock(&startup_grant).unwrap();
        checked.time_startup = false;
        let mut expired = grant.clone();
        expired.started_monotonic_ns = mono - 2_000_000_000;
        expired.action_deadline_monotonic_ns = mono - 1_000_000_000;
        expired.bounds.start_unix = unix - 2;
        expired.bounds.deadline_unix = unix - 1;
        assert!(expired.valid());
        let mut old_start = clock.clone();
        old_start["started_monotonic_ns"] = serde_json::json!(mono - 10_000_000_000);
        old_start["action_deadline_monotonic_ns"] = serde_json::json!(mono + 8_390_000_000_000u64);
        old_start["deadline_monotonic_ns"] = serde_json::json!(mono + 8_990_000_000_000u64);
        old_start["start_unix"] = serde_json::json!(unix - 10);
        old_start["action_deadline_unix"] = serde_json::json!(unix + 8390);
        old_start["deadline_unix"] = serde_json::json!(unix + 8990);
        let raw = serde_json::to_vec(&old_start).unwrap();
        let expired_clock_path = path.join("expired-inner-clock.json");
        consume_marker(&expired_clock_path, &raw).unwrap();
        expired.supplement = full_id(&digest(&raw)).unwrap();
        checked.selected.clock = PinnedFile {
            path: expired_clock_path,
            sha256_hex: digest(&raw),
        };
        assert!(completion_clock_interval_matches(
            &old_start, &expired, true
        ));
        assert!(checked.check_clock(&expired).is_err()); // Expired, despite valid containment.
        let empty = path.join("empty-stderr");
        consume_marker(&empty, b"").unwrap();
        let pin = PinnedFile {
            path: empty,
            sha256_hex: digest(b""),
        };
        assert!(pin.private_bytes(0).unwrap().is_empty());
        std::fs::remove_dir_all(&path).unwrap();
    }
    #[test]
    fn original_fund_scope_codec_and_command_allowlist_are_exact() {
        let operation = crate::swap_owner::Command::Fund {
            admission: None,
            command_id: FUND_COMMAND.into(),
            approval_id_hex: FUND_APPROVAL.into(),
            claimant_root_hex: FUND_CLAIMANT.into(),
            fee: 1,
        };
        let request = RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::Swap { operation },
        };
        let bytes = serde_json::to_vec(&request).unwrap();
        let record = serde_json::json!({"schema":"cec-wallet-runtime-client-request-v1","local_request_id":FUND_COMMAND,"socket_path_sha256_hex":"11".repeat(32),"request_sha256_hex":digest(&bytes),"request":request});
        let raw = serde_json::to_vec(&record).unwrap();
        let original: OriginalRequest<'_> = serde_json::from_slice(&raw).unwrap();
        let typed = crate::runtime_ipc::decode_request(original.request.get().as_bytes()).unwrap();
        assert!(Scope::S06Fund.exact_original(&typed.command));
        assert!(!Scope::S05Claim.exact_original(&typed.command));
        assert_eq!(
            original.request_sha256_hex,
            digest(&serde_json::to_vec(&typed).unwrap())
        );
        assert!(!Scope::S06Fund.allows(&typed.command)); // original Fund cannot be redelivered.
        assert!(Scope::S06Fund.allows(&TypedRuntimeCommand::Status));
        assert!(Scope::S06Fund.allows(&TypedRuntimeCommand::CommandStatus {
            command_id: FUND_COMMAND.into()
        }));
        assert!(Scope::S06Fund.allows(&TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Continue {
                command_id: FUND_COMMAND.into()
            }
        }));
        for command in [
            TypedRuntimeCommand::Pause,
            TypedRuntimeCommand::Resume,
            TypedRuntimeCommand::CommandStatus {
                command_id: COMMAND.into(),
            },
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Continue {
                    command_id: COMMAND.into(),
                },
            },
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Refund {
                    admission: None,
                    command_id: FUND_COMMAND.into(),
                    trade_id_hex: FUND_TRADE.into(),
                    fee: 1,
                },
            },
        ] {
            assert!(!Scope::S06Fund.allows(&command));
        }
        for (command, approval, claimant, fee) in [
            (COMMAND, FUND_APPROVAL, FUND_CLAIMANT, 1),
            (FUND_COMMAND, TRADE, FUND_CLAIMANT, 1),
            (FUND_COMMAND, FUND_APPROVAL, TRADE, 1),
            (FUND_COMMAND, FUND_APPROVAL, FUND_CLAIMANT, 2),
        ] {
            assert!(!Scope::S06Fund.exact_original(&TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Fund {
                    admission: None,
                    command_id: command.into(),
                    approval_id_hex: approval.into(),
                    claimant_root_hex: claimant.into(),
                    fee
                }
            }));
        }
    }
    #[test]
    fn original_fund_admission_refuses_s05_owner_root_pin_and_dual_selection() {
        let scope = Scope::S06Fund;
        let root = scope.root();
        let owner = root.join(scope.owner());
        let wallet = owner.join("wallet");
        let keyring = owner.join("keyring");
        let path = owner.join(scope.pin_name());
        assert_eq!(
            exact_admission(scope, root, &wallet, &keyring, &path, true).is_ok(),
            cfg!(feature = "pndr-local-network-candidate")
        );
        assert!(
            exact_admission(
                scope,
                Scope::S05Claim.root(),
                &wallet,
                &keyring,
                &path,
                true
            )
            .is_err()
        );
        assert!(
            exact_admission(scope, root, &root.join("w/q/wallet"), &keyring, &path, true).is_err()
        );
        assert!(
            exact_admission(scope, root, &wallet, &root.join("w/q/keyring"), &path, true).is_err()
        );
        assert!(
            exact_admission(
                scope,
                root,
                &wallet,
                &keyring,
                &owner.join("swap-claim-continuation.json"),
                true
            )
            .is_err()
        );
        assert!(exact_admission(scope, root, &wallet, &keyring, &path, false).is_err());
        let pin = PinnedFile {
            path,
            sha256_hex: "11".repeat(32),
        };
        assert!(selected_pin(Some(&pin), Some(&pin)).is_err());
        assert!(selected_pin(None, None).unwrap().is_none());
        assert_eq!(
            selected_pin(None, Some(&pin)).unwrap().unwrap().0,
            Scope::S06Fund
        );
        assert_ne!(Scope::S05Claim.marker(), Scope::S06Fund.marker());
    }
    #[test]
    #[ignore = "explicit S06 retained config-only check; no wallet, services, jobs or marker consumption"]
    fn retained_original_fund_config_loads_without_wallet_or_consumption() {
        let path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S06_FUND_CONFIG_TEST")
                .expect("explicit exact private continuation config"),
        );
        let root = Scope::S06Fund.root();
        assert_eq!(
            path,
            root.join("s06-native-fund-continuation-preflight-config.json")
        );
        let marker = root.join("w/r/swap-fund-continuation.used");
        let absent = || matches!(std::fs::symlink_metadata(&marker),Err(e) if e.kind()==std::io::ErrorKind::NotFound);
        assert!(absent());
        let raw = crate::secret_store::read_private(&path, 262144).expect("private config");
        let config: OwnerRuntimeConfig =
            serde_json::from_slice(&raw).expect("actual owner config codec");
        assert!(config.swap_claim_continuation.is_none());
        assert!(config.swap_fund_continuation.is_some());
        let selected = LegacyContinuation::load(&config)
            .expect("exact evidence and config")
            .expect("explicit S06 selection");
        assert_eq!(selected.scope, Scope::S06Fund);
        assert_eq!(
            selected.selected.parent_deadline_monotonic_ns,
            FUND_PHASE_DEADLINE
        );
        assert!(selected.deadline() > Instant::now());
        assert!(!selected.used);
        assert!(absent());
    }
    #[test]
    #[ignore = "explicit second original Fund collection config-only preflight; no wallet/services/jobs/consumption"]
    fn retained_original_fund_collection_config_loads_without_wallet_or_consumption() {
        let root = Scope::S06FundCollection.root();
        let path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S06_FUND_COLLECTION_CONFIG_TEST")
                .expect("explicit private collection preflight config"),
        );
        assert_eq!(
            path,
            root.join("s06-native-fund-collection-preflight-config.json")
        );
        let marker = root.join("w/r/swap-fund-collection-continuation.used");
        let absent = || matches!(std::fs::symlink_metadata(&marker),Err(e) if e.kind()==std::io::ErrorKind::NotFound);
        assert!(absent());
        assert_eq!(
            crate::secret_store::read_private(&root.join("w/r/swap-fund-continuation.used"), 64)
                .unwrap(),
            b"8a58f4faa996b57ed0005f51e8a9d99ec2e25e0039479c3ada508ea05e4f0494"
        );
        let raw = crate::secret_store::read_private(&path, 262144).unwrap();
        let config: OwnerRuntimeConfig = serde_json::from_slice(&raw).unwrap();
        assert!(config.swap_claim_continuation.is_none());
        let selected = LegacyContinuation::load(&config)
            .expect("exact retained collection evidence")
            .expect("explicit new collection selection");
        assert_eq!(selected.scope, Scope::S06FundCollection);
        assert_eq!(
            selected.selected.parent_deadline_monotonic_ns,
            FUND_PHASE_DEADLINE
        );
        assert!(selected.deadline() > Instant::now() && !selected.used && absent());
    }
    #[test]
    #[ignore = "explicit r3 original Fund config-only check; no wallet/services/jobs/marker consumption"]
    fn retained_r3_original_fund_config_loads_without_wallet_or_consumption() {
        let root = Scope::S06R3Fund.root();
        let path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S06_R3_FUND_CONFIG_TEST")
                .expect("explicit r3 private preflight config"),
        );
        assert_eq!(
            path,
            root.join("s06-native-fund-continuation-preflight-config.json")
        );
        let marker = root.join("w/r/swap-fund-continuation.used");
        let absent = || matches!(std::fs::symlink_metadata(&marker),Err(e) if e.kind()==std::io::ErrorKind::NotFound);
        assert!(absent());
        let config: OwnerRuntimeConfig =
            serde_json::from_slice(&crate::secret_store::read_private(&path, 262144).unwrap())
                .unwrap();
        assert!(config.swap_claim_continuation.is_none());
        let selected = LegacyContinuation::load(&config)
            .expect("exact r3 original query and failure evidence")
            .expect("explicit r3 selection");
        assert_eq!(selected.scope, Scope::S06R3Fund);
        assert_eq!(
            selected.selected.parent_deadline_monotonic_ns,
            R3_FUND_PHASE_DEADLINE
        );
        assert!(selected.deadline() > Instant::now() && !selected.used && absent());
    }
    #[test]
    fn r3_original_fund_scope_refuses_r2_and_other_approval_or_deadline() {
        let scope = Scope::S06R3Fund;
        let command = TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Fund {
                admission: None,
                command_id: R3_FUND_COMMAND.into(),
                approval_id_hex: R3_FUND_APPROVAL.into(),
                claimant_root_hex: R3_FUND_CLAIMANT.into(),
                fee: 1,
            },
        };
        assert!(scope.exact_original(&command));
        assert!(!Scope::S06Fund.exact_original(&command));
        assert!(!scope.allows(&command));
        assert!(scope.allows(&TypedRuntimeCommand::CommandStatus {
            command_id: R3_FUND_COMMAND.into()
        }));
        assert!(!scope.allows(&TypedRuntimeCommand::CommandStatus {
            command_id: FUND_COMMAND.into()
        }));
        let owner = scope.root().join("w/r");
        let pin = PinnedFile {
            path: owner.join(scope.pin_name()),
            sha256_hex: "11".repeat(32),
        };
        assert_eq!(selected_pin(None, Some(&pin)).unwrap().unwrap().0, scope);
        assert!(
            exact_admission(
                scope,
                Scope::S06Fund.root(),
                &owner.join("wallet"),
                &owner.join("keyring"),
                &pin.path,
                true
            )
            .is_err()
        );
        assert_eq!(scope.phase_deadline(), 494562879543840);
        assert_eq!(scope.controller_deadline(), 501227469520553);
        assert_ne!(scope.phase_deadline(), Scope::S06Fund.phase_deadline());
        let wrong = TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Fund {
                admission: None,
                command_id: R3_FUND_COMMAND.into(),
                approval_id_hex: FUND_APPROVAL.into(),
                claimant_root_hex: R3_FUND_CLAIMANT.into(),
                fee: 1,
            },
        };
        assert!(!scope.exact_original(&wrong));
    }
    #[test]
    #[ignore = "explicit r3 readiness continuation config-only check; no wallet/services/jobs/consumption"]
    fn retained_r3_fund_readiness_config_loads_without_wallet_or_consumption() {
        let root = Scope::S06R3Readiness.root();
        let path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S06_R3_FUND_READINESS_CONFIG_TEST")
                .expect("explicit readiness config"),
        );
        assert_eq!(
            path,
            root.join("s06-native-fund-readiness-preflight-config.json")
        );
        let marker = root.join("w/r/swap-fund-readiness-continuation.used");
        let absent = || matches!(std::fs::symlink_metadata(&marker),Err(e) if e.kind()==std::io::ErrorKind::NotFound);
        assert!(absent());
        let config: OwnerRuntimeConfig =
            serde_json::from_slice(&crate::secret_store::read_private(&path, 262144).unwrap())
                .unwrap();
        assert!(config.swap_claim_continuation.is_none());
        let selected = LegacyContinuation::load(&config)
            .expect("exact consumed cap and readiness failure evidence")
            .expect("explicit readiness selection");
        assert_eq!(selected.scope, Scope::S06R3Readiness);
        assert_eq!(
            selected.selected.parent_deadline_monotonic_ns,
            R3_FUND_PHASE_DEADLINE
        );
        assert!(selected.deadline() > Instant::now() && !selected.used && absent());
    }
}
