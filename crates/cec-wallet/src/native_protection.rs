//! Protection DATA for one exact retained PNDR original. The private owner
//! authenticates each observation and owns any eligible repair.

use serde::{Deserialize, Serialize};
use std::time::Duration;

pub(crate) const CURRENT_PROTECTION_OBSERVATION_AGE: Duration = Duration::from_secs(30);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionRequest {
    pub original_command_id: String,
    pub original_request_sha256_hex: String,
    pub ticket: [u8; 32],
    pub action: ProtectionAction,
}

impl ProtectionRequest {
    pub(crate) fn valid(&self) -> bool {
        crate::pndr_api::hex_id(&self.original_command_id, 32)
            && crate::pndr_api::hex_id(&self.original_request_sha256_hex, 64)
            && self.ticket != [0; 32]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionAction {
    StartObserve,
    StartRepair,
    Collect,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionResponse {
    pub request: ProtectionRequest,
    pub phase: ProtectionPhase,
    pub state: ProtectionState,
}

impl ProtectionResponse {
    pub(crate) fn valid(&self) -> bool {
        self.request.valid()
            && match self.request.action {
                ProtectionAction::StartObserve => self.phase == ProtectionPhase::Observe,
                ProtectionAction::StartRepair => self.phase == ProtectionPhase::Repair,
                ProtectionAction::Collect => true,
            }
            && match &self.state {
                ProtectionState::Pending => true,
                ProtectionState::Complete(observation) => observation.valid(),
            }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionPhase {
    Observe,
    Repair,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "observation",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ProtectionState {
    Pending,
    Complete(Box<ProtectionObservation>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionObservation {
    pub status: ProtectionStatus,
    pub reason: ProtectionReason,
    pub checked_at_unix: Option<u64>,
    pub last_verified_at_unix: Option<u64>,
    /// Retained evidence of the initial obligation check is historical.
    pub initial_protection_verified: bool,
    pub checked_native_generation: Option<u64>,
    pub checked_public_height: Option<u64>,
    pub required_copies: u8,
    pub verified_copies: u8,
    /// Original enrolled copy order, without provider endpoints or identifiers.
    pub copy_states: [ProtectionCopyState; 2],
    pub native_cut: ProtectionCheck,
    pub recovery: ProtectionCheck,
    pub retention: ProtectionCheck,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_until_unix: Option<u64>,
    pub capacity: ProtectionCheck,
    pub repair: ProtectionRepair,
    pub notice: Option<ProtectionNotice>,
    pub last_repair: Option<ProtectionRepairRecord>,
    pub previous_repair: Option<ProtectionRepairRecord>,
}

impl ProtectionObservation {
    fn valid(&self) -> bool {
        use ProtectionCheck::{Unverified, Verified};
        use ProtectionCopyState::Missing;
        use ProtectionStatus::*;
        let copies = self
            .copy_states
            .iter()
            .filter(|&&state| state == ProtectionCopyState::Verified)
            .count();
        let verified_cut = self.checked_at_unix.is_some()
            && self.checked_native_generation.is_some()
            && self.checked_public_height.is_some()
            && [
                self.native_cut,
                self.recovery,
                self.retention,
                self.capacity,
            ] == [Verified; 4];
        if self.reason == ProtectionReason::SelectedAssuranceTermElapsed {
            if !(self.status == NeedsAttention
                && self.initial_protection_verified
                && self.retention == Unverified
                && self.recovery == Unverified
                && self.capacity == Unverified
                && self.native_cut == Verified
                && self
                    .checked_at_unix
                    .zip(self.assurance_until_unix)
                    .is_some_and(|(at, until)| until > 0 && at >= until)
                && self.checked_native_generation.is_some()
                && self.checked_public_height.is_some()
                && self.required_copies == 2
                && self.copy_states == [ProtectionCopyState::Unverified; 2]
                && self.repair == ProtectionRepair::Ineligible)
            {
                return false;
            }
        } else if self.assurance_until_unix.is_some() {
            return false;
        }
        let positive = match self.status {
            Protected => {
                self.reason == ProtectionReason::Verified
                    && self.required_copies == 2
                    && self.verified_copies == 2
                    && verified_cut
            }
            ReducedRedundancy => {
                self.required_copies == 2
                    && self.verified_copies == 1
                    && self.copy_states.contains(&Missing)
                    && verified_cut
            }
            NotApplicable => {
                self.reason == ProtectionReason::NoObligation
                    && self.required_copies == 0
                    && self.copy_states == [ProtectionCopyState::Unverified; 2]
                    && self.repair == ProtectionRepair::Ineligible
                    && [
                        self.native_cut,
                        self.recovery,
                        self.retention,
                        self.capacity,
                    ] == [Unverified; 4]
            }
            NeedsAttention | VerificationUnavailable => true,
        };
        positive
            && copies == usize::from(self.verified_copies)
            && self.verified_copies <= self.required_copies
            && self.required_copies <= 2
            && (self.reason != ProtectionReason::Verified || self.status == Protected)
            && (self.reason != ProtectionReason::NoObligation || self.status == NotApplicable)
            && (self.repair != ProtectionRepair::Eligible || self.status == ReducedRedundancy)
            && (self.notice != Some(ProtectionNotice::Restored) || self.status == Protected)
            && self.previous_repair.is_none_or(|previous| {
                self.last_repair
                    .is_some_and(|last| previous.at_unix <= last.at_unix)
            })
            && self
                .checked_at_unix
                .zip(self.last_verified_at_unix)
                .is_none_or(|(current, historical)| historical <= current)
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    fn unavailable(reason: ProtectionReason) -> Self {
        Self {
            status: ProtectionStatus::VerificationUnavailable,
            reason,
            checked_at_unix: None,
            last_verified_at_unix: None,
            initial_protection_verified: false,
            checked_native_generation: None,
            checked_public_height: None,
            required_copies: 0,
            verified_copies: 0,
            copy_states: [ProtectionCopyState::Unverified; 2],
            native_cut: ProtectionCheck::Unverified,
            recovery: ProtectionCheck::Unverified,
            retention: ProtectionCheck::Unverified,
            assurance_until_unix: None,
            capacity: ProtectionCheck::Unverified,
            repair: ProtectionRepair::Ineligible,
            notice: None,
            last_repair: None,
            previous_repair: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionStatus {
    Protected,
    ReducedRedundancy,
    NeedsAttention,
    VerificationUnavailable,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionReason {
    Verified,
    CopyMissing,
    Unverified,
    NoObligation,
    RouteUnavailable,
    RetentionInsufficient,
    SelectedAssuranceTermElapsed,
    CapacityInsufficient,
    NativeContinuityUnavailable,
    RecoveryUnavailable,
    RepairUncertain,
    OwnerActionRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionCopyState {
    Verified,
    Missing,
    Unverified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionCheck {
    Verified,
    Failed,
    Unverified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionRepair {
    Eligible,
    NotNeeded,
    Ineligible,
    Pending,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionNotice {
    Degraded,
    NeedsAttention,
    Restored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionRepairRecord {
    pub at_unix: u64,
    pub outcome: ProtectionRepairOutcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionRepairOutcome {
    IntentRetained,
    Uncertain,
    VerifiedRestored,
    Refused,
}

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
pub use native::{
    NativeProtectionContext, NativeProtectionCoverage, NativeProtectionDisplay,
    NativeProtectionNextAction, NativeProtectionProgress, NativeProtectionQuery,
};

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
mod native {
    use super::*;
    use crate::{
        Id, Result, WalletError,
        interactive_authority::Session,
        native_network::{AccountRoute, NativeNetwork, ViewToken},
        native_session::NativeWallet,
        pndr_api::Command,
        runtime_client::{ClientError, OriginalCommandRoute, RuntimeClient},
        runtime_ipc::{IpcError, TypedRuntimeCommand},
        wallet_accounts::AccountContext,
    };
    use rand_core::{OsRng, RngCore};
    use std::sync::{Arc, Weak};
    use std::time::Instant;

    /// Opaque and scoped to its original, managed account and native selection.
    /// A lost reply is collected through this same handle.
    pub struct NativeProtectionQuery<'a> {
        token: ViewToken,
        account: Id,
        context: AccountContext,
        client: &'a RuntimeClient,
        original: &'a OriginalCommandRoute,
        request: ProtectionRequest,
        phase: Option<ProtectionPhase>,
        eligible: bool,
        published_notice: Option<(ProtectionPhase, ProtectionNotice, ProtectionReason)>,
        history: ProtectionHistory,
        attention: Option<Arc<()>>,
        observation_started: Option<Instant>,
    }

    #[derive(Default)]
    struct ProtectionHistory {
        last_verified_at_unix: Option<u64>,
        initial_protection_verified: bool,
        last_repair: Option<ProtectionRepairRecord>,
        previous_repair: Option<ProtectionRepairRecord>,
    }

    #[derive(Serialize)]
    #[serde(tag = "kind", content = "display", rename_all = "snake_case")]
    pub enum NativeProtectionProgress {
        Pending,
        Complete(Box<NativeProtectionDisplay>),
    }

    #[derive(Serialize)]
    pub struct NativeProtectionDisplay {
        pub account: Id,
        pub context: NativeProtectionContext,
        pub original_command_id: String,
        pub original_request_sha256_hex: String,
        pub coverage: NativeProtectionCoverage,
        pub observation: ProtectionObservation,
        pub next_action: NativeProtectionNextAction,
        #[serde(skip)]
        home_attention: Option<ProtectionAttention>,
    }

    /// Evidence from the exact original owner. Host-editable display fields
    /// never participate in an affirmative Home duty.
    pub(crate) struct ProtectionAttention {
        pub(crate) request: ProtectionRequest,
        pub(crate) token: ViewToken,
        pub(crate) account: Id,
        pub(crate) context: AccountContext,
        pub(crate) client: Id,
        pub(crate) chain_epoch: Option<u64>,
        pub(crate) native_head: Id,
        pub(crate) public_height: u64,
        active: Weak<()>,
        sampled: Instant,
    }

    impl ProtectionAttention {
        pub(crate) fn is_latest_reply(&self) -> bool {
            self.active.strong_count() != 0
                && self.sampled.elapsed() < CURRENT_PROTECTION_OBSERVATION_AGE
        }
    }

    impl NativeProtectionDisplay {
        pub(crate) fn home_attention(&self) -> Option<&ProtectionAttention> {
            self.home_attention.as_ref()
        }
    }

    #[derive(Serialize)]
    pub struct NativeProtectionContext {
        pub network: Id,
        pub configuration: Id,
        pub profile: Id,
        pub genesis: Id,
    }

    /// At most one obligation was inspected. Account-wide enumeration is incomplete.
    #[derive(Serialize)]
    pub struct NativeProtectionCoverage {
        pub protected_obligations: u8,
        pub enumerated_obligations: u8,
        pub complete: bool,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum NativeProtectionNextAction {
        RepairEnrolledCopy,
        CheckAgain,
        InspectRequirements,
        None,
    }

    fn guarded<T>(_: T) -> WalletError {
        WalletError::RecoveryGuarded
    }

    impl NativeNetwork {
        /// Bind the authenticated original and a single native job ticket.
        pub fn begin_original_protection<'a>(
            &self,
            wallet: &NativeWallet,
            session: &Session,
            account: &AccountRoute,
            client: &'a RuntimeClient,
            original: &'a OriginalCommandRoute,
        ) -> Result<NativeProtectionQuery<'a>> {
            self.begin_original_protection_guarded(wallet, session, account, client, original, || {
                true
            })
        }

        /// The host may retire this native observation with its workspace.
        /// The guard is sampled under native authority and must not take locks.
        pub fn begin_original_protection_guarded<'a>(
            &self,
            wallet: &NativeWallet,
            session: &Session,
            account: &AccountRoute,
            client: &'a RuntimeClient,
            original: &'a OriginalCommandRoute,
            current: impl Fn() -> bool + Send + Sync + 'static,
        ) -> Result<NativeProtectionQuery<'a>> {
            let token = self.token()?;
            let (account, context) =
                self.original_protection_binding(wallet, session, account, client, original)?;
            let retained = original.resolve(client).map_err(guarded)?;
            if !matches!(
                retained.command(),
                TypedRuntimeCommand::ContactPayment {
                    operation: Command::Confirm { .. }
                        | Command::Supply { .. }
                        | Command::Reserve { .. }
                        | Command::Contribute { .. }
                }
            ) || retained.command_id() != Some(original.local_request_id())
            {
                return Err(WalletError::Request);
            }
            let mut ticket = [0; 32];
            OsRng
                .try_fill_bytes(&mut ticket)
                .map_err(|_| WalletError::Crypto)?;
            let request = ProtectionRequest {
                original_command_id: retained.local_request_id().to_owned(),
                original_request_sha256_hex: retained.request_sha256_hex().to_owned(),
                ticket,
                action: ProtectionAction::StartObserve,
            };
            let lease = self.original_protection_lease(&token)?;
            wallet
                .authority
                .bind_protection_selection(
                    session,
                    request.clone(),
                    Arc::new(move || {
                        if !current() {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        lease()
                    }),
                )
                .map_err(guarded)?;
            Ok(NativeProtectionQuery {
                token,
                account,
                context,
                client,
                original,
                request,
                phase: None,
                eligible: false,
                published_notice: None,
                history: ProtectionHistory::default(),
                attention: None,
                observation_started: None,
            })
        }

        pub fn start_original_protection_observation(
            &self,
            wallet: &NativeWallet,
            session: &Session,
            account: &AccountRoute,
            query: &mut NativeProtectionQuery<'_>,
        ) -> Result<NativeProtectionProgress> {
            self.exchange_protection(
                wallet,
                session,
                account,
                query,
                ProtectionAction::StartObserve,
            )
        }

        pub fn collect_original_protection(
            &self,
            wallet: &NativeWallet,
            session: &Session,
            account: &AccountRoute,
            query: &mut NativeProtectionQuery<'_>,
        ) -> Result<NativeProtectionProgress> {
            self.exchange_protection(wallet, session, account, query, ProtectionAction::Collect)
        }

        /// Deliberate request to repair one currently eligible enrolled copy.
        /// The owner independently requalifies the repair before any write.
        pub fn start_original_protection_repair(
            &self,
            wallet: &NativeWallet,
            session: &Session,
            account: &AccountRoute,
            query: &mut NativeProtectionQuery<'_>,
        ) -> Result<NativeProtectionProgress> {
            self.exchange_protection(
                wallet,
                session,
                account,
                query,
                ProtectionAction::StartRepair,
            )
        }

        fn exchange_protection(
            &self,
            wallet: &NativeWallet,
            session: &Session,
            account: &AccountRoute,
            query: &mut NativeProtectionQuery<'_>,
            action: ProtectionAction,
        ) -> Result<NativeProtectionProgress> {
            self.ordinary_balance_cached(&query.token)?;
            let (account_id, context) = self.original_protection_binding(
                wallet,
                session,
                account,
                query.client,
                query.original,
            )?;
            if query.account != account_id || query.context != context {
                return Err(WalletError::RecoveryGuarded);
            }
            let phase = match action {
                ProtectionAction::StartObserve if query.phase.is_none() => ProtectionPhase::Observe,
                ProtectionAction::StartRepair
                    if query.phase == Some(ProtectionPhase::Observe) && query.eligible =>
                {
                    ProtectionPhase::Repair
                }
                ProtectionAction::Collect => query.phase.ok_or(WalletError::Request)?,
                _ => return Err(WalletError::Request),
            };
            let mut request = query.request.clone();
            request.action = action;
            let check_selection = || {
                wallet
                    .authority
                    .lease_protection_selection(&request)
                    .map(drop)
            };
            check_selection().map_err(guarded)?;
            let authorization = if action == ProtectionAction::StartRepair {
                Some(
                    wallet
                        .authority
                        .protection_repair_grant(
                            session,
                            &TypedRuntimeCommand::ContactPayment {
                                operation: Command::Protection {
                                    request: request.clone(),
                                },
                            },
                        )
                        .map_err(guarded)?,
                )
            } else {
                None
            };
            // Reserve this phase locally before any IPC. A lost StartRepair
            // reply must not allow a new attempt or adopt an earlier Collect.
            query.phase = Some(phase);
            query.eligible = false;
            query.attention = None;
            let chain_epoch = wallet.authority.chain_epoch().ok();
            let keyring = wallet.selected(session)?.financial_keyring();
            let native_head = (phase == ProtectionPhase::Observe)
                .then(|| cec_abci::joint_head::retained_selection_identity(&keyring).ok())
                .flatten();
            if action == ProtectionAction::StartObserve {
                query.observation_started = Some(Instant::now());
            }
            let response =
                query
                    .client
                    .request_protection(request.clone(), authorization.as_ref(), || {
                        check_selection().map_err(|_| IpcError::Permissions)
                    });
            let state = match response {
                Ok(response) if response.phase == phase => response.state,
                Err(ClientError::Invalid | ClientError::Context) => {
                    return Err(WalletError::RecoveryGuarded);
                }
                _ => {
                    let mut unavailable =
                        ProtectionObservation::unavailable(if phase == ProtectionPhase::Repair {
                            ProtectionReason::RepairUncertain
                        } else {
                            ProtectionReason::RouteUnavailable
                        });
                    if phase == ProtectionPhase::Repair {
                        unavailable.repair = ProtectionRepair::Uncertain;
                    }
                    unavailable.last_verified_at_unix = query.history.last_verified_at_unix;
                    unavailable.initial_protection_verified =
                        query.history.initial_protection_verified;
                    unavailable.last_repair = query.history.last_repair;
                    unavailable.previous_repair = query.history.previous_repair;
                    ProtectionState::Complete(Box::new(unavailable))
                }
            };
            self.ordinary_balance_cached(&query.token)?;
            query
                .original
                .check_route_client(query.client)
                .map_err(guarded)?;
            let client_id = query.client.managed_identity().map_err(guarded)?;
            let progress = wallet
                .authority
                .publish_protection_selection(session, &request, || match state {
                    ProtectionState::Pending => NativeProtectionProgress::Pending,
                    ProtectionState::Complete(mut observation) => {
                        query.history = ProtectionHistory {
                            last_verified_at_unix: observation.last_verified_at_unix,
                            initial_protection_verified: observation.initial_protection_verified,
                            last_repair: observation.last_repair,
                            previous_repair: observation.previous_repair,
                        };
                        if let Some(notice) = observation.notice {
                            let current = (phase, notice, observation.reason);
                            if query.published_notice == Some(current) {
                                observation.notice = None;
                            } else {
                                query.published_notice = Some(current);
                            }
                        }
                        let next_action = match (observation.status, observation.repair) {
                            (ProtectionStatus::ReducedRedundancy, ProtectionRepair::Eligible)
                                if phase == ProtectionPhase::Observe =>
                            {
                                NativeProtectionNextAction::RepairEnrolledCopy
                            }
                            (ProtectionStatus::VerificationUnavailable, _) => {
                                NativeProtectionNextAction::CheckAgain
                            }
                            (
                                ProtectionStatus::NeedsAttention
                                | ProtectionStatus::ReducedRedundancy,
                                _,
                            ) => NativeProtectionNextAction::InspectRequirements,
                            _ => NativeProtectionNextAction::None,
                        };
                        query.eligible =
                            next_action == NativeProtectionNextAction::RepairEnrolledCopy;
                        // The owner returns this definite failure only after
                        // authenticating the original cut and its elapsed
                        // selected assurance term. Quiet or unverified failures
                        // cannot mint Home evidence.
                        let evidence_cut = native_head
                            .zip(observation.checked_public_height)
                            .zip(query.observation_started);
                        let home_attention = if phase == ProtectionPhase::Observe
                            && observation.status == ProtectionStatus::NeedsAttention
                            && observation.reason == ProtectionReason::SelectedAssuranceTermElapsed
                            && chain_epoch.is_some()
                            && chain_epoch == wallet.authority.chain_epoch().ok()
                            && let Some(((native_head, public_height), sampled)) = evidence_cut
                            && sampled.elapsed() < CURRENT_PROTECTION_OBSERVATION_AGE
                            && cec_abci::joint_head::check_retained_selection(&keyring, native_head)
                                .is_ok()
                        {
                            let active = Arc::new(());
                            let evidence = ProtectionAttention {
                                request: request.clone(),
                                token: query.token.clone(),
                                account: query.account,
                                context: query.context,
                                client: client_id,
                                chain_epoch,
                                native_head,
                                public_height,
                                active: Arc::downgrade(&active),
                                sampled,
                            };
                            query.attention = Some(active);
                            Some(evidence)
                        } else {
                            None
                        };
                        NativeProtectionProgress::Complete(Box::new(NativeProtectionDisplay {
                            account: query.account,
                            context: NativeProtectionContext {
                                network: query.context.network,
                                configuration: query.context.configuration,
                                profile: query.context.profile,
                                genesis: query.context.genesis,
                            },
                            original_command_id: request.original_command_id.clone(),
                            original_request_sha256_hex: request
                                .original_request_sha256_hex
                                .clone(),
                            coverage: NativeProtectionCoverage {
                                protected_obligations: u8::from(
                                    observation.status == ProtectionStatus::Protected,
                                ),
                                enumerated_obligations: u8::from(observation.required_copies > 0),
                                complete: false,
                            },
                            observation: *observation,
                            next_action,
                            home_attention,
                        }))
                    }
                })
                .map_err(guarded)?;
            Ok(progress)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        interactive_authority::{ActionClass, classify},
        pndr_api::{Command, Response},
        runtime_ipc::{ResponseStatus, RuntimeResponse, TypedRuntimeCommand},
    };

    #[test]
    fn protection_reply_requires_exact_original_ticket_phase_and_evidence() {
        let mut request = ProtectionRequest {
            original_command_id: "01".repeat(16),
            original_request_sha256_hex: "02".repeat(32),
            ticket: [3; 32],
            action: ProtectionAction::StartObserve,
        };
        let command = |request| TypedRuntimeCommand::ContactPayment {
            operation: Command::Protection { request },
        };
        let runtime_command = command(request.clone());
        assert_eq!(classify(&runtime_command), ActionClass::Read);
        assert_eq!(
            crate::runtime_ipc::command_reply_waits(&runtime_command),
            (
                std::time::Duration::from_secs(30),
                std::time::Duration::from_secs(62),
            )
        );
        let encoded = serde_json::to_vec(&runtime_command).unwrap();
        let decoded = serde_json::from_slice::<TypedRuntimeCommand>(&encoded).unwrap();
        assert!(matches!(
            &decoded,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Protection { request: decoded }
            } if decoded == &request
        ));

        let mut observation = ProtectionObservation {
            status: ProtectionStatus::Protected,
            reason: ProtectionReason::Verified,
            checked_at_unix: Some(123),
            last_verified_at_unix: Some(123),
            initial_protection_verified: true,
            checked_native_generation: Some(2),
            checked_public_height: Some(1),
            required_copies: 2,
            verified_copies: 2,
            copy_states: [ProtectionCopyState::Verified; 2],
            native_cut: ProtectionCheck::Verified,
            recovery: ProtectionCheck::Verified,
            retention: ProtectionCheck::Verified,
            assurance_until_unix: None,
            capacity: ProtectionCheck::Verified,
            repair: ProtectionRepair::NotNeeded,
            notice: None,
            last_repair: None,
            previous_repair: None,
        };
        let reply = |request, phase, observation| {
            let mut reply = RuntimeResponse::new(ResponseStatus::Observed);
            reply.contact_payment = Some(Response::Protection {
                observation: Box::new(ProtectionResponse {
                    request,
                    phase,
                    state: ProtectionState::Complete(Box::new(observation)),
                }),
            });
            reply
        };
        assert!(
            reply(
                request.clone(),
                ProtectionPhase::Observe,
                observation.clone()
            )
            .valid_for(&decoded)
        );
        let mut crossed = request.clone();
        crossed.ticket[0] ^= 1;
        assert!(!reply(crossed, ProtectionPhase::Observe, observation.clone()).valid_for(&decoded));
        let mut crossed = request.clone();
        crossed.original_request_sha256_hex.replace_range(..2, "03");
        assert!(!reply(crossed, ProtectionPhase::Observe, observation.clone()).valid_for(&decoded));
        assert!(
            !reply(
                request.clone(),
                ProtectionPhase::Repair,
                observation.clone()
            )
            .valid_for(&decoded)
        );
        observation.retention = ProtectionCheck::Unverified;
        assert!(!reply(request.clone(), ProtectionPhase::Observe, observation).valid_for(&decoded));

        request.action = ProtectionAction::StartRepair;
        assert_eq!(classify(&command(request.clone())), ActionClass::Ordinary);
        request.action = ProtectionAction::Collect;
        assert_eq!(classify(&command(request)), ActionClass::Read);
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    #[test]
    fn unavailable_protection_has_no_current_coverage_or_notice() {
        let observation = ProtectionObservation::unavailable(ProtectionReason::RouteUnavailable);
        assert!(observation.valid());
        assert_eq!(
            observation.status,
            ProtectionStatus::VerificationUnavailable
        );
        assert_eq!(observation.verified_copies, 0);
        assert_eq!(observation.checked_at_unix, None);
        assert_eq!(observation.notice, None);
        assert_eq!(observation.repair, ProtectionRepair::Ineligible);
    }
}
