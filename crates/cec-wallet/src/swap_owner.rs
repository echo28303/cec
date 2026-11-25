//! Owner-local Swap requests. Only the sole owner actor can create reservations
//! and release the existing exact protected outbox.
use crate::{Id, Result, WalletError};
use cec_abci::incremental::VerifiedIncremental;
use cec_swap_core::nam_terms::{NamContext, NativeContext, Role};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Offer {
        operation: crate::swap_offer::Command,
    },
    Approve {
        agreement_b64: String,
        expected_b64: String,
        role: Role,
        identity_hex: String,
    },
    Fund {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        admission: Option<crate::WalletAdmissionPolicy>,
        command_id: String,
        approval_id_hex: String,
        claimant_root_hex: String,
        fee: u64,
    },
    ImportEscrow {
        approval_id_hex: String,
        funder_root_hex: String,
        funding_tx_hex: String,
        frame_b64: String,
    },
    Claim {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        admission: Option<crate::WalletAdmissionPolicy>,
        command_id: String,
        trade_id_hex: String,
        fee: u64,
        preimage_hex: String,
        native_only_test: bool,
    },
    /// Resolve from independently observed public external calldata only.
    ProtectiveClaim {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        admission: Option<crate::WalletAdmissionPolicy>,
        command_id: String,
        trade_id_hex: String,
        fee: u64,
    },
    Refund {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        admission: Option<crate::WalletAdmissionPolicy>,
        command_id: String,
        trade_id_hex: String,
        fee: u64,
    },
    External {
        trade_id_hex: String,
        operation: ExternalCommand,
    },
    Continue {
        command_id: String,
    },
    MonitorEnroll {
        policy: crate::swap_monitor::Policy,
    },
    MonitorSucceed {
        grant: crate::swap_monitor::SuccessorGrant,
        trade_id_hex: String,
    },
    MonitorPublicKnowledge {
        trade_id_hex: String,
    },
    MonitorComplete {
        trade_id_hex: String,
        grant: crate::swap_monitor::CompletionGrant,
    },
    MonitorRecoveryCheck {
        trade_id_hex: String,
        completion: crate::swap_monitor::CompletionGrant,
        prior_completion_digest: Id,
    },
    MonitorSet {
        trade_id_hex: String,
        mode: crate::swap_monitor::Mode,
    },
    MonitorTick {
        trade_id_hex: String,
    },
    MonitorStatus {
        trade_id_hex: String,
    },
    Status {
        trade_id_hex: Option<String>,
    },
    Timeline {
        trade_id_hex: String,
    },
    Roster,
    NativeOriginal {
        command_id: String,
        request_sha256_hex: String,
    },
    ReviewNativeAction {
        request: crate::native_swap_action_review::Request,
    },
}
impl Command {
    pub(crate) fn command_id(&self) -> Option<&str> {
        match self {
            Self::Fund { command_id, .. }
            | Self::Claim { command_id, .. }
            | Self::ProtectiveClaim { command_id, .. }
            | Self::Refund { command_id, .. }
            | Self::NativeOriginal { command_id, .. }
            | Self::Continue { command_id } => Some(command_id),
            _ => None,
        }
    }
    pub(crate) fn admission(&self) -> Option<crate::WalletAdmissionPolicy> {
        match self {
            Self::Fund { admission, .. }
            | Self::Claim { admission, .. }
            | Self::ProtectiveClaim { admission, .. }
            | Self::Refund { admission, .. } => *admission,
            _ => None,
        }
    }
    pub fn valid(&self) -> bool {
        use crate::pndr_api::hex_id;
        let encoded =
            |s: &str, max| cec_api::decode(s, max).is_ok_and(|b| cec_api::encode(&b) == s);
        if self.admission().is_some_and(|p| !p.valid()) {
            return false;
        }
        match self {
            Self::Offer { operation } => operation.valid(),
            Self::Approve {
                agreement_b64,
                expected_b64,
                identity_hex,
                ..
            } => {
                hex_id(identity_hex, 64)
                    && encoded(agreement_b64, 32768)
                    && encoded(expected_b64, 256)
            }
            Self::Fund {
                command_id,
                approval_id_hex,
                claimant_root_hex,
                ..
            } => {
                hex_id(command_id, 32)
                    && hex_id(approval_id_hex, 64)
                    && hex_id(claimant_root_hex, 64)
            }
            Self::ImportEscrow {
                approval_id_hex,
                funder_root_hex,
                funding_tx_hex,
                frame_b64,
            } => {
                hex_id(approval_id_hex, 64)
                    && hex_id(funder_root_hex, 64)
                    && hex_id(funding_tx_hex, 64)
                    && encoded(frame_b64, cec_crypto::pndr_escrow::ENVELOPE_LEN)
            }
            Self::Claim {
                command_id,
                trade_id_hex,
                preimage_hex,
                ..
            } => hex_id(command_id, 32) && hex_id(trade_id_hex, 64) && hex_id(preimage_hex, 64),
            Self::ProtectiveClaim {
                command_id,
                trade_id_hex,
                ..
            } => hex_id(command_id, 32) && hex_id(trade_id_hex, 64),
            Self::Refund {
                command_id,
                trade_id_hex,
                ..
            } => hex_id(command_id, 32) && hex_id(trade_id_hex, 64),
            Self::External {
                trade_id_hex,
                operation,
            } => hex_id(trade_id_hex, 64) && operation.valid(),
            Self::Continue { command_id } => hex_id(command_id, 32),
            Self::MonitorEnroll { policy } => policy.valid(),
            Self::MonitorSucceed {
                grant,
                trade_id_hex,
            } => grant.valid() && hex_id(trade_id_hex, 64),
            Self::MonitorComplete {
                trade_id_hex,
                grant,
            } => hex_id(trade_id_hex, 64) && grant.valid(),
            Self::MonitorRecoveryCheck {
                trade_id_hex,
                completion,
                prior_completion_digest,
            } => {
                hex_id(trade_id_hex, 64)
                    && completion.valid()
                    && *prior_completion_digest != [0; 32]
            }
            Self::MonitorPublicKnowledge { trade_id_hex }
            | Self::MonitorSet { trade_id_hex, .. }
            | Self::MonitorTick { trade_id_hex }
            | Self::MonitorStatus { trade_id_hex }
            | Self::Timeline { trade_id_hex } => hex_id(trade_id_hex, 64),
            Self::Status { trade_id_hex } => trade_id_hex.as_ref().is_none_or(|s| hex_id(s, 64)),
            Self::Roster => true,
            Self::NativeOriginal {
                command_id,
                request_sha256_hex,
            } => hex_id(command_id, 32) && hex_id(request_sha256_hex, 64),
            Self::ReviewNativeAction { request } => request.valid(),
        }
    }
}
/// Exact local external attempt operations. The owner supplies retained approval,
/// native funding evidence, signer and independent deployment pins.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalCommand {
    Prepare {
        action: cec_swap_base::nam::ExternalAction,
        gas_limit: u64,
        #[serde(with = "cec_swap_base::nam::wei")]
        max_fee_per_gas: u128,
        #[serde(with = "cec_swap_base::nam::wei")]
        max_priority_fee_per_gas: u128,
        preimage_hex: Option<String>,
    },
    PrepareBitcoin {
        action: cec_swap_btc::nam::ExternalAction,
    },
    SignBitcoin {
        attempt_id_hex: String,
        preimage_hex: Option<String>,
    },
    ReplaceBitcoin {
        attempt_id_hex: String,
        fee_sats: u64,
    },
    Sign {
        attempt_id_hex: String,
    },
    Submit {
        attempt_id_hex: String,
    },
    Query {
        attempt_id_hex: String,
    },
    ContinueOriginal {
        attempt_id_hex: String,
    },
    VerifyDelivery {
        transaction_id_hex: String,
        action: cec_swap_base::nam::ExternalAction,
    },
    TrackFunding {
        transaction_id_hex: String,
    },
    Observe,
    /// Observe original abort/refund rights without dispatch or new risk.
    Abort,
    Status,
}
impl ExternalCommand {
    fn valid(&self) -> bool {
        use crate::pndr_api::hex_id;
        match self {
            Self::Prepare {
                gas_limit,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                preimage_hex,
                ..
            } => {
                *gas_limit > 0
                    && *max_fee_per_gas > 0
                    && *max_priority_fee_per_gas <= *max_fee_per_gas
                    && preimage_hex.as_ref().is_none_or(|s| hex_id(s, 64))
            }
            Self::Sign { attempt_id_hex }
            | Self::Submit { attempt_id_hex }
            | Self::Query { attempt_id_hex }
            | Self::ContinueOriginal { attempt_id_hex } => hex_id(attempt_id_hex, 64),
            Self::PrepareBitcoin { .. } => true,
            Self::SignBitcoin {
                attempt_id_hex,
                preimage_hex,
            } => hex_id(attempt_id_hex, 64) && preimage_hex.as_ref().is_none_or(|s| hex_id(s, 64)),
            Self::ReplaceBitcoin {
                attempt_id_hex,
                fee_sats,
            } => hex_id(attempt_id_hex, 64) && *fee_sats > 0,
            Self::TrackFunding { transaction_id_hex } => hex_id(transaction_id_hex, 64),
            Self::VerifyDelivery {
                transaction_id_hex,
                action,
            } => {
                hex_id(transaction_id_hex, 64)
                    && matches!(
                        action,
                        cec_swap_base::nam::ExternalAction::Fund
                            | cec_swap_base::nam::ExternalAction::Claim
                            | cec_swap_base::nam::ExternalAction::Refund
                            | cec_swap_base::nam::ExternalAction::Withdraw
                    )
            }
            Self::Observe | Self::Abort | Self::Status => true,
        }
    }
}

/// Diagnostic decisions from two independently checked observations. These
/// values neither authorize refunds nor claim global absence of disclosure.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AbortDecision {
    NativeOnlyFunded,
    BothFundedWithoutLocallyKnownExposure,
    ProtectiveResolutionRequired,
    NativeResolved,
    ExternalRefundedNativeRefundPending,
}

/// Loaded from the separately pinned private owner runtime configuration. No
/// incoming terms or command may appoint its RPC, code pins or signing key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvmSelection {
    pub rpc: std::net::SocketAddr,
    pub policy: cec_swap_base::nam::SelectedLocalPolicy,
    pub signer_key: crate::pndr_owner_runtime::PinnedFile,
    #[serde(with = "cec_swap_base::nam::wei")]
    pub emergency_reserve: u128,
}

/// Preserve the existing EVM selection bytes while admitting one explicit
/// Bitcoin backend. Unknown backend tags and cross-family fields refuse.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum ExternalSelection {
    Bitcoin(BitcoinSelection),
    Evm(EvmSelection),
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BitcoinBackend {
    Bitcoin,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BitcoinSelection {
    pub backend: BitcoinBackend,
    pub policy: cec_swap_btc::nam::SelectedLocalPolicy,
    pub signer_key: crate::pndr_owner_runtime::PinnedFile,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapApproval {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<crate::WalletAdmissionPolicy>,
    pub trade: Id,
    pub branch: u8,
    pub fee: u64,
    pub preimage: Option<Id>,
    pub delivery: crate::pndr_api::Quote,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_inputs: Option<Id>,
}
impl SwapApproval {
    pub(crate) fn valid(&self) -> bool {
        self.admission.is_none_or(|p| p.valid())
            && self.delivery.admission == self.admission
            && self.trade != [0; 32]
            && (1..=3).contains(&self.branch)
            && (self.branch == 2) == self.preimage.is_some()
            && self.delivery.valid()
            && self.delivery.fee == self.fee
            && self.delivery.legs.len() == 1
            && self.reviewed_inputs.is_none_or(|commitment| commitment != [0; 32])
    }
}
/// These expectations come from the selected descriptor, already bound to
/// checked native genesis and committed history. The packet supplies none.
pub(crate) fn native_context(view: &VerifiedIncremental) -> Result<NativeContext> {
    native_context_for_descriptor(view.network_descriptor())
}
/// Derive the complete swap context from the independently authenticated native descriptor.
pub fn native_context_for_descriptor(
    descriptor: &cec_ledger::descriptor::NetworkDescriptor,
) -> Result<NativeContext> {
    let nam = descriptor.nam_context();
    let context = NativeContext {
        nam: NamContext {
            bootstrap: nam.bootstrap,
            genesis: nam.genesis,
            proof: nam.proof,
            policy: nam.policy,
        },
        network: descriptor.network_id(),
        configuration: descriptor.configuration_id(),
        suite: 1,
        profile: descriptor.profile_id(),
        engine_genesis: descriptor
            .native_genesis_sha()
            .ok_or(WalletError::Network)?,
    };
    if cec_nam::swap::native_bindings(
        context.network,
        context.configuration,
        context.suite,
        context.profile,
        context.engine_genesis,
    ) != descriptor
        .swap_native_bindings()
        .map_err(|_| WalletError::Network)?
    {
        return Err(WalletError::Network);
    }
    Ok(context)
}

#[cfg(test)]
mod selection_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn swap_policy_wire_is_explicit_and_historical_absence_is_not_current_default() {
        let mut fund = json!({"op":"fund","command_id":"11".repeat(16),
            "approval_id_hex":"22".repeat(32),"claimant_root_hex":"33".repeat(32),"fee":2});
        let old: Command = serde_json::from_value(fund.clone()).unwrap();
        assert!(old.valid());
        assert_eq!(old.admission(), None);
        assert!(
            serde_json::to_value(old)
                .unwrap()
                .get("admission")
                .is_none()
        );
        for policy in [
            crate::WalletAdmissionPolicy::NoExpiration,
            crate::WalletAdmissionPolicy::ThroughHeight(9),
        ] {
            fund["admission"] = serde_json::to_value(policy).unwrap();
            let current: Command = serde_json::from_value(fund.clone()).unwrap();
            assert!(current.valid());
            assert_eq!(current.admission(), Some(policy));
            assert_eq!(serde_json::to_value(current).unwrap(), fund);
        }
        fund["admission"] = json!({"policy":"through_height","height":0});
        assert!(
            !serde_json::from_value::<Command>(fund.clone())
                .unwrap()
                .valid()
        );
        for bad in [
            json!({"policy":"unknown"}),
            json!({"policy":"no_expiration","height":1}),
            json!({"policy":"through_height","height":"18446744073709551616"}),
            json!({"policy":"through_height","height":-1}),
        ] {
            fund["admission"] = bad;
            assert!(serde_json::from_value::<Command>(fund.clone()).is_err());
        }
        for op in ["claim", "refund", "protective_claim"] {
            let mut resolution = json!({"op":op,"command_id":"11".repeat(16),"trade_id_hex":"22".repeat(32),"fee":0,
                "admission":{"policy":"through_height","height":9}});
            if op == "claim" {
                resolution["preimage_hex"] = json!("33".repeat(32));
                resolution["native_only_test"] = json!(false);
            }
            let decoded: Command = serde_json::from_value(resolution.clone()).unwrap();
            assert!(decoded.valid());
            assert_eq!(
                decoded.admission(),
                Some(crate::WalletAdmissionPolicy::ThroughHeight(9))
            );
            resolution["admission"] = json!({"policy":"through_height","height":0});
            assert!(
                !serde_json::from_value::<Command>(resolution)
                    .unwrap()
                    .valid()
            );
        }
    }
    #[test]
    fn evm_selection_untagged_reserve_keeps_exact_u128_and_numeric_inputs() {
        let policy = cec_swap_base::nam::SelectedLocalPolicy {
            route: cec_swap_base::nam::LocalRoute::NativeEth,
            genesis: [1; 32],
            token: [0; 20],
            token_code_hash: [0; 32],
            escrow: [2; 20],
            escrow_code_hash: [3; 32],
            maximum_head_age: 300,
            maximum_ancestry: 4096,
        };
        let mut selected = json!({"rpc":"127.0.0.1:1","policy":policy,
            "signer_key":{"path":"/independent/swap-external-key","sha256_hex":hex::encode([4;32])},
            "emergency_reserve":0});
        for (value, expected) in [
            (json!(0), 0),
            (json!(u64::MAX), u128::from(u64::MAX)),
            (json!("100000000000000000000"), 100_000_000_000_000_000_000),
        ] {
            selected["emergency_reserve"] = value;
            let decoded: ExternalSelection = serde_json::from_value(selected.clone()).unwrap();
            let ExternalSelection::Evm(decoded) = decoded else {
                panic!("EVM selection")
            };
            assert_eq!(decoded.emergency_reserve, expected);
        }
        for invalid in [
            json!(1.5),
            json!(-1),
            json!("01"),
            json!("340282366920938463463374607431768211456"),
        ] {
            selected["emergency_reserve"] = invalid;
            assert!(serde_json::from_value::<ExternalSelection>(selected.clone()).is_err());
        }
    }
}

/// The native-only lane is selected by a fully checked local capability. A
/// caller's historical test flag cannot select it or authorize an external leg.
pub(crate) fn check_native_only(view: &VerifiedIncremental) -> Result<()> {
    let d = view.network_descriptor();
    if !d.native_swap_admission()
        || !d.network_admission_allowed()
        || d.local_pndr_authorization()
            .and_then(|a| a.b10_owner())
            .is_none()
    {
        return Err(WalletError::Network);
    }
    Ok(())
}

/// Match actual unlocked custody and canonical native namespace to the checked
/// native-Swap permit. A descriptor cannot appoint an independently selected owner.
pub(crate) fn check_native_owner(
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &VerifiedIncremental,
) -> Result<()> {
    check_native_only(view)?;
    let key = wallet.nam_owner()?.bytes();
    let root = view
        .network_descriptor()
        .local_pndr_authorization()
        .and_then(|a| a.b10_swap_owner(key))
        .ok_or(WalletError::Network)?;
    let expected = std::fs::canonicalize(std::path::Path::new(root).join("keyring"))
        .map_err(|_| WalletError::Network)?;
    let actual = std::fs::canonicalize(wallet.store.joint_head()?.keyring_directory())
        .map_err(|_| WalletError::Network)?;
    if actual != expected {
        return Err(WalletError::Network);
    }
    Ok(())
}

/// Shared native owner dispatch. The actual owner actor and the bounded local
/// fixture use this same consent, contact and encrypted original path. Nothing
/// here claims external funding, finality, provider publication or settlement.
pub(crate) fn dispatch_native(
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &mut VerifiedIncremental,
    contact: &crate::pndr_contact_runtime::ContactRuntime,
    gate: &crate::interactive_authority::InteractiveAuthority,
    wire: Option<&crate::interactive_authority::WireAuthorization>,
    command: &Command,
    now: u64,
) -> Result<crate::wallet_store::pndr_workflow_store::WorkflowOperation> {
    check_native_owner(wallet, view)?;
    if !command.valid() {
        return Err(WalletError::Request);
    }
    match command {
        Command::Fund { .. }
        | Command::Claim {
            native_only_test: false,
            ..
        }
        | Command::Refund { .. } => {
            crate::check_wallet_admission(
                command.admission(),
                view.network_descriptor(),
                &cec_nam::operation::Kind::Swap {
                    statement: Vec::new(),
                },
            )?;
        }
        Command::Continue { .. } => {}
        _ => return Err(WalletError::Request),
    }
    // An unadmitted fresh command cannot create owner duty when no future
    // native Commit can meet its selected boundary. Exact originals remain
    // queryable and Continue recovers their recorded policy without renewal.
    if let Some(crate::WalletAdmissionPolicy::ThroughHeight(deadline)) = command.admission() {
        let local = local_id(command.command_id().ok_or(WalletError::Request)?)?;
        if wallet.store.pndr_workflow_operation(&local)?.is_none() && view.height() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    // Refuse absent/current-grammar errors before consuming semantic consent.
    gate.admit_runtime(
        wire,
        &crate::runtime_ipc::TypedRuntimeCommand::Swap {
            operation: command.clone(),
        },
    )
    .map_err(|_| WalletError::RecoveryGuarded)?;
    let (command_id, trade, branch, fee, preimage, root, admission) = match command {
        Command::Fund {
            command_id,
            approval_id_hex,
            claimant_root_hex,
            fee,
            admission,
        } => {
            let command_local = local_id(command_id)?;
            let native_command = native_command_id(contact, &command_local);
            let approval = wallet.store.swap_approval(&full_id(approval_id_hex)?)?;
            let checked = approval.restore(&native_context(view)?, wallet.nam_owner()?.bytes())?;
            if wallet
                .store
                .pndr_workflow_operation(&command_local)?
                .is_none()
            {
                checked
                    .check_new_funding(checked.intent(), now)
                    .map_err(|_| WalletError::RecoveryGuarded)?;
            }
            let trade = wallet.store.funding_swap_trade(native_command, &approval)?;
            wallet.refresh_view(view)?;
            (
                command_id,
                trade.id,
                1,
                *fee,
                None,
                full_id(claimant_root_hex)?,
                *admission,
            )
        }
        Command::Claim {
            command_id,
            trade_id_hex,
            fee,
            preimage_hex,
            admission,
            ..
        } => (
            command_id,
            full_id(trade_id_hex)?,
            2,
            *fee,
            Some(full_id(preimage_hex)?),
            contact.own_root,
            *admission,
        ),
        Command::Refund {
            command_id,
            trade_id_hex,
            fee,
            admission,
        } => (
            command_id,
            full_id(trade_id_hex)?,
            3,
            *fee,
            None,
            contact.own_root,
            *admission,
        ),
        Command::Continue { command_id } => {
            // Original-query/Continue recovers exact policy and bytes. It never
            // reconstructs a fresh command from defaults or changes the plan.
            let operation = contact.continue_operation(wallet, view, command_id)?;
            let approval = operation.swap().ok_or(WalletError::Request)?;
            crate::check_wallet_admission(
                approval.admission,
                view.network_descriptor(),
                &cec_nam::operation::Kind::Swap {
                    statement: Vec::new(),
                },
            )?;
            return Ok(operation);
        }
        _ => return Err(WalletError::Request),
    };
    confirm_swap(
        wallet, view, contact, command_id, trade, branch, fee, preimage, root, admission,
        None, None, now,
    )
}

fn local_id(raw: &str) -> Result<[u8; 16]> {
    if !crate::pndr_api::hex_id(raw, 32) {
        return Err(WalletError::Request);
    }
    hex::decode(raw)
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)
}
fn full_id(raw: &str) -> Result<Id> {
    if !crate::pndr_api::hex_id(raw, 64) {
        return Err(WalletError::Request);
    }
    hex::decode(raw)
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)
}
pub(crate) fn native_command_id(
    contact: &crate::pndr_contact_runtime::ContactRuntime,
    command: &[u8; 16],
) -> Id {
    cec_nam::digest(
        b"CEC/SWAP/owner-command/v1",
        &[
            &contact.context.network,
            &contact.context.genesis,
            &contact.own_root,
            command,
        ],
    )
}

/// Keep one exact approval constructor for historical and current native owner
/// routes; current policy is part of both consent and the retained quote ID.
pub(crate) fn confirm_swap(
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &VerifiedIncremental,
    contact: &crate::pndr_contact_runtime::ContactRuntime,
    command_id: &str,
    trade: Id,
    branch: u8,
    fee: u64,
    preimage: Option<Id>,
    recipient_root: Id,
    admission: Option<crate::WalletAdmissionPolicy>,
    reviewed_inputs: Option<Id>,
    funding: Option<&crate::wallet_store::swap_owner_store::PreparedSwapFunding>,
    now: u64,
) -> Result<crate::wallet_store::pndr_workflow_store::WorkflowOperation> {
    crate::check_wallet_admission(
        admission,
        view.network_descriptor(),
        &cec_nam::operation::Kind::Swap {
            statement: Vec::new(),
        },
    )?;
    let command = local_id(command_id)?;
    if let Some(old) = wallet.store.pndr_workflow_operation(&command)? {
        let s = old.swap().ok_or(WalletError::Request)?;
        if funding.is_some()
            || s.trade != trade
            || s.branch != branch
            || s.fee != fee
            || s.preimage != preimage
            || s.admission != admission
            || reviewed_inputs.is_some() && s.reviewed_inputs != reviewed_inputs
            || s.delivery.legs.first().map(|l| l.payment.root_hex.as_str())
                != Some(hex::encode(recipient_root).as_str())
        {
            return Err(WalletError::Request);
        }
        return Ok(old);
    }
    let retained = if let Some(funding) = funding {
        if branch != 1 || funding.trade().id != trade {
            return Err(WalletError::Request);
        }
        funding.trade().clone()
    } else {
        wallet.store.swap_trade(&trade)?
    };
    let (approval, _) = retained.restore(&native_context(view)?, wallet.nam_owner()?.bytes())?;
    let native = approval.intent();
    let (mut delivery, _) = checked_swap_delivery(
        wallet, view, contact, native, branch == 3, fee, recipient_root, now,
    )?;
    delivery.admission = admission;
    delivery.quote_id = crate::pndr_contact_runtime::digest_quote(&delivery)?;
    let approval = SwapApproval {
        admission,
        trade,
        branch,
        fee,
        preimage,
        delivery,
        reviewed_inputs,
    };
    Ok(wallet
        .store
        .pndr_workflow_confirm_swap(command, &approval, native_command_id(contact, &command), funding)?
        .0)
}

pub(crate) fn checked_swap_delivery(
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &VerifiedIncremental,
    contact: &crate::pndr_contact_runtime::ContactRuntime,
    native: &cec_nam::swap::NativeIntent,
    refund: bool,
    fee: u64,
    recipient_root: Id,
    now: u64,
) -> Result<(crate::pndr_api::Quote, crate::pndr_send_contact::CheckedReceivingPolicy)> {
    let (delivery, mut recipients, sender) = contact.delivery_with_policies(
        wallet,
        view,
        &[crate::pndr_api::PaymentLeg {
            root_hex: hex::encode(recipient_root),
            asset_hex: hex::encode(native.asset),
            amount: native.principal,
        }],
        fee,
        "",
        None,
        now,
        false,
    )?;
    let recipient = recipients.pop().ok_or(WalletError::Artifact)?;
    if sender.destination() != wallet.nam_owner()?.bytes()
        || recipient.destination()
        != if refund {
            native.refund_owner.bytes()
        } else {
            native.claim_owner.bytes()
        }
    {
        return Err(WalletError::Request);
    }
    Ok((delivery, recipient))
}
