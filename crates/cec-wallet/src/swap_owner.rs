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
        command_id: String,
        trade_id_hex: String,
        fee: u64,
        preimage_hex: String,
        native_only_test: bool,
    },
    /// Resolve from independently observed public external calldata only.
    ProtectiveClaim {
        command_id: String,
        trade_id_hex: String,
        fee: u64,
    },
    Refund {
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
}
impl Command {
    pub fn valid(&self) -> bool {
        use crate::pndr_api::hex_id;
        let encoded =
            |s: &str, max| cec_api::decode(s, max).is_ok_and(|b| cec_api::encode(&b) == s);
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
            | Self::MonitorStatus { trade_id_hex } => hex_id(trade_id_hex, 64),
            Self::Status { trade_id_hex } => trade_id_hex.as_ref().is_none_or(|s| hex_id(s, 64)),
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
    pub trade: Id,
    pub branch: u8,
    pub fee: u64,
    pub preimage: Option<Id>,
    pub delivery: crate::pndr_api::Quote,
}
impl SwapApproval {
    pub(crate) fn valid(&self) -> bool {
        self.trade != [0; 32]
            && (1..=3).contains(&self.branch)
            && (self.branch == 2) == self.preimage.is_some()
            && self.delivery.valid()
            && self.delivery.fee == self.fee
            && self.delivery.legs.len() == 1
    }
}
/// These expectations come from the selected descriptor, already bound to
/// checked native genesis and committed history. The packet supplies none.
pub(crate) fn native_context(view: &VerifiedIncremental) -> Result<NativeContext> {
    native_context_for_descriptor(view.network_descriptor())
}
pub(crate) fn native_context_for_descriptor(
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
