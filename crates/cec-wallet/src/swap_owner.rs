//! Owner-local Swap requests. Only the sole owner actor can create reservations
//! and release the existing exact protected outbox.
use crate::{Id, Result, WalletError};
use cec_abci::incremental::VerifiedIncremental;
use cec_swap_core::nam_terms::{NamContext, NativeContext, Role};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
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
    Refund {
        command_id: String,
        trade_id_hex: String,
        fee: u64,
    },
    Continue {
        command_id: String,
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
                native_only_test,
                ..
            } => {
                hex_id(command_id, 32)
                    && hex_id(trade_id_hex, 64)
                    && hex_id(preimage_hex, 64)
                    && *native_only_test
            }
            Self::Refund {
                command_id,
                trade_id_hex,
                ..
            } => hex_id(command_id, 32) && hex_id(trade_id_hex, 64),
            Self::Continue { command_id } => hex_id(command_id, 32),
            Self::Status { trade_id_hex } => trade_id_hex.as_ref().is_none_or(|s| hex_id(s, 64)),
        }
    }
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
