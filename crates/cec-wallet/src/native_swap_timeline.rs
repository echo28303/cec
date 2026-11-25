//! Owner-authenticated swap observations for the selected wallet.

use crate::Id;
use cec_swap_btc::nam::BitcoinStatus;
use cec_swap_core::nam_terms::{Fees, NativeContext, Role};
use serde::{Deserialize, Serialize};

/// Private, selected owner handles for reconnect. The journal stays native.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapOfferHandle {
    pub offer: Id,
    pub advertisement: Id,
    pub terms: Option<Id>,
    pub agreement_complete: bool,
    pub approval: Option<Id>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapTradeHandle {
    pub trade: Id,
    pub approval: Id,
    pub offer: Option<Id>,
    pub terms: Id,
}

/// Transport history for a retained native request, independent of owner or
/// chain effects. An observed reply can itself be a refusal.
#[derive(Clone, Copy, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SwapOriginalTransport {
    Undispatched,
    DispatchUncertain,
    AttemptedUnknown,
    ReplyObserved {
        status: crate::runtime_ipc::ResponseStatus,
    },
}

#[derive(Clone, Copy, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SwapOriginalScope {
    Approval { approval: Id },
    Trade { trade: Id },
}

#[derive(Clone, Copy, Serialize)]
pub struct SwapOriginalHandle {
    pub command: [u8; 16],
    pub request_sha256: Id,
    pub action: CecSwapAction,
    pub scope: SwapOriginalScope,
    pub transport: SwapOriginalTransport,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerSwapRoster {
    pub native: NativeContext,
    pub role: Role,
    pub offers: Vec<SwapOfferHandle>,
    pub offers_complete: bool,
    pub trades: Vec<SwapTradeHandle>,
}

impl OwnerSwapRoster {
    pub(crate) fn valid(&self) -> bool {
        self.offers.len() <= 64
            && self.trades.len() <= 64
            && self.offers.windows(2).all(|rows| rows[0].offer < rows[1].offer)
            && self.trades.windows(2).all(|rows| rows[0].trade < rows[1].trade)
            && self.offers.iter().all(|row| {
                row.offer != [0; 32]
                    && row.advertisement != [0; 32]
                    && row.terms.is_none_or(|terms| terms != [0; 32])
                    && (!row.agreement_complete || row.terms.is_some())
                    && row.approval.is_none_or(|approval| {
                        row.agreement_complete && approval != [0; 32]
                    })
            })
            && self.trades.iter().all(|row| {
                ![row.trade, row.approval, row.terms].contains(&[0; 32])
                    && row.offer.is_none_or(|offer| offer != [0; 32])
            })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapTimeline {
    pub trade: Id,
    pub approval: Id,
    pub offer: Option<Id>,
    pub terms: Id,
    pub role: Role,
    pub native_asset: Id,
    pub native_atoms: String,
    pub bitcoin_genesis: Id,
    pub bitcoin_script_template: Id,
    pub bitcoin_sats: String,
    pub fees: Fees,
    pub deadlines: SwapDeadlines,
    pub scope: ObservationScope,
    pub cec: CecTimeline,
    pub bitcoin: BitcoinTimeline,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationScope {
    LocalOnlyCooperativeAvailability,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapDeadlines {
    pub quote_expiry: u64,
    pub last_new_exposure: u64,
    pub reveal_before: u64,
    pub cec_refund_at: u64,
    pub bitcoin_refund_after_mtp: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CecTimeline {
    pub context: NativeContext,
    pub cut: CecCut,
    pub observed_at: Option<u64>,
    pub action_guarded: bool,
    pub originals_complete: bool,
    pub originals: Vec<CecOriginal>,
    pub participant_fund: Option<CecInclusion>,
    pub resolution_transaction: Option<Id>,
    pub refund_time_reached: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CecCut {
    pub height: u64,
    pub state_hash: Id,
    pub block_hash: Option<Id>,
    pub consensus_seconds: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CecSwapAction {
    Fund,
    Claim,
    Refund,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CecOriginal {
    pub command: [u8; 16],
    pub native_command: Id,
    pub action: CecSwapAction,
    pub fee_atoms: String,
    pub prepared: bool,
    pub proof_dispatched: bool,
    pub transaction: Option<Id>,
    pub acknowledged: bool,
    pub historical_protection: bool,
    pub possibly_exposed: bool,
    pub inclusion: Option<CecInclusion>,
    pub receiving: Option<Receiving>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CecOriginalStage {
    IntentRetained,
    Preparing,
    ProofDispatched,
    CandidateRetained,
    HistoricallyProtected,
    SubmissionAcknowledged,
    Included,
    SignedSuccessor,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOriginalObservation {
    pub retained: bool,
    pub trade_id_hex: String,
    pub native_command_hex: String,
    pub transaction_id_hex: Option<String>,
    pub original_stage: CecOriginalStage,
    pub request_sha256_hex: String,
    pub cut: CecCut,
    pub original: CecOriginal,
}

impl CecOriginal {
    pub(crate) fn stage(&self) -> CecOriginalStage {
        use CecOriginalStage::*;
        if let Some(inclusion) = &self.inclusion {
            return if inclusion.successor.is_some() {
                SignedSuccessor
            } else {
                Included
            };
        }
        if self.acknowledged {
            SubmissionAcknowledged
        } else if self.historical_protection {
            HistoricallyProtected
        } else if self.transaction.is_some() {
            CandidateRetained
        } else if self.proof_dispatched {
            ProofDispatched
        } else if self.prepared {
            Preparing
        } else {
            IntentRetained
        }
    }

    fn valid_at(&self, cut: &CecCut) -> bool {
        self.fee_atoms
            .parse::<u64>()
            .is_ok_and(|value| value.to_string() == self.fee_atoms)
            && (!self.acknowledged || self.transaction.is_some())
            && (!self.historical_protection || self.transaction.is_some())
            && self.inclusion.as_ref().is_none_or(|included| {
                Some(included.transaction) == self.transaction
                    && included.cut.height <= cut.height
                    && (included.successor.is_none() || included.cut.height < cut.height)
            })
            && self.receiving.as_ref().is_none_or(|received| {
                self.inclusion.is_some()
                    && received.height == cut.height
                    && received.unlocked_witness_verified_outputs <= received.owned_outputs
            })
    }
}

impl NativeOriginalObservation {
    pub(crate) fn valid_for(&self, command_id: &str, request_sha256_hex: &str) -> bool {
        self.retained
            && hex::encode(self.original.command) == command_id
            && self.request_sha256_hex == request_sha256_hex
            && crate::pndr_api::hex_id(&self.trade_id_hex, 64)
            && self.native_command_hex == hex::encode(self.original.native_command)
            && self.transaction_id_hex == self.original.transaction.map(hex::encode)
            && self.original_stage == self.original.stage()
            && self.original.valid_at(&self.cut)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CecInclusion {
    pub transaction: Id,
    pub cut: CecCut,
    /// An independently authenticated following block at the selected cut.
    pub successor: Option<Id>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receiving {
    pub height: u64,
    /// Includes owned change where applicable.
    pub owned_outputs: u16,
    pub unlocked_witness_verified_outputs: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "state",
    content = "status",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum BitcoinTimeline {
    Unknown,
    Retained(BitcoinStatus),
}

impl SwapTimeline {
    /// Check selection echoes as well as the non-secret response shape.
    pub(crate) fn valid_for(&self, trade: Id) -> bool {
        self.trade == trade
            && self.trade != [0; 32]
            && self.approval != [0; 32]
            && self.terms != [0; 32]
            && self.bitcoin_genesis != [0; 32]
            && self.bitcoin_script_template != [0; 32]
            && self
                .native_atoms
                .parse::<u64>()
                .is_ok_and(|value| value.to_string() == self.native_atoms)
            && self
                .bitcoin_sats
                .parse::<u64>()
                .is_ok_and(|value| value.to_string() == self.bitcoin_sats)
            && self.cec.originals.len() <= 32
            && self
                .cec
                .originals
                .iter()
                .all(|original| original.valid_at(&self.cec.cut))
            && self
                .cec
                .participant_fund
                .as_ref()
                .is_none_or(|included| included.cut.height <= self.cec.cut.height)
            && match &self.bitcoin {
                BitcoinTimeline::Unknown => true,
                BitcoinTimeline::Retained(status) => {
                    status.terms == self.terms
                        && status.genesis == self.bitcoin_genesis
                        && status.attempts.len() <= 32
                        && status.claim.as_ref().is_none_or(|claim| {
                            status.retained_public_claim_transaction == Some(claim.transaction)
                                && claim.paid > 0
                                && u128::from(claim.paid) <= self.fees.external_claim.ceiling
                                && claim.principal_vout == 0
                                && status.funding.as_ref().is_some_and(|funding| {
                                    funding.block.height <= claim.block.height
                                })
                                && status.tip.as_ref().is_some_and(|tip| {
                                    tip.tip.height.checked_sub(claim.block.height).is_some_and(|age| {
                                        age.saturating_add(1) >= tip.required_confirmations
                                    })
                                })
                        })
                        && status.attempts.iter().all(|attempt| {
                            (!attempt.dispatch_attempted || attempt.transaction.is_some())
                                && (!attempt.observed_in_mempool
                                    || (attempt.dispatch_attempted && status.tip.is_some()))
                                && attempt
                                    .historical_confirmation
                                    .as_ref()
                                    .is_none_or(|charge| {
                                        Some(charge.transaction) == attempt.transaction
                                    })
                                && attempt.current_confirmation.as_ref().is_none_or(|charge| {
                                    Some(charge.transaction) == attempt.transaction
                                        && status.tip.as_ref().is_some_and(|tip| {
                                            charge.block.height <= tip.tip.height
                                        })
                                })
                        })
                }
            }
    }
}
