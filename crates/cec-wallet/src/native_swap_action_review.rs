//! Owner-private eligibility review for the installed native BTC/CEC route.
use crate::Id;
use cec_core::block_context::ConsensusTime;
use cec_swap_core::nam_terms::{NativeContext, Role, Timing};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Fund {
        approval: Id,
        claimant_root: Id,
        #[serde(with = "crate::pndr_api::atomic_fee")]
        fee: u64,
    },
    Claim {
        trade: Id,
        #[serde(with = "crate::pndr_api::atomic_fee")]
        fee: u64,
    },
    Refund {
        trade: Id,
        #[serde(with = "crate::pndr_api::atomic_fee")]
        fee: u64,
    },
}

impl Request {
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Fund {
                approval,
                claimant_root,
                ..
            } => *approval != [0; 32] && *claimant_root != [0; 32],
            Self::Claim { trade, .. } | Self::Refund { trade, .. } => *trade != [0; 32],
        }
    }

    pub(crate) fn fee(&self) -> u64 {
        match self {
            Self::Fund { fee, .. } | Self::Claim { fee, .. } | Self::Refund { fee, .. } => *fee,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCut {
    pub height: u64,
    pub block: Id,
    pub state: Id,
    pub time: ConsensusTime,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinAsset {
    pub genesis: Id,
    pub script_template: Id,
    #[serde(with = "crate::pndr_api::atomic_note")]
    pub principal_sats: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeEscrow {
    pub funding_transaction: Id,
    pub commitment: Id,
}

/// The selected amounts are owner-visible. The identities of the candidate
/// notes, their openings and witnesses stay with the resident wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputFacts {
    #[serde(with = "crate::pndr_api::optional_fee")]
    pub principal_input_atoms: Option<u64>,
    pub fee_input_count: u8,
    #[serde(with = "crate::pndr_api::atomic_fee")]
    pub fee_input_atoms: u64,
    pub(crate) commitment: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub request: Request,
    pub approval: Id,
    pub offer: Id,
    pub advertisement: Id,
    pub negotiation_request: Id,
    pub terms: Id,
    pub role: Role,
    pub native: NativeContext,
    pub bitcoin: BitcoinAsset,
    pub native_asset: Id,
    #[serde(with = "crate::pndr_api::atomic_note")]
    pub principal_atoms: u64,
    #[serde(with = "crate::pndr_api::atomic_fee")]
    pub fee_atoms: u64,
    #[serde(with = "crate::pndr_api::atomic_fee")]
    pub fee_ceiling_atoms: u64,
    pub fee_payer: Role,
    pub deadlines: Timing,
    pub funding_before: u64,
    pub reveal_before: u64,
    pub cut: NativeCut,
    pub destination: Id,
    pub recipient_root: Id,
    pub receiving_bundle: Id,
    pub receiving_policy: Id,
    pub receiving_generation: u64,
    pub delivery_valid_until: u64,
    pub native_escrow: Option<NativeEscrow>,
    pub inputs: InputFacts,
}

impl Review {
    /// A new signed cut and a recalculated contact review expiry require fresh
    /// evidence. Consent binds the effects, beneficiary and exact note set.
    pub(crate) fn consent_digest(&self) -> crate::Result<Id> {
        let consent = serde_json::to_vec(&(
            &self.request,
            (
                self.approval,
                self.offer,
                self.advertisement,
                self.negotiation_request,
                self.terms,
            ),
            (
                &self.native,
                &self.bitcoin,
                self.native_asset,
                self.principal_atoms,
            ),
            (
                self.role,
                self.fee_atoms,
                self.fee_ceiling_atoms,
                self.fee_payer,
            ),
            (&self.deadlines, self.funding_before, self.reveal_before),
            (
                self.destination,
                self.recipient_root,
                self.receiving_bundle,
                self.receiving_policy,
                self.receiving_generation,
            ),
            &self.native_escrow,
            &self.inputs,
        ))
        .map_err(|_| crate::WalletError::Artifact)?;
        Ok(cec_nam::digest(
            b"CEC/NATIVE-SWAP/action-consent/v1",
            &[&consent],
        ))
    }
}
