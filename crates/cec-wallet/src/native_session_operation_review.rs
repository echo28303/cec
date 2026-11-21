//! Exact recovered-operation DATA. Only the owner authenticates the evidence;
//! neither these transport values nor persisted review history grant authority.
use crate::pndr_api::{ActivityItem, Command, FinancialState, InitialProtection};
use crate::{Id, Result, WalletError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveredOperationSelection {
    pub command_id: String,
    pub evidence: Id,
    pub request_sha256: Id,
}
impl RecoveredOperationSelection {
    pub(crate) fn valid(&self) -> bool {
        crate::pndr_api::hex_id(&self.command_id, 32)
            && self.evidence != [0; 32]
            && self.request_sha256 != [0; 32]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveredOperationEffect {
    FirstProof,
    SubmitCandidate,
    FinishOriginal,
    /// The exact original is observable. This projection grants no resumed
    /// proof, release, or conditional signing work on restored custody.
    ObserveOriginal,
    Terminal,
}
impl RecoveredOperationEffect {
    pub(crate) fn can_continue(self) -> bool {
        matches!(
            self,
            Self::FirstProof | Self::SubmitCandidate | Self::FinishOriginal
        )
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveredFeeContext {
    pub network: String,
    pub configuration: String,
    pub profile: String,
    pub genesis: String,
}
impl RecoveredFeeContext {
    fn from_quote(quote: &crate::pndr_api::Quote) -> Self {
        Self {
            network: quote.network_hex.clone(),
            configuration: quote.config_hex.clone(),
            profile: quote.profile_hex.clone(),
            genesis: quote.genesis_hex.clone(),
        }
    }

    fn valid(&self) -> bool {
        [
            &self.network,
            &self.configuration,
            &self.profile,
            &self.genesis,
        ]
        .into_iter()
        .all(|id| crate::pndr_api::hex_id(id, 64))
    }
}

/// Owner-private transport, never a renderer projection or approval source.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveredOperationEvidence {
    pub selection: RecoveredOperationSelection,
    pub original: Command,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_context: Option<RecoveredFeeContext>,
    pub observation: ActivityItem,
    pub next_effect: RecoveredOperationEffect,
    pub pending_siblings: u32,
    pub paused: bool,
}
impl RecoveredOperationEvidence {
    pub(crate) fn valid(&self) -> bool {
        let final_protected = self.observation.financial == FinancialState::VerifiedFinal
            && self.observation.initial_protection == InitialProtection::Established;
        let family_valid = match &self.original {
            Command::Confirm { .. } => {
                self.fee_context.is_none()
                    && (self.next_effect.can_continue()
                        || self.next_effect == RecoveredOperationEffect::Terminal
                            && final_protected)
            }
            Command::Reserve { quote, .. } => {
                self.fee_context.as_ref() == Some(&RecoveredFeeContext::from_quote(quote))
                    && (self.next_effect == RecoveredOperationEffect::ObserveOriginal
                        || self.next_effect == RecoveredOperationEffect::Terminal
                            && final_protected)
            }
            Command::Contribute { request, .. } => {
                let Some(context) = &self.fee_context else {
                    return false;
                };
                request.review.is_some()
                    && context.valid()
                    && request.target().is_ok_and(|target| {
                        hex::encode(target.body.context.genesis) == context.genesis
                            && hex::encode(target.body.context.proof) == context.profile
                    })
                    && (self.next_effect == RecoveredOperationEffect::ObserveOriginal
                        || self.next_effect == RecoveredOperationEffect::Terminal
                            && (final_protected
                                || self.observation.financial
                                    == FinancialState::RetiredUncollected))
            }
            _ => false,
        };
        self.selection.valid()
            && family_valid
            && self.original.command_id() == Some(self.selection.command_id.as_str())
            && self.original.valid()
            && original_request_sha256(&self.original).ok() == Some(self.selection.request_sha256)
            && match self.observation.original_request_sha256_hex.as_deref() {
                Some(hash) => hash == hex::encode(self.selection.request_sha256),
                None => matches!(self.original, Command::Confirm { .. }),
            }
            && crate::pndr_api::Response::Operation {
                operation: self.observation.clone(),
            }
            .valid_for(&self.original)
    }
    pub(crate) fn view(&self) -> Result<RecoveredOperationView> {
        if !self.valid() {
            return Err(WalletError::RecoveryGuarded);
        }
        let (legs, fee, context, reserve_only, contribution) = match &self.original {
            Command::Confirm { quote, .. } | Command::Reserve { quote, .. } => (
                quote.payments(),
                quote.fee,
                RecoveredFeeContext::from_quote(quote),
                matches!(self.original, Command::Reserve { .. }),
                None,
            ),
            Command::Contribute { request, .. } => {
                let cec_nam::operation::Kind::FeeContribution { target, exclusion } =
                    request.kind()?
                else {
                    return Err(WalletError::RecoveryGuarded);
                };
                (
                    Vec::new(),
                    request.fee,
                    self.fee_context
                        .clone()
                        .ok_or(WalletError::RecoveryGuarded)?,
                    false,
                    Some(RecoveredContributionView {
                        target: hex::encode(target),
                        exclusion: hex::encode(exclusion),
                        slot: request.slot,
                        funding: request.funding.clone(),
                        certify_only: request.certify_only,
                    }),
                )
            }
            _ => return Err(WalletError::RecoveryGuarded),
        };
        Ok(RecoveredOperationView {
            payments: legs
                .into_iter()
                .map(|leg| ReviewedPaymentLeg {
                    recipient_root: leg.root_hex,
                    asset: leg.asset_hex,
                    amount: leg.amount.to_string(),
                })
                .collect(),
            fee: fee.to_string(),
            network: context.network,
            configuration: context.configuration,
            profile: context.profile,
            genesis: context.genesis,
            reserve_only,
            contribution,
            financial: self.observation.financial,
            next_effect: self.next_effect,
            transaction: self.observation.transaction_id_hex.clone(),
            verified_height: self.observation.verified_height,
            evidence_cut: hex::encode(self.selection.evidence),
            inventory_complete: true,
            pending_siblings: self.pending_siblings,
            paused: self.paused,
            one_original_only: true,
            whole_wallet_partial: true,
            latest_acquisition: None,
            capabilities: RecoveredOperationCapabilities::current(),
        })
    }
}

pub(crate) fn original_request_sha256(original: &Command) -> Result<Id> {
    let request = crate::runtime_ipc::RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
            operation: original.clone(),
        },
    };
    Ok(Sha256::digest(serde_json::to_vec(&request).map_err(|_| WalletError::Artifact)?).into())
}

/// Bind an owning Query reply to the full retained Confirm. Query framing
/// alone only checks the command ID. A refused/unavailable read establishes
/// no disposition for the original.
#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
pub(crate) fn observed_confirm_operation<'a>(
    original: &Command,
    response: &'a crate::runtime_ipc::RuntimeResponse,
) -> Result<Option<&'a ActivityItem>> {
    use crate::{
        pndr_api::Response,
        runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    };
    let Command::Confirm { command_id, .. } = original else {
        return Err(WalletError::RecoveryGuarded);
    };
    let query = TypedRuntimeCommand::ContactPayment {
        operation: Command::Query {
            command_id: command_id.clone(),
        },
    };
    if !original.valid() || !response.valid_for(&query) || response.payload.is_some() {
        return Err(WalletError::RecoveryGuarded);
    }
    let Some(payment @ Response::Operation { operation }) = response.contact_payment.as_ref()
    else {
        if matches!(
            response.status,
            ResponseStatus::Unknown | ResponseStatus::Refused | ResponseStatus::Deferred
        ) && response.contact_payment.is_none()
        {
            return Ok(None);
        }
        return Err(WalletError::RecoveryGuarded);
    };
    if response.status == ResponseStatus::Observed
        && response.error_code.is_none()
        && response.command_id.as_ref() == Some(command_id)
        && payment.valid_for(original)
    {
        Ok(Some(operation))
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewedPaymentLeg {
    pub recipient_root: String,
    pub asset: String,
    pub amount: String,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveredOperationAcquisition {
    Authenticated,
    OriginalDependencyUnavailable,
    InventoryUnavailableOrIncomplete,
    UnavailableOrGuarded,
}
/// Support descriptions only: these values report neither discovered
/// obligations nor current admission eligibility for an account.
#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveredOperationCapabilities {
    pub ordinary_contact_payment: RecoveredFamilyCapability,
    pub request_linked_contact_payment: RecoveredFamilyCapability,
    pub reserve_only: RecoveredFamilyCapability,
    pub conditional_contribution: RecoveredFamilyCapability,
    pub staking: RecoveredFamilyCapability,
    pub swap: RecoveredFamilyCapability,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveredFamilyCapability {
    SupportedConditional,
    SupportedObservation,
    Unsupported,
}
impl RecoveredOperationCapabilities {
    pub(crate) const fn current() -> Self {
        Self {
            ordinary_contact_payment: RecoveredFamilyCapability::SupportedConditional,
            request_linked_contact_payment: RecoveredFamilyCapability::Unsupported,
            reserve_only: RecoveredFamilyCapability::SupportedObservation,
            conditional_contribution: RecoveredFamilyCapability::SupportedObservation,
            staking: RecoveredFamilyCapability::Unsupported,
            swap: RecoveredFamilyCapability::Unsupported,
        }
    }
}
/// Allowlisted, live-published DATA. The host must conceal its copies on Lock.
#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveredOperationView {
    pub payments: Vec<ReviewedPaymentLeg>,
    pub fee: String,
    pub network: String,
    pub configuration: String,
    pub profile: String,
    pub genesis: String,
    pub reserve_only: bool,
    pub contribution: Option<RecoveredContributionView>,
    pub financial: FinancialState,
    pub next_effect: RecoveredOperationEffect,
    pub transaction: Option<String>,
    pub verified_height: u64,
    pub evidence_cut: String,
    pub inventory_complete: bool,
    pub pending_siblings: u32,
    pub one_original_only: bool,
    pub paused: bool,
    pub whole_wallet_partial: bool,
    /// Latest acquisition is separate from this retained authenticated cut.
    pub latest_acquisition: Option<RecoveredOperationAcquisition>,
    pub capabilities: RecoveredOperationCapabilities,
}

#[derive(Serialize)]
pub struct RecoveredContributionView {
    pub target: String,
    pub exclusion: String,
    pub slot: u8,
    pub funding: Vec<String>,
    pub certify_only: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovered_family_capabilities_are_support_descriptions_not_inventory() {
        let data = serde_json::to_value(RecoveredOperationCapabilities::current()).unwrap();
        assert_eq!(
            data,
            serde_json::json!({
                "ordinary_contact_payment":"supported_conditional",
                "request_linked_contact_payment":"unsupported",
                "reserve_only":"supported_observation",
                "conditional_contribution":"supported_observation",
                "staking":"unsupported",
                "swap":"unsupported",
            })
        );
        assert_eq!(
            serde_json::to_value(RecoveredOperationAcquisition::InventoryUnavailableOrIncomplete)
                .unwrap(),
            "inventory_unavailable_or_incomplete"
        );
    }
}
