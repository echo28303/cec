//! Read-only advisory hooks. These values are display DATA, never permission to
//! sign, spend, reserve, or dispatch a supply workflow.
use cec_core::Id;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerUnsupportedReason {
    AdmissionAuthorityIsSeparate,
    ProfileOrExactRequestNotAdmitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum IssuerActionAdvice {
    NotApplicableToCec,
    /// The asset row alone has no exact supply intent to inspect.
    RequiresExactRequest,
    /// Only navigation to the existing ordinary exact-review path. Approval,
    /// funding, note ownership and fresh owning checks remain mandatory at use.
    CanOpenExistingReview,
    Unsupported {
        reason: IssuerUnsupportedReason,
    },
    RequiresIssuerKey,
    RequiresCurrentProtectedOwner,
}

/// The existing native exact-review path can review a concrete supply command.
/// An asset identity alone supplies neither those terms nor private custody.
pub fn issuer_management_advice(asset: Id) -> IssuerActionAdvice {
    if asset == [0; 32] {
        IssuerActionAdvice::NotApplicableToCec
    } else {
        IssuerActionAdvice::RequiresExactRequest
    }
}

/// Exercise the existing exact profile/cap/nonce authority check and genuine
/// protected key owner without exporting a seed or signing a probe. The caller
/// still owns its session/current-trust checks before invoking this method.
pub(crate) fn inspect_issuer_request(
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &cec_abci::incremental::VerifiedIncremental,
    request: &crate::pndr_api::SupplyRequest,
) -> crate::Result<IssuerActionAdvice> {
    let registry = view
        .nam_registry()
        .map_err(|_| crate::WalletError::History)?;
    inspect_issuer_request_at_registry(wallet, view, request, &registry)
}

pub(crate) fn inspect_issuer_request_at_registry(
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &cec_abci::incremental::VerifiedIncremental,
    request: &crate::pndr_api::SupplyRequest,
    registry: &cec_nam::registry::Registry,
) -> crate::Result<IssuerActionAdvice> {
    use crate::{NamAuthorityPurpose, WalletError, pndr_api::SupplyRequest};
    if matches!(request, SupplyRequest::Register { .. }) {
        // Admission is a different purpose; this hook never grants it.
        return Ok(IssuerActionAdvice::Unsupported {
            reason: IssuerUnsupportedReason::AdmissionAuthorityIsSeparate,
        });
    }
    let (signer, _) =
        match crate::pndr_contact_runtime::ContactRuntime::supply_authority_at_registry(
            view, request, registry,
        ) {
            Ok(value) => value,
            Err(WalletError::Request | WalletError::Network) => {
                return Ok(IssuerActionAdvice::Unsupported {
                    reason: IssuerUnsupportedReason::ProfileOrExactRequestNotAdmitted,
                });
            }
            Err(error) => return Err(error),
        };
    let public: Id = hex::decode(signer)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    match wallet
        .store
        .nam_authority_present(NamAuthorityPurpose::Issuer, public)
    {
        Ok(true) => Ok(IssuerActionAdvice::CanOpenExistingReview),
        Ok(false) => Ok(IssuerActionAdvice::RequiresIssuerKey),
        Err(WalletError::Permissions | WalletError::NotSynchronized) => {
            Ok(IssuerActionAdvice::RequiresCurrentProtectedOwner)
        }
        Err(error) => Err(error),
    }
}
