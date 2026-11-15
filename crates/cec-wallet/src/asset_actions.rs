//! Read-only advisory hooks. These values are display DATA, never permission to
//! sign, spend, reserve, or dispatch a supply workflow.
use cec_core::Id;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerUnsupportedReason {
    NoQualifiedHostReviewRoute,
    ProfileOrExactRequestNotAdmitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum IssuerActionAdvice {
    NotApplicableToCec,
    Unsupported { reason: IssuerUnsupportedReason },
    RequiresIssuerKey,
    RequiresCurrentProtectedOwner,
}

/// Current native host has no qualified issuer review navigation route. The
/// registry's public key alone cannot advertise custody or an enabled action.
pub fn issuer_management_advice(asset: Id) -> IssuerActionAdvice {
    if asset == [0; 32] {
        IssuerActionAdvice::NotApplicableToCec
    } else {
        IssuerActionAdvice::Unsupported {
            reason: IssuerUnsupportedReason::NoQualifiedHostReviewRoute,
        }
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
    use crate::{NamAuthorityPurpose, WalletError, pndr_api::SupplyRequest};
    if matches!(request, SupplyRequest::Register { .. }) {
        // Admission is a different purpose; this hook never grants it.
        return Ok(IssuerActionAdvice::Unsupported {
            reason: IssuerUnsupportedReason::ProfileOrExactRequestNotAdmitted,
        });
    }
    let (signer, _) =
        match crate::pndr_contact_runtime::ContactRuntime::supply_authority_for(view, request) {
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
        Ok(true) => Ok(IssuerActionAdvice::Unsupported {
            reason: IssuerUnsupportedReason::NoQualifiedHostReviewRoute,
        }),
        Ok(false) => Ok(IssuerActionAdvice::RequiresIssuerKey),
        Err(WalletError::Permissions | WalletError::NotSynchronized) => {
            Ok(IssuerActionAdvice::RequiresCurrentProtectedOwner)
        }
        Err(error) => Err(error),
    }
}
