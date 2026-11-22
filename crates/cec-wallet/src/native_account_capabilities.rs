//! Read-only capability facts for the original Derived account route.

use super::{AccountRoute, NativeNetwork, NetworkKind, ViewToken, require};
use crate::{Result, WalletError, native_session::NativeWallet};
use serde::Serialize;
use std::{sync::Arc, time::SystemTime};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalSelection {
    Saved,
    FixedReadOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityRole {
    MethodsOnly,
    SelectedOwner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityGap {
    FixedReadOnlySelection,
    DraftBackendMismatch,
    AuthenticatedChainEvidenceRequired,
    SelectedOwnerRequired,
    OwningObservationRequired,
    OnlyReceivingAccountAllocationVerified,
    ImportedRouteUnsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityEvidence {
    Current,
    LastVerifiedDerivedAllocation {
        allocation_revision: u64,
        checked_at: SystemTime,
    },
    Partial(CapabilityGap),
    Unavailable(CapabilityGap),
    ActivationDisabled,
}

/// Requirements for opening the normal Send review or executing its approved
/// original. The projection never establishes review or effect readiness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SendPrecondition {
    SelectedOwnerRequired,
    CurrentPlanAndExactReviewRequired,
    FreshExactApprovalAndNativeAdmissionRequired,
}

/// Allowlisted display DATA. Full account identity, context, selection
/// generation and session stay in the native publication binding.
#[derive(Debug, PartialEq, Eq)]
pub struct AccountCapabilities {
    pub network_label: String,
    pub network_kind: NetworkKind,
    pub local_selection: LocalSelection,
    pub allocation: CapabilityEvidence,
    pub role: CapabilityRole,
    pub chain: CapabilityEvidence,
    pub draft_read: CapabilityEvidence,
    pub balance_and_asset_read: CapabilityEvidence,
    pub receiving_read: CapabilityEvidence,
    pub send_original_read: CapabilityEvidence,
    pub send_review: SendPrecondition,
    pub send_effect: SendPrecondition,
    pub imported_accounts: CapabilityEvidence,
    pub public_activation: CapabilityEvidence,
}

impl NativeNetwork {
    /// Publish local selection and account facts while the attached native
    /// session and selected revision are current. The callback only presents
    /// DATA. It must not reenter native authority or retain views across Lock
    /// or a selection change. Acquiring other evidence is an explicit owner call.
    pub fn publish_account_capabilities<T>(
        &self,
        wallet: &NativeWallet,
        token: &ViewToken,
        account: &AccountRoute,
        publish: impl FnOnce(AccountCapabilities) -> T,
    ) -> Result<T> {
        let (authority, session) = self.native()?;
        require(
            Arc::ptr_eq(authority, &wallet.authority)
                && wallet.directory == account.key.root()
                && wallet.vault_id == account.identity.custody,
        )?;
        let selected = self.selected().ok_or(WalletError::Network)?;
        if account.context() != selected.context {
            return Err(WalletError::Network);
        }

        wallet.check_account_capability_scope()?;
        let role = if wallet.selected.is_some() {
            let (_, owner, context) = wallet.ordinary_balance_source(session)?;
            require(account.identity.owner == owner && selected.context == context)?;
            CapabilityRole::SelectedOwner
        } else {
            CapabilityRole::MethodsOnly
        };

        self.publish_selected(token, || {
            account.check()?;
            Ok(publish(self.account_capabilities(selected, account, role)))
        })?
    }

    fn account_capabilities(
        &self,
        selected: &super::InstalledNetwork,
        account: &AccountRoute,
        role: CapabilityRole,
    ) -> AccountCapabilities {
        use CapabilityEvidence::{ActivationDisabled, Current, Partial, Unavailable};
        let local_selection = if self.store.is_some() {
            LocalSelection::Saved
        } else {
            LocalSelection::FixedReadOnly
        };
        let draft_read = match local_selection {
            LocalSelection::Saved => {
                if self.state.drafts.iter().any(|draft| {
                    draft.account.same_source(&account.identity)
                        && draft.account != account.identity
                }) {
                    Unavailable(CapabilityGap::DraftBackendMismatch)
                } else {
                    Current
                }
            }
            LocalSelection::FixedReadOnly => Unavailable(CapabilityGap::FixedReadOnlySelection),
        };
        let (owning_read, send_review, send_effect) = match role {
            CapabilityRole::MethodsOnly => (
                Unavailable(CapabilityGap::SelectedOwnerRequired),
                SendPrecondition::SelectedOwnerRequired,
                SendPrecondition::SelectedOwnerRequired,
            ),
            CapabilityRole::SelectedOwner => (
                Unavailable(CapabilityGap::OwningObservationRequired),
                SendPrecondition::CurrentPlanAndExactReviewRequired,
                SendPrecondition::FreshExactApprovalAndNativeAdmissionRequired,
            ),
        };
        AccountCapabilities {
            network_label: selected.label.clone(),
            network_kind: selected.kind,
            local_selection,
            allocation: CapabilityEvidence::LastVerifiedDerivedAllocation {
                allocation_revision: account.allocation_revision,
                checked_at: account.verified_at,
            },
            role,
            chain: Unavailable(CapabilityGap::AuthenticatedChainEvidenceRequired),
            draft_read,
            balance_and_asset_read: owning_read,
            receiving_read: Partial(CapabilityGap::OnlyReceivingAccountAllocationVerified),
            send_original_read: owning_read,
            send_review,
            send_effect,
            imported_accounts: Unavailable(CapabilityGap::ImportedRouteUnsupported),
            public_activation: ActivationDisabled,
        }
    }
}
