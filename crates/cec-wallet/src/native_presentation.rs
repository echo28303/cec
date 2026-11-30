//! Selected Home and Wallets/Assets reads for a trusted native host.
//!
//! The host owns one `PresentationOwner` for the active selection. A switch
//! discards the previous read handles before acquiring the next selection.
//! Renderer DATA carries no input, resource, approval or operation authority.

use super::{
    AccountCapabilities, AccountRoute, CapabilityRole, LocalSelection, NativeNetwork, NetworkKind,
    SendPrecondition, ViewToken, local_apps::LocalAppGrantRevision, random, refused, require,
};
use crate::{
    Id, Result, WalletError,
    asset_actions::{IssuerActionAdvice, issuer_management_advice},
    interactive_authority::Session,
    native_amounts::Amount,
    native_assets::{NativeAssetCache, NativeRetainedAssetActivity},
    native_balances::{BalanceAcquisition, BalanceFreshness},
    native_privacy_display::{AssetDisplayKind, AssetDisplayRow, DisplayValue, NativeAssetDisplay},
    native_session::NativeWallet,
    ordinary_balances::{OrdinaryBalanceCut, OrdinaryCoverage},
    pndr_api::FeeCut,
    protected_setup::current_read_lease,
    runtime_client::RuntimeClient,
};
use serde::Serialize;
use std::{fs::File, path::PathBuf, sync::Arc};

#[path = "native_presentation/activity.rs"]
mod activity;
pub use activity::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SelectedContext {
    /// Catalog wallet identifier, distinct from the owning financial reader.
    pub wallet: String,
    pub wallet_label: String,
    pub account: String,
    pub account_label: String,
    pub allocation_revision: u64,
    /// Host installation selector, distinct from the authenticated chain ID.
    pub network_choice: String,
    pub network_label: String,
    pub network_kind: NetworkKind,
    pub network: String,
    pub configuration: String,
    pub profile: String,
    pub genesis: String,
    pub selection_revision: u64,
    pub network_revision: u64,
    pub role: CapabilityRole,
    pub local_selection: LocalSelection,
    pub hide_amounts: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadUnavailable {
    SelectedOwnerRequired,
    ProtectedSelectionRequired,
    OwnerReadRequired,
    OwnerReadTemporarilyUnavailable,
    OwnerReadRefused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BalanceReader {
    ManagedOwner,
    StoppedOwner,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BalanceEvidence {
    pub reader: BalanceReader,
    pub cut: OrdinaryBalanceCut,
    pub checkpoint: FeeCut,
    pub coverage: OrdinaryCoverage,
    pub freshness: BalanceFreshness,
    pub latest_acquisition: BalanceAcquisition,
    /// This ordinary balance matched independent live trust, the protected
    /// owner checkpoint and a coherent private scan at this publication.
    /// It confers no payment authority and says nothing about discovery.
    pub current_at_publication: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AvailableAsset {
    pub asset: String,
    pub precision: Option<u8>,
    /// None means the authenticated row supplies no denominated quantity.
    pub available_at_cut: Option<DisplayValue<Amount>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum BalanceRead {
    Unavailable {
        reason: ReadUnavailable,
    },
    LastVerifiedAtCut {
        evidence: BalanceEvidence,
        available: Vec<AvailableAsset>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceivePrecondition {
    AuthenticatedReceivingDetailsRequired,
    NoOwningReceivingProof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct PaymentRoutes {
    pub send: SendPrecondition,
    pub receive: ReceivePrecondition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Destination {
    Home,
    WalletsAssets,
    Send,
    Receive,
    Activity,
    Staking,
    Swaps,
    Settings,
    Help,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Navigation {
    pub main: [Destination; 5],
    pub features: [Destination; 2],
    pub operator: [Destination; 0],
    pub always_accessible: [Destination; 2],
}

impl Navigation {
    /// Destinations available without a private session. Operator selection is
    /// supplied by the separately qualified operator host when applicable.
    pub fn payment_wallet() -> Self {
        use Destination::*;
        Self {
            main: [Home, WalletsAssets, Send, Receive, Activity],
            features: [Staking, Swaps],
            operator: [],
            always_accessible: [Settings, Help],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HomeSuggestion {
    OpenReceive,
    InspectProtection(super::NativeActivityKey),
}

impl HomeSuggestion {
    pub(super) fn for_attention(attention: &VerifiedAttention) -> Option<Self> {
        attention.items.first().map(|duty| match duty.reason {
            AttentionReason::OriginalProtectionAssuranceElapsed => {
                Self::InspectProtection(duty.original)
            }
        })
    }
}

impl std::fmt::Debug for HomeSuggestion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::OpenReceive => "OpenReceive",
            Self::InspectProtection(_) => "InspectProtection([REDACTED])",
        })
    }
}

#[derive(Serialize)]
pub struct Home {
    pub context: SelectedContext,
    pub balances: BalanceRead,
    pub payments: PaymentRoutes,
    pub activity: RecentActivity,
    pub verified_attention: VerifiedAttention,
    pub optional_next_action: Option<HomeSuggestion>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetAction {
    Navigate,
    NeedsCurrentOwner,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct AssetActions {
    pub send: AssetAction,
    pub receive: AssetAction,
    pub issuer: IssuerActionAdvice,
    pub swap: AssetAction,
}

#[derive(Serialize)]
pub struct AssetDetail {
    pub row: AssetDisplayRow,
    pub actions: AssetActions,
    pub activity: Option<AssetActivityDisplay>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementRoute {
    CreateProtectedWallet,
    AllocateDerivedAccount,
    ReopenProtectedWallet,
    ImportProtectedExchange,
    RestoreProtectedBackup,
    ExportProtectedBackup,
    ManageProtection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementRequirement {
    SeparateProtectedSetup,
    CurrentCatalogOwner,
    CurrentOpeningCredential,
    NativeImportReview,
    NativeRecoveryOpening,
    ProtectedExportReview,
    ProtectedMethodReview,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ManagementEntry {
    pub route: ManagementRoute,
    pub requires: ManagementRequirement,
}

const MANAGEMENT: [ManagementEntry; 7] = [
    ManagementEntry {
        route: ManagementRoute::CreateProtectedWallet,
        requires: ManagementRequirement::SeparateProtectedSetup,
    },
    ManagementEntry {
        route: ManagementRoute::AllocateDerivedAccount,
        requires: ManagementRequirement::CurrentCatalogOwner,
    },
    ManagementEntry {
        route: ManagementRoute::ReopenProtectedWallet,
        requires: ManagementRequirement::CurrentOpeningCredential,
    },
    ManagementEntry {
        route: ManagementRoute::ImportProtectedExchange,
        requires: ManagementRequirement::NativeImportReview,
    },
    ManagementEntry {
        route: ManagementRoute::RestoreProtectedBackup,
        requires: ManagementRequirement::NativeRecoveryOpening,
    },
    ManagementEntry {
        route: ManagementRoute::ExportProtectedBackup,
        requires: ManagementRequirement::ProtectedExportReview,
    },
    ManagementEntry {
        route: ManagementRoute::ManageProtection,
        requires: ManagementRequirement::ProtectedMethodReview,
    },
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PresentationNetworkChoice {
    pub id: String,
    pub label: String,
    pub selectable: bool,
}

#[derive(Serialize)]
pub struct WalletsAssets {
    pub context: SelectedContext,
    pub networks: Vec<PresentationNetworkChoice>,
    pub read_unavailable: Option<ReadUnavailable>,
    pub balance_evidence: Option<BalanceEvidence>,
    pub assets: Option<NativeAssetDisplay>,
    pub detail: Option<AssetDetail>,
    pub management: &'static [ManagementEntry],
}

/// Opaque host token for asynchronous reads and publications. Tokens cannot be
/// constructed from renderer data or used with another presentation owner.
#[derive(Clone, PartialEq, Eq)]
pub struct PresentationToken(Id);

#[derive(Default)]
pub struct PresentationOwner {
    selected: Option<Selection>,
    revision: u64,
}

#[derive(PartialEq, Eq)]
enum AssetSource {
    Managed {
        chain_epoch: u64,
        keyring: PathBuf,
        head: Id,
    },
    Retained,
}

enum BalancePublicationLease {
    Managed {
        _head: File,
    },
    Retained {
        _head: cec_abci::joint_head::StoppedSelectionLease,
    },
}

impl BalancePublicationLease {
    fn reader(&self) -> BalanceReader {
        match self {
            Self::Managed { .. } => BalanceReader::ManagedOwner,
            Self::Retained { .. } => BalanceReader::StoppedOwner,
        }
    }
}

struct Selection {
    token: PresentationToken,
    network: ViewToken,
    revision: u64,
    account: Id,
    grants: LocalAppGrantRevision,
    chain_epoch: Option<u64>,
    capabilities: AccountCapabilities,
    assets: Option<NativeAssetCache>,
    source: Option<AssetSource>,
    latest_acquisition: BalanceAcquisition,
    detail_activity: Option<NativeRetainedAssetActivity>,
}

impl PresentationOwner {
    pub fn clear(&mut self) {
        self.selected = None;
    }

    /// Deliberate active-context change. No read actor or external service is
    /// started. A failed switch leaves the active private presentation empty.
    pub fn select(
        &mut self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        detail: Option<Id>,
    ) -> Result<PresentationToken> {
        self.clear();
        self.revision = self.revision.checked_add(1).ok_or(WalletError::Limit)?;
        let revision = self.revision;
        let network_token = network.token()?;
        let capabilities =
            network.publish_account_capabilities(wallet, &network_token, account, |facts| facts)?;
        let assets = if capabilities.role == CapabilityRole::SelectedOwner
            && capabilities.local_selection == LocalSelection::Saved
        {
            Some(network.asset_cache(wallet, session, account, detail)?)
        } else {
            None
        };
        let token = PresentationToken(random()?);
        let selection = with_presentation_scope(
            network,
            wallet,
            session,
            account,
            &network_token,
            |grants| {
                Ok(Selection {
                    token: token.clone(),
                    network: network_token.clone(),
                    revision,
                    account: account.digest()?,
                    grants,
                    chain_epoch: chain_epoch(wallet)?,
                    capabilities,
                    assets,
                    source: None,
                    latest_acquisition: BalanceAcquisition::NotAcquired,
                    detail_activity: None,
                })
            },
        )?;
        self.selected = Some(selection);
        Ok(token)
    }

    pub fn acquire_assets(
        &mut self,
        token: &PresentationToken,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
    ) -> Result<()> {
        let selection = self.selection_mut(token)?;
        selection.check(network, wallet, session, account)?;
        let cache = selection
            .assets
            .as_mut()
            .ok_or(WalletError::RecoveryGuarded)?;
        let previous = selection.source.take();
        selection.detail_activity = None;
        selection.latest_acquisition = BalanceAcquisition::Refused;
        wallet.check_managed_client(session, client)?;
        let chain_epoch = wallet.authority.chain_epoch().map_err(refused)?;
        let keyring = wallet.selected(session)?.financial_keyring();
        let head = cec_abci::joint_head::retained_selection_identity(&keyring).map_err(refused)?;
        cache.acquire(network, wallet, session, account, client)?;
        let _head =
            cec_abci::joint_head::lease_retained_publication(&keyring, head).map_err(refused)?;
        let source = AssetSource::Managed {
            chain_epoch,
            keyring,
            head,
        };
        let observed = cache.cached_view(network)?;
        let acquisition = observed.latest_acquisition;
        if acquisition == BalanceAcquisition::Succeeded {
            require(
                observed
                    .snapshot
                    .as_ref()
                    .is_some_and(|s| s.owner_checkpoint.is_some()),
            )?;
        }
        selection.latest_acquisition = acquisition;
        if acquisition == BalanceAcquisition::Succeeded || previous.as_ref() == Some(&source) {
            selection.source = Some(source);
        }
        selection.check(network, wallet, session, account)
    }

    /// Commit the protected privacy preference and retire the former token.
    /// On a checked privacy-only successor, keep the last successful ordinary
    /// managed Assets observation at its original cut. The caller otherwise
    /// acquires normally. Activity and detail remain tied to the old token.
    pub fn set_privacy_and_select(
        &mut self,
        previous: &PresentationToken,
        network: &mut NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        operation: Id,
        hide: bool,
    ) -> Result<(PresentationToken, bool)> {
        let active = network.token()?;
        with_presentation_scope(network, wallet, session, account, &active, |_| Ok(()))?;
        let prior = self.selected.take().filter(|prior| {
            &prior.token == previous && prior.check(network, wallet, session, account).is_ok()
        });
        network.set_hide_amounts(operation, hide)?;
        let token = self.select(network, wallet, session, account, None)?;
        let reused = if let Some(mut prior) = prior {
            self.selection_mut(&token)?
                .reuse_privacy_assets(&mut prior, network, wallet, session, account, client)
                .is_ok()
        } else {
            false
        };
        Ok((token, reused))
    }

    pub fn acquire_retained_assets(
        &mut self,
        token: &PresentationToken,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        reader: &crate::native_retained_activity::NativeRetainedActivityOwner<'_>,
        replay: &cec_abci::observer::VerifiedReplay,
    ) -> Result<()> {
        let selection = self.selection_mut(token)?;
        selection.check(network, wallet, session, account)?;
        let cache = selection
            .assets
            .as_mut()
            .ok_or(WalletError::RecoveryGuarded)?;
        selection.source = None;
        selection.detail_activity = None;
        selection.latest_acquisition = BalanceAcquisition::Refused;
        cache.acquire_retained(network, wallet, session, account, reader, replay)?;
        selection.latest_acquisition = BalanceAcquisition::Succeeded;
        selection.source = Some(AssetSource::Retained);
        selection.check(network, wallet, session, account)
    }

    /// Separately acquire one bounded detail history from the passive stopped
    /// reader. The legacy live asset page may reconcile originals.
    pub fn acquire_retained_asset_activity(
        &mut self,
        token: &PresentationToken,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        reader: &crate::native_retained_activity::NativeRetainedActivityOwner<'_>,
        replay: &cec_abci::observer::VerifiedReplay,
    ) -> Result<()> {
        let selection = self.selection_mut(token)?;
        selection.check(network, wallet, session, account)?;
        require(matches!(&selection.source, Some(AssetSource::Retained)))?;
        let cache = selection
            .assets
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        selection.detail_activity = None;
        let activity =
            cache.retained_activity(network, wallet, session, account, reader, replay, None, 16)?;
        selection.check(network, wallet, session, account)?;
        selection.detail_activity = Some(activity);
        Ok(())
    }

    pub fn publish_home<T>(
        &self,
        token: &PresentationToken,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        activity: Option<ActivityPresentation<'_>>,
        publish: impl FnOnce(Home) -> T,
    ) -> Result<T> {
        let selection = self.selection(token)?;
        let display = selection.asset_display(network)?;
        let present =
            |context: SelectedContext, activity, verified_attention: VerifiedAttention, reader| {
                let optional_next_action = HomeSuggestion::for_attention(&verified_attention);
                let available = selection.balances(display.as_ref(), reader);
                let payments = PaymentRoutes {
                    send: selection.capabilities.send_review,
                    receive: match selection.capabilities.role {
                        CapabilityRole::SelectedOwner => {
                            ReceivePrecondition::AuthenticatedReceivingDetailsRequired
                        }
                        CapabilityRole::MethodsOnly => ReceivePrecondition::NoOwningReceivingProof,
                    },
                };
                publish(Home {
                    context,
                    balances: available,
                    payments,
                    activity,
                    verified_attention,
                    optional_next_action,
                })
            };
        match activity {
            Some(activity) => network.publish_home_activity(
                wallet,
                session,
                account,
                selection.grants,
                activity,
                |page, attention| {
                    selection.check_binding(network, wallet, account)?;
                    let owner = selection.lease_balance_source(wallet, display.as_ref(), false)?;
                    Ok(present(
                        selection.context(network, account),
                        RecentActivity::Available(page),
                        attention,
                        owner.as_ref().map(BalancePublicationLease::reader),
                    ))
                },
            ),
            None => selection.publish(
                network,
                wallet,
                session,
                account,
                display.as_ref(),
                false,
                |context, reader| {
                    let reason = match context.role {
                        CapabilityRole::MethodsOnly => {
                            RecentActivityUnavailable::UnsupportedAccountRole
                        }
                        CapabilityRole::SelectedOwner => {
                            RecentActivityUnavailable::OwnerReadRequired
                        }
                    };
                    present(
                        context,
                        RecentActivity::Unavailable(reason),
                        VerifiedAttention::unavailable(),
                        reader,
                    )
                },
            ),
        }
    }

    pub fn publish_wallets_assets<T>(
        &self,
        token: &PresentationToken,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        publish: impl FnOnce(WalletsAssets) -> T,
    ) -> Result<T> {
        let selection = self.selection(token)?;
        let display = selection.asset_display(network)?;
        selection.publish(
            network,
            wallet,
            session,
            account,
            display.as_ref(),
            true,
            |context, reader| {
                let detail = display
                    .as_ref()
                    .and_then(|display| display.snapshot.as_ref())
                    .and_then(|snapshot| snapshot.detail.as_ref())
                    .map(|row| AssetDetail {
                        row: row.clone(),
                        actions: detail_actions(row, context.role),
                        activity: selection.detail_activity.as_ref().map(|activity| {
                            AssetActivityDisplay::project(
                                activity.page.clone(),
                                Some(activity.cut.clone()),
                                context.hide_amounts,
                            )
                        }),
                    });
                publish(WalletsAssets {
                    context,
                    networks: network
                        .configuration
                        .installed
                        .iter()
                        .filter(|n| n.kind != NetworkKind::Testnet || network.state.testnet_enabled)
                        .map(|n| PresentationNetworkChoice {
                            id: hex::encode(n.id),
                            label: n.label.clone(),
                            selectable: network.selectable(n),
                        })
                        .collect(),
                    read_unavailable: display
                        .as_ref()
                        .is_none_or(|display| display.snapshot.is_none())
                        .then(|| selection.unavailable_reason()),
                    balance_evidence: selection.balance_evidence(display.as_ref(), reader),
                    assets: display.clone(),
                    detail,
                    management: &MANAGEMENT,
                })
            },
        )
    }

    fn selection(&self, token: &PresentationToken) -> Result<&Selection> {
        self.selected
            .as_ref()
            .filter(|selection| &selection.token == token)
            .ok_or(WalletError::RecoveryGuarded)
    }

    fn selection_mut(&mut self, token: &PresentationToken) -> Result<&mut Selection> {
        self.selected
            .as_mut()
            .filter(|selection| &selection.token == token)
            .ok_or(WalletError::RecoveryGuarded)
    }
}

impl Selection {
    fn reuse_privacy_assets(
        &mut self,
        prior: &mut Self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
    ) -> Result<()> {
        require(
            prior.network.instance == self.network.instance
                && prior.network.generation.checked_add(1) == Some(self.network.generation)
                && prior.network.selection == self.network.selection
                && prior.grants == self.grants
                && prior.chain_epoch == self.chain_epoch
                && prior.latest_acquisition == BalanceAcquisition::Succeeded,
        )?;
        self.check(network, wallet, session, account)?;
        wallet.check_managed_client(session, client)?;
        let Some(AssetSource::Managed {
            chain_epoch,
            keyring,
            head,
        }) = prior.source.as_ref()
        else {
            return Err(WalletError::RecoveryGuarded);
        };
        require(
            self.chain_epoch == Some(*chain_epoch)
                && wallet.selected(session)?.financial_keyring() == *keyring,
        )?;
        let _head =
            cec_abci::joint_head::lease_retained_publication(keyring, *head).map_err(refused)?;
        let cache = self.assets.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        let prior_cache = prior.assets.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        cache.reuse_privacy_snapshot(
            prior_cache,
            network,
            wallet,
            session,
            account,
            client,
            |snapshot| {
                let cut = snapshot
                    .balances
                    .cut
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?;
                require(
                    cut.private_scan_height == cut.verified_height
                        && snapshot.balances.coverage.scan_coherent
                        && snapshot.balances.coverage.local_enumeration_complete,
                )?;
                check_managed_balance_cut(
                    wallet,
                    cut,
                    snapshot.nam_context,
                    snapshot.owner_checkpoint.as_ref(),
                )
            },
        )?;
        self.source = prior.source.take();
        self.latest_acquisition = BalanceAcquisition::Succeeded;
        Ok(())
    }

    fn check(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<()> {
        with_presentation_scope(network, wallet, session, account, &self.network, |grants| {
            require(grants == self.grants)?;
            self.check_binding(network, wallet, account)
        })
    }

    fn check_binding(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        account: &AccountRoute,
    ) -> Result<()> {
        network.ordinary_balance_cached(&self.network)?;
        require(account.digest()? == self.account && chain_epoch(wallet)? == self.chain_epoch)
    }

    fn asset_display(&self, network: &NativeNetwork) -> Result<Option<NativeAssetDisplay>> {
        match (&self.assets, &self.source) {
            (Some(cache), Some(_)) => cache.publish_display(network, Some),
            _ => Ok(None),
        }
    }

    fn balance_evidence(
        &self,
        display: Option<&NativeAssetDisplay>,
        reader: Option<BalanceReader>,
    ) -> Option<BalanceEvidence> {
        let snapshot = display?.snapshot.as_ref()?;
        let balances = &snapshot.balances;
        let cut = balances.cut.as_ref()?;
        let coverage = balances.coverage.as_ref()?;
        let checkpoint = snapshot.owner_checkpoint.as_ref()?;
        let reader = reader?;
        Some(BalanceEvidence {
            reader,
            cut: cut.clone(),
            checkpoint: checkpoint.clone(),
            coverage: coverage.clone(),
            freshness: balances.freshness,
            latest_acquisition: balances.latest_acquisition,
            current_at_publication: reader == BalanceReader::ManagedOwner
                && balances.latest_acquisition == BalanceAcquisition::Succeeded
                && cut.private_scan_height == cut.verified_height
                && coverage.scan_coherent
                && coverage.local_enumeration_complete,
        })
    }

    fn balances(
        &self,
        display: Option<&NativeAssetDisplay>,
        reader: Option<BalanceReader>,
    ) -> BalanceRead {
        match (
            self.balance_evidence(display, reader),
            display.and_then(|display| display.snapshot.as_ref()),
        ) {
            (Some(evidence), Some(snapshot)) => BalanceRead::LastVerifiedAtCut {
                evidence,
                available: snapshot
                    .rows
                    .iter()
                    .filter(|row| row.asset == [0; 32] || row.held)
                    .map(available_asset)
                    .collect(),
            },
            _ => BalanceRead::Unavailable {
                reason: self.unavailable_reason(),
            },
        }
    }

    fn unavailable_reason(&self) -> ReadUnavailable {
        match (&self.capabilities.role, &self.capabilities.local_selection) {
            (CapabilityRole::MethodsOnly, _) => ReadUnavailable::SelectedOwnerRequired,
            (_, LocalSelection::FixedReadOnly) => ReadUnavailable::ProtectedSelectionRequired,
            _ => match self.latest_acquisition {
                BalanceAcquisition::TransientUnavailable => {
                    ReadUnavailable::OwnerReadTemporarilyUnavailable
                }
                BalanceAcquisition::Refused => ReadUnavailable::OwnerReadRefused,
                _ => ReadUnavailable::OwnerReadRequired,
            },
        }
    }

    fn publish<T>(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        display: Option<&NativeAssetDisplay>,
        include_asset_activity: bool,
        publish: impl FnOnce(SelectedContext, Option<BalanceReader>) -> T,
    ) -> Result<T> {
        with_presentation_scope(network, wallet, session, account, &self.network, |grants| {
            require(grants == self.grants)?;
            self.check_binding(network, wallet, account)?;
            let owner = self.lease_balance_source(wallet, display, include_asset_activity)?;
            Ok(publish(
                self.context(network, account),
                owner.as_ref().map(BalancePublicationLease::reader),
            ))
        })
    }

    fn lease_balance_source(
        &self,
        wallet: &NativeWallet,
        display: Option<&NativeAssetDisplay>,
        include_asset_activity: bool,
    ) -> Result<Option<BalancePublicationLease>> {
        match (&self.assets, &self.source) {
            (
                _,
                Some(AssetSource::Managed {
                    chain_epoch,
                    keyring,
                    head,
                }),
            ) => {
                require(wallet.authority.chain_epoch().map_err(refused)? == *chain_epoch)?;
                let head = cec_abci::joint_head::lease_retained_publication(keyring, *head)
                    .map_err(refused)?;
                if let Some(snapshot) = display.and_then(|display| display.snapshot.as_ref()) {
                    let cut = snapshot
                        .balances
                        .cut
                        .as_ref()
                        .ok_or(WalletError::RecoveryGuarded)?;
                    check_managed_balance_cut(
                        wallet,
                        cut,
                        snapshot.nam_context,
                        snapshot.owner_checkpoint.as_ref(),
                    )?;
                }
                Ok(Some(BalancePublicationLease::Managed { _head: head }))
            }
            (Some(cache), Some(AssetSource::Retained)) => {
                require(wallet.runtime_is_finished())?;
                let head = match (include_asset_activity, &self.detail_activity) {
                    (true, Some(activity)) => cache
                        .lease_retained_activity_publication(activity)
                        .map(Some),
                    _ => cache.lease_retained_publication(),
                }?
                .ok_or(WalletError::RecoveryGuarded)?;
                Ok(Some(BalancePublicationLease::Retained { _head: head }))
            }
            _ => Ok(None),
        }
    }

    fn context(&self, network: &NativeNetwork, account: &AccountRoute) -> SelectedContext {
        let wallet = hex::encode(account.identity.wallet);
        let account_id = hex::encode(self.account);
        let ctx = account.context();
        SelectedContext {
            wallet_label: format!("Wallet {}", &wallet[..12]),
            account_label: format!("Account {}", &account_id[..12]),
            wallet,
            account: account_id,
            allocation_revision: account.allocation_revision,
            network_choice: hex::encode(network.state.selected.id),
            network_label: self.capabilities.network_label.clone(),
            network_kind: self.capabilities.network_kind,
            network: hex::encode(ctx.network),
            configuration: hex::encode(ctx.configuration),
            profile: hex::encode(ctx.profile),
            genesis: hex::encode(ctx.genesis),
            selection_revision: self.revision,
            network_revision: self.network.generation,
            role: self.capabilities.role,
            local_selection: self.capabilities.local_selection,
            hide_amounts: network.state.hide_amounts,
        }
    }
}

fn check_managed_balance_cut(
    wallet: &NativeWallet,
    cut: &OrdinaryBalanceCut,
    nam_context: Id,
    checkpoint: Option<&FeeCut>,
) -> Result<()> {
    wallet
        .authority
        .chain_trust()
        .map_err(refused)?
        .ok_or(WalletError::RecoveryGuarded)?
        .check_presentation_balance_cut(
            cut,
            nam_context,
            checkpoint.ok_or(WalletError::RecoveryGuarded)?,
        )
        .map_err(refused)
}

fn with_presentation_scope<T>(
    network: &NativeNetwork,
    wallet: &NativeWallet,
    session: &Session,
    account: &AccountRoute,
    token: &ViewToken,
    publish: impl FnOnce(LocalAppGrantRevision) -> Result<T>,
) -> Result<T> {
    let (authority, attached) = network.native()?;
    require(Arc::ptr_eq(authority, &wallet.authority))?;
    let _current = current_read_lease(&network.directory)?;
    account.check_wallet(wallet, session)?;
    network.ordinary_balance_cached(token)?;
    require(account.identity.context == token.selection.context)?;
    authority
        .publish_session(attached, || {
            network.with_presentation_selection(account, publish)
        })
        .map_err(refused)?
}

fn chain_epoch(wallet: &NativeWallet) -> Result<Option<u64>> {
    wallet
        .authority
        .chain_trust()
        .map_err(refused)?
        .map(|_| wallet.authority.chain_epoch().map_err(refused))
        .transpose()
}

fn available_asset(row: &AssetDisplayRow) -> AvailableAsset {
    AvailableAsset {
        asset: hex::encode(row.asset),
        precision: row.precision,
        available_at_cut: row.ordinary.as_ref().and_then(|ordinary| {
            row.precision?;
            Some(match ordinary.amounts {
                DisplayValue::Hidden => DisplayValue::Hidden,
                DisplayValue::Visible { ref value } => DisplayValue::Visible {
                    value: value.available_at_cut,
                },
            })
        }),
    }
}

fn detail_actions(row: &AssetDisplayRow, role: CapabilityRole) -> AssetActions {
    let qualified_owner = role == CapabilityRole::SelectedOwner;
    let admitted = row.kind != AssetDisplayKind::Unresolved;
    let owner_action = if admitted && qualified_owner {
        AssetAction::NeedsCurrentOwner
    } else {
        AssetAction::Unavailable
    };
    AssetActions {
        send: owner_action,
        receive: if row.asset == [0; 32] && qualified_owner {
            AssetAction::Navigate
        } else {
            AssetAction::Unavailable
        },
        issuer: if row.asset == [0; 32] || (admitted && qualified_owner) {
            issuer_management_advice(row.asset)
        } else {
            IssuerActionAdvice::Unsupported {
                reason:
                    crate::asset_actions::IssuerUnsupportedReason::ProfileOrExactRequestNotAdmitted,
            }
        },
        swap: AssetAction::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        assets::{AssetFacts, AssetMetadata},
        native_privacy_display::OrdinaryAssetDisplay,
        ordinary_balances::OrdinaryAssetBalance,
    };

    #[test]
    fn home_available_preserves_atomic_precision_and_distinguishes_hidden_and_unresolved() {
        let asset = [42; 32];
        let parse = |input| Amount::parse_canonical(input).unwrap();
        let mut row = AssetDisplayRow {
            asset,
            followed: true,
            held: true,
            metadata: AssetMetadata::Unavailable,
            precision: Some(7),
            kind: AssetDisplayKind::Token,
            issuer: None,
            facts: DisplayValue::<AssetFacts>::Hidden,
            ordinary: Some(OrdinaryAssetDisplay {
                asset,
                precision: Some(7),
                amounts: DisplayValue::Visible {
                    value: OrdinaryAssetBalance {
                        asset,
                        precision: Some(7),
                        ordinary_held: parse("9007199254740997"),
                        reserved_inputs: parse("4"),
                        available_at_cut: parse("9007199254740993"),
                    },
                },
            }),
        };
        let result = serde_json::to_value(available_asset(&row)).unwrap();
        assert_eq!(result["asset"], hex::encode(asset));
        assert_eq!(result["precision"], 7);
        assert_eq!(result["available_at_cut"]["value"], "9007199254740993");
        assert!(!result.to_string().contains("9007199254740997"));

        row.ordinary.as_mut().unwrap().amounts = DisplayValue::Hidden;
        let result = serde_json::to_value(available_asset(&row)).unwrap();
        assert_eq!(result["available_at_cut"]["visibility"], "hidden");
        assert!(result["available_at_cut"].get("value").is_none());

        row.kind = AssetDisplayKind::Unresolved;
        row.precision = None;
        row.ordinary = None;
        let result = serde_json::to_value(available_asset(&row)).unwrap();
        assert!(result["available_at_cut"].is_null());
        assert!(result["precision"].is_null());
        assert_eq!(
            detail_actions(&row, CapabilityRole::SelectedOwner).send,
            AssetAction::Unavailable
        );
    }
}
