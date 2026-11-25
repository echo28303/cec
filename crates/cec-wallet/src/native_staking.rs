//! Native public staking and selected protected owner reads. Publication is
//! synchronous under the selection, stopped financial head and signed-cut gates.
use crate::{
    Result, WalletError,
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_privacy_display::DisplayValue,
    native_session::{NativeWallet, Session},
    native_staking_public::{StakingPublicCut, StakingPublicDisplay, StakingPublicQuery},
    restricted_holdings::{EconomicValue, FamilyCoverage, StakingInventory, StakingPositionAction},
};
use cec_abci::{genesis::ApplicationGenesis, joint_head::Context};
use cec_core::Id;
use serde::Serialize;
use std::time::Instant;

/// A native selection only. This owns no projected private data or command.
pub struct StakingSelection(ViewToken);

/// A current native action target from the selected protected inventory.
/// Only its keyed display identity travels through a renderer.
#[derive(Clone)]
pub struct StakingPositionSelection {
    pub(crate) scope: StakingPositionScope,
    pub(crate) claim: Id,
    pub(crate) action: StakingPositionAction,
}

#[derive(Clone)]
pub(crate) struct StakingPositionScope {
    pub(crate) token: ViewToken,
    pub(crate) account: Id,
    pub(crate) wallet: Id,
    pub(crate) cut: StakingPublicCut,
    pub(crate) chain_epoch: u64,
}

impl StakingInventory {
    /// A selection can be retained only by the trusted native host. It becomes
    /// stale when the selection or its signed cut changes.
    pub fn position_selection(&self, id: Id) -> Option<StakingPositionSelection> {
        let scope = self.position_scope.as_ref()?;
        let position = self.positions.iter().find(|position| position.id == id)?;
        Some(StakingPositionSelection {
            scope: scope.clone(),
            claim: position.claim,
            action: position.action?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakingDetail {
    Simple,
    Advanced,
    Expert,
}

/// Viewing credentials currently have no supported private staking projection.
pub enum StakingAccount<'a> {
    Selected(&'a AccountRoute),
    ViewingOnly,
    PublicOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakingGap {
    ChainTrustUnavailable,
    UnsupportedProfile,
    ViewScopeNotQualified,
    NoAccountSelected,
    OwnerUnavailable,
    OwnerCutMismatch,
    UnsupportedInventory,
    RewardUnattributed,
    AccountImpactUnknown,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StakingView {
    Verified {
        pools: StakingPublicDisplay,
        account: StakingAccountDisplay,
    },
    Unavailable {
        reason: StakingGap,
    },
}

#[derive(Serialize)]
#[serde(tag = "coverage", rename_all = "snake_case")]
pub enum StakingAccountDisplay {
    Unavailable {
        reason: StakingGap,
    },
    SupportedClaims {
        positions: DisplayValue<StakingPositions>,
        account_reward: StakingGap,
        account_slashing_impact: StakingGap,
        unadopted_rights: FamilyCoverage,
    },
}

#[derive(Serialize)]
#[serde(tag = "detail", rename_all = "snake_case")]
pub enum StakingPositions {
    Simple {
        supported_claims: String,
        pending_entries: String,
        locked_positions: String,
        confirmed_restricted: EconomicValue,
        accepted_coverage_incomplete: bool,
    },
    Advanced {
        inventory: crate::restricted_holdings::StakingInventory,
    },
}

impl NativeNetwork {
    /// Capture the selection ahead of collection. Any intervening selection
    /// change, including switching away and back, invalidates this token.
    pub fn staking_selection(&self) -> Result<StakingSelection> {
        self.token().map(StakingSelection)
    }

    /// Publish one verified snapshot through a short trusted native callback.
    /// Callbacks must not reenter native authority. Hosts discard the published
    /// display on lifecycle changes and acquire again for the next refresh.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_staking<T>(
        &self,
        selection: &StakingSelection,
        wallet: &NativeWallet,
        session: &Session,
        genesis: &ApplicationGenesis,
        account: StakingAccount<'_>,
        query: &StakingPublicQuery,
        detail: StakingDetail,
        deadline: Instant,
        publish: impl FnOnce(&StakingView) -> T,
    ) -> Result<T> {
        check_deadline(deadline)?;
        let expected = self.recipient_trust_context(&selection.0, wallet)?;
        wallet.authority.check_session(session).map_err(refused)?;
        let ledger = genesis.ledger();
        let source = ledger.context();
        let context = Context {
            network: source.network,
            config: source.config,
            profile: source.profile,
            genesis: ledger.genesis_hash(),
        };
        if expected.network != context.network
            || expected.configuration != context.config
            || expected.profile != context.profile
            || expected.genesis != context.genesis
        {
            return Err(WalletError::Network);
        }

        if let StakingAccount::Selected(account) = &account {
            self.ordinary_balance_binding(wallet, session, account)?;
        }
        let chain = wallet.authority.chain_trust().map_err(refused)?;
        let Some(chain) = chain else {
            return self.publish_activity(&selection.0, |_| {
                check_deadline(deadline)?;
                Ok(publish(&StakingView::Unavailable {
                    reason: StakingGap::ChainTrustUnavailable,
                }))
            })?;
        };
        let chain_epoch = wallet.authority.chain_epoch().map_err(refused)?;
        let Some(pools) = chain.staking_public(query).map_err(refused)? else {
            return self.publish_activity(&selection.0, |_| {
                check_deadline(deadline)?;
                Ok(publish(&StakingView::Unavailable {
                    reason: StakingGap::UnsupportedProfile,
                }))
            })?;
        };
        let cut = pools.cut.clone();
        if cut.context != context {
            return Err(WalletError::Network);
        }

        let finish = |mut inventory: AccountRead| {
            let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
            wallet.authority.check_session(session).map_err(refused)?;
            if let StakingAccount::Selected(account) = &account {
                let (_, account_id, wallet_id, _) =
                    self.ordinary_balance_binding(wallet, session, account)?;
                if let AccountRead::Inventory(inventory) = &mut inventory {
                    let descriptor = ledger.descriptor();
                    let selected = wallet.selected(session)?;
                    let owner = selected.public_owner()?;
                    if descriptor.dpos_b10_retained_live_local()
                        && descriptor.dpos_b10_owner_caller()
                        && descriptor
                            .local_pndr_authorization()
                            .and_then(|permit| permit.b10_owner())
                            .is_some_and(|(key, path)| {
                                key == owner && std::path::Path::new(path) == selected.directory()
                            })
                    {
                        inventory.position_scope = Some(StakingPositionScope {
                            token: selection.0.clone(),
                            account: account_id,
                            wallet: wallet_id,
                            cut: cut.clone(),
                            chain_epoch,
                        });
                    } else {
                        for position in &mut inventory.positions {
                            position.action = None;
                        }
                    }
                }
            }
            self.publish_activity(&selection.0, |hide| {
                let simple = detail == StakingDetail::Simple;
                let view = StakingView::Verified {
                    pools: pools.into_display(hide, simple),
                    account: inventory.into_display(hide, simple)?,
                };
                chain
                    .with_staking_cut(&cut, || {
                        check_deadline(deadline)?;
                        if wallet.authority.chain_epoch().map_err(refused)? != chain_epoch {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        Ok(publish(&view))
                    })
                    .map_err(refused)?
            })?
        };
        check_deadline(deadline)?;
        match &account {
            StakingAccount::ViewingOnly => {
                finish(AccountRead::Gap(StakingGap::ViewScopeNotQualified))
            }
            StakingAccount::PublicOnly => finish(AccountRead::Gap(StakingGap::NoAccountSelected)),
            StakingAccount::Selected(_) => {
                if !wallet.runtime_is_finished() {
                    return finish(AccountRead::Gap(StakingGap::OwnerUnavailable));
                }
                let owner = wallet.open_retained_activity_owner(session, genesis)?;
                owner.with_staking_read(&chain, finish)
            }
        }
    }
}

pub(crate) enum AccountRead {
    Gap(StakingGap),
    Inventory(crate::restricted_holdings::StakingInventory),
}

impl AccountRead {
    fn into_display(self, hide: bool, simple: bool) -> Result<StakingAccountDisplay> {
        let inventory = match self {
            Self::Gap(reason) => return Ok(StakingAccountDisplay::Unavailable { reason }),
            Self::Inventory(inventory) => inventory,
        };
        let positions = if hide {
            DisplayValue::Hidden
        } else if simple {
            DisplayValue::Visible {
                value: StakingPositions::Simple {
                    supported_claims: inventory.positions.len().to_string(),
                    pending_entries: inventory
                        .positions
                        .iter()
                        .filter(|position| position.pending_entry.is_some())
                        .count()
                        .to_string(),
                    locked_positions: inventory
                        .positions
                        .iter()
                        .filter(|position| position.locked)
                        .count()
                        .to_string(),
                    confirmed_restricted: inventory.total().ok_or(WalletError::Arithmetic)?,
                    accepted_coverage_incomplete: inventory.included_unconfirmed != 0,
                },
            }
        } else {
            DisplayValue::Visible {
                value: StakingPositions::Advanced { inventory },
            }
        };
        Ok(StakingAccountDisplay::SupportedClaims {
            positions,
            account_reward: StakingGap::RewardUnattributed,
            account_slashing_impact: StakingGap::AccountImpactUnknown,
            unadopted_rights: FamilyCoverage::Unsupported,
        })
    }
}

fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}

fn check_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
