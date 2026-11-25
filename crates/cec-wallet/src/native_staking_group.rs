//! One reviewed account-wide exit scope over independent DPoS originals.
use super::{
    AccountRoute, ChainDispatch, DisplayValue, Id, Instant, LocalStakingWallet, NativeNetwork,
    Result, Scope, StakeActionPreview, StakeOriginalPhase, WalletAdmissionPolicy, WalletError,
    expiry_stamp, funding_sources, random, refused, unexpired,
};
use crate::wallet_store::pndr_recovery::{
    StakingActionCensus, StakingActionCut, StakingActionExclusionReason,
    collect_staking_action_census,
};
use crate::{
    dpos_owner::{OwnerStakeAssociation, OwnerStakeGroupChild},
    native_staking_public::{StakingPublicCut, StakingPublicCutDisplay},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

#[derive(Serialize)]
pub struct UnstakeAllReview {
    pub group: String,
    pub account: String,
    pub wallet: String,
    pub cut: StakingPublicCutDisplay,
    pub review_expires_unix_ms: String,
    pub selection: String,
    pub positions: Vec<UnstakeChildReview>,
    pub exclusions: Vec<UnstakeExclusion>,
    pub estimated_total_quanta: String,
    pub total_fee_atoms: String,
    pub admission_through_height: Option<String>,
    pub quanta_per_atom: u64,
    pub terms: &'static str,
}

#[derive(Serialize)]
pub struct UnstakeChildReview {
    pub position: String,
    pub claim: String,
    pub pool: String,
    pub units: String,
    pub estimated_quanta: String,
    pub fee_atoms: String,
    pub funding_atoms: String,
    pub funding_sources: Vec<String>,
}

#[derive(Serialize)]
pub struct UnstakeExclusion {
    pub position: String,
    pub pool: String,
    pub reason: StakingActionExclusionReason,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    id: Id,
    account: Id,
    wallet: Id,
    context: [Id; 4],
    fee: u64,
    admission: WalletAdmissionPolicy,
    reviewed_height: u64,
    reviewed_state: Id,
    reviewed_root: Id,
    reviewed_selection: Id,
    children: Vec<Child>,
    exclusions: Vec<Excluded>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Child {
    position: Id,
    claim: Id,
    pool: Id,
    units: u128,
    estimated_quanta: u128,
    funding_atoms: u128,
    funding_sources: Vec<Id>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Excluded {
    position: Id,
    pool: Id,
    reason: StakingActionExclusionReason,
}

pub struct UnstakeAllPreview {
    scope: Scope,
    cut: StakingActionCut,
    signed_cut: StakingPublicCut,
    chain: ChainDispatch,
    expires: Instant,
    record: Group,
    display: UnstakeAllReview,
    displayed: bool,
}

impl UnstakeAllPreview {
    pub fn id(&self) -> Id {
        self.record.id
    }
}

#[derive(Serialize)]
pub struct UnstakeGroupStatus {
    pub group: String,
    pub complete: bool,
    pub partial: bool,
    pub can_prepare_next: bool,
    pub positions: Vec<UnstakeGroupChildStatus>,
    pub exclusions: Vec<UnstakeExclusion>,
    pub reviewed_estimated_total_quanta: String,
    pub reviewed_total_fee_atoms: String,
}

#[derive(Serialize)]
pub struct UnstakeGroupChildStatus {
    pub position: String,
    pub pool: String,
    pub original: Option<String>,
    pub state: UnstakeChildState,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnstakeChildState {
    Unapproved,
    Confirmed,
    InProgress,
    Unknown,
}

fn context(scope: &Scope) -> [Id; 4] {
    [
        scope.context.network,
        scope.context.configuration,
        scope.context.profile,
        scope.context.genesis,
    ]
}

fn total(values: impl IntoIterator<Item = u128>) -> Result<u128> {
    values.into_iter().try_fold(0u128, |sum, value| {
        sum.checked_add(value).ok_or(WalletError::Arithmetic)
    })
}

impl LocalStakingWallet<'_> {
    pub fn preview_unstake_all(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        fee: u64,
        admission: WalletAdmissionPolicy,
        deadline: Instant,
    ) -> Result<UnstakeAllPreview> {
        let scope = self.action_scope(network, account)?;
        let expires = deadline.min(Instant::now() + Duration::from_secs(120));
        unexpired(expires)?;
        let chain = self.action_chain()?;
        let StakingActionCensus {
            cut,
            mut eligible,
            excluded,
        } = collect_staking_action_census(
            &mut self.wallet.wallet.store,
            &mut self.wallet.view,
            self.wallet.genesis.ledger(),
        )?;
        if eligible.is_empty() {
            return Err(WalletError::Request);
        }
        eligible.sort_unstable_by_key(|claim| (claim.pool, claim.claim));
        let group = random()?;
        let mut positions = Vec::with_capacity(eligible.len());
        let mut children = Vec::with_capacity(eligible.len());
        for row in eligible {
            unexpired(expires)?;
            let current = self.action_chain()?;
            let quote = self
                .wallet
                .preview_staking_exit(row.claim, None, fee, admission, current)?;
            if quote.claim != Some(row.claim)
                || quote.pool != row.pool
                || quote.units != row.units
                || quote.estimated_quanta != row.estimated_quanta
                || quote.height != cut.height
                || quote.selection != cut.selection
                || quote.fee != fee
            {
                return Err(WalletError::History);
            }
            children.push(Child {
                position: row.position_id,
                claim: row.claim,
                pool: row.pool,
                units: row.units,
                estimated_quanta: row.estimated_quanta,
                funding_atoms: quote.funding_atoms,
                funding_sources: quote.funding_inputs().to_vec(),
            });
            positions.push(UnstakeChildReview {
                position: hex::encode(row.position_id),
                claim: hex::encode(row.claim),
                pool: hex::encode(row.pool),
                units: row.units.to_string(),
                estimated_quanta: row.estimated_quanta.to_string(),
                fee_atoms: quote.fee.to_string(),
                funding_atoms: quote.funding_atoms.to_string(),
                funding_sources: funding_sources(&scope, &quote),
            });
        }
        let exclusions = excluded
            .into_iter()
            .map(|row| Excluded {
                position: row.position_id,
                pool: row.pool,
                reason: row.reason,
            })
            .collect::<Vec<_>>();
        let trust = self
            .native
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let signed_cut = trust.staking_cut().map_err(refused)?;
        if signed_cut.height != cut.height
            || signed_cut.state != cut.state_hash
            || signed_cut.root != cut.note_root
        {
            return Err(WalletError::History);
        }
        let display = UnstakeAllReview {
            group: hex::encode(group),
            account: hex::encode(scope.account),
            wallet: hex::encode(scope.wallet),
            cut: signed_cut.display(false),
            review_expires_unix_ms: expiry_stamp(expires)?,
            selection: hex::encode(cut.selection),
            positions,
            exclusions: exclusions
                .iter()
                .map(|row| UnstakeExclusion {
                    position: hex::encode(row.position),
                    pool: hex::encode(row.pool),
                    reason: row.reason,
                })
                .collect(),
            estimated_total_quanta: total(children.iter().map(|child| child.estimated_quanta))?
                .to_string(),
            total_fee_atoms: total(children.iter().map(|_| u128::from(fee)))?.to_string(),
            admission_through_height: match admission {
                WalletAdmissionPolicy::NoExpiration => None,
                WalletAdmissionPolicy::ThroughHeight(height) => Some(height.to_string()),
            },
            quanta_per_atom: cec_nam::dpos::Q,
            terms: "Each position needs its own financial approval. A later review refreshes value and fee funding from current history. Effective exits remain restricted through maturity and applicable evidence holds.",
        };
        let record = Group {
            id: group,
            account: scope.account,
            wallet: scope.wallet,
            context: context(&scope),
            fee,
            admission,
            reviewed_height: cut.height,
            reviewed_state: cut.state_hash,
            reviewed_root: cut.note_root,
            reviewed_selection: cut.selection,
            children,
            exclusions,
        };
        let preview = UnstakeAllPreview {
            scope,
            cut,
            signed_cut,
            chain,
            expires,
            record,
            display,
            displayed: false,
        };
        self.check_group_preview(network, account, &preview)?;
        Ok(preview)
    }

    fn check_group_preview(
        &self,
        network: &NativeNetwork,
        account: &AccountRoute,
        preview: &UnstakeAllPreview,
    ) -> Result<()> {
        unexpired(preview.expires)?;
        preview.scope.check(self, network, account)?;
        preview.chain.check_selected_view(&self.wallet.view)?;
        if preview.cut.selection != self.wallet.view.selection_hash() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    pub fn publish_unstake_all_review<T>(
        &self,
        network: &NativeNetwork,
        account: &AccountRoute,
        preview: &mut UnstakeAllPreview,
        publish: impl FnOnce(&UnstakeAllReview) -> T,
    ) -> Result<T> {
        self.check_group_preview(network, account, preview)?;
        let trust = self
            .native
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let shown = network.publish_activity(&preview.scope.token, |_| {
            trust
                .with_staking_cut(&preview.signed_cut, || publish(&preview.display))
                .map_err(refused)
        })??;
        preview.displayed = true;
        Ok(shown)
    }

    /// Records one scope consent. Each retained child still needs its own review.
    pub fn accept_unstake_all(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        preview: UnstakeAllPreview,
    ) -> Result<Id> {
        if !preview.displayed {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_group_preview(network, account, &preview)?;
        let _selection = network.original_protection_lease(&preview.scope.token)?()?;
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(&preview.record).map_err(|_| WalletError::Artifact)?,
        );
        let children = preview
            .record
            .children
            .iter()
            .map(|child| OwnerStakeGroupChild {
                claim: child.claim,
                pool: child.pool,
                units: child.units,
            })
            .collect();
        unexpired(preview.expires)?;
        self.wallet.retain_staking_group(
            preview.record.id,
            &bytes,
            children,
            preview.record.fee,
            preview.record.admission,
            preview.chain,
        )?;
        Ok(preview.record.id)
    }

    fn unstake_group(&mut self, scope: &Scope, group: Id) -> Result<Group> {
        let record = self
            .wallet
            .read_staking_group(group)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let saved: Group =
            serde_json::from_slice(&record.manifest).map_err(|_| WalletError::Artifact)?;
        if saved.id != group
            || saved.account != scope.account
            || saved.wallet != scope.wallet
            || saved.context != context(scope)
            || saved.fee != record.fee
            || saved.admission != record.admission
            || saved.children.len() != record.children.len()
            || saved
                .children
                .iter()
                .zip(&record.children)
                .any(|(child, stored)| {
                    (child.claim, child.pool, child.units)
                        != (stored.claim, stored.pool, stored.units)
                })
            || saved
                .children
                .windows(2)
                .any(|pair| (pair[0].pool, pair[0].claim) >= (pair[1].pool, pair[1].claim))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut positions = BTreeSet::new();
        if saved
            .children
            .iter()
            .map(|child| child.position)
            .chain(saved.exclusions.iter().map(|item| item.position))
            .any(|position| !positions.insert(position))
        {
            return Err(WalletError::History);
        }
        Ok(saved)
    }

    pub fn preview_unstake_child(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        group: Id,
        deadline: Instant,
    ) -> Result<StakeActionPreview> {
        let scope = self.action_scope(network, account)?;
        let saved = self.unstake_group(&scope, group)?;
        for (index, child) in saved.children.iter().enumerate() {
            let association = OwnerStakeAssociation { group, index };
            if let Some(id) = self.wallet.read_staking_group_child(association)? {
                if self.stake_original_status(id, deadline)?.phase != StakeOriginalPhase::Confirmed
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                continue;
            }
            let chain = self.action_chain()?;
            let quote = self.wallet.preview_staking_exit(
                child.claim,
                None,
                saved.fee,
                saved.admission,
                chain,
            )?;
            if quote.claim != Some(child.claim)
                || quote.pool != child.pool
                || quote.units != child.units
                || quote.fee != saved.fee
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let mut preview =
                self.finish_preview(network, account, scope, quote, Some(association), deadline)?;
            preview.review.group = Some(hex::encode(group));
            preview.review.group_estimated_quanta = Some(child.estimated_quanta.to_string());
            return Ok(preview);
        }
        Err(WalletError::Request)
    }

    pub fn observe_unstake_all<T>(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        group: Id,
        deadline: Instant,
        publish: impl FnOnce(&DisplayValue<UnstakeGroupStatus>) -> T,
    ) -> Result<T> {
        let scope = self.action_scope(network, account)?;
        let status = self.unstake_group_status(&scope, group, deadline, None)?;
        scope.check(self, network, account)?;
        network.publish_activity(&scope.token, |hide| {
            publish(&DisplayValue::project(status, hide))
        })
    }

    pub(super) fn unstake_group_status(
        &mut self,
        scope: &Scope,
        group: Id,
        deadline: Instant,
        originals: Option<&BTreeMap<Id, StakeOriginalPhase>>,
    ) -> Result<UnstakeGroupStatus> {
        let saved = self.unstake_group(scope, group)?;
        let mut positions = Vec::with_capacity(saved.children.len());
        let mut found_unapproved = false;
        for (index, child) in saved.children.iter().enumerate() {
            unexpired(deadline)?;
            let original = self
                .wallet
                .read_staking_group_child(OwnerStakeAssociation { group, index })?;
            let state = if let Some(id) = original {
                if found_unapproved {
                    return Err(WalletError::History);
                }
                let phase = match originals {
                    Some(phases) => Some(*phases.get(&id).ok_or(WalletError::History)?),
                    None => self
                        .stake_original_status(id, deadline)
                        .ok()
                        .map(|status| status.phase),
                };
                match phase {
                    Some(StakeOriginalPhase::Confirmed) => UnstakeChildState::Confirmed,
                    Some(StakeOriginalPhase::SubmissionUnknown) | None => {
                        UnstakeChildState::Unknown
                    }
                    _ => UnstakeChildState::InProgress,
                }
            } else {
                found_unapproved = true;
                UnstakeChildState::Unapproved
            };
            positions.push(UnstakeGroupChildStatus {
                position: hex::encode(child.position),
                pool: hex::encode(child.pool),
                original: original.map(hex::encode),
                state,
            });
        }
        let confirmed = positions
            .iter()
            .filter(|child| child.state == UnstakeChildState::Confirmed)
            .count();
        Ok(UnstakeGroupStatus {
            group: hex::encode(group),
            complete: confirmed == positions.len(),
            partial: confirmed > 0 && confirmed < positions.len(),
            can_prepare_next: found_unapproved
                && positions.iter().all(|child| {
                    matches!(
                        child.state,
                        UnstakeChildState::Confirmed | UnstakeChildState::Unapproved
                    )
                }),
            positions,
            exclusions: saved
                .exclusions
                .iter()
                .map(|excluded| UnstakeExclusion {
                    position: hex::encode(excluded.position),
                    pool: hex::encode(excluded.pool),
                    reason: excluded.reason,
                })
                .collect(),
            reviewed_estimated_total_quanta: total(
                saved.children.iter().map(|c| c.estimated_quanta),
            )?
            .to_string(),
            reviewed_total_fee_atoms: total(saved.children.iter().map(|_| u128::from(saved.fee)))?
                .to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_checks_amount_totals() {
        assert_eq!(total([5, 9]).unwrap(), 14);
        assert!(total([u128::MAX, 1]).is_err());
    }
}
