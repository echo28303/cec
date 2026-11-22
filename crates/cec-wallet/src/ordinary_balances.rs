//! Read-only ordinary holdings at one authenticated resident-owner cut.
//!
//! Serialized values are private display DATA. They are neither spending
//! authority nor evidence that discovery or restricted holdings are complete.
use crate::native_amounts::Amount;
use cec_core::Id;
use serde::{Deserialize, Serialize};

/// Acquisition/response resource bounds, not protocol or portfolio limits.
pub const MAX_ORDINARY_BALANCE_NOTES: u64 = 16_384;
pub const MAX_ORDINARY_BALANCE_ASSETS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryBalanceCut {
    /// Opaque digest of the full selected public/private and NAM context.
    pub cut_id: Id,
    pub network: Id,
    pub config: Id,
    pub profile: Id,
    pub genesis: Id,
    pub verified_height: u64,
    pub private_scan_height: u64,
    pub private_generation: u64,
    pub public_scan_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryAssetBalance {
    pub asset: Id,
    /// None retains exact atoms without inventing a denomination.
    pub precision: Option<u8>,
    pub ordinary_held: Amount,
    pub reserved_inputs: Amount,
    pub available_at_cut: Amount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryCoverage {
    /// Retained intake counts cannot establish complete external discovery.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryCoverage {
    pub local_enumeration_complete: bool,
    pub scan_coherent: bool,
    pub enumerated_notes: u64,
    pub spent_notes: u64,
    pub retained_delivered: u64,
    pub retained_reconciled: u64,
    pub retained_completed: u64,
    pub discovery: DiscoveryCoverage,
    /// Always false in S02: no staking, escrow or other restricted valuation.
    pub restricted_included: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryBalances {
    /// Opaque identity of the owning joint wallet, never its note owner key.
    pub wallet_id: Id,
    pub cut: OrdinaryBalanceCut,
    /// Strictly ordered exact assets. Empty means zero locally known ordinary
    /// unspent notes in this scope, never zero whole-wallet holdings.
    pub assets: Vec<OrdinaryAssetBalance>,
    pub coverage: OrdinaryCoverage,
    /// Optional S03 attachment at exactly this owning cut; None is not zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restrictions: Option<crate::restricted_holdings::RestrictedHoldings>,
}
impl OrdinaryBalances {
    /// Structural DATA validation only. A successful result cannot authenticate
    /// a deserialized observation or bind it to a native session.
    pub fn valid(&self) -> bool {
        self.restrictions
            .as_ref()
            .is_none_or(|r| r.valid_for(self.ordinary_cec()))
            && self.assets.len() <= MAX_ORDINARY_BALANCE_ASSETS
            && self.cut.private_scan_height == self.cut.verified_height
            && self.coverage.local_enumeration_complete
            && self.coverage.scan_coherent
            && !self.coverage.restricted_included
            && self.coverage.enumerated_notes <= MAX_ORDINARY_BALANCE_NOTES
            && self.coverage.spent_notes <= self.coverage.enumerated_notes
            && self.coverage.retained_completed <= self.coverage.retained_delivered
            && self.coverage.retained_reconciled <= self.coverage.retained_delivered
            && self
                .assets
                .windows(2)
                .all(|pair| pair[0].asset < pair[1].asset)
            && self.assets.iter().all(|row| {
                row.precision
                    .is_none_or(|p| p <= cec_nam::supply::MAX_PRECISION)
                    && (row.asset != [0; 32] || row.precision == Some(0))
                    && row
                        .reserved_inputs
                        .atomic()
                        .0
                        .checked_add(row.available_at_cut.atomic().0)
                        == Some(row.ordinary_held.atomic().0)
            })
    }

    pub fn ordinary_cec(&self) -> u128 {
        self.assets
            .iter()
            .find(|row| row.asset == [0; 32])
            .map_or(0, |row| row.ordinary_held.atomic().0)
    }

    pub fn valid_for(&self, wallet_id: &Id, cut_id: &Id) -> bool {
        self.valid() && self.wallet_id == *wallet_id && self.cut.cut_id == *cut_id
    }
}

#[cfg(feature = "pndr-note-import-candidate")]
mod owner {
    use super::*;
    use crate::{Result, WalletError, wallet_store::IntentState, wallet_v2::WalletV2};
    use cec_abci::incremental::VerifiedIncremental;
    use cec_nam::amount::Atomic;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(PartialEq, Eq)]
    struct Capture {
        wallet: Id,
        selection: Id,
        state: Id,
        root: Id,
        nam_context: Id,
        cut: OrdinaryBalanceCut,
    }
    impl WalletV2 {
        /// Capture the same authenticated owner cut used by ordinary balances,
        /// without enumerating display balances. This is DATA, never a lock or
        /// permission to spend the selected notes.
        pub(crate) fn ordinary_plan_cut(
            &mut self,
            view: &mut VerifiedIncremental,
        ) -> Result<(Id, OrdinaryBalanceCut)> {
            let capture = self.ordinary_balance_capture(view)?;
            Ok((capture.wallet, capture.cut))
        }

        fn ordinary_balance_capture(&mut self, view: &mut VerifiedIncremental) -> Result<Capture> {
            if self.store.synchronizing() {
                return Err(WalletError::NotSynchronized);
            }
            let meta = self.store.metadata()?;
            let private = meta
                .private_floor
                .as_ref()
                .ok_or(WalletError::NotSynchronized)?;
            if private.height != view.height()
                || private.state_hash != view.state_hash()
                || meta.public_scan_count != view.payment_count()
                || meta.observed_floor.as_ref().is_none_or(|floor| {
                    floor.height != view.height() || floor.state_hash != view.state_hash()
                })
            {
                return Err(WalletError::NotSynchronized);
            }
            let private_scan_height = private.height;
            let public_scan_count = meta.public_scan_count;
            let context = view.context();
            let wallet = self
                .store
                .joint_head()?
                .wallet_identity()
                .map_err(|_| WalletError::History)?;
            let selection = view.selection_hash();
            let state = view.state_hash();
            let root = view.root();
            let nam_context = view.network_descriptor().nam_context().identity();
            let mut cut = OrdinaryBalanceCut {
                cut_id: [0; 32],
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: view.genesis_hash(),
                verified_height: view.height(),
                private_scan_height,
                private_generation: self.store.generation(),
                public_scan_count,
            };
            let mut digest = Sha256::new();
            digest.update(b"CEC-W11-ORDINARY-BALANCE-CUT-v1");
            for id in [
                wallet,
                context.network,
                context.config,
                context.profile,
                cut.genesis,
                nam_context,
                selection,
                state,
                root,
            ] {
                digest.update(id);
            }
            for value in [
                cut.verified_height,
                cut.private_scan_height,
                cut.private_generation,
                cut.public_scan_count,
                view.tree_size(),
            ] {
                digest.update(value.to_be_bytes());
            }
            cut.cut_id = digest.finalize().into();
            Ok(Capture {
                wallet,
                selection,
                state,
                root,
                nam_context,
                cut,
            })
        }

        #[cfg(feature = "pndr-local-network-candidate")]
        pub(crate) fn balances_with_restrictions(
            &mut self,
            view: &mut VerifiedIncremental,
            genesis: &cec_ledger::Ledger,
        ) -> Result<OrdinaryBalances> {
            let before = self.ordinary_balance_capture(view)?;
            if genesis.context() != view.context()
                || genesis.genesis_hash() != view.genesis_hash()
                || genesis.descriptor().bytes() != view.network_descriptor().bytes()
            {
                return Err(WalletError::Network);
            }
            let mut result = self.ordinary_balances(view)?;
            let staking = crate::wallet_store::pndr_recovery::collect_staking_holdings(
                &mut self.store,
                view,
                genesis,
            )?;
            self.pndr_context(view)?;
            if self.ordinary_balance_capture(view)? != before || result.cut != before.cut {
                return Err(WalletError::JournalRollback);
            }
            result.restrictions = Some(
                crate::restricted_holdings::RestrictedHoldings::at_cut(
                    staking,
                    result.ordinary_cec(),
                )
                .ok_or(WalletError::Arithmetic)?,
            );
            if !result.valid() {
                return Err(WalletError::Artifact);
            }
            Ok(result)
        }

        /// Current registry and balances share one immutable owning acquisition.
        /// Follows are local visibility DATA; they never authorize any asset.
        pub(crate) fn assets(
            &mut self,
            view: &mut VerifiedIncremental,
            genesis: Option<&cec_ledger::Ledger>,
            selection: &crate::assets::AssetReadSelection,
        ) -> Result<crate::assets::AssetSnapshot> {
            if !selection.valid() {
                return Err(WalletError::Limit);
            }
            if genesis.is_some_and(|g| {
                g.context() != view.context()
                    || g.genesis_hash() != view.genesis_hash()
                    || g.descriptor().bytes() != view.network_descriptor().bytes()
            }) {
                return Err(WalletError::Network);
            }
            let before = self.ordinary_balance_capture(view)?;
            let registry = view.nam_registry().map_err(|_| WalletError::History)?;
            let expected = view.network_descriptor().nam_context().clone();
            let mut balances = self.ordinary_balances_at_registry(view, &registry)?;
            #[cfg(feature = "pndr-local-network-candidate")]
            {
                let staking = match genesis {
                    Some(g) => crate::wallet_store::pndr_recovery::collect_staking_holdings(
                        &mut self.store,
                        view,
                        g,
                    )?,
                    None => None,
                };
                balances.restrictions = Some(
                    crate::restricted_holdings::RestrictedHoldings::at_cut(
                        staking,
                        balances.ordinary_cec(),
                    )
                    .ok_or(WalletError::Arithmetic)?,
                );
            }
            let mut result = crate::assets::AssetSnapshot::project(
                balances,
                &registry,
                &expected,
                selection.clone(),
            )
            .map_err(|_| WalletError::Artifact)?;
            result.owner_checkpoint = Some(crate::pndr_fee_projection::fee_cut(
                view,
                before.cut.verified_height,
            )?);
            if let Some(request) = &selection.issuer_request {
                result.issuer_advice =
                    Some(crate::asset_actions::inspect_issuer_request_at_registry(
                        self, view, request, &registry,
                    )?);
            }
            if !result.valid() {
                return Err(WalletError::Artifact);
            }
            self.pndr_context(view)?;
            if self.ordinary_balance_capture(view)? != before || result.balances.cut != before.cut {
                return Err(WalletError::JournalRollback);
            }
            Ok(result)
        }

        /// One bounded read of this resident financial owner's already selected
        /// state. No discovery, import, repair, reservation release or proof job.
        pub(crate) fn ordinary_balances(
            &mut self,
            view: &mut VerifiedIncremental,
        ) -> Result<OrdinaryBalances> {
            let registry = view.nam_registry().map_err(|_| WalletError::History)?;
            self.ordinary_balances_at_registry(view, &registry)
        }

        fn ordinary_balances_at_registry(
            &mut self,
            view: &mut VerifiedIncremental,
            registry: &cec_nam::registry::Registry,
        ) -> Result<OrdinaryBalances> {
            let mut checked = self.pndr_ordinary_validation(view)?;
            let capture = self.ordinary_balance_capture(view)?;
            let nam_context = view.network_descriptor().nam_context().clone();
            if registry.context() != &nam_context {
                return Err(WalletError::Network);
            }
            let progress = self.store.pndr_progress()?;
            if progress.completed > progress.delivered || progress.reconciled > progress.delivered {
                return Err(WalletError::Artifact);
            }
            let mut totals: BTreeMap<Id, (u128, u128)> = BTreeMap::new();
            let mut positions = BTreeSet::new();
            let mut after = None;
            let mut count = 0u64;
            let mut spent_count = 0u64;
            // Empty, not a short page, proves exhaustion of this native index.
            loop {
                let notes = self.store.nam_notes(after, 128)?;
                if notes.is_empty() {
                    break;
                }
                for note in notes {
                    if after.is_some_and(|cursor| cursor >= note.nullifier)
                        || !positions.insert(note.position)
                    {
                        return Err(WalletError::Note);
                    }
                    after = Some(note.nullifier);
                    count = count.checked_add(1).ok_or(WalletError::Arithmetic)?;
                    if count > MAX_ORDINARY_BALANCE_NOTES {
                        return Err(WalletError::Limit);
                    }
                    let association = self
                        .store
                        .pndr_association(&note.nullifier)?
                        .ok_or(WalletError::Note)?;
                    let validated =
                        self.pndr_eligible_note_at_cut(view, &note, &association, &mut checked)?;
                    let opening = validated.opening;
                    drop(validated.witness);
                    let spent = view
                        .spend(&note.nullifier)
                        .map_err(|_| WalletError::History)?;
                    if let Some(retained) = self.store.pndr_spent_association(&note.nullifier)? {
                        if retained.nullifier != note.nullifier
                            || spent != Some(retained.spending_tx)
                            || retained.height > view.height()
                            || view
                                .applied(&retained.spending_tx)
                                .map_err(|_| WalletError::History)?
                                .is_none_or(|(height, _)| height != retained.height)
                            || checked.state_hash(view, retained.height)? != retained.state_hash
                        {
                            return Err(WalletError::History);
                        }
                    }
                    let lock = self.store.lock_data(&note.nullifier)?;
                    if let Some(lock) = &lock {
                        // A malformed lock/original never silently becomes an
                        // available input. Reads preserve even spent obligations.
                        if let Some(operation) = self.store.operation(&lock.original)? {
                            if !operation.owned_real_inputs.contains(&note.nullifier) {
                                return Err(WalletError::RecoveryGuarded);
                            }
                        } else {
                            if !matches!(
                                self.store.intent_state(&lock.original)?,
                                Some(IntentState::Prepared)
                            ) || !self
                                .store
                                .intent_data(&lock.original)?
                                .inputs
                                .contains(&note.nullifier)
                            {
                                return Err(WalletError::RecoveryGuarded);
                            }
                        }
                    }
                    if spent.is_some() {
                        spent_count = spent_count.checked_add(1).ok_or(WalletError::Arithmetic)?;
                        continue;
                    }
                    let row = totals.entry(opening.asset).or_default();
                    row.0 = row
                        .0
                        .checked_add(u128::from(opening.amount))
                        .ok_or(WalletError::Arithmetic)?;
                    if lock.is_some() {
                        row.1 = row
                            .1
                            .checked_add(u128::from(opening.amount))
                            .ok_or(WalletError::Arithmetic)?;
                    }
                    if totals.len() > MAX_ORDINARY_BALANCE_ASSETS {
                        return Err(WalletError::Limit);
                    }
                }
            }
            let mut assets = Vec::with_capacity(totals.len());
            for (asset, (held, reserved)) in totals {
                // Select denominations from this checked registry and the NAM
                // context selected by the native descriptor, never runtime tuple
                // field positions or metadata supplied by a renderer.
                if registry
                    .tokens()
                    .get(&asset)
                    .is_some_and(|row| row.asset != asset)
                {
                    return Err(WalletError::Artifact);
                }
                let precision = match crate::native_amounts::Denomination::select(
                    registry,
                    &nam_context,
                    asset,
                ) {
                    Ok(denomination) => Some(denomination.precision().digits()),
                    Err(crate::native_amounts::AmountError::AssetUnavailable) => None,
                    Err(_) => return Err(WalletError::Network),
                };
                assets.push(OrdinaryAssetBalance {
                    asset,
                    precision,
                    ordinary_held: Atomic(held).into(),
                    reserved_inputs: Atomic(reserved).into(),
                    available_at_cut: Atomic(
                        held.checked_sub(reserved).ok_or(WalletError::Arithmetic)?,
                    )
                    .into(),
                });
            }
            self.pndr_context(view)?;
            if self.ordinary_balance_capture(view)? != capture {
                return Err(WalletError::JournalRollback);
            }
            let result = OrdinaryBalances {
                restrictions: None,
                wallet_id: capture.wallet,
                cut: capture.cut,
                assets,
                coverage: OrdinaryCoverage {
                    local_enumeration_complete: true,
                    scan_coherent: true,
                    enumerated_notes: count,
                    spent_notes: spent_count,
                    retained_delivered: progress.delivered,
                    retained_reconciled: progress.reconciled,
                    retained_completed: progress.completed,
                    discovery: DiscoveryCoverage::Unknown,
                    restricted_included: false,
                },
            };
            if !result.valid() {
                return Err(WalletError::Artifact);
            }
            Ok(result)
        }
    }
}
