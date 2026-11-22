//! Scoped Activity reads of a stopped protected native owner. The retained
//! head establishes historical evidence without a provider or a wallet actor.
use crate::{
    Id, Result, VerifiableReceiptReason, WalletError,
    native_session::{NativeWallet, Session},
    pndr_api::{self, FeeCut, PassiveActivityPage, PassiveOriginalObservation},
    pndr_contact_runtime::ContactRuntime,
    pndr_disclosure::{DisclosurePreview, DisclosureSelector},
    pndr_owner_backend::{disclosure_selection, passive_activity_page, passive_original_at_cut},
    wallet_v2::WalletV2,
};
use cec_abci::{genesis::ApplicationGenesis, incremental::VerifiedIncremental};
use cec_crypto::pndr_contacts::RequestContext;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Opaque selection of a stopped owner's retained Activity source. No opened
/// financial store, permission to sign, or provider state is retained here.
pub struct NativeRetainedActivityOwner<'a> {
    wallet: &'a NativeWallet,
    session: &'a Session,
    genesis: &'a ApplicationGenesis,
}

pub(crate) struct NativeRetainedActivityRead {
    wallet: WalletV2,
    view: VerifiedIncremental,
    context: RequestContext,
    own_root: Id,
}

impl NativeWallet {
    /// Select an ordinary protected wallet for service-free historical reads.
    /// The caller must supply this owner's authenticated application genesis.
    pub fn open_retained_activity_owner<'a>(
        &'a self,
        session: &'a Session,
        genesis: &'a ApplicationGenesis,
    ) -> Result<NativeRetainedActivityOwner<'a>> {
        let owner = NativeRetainedActivityOwner {
            wallet: self,
            session,
            genesis,
        };
        owner.check_scope(self, session)?;
        Ok(owner)
    }
}

impl NativeRetainedActivityOwner<'_> {
    pub(crate) fn genesis(&self) -> &ApplicationGenesis {
        self.genesis
    }

    pub(crate) fn check_scope(&self, wallet: &NativeWallet, session: &Session) -> Result<()> {
        if !std::ptr::eq(self.wallet, wallet) || !wallet.runtime_is_finished() {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.check_account_capability_scope()?;
        wallet.selected(self.session)?;
        let (_, _, selected) = wallet.ordinary_balance_source(session)?;
        let genesis = self.genesis.ledger();
        let context = genesis.context();
        if selected.network != context.network
            || selected.configuration != context.config
            || selected.profile != context.profile
            || selected.genesis != genesis.genesis_hash()
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }

    fn restore(
        &self,
        store: &crate::wallet_store::WalletStore,
        directory: &std::path::Path,
    ) -> Result<VerifiedIncremental> {
        VerifiedIncremental::restore(
            self.genesis,
            store.joint_head()?,
            &directory.join("public-pages"),
        )
        .map_err(|_| WalletError::History)
    }

    /// Keep the exact stopped head lease through native display publication.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn with_staking_read<T>(
        &self,
        chain: &crate::native_chain_trust::NativeChainTrust,
        publish: impl FnOnce(crate::native_staking::AccountRead) -> Result<T>,
    ) -> Result<T> {
        use crate::native_staking::{AccountRead, StakingGap};
        self.check_scope(self.wallet, self.session)?;
        let genesis = self.genesis.ledger();
        if !genesis.descriptor().dpos_s01_candidate() {
            return publish(AccountRead::Gap(StakingGap::UnsupportedInventory));
        }
        let selected = self.wallet.selected(self.session)?;
        let _setup = selected.setup_lease()?;
        let mut store = match selected.open_local_staking_read_store(self.genesis) {
            Ok(store) => store,
            Err(WalletError::Busy | WalletError::PersistenceUncertain) => {
                return publish(AccountRead::Gap(StakingGap::OwnerUnavailable));
            }
            Err(error) => return Err(error),
        };
        let selection = store
            .joint_head()?
            .stopped_staking_selection()
            .map_err(crate::indexed_store::joint_error)?;
        let inventory = chain
            .read_stopped_staking(&selection, |view| {
                crate::wallet_store::pndr_recovery::collect_staking_inventory(
                    &mut store, view, genesis,
                )
            })
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let read = match inventory.transpose()? {
            Some(Some(inventory)) => AccountRead::Inventory(inventory),
            Some(None) => AccountRead::Gap(StakingGap::UnsupportedInventory),
            None => AccountRead::Gap(StakingGap::OwnerCutMismatch),
        };
        store.check_joint_selection(selection.selection_hash())?;
        self.check_scope(self.wallet, self.session)?;
        publish(read)
    }

    pub(crate) fn with_read<T>(
        &self,
        read: impl FnOnce(&mut NativeRetainedActivityRead) -> Result<T>,
    ) -> Result<T> {
        self.check_scope(self.wallet, self.session)?;
        let selected = self.wallet.selected(self.session)?;
        let setup_lease = selected.setup_lease()?;
        let store = selected.open_guarded_financial_store()?;
        let view = self.restore(&store, selected.directory())?;
        let context = view.context();
        let mut source = NativeRetainedActivityRead {
            // The existing disclosure consent digest uses the protected
            // receiving root, which is distinct from the NAM financial owner.
            own_root: selected.secrets()[128..160]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
            context: RequestContext {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: view.genesis_hash(),
            },
            wallet: WalletV2::from_store(store),
            view,
        };
        let selection = source.view.selection_hash();
        let result = read(&mut source);
        source.wallet.store.check_joint_selection(selection)?;
        drop(source);
        drop(setup_lease);
        self.check_scope(self.wallet, self.session)?;
        result
    }
}

impl NativeRetainedActivityRead {
    pub(crate) fn repeat_recipient(
        &mut self,
        leg: &pndr_api::PaymentLeg,
    ) -> Result<pndr_api::RepeatRecipient> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| WalletError::History)?
            .as_secs();
        self.wallet
            .pndr_repeat_recipient(&mut self.view, self.own_root, leg, now)
    }

    pub(crate) fn activity_page(
        &mut self,
        after: Option<&str>,
        limit: u16,
    ) -> Result<PassiveActivityPage> {
        passive_activity_page(&mut self.wallet, &mut self.view, after, limit)
    }

    pub(crate) fn observe_original(
        &mut self,
        command_id: &str,
        request_hash_hex: &str,
    ) -> Result<Option<PassiveOriginalObservation>> {
        if !pndr_api::hex_id(request_hash_hex, 64) {
            return Err(WalletError::Request);
        }
        let operation = match ContactRuntime::retained_original_at_context(
            &mut self.wallet,
            &self.view,
            &self.context,
            command_id,
        ) {
            Ok(operation) => operation,
            Err(WalletError::UnknownOperation) => return Ok(None),
            Err(error) => return Err(error),
        };
        if operation.fee_original_hash()? != request_hash_hex {
            return Err(WalletError::RecoveryGuarded);
        }
        let observed_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| WalletError::History)?
            .as_secs();
        passive_original_at_cut(&mut self.wallet, &mut self.view, &operation, observed_at).map(Some)
    }

    pub(crate) fn check_receipt_observation(&self, observed: &FeeCut) -> Result<()> {
        let block_hash =
            observed
                .block_hash_hex
                .as_ref()
                .ok_or(WalletError::VerifiableReceiptUnavailable(
                    VerifiableReceiptReason::IndependentHistoryRequired,
                ))?;
        let (height, native_hash) = self
            .view
            .selected_native_anchor()
            .map_err(|_| WalletError::History)?;
        if observed.height != height
            || observed.state_hash_hex != hex::encode(self.view.state_hash())
            || *block_hash != hex::encode(native_hash)
        {
            return Err(WalletError::History);
        }
        Ok(())
    }

    pub(crate) fn selected_receipt_opening(
        &mut self,
        selector: &DisclosureSelector,
    ) -> Result<(DisclosurePreview, Zeroizing<Vec<u8>>)> {
        if selector.include_change() || !selector.valid() {
            return Err(WalletError::VerifiableReceiptUnavailable(
                VerifiableReceiptReason::UnsupportedOriginOrProfile,
            ));
        }
        // For outgoing Transfer, the same guarded outbox reader used by
        // `select` checks that role=recipient and leg=i are bound to actual
        // canonical output i and to quote leg i. Reuse that join.
        let (preview, record) =
            disclosure_selection::select(&mut self.wallet, &mut self.view, selector, self.own_root)
                .map_err(|error| match error {
                    WalletError::Request
                    | WalletError::UnknownOperation
                    | WalletError::NotSynchronized => WalletError::VerifiableReceiptUnavailable(
                        VerifiableReceiptReason::SelectedOutputUnavailable,
                    ),
                    error => error,
                })?;
        if preview.origin != cec_disclosure::ReceiptOrigin::Transfer {
            let profile = self.view.network_descriptor();
            if !profile.swaps_freshness_component() && !profile.swaps_s18_local() {
                return Err(WalletError::VerifiableReceiptUnavailable(
                    VerifiableReceiptReason::UnsupportedOriginOrProfile,
                ));
            }
        }
        Ok((preview, record))
    }
}
