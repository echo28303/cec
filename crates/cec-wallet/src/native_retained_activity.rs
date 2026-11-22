//! Scoped historical reads of a stopped protected native owner. The retained
//! head establishes historical evidence without a provider or a wallet actor.
use crate::{
    Id, Result, VerifiableReceiptReason, WalletError,
    asset_activity::{AssetActivityPage, filter_asset_activity},
    assets::{AssetReadSelection, AssetSnapshot},
    native_session::{NativeWallet, Session},
    pndr_api::{
        self, FeeCut, OwnerPaymentObservationContext, PassiveActivityPage,
        PassiveOriginalObservation,
    },
    pndr_contact_runtime::{ContactRuntime, digest_quote},
    pndr_disclosure::{DisclosurePreview, DisclosureSelector},
    pndr_owner_backend::{disclosure_selection, passive_activity_page, passive_original_at_cut},
    wallet_store::NamNoteData,
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis, incremental::VerifiedIncremental, observer::VerifiedReplay,
};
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
    pub(crate) fn selection_hash(&self) -> Id {
        self.view.selection_hash()
    }

    /// The independent full replay verified the successor's signed header
    /// against the independently executed application state at this height.
    /// The stopped wallet must also agree on the exact signed block at H.
    pub(crate) fn independent_asset_cut(
        &mut self,
        genesis: &ApplicationGenesis,
        replay: &VerifiedReplay,
    ) -> Result<(OwnerPaymentObservationContext, FeeCut)> {
        let expected = genesis.ledger();
        let ledger = replay.ledger();
        if ledger.context() != expected.context()
            || ledger.genesis_hash() != expected.genesis_hash()
            || ledger.descriptor().bytes() != expected.descriptor().bytes()
            || replay.genesis_state_hash() != expected.state_hash()
            || replay.engine_genesis_sha256() != genesis.engine_sha256()
        {
            return Err(WalletError::Network);
        }

        let height = self.view.height();
        if ledger.height() <= height {
            return Err(WalletError::History);
        }
        let blocks = replay.blocks();
        let index = usize::try_from(height).map_err(|_| WalletError::History)?;
        if blocks
            .get(index)
            .is_none_or(|block| block.height != height + 1)
        {
            return Err(WalletError::History);
        }
        let cut = crate::pndr_fee_projection::fee_cut(&mut self.view, height)?;
        let (state, block) = match index.checked_sub(1) {
            Some(index) => {
                let block = blocks
                    .get(index)
                    .filter(|block| block.height == height)
                    .ok_or(WalletError::History)?;
                (block.state_hash, Some(hex::encode(block.block_hash)))
            }
            None => (replay.genesis_state_hash(), None),
        };
        if self.view.state_hash() != state
            || cut.state_hash_hex != hex::encode(state)
            || cut.block_hash_hex != block
        {
            return Err(WalletError::History);
        }
        let nam = self.view.network_descriptor().nam_context();
        let context = OwnerPaymentObservationContext {
            wallet_id: self
                .wallet
                .store
                .joint_head()?
                .wallet_identity()
                .map_err(|_| WalletError::History)?,
            selection: cec_abci::joint_head::Context {
                network: self.context.network,
                config: self.context.config,
                profile: self.context.profile,
                genesis: self.context.genesis,
            },
            nam_context_hex: hex::encode(nam.identity()),
            proof_hex: hex::encode(nam.proof),
            policy_hex: hex::encode(nam.policy),
        };
        Ok((context, cut))
    }

    pub(crate) fn assets(
        &mut self,
        genesis: &ApplicationGenesis,
        selection: &AssetReadSelection,
    ) -> Result<AssetSnapshot> {
        self.wallet
            .assets(&mut self.view, Some(genesis.ledger()), selection)
    }

    pub(crate) fn asset_activity(
        &mut self,
        asset: Id,
        after: Option<String>,
        limit: u16,
    ) -> Result<AssetActivityPage> {
        use pndr_api::{ActivityCursor, Command, Response};

        let cursor = after.as_deref().and_then(pndr_api::activity_cursor);
        let command = Command::Activity { after, limit };
        if !command.valid() {
            return Err(WalletError::Request);
        }
        self.wallet.pndr_context(&mut self.view)?;
        let mut items = Vec::with_capacity(usize::from(limit));
        let incoming_after = match cursor {
            Some(ActivityCursor::Incoming(nullifier)) => Some(nullifier),
            after => {
                let after = match after {
                    Some(ActivityCursor::Outgoing(command)) => Some(command),
                    _ => None,
                };
                let (operations, more) = self
                    .wallet
                    .store
                    .pndr_workflow_operation_page(after, limit)?;
                for operation in operations {
                    items.push(self.asset_outgoing(&operation)?);
                }
                if more || items.len() == usize::from(limit) {
                    let next_after = Some(
                        items
                            .last()
                            .ok_or(WalletError::Artifact)?
                            .activity_id
                            .clone(),
                    );
                    return filter_asset_activity(
                        asset,
                        &command,
                        Response::Activity { items, next_after },
                    )
                    .map_err(|_| WalletError::Artifact);
                }
                None
            }
        };
        let remaining = limit - u16::try_from(items.len()).map_err(|_| WalletError::Limit)?;
        let (associations, more) = self
            .wallet
            .store
            .pndr_imported_associations(incoming_after, remaining)?;
        let next_after = if more {
            let last = associations.last().ok_or(WalletError::Artifact)?;
            Some(format!("incoming:{}", hex::encode(last.nullifier)))
        } else {
            None
        };
        let mut genesis_validation = None;
        for association in associations {
            let note = self
                .wallet
                .store
                .nam_note(&association.nullifier)?
                .ok_or(WalletError::Note)?;
            if association.accepted_height == 0 {
                // Genesis allocations belong to the ordinary balance index.
                // Authenticate them before omitting them from payment history.
                if note.internal || association.request.is_some() {
                    return Err(WalletError::Note);
                }
                if genesis_validation.is_none() {
                    genesis_validation =
                        Some(self.wallet.pndr_ordinary_validation(&mut self.view)?);
                }
                let checked = genesis_validation.as_mut().ok_or(WalletError::Artifact)?;
                self.wallet.pndr_eligible_note_at_cut(
                    &mut self.view,
                    &note,
                    &association,
                    checked,
                )?;
            } else if !note.internal {
                items.push(self.asset_incoming(&note)?);
            }
        }
        filter_asset_activity(asset, &command, Response::Activity { items, next_after })
            .map_err(|_| WalletError::Artifact)
    }

    fn asset_outgoing(
        &mut self,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    ) -> Result<pndr_api::ActivityItem> {
        // The owning workflow page and anchored wallet context already bind
        // the exact network/configuration/profile/genesis of this operation.
        let quote = operation.delivery();
        if digest_quote(quote)? != quote.quote_id {
            return Err(WalletError::Artifact);
        }
        let native = operation.native_command;
        let outbox = self.wallet.store.pndr_outbox(&native)?;
        let retired = self.wallet.store.conditional_retirement(native)?.is_some();
        let included = match &outbox {
            Some(row) => self
                .wallet
                .pndr_retained_inclusion_height(&mut self.view, row)?
                .is_some(),
            None => false,
        };
        if included && retired {
            return Err(WalletError::History);
        }
        ContactRuntime::retained_activity_at_cut(
            &mut self.wallet,
            self.view.height(),
            operation,
            outbox.map(|row| row.tx),
            retired,
            included,
        )
    }

    fn asset_incoming(&mut self, note: &NamNoteData) -> Result<pndr_api::ActivityItem> {
        use pndr_api::{
            ActivityDirection, DeliveryState, FinancialState, Freshness, InitialProtection,
            ProtectionState, SenderIdentity,
        };

        let nullifier = note.nullifier;
        if self
            .wallet
            .store
            .pndr_imported_nullifier_at_position(note.position)?
            != Some(nullifier)
        {
            return Err(WalletError::Note);
        }
        let facts = self
            .wallet
            .pndr_incoming_activity(&mut self.view, note.origin, None)?;
        let output = facts
            .outputs
            .iter()
            .find(|output| output.output_index == note.output_index)
            .ok_or(WalletError::Note)?;
        let financial = if self
            .view
            .spend(&nullifier)
            .map_err(|_| WalletError::History)?
            .is_some()
        {
            FinancialState::ReceivedSpent
        } else if self.wallet.store.lock_data(&nullifier)?.is_some() {
            FinancialState::OwnedReserved
        } else {
            FinancialState::OwnedAwaitingEligibility
        };
        let initial = InitialProtection::NotEstablished;
        Ok(pndr_api::ActivityItem {
            original_request_sha256_hex: None,
            activity_id: format!("incoming:{}", hex::encode(nullifier)),
            direction: ActivityDirection::Incoming,
            command_id: None,
            sender_identity: SenderIdentity::Unverified,
            transaction_id_hex: Some(facts.transaction_id_hex),
            legs: vec![pndr_api::PaymentLeg {
                root_hex: hex::encode(self.own_root),
                asset_hex: hex::encode(output.asset),
                amount: u64::try_from(output.amount.atomic().0)
                    .map_err(|_| WalletError::Arithmetic)?,
            }],
            supply: None,
            contribution: None,
            reserve_only: false,
            fee: None,
            request_id: None,
            financial,
            delivery: DeliveryState::Retrieved,
            protection: ProtectionState::NotEstablished,
            initial_protection: initial,
            display: pndr_api::project_display(financial, initial),
            freshness: Freshness::Cached,
            verified_height: self.view.height(),
        })
    }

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
