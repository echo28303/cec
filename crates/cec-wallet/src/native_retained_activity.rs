//! Scoped Activity reads of a stopped protected native owner. The retained
//! head establishes historical evidence without a provider or a wallet actor.
use crate::{
    Result, WalletError,
    native_session::{NativeWallet, Session},
    pndr_api::{self, PassiveActivityPage, PassiveOriginalObservation},
    pndr_contact_runtime::ContactRuntime,
    pndr_owner_backend::{passive_activity_page, passive_original_at_cut},
    wallet_v2::WalletV2,
};
use cec_abci::{genesis::ApplicationGenesis, incremental::VerifiedIncremental};
use cec_crypto::pndr_contacts::RequestContext;
use std::time::{SystemTime, UNIX_EPOCH};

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

    pub(crate) fn with_read<T>(
        &self,
        read: impl FnOnce(&mut NativeRetainedActivityRead) -> Result<T>,
    ) -> Result<T> {
        self.check_scope(self.wallet, self.session)?;
        let selected = self.wallet.selected(self.session)?;
        let setup_lease = selected.setup_lease()?;
        let store = selected.open_guarded_financial_store()?;
        let view = VerifiedIncremental::restore(
            self.genesis,
            store.joint_head()?,
            &selected.directory().join("public-pages"),
        )
        .map_err(|_| WalletError::History)?;
        let context = view.context();
        let mut source = NativeRetainedActivityRead {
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
}
