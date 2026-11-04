//! Current DPoS owner facade over the same NAM wallet and authenticated history.
use crate::{Id, Result, WalletError, cli::Config, wallet_v2::WalletV2};
use cec_abci::{genesis::ApplicationGenesis, incremental::VerifiedIncremental};
use cec_crypto::NativeCrypto;
use cec_ledger::Ledger;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
pub struct CurrentWallet {
    pub(crate) wallet: WalletV2,
    pub(crate) view: VerifiedIncremental,
    pub(crate) config: Config,
    pub(crate) genesis: Arc<ApplicationGenesis>,
}
impl CurrentWallet {
    pub(crate) fn pages(&self) -> PathBuf {
        self.config
            .public_pages_v2
            .clone()
            .unwrap_or_else(|| self.config.wallet_dir.join("public-pages-v2"))
    }
    pub fn check_network(&mut self, ledger: &Ledger) -> Result<()> {
        let metadata = self.wallet.store.metadata()?;
        let binding = metadata
            .binding
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        if metadata.network != ledger.context().network
            || metadata.profile != ledger.context().profile
            || binding.config != ledger.context().config
            || binding.genesis != ledger.genesis_hash()
        {
            return Err(WalletError::Network);
        }
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())
    }

    pub(crate) fn advance_to_until(
        &mut self,
        crypto: &NativeCrypto,
        target: u64,
        expected: Option<Id>,
        deadline: std::time::Instant,
    ) -> Result<()> {
        self.advance_checked(crypto, target, expected, None, None, deadline)
    }
    fn advance_checked(
        &mut self,
        _crypto: &NativeCrypto,
        target: u64,
        expected: Option<Id>,
        expected_native: Option<Id>,
        source_cache: Option<&Path>,
        deadline: std::time::Instant,
    ) -> Result<()> {
        if target < self.view.height() {
            return Err(WalletError::History);
        }
        let pages = self.pages();
        while self.view.height() < target {
            let end = target.min(
                self.view
                    .height()
                    .saturating_add(crate::runtime_history::MAX_TURN),
            );
            let mut completed = cec_abci::incremental::begin_suffix(
                &self.genesis,
                self.wallet.store.joint_head()?,
                &pages,
            )
            .map_err(|_| WalletError::History)?
            .replay_with_cancel(
                &self.genesis,
                &pages,
                &self.config.native_observer,
                &self.config.engine_genesis_file,
                source_cache.unwrap_or(&self.config.history_cache),
                end,
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                deadline,
            )
            .map_err(|_| WalletError::History)?;
            if end == target && expected.is_some_and(|hash| hash != completed.app_hash()) {
                return Err(WalletError::History);
            }
            if end == target
                && expected_native.is_some_and(|expected| {
                    completed
                        .authenticated_native_cursor()
                        .map(|cursor| cursor.0 != expected)
                        .unwrap_or(true)
                })
            {
                return Err(WalletError::History);
            }
            if !self
                .genesis
                .ledger()
                .descriptor()
                .network_admission_allowed()
                || completed.network_descriptor().bytes()
                    != self.genesis.ledger().descriptor().bytes()
            {
                return Err(WalletError::Network);
            }
            self.view = crate::pndr_import_history::advance_completed(
                &mut self.wallet,
                &self.genesis,
                completed,
                &pages,
            )?;
        }
        if expected.is_some_and(|hash| hash != self.view.state_hash()) {
            return Err(WalletError::History);
        }
        Ok(())
    }
}
