//! Fresh offline receive-only initialization. This child module can initialize
//! private metadata, but cannot mint a replay capability or select public roots.
use super::*;

impl WalletStore {
    pub(crate) fn stage_fresh(
        mut engine: IndexedStore,
        seed: [u8; 32],
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        let ledger = genesis.ledger();
        let context = ledger.context();
        let expected = engine.joint_head()?.expected_context().clone();
        if ledger.height() != 0
            || !engine.coherent_update_pending()
            || !engine.metadata()?.is_empty()
            || expected.network != context.network
            || expected.profile != context.profile
            || expected.config != context.config
            || expected.genesis != ledger.genesis_hash()
        {
            return Err(WalletError::Network);
        }
        let metadata = Metadata {
            schema: DOMAIN.into(),
            seed,
            network: context.network,
            profile: context.profile,
            binding: Some(BindingData {
                config: context.config,
                genesis: ledger.genesis_hash(),
            }),
            // This factory accepts exclusively new local directories. It is
            // not a seed-restore or an incomplete-history recovery route.
            seed_only_guard: false,
            contradiction_guard: false,
            contradiction: None,
            observed_floor: None,
            private_floor: None,
            operation_count: 0,
            receipt_count: 0,
            event_count: 0,
            intent_count: 0,
            public_scan_count: 0,
            active_ordinary: 0,
            admission: Admission {
                ordinary_active: 4096,
            },
            completion: CompletionBudget::default(),
        };
        metadata.validate()?;
        let mut store = Self {
            engine,
            metadata,
            committed_metadata: None,
            #[cfg(feature = "pndr-send-candidate")]
            dpos_owner_checked_generation: None,
            committed_generation: 0,
            #[cfg(test)]
            final_operation_failure: None,
            #[cfg(test)]
            intent_reservation_failure: None,
        };
        store.commit(store.batch())?;
        #[cfg(feature = "pndr-send-candidate")]
        store.initialize_dpos_owner_frontier(genesis)?;
        Ok(store)
    }
}
