//! Fresh offline receive-only initialization. This child module can initialize
//! private metadata, but cannot mint a replay capability or select public roots.
use super::*;

impl WalletStore {
    pub(crate) fn stage_pndr_fresh(
        mut engine: IndexedStore,
        seed: [u8; 32],
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        let ledger = genesis.ledger();
        let context = ledger.context();
        let expected = engine.joint_head()?.expected_context().clone();
        if !ledger.descriptor().is_pndr_public_candidate()
            || ledger.height() != 0
            || ledger.descriptor().recovery_enabled()
            || ledger.descriptor().swaps_enabled()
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
                fee: ledger.descriptor().fee(),
            }),
            recovery_v2: false,
            next_receiver: [0; 11],
            next_change: [0; 11],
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
            resolution_cursor: 0,
            public_scan_count: 0,
            swap_scan_count: 0,
            swap_credit_objects: 0,
            swap_credit_heads: 0,
            swap_count: 0,
            native_control_count: 0,
            native_control_objects: 0,
            native_control_heads: 0,
            native_control_counts: [0; 4],
            active_ordinary: 0,
            active_recovery: 0,
            admission: Admission {
                ordinary_active: 4096,
                recovery_reserve: 1024,
            },
            completion: CompletionBudget::default(),
        };
        metadata.validate()?;
        let mut store = Self {
            engine,
            metadata,
            committed_metadata: None,
            committed_generation: 0,
            #[cfg(test)]
            final_operation_failure: None,
            #[cfg(test)]
            intent_reservation_failure: None,
        };
        store.commit(store.batch())?;
        Ok(store)
    }
}
