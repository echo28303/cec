//! Process-local financial admission from the ordinary live native owners.

use crate::anchor_sync::control::Reply;
use cec_abci::client_trust::{ClientClock, SystemClock};
use cec_ledger::Ledger;
use cec_store::{B06FinancialAuthority, CommittedHead, StoreError};
use std::{sync::Mutex, time::Instant};

#[derive(Clone, Copy)]
struct NativeCut {
    at: Instant,
    wall: cec_core::block_context::ConsensusTime,
    height: u64,
    state_hash: cec_core::Id,
    block_hash: cec_core::Id,
}

#[derive(Default)]
struct CurrentCut {
    cut: Option<NativeCut>,
    wall_floor: Option<cec_core::block_context::ConsensusTime>,
}

/// Only the runtime that owns the initialized Guard control session installs
/// this object. Its private cut comes from that session after the engine,
/// ABCI and durable writer have agreed on the same synchronized head.
#[derive(Default)]
pub(crate) struct FinancialAuthority {
    current: Mutex<CurrentCut>,
}

impl FinancialAuthority {
    pub(crate) fn observe(&self, synchronized: Option<(&CommittedHead, &Reply)>) -> bool {
        let Ok(mut current) = self.current.lock() else {
            return false;
        };
        let next = synchronized.and_then(|(head, guard)| {
            if head.height == 0
                || guard.usable_height() != Some(head.height)
                || guard.app_hash != hex::encode(head.state_hash)
                || guard.private_signing_height.is_none()
                || guard.signer_usable != Some(true)
                || guard.signer_reason.as_deref() != Some("USABLE")
            {
                return None;
            }
            let wall = SystemClock.now().ok()?;
            if current.wall_floor.is_some_and(|prior| wall < prior) {
                return None;
            }
            Some(NativeCut {
                at: Instant::now(),
                wall,
                height: head.height,
                state_hash: head.state_hash,
                block_hash: cec_api::id(&guard.block_id_hash).ok()?,
            })
        });
        current.cut = next;
        if let Some(cut) = next {
            current.wall_floor = Some(cut.wall);
        }
        next.is_some()
    }
}

impl B06FinancialAuthority for FinancialAuthority {
    fn check(&self, ledger: &Ledger) -> Result<(), StoreError> {
        let descriptor = ledger.descriptor();
        if !descriptor.dpos_b10_a7_live_local() {
            return Err(StoreError::FastPathDisabled);
        }
        let cut = self
            .current
            .lock()
            .map_err(|_| StoreError::FastPathDisabled)?
            .cut
            .ok_or(StoreError::FastPathDisabled)?;
        let block = ledger.block_context();
        let wall = SystemClock
            .now()
            .map_err(|_| StoreError::FastPathDisabled)?;
        let time = block.time.ok_or(StoreError::FastPathDisabled)?;
        let maximum_block_age =
            3 * cec_core::pndr_dpos_b10_a7_binding::BLOCK_INTERVAL_MS as i64 / 1000;
        if cut.at.elapsed() > crate::service::FRESH_FOR
            || wall < cut.wall
            || wall < time
            || wall.seconds.saturating_sub(time.seconds) > maximum_block_age
            || ledger.height() != cut.height
            || block.height != cut.height
            || ledger.state_hash() != cut.state_hash
            || block.engine_hash != Some(cut.block_hash)
        {
            return Err(StoreError::FastPathDisabled);
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn a7_financial_cut_requires_an_exact_healthy_guard_observation() {
    let head = CommittedHead {
        height: 8,
        state_hash: [0x12; 32],
        root: [0x34; 32],
        tree_size: 2,
        history: [0x56; 32],
    };
    let mut guard = Reply {
        schema: String::new(),
        run_id: String::new(),
        cec_config_hash: String::new(),
        genesis_sha256: String::new(),
        node_id: String::new(),
        request_id: String::new(),
        session_nonce: String::new(),
        control_epoch: "1".into(),
        outcome: crate::anchor_sync::control::Outcome::Status,
        code: "OK".into(),
        native_height: "8".into(),
        private_signing_height: Some("8".into()),
        signer_usable: Some(true),
        signer_reason: Some("USABLE".into()),
        block_id_hash: "78".repeat(32),
        app_hash: hex::encode(head.state_hash),
        block_sync: false,
        transition_pending: false,
    };
    let authority = FinancialAuthority::default();
    assert!(authority.observe(Some((&head, &guard))));
    guard.signer_usable = None;
    assert!(!authority.observe(Some((&head, &guard))));
    assert!(authority.current.lock().unwrap().cut.is_none());
    guard.signer_usable = Some(true);
    guard.app_hash = "ff".repeat(32);
    assert!(!authority.observe(Some((&head, &guard))));
    guard.app_hash = hex::encode(head.state_hash);
    guard.native_height = "7".into();
    assert!(!authority.observe(Some((&head, &guard))));
    guard.native_height = "8".into();
    assert!(authority.observe(Some((&head, &guard))));
    assert!(!authority.observe(None));
}
