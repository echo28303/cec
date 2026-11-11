//! Master-private Catalog continuity. Encoded authority records remain bounded
//! and are reauthenticated at their use boundary; this record is never a
//! serialized writable capability.
use crate::{Result, WalletError};
use cec_core::Id;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogContinuity {
    pub(crate) version: u16,
    pub(crate) enrollment: Vec<u8>,
    pub(crate) device_secret: Id,
    pub(crate) recovery_secret: Option<Id>,
    pub(crate) selected: Vec<u8>,
    /// Exact dispatch record or its protected-record identity. A pending
    /// operation must be reconciled before admitting another mutation.
    pub(crate) pending: Option<Vec<u8>>,
}

impl Drop for CatalogContinuity {
    fn drop(&mut self) {
        self.device_secret.zeroize();
        if let Some(secret) = &mut self.recovery_secret {
            secret.zeroize();
        }
        if let Some(pending) = &mut self.pending {
            pending.zeroize();
        }
    }
}

impl CatalogContinuity {
    pub(crate) fn validate_bounds(&self) -> Result<()> {
        if self.version != 1
            || self.enrollment.is_empty()
            || self.enrollment.len() > 16_384
            || self.device_secret == [0; 32]
            || self.recovery_secret == Some([0; 32])
            || self.selected.len() > 16_384
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.is_empty() || p.len() > 16_384)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
