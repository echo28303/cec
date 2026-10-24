//! STAGED only. Exact v1 evidence is DATA until the genuine native observer
//! bootstrap reaches its preserved floor. No replay/spendability token is made.
use crate::{Result, WalletDisk, WalletError, secret_store::EncryptedStore, validate_disk};
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::Zeroizing;
type Id = [u8; 32];

/// No Debug/Clone/Serde. The legacy sole writer lease stays owned until release.
pub(crate) struct LockedLegacySource {
    owner: EncryptedStore,
    wallet_identity: Option<Id>,
    disk: WalletDisk,
    plaintext: Zeroizing<Vec<u8>>,
    anchor: Vec<u8>,
    ciphertext: Zeroizing<Vec<u8>>,
}
/// Exact old bytes after intentionally releasing the old handle. Root must
/// immediately acquire the same writer.lock through OpenedJointHead and compare
/// expected_anchor_sha before staging anything; a race is a refusal, not repair.
pub(crate) struct LegacySource {
    wallet_identity: Id,
    disk: WalletDisk,
    plaintext: Zeroizing<Vec<u8>>,
    anchor: Vec<u8>,
    ciphertext: Zeroizing<Vec<u8>>,
}
impl LockedLegacySource {
    pub(crate) fn open_for_context(
        wallet: &Path,
        keyring: &Path,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        let source = Self::open(wallet, keyring)?;
        source.check_context(genesis)?;
        Ok(source)
    }
    pub(crate) fn open(wallet: &Path, keyring: &Path) -> Result<Self> {
        let (owner, plaintext) = EncryptedStore::open(wallet, keyring)?;
        let disk: WalletDisk =
            serde_json::from_slice(&plaintext).map_err(|_| WalletError::Artifact)?;
        validate_disk(&disk)?;
        // Rooted migration verifies frozen native locks against protected roots
        // and reconstructs each private owned input before importing permanent
        // reservations, exact outboxes and self-preparation records.
        let (anchor, ciphertext) = owner.migration_snapshot()?;
        Ok(Self {
            owner,
            wallet_identity: None,
            disk,
            plaintext,
            anchor,
            ciphertext,
        })
    }
    /// Wallet-format migration keeps the original monetary context. Check the
    /// decrypted retained state under its writer lease before creating an
    /// identity, staging objects or requesting history. This is no admission
    /// token: migration still independently verifies the original history.
    fn check_context(&self, genesis: &cec_abci::genesis::ApplicationGenesis) -> Result<()> {
        self.owner.check_current()?;
        let ledger = genesis.ledger();
        if ledger.descriptor().is_pndr_public_candidate()
            || self.disk.network != ledger.context().network
            || self.disk.profile != ledger.context().profile
            || self.disk.binding.as_ref().is_some_and(|old| {
                old.config != ledger.context().config
                    || old.genesis != ledger.genesis_hash()
                    || old.fee != ledger.descriptor().fee()
                    || self.disk.recovery_v2 != ledger.descriptor().recovery_v2_enabled()
            })
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    pub(crate) fn prepare_wallet_identity(&mut self) -> Result<Id> {
        let identity = self.owner.migration_wallet_identity()?;
        self.wallet_identity = Some(identity);
        Ok(identity)
    }
    pub(crate) fn release(self) -> Result<LegacySource> {
        let identity = self.wallet_identity.ok_or(WalletError::Artifact)?;
        let Self {
            owner,
            wallet_identity: _,
            disk,
            plaintext,
            anchor,
            ciphertext,
        } = self;
        drop(owner);
        Ok(LegacySource {
            wallet_identity: identity,
            disk,
            plaintext,
            anchor,
            ciphertext,
        })
    }
}
impl LegacySource {
    pub(crate) fn wallet_identity(&self) -> Id {
        self.wallet_identity
    }
    pub(crate) fn expected_anchor_sha(&self) -> Id {
        Sha256::digest(&self.anchor).into()
    }
    pub(crate) fn original_anchor(&self) -> &[u8] {
        &self.anchor
    }
    pub(crate) fn original_ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
    pub(crate) fn original_cipher_sha(&self) -> Id {
        Sha256::digest(&self.ciphertext).into()
    }
    pub(crate) fn original_plaintext(&self) -> &[u8] {
        &self.plaintext
    }
    pub(crate) fn disk_data(&self) -> &WalletDisk {
        &self.disk
    }
}
