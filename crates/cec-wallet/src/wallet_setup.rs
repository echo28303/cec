//! Fresh pre-genesis key preparation. This purpose-tagged seed container has no
//! operation journal, note locks, history, or transaction submission interface.
use crate::{Result, WalletError, address, secret_store};
use cec_core::Id;
use cec_crypto::{FullViewingKey, Scope, SpendingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetupData {
    schema: String,
    pub(crate) seed: [u8; 32],
    pub(crate) network: Id,
    pub(crate) profile: Id,
    pub(crate) next_receiver: [u8; 11],
    receiver_count: u16,
}
impl Drop for SetupData {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// One genesis allocation receiver, durably consumed before it is returned.
/// Opening this record never opens, resets, or converts a financial wallet.
pub struct WalletSetup {
    data: SetupData,
}
impl WalletSetup {
    pub fn create(wallet: &Path, keyring: &Path, network: Id, profile: Id) -> Result<Self> {
        Self::create_with_receivers(wallet, keyring, network, profile, 1)
    }
    pub fn create_with_receivers(
        wallet: &Path,
        keyring: &Path,
        network: Id,
        profile: Id,
        receiver_count: u16,
    ) -> Result<Self> {
        let supported = profile == cec_crypto::reference_profile_id();
        #[cfg(feature = "pndr-note-import-candidate")]
        let supported = supported || profile == cec_crypto::pndr_public::descriptor_id();
        if !supported {
            return Err(WalletError::Network);
        }
        if receiver_count == 0 || receiver_count > 4096 {
            return Err(WalletError::Limit);
        }
        for path in [wallet, keyring] {
            match fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err(WalletError::Artifact),
            }
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::SeedAttempt);
        OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|_| WalletError::Entropy)?;
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        crate::pndr_key_metrics::record(crate::pndr_key_metrics::Event::SeedSuccess);
        let mut next_receiver = [0u8; 11];
        for _ in 0..receiver_count {
            crate::increment_diversifier(&mut next_receiver)?;
        }
        let data = SetupData {
            schema: "cec-current-wallet-setup-v1".into(),
            seed: *seed,
            network,
            profile,
            next_receiver,
            receiver_count,
        };
        let raw = Zeroizing::new(serde_json::to_vec(&data).map_err(|_| WalletError::Artifact)?);
        secret_store::prepare_initial(wallet, keyring, &raw)?;
        Ok(Self { data })
    }
    pub fn open(wallet: &Path, keyring: &Path) -> Result<Self> {
        Ok(Self {
            data: Self::read_data(wallet, keyring)?,
        })
    }
    pub(crate) fn read_data(wallet: &Path, keyring: &Path) -> Result<SetupData> {
        let raw = secret_store::initial_plaintext(wallet, keyring)?;
        let data: SetupData = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        let supported = data.profile == cec_crypto::reference_profile_id();
        #[cfg(feature = "pndr-note-import-candidate")]
        let supported = supported || data.profile == cec_crypto::pndr_public::descriptor_id();
        if !supported {
            return Err(WalletError::Network);
        }
        let mut expected = [0u8; 11];
        if data.receiver_count == 0 || data.receiver_count > 4096 {
            return Err(WalletError::Artifact);
        }
        for _ in 0..data.receiver_count {
            crate::increment_diversifier(&mut expected)?;
        }
        if data.schema != "cec-current-wallet-setup-v1" || data.next_receiver != expected {
            return Err(WalletError::Artifact);
        }
        Ok(data)
    }
    /// Stable setup receiver; repeated display does not allocate another address.
    pub fn receiver(&self) -> Result<String> {
        self.receiver_at(0)
    }
    pub fn receiver_at(&self, index: u16) -> Result<String> {
        if index >= self.data.receiver_count {
            return Err(WalletError::Limit);
        }
        let spending = SpendingKey::from_zip32_seed(&self.data.seed, 1, zip32::AccountId::ZERO)
            .map_err(|_| WalletError::Crypto)?;
        address::encode_address(
            &self.data.network,
            &FullViewingKey::from(&spending).address_at(
                zip32::DiversifierIndex::from(u32::from(index)),
                Scope::External,
            ),
        )
    }
}
