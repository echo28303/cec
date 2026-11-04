//! Local-only native CEC wallet. Finality and eligible witnesses originate in
//! the independently verified full checkpoint history, never a server status.
pub mod address;
pub mod bench_events;
pub mod cli;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_genesis;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_i5_journey;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_i5_native;
mod dpos_move;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_owner;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod dpos_owner_tests;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_p6_journey;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod dpos_p7_journey;
mod indexed_store;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod nam_payments_checks;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod nam_payments_native;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_api;
#[cfg(feature = "pndr-send-candidate")]
pub mod fee_estimator;
#[cfg(feature = "pndr-recovery-candidate")]
pub mod pndr_archive_verifier;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_contact_runtime;
#[cfg(feature = "pndr-note-import-candidate")]
mod pndr_envelope;
mod pndr_import_history;
#[cfg(all(test, feature = "pndr-recovery-candidate"))]
mod pndr_key_metrics;
#[cfg(feature = "pndr-send-candidate")]
pub(crate) mod pndr_optional_history;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_owner_backend;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_owner_handoff;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_owner_replacement;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_owner_restore;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_owner_runtime;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_owner_services;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_owner_setup;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_recovery_kit;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_request_mailbox;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_request_runtime;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_request_worker;
#[cfg(feature = "pndr-send-candidate")]
pub(crate) mod pndr_seal;
#[cfg(feature = "pndr-send-candidate")]
pub(crate) mod pndr_send_contact;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_send_protection;
mod private_authority_store;
mod private_network;
mod runtime_actor;
mod runtime_backend;
pub mod runtime_client;
#[cfg(test)]
mod runtime_contract;
pub mod runtime_daemon;
mod runtime_history;
pub mod runtime_ipc;
#[cfg(test)]
mod runtime_privacy_tests;
pub mod swap_actor_client;
mod swap_cli;
pub mod swap_consumer;
mod swap_fault;
pub mod swap_native;
mod timings;
mod wallet_store;
mod wallet_v2;
pub use timings::{CommandStage, CommandTimings, WalletStage, WalletTimings};
mod secret_store;

pub mod current_wallet;
pub mod wallet_setup;
pub use current_wallet::{CurrentWallet, EscrowPreparation, EscrowSubmission};

/// Distinct private signing purposes; neither grants note spending authority.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamAuthorityPurpose {
    Admission,
    Issuer,
}

use cec_core::Id;
pub use cec_core::recovery::OperationStatus;
use orchard::{
    Address,
    keys::{FullViewingKey, SpendingKey},
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

/// Read the current Rayon pool width for setup/runtime resource verification.
/// This returns configured capacity, not utilization or an OS thread ceiling.
pub fn current_proof_pool_threads() -> usize {
    rayon::current_num_threads()
}

#[inline]
fn retained_viewing_key(spending: &SpendingKey) -> FullViewingKey {
    #[cfg(all(test, feature = "pndr-recovery-candidate"))]
    pndr_key_metrics::record(pndr_key_metrics::Event::RetainedFvk);
    FullViewingKey::from(spending)
}

// The sole executor boundary deliberately excludes verifier gates, cache
// single-flight waits, note installation and synchronous encrypted persistence.
fn run_proof_builder<T: Send>(
    pool: Option<&rayon::ThreadPool>,
    build: impl FnOnce() -> T + Send,
) -> T {
    match pool {
        Some(pool) => pool.install(build),
        None => build(),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error("INVALID_CEC_ADDRESS")]
    Address,
    #[error("WRONG_NETWORK_OR_PROFILE")]
    Network,
    #[error("INVALID_WALLET_ARTIFACT")]
    Artifact,
    #[error("WALLET_NOT_SYNCHRONIZED")]
    NotSynchronized,
    #[error("UNVERIFIED_OR_REWOUND_HISTORY")]
    History,
    #[error("INVALID_RECEIPT")]
    Receipt,
    #[error("RECIPIENT_OR_AMOUNT_MISMATCH")]
    Request,
    #[error("NATIVE_CRYPTOGRAPHY_FAILED")]
    Crypto,
    #[error("INVALID_NOTE_COMMITMENT_OR_OWNERSHIP")]
    Note,
    #[error("INSUFFICIENT_SPENDABLE_NOTES")]
    Insufficient,
    #[error("CHECKPOINTED_CONSOLIDATION_REQUIRED")]
    Consolidation,
    #[error("ARITHMETIC_OVERFLOW")]
    Arithmetic,
    #[error("LOCAL_WALLET_RESOURCE_LIMIT")]
    Limit,
    #[error("WALLET_IO_ERROR")]
    Io,
    #[error("PRIVATE_FILE_PERMISSIONS_REQUIRED")]
    Permissions,
    #[error("WALLET_ALREADY_OPEN")]
    Busy,
    #[error("AGE_ENCRYPTION_ERROR")]
    Encryption,
    #[error("MISSING_OR_STALE_OPERATION_JOURNAL")]
    JournalRollback,
    #[error("PERSISTENCE_UNCERTAIN_REOPEN_REQUIRED")]
    PersistenceUncertain,
    #[error("OS_ENTROPY_UNAVAILABLE")]
    Entropy,
    #[error("UNKNOWN_OUTGOING_OPERATION")]
    UnknownOperation,
    #[error("RECOVERY_NOT_AUTHORIZED_OR_GUARDED")]
    RecoveryGuarded,
    #[error("TERMINAL_OR_SUPERSEDED_OPERATION")]
    TerminalOperation,
}
pub type Result<T> = std::result::Result<T, WalletError>;

impl From<cec_swap_core::private_io::Error> for WalletError {
    fn from(error: cec_swap_core::private_io::Error) -> Self {
        use cec_swap_core::private_io::Error;
        match error {
            Error::Io => Self::Io,
            Error::Permissions => Self::Permissions,
            Error::Limit => Self::Limit,
            Error::Encryption => Self::Encryption,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteState {
    FinalNotYetSpendable,
    Spendable,
    Pending,
    GuardedSeedRecovery,
    Spent,
}

/// Private values are exposed only on an explicit wallet call. No Debug/logging.
pub struct Balances {
    pub spendable: u128,
    pub final_not_yet_spendable: u128,
    pub pending: u128,
    pub guarded: u128,
}

/// Exact current monetary intent. Assets and CEC fees have separate units.
/// Construction does not reserve inputs or confer release authority.
#[derive(Clone)]
pub struct NamPaymentLeg {
    pub(crate) asset: Id,
    pub(crate) receiver: cec_nam::note::FieldBytes,
    pub(crate) amount: u64,
}
impl NamPaymentLeg {
    pub fn new(asset: Id, receiver: [u8; 32], amount: &str) -> Result<Self> {
        Ok(Self {
            asset,
            receiver: cec_nam::note::FieldBytes::new(receiver).map_err(|_| WalletError::Request)?,
            amount: cec_nam::amount::Atomic::parse(amount)
                .and_then(|v| v.note())
                .map_err(|_| WalletError::Request)?,
        })
    }
}
#[derive(Clone)]
pub struct NamPaymentRequest {
    pub(crate) network: Id,
    pub(crate) legs: Vec<NamPaymentLeg>,
    pub(crate) fee: u64,
}
impl NamPaymentRequest {
    pub fn new(network: Id, legs: Vec<NamPaymentLeg>, fee: &str) -> Result<Self> {
        if legs.is_empty() || legs.len() > cec_nam::note::OUTPUTS {
            return Err(WalletError::Request);
        }
        Ok(Self {
            network,
            legs,
            fee: cec_nam::amount::Atomic::parse(fee)
                .and_then(|v| v.fee())
                .map_err(|_| WalletError::Request)?,
        })
    }
}

/// Bind the ordered monetary legs into the generic reservation journal.
pub(crate) fn nam_payment_intent_commitment(
    legs: impl IntoIterator<Item = (Id, u64, [u8; 32])>,
    fee: u64,
) -> Id {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"CEC-NAM-owner-ordered-legs-v1\0");
    let mut count = 0u64;
    for (asset, amount, receiver) in legs {
        h.update(asset);
        h.update(amount.to_be_bytes());
        h.update(receiver);
        count += 1;
    }
    h.update(count.to_be_bytes());
    h.update(fee.to_be_bytes());
    h.finalize().into()
}

/// Derive the current spending authority from the retained private seed. Rejection
/// sampling preserves a canonical nonzero Fp without reduction aliases.
pub fn nam_spending_secret(seed: &[u8; 32]) -> Result<cec_nam::note::FieldBytes> {
    use sha2::{Digest, Sha256};
    for counter in 0u32..1024 {
        let mut hash = Sha256::new();
        hash.update(b"CEC-NAM-wallet-spending-secret-v1\0");
        hash.update(seed);
        hash.update(counter.to_le_bytes());
        let bytes: [u8; 32] = hash.finalize().into();
        if let Ok(secret) = cec_nam::note::FieldBytes::new(bytes) {
            if !secret.is_zero() {
                return Ok(secret);
            }
        }
    }
    Err(WalletError::Crypto)
}

pub fn nam_owner_from_seed(seed: &[u8; 32]) -> Result<[u8; 32]> {
    let secret = nam_spending_secret(seed)?;
    cec_nam::note::owner(secret.field())
        .map(|owner| cec_nam::note::FieldBytes::from_field(owner).bytes())
        .map_err(|_| WalletError::Crypto)
}

pub struct PaymentRequest {
    network: Id,
    receiver: Address,
    amount: u64,
}
impl PaymentRequest {
    pub fn from_address(address: &str, network: &Id, amount: u64) -> Result<Self> {
        if amount == 0 {
            return Err(WalletError::Request);
        }
        Ok(Self {
            network: *network,
            receiver: address::decode_address(address, network)?,
            amount,
        })
    }
    pub fn amount(&self) -> u64 {
        self.amount
    }
    pub fn receiver(&self) -> &Address {
        &self.receiver
    }
}

/// Can only be returned after exact bytes and all real input locks are durable.
pub struct Submission {
    tx: Id,
    bytes: Vec<u8>,
}
impl Submission {
    pub fn tx_id(&self) -> &Id {
        &self.tx
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn require_active_profile(profile: &Id) -> Result<()> {
    if *profile != cec_crypto::reference_profile_id() {
        return Err(WalletError::Network);
    }
    Ok(())
}

fn recovery_output_values(total: u128, fee: u64) -> Result<Vec<u64>> {
    let maximum = u128::from(u64::MAX);
    if total > 2 * maximum {
        return Err(WalletError::Arithmetic);
    }
    let remainder = total
        .checked_sub(u128::from(fee))
        .filter(|value| *value > 0)
        .ok_or(WalletError::Insufficient)?;
    let first = u64::try_from(remainder.min(maximum)).map_err(|_| WalletError::Arithmetic)?;
    let mut values = vec![first];
    if remainder > maximum {
        values.push(u64::try_from(remainder - maximum).map_err(|_| WalletError::Arithmetic)?);
    }
    Ok(values)
}

fn random_diversifier() -> Result<[u8; 11]> {
    let mut index = [0; 11];
    OsRng
        .try_fill_bytes(&mut index)
        .map_err(|_| WalletError::Entropy)?;
    Ok(index)
}

fn increment_diversifier(index: &mut [u8; 11]) -> Result<()> {
    let mut native = zip32::DiversifierIndex::from(*index);
    native.increment().map_err(|_| WalletError::Arithmetic)?;
    *index = *native.as_bytes();
    Ok(())
}

#[cfg(test)]
mod proof_pool_tests;
#[cfg(test)]
mod tests;
