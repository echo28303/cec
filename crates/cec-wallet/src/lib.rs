//! Local-only native CEC wallet. Finality and eligible witnesses originate in
//! the independently verified full checkpoint history, never a server status.
pub mod address;
pub mod bench_events;
pub mod cli;
mod indexed_store;
mod migration_v2;
/// Explicit wallet-private assertions for the bounded native note-shape example.
/// This is not a node API, transaction constructor, or alternate verifier.
pub mod note_shapes;
#[cfg(feature = "pndr-send-candidate")]
pub mod pndr_api;
#[cfg(feature = "pndr-recovery-candidate")]
pub mod pndr_archive_verifier;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_contact_runtime;
#[cfg(feature = "pndr-note-import-candidate")]
mod pndr_envelope;
#[cfg(all(test, feature = "pndr-recovery-candidate"))]
mod pndr_fixture;
#[cfg(feature = "pndr-note-import-candidate")]
mod pndr_import_history;
#[cfg(all(test, feature = "pndr-recovery-candidate"))]
mod pndr_integration;
#[cfg(all(test, feature = "pndr-recovery-candidate"))]
mod pndr_key_metrics;
#[cfg(feature = "pndr-send-candidate")]
pub(crate) mod pndr_optional_history;
#[cfg(feature = "pndr-send-candidate")]
mod pndr_owner_backend;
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
#[cfg(all(test, feature = "pndr-recovery-candidate"))]
mod pndr_s13_integration;
#[cfg(all(test, feature = "pndr-note-import-candidate"))]
mod pndr_s16_fixture;
#[cfg(all(test, feature = "pndr-note-import-candidate"))]
mod pndr_s16_kill_tests;
#[cfg(all(test, feature = "pndr-send-candidate"))]
mod pndr_s17_fixture;
#[cfg(all(test, feature = "pndr-send-candidate"))]
mod pndr_s17_kill_tests;
#[cfg(all(test, feature = "pndr-send-candidate"))]
mod pndr_s17_observed_actor;
#[cfg(all(test, feature = "pndr-send-candidate"))]
mod pndr_s17_sender_controls;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod pndr_s18_capacity;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod pndr_s18_local_network;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod pndr_s19_recovery;
#[cfg(all(test, feature = "pndr-send-candidate"))]
mod pndr_s20_lifecycle;
#[cfg(all(test, feature = "pndr-send-candidate"))]
mod pndr_s21_lifecycle;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod pndr_s23_transport;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod pndr_s25_integration;
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod pndr_s26_integration;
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
#[cfg(test)]
mod runtime_child_offline_tests;
#[cfg(test)]
mod runtime_child_persistence_tests;
pub mod runtime_client;
#[cfg(test)]
mod runtime_competing_tip_tests;
#[cfg(test)]
mod runtime_contract;
pub mod runtime_daemon;
mod runtime_history;
#[cfg(test)]
mod runtime_integration_tests;
pub mod runtime_ipc;
#[cfg(test)]
mod runtime_privacy_tests;
pub mod swap;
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

use cec_abci::observer::VerifiedReplay;
pub use cec_core::recovery::OperationStatus;
use cec_core::{Id, certificate::Receipt};
use cec_crypto::{
    HEADER_BYTES, NativeCrypto, PAYMENT_BYTES, PaymentKind, PaymentOutput, ReceivedNote,
    SpendInput, VerifiedPayment,
};
use cec_ledger::{Ledger, Mode};
use orchard::{
    Address, Note,
    keys::{FullViewingKey, Scope, SpendingKey},
    note::ExtractedNoteCommitment,
};
use rand_core::{OsRng, RngCore};
use secret_store::EncryptedStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

const MAX_OPERATIONS: usize = 2048;
const VERSION: &str = "cec-private-wallet-v1";
const MAX_CONTRADICTION_BYTES: usize = secret_store::MAX_SECRET_BYTES / 4 - 128;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum OperationState {
    Pending,
    Final,
    Checkpointed,
    Conflicted,
    Recovered,
    Guarded,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    tx: Id,
    bytes: Vec<u8>,
    inputs: Vec<Id>,
    state: OperationState,
    /// Local-only association; never part of transmitted transaction bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_of: Option<Id>,
    /// Authenticated committed whole-candidate invalidation; never a timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invalidated: Option<Invalidation>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invalidation {
    nullifier: Id,
    spending_tx: Id,
    height: u64,
    state_hash: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedReceipt {
    tx: Id,
    bytes: Vec<u8>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    config: Id,
    genesis: Id,
    fee: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observed {
    height: u64,
    state_hash: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletDisk {
    version: String,
    #[serde(default, skip_serializing_if = "is_false")]
    recovery_v2: bool,
    seed: [u8; 32],
    network: Id,
    profile: Id,
    binding: Option<Binding>,
    next_receiver: [u8; 11],
    next_change: [u8; 11],
    seed_only_guard: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    contradiction_guard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    contradiction_evidence: Option<CachedReceipt>,
    #[serde(default, skip_serializing_if = "is_zero")]
    resolution_cursor: usize,
    observed: Option<Observed>,
    operations: Vec<Operation>,
    receipts: Vec<CachedReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    escrows: Vec<swap::EscrowOutbox>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    escrow_preparations: Vec<swap::SelfPreparationOutbox>,
    #[serde(default, skip_serializing_if = "is_false")]
    swap_restore_uncertain: bool,
}
impl Drop for WalletDisk {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedBackup {
    version: String,
    #[serde(default, skip_serializing_if = "is_false")]
    recovery_v2: bool,
    seed: [u8; 32],
    network: Id,
    profile: Id,
    binding: Option<Binding>,
}
impl Drop for SeedBackup {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

struct OwnedNote {
    origin: Id,
    action: usize,
    commitment: Id,
    nullifier: Id,
    note: Note,
    position: Option<u64>,
    state: NoteState,
}

/// Wallet-private state and native notes deliberately have no Debug or Serde.
pub struct Wallet {
    store: EncryptedStore,
    disk: WalletDisk,
    ledger: Option<Ledger>,
    notes: BTreeMap<Id, OwnedNote>,
    /// Public candidate scopes from genuine verification, rebuilt on reopen.
    operation_nullifiers: BTreeMap<Id, [Id; 2]>,
    uncertain: bool,
    replay_tip: Option<cec_abci::observer::BlockEvidence>,
    replay_parent_hash: Option<Id>,
}

impl Wallet {
    /// Creates fresh keys before genesis allocation, on a known CEC network.
    /// Both directories must be new, distinct CEC-owned paths; parents exist.
    pub fn create(wallet_dir: &Path, keyring_dir: &Path, network: Id, profile: Id) -> Result<Self> {
        require_active_profile(&profile)?;
        let mut seed = Zeroizing::new([0; 32]);
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        pndr_key_metrics::record(pndr_key_metrics::Event::SeedAttempt);
        OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|_| WalletError::Entropy)?;
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        pndr_key_metrics::record(pndr_key_metrics::Event::SeedSuccess);
        let disk = WalletDisk {
            version: VERSION.into(),
            recovery_v2: false,
            seed: *seed,
            network,
            profile,
            binding: None,
            next_receiver: [0; 11],
            next_change: [0; 11],
            seed_only_guard: false,
            contradiction_guard: false,
            contradiction_evidence: None,
            resolution_cursor: 0,
            observed: None,
            operations: Vec::new(),
            receipts: Vec::new(),
            escrows: Vec::new(),
            escrow_preparations: Vec::new(),
            swap_restore_uncertain: false,
        };
        let raw = encode(&disk)?;
        let store = EncryptedStore::create(wallet_dir, keyring_dir, &raw)?;
        Ok(Self {
            store,
            disk,
            ledger: None,
            notes: BTreeMap::new(),
            operation_nullifiers: BTreeMap::new(),
            uncertain: false,
            replay_tip: None,
            replay_parent_hash: None,
        })
    }

    pub fn open(wallet_dir: &Path, keyring_dir: &Path) -> Result<Self> {
        let started = bench_events::start("wallet_unlock_open");
        let (store, raw) = EncryptedStore::open(wallet_dir, keyring_dir)?;
        let wallet = Self::from_store(store, &raw)?;
        bench_events::end("wallet_unlock_open", started);
        Ok(wallet)
    }

    pub fn restore_journal(wallet_dir: &Path, keyring_dir: &Path, archive: &Path) -> Result<Self> {
        let (store, disk) =
            EncryptedStore::restore_journal(wallet_dir, keyring_dir, archive, decode_disk)?;
        Ok(Self::from_validated_disk(store, disk))
    }

    pub fn restore_seed(
        wallet_dir: &Path,
        new_keyring_dir: &Path,
        source_keyring_dir: &Path,
        archive: &Path,
    ) -> Result<Self> {
        let raw = EncryptedStore::read_seed_archive(source_keyring_dir, archive)?;
        let backup: SeedBackup = serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
        if backup.version != "cec-seed-backup-v1" {
            return Err(WalletError::Artifact);
        }
        require_active_profile(&backup.profile)?;
        let disk = WalletDisk {
            version: VERSION.into(),
            recovery_v2: backup.recovery_v2,
            seed: backup.seed,
            network: backup.network,
            profile: backup.profile,
            binding: backup.binding.clone(),
            next_receiver: random_diversifier()?,
            next_change: random_diversifier()?,
            seed_only_guard: true,
            contradiction_guard: false,
            contradiction_evidence: None,
            resolution_cursor: 0,
            observed: None,
            operations: Vec::new(),
            receipts: Vec::new(),
            escrows: Vec::new(),
            escrow_preparations: Vec::new(),
            swap_restore_uncertain: false,
        };
        let store = EncryptedStore::create(wallet_dir, new_keyring_dir, &encode(&disk)?)?;
        Ok(Self {
            store,
            disk,
            ledger: None,
            notes: BTreeMap::new(),
            operation_nullifiers: BTreeMap::new(),
            uncertain: false,
            replay_tip: None,
            replay_parent_hash: None,
        })
    }

    fn from_store(store: EncryptedStore, raw: &[u8]) -> Result<Self> {
        Ok(Self::from_validated_disk(store, decode_disk(raw)?))
    }

    fn from_validated_disk(store: EncryptedStore, disk: WalletDisk) -> Self {
        Self {
            store,
            disk,
            ledger: None,
            notes: BTreeMap::new(),
            operation_nullifiers: BTreeMap::new(),
            uncertain: false,
            replay_tip: None,
            replay_parent_hash: None,
        }
    }

    pub fn export_journal(&self, path: &Path) -> Result<()> {
        self.persistence_known()?;
        self.store.export_journal(path)
    }
    pub fn export_seed(&self, path: &Path) -> Result<()> {
        self.persistence_known()?;
        let backup = SeedBackup {
            version: "cec-seed-backup-v1".into(),
            recovery_v2: self.disk.recovery_v2,
            seed: self.disk.seed,
            network: self.disk.network,
            profile: self.disk.profile,
            binding: self.disk.binding.clone(),
        };
        let raw = Zeroizing::new(serde_json::to_vec(&backup).map_err(|_| WalletError::Artifact)?);
        self.store.export_secret(path, &raw)
    }

    pub fn receiver(&mut self) -> Result<String> {
        self.healthy()?;
        let fvk = self.viewing_key()?;
        let receiver = fvk.address_at(
            zip32::DiversifierIndex::from(self.disk.next_receiver),
            Scope::External,
        );
        let encoded = address::encode_address(&self.disk.network, &receiver)?;
        let mut next = self.disk.clone();
        increment_diversifier(&mut next.next_receiver)?;
        self.persist(next)?;
        Ok(encoded)
    }

    /// Explicitly trusted genesis is the only non-engine path to eligibility.
    /// A caller cannot pass a later, merely prepared Ledger checkpoint here.
    pub fn initialize_genesis(
        &mut self,
        crypto: &NativeCrypto,
        ledger: &Ledger,
        trusted_genesis: Id,
    ) -> Result<()> {
        if ledger.height() != 0 || ledger.genesis_hash() != trusted_genesis {
            return Err(WalletError::History);
        }
        self.scan_verified(crypto, ledger)
    }

    /// Only the native signed-block observer can construct this history token.
    pub fn scan(&mut self, crypto: &NativeCrypto, history: &VerifiedReplay) -> Result<()> {
        self.check_replay_prefix(history)?;
        self.scan_verified(crypto, history.ledger())?;
        self.replay_tip = history.blocks().last().cloned();
        self.replay_parent_hash = history
            .blocks()
            .iter()
            .rev()
            .nth(1)
            .map(|b| b.block_hash)
            .or_else(|| (history.ledger().height() == 1).then_some([0; 32]));
        Ok(())
    }

    fn scan_verified(&mut self, crypto: &NativeCrypto, ledger: &Ledger) -> Result<()> {
        // S16 owns private package import. Even an empty candidate history must
        // not activate the legacy ciphertext scanner or bind a wallet to it.
        if ledger.descriptor().is_pndr_public_candidate() {
            return Err(WalletError::Artifact);
        }
        let scan_started = bench_events::start("wallet_scan");
        self.check_history(ledger)?;
        self.healthy()?;
        let mut next = self.disk.clone();
        if next.binding.is_none() {
            next.recovery_v2 = ledger.descriptor().recovery_v2_enabled();
            next.binding = Some(Binding {
                config: ledger.context().config,
                genesis: ledger.genesis_hash(),
                fee: ledger.payment_context().fee,
            });
        }
        let fvk = self.viewing_key()?;
        let mut notes = BTreeMap::new();
        let mut operation_nullifiers = BTreeMap::new();
        let external_ivk = fvk.to_ivk(Scope::External);
        let internal_ivk = fvk.to_ivk(Scope::Internal);
        for (i, g) in ledger.genesis_entries().iter().enumerate() {
            let external = observed_decrypt(
                &notes,
                &fvk,
                |i| g.trial_decrypt_action(i, &external_ivk),
                || g.trial_decrypt(&external_ivk),
            );
            collect_notes(
                &mut notes,
                &fvk,
                *g.entry_id(),
                g.commitments(),
                external,
                Some((i as u64) * 2),
            )?;
            let internal = observed_decrypt(
                &notes,
                &fvk,
                |i| g.trial_decrypt_action(i, &internal_ivk),
                || g.trial_decrypt(&internal_ivk),
            );
            collect_notes(
                &mut notes,
                &fvk,
                *g.entry_id(),
                g.commitments(),
                internal,
                Some((i as u64) * 2),
            )?;
        }
        for committed in ledger.committed_payments() {
            let p = committed.payment();
            collect_payment(
                &mut notes,
                &fvk,
                p.legacy().ok_or(WalletError::Artifact)?,
                Some(committed.first_position()),
            )?;
        }
        for released in ledger.committed_swap_releases() {
            let lock = crypto
                .verify_swap_lock(
                    &released.lock,
                    &ledger.payment_context(),
                    &ledger.genesis_hash(),
                    ledger.accepted_roots(),
                )
                .map_err(|_| WalletError::Crypto)?;
            if *lock.lock_id() != released.lock_id || *lock.nullifiers() != released.scope {
                return Err(WalletError::History);
            }
            let branch = if released.status == cec_ledger::SwapStatus::Claimed {
                cec_crypto::swap::SwapBranch::Claim
            } else {
                cec_crypto::swap::SwapBranch::Refund
            };
            let commitments = lock.commitments(branch);
            let position = released.first_position.ok_or(WalletError::History)?;
            collect_notes(
                &mut notes,
                &fvk,
                released.lock_id,
                &commitments,
                lock.trial_decrypt(branch, &external_ivk),
                Some(position),
            )?;
            collect_notes(
                &mut notes,
                &fvk,
                released.lock_id,
                &commitments,
                lock.trial_decrypt(branch, &internal_ivk),
                Some(position),
            )?;
        }
        for cached in &next.receipts {
            let p = verify_receipt_native(crypto, ledger, &cached.bytes)?;
            if *p.tx_id() != cached.tx {
                return Err(WalletError::Artifact);
            }
            if receipt_conflicts(&p, ledger) {
                if !recovery_supported(ledger) {
                    return Err(WalletError::Receipt);
                }
                // Retain the genuine contradictory receipt and this complete
                // authenticated prefix before refusing all further spending.
                next.contradiction_guard = true;
                if next.contradiction_evidence.is_none() {
                    next.contradiction_evidence = Some(cached.clone());
                }
                next.observed = Some(Observed {
                    height: ledger.height(),
                    state_hash: ledger.state_hash(),
                });
                self.persist(next)?;
                return Err(WalletError::RecoveryGuarded);
            }
            // Full history already assigned positions for checkpointed outputs.
            if !ledger.applied().contains_key(p.tx_id()) {
                collect_payment(&mut notes, &fvk, &p, None)?;
            }
        }
        for operation in &mut next.operations {
            let p = crypto
                .verify_payment(
                    &operation.bytes,
                    &ledger.payment_context(),
                    ledger.accepted_roots(),
                )
                .map_err(|_| WalletError::Artifact)?;
            operation_nullifiers.insert(operation.tx, *p.nullifiers());
            if *p.tx_id() != operation.tx
                || (p.kind() == PaymentKind::Recovery) != operation.recovery_of.is_some()
                || (p.kind() == PaymentKind::Recovery && !recovery_supported(ledger))
                || operation
                    .inputs
                    .iter()
                    .any(|nf| !p.nullifiers().contains(nf))
            {
                return Err(WalletError::Artifact);
            }
            if next.recovery_v2
                && (operation.inputs.iter().any(|nf| !notes.contains_key(nf))
                    || p.nullifiers().iter().any(|nf| {
                        notes
                            .get(nf)
                            .is_some_and(|note| note.note.value().inner() > 0)
                            && !operation.inputs.contains(nf)
                    }))
            {
                return Err(WalletError::Note);
            }
            if let Some(invalidated) = &operation.invalidated {
                if !next.recovery_v2
                    || operation.recovery_of.is_none()
                    || !p.nullifiers().contains(&invalidated.nullifier)
                    || ledger.spends().get(&invalidated.nullifier) != Some(&invalidated.spending_tx)
                    || invalidated.spending_tx == operation.tx
                    || invalidated.height > ledger.height()
                {
                    return Err(WalletError::History);
                }
            }
            if ledger.applied().contains_key(&operation.tx) {
                operation.state = OperationState::Checkpointed;
            } else if p.nullifiers().iter().any(|nf| {
                ledger
                    .spends()
                    .get(nf)
                    .is_some_and(|tx| *tx != operation.tx)
            }) {
                operation.state = OperationState::Conflicted;
                if next.recovery_v2
                    && operation.recovery_of.is_some()
                    && operation.invalidated.is_none()
                {
                    let nullifier = *p
                        .nullifiers()
                        .iter()
                        .find(|nf| {
                            ledger
                                .spends()
                                .get(*nf)
                                .is_some_and(|owner| *owner != operation.tx)
                        })
                        .ok_or(WalletError::History)?;
                    operation.invalidated = Some(Invalidation {
                        nullifier,
                        spending_tx: *ledger
                            .spends()
                            .get(&nullifier)
                            .ok_or(WalletError::History)?,
                        height: ledger.height(),
                        state_hash: ledger.state_hash(),
                    });
                }
            } else if next.receipts.iter().any(|r| r.tx == operation.tx) {
                operation.state = OperationState::Final;
            } else {
                operation.state = OperationState::Pending;
            }
        }
        let recovered: BTreeSet<_> = next
            .operations
            .iter()
            .filter(|op| op.state == OperationState::Checkpointed)
            .filter_map(|op| op.recovery_of)
            .collect();
        for operation in &mut next.operations {
            if recovered.contains(&operation.tx) {
                if operation.state == OperationState::Checkpointed {
                    return Err(WalletError::Receipt);
                }
                // Inclusion of a linked subset is insufficient if any original
                // real input remains unspent. Independently enforce coverage
                // before dropping the root lock, including malformed journals.
                if operation
                    .inputs
                    .iter()
                    .any(|nf| !ledger.spends().contains_key(nf))
                {
                    operation.state = if next.recovery_v2 {
                        OperationState::Conflicted
                    } else {
                        OperationState::Guarded
                    };
                } else {
                    operation.state = OperationState::Recovered;
                }
            }
        }
        // Validate linked real-input overlap only after independently verifying
        // every operation. Locks are derived from authenticated terminal state.
        next.observed = Some(Observed {
            height: ledger.height(),
            state_hash: ledger.state_hash(),
        });
        validate_disk(&next)?;
        let mut locks = BTreeSet::new();
        for operation in &next.operations {
            if operation_locks_inputs(operation.state, ledger.descriptor().recovery_enabled()) {
                locks.extend(operation.inputs.iter().copied());
            }
        }
        for escrow in &next.escrows {
            let verified = crypto
                .verify_swap_lock(
                    &escrow.bytes,
                    &ledger.payment_context(),
                    &ledger.genesis_hash(),
                    ledger.accepted_roots(),
                )
                .map_err(|_| WalletError::Artifact)?;
            if *verified.lock_id() != escrow.lock_id
                || escrow
                    .inputs
                    .iter()
                    .any(|nf| !verified.nullifiers().contains(nf))
            {
                return Err(WalletError::Artifact);
            }
            locks.extend(escrow.inputs);
        }
        let witness_started = bench_events::start("wallet_scan_witness_reconstruction");
        for note in notes.values_mut() {
            note.state = if ledger.spends().contains_key(&note.nullifier) {
                NoteState::Spent
            } else if note.position.is_none() {
                NoteState::FinalNotYetSpendable
            } else if locks.contains(&note.nullifier)
                || (next.recovery_v2 && ledger.is_sealed(&note.nullifier))
            {
                NoteState::Pending
            } else if next.seed_only_guard {
                NoteState::GuardedSeedRecovery
            } else {
                NoteState::Spendable
            };
            if let Some(position) = note.position {
                if ledger.commitments().get(position as usize) != Some(&note.commitment) {
                    return Err(WalletError::Note);
                }
                let path = ledger
                    .tree()
                    .witness(position)
                    .map_err(|_| WalletError::Note)?;
                if path
                    .root(ExtractedNoteCommitment::from(note.note.commitment()))
                    .to_bytes()
                    != ledger.root()
                {
                    return Err(WalletError::Note);
                }
            }
        }
        bench_events::end("wallet_scan_witness_reconstruction", witness_started);
        next.observed = Some(Observed {
            height: ledger.height(),
            state_hash: ledger.state_hash(),
        });
        let persist_started = bench_events::start("wallet_scan_persistence");
        self.persist_with_headroom(next, contradiction_headroom(ledger)?)?;
        bench_events::end("wallet_scan_persistence", persist_started);
        self.notes = notes;
        self.operation_nullifiers = operation_nullifiers;
        self.ledger = Some(ledger.clone());
        bench_events::end("wallet_scan", scan_started);
        Ok(())
    }

    pub fn receive_final(
        &mut self,
        crypto: &NativeCrypto,
        raw: &[u8],
        request: Option<&PaymentRequest>,
    ) -> Result<Id> {
        self.healthy()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        let receipt_started = bench_events::start("receipt_decode_verify");
        let payment = verify_receipt_native(crypto, ledger, raw)?;
        bench_events::end("receipt_decode_verify", receipt_started);
        if receipt_conflicts(&payment, ledger) {
            if !recovery_supported(ledger) {
                return Err(WalletError::Receipt);
            }
            let mut next = self.disk.clone();
            if next.contradiction_evidence.is_none() {
                next.contradiction_evidence = Some(CachedReceipt {
                    tx: *payment.tx_id(),
                    bytes: raw.to_vec(),
                });
            }
            next.contradiction_guard = true;
            next.observed = Some(Observed {
                height: ledger.height(),
                state_hash: ledger.state_hash(),
            });
            self.persist(next)?;
            return Err(WalletError::RecoveryGuarded);
        }
        let fvk = self.viewing_key()?;
        let mut received = BTreeMap::new();
        collect_payment(&mut received, &fvk, &payment, None)?;
        if let Some(request) = request {
            if request.network != self.disk.network
                || fvk.scope_for_address(&request.receiver).is_none()
            {
                return Err(WalletError::Request);
            }
            let paid = received
                .values()
                .filter(|n| n.note.recipient() == request.receiver)
                .try_fold(0u128, |sum, n| {
                    sum.checked_add(u128::from(n.note.value().inner()))
                        .ok_or(WalletError::Arithmetic)
                })?;
            if paid != u128::from(request.amount) {
                return Err(WalletError::Request);
            }
        }
        for (nf, note) in &received {
            if self.notes.get(nf).is_some_and(|old| {
                old.commitment != note.commitment
                    || old.origin != note.origin
                    || old.action != note.action
            }) {
                return Err(WalletError::Note);
            }
        }
        let mut next = self.disk.clone();
        if !next.receipts.iter().any(|r| r.tx == *payment.tx_id()) {
            if next.receipts.len() >= MAX_OPERATIONS {
                return Err(WalletError::Limit);
            }
            next.receipts.push(CachedReceipt {
                tx: *payment.tx_id(),
                bytes: raw.to_vec(),
            });
        }
        for operation in &mut next.operations {
            if operation.tx == *payment.tx_id() && operation.state == OperationState::Pending {
                operation.state = OperationState::Final;
            }
        }
        self.persist(next)?;
        for (nf, note) in received {
            self.notes.entry(nf).or_insert(note);
        }
        Ok(*payment.tx_id())
    }

    /// For the BFT control mode, verified checkpoint inclusion supplies finality.
    /// The current ledger was accepted through trusted genesis or VerifiedReplay;
    /// a server status or a caller-supplied root cannot satisfy this method.
    pub fn receive_checkpointed(&self, tx: &Id, request: &PaymentRequest) -> Result<()> {
        self.healthy()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if !ledger.applied().contains_key(tx) {
            return Err(WalletError::Receipt);
        }
        let fvk = self.viewing_key()?;
        if request.network != self.disk.network
            || fvk.scope_for_address(&request.receiver).is_none()
        {
            return Err(WalletError::Request);
        }
        let paid = self
            .notes
            .values()
            .filter(|note| note.origin == *tx && note.note.recipient() == request.receiver)
            .try_fold(0u128, |sum, note| {
                sum.checked_add(u128::from(note.note.value().inner()))
                    .ok_or(WalletError::Arithmetic)
            })?;
        if paid != u128::from(request.amount) {
            return Err(WalletError::Request);
        }
        Ok(())
    }

    /// Read-only eligibility of the exact received outputs, after this wallet's
    /// independently verified scan. Aggregate balance or API status is insufficient.
    pub fn received_spendability(&self, tx: &Id, request: &PaymentRequest) -> Result<bool> {
        self.healthy()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if !ledger.applied().contains_key(tx) {
            return Ok(false);
        }
        self.receive_checkpointed(tx, request)?;
        let fvk = self.viewing_key()?;
        let root = ledger.tree().root();
        for note in self
            .notes
            .values()
            .filter(|note| note.origin == *tx && note.note.recipient() == request.receiver)
        {
            if note.state != NoteState::Spendable || ledger.spends().contains_key(&note.nullifier) {
                return Ok(false);
            }
            let Some(position) = note.position else {
                return Ok(false);
            };
            let index = usize::try_from(position).map_err(|_| WalletError::Note)?;
            let commitment = ExtractedNoteCommitment::from(note.note.commitment());
            if commitment.to_bytes() != note.commitment
                || note.note.nullifier(&fvk).to_bytes() != note.nullifier
                || ledger.commitments().get(index) != Some(&note.commitment)
            {
                return Err(WalletError::Note);
            }
            let witness = ledger
                .tree()
                .witness(position)
                .map_err(|_| WalletError::Note)?;
            if witness.root(commitment) != root {
                return Err(WalletError::Note);
            }
        }
        Ok(true)
    }

    /// Correlate an exact received output with this wallet's durable outgoing
    /// real-input journal. True proves prepared consumption, not outgoing finality.
    /// Private nullifiers, notes and witnesses never leave this read-only method.
    pub fn received_spent_by(
        &self,
        crypto: &NativeCrypto,
        received_tx: &Id,
        request: &PaymentRequest,
        outgoing_tx: &Id,
    ) -> Result<bool> {
        self.healthy()?;
        self.store.check_current()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if !ledger.applied().contains_key(received_tx) {
            return Ok(false);
        }
        self.receive_checkpointed(received_tx, request)?;
        let Some(operation) = self.disk.operations.iter().find(|p| &p.tx == outgoing_tx) else {
            return Ok(false);
        };
        let payment = crypto
            .verify_payment(
                &operation.bytes,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            )
            .map_err(|_| WalletError::Artifact)?;
        if payment.tx_id() != outgoing_tx
            || operation.inputs.is_empty()
            || operation.inputs.iter().collect::<BTreeSet<_>>().len() != operation.inputs.len()
            || operation
                .inputs
                .iter()
                .any(|nf| !payment.nullifiers().contains(nf))
        {
            return Err(WalletError::Artifact);
        }
        let fvk = self.viewing_key()?;
        let root = ledger.tree().root();
        let mut linked = false;
        for note in self
            .notes
            .values()
            .filter(|note| note.origin == *received_tx && note.note.recipient() == request.receiver)
        {
            let position = note.position.ok_or(WalletError::Note)?;
            let index = usize::try_from(position).map_err(|_| WalletError::Note)?;
            let commitment = ExtractedNoteCommitment::from(note.note.commitment());
            let nullifier = note.note.nullifier(&fvk).to_bytes();
            if commitment.to_bytes() != note.commitment
                || nullifier != note.nullifier
                || ledger.commitments().get(index) != Some(&note.commitment)
                || ledger
                    .tree()
                    .witness(position)
                    .map_err(|_| WalletError::Note)?
                    .root(commitment)
                    != root
            {
                return Err(WalletError::Note);
            }
            linked |= note.note.value().inner() > 0 && operation.inputs.contains(&nullifier);
        }
        Ok(linked)
    }

    pub fn prepare_payment(
        &mut self,
        crypto: &NativeCrypto,
        request: &PaymentRequest,
    ) -> Result<Submission> {
        self.prepare_payment_inner(crypto, request, None, None, None)
    }

    /// The same durable production operation with optional public stage clocks.
    /// Failed attempts retain partial observations; tracing never unlocks inputs.
    pub fn prepare_payment_with_timings(
        &mut self,
        crypto: &NativeCrypto,
        request: &PaymentRequest,
        timings: &mut WalletTimings,
    ) -> Result<Submission> {
        self.prepare_payment_inner(crypto, request, Some(timings), None, None)
    }

    /// The same durable preparation with only native proof construction in a
    /// caller-owned Rayon pool. Verification waits and wallet persistence stay
    /// on the calling thread; the caller owns the pool's finite thread budget.
    pub fn prepare_payment_with_timings_in_proof_pool(
        &mut self,
        crypto: &NativeCrypto,
        request: &PaymentRequest,
        timings: &mut WalletTimings,
        proof_pool: &rayon::ThreadPool,
    ) -> Result<Submission> {
        self.prepare_payment_inner(crypto, request, Some(timings), Some(proof_pool), None)
    }

    fn prepare_payment_inner(
        &mut self,
        crypto: &NativeCrypto,
        request: &PaymentRequest,
        mut timings: Option<&mut WalletTimings>,
        proof_pool: Option<&rayon::ThreadPool>,
        escrow_preparation: Option<(Id, Id)>,
    ) -> Result<Submission> {
        if let Some(timings) = timings.as_deref_mut() {
            timings.begin();
        }
        let selection_started = bench_events::start("sender_selection_witnesses");
        self.healthy()?;
        if request.network != self.disk.network {
            return Err(WalletError::Network);
        }
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        let required = u128::from(request.amount)
            .checked_add(u128::from(ledger.payment_context().fee))
            .ok_or(WalletError::Arithmetic)?;
        let available: Vec<_> = self
            .notes
            .values()
            .filter(|n| n.state == NoteState::Spendable && n.note.value().inner() > 0)
            .collect();
        let chosen = choose_inputs(&available, required)?;
        let sk = self.spending_key()?;
        let fvk = retained_viewing_key(&sk);
        let mut inputs = Vec::new();
        let mut input_nullifiers = Vec::new();
        let mut sum = 0u128;
        for i in chosen {
            let note = available[i];
            sum = sum
                .checked_add(u128::from(note.note.value().inner()))
                .ok_or(WalletError::Arithmetic)?;
            let path = ledger
                .tree()
                .witness(note.position.ok_or(WalletError::Note)?)
                .map_err(|_| WalletError::Note)?;
            inputs.push(SpendInput {
                spending_key: sk.clone(),
                note: note.note,
                path,
            });
            input_nullifiers.push(note.nullifier);
        }
        let change = u64::try_from(sum.checked_sub(required).ok_or(WalletError::Arithmetic)?)
            .map_err(|_| WalletError::Arithmetic)?;
        let mut outputs = vec![PaymentOutput::new(request.receiver, request.amount)];
        let mut next = self.disk.clone();
        if change > 0 {
            outputs.push(PaymentOutput::new(
                fvk.address_at(
                    zip32::DiversifierIndex::from(next.next_change),
                    Scope::Internal,
                ),
                change,
            ));
            increment_diversifier(&mut next.next_change)?;
        }
        if next.operations.len() >= MAX_OPERATIONS {
            return Err(WalletError::Limit);
        }
        bench_events::end("sender_selection_witnesses", selection_started);
        timings::wallet_mark(&mut timings, WalletStage::InputsAndWitnessesReady);
        let context = ledger.payment_context();
        let anchor = ledger.tree().root();
        let bytes = run_proof_builder(proof_pool, || {
            if let Some(timings) = timings.as_deref_mut() {
                crypto.build_payment_with_timings(
                    &context,
                    &inputs,
                    &outputs,
                    anchor,
                    &mut timings.native,
                )
            } else {
                crypto.build_payment(&context, &inputs, &outputs, anchor)
            }
        })
        .map_err(|_| WalletError::Crypto)?;
        timings::wallet_mark(&mut timings, WalletStage::NativeBuildReturned);
        timings::wallet_mark(&mut timings, WalletStage::LocalVerificationStarted);
        let payment = crypto
            .verify_payment(&bytes, &ledger.payment_context(), ledger.accepted_roots())
            .map_err(|_| WalletError::Crypto)?;
        timings::wallet_mark(&mut timings, WalletStage::LocalVerificationComplete);
        let tx = *payment.tx_id();
        if let Some(timings) = timings.as_deref_mut() {
            timings.set_tx(tx);
        }
        if input_nullifiers
            .iter()
            .any(|nf| !payment.nullifiers().contains(nf))
        {
            return Err(WalletError::Note);
        }
        next.operations.push(Operation {
            tx,
            bytes: bytes.clone(),
            inputs: input_nullifiers.clone(),
            state: OperationState::Pending,
            recovery_of: None,
            invalidated: None,
        });
        if let Some((intent, request_digest)) = escrow_preparation {
            next.escrow_preparations.push(swap::SelfPreparationOutbox {
                intent,
                request_digest,
                transaction: tx,
            });
        }
        timings::wallet_mark(&mut timings, WalletStage::JournalSyncStarted);
        self.persist(next)?;
        timings::wallet_mark(&mut timings, WalletStage::JournalSyncComplete);
        self.operation_nullifiers.insert(tx, *payment.nullifiers());
        let input_count = input_nullifiers.len();
        for nf in input_nullifiers {
            self.notes.get_mut(&nf).ok_or(WalletError::Note)?.state = NoteState::Pending;
        }
        timings::wallet_mark(&mut timings, WalletStage::PendingInputsInstalled);
        timings::wallet_mark(&mut timings, WalletStage::PrepareComplete);
        bench_events::prepared(&tx, bytes.len(), input_count, outputs.len(), change > 0);
        // Flush correlation only after genuine local verification and durable locks.
        bench_events::flush().map_err(|_| WalletError::Io)?;
        Ok(Submission { tx, bytes })
    }

    /// Prepare one genuine self-transfer of the original operation's locked
    /// notes. This supplies no release authority until authenticated inclusion.
    /// Subsequent calls preserve the exact existing recovery payment identity.
    pub fn prepare_recovery(&mut self, crypto: &NativeCrypto, tx: &Id) -> Result<Submission> {
        self.healthy()?;
        self.store.check_current()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if !recovery_supported(ledger) || self.disk.seed_only_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        let operation = self
            .disk
            .operations
            .iter()
            .find(|op| op.tx == *tx)
            .ok_or(WalletError::UnknownOperation)?;
        if operation.recovery_of.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        if !matches!(
            operation.state,
            OperationState::Pending | OperationState::Conflicted
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        let original = crypto
            .verify_payment(
                &operation.bytes,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            )
            .map_err(|_| WalletError::Artifact)?;
        if original.kind() != PaymentKind::Ordinary
            || *original.tx_id() != *tx
            || ledger.applied().contains_key(tx)
            || operation
                .inputs
                .iter()
                .any(|nf| !original.nullifiers().contains(nf))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Re-derive eligibility from current committed effects, never from the
        // cached operation state alone. Every survivor stays locked until the
        // recovery payment itself checkpoints; conflict is not availability.
        let conflicted = original
            .nullifiers()
            .iter()
            .any(|nf| ledger.spends().get(nf).is_some_and(|owner| *owner != *tx));
        if (operation.state == OperationState::Conflicted) != conflicted {
            return Err(WalletError::RecoveryGuarded);
        }
        let survivor_inputs = operation
            .inputs
            .iter()
            .filter(|nf| !ledger.spends().contains_key(*nf))
            .copied()
            .collect::<Vec<_>>();
        if survivor_inputs.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        // A cached authentic final receipt blocks recovery even when it names
        // a different operation sharing an input. Absence supplies no authority;
        // validators must still establish the Recover quorum independently.
        let existing_recovery = self.disk.operations.iter().find(|op| {
            op.recovery_of == Some(*tx)
                && (!self.disk.recovery_v2
                    || (op.invalidated.is_none() && op.state != OperationState::Checkpointed))
        });
        if self.disk.recovery_v2 {
            // Every replacement is backed by the current independently replayed
            // conflicting spend. Stored local state alone supplies no authority.
            for child in self
                .disk
                .operations
                .iter()
                .filter(|op| op.recovery_of == Some(*tx))
            {
                if let Some(invalidated) = &child.invalidated {
                    let candidate = crypto
                        .verify_payment(
                            &child.bytes,
                            &ledger.payment_context(),
                            ledger.accepted_roots(),
                        )
                        .map_err(|_| WalletError::Artifact)?;
                    if !candidate.nullifiers().contains(&invalidated.nullifier)
                        || ledger.spends().get(&invalidated.nullifier)
                            != Some(&invalidated.spending_tx)
                        || invalidated.spending_tx == child.tx
                        || invalidated.height > ledger.height()
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
            }
        }
        for cached in &self.disk.receipts {
            let final_payment = verify_receipt(crypto, ledger, &cached.bytes)?;
            if final_payment
                .nullifiers()
                .iter()
                .any(|nf| survivor_inputs.contains(nf))
                && !existing_recovery.is_some_and(|recovery| recovery.tx == *final_payment.tx_id())
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if let Some(recovery) = existing_recovery {
            // Keep the first chosen exact candidate and its durable guard. A
            // subsequently invalidated child cannot authorize survivor release
            // or an endless retry of an already terminal transaction.
            if recovery.state == OperationState::Conflicted {
                return Err(WalletError::RecoveryGuarded);
            }
            return self.retry(&recovery.tx);
        }
        if self.disk.operations.len() >= MAX_OPERATIONS {
            return Err(WalletError::Limit);
        }
        let sk = self.spending_key()?;
        let fvk = retained_viewing_key(&sk);
        let mut inputs = Vec::with_capacity(survivor_inputs.len());
        let mut total = 0u128;
        for nf in &survivor_inputs {
            let note = self.notes.get(nf).ok_or(WalletError::RecoveryGuarded)?;
            if note.state != NoteState::Pending || ledger.spends().contains_key(nf) {
                return Err(WalletError::RecoveryGuarded);
            }
            let position = note.position.ok_or(WalletError::RecoveryGuarded)?;
            if ledger.commitments().get(position as usize) != Some(&note.commitment) {
                return Err(WalletError::Note);
            }
            inputs.push(SpendInput {
                spending_key: sk.clone(),
                note: note.note,
                path: ledger
                    .tree()
                    .witness(position)
                    .map_err(|_| WalletError::Note)?,
            });
            total = total
                .checked_add(u128::from(note.note.value().inner()))
                .ok_or(WalletError::Arithmetic)?;
        }
        let values = recovery_output_values(total, ledger.payment_context().fee)?;
        let mut next = self.disk.clone();
        let mut outputs = Vec::with_capacity(values.len());
        for value in values {
            let receiver = fvk.address_at(
                zip32::DiversifierIndex::from(next.next_change),
                Scope::Internal,
            );
            increment_diversifier(&mut next.next_change)?;
            outputs.push(PaymentOutput::new(receiver, value));
        }
        let bytes = crypto
            .build_recovery_payment(
                &ledger.payment_context(),
                &inputs,
                &outputs,
                ledger.tree().root(),
            )
            .map_err(|_| WalletError::Crypto)?;
        let recovery = crypto
            .verify_payment(&bytes, &ledger.payment_context(), ledger.accepted_roots())
            .map_err(|_| WalletError::Crypto)?;
        if recovery.kind() != PaymentKind::Recovery
            || survivor_inputs
                .iter()
                .any(|nf| !recovery.nullifiers().contains(nf))
        {
            return Err(WalletError::Note);
        }
        let recovery_tx = *recovery.tx_id();
        next.operations.push(Operation {
            tx: recovery_tx,
            bytes: bytes.clone(),
            inputs: survivor_inputs,
            state: OperationState::Pending,
            recovery_of: Some(*tx),
            invalidated: None,
        });
        self.persist(next)?;
        self.operation_nullifiers
            .insert(recovery_tx, *recovery.nullifiers());
        Ok(Submission {
            tx: recovery_tx,
            bytes,
        })
    }

    /// Local semantic status after independent synchronization. No private
    /// notes, amounts, real-input subsets or recovery associations are exposed.
    pub fn operation_state(&self, tx: &Id) -> Result<OperationStatus> {
        self.persistence_known()?;
        self.store.check_current()?;
        if self.disk.contradiction_guard {
            return Ok(OperationStatus::Guarded);
        }
        let Some(operation) = self.disk.operations.iter().find(|op| op.tx == *tx) else {
            return Ok(OperationStatus::Unknown);
        };
        if self.disk.seed_only_guard {
            return Ok(OperationStatus::Guarded);
        }
        let Some(ledger) = self.ledger.as_ref() else {
            return Ok(OperationStatus::Unknown);
        };
        Ok(match operation.state {
            OperationState::Checkpointed => OperationStatus::Checkpointed,
            OperationState::Conflicted if !recovery_supported(ledger) => OperationStatus::Guarded,
            OperationState::Conflicted
                if operation.recovery_of.is_some() && !self.disk.recovery_v2 =>
            {
                OperationStatus::Guarded
            }
            OperationState::Conflicted => match self.disk.operations.iter().find(|child| {
                child.recovery_of == Some(*tx)
                    && (!self.disk.recovery_v2
                        || (child.invalidated.is_none()
                            && child.state != OperationState::Checkpointed))
            }) {
                Some(child)
                    if child.state == OperationState::Conflicted && !self.disk.recovery_v2 =>
                {
                    OperationStatus::Guarded
                }
                Some(_) => OperationStatus::Resolving,
                None => OperationStatus::Conflicted,
            },
            OperationState::Recovered => OperationStatus::Recovered,
            OperationState::Guarded => OperationStatus::Guarded,
            OperationState::Final => OperationStatus::FinalNotYetSpendable,
            OperationState::Pending
                if self.disk.operations.iter().any(|child| {
                    !self.disk.recovery_v2
                        && child.recovery_of == Some(*tx)
                        && child.state == OperationState::Conflicted
                }) =>
            {
                OperationStatus::Guarded
            }
            OperationState::Pending
                if self
                    .disk
                    .operations
                    .iter()
                    .any(|op| op.recovery_of == Some(*tx))
                    || operation.recovery_of.is_some() =>
            {
                OperationStatus::Resolving
            }
            OperationState::Pending => OperationStatus::Pending,
        })
    }

    /// Whether an original needs an explicit bounded resolution pass. This
    /// scheduling result supplies no receipt, release or spending authority.
    pub fn recovery_eligible(&self, tx: &Id) -> Result<bool> {
        self.persistence_known()?;
        self.store.check_current()?;
        if self.disk.contradiction_guard || self.disk.seed_only_guard {
            return Ok(false);
        }
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if !recovery_supported(ledger) {
            return Ok(false);
        }
        Ok(self
            .disk
            .operations
            .iter()
            .find(|op| op.tx == *tx)
            .is_some_and(|op| resolution_root_eligible(&self.disk, op, ledger)))
    }

    /// Select one bounded, rotating pass of unresolved original operations.
    /// The cursor is scheduling metadata only; it never supplies fund authority.
    pub fn resolution_batch(&mut self, limit: usize) -> Result<(Vec<Id>, bool)> {
        self.persistence_known()?;
        self.store.check_current()?;
        if !(1..=16).contains(&limit) {
            return Err(WalletError::Limit);
        }
        if self.disk.contradiction_guard || self.disk.seed_only_guard {
            return Ok((Vec::new(), false));
        }
        self.healthy()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if !recovery_supported(ledger) {
            return Ok((Vec::new(), false));
        }
        let eligible = self
            .disk
            .operations
            .iter()
            .filter(|op| resolution_root_eligible(&self.disk, op, ledger))
            .map(|op| op.tx)
            .collect::<BTreeSet<_>>();
        let (roots, more_pending, cursor) =
            resolution_selection_filtered(&self.disk, limit, Some(&eligible))?;
        if !roots.is_empty() {
            let mut next = self.disk.clone();
            next.resolution_cursor = cursor;
            self.persist(next)?;
        }
        Ok((roots, more_pending))
    }

    /// Existing committed work can complete protected ordinary outcomes even
    /// after its recovery candidate is invalidated. This returns no authority
    /// to release a raw input; the driver must obtain reports and replay commit.
    pub fn recovery_work_ids(&self, original: &Id, limit: usize) -> Result<Vec<Id>> {
        self.healthy()?;
        self.store.check_current()?;
        if !(1..=16).contains(&limit) {
            return Err(WalletError::Limit);
        }
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if !self.disk.recovery_v2 || self.disk.seed_only_guard {
            return Ok(Vec::new());
        }
        if !self
            .disk
            .operations
            .iter()
            .any(|op| op.tx == *original && op.recovery_of.is_none())
        {
            return Err(WalletError::UnknownOperation);
        }
        let scope = self
            .operation_nullifiers
            .get(original)
            .ok_or(WalletError::NotSynchronized)?;
        let work = ledger
            .recovery_seals()
            .iter()
            .filter(|(_, seal)| {
                !seal.resolve_applied() && seal.scope().iter().any(|nf| scope.contains(nf))
            })
            .take(limit)
            .map(|(id, _)| *id)
            .collect();
        Ok(work)
    }

    /// Complete an already-final ordinary payment using its original bytes.
    /// This creates no refund, candidate, address, or raw-input release.
    pub fn retry_final_original(&self, tx: &Id) -> Result<Submission> {
        self.healthy()?;
        self.store.check_current()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        self.check_network(ledger)?;
        if !self.disk.recovery_v2 || self.disk.seed_only_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        let operation = self
            .disk
            .operations
            .iter()
            .find(|op| op.tx == *tx)
            .ok_or(WalletError::UnknownOperation)?;
        if operation.recovery_of.is_some()
            || operation.state != OperationState::Final
            || ledger.applied().contains_key(tx)
            || !self.operation_nullifiers.contains_key(tx)
        {
            return Err(WalletError::TerminalOperation);
        }
        if self
            .operation_nullifiers
            .get(tx)
            .is_some_and(|scope| scope.iter().any(|nf| ledger.is_sealed(nf)))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let cached = self
            .disk
            .receipts
            .iter()
            .find(|receipt| receipt.tx == *tx)
            .ok_or(WalletError::Receipt)?;
        let receipt = Receipt::decode(
            &cached.bytes,
            &ledger.context(),
            ledger.descriptor().roster(),
            PAYMENT_BYTES,
        )
        .map_err(|_| WalletError::Receipt)?;
        if receipt.is_recovery() || receipt.payment != operation.bytes {
            return Err(WalletError::Receipt);
        }
        // The synchronized scan verified the native payment/proof and exact
        // cached receipt. Decode rechecks ordinary certificates at this call.
        Ok(Submission {
            tx: *tx,
            bytes: operation.bytes.clone(),
        })
    }

    pub fn retry(&self, tx: &Id) -> Result<Submission> {
        self.healthy()?;
        self.store.check_current()?;
        if self.disk.recovery_v2 && self.ledger.is_none() {
            return Err(WalletError::NotSynchronized);
        }
        let operation = self
            .disk
            .operations
            .iter()
            .find(|p| p.tx == *tx)
            .ok_or(WalletError::UnknownOperation)?;
        if self.disk.recovery_v2
            && operation.recovery_of.is_none()
            && self
                .ledger
                .as_ref()
                .is_some_and(|ledger| operation.inputs.iter().any(|nf| ledger.is_sealed(nf)))
        {
            return Err(WalletError::TerminalOperation);
        }
        if matches!(
            operation.state,
            OperationState::Checkpointed
                | OperationState::Conflicted
                | OperationState::Recovered
                | OperationState::Guarded
        ) || self
            .disk
            .operations
            .iter()
            .any(|op| op.recovery_of == Some(*tx))
            || operation.recovery_of.is_some_and(|original| {
                self.disk.operations.iter().any(|op| {
                    op.tx == original
                        && matches!(
                            op.state,
                            OperationState::Final | OperationState::Checkpointed
                        )
                })
            })
        {
            return Err(WalletError::TerminalOperation);
        }
        Ok(Submission {
            tx: *tx,
            bytes: operation.bytes.clone(),
        })
    }

    pub fn balances(&self) -> Result<Balances> {
        self.healthy()?;
        if self.ledger.is_none() {
            return Err(WalletError::NotSynchronized);
        }
        let mut out = Balances {
            spendable: 0,
            final_not_yet_spendable: 0,
            pending: 0,
            guarded: 0,
        };
        for note in self.notes.values() {
            let sum = match note.state {
                NoteState::Spendable => &mut out.spendable,
                NoteState::FinalNotYetSpendable => &mut out.final_not_yet_spendable,
                NoteState::Pending => &mut out.pending,
                NoteState::GuardedSeedRecovery => &mut out.guarded,
                NoteState::Spent => continue,
            };
            *sum = sum
                .checked_add(u128::from(note.note.value().inner()))
                .ok_or(WalletError::Arithmetic)?;
        }
        Ok(out)
    }

    pub fn pending_ids(&self) -> impl Iterator<Item = Id> + '_ {
        self.disk
            .operations
            .iter()
            .filter(|p| {
                !matches!(
                    p.state,
                    OperationState::Checkpointed | OperationState::Recovered
                )
            })
            .map(|p| p.tx)
    }

    fn check_history(&self, ledger: &Ledger) -> Result<()> {
        self.check_network(ledger)?;
        if self.disk.observed.as_ref().is_some_and(|o| {
            ledger.height() < o.height
                || (ledger.height() == o.height && ledger.state_hash() != o.state_hash)
        }) {
            return Err(WalletError::History);
        }
        Ok(())
    }
    fn check_replay_prefix(&self, history: &VerifiedReplay) -> Result<()> {
        self.persistence_known()?;
        self.check_history(history.ledger())?;
        if let Some(observed) = &self.disk.observed {
            check_observed_prefix(observed, history.genesis_state_hash(), history.blocks())?;
        }
        for invalidated in self
            .disk
            .operations
            .iter()
            .filter_map(|op| op.invalidated.as_ref())
        {
            check_observed_prefix(
                &Observed {
                    height: invalidated.height,
                    state_hash: invalidated.state_hash,
                },
                history.genesis_state_hash(),
                history.blocks(),
            )?;
        }
        Ok(())
    }
    fn check_network(&self, ledger: &Ledger) -> Result<()> {
        if ledger.context().network != self.disk.network
            || ledger.context().profile != self.disk.profile
        {
            return Err(WalletError::Network);
        }
        if self.disk.binding.as_ref().is_some_and(|b| {
            b.config != ledger.context().config
                || b.genesis != ledger.genesis_hash()
                || b.fee != ledger.payment_context().fee
        }) {
            return Err(WalletError::Network);
        }
        if self.disk.binding.is_some()
            && self.disk.recovery_v2 != ledger.descriptor().recovery_v2_enabled()
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    fn spending_key(&self) -> Result<SpendingKey> {
        #[cfg(all(test, feature = "pndr-recovery-candidate"))]
        pndr_key_metrics::record(pndr_key_metrics::Event::RetainedZip32);
        SpendingKey::from_zip32_seed(&self.disk.seed, 1, zip32::AccountId::ZERO)
            .map_err(|_| WalletError::Artifact)
    }
    fn viewing_key(&self) -> Result<FullViewingKey> {
        Ok(retained_viewing_key(&self.spending_key()?))
    }
    fn healthy(&self) -> Result<()> {
        self.persistence_known()?;
        if self.disk.contradiction_guard {
            Err(WalletError::RecoveryGuarded)
        } else {
            Ok(())
        }
    }
    fn persistence_known(&self) -> Result<()> {
        if self.uncertain {
            Err(WalletError::PersistenceUncertain)
        } else {
            Ok(())
        }
    }
    fn persist(&mut self, next: WalletDisk) -> Result<()> {
        let headroom = self
            .ledger
            .as_ref()
            .map(contradiction_headroom)
            .transpose()?
            .unwrap_or(0);
        self.persist_with_headroom(next, headroom)
    }
    fn persist_with_headroom(&mut self, next: WalletDisk, headroom: usize) -> Result<()> {
        validate_disk(&next)?;
        if next == self.disk {
            if let Err(error) = self.store.check_current() {
                self.uncertain = true;
                return Err(error);
            }
            return Ok(());
        }
        let encoded = encode(&next)?;
        if !next.contradiction_guard
            && encoded
                .len()
                .checked_add(headroom)
                .is_none_or(|total| total > secret_store::MAX_SECRET_BYTES)
        {
            return Err(WalletError::Limit);
        }
        if let Err(error) = self.store.save(&encoded) {
            self.uncertain = true;
            return Err(error);
        }
        self.disk = next;
        Ok(())
    }
}

fn encode(disk: &WalletDisk) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(serde_json::to_vec(disk).map_err(|_| WalletError::Artifact)?);
    if bytes.len() > secret_store::MAX_SECRET_BYTES {
        return Err(WalletError::Limit);
    }
    Ok(bytes)
}

fn require_active_profile(profile: &Id) -> Result<()> {
    if *profile != cec_crypto::reference_profile_id() {
        return Err(WalletError::Network);
    }
    Ok(())
}

fn decode_disk(raw: &[u8]) -> Result<WalletDisk> {
    let disk: WalletDisk = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    validate_disk(&disk)?;
    Ok(disk)
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[cfg(test)]
fn resolution_selection(disk: &WalletDisk, limit: usize) -> Result<(Vec<Id>, bool, usize)> {
    resolution_selection_filtered(disk, limit, None)
}

fn resolution_selection_filtered(
    disk: &WalletDisk,
    limit: usize,
    eligible: Option<&BTreeSet<Id>>,
) -> Result<(Vec<Id>, bool, usize)> {
    if !(1..=16).contains(&limit) {
        return Err(WalletError::Limit);
    }
    let roots = disk
        .operations
        .iter()
        .filter(|operation| {
            eligible.is_none_or(|ids| ids.contains(&operation.tx))
                && operation.recovery_of.is_none()
                && (matches!(
                    operation.state,
                    OperationState::Pending | OperationState::Conflicted
                ) || (disk.recovery_v2 && operation.state == OperationState::Final))
                && !disk.operations.iter().any(|child| {
                    !disk.recovery_v2
                        && child.recovery_of == Some(operation.tx)
                        && child.state == OperationState::Conflicted
                })
        })
        .map(|operation| operation.tx)
        .collect::<Vec<_>>();
    if roots.is_empty() {
        return Ok((Vec::new(), false, 0));
    }
    let start = disk.resolution_cursor % roots.len();
    let count = limit.min(roots.len());
    let batch = (0..count)
        .map(|offset| roots[(start + offset) % roots.len()])
        .collect();
    Ok((batch, roots.len() > count, (start + count) % roots.len()))
}

fn contradiction_headroom(ledger: &Ledger) -> Result<usize> {
    if !recovery_supported(ledger) {
        return Ok(0);
    }
    let bytes = cec_core::certificate::Certificate::max_size(ledger.descriptor().roster())
        .map_err(|_| WalletError::Limit)?
        .checked_mul(2)
        .and_then(|certs| certs.checked_add(PAYMENT_BYTES + 12))
        .filter(|bytes| *bytes <= MAX_CONTRADICTION_BYTES)
        .ok_or(WalletError::Limit)?;
    // JSON byte arrays need at most four characters per byte. The remaining
    // reserve covers field names, transaction IDs, guard and observed prefix.
    bytes
        .checked_mul(4)
        .and_then(|bytes| bytes.checked_add(512))
        .ok_or(WalletError::Limit)
}

fn operation_locks_inputs(state: OperationState, _recovery_enabled: bool) -> bool {
    matches!(
        state,
        OperationState::Pending
            | OperationState::Final
            | OperationState::Conflicted
            | OperationState::Guarded
    )
}

fn resolution_root_eligible(disk: &WalletDisk, op: &Operation, ledger: &Ledger) -> bool {
    op.recovery_of.is_none()
        && (matches!(
            op.state,
            OperationState::Pending | OperationState::Conflicted
        ) || (disk.recovery_v2 && op.state == OperationState::Final))
        && op.inputs.iter().any(|nf| !ledger.spends().contains_key(nf))
        && !disk.operations.iter().any(|child| {
            !disk.recovery_v2
                && child.recovery_of == Some(op.tx)
                && child.state == OperationState::Conflicted
        })
}

fn recovery_supported(ledger: &Ledger) -> bool {
    ledger.descriptor().recovery_enabled() || ledger.descriptor().recovery_v2_enabled()
}

// A structural consistency check over evidence already authenticated by the
// sole public scan entrypoint. This does not construct an inclusion token.
fn check_observed_prefix(
    observed: &Observed,
    genesis_state_hash: Id,
    blocks: &[cec_abci::observer::BlockEvidence],
) -> Result<()> {
    let state_hash = if observed.height == 0 {
        genesis_state_hash
    } else {
        blocks
            .get(usize::try_from(observed.height - 1).map_err(|_| WalletError::History)?)
            .filter(|block| block.height == observed.height)
            .ok_or(WalletError::History)?
            .state_hash
    };
    if state_hash != observed.state_hash {
        return Err(WalletError::History);
    }
    Ok(())
}

fn validate_disk(disk: &WalletDisk) -> Result<()> {
    // A retained historical wallet is usable only by its matching historical
    // binary. This check also protects address/export before ledger bootstrap.
    require_active_profile(&disk.profile)?;
    if disk.version != VERSION
        || disk.operations.len() > MAX_OPERATIONS
        || disk.receipts.len() > MAX_OPERATIONS
        || disk.resolution_cursor >= MAX_OPERATIONS
    {
        return Err(WalletError::Artifact);
    }
    if disk.contradiction_guard
        && (disk.observed.is_none() || disk.contradiction_evidence.is_none())
    {
        return Err(WalletError::Artifact);
    }
    if disk
        .contradiction_evidence
        .as_ref()
        .is_some_and(|evidence| {
            !disk.contradiction_guard || evidence.bytes.len() > MAX_CONTRADICTION_BYTES
        })
    {
        return Err(WalletError::Artifact);
    }
    if disk.escrows.len() > MAX_OPERATIONS || disk.escrow_preparations.len() > MAX_OPERATIONS {
        return Err(WalletError::Limit);
    }
    let mut escrow_intents = BTreeSet::new();
    let mut escrow_inputs = BTreeSet::new();
    for escrow in &disk.escrows {
        if escrow.bytes.len() != cec_crypto::swap::SWAP_LOCK_BYTES
            || !escrow_intents.insert(escrow.intent)
            || escrow.inputs[0] == escrow.inputs[1]
            || escrow.inputs.iter().any(|nf| !escrow_inputs.insert(*nf))
        {
            return Err(WalletError::Artifact);
        }
    }
    for prep in &disk.escrow_preparations {
        if !escrow_intents.insert(prep.intent)
            || !disk.operations.iter().any(|op| op.tx == prep.transaction)
        {
            return Err(WalletError::Artifact);
        }
    }
    let mut ids = BTreeSet::new();
    let mut operations = BTreeMap::new();
    for operation in &disk.operations {
        let binding = disk.binding.as_ref().ok_or(WalletError::Artifact)?;
        let context = cec_crypto::PaymentContext {
            network_id: disk.network,
            config_hash: binding.config,
            profile_id: disk.profile,
            fee: binding.fee,
        };
        let expected_header = context
            .header_bytes_for(if operation.recovery_of.is_some() {
                PaymentKind::Recovery
            } else {
                PaymentKind::Ordinary
            })
            .map_err(|_| WalletError::Artifact)?;
        if operation.bytes.len() != PAYMENT_BYTES
            || operation.bytes[..HEADER_BYTES] != expected_header
            || cec_crypto::transaction_id(&operation.bytes) != operation.tx
            || !ids.insert(operation.tx)
            || operation.inputs.is_empty()
            || operation.inputs.len() > 2
            || operation.inputs.iter().collect::<BTreeSet<_>>().len() != operation.inputs.len()
        {
            return Err(WalletError::Artifact);
        }
        if let Some(invalidated) = &operation.invalidated {
            if !disk.recovery_v2
                || operation.recovery_of.is_none()
                || operation.state != OperationState::Conflicted
                || invalidated.spending_tx == operation.tx
                || invalidated.height == 0
                || disk
                    .observed
                    .as_ref()
                    .is_none_or(|head| invalidated.height > head.height)
            {
                return Err(WalletError::Artifact);
            }
            if disk.observed.as_ref().is_some_and(|head| {
                head.height == invalidated.height && head.state_hash != invalidated.state_hash
            }) {
                return Err(WalletError::Artifact);
            }
        }
        operations.insert(operation.tx, operation);
    }
    let mut recovery_children: BTreeMap<Id, Vec<&Operation>> = BTreeMap::new();
    for operation in &disk.operations {
        if let Some(original_tx) = operation.recovery_of {
            let original = operations.get(&original_tx).ok_or(WalletError::Artifact)?;
            if original.recovery_of.is_some()
                || original.tx == operation.tx
                || (!disk.recovery_v2
                    && original.state == OperationState::Pending
                    && original.inputs != operation.inputs)
                || operation
                    .inputs
                    .iter()
                    .any(|nf| !original.inputs.contains(nf))
            {
                return Err(WalletError::Artifact);
            }
            let children = recovery_children.entry(original_tx).or_default();
            if (!disk.recovery_v2 && !children.is_empty())
                || (disk.recovery_v2
                    && operation.invalidated.is_none()
                    && operation_locks_inputs(operation.state, true)
                    && children.iter().any(|old| {
                        old.invalidated.is_none() && operation_locks_inputs(old.state, true)
                    }))
            {
                return Err(WalletError::Artifact);
            }
            children.push(operation);
        }
    }
    for operation in &disk.operations {
        if operation.state == OperationState::Recovered
            && (operation.recovery_of.is_some()
                || !recovery_children
                    .get(&operation.tx)
                    .is_some_and(|children| {
                        children
                            .iter()
                            .any(|recovery| recovery.state == OperationState::Checkpointed)
                    }))
        {
            return Err(WalletError::Artifact);
        }
    }
    let mut locked = BTreeMap::new();
    for operation in &disk.operations {
        if !operation_locks_inputs(operation.state, true) {
            continue;
        }
        for nf in &operation.inputs {
            if let Some(previous_tx) = locked.insert(*nf, operation.tx) {
                let previous = operations.get(&previous_tx).ok_or(WalletError::Artifact)?;
                if operation.recovery_of != Some(previous_tx)
                    && previous.recovery_of != Some(operation.tx)
                    && !(disk.recovery_v2
                        && operation.recovery_of.is_some()
                        && operation.recovery_of == previous.recovery_of
                        && (operation.invalidated.is_some() || previous.invalidated.is_some()))
                {
                    return Err(WalletError::Artifact);
                }
            }
        }
    }
    ids.clear();
    for receipt in &disk.receipts {
        if receipt.bytes.len() > secret_store::MAX_SECRET_BYTES || !ids.insert(receipt.tx) {
            return Err(WalletError::Artifact);
        }
    }
    Ok(())
}

fn verify_receipt(crypto: &NativeCrypto, ledger: &Ledger, bytes: &[u8]) -> Result<VerifiedPayment> {
    let payment = verify_receipt_native(crypto, ledger, bytes)?;
    if receipt_conflicts(&payment, ledger) {
        return Err(WalletError::Receipt);
    }
    Ok(payment)
}

fn receipt_conflicts(payment: &VerifiedPayment, ledger: &Ledger) -> bool {
    payment.nullifiers().iter().any(|nf| {
        ledger
            .spends()
            .get(nf)
            .is_some_and(|tx| *tx != *payment.tx_id())
    })
}

fn verify_receipt_native(
    crypto: &NativeCrypto,
    ledger: &Ledger,
    bytes: &[u8],
) -> Result<VerifiedPayment> {
    if ledger.descriptor().mode() != Mode::Cec {
        return Err(WalletError::Receipt);
    }
    let receipt = Receipt::decode(
        bytes,
        &ledger.context(),
        ledger.descriptor().roster(),
        PAYMENT_BYTES,
    )
    .map_err(|_| WalletError::Receipt)?;
    let payment = crypto
        .verify_payment(
            receipt.payment,
            &ledger.payment_context(),
            ledger.accepted_roots(),
        )
        .map_err(|_| WalletError::Receipt)?;
    if (payment.kind() == PaymentKind::Recovery) != receipt.is_recovery()
        || (payment.kind() == PaymentKind::Recovery && !ledger.descriptor().recovery_enabled())
    {
        return Err(WalletError::Receipt);
    }
    Ok(payment)
}

fn collect_payment(
    notes: &mut BTreeMap<Id, OwnedNote>,
    fvk: &FullViewingKey,
    payment: &VerifiedPayment,
    position: Option<u64>,
) -> Result<()> {
    for scope in [Scope::External, Scope::Internal] {
        let ivk = fvk.to_ivk(scope);
        let decrypted = observed_decrypt(
            notes,
            fvk,
            |i| payment.trial_decrypt_action(i, &ivk),
            || payment.trial_decrypt(&ivk),
        );
        collect_notes(
            notes,
            fvk,
            *payment.tx_id(),
            payment.commitments(),
            decrypted,
            position,
        )?;
    }
    Ok(())
}

// Exactly the same native two-action trial decryption, with clocks strictly
// around each native attempt. Duplicate recognition runs after the end clock.
fn observed_decrypt(
    notes: &BTreeMap<Id, OwnedNote>,
    fvk: &FullViewingKey,
    mut action: impl FnMut(usize) -> Option<ReceivedNote>,
    normal: impl FnOnce() -> Vec<ReceivedNote>,
) -> Vec<ReceivedNote> {
    if !bench_events::enabled() {
        return normal();
    }
    let mut decrypted = Vec::new();
    for i in 0..2 {
        let start = bench_events::monotonic_ns();
        let note = action(i);
        let end = bench_events::monotonic_ns();
        let duplicate = note.as_ref().is_some_and(|n| {
            let key = n.note.nullifier(fvk).to_bytes();
            let seen = bench_events::seen_note(key);
            seen || notes.contains_key(&key)
        });
        if let Some((start, end)) = start.zip(end) {
            bench_events::trial(start, end, note.is_some(), duplicate);
        }
        if let Some(note) = note {
            decrypted.push(note);
        }
    }
    decrypted
}

fn collect_notes(
    notes: &mut BTreeMap<Id, OwnedNote>,
    fvk: &FullViewingKey,
    origin: Id,
    commitments: &[Id; 2],
    decrypted: Vec<ReceivedNote>,
    first_position: Option<u64>,
) -> Result<()> {
    for received in decrypted {
        let commitment = ExtractedNoteCommitment::from(received.note.commitment()).to_bytes();
        if received.action_index >= 2
            || commitments[received.action_index] != commitment
            || received.note.recipient() != received.address
            || fvk.scope_for_address(&received.address).is_none()
        {
            return Err(WalletError::Note);
        }
        let nullifier = received.note.nullifier(fvk).to_bytes();
        let position = first_position
            .map(|p| {
                p.checked_add(received.action_index as u64)
                    .ok_or(WalletError::Arithmetic)
            })
            .transpose()?;
        if let Some(old) = notes.get(&nullifier) {
            if old.commitment != commitment
                || old.origin != origin
                || old.action != received.action_index
                || old.position != position
            {
                return Err(WalletError::Note);
            }
        } else {
            notes.insert(
                nullifier,
                OwnedNote {
                    origin,
                    action: received.action_index,
                    commitment,
                    nullifier,
                    note: received.note,
                    position,
                    state: NoteState::FinalNotYetSpendable,
                },
            );
        }
    }
    Ok(())
}

/// Preserve the positive remainder of at most two native u64 notes. A larger
/// aggregate needs both existing action outputs, each still wallet-owned.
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

fn choose_inputs(notes: &[&OwnedNote], required: u128) -> Result<Vec<usize>> {
    let mut best: Option<(u128, Vec<usize>)> = None;
    for (i, a) in notes.iter().enumerate() {
        let av = u128::from(a.note.value().inner());
        if av >= required
            && av - required <= u128::from(u64::MAX)
            && best.as_ref().is_none_or(|(v, _)| av < *v)
        {
            best = Some((av, vec![i]));
        }
        for (j, b) in notes.iter().enumerate().skip(i + 1) {
            let sum = av + u128::from(b.note.value().inner());
            if sum >= required
                && sum - required <= u128::from(u64::MAX)
                && best.as_ref().is_none_or(|(v, _)| sum < *v)
            {
                best = Some((sum, vec![i, j]));
            }
        }
    }
    if let Some((_, indices)) = best {
        return Ok(indices);
    }
    let total = notes.iter().try_fold(0u128, |sum, n| {
        sum.checked_add(u128::from(n.note.value().inner()))
            .ok_or(WalletError::Arithmetic)
    })?;
    if total >= required {
        Err(WalletError::Consolidation)
    } else {
        Err(WalletError::Insufficient)
    }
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
mod migration_negative_tests;
#[cfg(test)]
mod privacy_scan_tests;
#[cfg(test)]
mod private_output_tests;
#[cfg(test)]
mod profile_boundary_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod proof_pool_tests;
#[cfg(test)]
mod recovery_tests;
