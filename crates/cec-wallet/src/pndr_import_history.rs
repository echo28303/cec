//! Offline S16 history initialization and progression. Public payment effects
//! are independently verified; this module has no viewing key and cannot trial
//! decrypt either payment outputs or base-format genesis ciphertext.
use crate::{
    Result, WalletError,
    indexed_store::{IndexedStore, history_stage},
    wallet_store::{PaymentPositionData, WalletStore},
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::{self, CompletedReplay, VerifiedIncremental},
    joint_head::{Context, OpenedJointHead},
};
use cec_core::Id;
use cec_crypto::{PaymentContext, RootMembership};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};
use zeroize::Zeroizing;

pub(crate) struct HistoryPaths<'a> {
    pub helper: &'a Path,
    pub engine_genesis: &'a Path,
    pub blocks: &'a Path,
    pub pages: &'a Path,
}

#[derive(Serialize)]
struct FreshInitialization<'a> {
    schema: &'static str,
    seed: &'a [u8; 32],
    network: Id,
    config: Id,
    genesis: Id,
    profile: Id,
    engine_genesis: Id,
}

/// Direct current initialization binds a fresh encrypted setup seed and the
/// native public history in one protected Joint selection.
pub(crate) fn create_fresh(
    wallet_dir: &Path,
    keyring_dir: &Path,
    seed: Zeroizing<[u8; 32]>,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
) -> Result<(WalletV2, VerifiedIncremental)> {
    create_fresh_inner(
        wallet_dir,
        keyring_dir,
        seed,
        genesis,
        paths,
        end_height,
        false,
    )
}

/// Resume the exact initial enrollment after a lost setup reply or interrupted
/// first selection. The retained encrypted seed/context and wrapping identity
/// remain authoritative; an incompatible retry never creates a second wallet.
pub(crate) fn create_or_resume_fresh_enrollment(
    wallet_dir: &Path,
    keyring_dir: &Path,
    seed: Zeroizing<[u8; 32]>,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
) -> Result<(WalletV2, VerifiedIncremental)> {
    if end_height > i64::MAX as u64 {
        return Err(WalletError::Limit);
    }

    let descriptor = genesis.ledger().descriptor();
    if !descriptor.is_pndr_public_candidate()
        || descriptor.recovery_enabled()
        || descriptor.swaps_enabled()
        || genesis.ledger().height() != 0
    {
        return Err(WalletError::Network);
    }
    let context = genesis.ledger().context();
    let binding = Context {
        network: context.network,
        config: context.config,
        genesis: genesis.ledger().genesis_hash(),
        profile: context.profile,
    };
    let raw = Zeroizing::new(
        serde_json::to_vec(&FreshInitialization {
            schema: "cec-pndr-offline-fresh-receiver-v1",
            seed: &seed,
            network: binding.network,
            config: binding.config,
            genesis: binding.genesis,
            profile: binding.profile,
            engine_genesis: genesis.engine_sha256(),
        })
        .map_err(|_| WalletError::Artifact)?,
    );
    preflight_existing_initial_context(wallet_dir, keyring_dir, &binding, true)?;
    crate::secret_store::prepare_initial(wallet_dir, keyring_dir, &raw)?;
    let wallet_identity = crate::secret_store::initial_wallet_identity(keyring_dir)?;
    let indexed = wallet_dir.join("indexed-objects-v2");
    for dir in [indexed.clone(), indexed.join("objects")] {
        match fs::symlink_metadata(&dir) {
            Ok(_) => crate::secret_store::private_dir(&dir)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::secret_store::create_private_dir(&dir)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
    }
    let current = crate::secret_store::read_private(&keyring_dir.join("current-head"), 4096);
    let head = if current
        .as_ref()
        .is_ok_and(|bytes| bytes.starts_with(b"CEC-WALLET-JOINT-HEAD-v2\n"))
    {
        OpenedJointHead::open(
            keyring_dir,
            &indexed.join("objects"),
            binding,
            wallet_identity,
        )
    } else {
        OpenedJointHead::create_fresh(
            keyring_dir,
            &indexed.join("objects"),
            binding,
            wallet_identity,
        )
    }
    .map_err(|_| WalletError::JournalRollback)?;
    match head.private_selection() {
        Ok(_) => {
            let mut store = WalletStore::open_joint(&indexed, head)?;
            if store.seed_copy()?.as_slice() != seed.as_slice() {
                return Err(WalletError::RecoveryGuarded);
            }
            let view = VerifiedIncremental::restore(genesis, store.joint_head()?, paths.pages)
                .map_err(|_| WalletError::History)?;
            Ok((WalletV2::from_store(store), view))
        }
        Err(cec_abci::joint_head::Error::InitializationRequired) => {
            let completed = incremental::bootstrap(
                genesis,
                &head,
                paths.pages,
                paths.helper,
                paths.engine_genesis,
                paths.blocks,
                end_height,
            )
            .map_err(|_| WalletError::History)?;
            let mut engine = IndexedStore::stage_joint_fresh(&indexed, head)?;
            let mut store = if engine.metadata()?.is_empty() {
                WalletStore::stage_fresh(engine, *seed, genesis, [0; 11])?
            } else {
                let mut store = WalletStore::from_joint_engine(engine)?;
                if store.seed_copy()?.as_slice() != seed.as_slice() {
                    return Err(WalletError::RecoveryGuarded);
                }
                store
            };
            store.begin_initial_scan()?;
            stage_public_effects(&mut store, genesis, completed, paths.pages)?;
            let view = VerifiedIncremental::restore(genesis, store.joint_head()?, paths.pages)
                .map_err(|_| WalletError::History)?;
            Ok((WalletV2::from_store(store), view))
        }
        Err(_) => Err(WalletError::JournalRollback),
    }
}

/// Fresh local-network adapter: same protected bootstrap, with the existing
/// native verified-genesis scanner enabled for lab genesis funding only.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn create_fresh_local_network(
    wallet_dir: &Path,
    keyring_dir: &Path,
    seed: Zeroizing<[u8; 32]>,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
) -> Result<(WalletV2, VerifiedIncremental)> {
    create_fresh_inner(
        wallet_dir,
        keyring_dir,
        seed,
        genesis,
        paths,
        end_height,
        true,
    )
}

/// Test-only adapter for genuine native completions with a legacy DATA layout.
/// Uses the same candidate gate, genesis discovery and public effects staging as
/// create_fresh_inner; no completion or selected-head check is substituted.
#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-recovery-candidate"
))]
pub(crate) fn qualification_initialize_pndr(
    mut store: WalletStore,
    genesis: &ApplicationGenesis,
    mut completed: CompletedReplay,
    pages: &Path,
) -> Result<WalletV2> {
    let descriptor = genesis.ledger().descriptor();
    if !descriptor.is_pndr_public_candidate()
        || descriptor.recovery_enabled()
        || descriptor.swaps_enabled()
        || genesis.ledger().height() != 0
    {
        return Err(WalletError::Network);
    }
    store.begin_initial_scan()?;
    let seed = store.seed_copy()?;
    let sk = cec_crypto::SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO)
        .map_err(|_| WalletError::Crypto)?;
    let fvk = crate::retained_viewing_key(&sk);
    let mut wallet = WalletV2::from_store(store);
    wallet.stage_verified_genesis_notes(genesis, &mut completed, &fvk, 0)?;
    stage_public_effects(&mut wallet.store, genesis, completed, pages)?;
    VerifiedIncremental::restore(genesis, wallet.store.joint_head()?, pages)
        .map_err(|_| WalletError::History)?;
    Ok(wallet)
}

fn create_fresh_inner(
    wallet_dir: &Path,
    keyring_dir: &Path,
    seed: Zeroizing<[u8; 32]>,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
    discover_genesis: bool,
) -> Result<(WalletV2, VerifiedIncremental)> {
    if end_height > i64::MAX as u64 {
        return Err(WalletError::Limit);
    }

    let descriptor = genesis.ledger().descriptor();
    if !descriptor.is_pndr_public_candidate()
        || descriptor.recovery_enabled()
        || descriptor.swaps_enabled()
        || genesis.ledger().height() != 0
    {
        return Err(WalletError::Network);
    }
    let context = genesis.ledger().context();
    let binding = Context {
        network: context.network,
        config: context.config,
        genesis: genesis.ledger().genesis_hash(),
        profile: context.profile,
    };
    let raw = Zeroizing::new(
        serde_json::to_vec(&FreshInitialization {
            schema: "cec-pndr-offline-fresh-receiver-v1",
            seed: &seed,
            network: binding.network,
            config: binding.config,
            genesis: binding.genesis,
            profile: binding.profile,
            engine_genesis: genesis.engine_sha256(),
        })
        .map_err(|_| WalletError::Artifact)?,
    );
    preflight_existing_initial_context(wallet_dir, keyring_dir, &binding, false)?;
    crate::secret_store::prepare_initial(wallet_dir, keyring_dir, &raw)?;
    let wallet_identity = crate::secret_store::initial_wallet_identity(keyring_dir)?;
    let indexed = wallet_dir.join("indexed-objects-v2");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&indexed)
        .map_err(|_| WalletError::Io)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(indexed.join("objects"))
        .map_err(|_| WalletError::Io)?;
    let head = OpenedJointHead::create_fresh(
        keyring_dir,
        &indexed.join("objects"),
        binding,
        wallet_identity,
    )
    .map_err(|_| WalletError::JournalRollback)?;
    // Only this factory creates the completion; no raw Ledger, booleans or
    // deserialized root data can replace it at the selected-head boundary.
    let mut completed = incremental::bootstrap(
        genesis,
        &head,
        paths.pages,
        paths.helper,
        paths.engine_genesis,
        paths.blocks,
        end_height,
    )
    .map_err(|_| WalletError::History)?;
    let engine = IndexedStore::stage_joint_fresh(&indexed, head)?;
    let mut store = WalletStore::stage_fresh(engine, *seed, genesis, [0; 11])?;
    store.begin_initial_scan()?;
    if discover_genesis {
        let sk = cec_crypto::SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO)
            .map_err(|_| WalletError::Crypto)?;
        let fvk = crate::retained_viewing_key(&sk);
        let mut wallet = WalletV2::from_store(store);
        wallet.stage_verified_genesis_notes(genesis, &mut completed, &fvk, 0)?;
        store = wallet.store;
    }
    stage_public_effects(&mut store, genesis, completed, paths.pages)?;
    let view = VerifiedIncremental::restore(genesis, store.joint_head()?, paths.pages)
        .map_err(|_| WalletError::History)?;
    Ok((WalletV2::from_store(store), view))
}

/// Refuse foreign/current-selected destinations before creating setup or cache
/// companions. Existing Joint is accepted only by the explicit exact enrollment
/// retry, which repeats ordinary protected opening after exact seed validation.
fn preflight_existing_initial_context(
    wallet: &Path,
    keyring: &Path,
    context: &Context,
    allow_joint: bool,
) -> Result<()> {
    let path = keyring.join("current-head");
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let raw = crate::secret_store::read_private(&path, 65536)?;
            let id = crate::secret_store::initial_wallet_identity(keyring)?;
            if allow_joint && raw.starts_with(b"CEC-WALLET-JOINT-HEAD-v2\n") {
                let objects = wallet.join("indexed-objects-v2").join("objects");
                drop(
                    OpenedJointHead::open(keyring, &objects, context.clone(), id)
                        .map_err(|_| WalletError::JournalRollback)?,
                );
            } else {
                cec_abci::joint_head::validate_initial_selection_data(&raw, context, id)
                    .map_err(|_| WalletError::JournalRollback)?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(WalletError::Io),
    }
    Ok(())
}

/// Read-only eligibility before any cache/object directory creation. The exact
/// initial marker is independently checked again under the protected writer lease.
pub(crate) fn preflight_native_initial(
    wallet: &Path,
    keyring: &Path,
    genesis: &ApplicationGenesis,
) -> Result<(crate::wallet_setup::SetupData, Id)> {
    let setup = crate::wallet_setup::WalletSetup::read_data(wallet, keyring)?;
    let context = genesis.ledger().context();
    if setup.network != context.network || setup.profile != context.profile {
        return Err(WalletError::Network);
    }
    let identity = crate::secret_store::initial_wallet_identity(keyring)?;
    let head_path = keyring.join("current-head");
    match fs::symlink_metadata(&head_path) {
        Ok(_) => {
            let raw = crate::secret_store::read_private(&head_path, 65536)?;
            cec_abci::joint_head::validate_initial_selection_data(
                &raw,
                &Context {
                    network: context.network,
                    config: context.config,
                    genesis: genesis.ledger().genesis_hash(),
                    profile: context.profile,
                },
                identity,
            )
            .map_err(|_| WalletError::JournalRollback)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Absence beside any selected/staged history is loss, not freshness.
            let indexed = wallet.join("indexed-objects-v2");
            match fs::symlink_metadata(&indexed) {
                Ok(_) => {
                    crate::secret_store::private_dir(&indexed)?;
                    for entry in fs::read_dir(&indexed).map_err(|_| WalletError::Io)? {
                        if entry.map_err(|_| WalletError::Io)?.file_name() != "objects" {
                            return Err(WalletError::JournalRollback);
                        }
                    }
                    let objects = indexed.join("objects");
                    match fs::symlink_metadata(&objects) {
                        Ok(_) => {
                            crate::secret_store::private_dir(&objects)?;
                            if fs::read_dir(&objects)
                                .map_err(|_| WalletError::Io)?
                                .next()
                                .is_some()
                            {
                                return Err(WalletError::JournalRollback);
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                        Err(_) => return Err(WalletError::Io),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err(WalletError::Io),
            }
            for entry in fs::read_dir(keyring).map_err(|_| WalletError::Io)? {
                let name = entry.map_err(|_| WalletError::Io)?.file_name();
                let name = name.to_str().ok_or(WalletError::Artifact)?;
                if !matches!(name, "writer.lock" | "identity.txt" | "llwr-wallet-id")
                    && !name.starts_with(".initial-")
                {
                    return Err(WalletError::JournalRollback);
                }
            }
        }
        Err(_) => return Err(WalletError::Io),
    }
    Ok((setup, identity))
}

/// Complete a fresh current setup after independently verifying its genesis.
/// This is the sole non-PNDR initializer; no historical wallet is imported.
pub(crate) fn create_native(
    wallet_dir: &Path,
    keyring_dir: &Path,
    seed: Zeroizing<[u8; 32]>,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
    next_receiver: [u8; 11],
) -> Result<(WalletV2, VerifiedIncremental)> {
    if end_height > i64::MAX as u64 {
        return Err(WalletError::Limit);
    }

    let (setup, identity) = preflight_native_initial(wallet_dir, keyring_dir, genesis)?;
    if setup.seed != *seed || setup.next_receiver != next_receiver {
        return Err(WalletError::RecoveryGuarded);
    }
    let context = genesis.ledger().context();
    let indexed = wallet_dir.join("indexed-objects-v2");
    for dir in [indexed.clone(), indexed.join("objects")] {
        match fs::symlink_metadata(&dir) {
            Ok(_) => crate::secret_store::private_dir(&dir)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::secret_store::create_private_dir(&dir)?
            }
            Err(_) => return Err(WalletError::Io),
        }
    }
    let head = OpenedJointHead::create_fresh(
        keyring_dir,
        &indexed.join("objects"),
        Context {
            network: context.network,
            config: context.config,
            genesis: genesis.ledger().genesis_hash(),
            profile: context.profile,
        },
        identity,
    )
    .map_err(|_| WalletError::JournalRollback)?;
    let completed = incremental::bootstrap(
        genesis,
        &head,
        paths.pages,
        paths.helper,
        paths.engine_genesis,
        paths.blocks,
        end_height,
    )
    .map_err(|_| WalletError::History)?;
    let mut engine = IndexedStore::stage_joint_fresh(&indexed, head)?;
    let store = if engine.metadata()?.is_empty() {
        WalletStore::stage_fresh(engine, *seed, genesis, next_receiver)?
    } else {
        let mut store = WalletStore::from_joint_engine(engine)?;
        if store.seed_copy()?.as_slice() != seed.as_slice()
            || store.metadata()?.next_receiver != next_receiver
        {
            return Err(WalletError::RecoveryGuarded);
        }
        store
    };
    WalletV2::initialize_current(store, genesis, completed, paths.pages)
}

/// Reopen uses the same keyring, identity, selected head and encrypted history.
/// No initialization fallback or missing-history reset is permitted.
pub(crate) fn reopen(
    wallet_dir: &Path,
    keyring_dir: &Path,
    genesis: &ApplicationGenesis,
    pages: &Path,
) -> Result<(WalletV2, VerifiedIncremental)> {
    let indexed = wallet_dir.join("indexed-objects-v2");
    let identity_path = keyring_dir.join("llwr-wallet-id");
    let identity = crate::secret_store::read_private(&identity_path, 32)?;
    let wallet_identity: Id = identity.try_into().map_err(|_| WalletError::Artifact)?;
    let context = genesis.ledger().context();
    let head = OpenedJointHead::open(
        keyring_dir,
        &indexed.join("objects"),
        Context {
            network: context.network,
            config: context.config,
            genesis: genesis.ledger().genesis_hash(),
            profile: context.profile,
        },
        wallet_identity,
    )
    .map_err(|_| WalletError::History)?;
    let store = WalletStore::open_joint(&indexed, head)?;
    let view = VerifiedIncremental::restore(genesis, store.joint_head()?, pages)
        .map_err(|_| WalletError::History)?;
    Ok((WalletV2::from_store(store), view))
}

pub(crate) fn advance(
    wallet: &mut WalletV2,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
) -> Result<VerifiedIncremental> {
    let completed = incremental::replay_suffix(
        genesis,
        wallet.store.joint_head()?,
        paths.pages,
        paths.helper,
        paths.engine_genesis,
        paths.blocks,
        end_height,
    )
    .map_err(|_| WalletError::History)?;
    advance_completed(wallet, genesis, completed, paths.pages)
}

fn replay_error_class(error: &cec_abci::observer::ReplayError) -> &'static str {
    use cec_abci::observer::ReplayError;
    match error {
        ReplayError::Native(_) => "NATIVE",
        ReplayError::Ledger(_) => "LEDGER",
        ReplayError::Evidence => "EVIDENCE",
        ReplayError::ProtectedState => "PROTECTED_STATE",
        ReplayError::PagedAttempt { .. } => "PAGED_ATTEMPT",
        ReplayError::Observed { source, .. } => replay_error_class(source),
    }
}

/// Selected-tail progression retains the caller's original absolute deadline.
/// Each turn selects a genuine verified prefix through the existing coherent
/// update; failure never turns a partial prefix into completion of the target.
pub(crate) fn advance_until(
    wallet: &mut WalletV2,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
    deadline: Instant,
) -> Result<VerifiedIncremental> {
    let head = wallet.store.joint_head().map_err(|error| {
        // WalletError Display is a closed, payload-free class, not Debug data.
        eprintln!("S23_RECIPIENT_HISTORY stage=BEGIN class={error} to={end_height}");
        error
    })?;
    let from = head.replay_height().map_err(|_| {
        eprintln!("S23_RECIPIENT_HISTORY stage=BEGIN class=PROTECTED_STATE to={end_height}");
        WalletError::History
    })?;
    let delta = end_height
        .checked_sub(from)
        .filter(|delta| (1..=crate::runtime_history::MAX_TURN).contains(delta))
        .ok_or_else(|| {
            eprintln!(
                "S23_RECIPIENT_HISTORY stage=BEGIN class=TURN_BOUND from={from} to={end_height}"
            );
            WalletError::History
        })?;
    if Instant::now() >= deadline {
        eprintln!(
            "S23_RECIPIENT_HISTORY stage=BEGIN class=DEADLINE from={from} to={end_height} delta={delta}"
        );
        return Err(WalletError::History);
    }
    let start = incremental::begin_suffix(genesis, head, paths.pages).map_err(|error| {
        let class = replay_error_class(&error);
        eprintln!("S23_RECIPIENT_HISTORY stage=BEGIN class={class} from={from} to={end_height} delta={delta}");
        WalletError::History
    })?;
    let completed = start
        .replay_with_cancel(
            genesis,
            paths.pages,
            paths.helper,
            paths.engine_genesis,
            paths.blocks,
            end_height,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .map_err(|error| {
            let class = replay_error_class(&error);
            eprintln!("S23_RECIPIENT_HISTORY stage=REPLAY class={class} from={from} to={end_height} delta={delta}");
            WalletError::History
        })?;
    if Instant::now() >= deadline {
        eprintln!(
            "S23_RECIPIENT_HISTORY stage=INSTALL class=DEADLINE from={from} to={end_height} delta={delta}"
        );
        return Err(WalletError::History);
    }
    advance_completed(wallet, genesis, completed, paths.pages).map_err(|error| {
        eprintln!("S23_RECIPIENT_HISTORY stage=INSTALL class={error} from={from} to={end_height} delta={delta}");
        error
    })
}

pub(crate) fn advance_completed(
    wallet: &mut WalletV2,
    genesis: &ApplicationGenesis,
    completed: CompletedReplay,
    pages: &Path,
) -> Result<VerifiedIncremental> {
    history_stage(
        "CHECK_COMPLETED",
        check_completed(&mut wallet.store, genesis, &completed),
    )?;
    history_stage("BEGIN_UPDATE", wallet.store.begin_coherent_update())?;
    if let Err(error) = stage_public_effects(&mut wallet.store, genesis, completed, pages) {
        #[cfg(all(test, feature = "pndr-send-candidate"))]
        {
            // Fixed classes only; retain the original stage failure even if
            // the conservative abort below must report an uncertain journal.
            let class = match error {
                WalletError::History => "TERMINAL_STAGE_HISTORY",
                WalletError::JournalRollback => "TERMINAL_STAGE_JOURNAL",
                WalletError::RecoveryGuarded => "TERMINAL_STAGE_GUARDED",
                WalletError::PersistenceUncertain => "TERMINAL_STAGE_PERSISTENCE",
                WalletError::Limit => "TERMINAL_STAGE_CAPACITY",
                WalletError::Io => "TERMINAL_STAGE_IO",
                WalletError::Permissions => "TERMINAL_STAGE_PERMISSIONS",
                WalletError::Artifact => "TERMINAL_STAGE_ARTIFACT",
                WalletError::NotSynchronized => "TERMINAL_STAGE_NOT_SYNCHRONIZED",
                WalletError::Busy => "TERMINAL_STAGE_BUSY",
                _ => "TERMINAL_STAGE_OTHER",
            };
            eprintln!("S17_NATIVE_TEST FAIL {class}");
        }
        // abort_coherent_update validates the actual selected head; an uncertain
        // publication stays a hard failure and cannot be reported as rollback.
        return finish_failed_update(error, wallet.store.abort_coherent_update());
    }
    history_stage(
        "VIEW_RESTORE",
        VerifiedIncremental::restore(genesis, wallet.store.joint_head()?, pages)
            .map_err(|_| WalletError::History),
    )
}

fn finish_failed_update<T>(primary: WalletError, abort: Result<()>) -> Result<T> {
    // Record both outcomes; an uncertain abort retains its existing error
    // precedence. It is never interpreted as a successful rollback.
    crate::indexed_store::history_failure("PRIMARY", &primary);
    history_stage("ABORT", abort).map_err(|_| WalletError::JournalRollback)?;
    Err(primary)
}

#[cfg(test)]
#[test]
fn inclusion_secondary_abort_preserves_fail_closed_precedence() {
    assert!(matches!(
        finish_failed_update::<()>(WalletError::Io, Err(WalletError::PersistenceUncertain)),
        Err(WalletError::JournalRollback)
    ));
    assert!(matches!(
        finish_failed_update::<()>(WalletError::Io, Ok(())),
        Err(WalletError::Io)
    ));
}

/// Resume the exact already durable unselected history publication. The target
/// fixes only the checkpoint to verify; it supplies no replay authority. Normal
/// staging must reproduce every candidate private row and metadata byte.
#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) fn resume_retained_history(
    wallet: &mut WalletV2,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    target: crate::indexed_store::RetainedHistoryCandidate,
    deadline: std::time::Instant,
) -> Result<VerifiedIncremental> {
    let end_height = target.height();
    // Arm only after the original current writer check. Any failure, including
    // replay, staging or publication uncertainty, removes the one-shot DATA.
    history_stage(
        "ARM_CURRENT",
        crate::wallet_store::pndr_recovery::arm_exact_history_resume(&mut wallet.store, target),
    )?;
    let result = (|| {
        // Preserve the ordinary replay's 30-minute child ceiling, additionally
        // capped by this continuation's original absolute parent deadline.
        let deadline =
            deadline.min(std::time::Instant::now() + std::time::Duration::from_secs(30 * 60));
        let start = history_stage(
            "REPLAY_START",
            incremental::begin_suffix(genesis, wallet.store.joint_head()?, paths.pages)
                .map_err(|_| WalletError::History),
        )?;
        let completed = history_stage(
            "SIGNED_REPLAY",
            start
                .replay_with_cancel(
                    genesis,
                    paths.pages,
                    paths.helper,
                    paths.engine_genesis,
                    paths.blocks,
                    end_height,
                    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    deadline,
                )
                .map_err(|_| WalletError::History),
        )?;
        advance_completed(wallet, genesis, completed, paths.pages)
    })();
    let unconsumed =
        crate::wallet_store::pndr_recovery::disarm_exact_history_resume(&mut wallet.store);
    match result {
        Ok(_) if unconsumed => Err(WalletError::JournalRollback),
        other => other,
    }
}

fn check_completed(
    store: &mut WalletStore,
    genesis: &ApplicationGenesis,
    completed: &CompletedReplay,
) -> Result<()> {
    check_completed_metadata(store, genesis, completed)?;
    let head = store.joint_head()?;
    match completed.source_public_record_hash() {
        Some(source)
            if head
                .public_record_hash()
                .map_err(|_| WalletError::History)?
                == source => {}
        None if head.selection_hash().map_err(|_| WalletError::History)?
            == completed.source_selection_hash() => {}
        _ => return Err(WalletError::JournalRollback),
    }
    Ok(())
}

/// Consume an independently checked genuine replay for the exact retained
/// candidate. This does not create replay authority from retained DATA. The
/// ordinary source/metadata and complete private-equality gates remain in
/// `advance_completed`; the caller can inspect inclusion before any staging.
#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) fn resume_retained_history_completed(
    wallet: &mut WalletV2,
    genesis: &ApplicationGenesis,
    pages: &Path,
    target: crate::indexed_store::RetainedHistoryCandidate,
    completed: CompletedReplay,
    deadline: std::time::Instant,
) -> Result<VerifiedIncremental> {
    if std::time::Instant::now() >= deadline || target.height() != completed.height() {
        return Err(WalletError::History);
    }
    check_completed(&mut wallet.store, genesis, &completed)?;
    history_stage(
        "ARM_CURRENT",
        crate::wallet_store::pndr_recovery::arm_exact_history_resume(&mut wallet.store, target),
    )?;
    let result = advance_completed(wallet, genesis, completed, pages);
    let unconsumed =
        crate::wallet_store::pndr_recovery::disarm_exact_history_resume(&mut wallet.store);
    match result {
        Ok(_) if unconsumed => Err(WalletError::JournalRollback),
        other => other,
    }
}

fn check_completed_metadata(
    store: &mut WalletStore,
    genesis: &ApplicationGenesis,
    completed: &CompletedReplay,
) -> Result<()> {
    if !genesis.ledger().descriptor().is_pndr_public_candidate()
        || completed.context() != genesis.ledger().context()
        || completed.genesis_hash() != genesis.ledger().genesis_hash()
        || !completed.network_descriptor().is_pndr_public_candidate()
        || completed.swap_release_count() != 0
    {
        return Err(WalletError::Network);
    }
    let meta = store.metadata()?;
    let binding = meta.binding.as_ref().ok_or(WalletError::NotSynchronized)?;
    if meta.network != completed.context().network
        || meta.profile != completed.context().profile
        || binding.config != completed.context().config
        || binding.genesis != completed.genesis_hash()
        || binding.fee != completed.network_descriptor().fee()
        || meta.recovery_v2
        || meta.public_scan_count > completed.payment_count()
        || meta.swap_scan_count != 0
    {
        return Err(WalletError::History);
    }
    Ok(())
}

fn stage_public_effects(
    store: &mut WalletStore,
    genesis: &ApplicationGenesis,
    mut completed: CompletedReplay,
    _pages: &Path,
) -> Result<()> {
    history_stage(
        "CHECK_COMPLETED",
        check_completed(store, genesis, &completed),
    )?;
    completed = stage_public_effect_rows(store, genesis, completed)?;
    // Existing floor validation and the real native candidate publication fence
    // remain mandatory even for an empty suffix.
    history_stage("SELECT_COMPLETED", store.select_completed_scan(completed))?;
    Ok(())
}

fn stage_public_effect_rows(
    store: &mut WalletStore,
    genesis: &ApplicationGenesis,
    mut completed: CompletedReplay,
) -> Result<CompletedReplay> {
    check_completed_metadata(store, genesis, &completed)?;
    let start = store.metadata()?.public_scan_count;
    let context = completed.context();
    let payment_context = PaymentContext {
        network_id: context.network,
        config_hash: context.config,
        profile_id: context.profile,
        fee: completed.network_descriptor().fee(),
    };
    let crypto = genesis.crypto();
    let genesis_hash = completed.genesis_hash();
    let profile = completed.network_descriptor().payment_profile();
    for index in start..completed.payment_count() {
        let row = completed.payment(index).map_err(|_| WalletError::History)?;
        let anchor = crypto
            .selected_anchor_hint(&row.payment, &payment_context, &genesis_hash, profile)
            .map_err(|_| WalletError::Crypto)?;
        if !completed
            .accepted_root(&anchor)
            .map_err(|_| WalletError::History)?
        {
            return Err(WalletError::History);
        }
        struct SelectedRoot(Id);
        impl RootMembership for SelectedRoot {
            fn contains_root(&self, root: &Id) -> bool {
                self.0 == *root
            }
        }
        let payment = crypto
            .verify_checked_payment(
                &row.payment,
                &payment_context,
                &genesis_hash,
                &SelectedRoot(anchor),
                profile,
            )
            .map_err(|_| WalletError::Crypto)?;
        if *payment.tx_id() != row.tx
            || completed
                .applied(&row.tx)
                .map_err(|_| WalletError::History)?
                != Some((row.height, row.index))
        {
            return Err(WalletError::History);
        }
        for (slot, cmx) in payment.commitments().iter().enumerate() {
            let position = row
                .first_position
                .checked_add(slot as u64)
                .ok_or(WalletError::Arithmetic)?;
            if completed
                .commitment(position)
                .map_err(|_| WalletError::History)?
                != *cmx
            {
                return Err(WalletError::History);
            }
        }
        for nf in payment.nullifiers() {
            if completed.spend(nf).map_err(|_| WalletError::History)? != Some(row.tx) {
                return Err(WalletError::History);
            }
        }
        history_stage(
            "PAYMENT_POSITION",
            store.stage_payment_position(
                row.tx,
                &PaymentPositionData {
                    global_index: index,
                    height: row.height,
                    index: row.index,
                    first_position: row.first_position,
                },
            ),
        )?;
        // Genuine public spends remove availability only. Existing reservations,
        // intents and permanent note history are never cleared or reconstructed.
        history_stage(
            "SCAN_CHUNK",
            store.stage_scan_chunk(
                &[],
                payment.nullifiers(),
                index.checked_add(1).ok_or(WalletError::Arithmetic)?,
            ),
        )?;
    }
    Ok(completed)
}

/// Supported prospective recovery. Signed public history and compatible public
/// page repositories are required retained dependencies, not serialized permits.
#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) fn reopen_publication_with_history(
    indexed: &Path,
    keyring: &Path,
    wallet: Id,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
) -> Result<(WalletV2, VerifiedIncremental)> {
    reopen_publication_with_history_inner(indexed, keyring, wallet, genesis, paths, authority, None)
}

/// Same retained-publication recovery with the caller's existing absolute
/// deadline. The signed replay and subsequent exact publication cannot obtain
/// a fresh default wait merely because the owner resumed at this boundary.
#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) fn reopen_publication_with_history_until(
    indexed: &Path,
    keyring: &Path,
    wallet: Id,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
    deadline: Instant,
) -> Result<(WalletV2, VerifiedIncremental)> {
    history_recovery_deadline(Some(deadline))?;
    let _scope = cec_abci::pndr_transport::request_deadline_scope(deadline);
    reopen_publication_with_history_inner(
        indexed,
        keyring,
        wallet,
        genesis,
        paths,
        authority,
        Some(deadline),
    )
}

#[cfg(feature = "pndr-recovery-candidate")]
fn history_recovery_deadline(deadline: Option<Instant>) -> Result<()> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(WalletError::History);
    }
    Ok(())
}

#[cfg(feature = "pndr-recovery-candidate")]
fn reopen_publication_with_history_inner(
    indexed: &Path,
    keyring: &Path,
    wallet: Id,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
    deadline: Option<Instant>,
) -> Result<(WalletV2, VerifiedIncremental)> {
    history_recovery_deadline(deadline)?;
    let c = genesis.ledger().context();
    let context = Context {
        network: c.network,
        config: c.config,
        genesis: genesis.ledger().genesis_hash(),
        profile: c.profile,
    };
    match OpenedJointHead::open_publication(
        keyring,
        &indexed.join("objects"),
        context.clone(),
        wallet,
        authority.clone(),
    ) {
        Ok(head) => {
            let store = WalletStore::open_joint(indexed, head)?;
            let view = VerifiedIncremental::restore(genesis, store.joint_head()?, paths.pages)
                .map_err(|_| WalletError::History)?;
            history_recovery_deadline(deadline)?;
            return Ok((WalletV2::from_store(store), view));
        }
        Err(cec_abci::joint_head::Error::Stale | cec_abci::joint_head::Error::Poisoned) => (),
        Err(_) => return Err(WalletError::JournalRollback),
    }
    history_recovery_deadline(deadline)?;
    let recovery = cec_abci::joint_head::OpenedHistoryRecovery::open(
        keyring,
        &indexed.join("objects"),
        context.clone(),
        wallet,
        authority,
    )
    .map_err(|_| WalletError::JournalRollback)?;
    let parent = recovery
        .parent_snapshot()
        .map_err(|_| WalletError::JournalRollback)?;
    let target = recovery
        .target_snapshot()
        .map_err(|_| WalletError::JournalRollback)?;
    let (overlay, target_reader) = IndexedStore::history_overlay_pair(&recovery)?;
    let mut store = WalletStore::history_overlay_store(overlay)?;
    history_recovery_deadline(deadline)?;
    let start = incremental::begin_history_recovery(genesis, &recovery, paths.pages)
        .map_err(|_| WalletError::History)?;
    let completed = match deadline {
        Some(deadline) => start.replay_with_cancel(
            genesis,
            paths.pages,
            paths.helper,
            paths.engine_genesis,
            paths.blocks,
            target.height,
            Arc::new(AtomicBool::new(false)),
            deadline,
        ),
        None => start.replay(
            genesis,
            paths.pages,
            paths.helper,
            paths.engine_genesis,
            paths.blocks,
            target.height,
        ),
    }
    .map_err(|_| WalletError::History)?;
    history_recovery_deadline(deadline)?;
    if completed.source_selection_hash() != <Id>::from(Sha256::digest(&parent.selected_head))
        || completed.height() != target.height
    {
        return Err(WalletError::JournalRollback);
    }
    let mut completed = stage_public_effect_rows(&mut store, genesis, completed)?;
    store.finish_history_overlay(&mut completed, target_reader, &context, wallet)?;
    history_recovery_deadline(deadline)?;
    let head = recovery
        .finish(completed)
        .map_err(|_| WalletError::JournalRollback)?;
    let store = WalletStore::open_joint(indexed, head)?;
    let view = VerifiedIncremental::restore(genesis, store.joint_head()?, paths.pages)
        .map_err(|_| WalletError::History)?;
    history_recovery_deadline(deadline)?;
    Ok((WalletV2::from_store(store), view))
}

/// Negative fixture path only: actual authenticated recovery scope, genuine
/// native/common replay and private overlay comparison precede unchanged finish.
#[cfg(all(
    test,
    feature = "pndr-recovery-candidate",
    feature = "local-fault-tests"
))]
pub(crate) fn qualification_history_layout_refused(
    indexed: &Path,
    keyring: &Path,
    wallet: Id,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    authority: Arc<cec_abci::pndr_publication::Authority>,
    layout: incremental::QualificationHistoryLayout,
    reject_before_replay: bool,
) -> Result<()> {
    let deadline = Instant::now() + std::time::Duration::from_secs(120);
    let _scope = cec_abci::pndr_transport::request_deadline_scope(deadline);
    let c = genesis.ledger().context();
    let context = Context {
        network: c.network,
        config: c.config,
        profile: c.profile,
        genesis: genesis.ledger().genesis_hash(),
    };
    let recovery = cec_abci::joint_head::OpenedHistoryRecovery::open(
        keyring,
        &indexed.join("objects"),
        context.clone(),
        wallet,
        authority,
    )
    .map_err(|_| WalletError::JournalRollback)?;
    let target = recovery
        .target_snapshot()
        .map_err(|_| WalletError::JournalRollback)?;
    let parent = recovery
        .parent_snapshot()
        .map_err(|_| WalletError::JournalRollback)?;
    let target_descriptor = target
        .metadata_objects
        .iter()
        .find_map(|(_, bytes)| cec_ledger::paged_state::PagedStateDescriptor::decode(bytes).ok())
        .ok_or(WalletError::Artifact)?;
    let start =
        incremental::qualification_history_wrong_layout(genesis, &recovery, paths.pages, layout);
    if reject_before_replay {
        return match start {
            Err(cec_abci::observer::ReplayError::Ledger(
                cec_ledger::LedgerError::PublicStateCorrupt,
            )) => Ok(()),
            _ => Err(WalletError::Artifact),
        };
    }
    let completed = start
        .map_err(|_| WalletError::History)?
        .replay_with_cancel(
            genesis,
            paths.pages,
            paths.helper,
            paths.engine_genesis,
            paths.blocks,
            target.height,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| WalletError::History)?;
    if completed.source_selection_hash() != <Id>::from(Sha256::digest(&parent.selected_head))
        || completed.height() != target.height
        || completed.app_hash() != target_descriptor.state_hash()
    {
        return Err(WalletError::History);
    }
    let (overlay, target_reader) = IndexedStore::history_overlay_pair(&recovery)?;
    let mut store = WalletStore::history_overlay_store(overlay)?;
    let mut completed = stage_public_effect_rows(&mut store, genesis, completed)?;
    store.finish_history_overlay(&mut completed, target_reader, &context, wallet)?;
    match recovery.finish(completed) {
        Err(cec_abci::joint_head::Error::Corrupt) => Ok(()),
        _ => Err(WalletError::Artifact),
    }
}

#[cfg(all(test, feature = "pndr-recovery-candidate"))]
#[test]
fn history_recovery_keeps_supplied_absolute_deadline() {
    let expired = Instant::now()
        .checked_sub(std::time::Duration::from_millis(1))
        .unwrap();
    assert!(matches!(
        history_recovery_deadline(Some(expired)),
        Err(WalletError::History)
    ));
    assert!(history_recovery_deadline(None).is_ok());
    let active = Instant::now() + std::time::Duration::from_secs(60);
    assert!(history_recovery_deadline(Some(active)).is_ok());
    // Rechecking a failed original bound never manufactures a fresh wait.
    assert!(matches!(
        history_recovery_deadline(Some(expired)),
        Err(WalletError::History)
    ));
}
