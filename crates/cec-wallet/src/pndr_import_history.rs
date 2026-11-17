//! Authenticated current NAM history initialization and progression. Public
//! effects join the protected current state; owned private note import remains
//! a separate checked boundary.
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

// The current note importer is a compile-time capability. Missing it cannot
// create a partially funded wallet or select an alternative monetary reader.
fn require_nam_import() -> Result<()> {
    if cfg!(feature = "pndr-note-import-candidate") {
        Ok(())
    } else {
        Err(WalletError::Network)
    }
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
    create_fresh_inner(wallet_dir, keyring_dir, seed, genesis, paths, end_height)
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
    create_or_resume_fresh_enrollment_material(
        wallet_dir,
        keyring_dir,
        seed,
        genesis,
        paths,
        end_height,
        None,
    )
}

/// S01 trusted custody adapter over the same actual enrollment/replay engine.
#[allow(dead_code)]
pub(crate) fn create_or_resume_fresh_enrollment_with_identity(
    wallet_dir: &Path,
    keyring_dir: &Path,
    seed: Zeroizing<[u8; 32]>,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
    identity: &age::x25519::Identity,
) -> Result<(WalletV2, VerifiedIncremental)> {
    create_or_resume_fresh_enrollment_material(
        wallet_dir,
        keyring_dir,
        seed,
        genesis,
        paths,
        end_height,
        Some(identity),
    )
}

fn create_or_resume_fresh_enrollment_material(
    wallet_dir: &Path,
    keyring_dir: &Path,
    seed: Zeroizing<[u8; 32]>,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
    identity: Option<&age::x25519::Identity>,
) -> Result<(WalletV2, VerifiedIncremental)> {
    require_nam_import()?;
    if end_height > i64::MAX as u64 {
        return Err(WalletError::Limit);
    }

    let descriptor = genesis.ledger().descriptor();
    if genesis.ledger().height() != 0 {
        return Err(WalletError::Network);
    }
    let context = genesis.ledger().context();
    let binding = Context {
        network: context.network,
        config: context.config,
        genesis: genesis.ledger().genesis_hash(),
        profile: context.profile,
    };
    let raw =
        crate::financial_custody::initialization_bytes(&seed, &binding, genesis.engine_sha256())?;
    if let Some(identity) = identity {
        crate::secret_store::prepare_initial_with_identity(
            wallet_dir,
            keyring_dir,
            &raw,
            identity,
        )?;
    } else {
        preflight_existing_initial_context(wallet_dir, keyring_dir, &binding, true)?;
        crate::secret_store::prepare_initial(wallet_dir, keyring_dir, &raw)?;
    }
    let wallet_identity = crate::secret_store::initial_wallet_identity(keyring_dir)?;
    let indexed = wallet_dir.join("indexed-objects-v2");
    let retained_selection = fs::symlink_metadata(keyring_dir.join("current-head")).is_ok();
    for dir in [indexed.clone(), indexed.join("objects")] {
        match fs::symlink_metadata(&dir) {
            Ok(_) => crate::secret_store::private_dir(&dir)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Both directories precede the first selector. Their later loss
                // cannot be repaired by creating an empty financial allocation.
                if retained_selection {
                    return Err(WalletError::JournalRollback);
                }
                crate::secret_store::create_private_dir(&dir)?;
            }
            Err(_) => return Err(WalletError::Io),
        }
    }
    let current = crate::secret_store::read_private(&keyring_dir.join("current-head"), 4096);
    let create_initial = !current
        .as_ref()
        .is_ok_and(|bytes| bytes.starts_with(b"CEC-WALLET-JOINT-HEAD-v2\n"));
    let head = if let Some(identity) = identity {
        crate::financial_custody::open_joint_head(
            wallet_dir,
            keyring_dir,
            binding,
            wallet_identity,
            identity,
            create_initial,
            None,
        )?
    } else {
        if !create_initial {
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
        .map_err(|_| WalletError::JournalRollback)?
    };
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
            let mut engine = IndexedStore::stage_joint_fresh(&indexed, head)?;
            let mut store = if engine.metadata()?.is_empty() {
                WalletStore::stage_fresh(engine, *seed, genesis)?
            } else {
                let mut store = WalletStore::from_joint_engine(engine)?;
                if store.seed_copy()?.as_slice() != seed.as_slice() {
                    return Err(WalletError::RecoveryGuarded);
                }
                store
            };
            store.begin_initial_scan()?;
            stage_nam_genesis_notes(&mut store, genesis, &mut completed)?;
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
    create_fresh_inner(wallet_dir, keyring_dir, seed, genesis, paths, end_height)
}

/// The same fresh initializer under the caller's existing absolute deadline.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn create_fresh_local_network_until(
    wallet_dir: &Path,
    keyring_dir: &Path,
    seed: Zeroizing<[u8; 32]>,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<(WalletV2, VerifiedIncremental)> {
    create_fresh_inner_with_control(
        wallet_dir,
        keyring_dir,
        seed,
        genesis,
        paths,
        end_height,
        Some((cancel, deadline)),
    )
}

/// Test-only adapter using the same current genesis discovery and public-effects
/// staging as fresh owner enrollment. No selected-head check is substituted.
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
    require_nam_import()?;
    let descriptor = genesis.ledger().descriptor();
    if genesis.ledger().height() != 0 {
        return Err(WalletError::Network);
    }
    store.begin_initial_scan()?;
    stage_nam_genesis_notes(&mut store, genesis, &mut completed)?;
    stage_public_effects(&mut store, genesis, completed, pages)?;
    let wallet = WalletV2::from_store(store);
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
) -> Result<(WalletV2, VerifiedIncremental)> {
    create_fresh_inner_with_control(
        wallet_dir,
        keyring_dir,
        seed,
        genesis,
        paths,
        end_height,
        None,
    )
}

/// Disposable receipt fixtures may retain their actual privately received
/// openings before the ordinary completed-replay selection audits them. The
/// callback cannot manufacture the opaque public completion or skip its audit.
#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-recovery-candidate"
))]
pub(crate) fn qualification_initialize_pndr_with_private(
    mut store: WalletStore,
    genesis: &ApplicationGenesis,
    mut completed: CompletedReplay,
    pages: &Path,
    private: impl FnOnce(&mut WalletStore, &mut CompletedReplay) -> Result<()>,
) -> Result<WalletV2> {
    require_nam_import()?;
    if genesis.ledger().height() != 0 {
        return Err(WalletError::Network);
    }
    store.begin_initial_scan()?;
    stage_nam_genesis_notes(&mut store, genesis, &mut completed)?;
    private(&mut store, &mut completed)?;
    stage_public_effects(&mut store, genesis, completed, pages)?;
    let wallet = WalletV2::from_store(store);
    VerifiedIncremental::restore(genesis, wallet.store.joint_head()?, pages)
        .map_err(|_| WalletError::History)?;
    Ok(wallet)
}

fn create_fresh_inner_with_control(
    wallet_dir: &Path,
    keyring_dir: &Path,
    seed: Zeroizing<[u8; 32]>,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
    control: Option<(Arc<AtomicBool>, Instant)>,
) -> Result<(WalletV2, VerifiedIncremental)> {
    require_nam_import()?;
    if end_height > i64::MAX as u64 {
        return Err(WalletError::Limit);
    }

    let descriptor = genesis.ledger().descriptor();
    if genesis.ledger().height() != 0 {
        return Err(WalletError::Network);
    }
    let context = genesis.ledger().context();
    let binding = Context {
        network: context.network,
        config: context.config,
        genesis: genesis.ledger().genesis_hash(),
        profile: context.profile,
    };
    let raw =
        crate::financial_custody::initialization_bytes(&seed, &binding, genesis.engine_sha256())?;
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
    let mut completed = match control {
        Some((cancel, deadline)) => incremental::bootstrap_with_cancel(
            genesis,
            &head,
            paths.pages,
            paths.helper,
            paths.engine_genesis,
            paths.blocks,
            end_height,
            cancel,
            deadline,
        ),
        None => incremental::bootstrap(
            genesis,
            &head,
            paths.pages,
            paths.helper,
            paths.engine_genesis,
            paths.blocks,
            end_height,
        ),
    }
    .map_err(|_| WalletError::History)?;
    let engine = IndexedStore::stage_joint_fresh(&indexed, head)?;
    let mut store = WalletStore::stage_fresh(engine, *seed, genesis)?;
    store.begin_initial_scan()?;
    // Genesis allocations are current public initialization, not inserted balances.
    // Discover all allocations actually owned by this current spending key.
    stage_nam_genesis_notes(&mut store, genesis, &mut completed)?;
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
pub(crate) fn reopen(
    wallet_dir: &Path,
    keyring_dir: &Path,
    genesis: &ApplicationGenesis,
    pages: &Path,
) -> Result<(WalletV2, VerifiedIncremental)> {
    reopen_material(wallet_dir, keyring_dir, genesis, pages, None)
}

pub(crate) fn reopen_with_identity(
    wallet_dir: &Path,
    keyring_dir: &Path,
    genesis: &ApplicationGenesis,
    pages: &Path,
    identity: &age::x25519::Identity,
) -> Result<(WalletV2, VerifiedIncremental)> {
    reopen_material(wallet_dir, keyring_dir, genesis, pages, Some(identity))
}

fn reopen_material(
    wallet_dir: &Path,
    keyring_dir: &Path,
    genesis: &ApplicationGenesis,
    pages: &Path,
    identity: Option<&age::x25519::Identity>,
) -> Result<(WalletV2, VerifiedIncremental)> {
    let indexed = wallet_dir.join("indexed-objects-v2");
    let identity_path = keyring_dir.join("llwr-wallet-id");
    let retained_wallet_id = crate::secret_store::read_private(&identity_path, 32)?;
    let wallet_identity: Id = retained_wallet_id
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    let context = genesis.ledger().context();
    let binding = Context {
        network: context.network,
        config: context.config,
        genesis: genesis.ledger().genesis_hash(),
        profile: context.profile,
    };
    let head = match identity {
        Some(identity) => crate::financial_custody::open_joint_head(
            wallet_dir,
            keyring_dir,
            binding,
            wallet_identity,
            identity,
            false,
            None,
        )?,
        None => OpenedJointHead::open(
            keyring_dir,
            &indexed.join("objects"),
            binding,
            wallet_identity,
        )
        .map_err(|_| WalletError::History)?,
    };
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
        ReplayError::Halted => "HALTED",
        ReplayError::PagedAttempt { .. } => "PAGED_ATTEMPT",
        ReplayError::Observed { source, .. } => replay_error_class(source),
    }
}

/// Selected-tail progression retains the caller's original absolute deadline.
/// Each turn selects a genuine verified prefix through the existing coherent
/// update; failure never turns a partial prefix into completion of the target.
/// Authenticate public DATA under a held exact protected base. The callback
/// supplies only an untrusted finite target; the existing observer/evaluator
/// verifies every suffix byte. No private staging/selection/publication occurs.
pub(crate) fn observe_with(
    wallet: &WalletV2,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    deadline: Instant,
    fetch: impl FnOnce(u64, Instant) -> Result<u64>,
) -> Result<incremental::ObservedIncremental> {
    if Instant::now() >= deadline {
        return Err(WalletError::History);
    }
    let began = Instant::now();
    let (start, lease) =
        incremental::begin_observation_suffix(genesis, wallet.store.joint_head()?, paths.pages)
            .map_err(|_| WalletError::History)?;
    let from = lease.source_height();
    eprintln!(
        "SWAP_ABORT_PUBLIC stage=Base elapsed_us={} from={from}",
        began.elapsed().as_micros()
    );
    let began = Instant::now();
    let fetched = fetch(from, deadline);
    lease.check_current().map_err(|_| WalletError::History)?;
    let target = fetched?;
    if Instant::now() >= deadline || !observation_target_in_turn(from, target) {
        return Err(WalletError::History);
    }
    eprintln!(
        "SWAP_ABORT_PUBLIC stage=Fetch elapsed_us={} from={from} target={target}",
        began.elapsed().as_micros()
    );
    let began = Instant::now();
    let replay = start.replay_with_cancel(
        genesis,
        paths.pages,
        paths.helper,
        paths.engine_genesis,
        paths.blocks,
        target,
        Arc::new(AtomicBool::new(false)),
        deadline,
    );
    // A failed or cancelled worker does not excuse a changed source lease.
    lease.check_current().map_err(|_| WalletError::History)?;
    let completed = replay.map_err(|_| WalletError::History)?;
    let work = completed.work();
    eprintln!(
        "SWAP_ABORT_PUBLIC stage=Replay elapsed_us={} blocks={} native_files={} native_bytes={} proof_checks={} authorization_checks={} history_counters_complete={}",
        began.elapsed().as_micros(),
        target - from,
        work.native_files,
        work.native_bytes,
        work.proof_checks,
        work.authorization_checks,
        work.history_counters_complete
    );
    if Instant::now() >= deadline {
        return Err(WalletError::History);
    }
    let began = Instant::now();
    let observed = completed
        .observe_after_successor(
            lease,
            genesis,
            paths.pages,
            paths.helper,
            paths.engine_genesis,
            paths.blocks,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| WalletError::History)?;
    let successor = observed.successor_work();
    eprintln!(
        "SWAP_ABORT_PUBLIC stage=SignedSuccessor elapsed_us={} height={} native_files={} native_bytes={} proof_checks={} authorization_checks={}",
        began.elapsed().as_micros(),
        observed.successor_height(),
        successor.native_files,
        successor.native_bytes,
        successor.proof_checks,
        successor.authorization_checks
    );
    let aggregate = |rows: &[cec_ledger::page_store::Work]| {
        serde_json::json!({
            "object_reads":rows.iter().map(|w| w.object_reads).sum::<u64>(),
            "object_writes":rows.iter().map(|w| w.object_writes).sum::<u64>(),
            "bytes_read":rows.iter().map(|w| w.bytes_read).sum::<u64>(),
            "bytes_written":rows.iter().map(|w| w.bytes_written).sum::<u64>(),
            "syncs":rows.iter().map(|w| w.syncs).sum::<u64>()
        })
    };
    eprintln!(
        "SWAP_ABORT_PUBLIC stage=PublicCow evidence={}",
        serde_json::json!({
            "from_height":from,"target_height":target,"successor_height":observed.successor_height(),
            "target_indexes":aggregate(&observed.index_work()),
            "successor_indexes":aggregate(observed.successor_index_work()),
            "target_evidence":aggregate(&[observed.evidence_work()]),
            "successor_evidence":aggregate(&[observed.successor_evidence_work()]),
            "scope":"public page-store logical work; excludes captured inputs and download cache"
        })
    );
    observed.check_current().map_err(|_| WalletError::History)?;
    Ok(observed)
}

fn observation_target_in_turn(from: u64, target: u64) -> bool {
    target
        .checked_sub(from)
        .is_some_and(|delta| delta < crate::runtime_history::MAX_TURN)
        && target.checked_add(1).is_some()
}

#[cfg(test)]
#[test]
fn public_observation_turn_reserves_signed_successor() {
    assert!(observation_target_in_turn(7, 7));
    assert!(observation_target_in_turn(7, 7 + 2047));
    assert!(!observation_target_in_turn(7, 7 + 2048));
    assert!(!observation_target_in_turn(7, 6));
    assert!(!observation_target_in_turn(u64::MAX, u64::MAX));
}

pub(crate) fn advance_until(
    wallet: &mut WalletV2,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
    deadline: Instant,
) -> Result<VerifiedIncremental> {
    advance_until_checked(wallet, genesis, paths, end_height, deadline, &|_| Ok(()))
}

/// The native caller may impose an additional sealed target check. It runs on
/// the genuine completion before any public effects or coherent selection.
pub(crate) fn advance_until_checked(
    wallet: &mut WalletV2,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    end_height: u64,
    deadline: Instant,
    check: &dyn Fn(&CompletedReplay) -> Result<()>,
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
    check(&completed)?;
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
    if let Err(error) = history_stage(
        "STAGE_PUBLIC_EFFECTS",
        stage_public_effects(&mut wallet.store, genesis, completed, pages),
    ) {
        // abort_coherent_update validates the actual selected head; an uncertain
        // publication stays a hard failure and cannot be reported as rollback.
        return finish_failed_update(error, wallet.store.abort_coherent_update());
    }
    history_stage(
        "VIEW_RESTORE",
        VerifiedIncremental::restore(
            genesis,
            history_stage("VIEW_HEAD", wallet.store.joint_head())?,
            pages,
        )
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

/// Import only public allocations owned by the current secret and included at
/// their exact authenticated genesis append positions. Current spends remain
/// in public replay and are rechecked by the ordinary selector.
#[cfg(feature = "pndr-note-import-candidate")]
fn stage_nam_genesis_notes(
    store: &mut WalletStore,
    genesis: &ApplicationGenesis,
    completed: &mut CompletedReplay,
) -> Result<()> {
    use crate::wallet_store::{NamNoteData, pndr_import::ImportAssociation};
    let secret = crate::nam_spending_secret(&*store.seed_copy()?)?;
    let owner = cec_nam::note::FieldBytes::from_field(
        cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Note)?,
    );
    let current = genesis.ledger().descriptor().nam_genesis();
    let context = completed.context();
    for position in 0..current.commitments().len() {
        let opening = current.opening(position).map_err(|_| WalletError::Note)?;
        if opening.owner != owner {
            continue;
        }
        let commitment = opening.commitment().map_err(|_| WalletError::Note)?;
        let membership = completed
            .nam_witness(position as u64)
            .map_err(|_| WalletError::History)?;
        if completed
            .commitment(position as u64)
            .map_err(|_| WalletError::History)?
            != commitment.bytes()
            || membership.root(commitment).bytes() != completed.root()
        {
            return Err(WalletError::Note);
        }
        let nullifier = opening
            .nullifier(secret.field())
            .map_err(|_| WalletError::Note)?
            .bytes();
        let data = NamNoteData {
            origin: genesis.ledger().genesis_hash(),
            output_index: u16::try_from(position).map_err(|_| WalletError::Limit)?,
            nullifier,
            commitment: commitment.bytes(),
            opening: opening.encode().map_err(|_| WalletError::Note)?.to_vec(),
            internal: false,
            position: position as u64,
        };
        let association = ImportAssociation {
            request: None,
            network: context.network,
            genesis: genesis.ledger().genesis_hash(),
            profile: context.profile,
            tid: data.origin,
            output_index: data.output_index,
            commitment: data.commitment,
            nullifier,
            position: data.position,
            accepted_height: 0,
            accepted_state: genesis.ledger().state_hash(),
        };
        store.nam_stage_genesis_note(&data, &association)?;
    }
    Ok(())
}

#[cfg(not(feature = "pndr-note-import-candidate"))]
fn stage_nam_genesis_notes(
    _store: &mut WalletStore,
    _genesis: &ApplicationGenesis,
    _completed: &mut CompletedReplay,
) -> Result<()> {
    Err(WalletError::Network)
}

fn check_completed_metadata(
    store: &mut WalletStore,
    genesis: &ApplicationGenesis,
    completed: &CompletedReplay,
) -> Result<()> {
    if completed.context() != genesis.ledger().context()
        || completed.genesis_hash() != genesis.ledger().genesis_hash()
    {
        return Err(WalletError::Network);
    }
    let meta = store.metadata()?;
    let binding = meta.binding.as_ref().ok_or(WalletError::NotSynchronized)?;
    if meta.network != completed.context().network
        || meta.profile != completed.context().profile
        || binding.config != completed.context().config
        || binding.genesis != completed.genesis_hash()
        || meta.public_scan_count > completed.payment_count()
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

/// A previously authenticated no-value B04 administrative control has no note
/// proof or private owner effects. This classification supplies no operator
/// authority: callers must first authenticate its historical row and inclusion.
/// The original admitted genesis, never a replayed descriptor or saved payload,
/// selects this current join; other profiles keep their existing refusals.
pub(crate) fn is_admitted_b04_public_control(
    admitted: &cec_ledger::NetworkDescriptor,
    payment: &cec_nam::operation::Candidate,
) -> bool {
    admitted.dpos_b04_local()
        && admitted.network_admission_allowed()
        && matches!(
            payment.body.kind,
            cec_nam::operation::Kind::DposAdmin { .. }
        )
        && payment.body.fee == 0
        && payment.body.nullifiers.is_empty()
        && payment.body.outputs.is_empty()
        && payment.proof.is_empty()
}

fn stage_public_effect_rows(
    store: &mut WalletStore,
    genesis: &ApplicationGenesis,
    mut completed: CompletedReplay,
) -> Result<CompletedReplay> {
    check_completed_metadata(store, genesis, &completed)?;
    let start = store.metadata()?.public_scan_count;
    let descriptor = completed.network_descriptor().clone();
    let verifier = crate::wallet_v2::native_verifier(&descriptor)?;
    for index in start..completed.payment_count() {
        let row = completed.payment(index).map_err(|_| WalletError::History)?;
        // CompletedReplay already authenticated the operation's authority at
        // its historical position. Bind the exact supported kind/context/ID
        // here without checking an old issuer against the final registry.
        let identity = row
            .checked_identity(&descriptor)
            .map_err(|_| WalletError::Crypto)?;
        let payment =
            cec_nam::operation::Candidate::decode(&row.payment).map_err(|_| WalletError::Crypto)?;
        if payment.body.needs_proof() {
            verifier
                .verify(&row.payment)
                .map_err(|_| WalletError::Crypto)?;
            if !completed
                .accepted_root(&payment.body.root.bytes())
                .map_err(|_| WalletError::History)?
            {
                return Err(WalletError::History);
            }
        } else if !matches!(
            payment.body.kind,
            cec_nam::operation::Kind::Register { .. } | cec_nam::operation::Kind::Rotate { .. }
        ) && !is_admitted_b04_public_control(genesis.ledger().descriptor(), &payment)
        {
            return Err(WalletError::Crypto);
        }
        if identity != row.tx
            || completed
                .applied(&row.tx)
                .map_err(|_| WalletError::History)?
                != Some((row.height, row.index))
        {
            return Err(WalletError::History);
        }
        for (slot, cmx) in payment.body.outputs.iter().enumerate() {
            let position = row
                .first_position
                .checked_add(slot as u64)
                .ok_or(WalletError::Arithmetic)?;
            if completed
                .commitment(position)
                .map_err(|_| WalletError::History)?
                != cmx.bytes()
            {
                return Err(WalletError::History);
            }
        }
        for nf in &payment.body.nullifiers {
            let nf = nf.bytes();
            if completed.spend(&nf).map_err(|_| WalletError::History)? != Some(row.tx) {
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
                &payment
                    .body
                    .nullifiers
                    .iter()
                    .map(|nf| nf.bytes())
                    .collect::<Vec<_>>(),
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
    reopen_publication_with_history_inner(
        indexed, keyring, wallet, genesis, paths, authority, None, None, None,
    )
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
        None,
        None,
    )
}

/// Exact retained-publication continuation with protected supplied custody.
#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) fn reopen_publication_with_history_until_with_identity(
    indexed: &Path,
    keyring: &Path,
    wallet: Id,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    authority: std::sync::Arc<cec_abci::pndr_publication::Authority>,
    deadline: Instant,
    identity: &age::x25519::Identity,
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
        Some(identity),
        None,
    )
}

#[cfg(feature = "pndr-recovery-candidate")]
struct B04NativeHistoryRecovery<'a> {
    guard: &'a cec_abci::pndr_publication::B06NativeUseGuard,
    completed: &'a dyn Fn(&cec_abci::incremental::CompletedReplay) -> Result<()>,
}

#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) fn reopen_b04_native_history_with_identity(
    indexed: &Path,
    keyring: &Path,
    wallet: Id,
    genesis: &ApplicationGenesis,
    paths: &HistoryPaths<'_>,
    authority: Arc<cec_abci::pndr_publication::Authority>,
    deadline: Instant,
    identity: &age::x25519::Identity,
    guard: &cec_abci::pndr_publication::B06NativeUseGuard,
    completed: &dyn Fn(&cec_abci::incremental::CompletedReplay) -> Result<()>,
) -> Result<(WalletV2, VerifiedIncremental)> {
    if !genesis.ledger().descriptor().dpos_b04_local()
        || !genesis.ledger().descriptor().network_admission_allowed()
        || keyring.as_os_str()
            != Path::new(cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT)
                .join("keyring")
                .as_os_str()
    {
        return Err(WalletError::RecoveryGuarded);
    }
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
        Some(identity),
        Some(B04NativeHistoryRecovery { guard, completed }),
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
fn history_reopen_joint_failure(stage: &'static str, error: &cec_abci::joint_head::Error) {
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        use cec_abci::joint_head::Error;
        let class = match error {
            Error::Io => "IO",
            Error::Permissions => "PERMISSIONS",
            Error::Busy => "BUSY",
            Error::Codec => "CODEC",
            Error::Limit => "LIMIT",
            Error::Foreign => "FOREIGN",
            Error::Stale => "STALE",
            Error::Corrupt => "CORRUPT",
            Error::InitializationRequired => "INITIALIZATION_REQUIRED",
            Error::Poisoned => "POISONED",
            Error::Unsupported => "UNSUPPORTED",
        };
        eprintln!("S23_HISTORY_REOPEN stage={stage} class={class}");
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    let _ = (stage, error);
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
    identity: Option<&age::x25519::Identity>,
    native_recovery: Option<B04NativeHistoryRecovery<'_>>,
) -> Result<(WalletV2, VerifiedIncremental)> {
    history_recovery_deadline(deadline)?;
    if native_recovery.is_some() && identity.is_none() {
        return Err(WalletError::RecoveryGuarded);
    }
    let c = genesis.ledger().context();
    let context = Context {
        network: c.network,
        config: c.config,
        genesis: genesis.ledger().genesis_hash(),
        profile: c.profile,
    };
    let opened = match identity {
        Some(identity) => OpenedJointHead::open_custodied(
            keyring,
            &indexed.join("objects"),
            context.clone(),
            wallet,
            identity.clone(),
            false,
            Some(authority.clone()),
            |selection, material| {
                crate::financial_custody::authenticate_selection(
                    indexed
                        .parent()
                        .ok_or(cec_abci::joint_head::Error::Corrupt)?,
                    keyring,
                    selection,
                    material,
                )
                .map_err(|_| cec_abci::joint_head::Error::Corrupt)
            },
        ),
        None => OpenedJointHead::open_publication(
            keyring,
            &indexed.join("objects"),
            context.clone(),
            wallet,
            authority.clone(),
        ),
    };
    match opened.inspect_err(|error| history_reopen_joint_failure("OPEN_PUBLICATION", error)) {
        Ok(head) => {
            let store = history_stage("OPEN_INDEX", WalletStore::open_joint(indexed, head))?;
            let view = history_stage(
                "OPEN_VIEW",
                VerifiedIncremental::restore(
                    genesis,
                    history_stage("OPEN_VIEW_HEAD", store.joint_head())?,
                    paths.pages,
                )
                .map_err(|_| WalletError::History),
            )?;
            history_recovery_deadline(deadline)?;
            return Ok((WalletV2::from_store(store), view));
        }
        Err(cec_abci::joint_head::Error::Stale | cec_abci::joint_head::Error::Poisoned) => (),
        Err(_) => return Err(WalletError::JournalRollback),
    }
    history_recovery_deadline(deadline)?;
    let recovery = match identity {
        Some(identity) if native_recovery.is_some() => {
            let native = native_recovery
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            cec_abci::joint_head::OpenedHistoryRecovery::open_b04_native_custodied(
                keyring,
                &indexed.join("objects"),
                context.clone(),
                wallet,
                identity.clone(),
                authority,
                native.guard,
                |selection, material| {
                    crate::financial_custody::authenticate_selection(
                        indexed
                            .parent()
                            .ok_or(cec_abci::joint_head::Error::Corrupt)?,
                        keyring,
                        selection,
                        material,
                    )
                    .map_err(|_| cec_abci::joint_head::Error::Corrupt)
                },
            )
            .inspect_err(|error| history_reopen_joint_failure("B04_RECOVERY_DATA", error))
        }
        Some(identity) => cec_abci::joint_head::OpenedHistoryRecovery::open_custodied(
            keyring,
            &indexed.join("objects"),
            context.clone(),
            wallet,
            identity.clone(),
            authority,
            |selection, material| {
                crate::financial_custody::authenticate_selection(
                    indexed
                        .parent()
                        .ok_or(cec_abci::joint_head::Error::Corrupt)?,
                    keyring,
                    selection,
                    material,
                )
                .map_err(|_| cec_abci::joint_head::Error::Corrupt)
            },
        ),
        None => cec_abci::joint_head::OpenedHistoryRecovery::open(
            keyring,
            &indexed.join("objects"),
            context.clone(),
            wallet,
            authority,
        ),
    }
    .inspect_err(|error| history_reopen_joint_failure("RECOVERY_OPEN", error))
    .map_err(|_| WalletError::JournalRollback)?;
    let parent = recovery
        .parent_snapshot()
        .inspect_err(|error| history_reopen_joint_failure("RECOVERY_PARENT", error))
        .map_err(|_| WalletError::JournalRollback)?;
    let target = recovery
        .target_snapshot()
        .inspect_err(|error| history_reopen_joint_failure("RECOVERY_TARGET", error))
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
    let compared = store.finish_history_overlay(&mut completed, target_reader, &context, wallet);
    if native_recovery.is_some() {
        history_stage("B04_RECOVERY_OVERLAY", compared)?;
    } else {
        compared?;
    }
    history_recovery_deadline(deadline)?;
    let head = match native_recovery {
        Some(native) => recovery
            .finish_b04_native(completed, native.guard, |completed| {
                (native.completed)(completed)
                    .map_err(|_| cec_abci::joint_head::Error::Stale)
                    .inspect_err(|error| history_reopen_joint_failure("B04_NATIVE_SEAL", error))
            })
            .inspect_err(|error| history_reopen_joint_failure("B04_EXACT_FINISH", error)),
        None => recovery.finish(completed),
    }
    .map_err(|error| {
        history_reopen_joint_failure("FINISH_PUBLICATION", &error);
        WalletError::JournalRollback
    })?;
    let store = WalletStore::open_joint(indexed, head)?;
    let view = VerifiedIncremental::restore(genesis, store.joint_head()?, paths.pages)
        .map_err(|_| WalletError::History)?;
    history_recovery_deadline(deadline)?;
    Ok((WalletV2::from_store(store), view))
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

/// Retained signed PUBLIC data only. The scratch identity owns no original
/// allocations and supplies no signing, spending, service or replay authority.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
#[ignore = "retained R6 public history; fresh verification-only store; no financial run"]
fn retained_r6_swap_fund_recipient_history_uses_independent_native_binding() {
    use rand_core::RngCore;
    use std::path::PathBuf;

    let fixture = PathBuf::from(
        std::env::var_os("CEC_SWAPS_S04_PUBLIC_HISTORY_ROOT")
            .expect("explicit retained R6 PUBLIC history fixture"),
    );
    assert_eq!(
        fixture,
        Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S04/r6"
        )
    );
    assert_eq!(fixture.canonicalize().unwrap(), fixture);
    let native = fixture.join("native");
    let input: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.join("runtime.json")).unwrap()).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(native.join("manifest.json")).unwrap()).unwrap();
    let helper: crate::pndr_owner_runtime::PinnedFile =
        serde_json::from_value(input["roles"]["helper"].clone()).unwrap();
    let helper = helper.worker().unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
    let engine = native.join("engine-genesis.json");
    let deadline = Instant::now() + std::time::Duration::from_secs(600);
    let genesis = ApplicationGenesis::load_swaps_s04_local_with_cancel(
        &helper.path,
        &engine,
        cec_api::id(manifest["engine_genesis_sha256"].as_str().unwrap()).unwrap(),
        cec_api::id(manifest["config_hash_hex"].as_str().unwrap()).unwrap(),
        profile.artifacts(),
        profile.trust(),
        &fs::read(native.join("pndr-local-authorization.json")).unwrap(),
        Arc::new(AtomicBool::new(false)),
        deadline,
    )
    .unwrap();

    let mut nonce = [0; 16];
    rand_core::OsRng.try_fill_bytes(&mut nonce).unwrap();
    let scratch = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cec-r6-public-history-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
    // Keep a failed scratch store for diagnosis; remove only this test's fresh
    // successful allocation. Original wallets, keys and pages are never opened.
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
    }
    let scratch = Scratch(scratch);
    let pages = scratch.0.join("public-pages");
    fs::DirBuilder::new().mode(0o700).create(&pages).unwrap();
    let blocks = fixture.join("history");
    let paths = HistoryPaths {
        helper: &helper.path,
        engine_genesis: &engine,
        blocks: &blocks,
        pages: &pages,
    };
    let (mut wallet, mut view) = create_fresh_inner_with_control(
        &scratch.0.join("wallet"),
        &scratch.0.join("keyring"),
        Zeroizing::new([93; 32]),
        &genesis,
        &paths,
        126,
        Some((Arc::new(AtomicBool::new(false)), deadline)),
    )
    .unwrap();
    assert_eq!(view.height(), 126);
    assert_eq!(wallet.store.metadata().unwrap().public_scan_count, 2);
    assert!(wallet.store.nam_notes(None, 1).unwrap().is_empty());
    let earlier = [view.payment(0).unwrap().tx, view.payment(1).unwrap().tx];
    let fund =
        cec_api::id("800a59270dd14da9c6fb9374330406c034788a21c1c27c9ccaa48059081587a4").unwrap();
    assert_eq!(view.applied(&fund).unwrap(), None);

    // This traverses real signed suffix replay AND the actual recipient
    // stage_public_effect_rows path that previously refused the Swap proof.
    let mut view = advance_until(&mut wallet, &genesis, &paths, 247, deadline).unwrap();
    assert_eq!(view.height(), 247);
    assert_eq!(wallet.store.metadata().unwrap().public_scan_count, 3);
    assert_eq!(view.payment(0).unwrap().tx, earlier[0]);
    assert_eq!(view.payment(1).unwrap().tx, earlier[1]);
    let row = view.payment(2).unwrap();
    assert_eq!(row.tx, fund);
    assert_eq!(view.applied(&fund).unwrap(), Some((247, row.index)));
    let locator = wallet.store.payment_position(&fund).unwrap().unwrap();
    assert_eq!(locator.global_index, 2);
    assert_eq!(locator.height, 247);
    assert_eq!(locator.index, row.index);
    assert_eq!(locator.first_position, row.first_position);
    assert!(wallet.store.nam_notes(None, 1).unwrap().is_empty());

    // The same genuine public proof must refuse an independently selected
    // foreign native-genesis expectation, without editing its candidate bytes.
    let descriptor = view.network_descriptor();
    let mut foreign_genesis = descriptor.native_genesis_sha().unwrap();
    foreign_genesis[0] ^= 1;
    let foreign_binding = cec_nam::swap::native_bindings(
        descriptor.network_id(),
        descriptor.configuration_id(),
        1,
        descriptor.profile_id(),
        foreign_genesis,
    );
    let foreign =
        cec_nam::proof::Verifier::new(descriptor.nam_context().clone(), descriptor.nam_artifacts())
            .unwrap()
            .with_swap_bindings(foreign_binding);
    assert!(matches!(
        foreign.verify(&row.payment),
        Err(cec_nam::Reject::Context)
    ));
    drop(view);
    drop(wallet);
}
