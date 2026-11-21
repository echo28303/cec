//! The sole native automatic-repair allowlist: one missing PUBLIC commit beside
//! its retained block. The plan captures only authenticated public data, with no
//! vault master custody, arbitrary file selector, or caller-supplied checkpoint.
use super::*;
use crate::runtime_history::{self, HistoryConfig, PublicRepairCheckpoint};
use std::{fs, net::SocketAddr, os::unix::fs::MetadataExt, sync::atomic::AtomicBool};

/// An opaque, one-use native plan. It retains public checkpoint/path bindings,
/// never a private wallet, key or escaped selected-custody capability.
pub struct PublicHistoryRepairPlan {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    scope: Id,
    generation: u64,
    service_policy_revision: u64,
    genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    helper: PathBuf,
    engine: PathBuf,
    expected: PublicRepairCheckpoint,
    config: HistoryConfig,
    height: u64,
    block: Id,
    block_device: u64,
    block_inode: u64,
    cache_device: u64,
    cache_inode: u64,
    deadline: Instant,
}

/// Bounded result projection; it carries no private data, paths, key capability,
/// replay selector, or authority to continue unrelated work.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicHistoryRepairOutcome {
    pub repaired_height: u64,
    pub verified_height: u64,
}

fn cache_identity(path: &Path) -> Result<(u64, u64)> {
    let metadata = fs::symlink_metadata(path).map_err(|_| WalletError::RecoveryGuarded)?;
    if !path.is_absolute()
        || path
            .canonicalize()
            .map_err(|_| WalletError::RecoveryGuarded)?
            != path
        || !metadata.is_dir()
        || metadata.mode() & 0o7777 != 0o700
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok((metadata.dev(), metadata.ino()))
}

fn missing_public_leaf(config: &HistoryConfig, height: u64) -> Result<(u64, u64, Id)> {
    // Construct both exact public names here. No private path can enter the
    // allowlist, and existing malformed/conflicting commits are never repaired.
    let commit = config.cache.join(format!("commit-{height}.json"));
    match fs::symlink_metadata(commit) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err(WalletError::RecoveryGuarded),
    }
    let block = config.cache.join(format!("block-{height}.json"));
    let metadata = fs::symlink_metadata(&block).map_err(|_| WalletError::RecoveryGuarded)?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(WalletError::RecoveryGuarded);
    }
    let bytes = crate::secret_store::read_private(&block, cec_api::checkpoints::MAX_BLOCK)?;
    Ok((metadata.dev(), metadata.ino(), Sha256::digest(bytes).into()))
}

impl NativeWallet {
    /// Native automatic repair planning, following selection/authentication and
    /// before owner startup. `source` chooses only a bounded loopback DATA
    /// source; its response supplies no expected checkpoint or head authority.
    /// No private writer lease or secret-bearing wallet escapes with the plan.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_public_history_repair(
        &self,
        session: &Session,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        source: SocketAddr,
        height: u64,
        deadline: Instant,
    ) -> Result<PublicHistoryRepairPlan> {
        let selected = self.selected(session)?;
        if !source.ip().is_loopback() || source.port() == 0 || height == 0 {
            return Err(WalletError::RecoveryGuarded);
        }
        let deadline = deadline.min(Instant::now() + Duration::from_secs(120));
        if Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        // Real selected reopening rechecks current authority and private state.
        // Missing/corrupt private evidence refuses here; it never reaches the
        // public-only downloader and is never reset/reconstructed.
        let (current, service_policy_revision) =
            selected.open_current_for_direct_history_repair(request, env, settings, deadline, None)?;
        let expected = PublicRepairCheckpoint::from_selected(&current.genesis, &current.view)
            .map_err(refused)?;
        if height > current.view.height() || current.view.height() > runtime_history::MAX_TURN {
            return Err(WalletError::RecoveryGuarded);
        }
        let config = HistoryConfig {
            address: source,
            private_network: None,
            cache: current.config.history_cache.clone(),
            request_timeout: Duration::from_secs(30),
        };
        let (cache_device, cache_inode) = cache_identity(&config.cache)?;
        let (block_device, block_inode, block) = missing_public_leaf(&config, height)?;
        self.authority
            .publish_session(session, || PublicHistoryRepairPlan {
                authority: self.authority.clone(),
                session: session.clone(),
                scope: selected.interaction_scope(),
                generation: self.configuration_generation,
                service_policy_revision,
                genesis: current.genesis.clone(),
                helper: current.config.native_observer.clone(),
                engine: current.config.engine_genesis_file.clone(),
                expected,
                config,
                height,
                block,
                block_device,
                block_inode,
                cache_device,
                cache_inode,
                deadline,
            })
            .map_err(refused)
    }

    /// Consume the exact native-selected plan. Lock before admission refuses;
    /// a repair admitted first may finish this bounded original public repair,
    /// but its projection is concealed if interaction is revoked meanwhile.
    pub fn repair_public_history(
        &self,
        session: &Session,
        plan: PublicHistoryRepairPlan,
        request: &setup::CreateWallet,
        env: &setup::SetupEnvironment<'_>,
        settings: &ServiceSettings,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<PublicHistoryRepairOutcome> {
        let selected = self.selected(session)?;
        self.authority
            .check_session(&plan.session)
            .map_err(refused)?;
        if !Arc::ptr_eq(&self.authority, &plan.authority)
            || plan.scope != selected.interaction_scope()
            || plan.generation != self.configuration_generation
            || cache_identity(&plan.config.cache)? != (plan.cache_device, plan.cache_inode)
            || missing_public_leaf(&plan.config, plan.height)?
                != (plan.block_device, plan.block_inode, plan.block)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Reopen the actual selection for this operation and retain its writer
        // lease only through bounded execution. A stale plan cannot advance or
        // rewind a changed financial head, and an active actor causes Busy.
        let (current, _) = selected.open_current_for_direct_history_repair(
            request,
            env,
            settings,
            deadline.min(plan.deadline),
            Some(plan.service_policy_revision),
        )?;
        if plan.expected
            != PublicRepairCheckpoint::from_selected(&current.genesis, &current.view)
                .map_err(refused)?
            || current.config.history_cache != plan.config.cache
            || current.config.native_observer != plan.helper
            || current.config.engine_genesis_file != plan.engine
            || current.genesis.engine_sha256() != plan.genesis.engine_sha256()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Admission and revocation use the same short mutex boundary. No KDF,
        // provider request, download or native child runs inside that boundary.
        self.authority
            .publish_session(session, || ())
            .map_err(refused)?;
        let repaired = runtime_history::repair_missing_public_commit(
            &plan.config,
            &current.genesis,
            &plan.helper,
            &plan.engine,
            &plan.expected,
            plan.height,
            cancel,
            deadline.min(plan.deadline),
            None,
        )
        .map_err(|_| WalletError::RecoveryGuarded)?;
        // The original writer/head is unchanged; no wallet selection/import or
        // private-state advancement is performed by this verification consumer.
        if plan.expected
            != PublicRepairCheckpoint::from_selected(&current.genesis, &current.view)
                .map_err(refused)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .publish_session(session, || PublicHistoryRepairOutcome {
                repaired_height: plan.height,
                verified_height: repaired.replay().ledger().height(),
            })
            .map_err(refused)
    }
}

/// One genuine positive through the public native consumer, after coherent
/// protected enrollment and history-service startup, before the owner actor.
/// The retained-history service already holds its immutable public corpus in
/// memory, so removing this fresh fixture's cache leaf does not remove source
/// evidence or create a fake downloader response.
#[cfg(all(
    test,
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
pub(crate) fn verify_native_selected_public_repair(
    coordinator: &NativeWallet,
    session: &Session,
    request: &setup::CreateWallet,
    env: &setup::SetupEnvironment<'_>,
    fixture: &crate::wallet_w04_w05_s01b_native::NativeFixture,
    deadline: Instant,
) {
    use std::os::unix::fs::PermissionsExt;

    assert!(
        fixture
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .unwrap()
            .manifest()["schema_version"]
            == cec_core::pndr_wallet_s02_binding::AUTHORIZATION_SCHEMA
    );
    let settings = fixture.settings(coordinator.selected(session).unwrap());
    let state = || {
        let mut current = coordinator
            .selected(session)
            .unwrap()
            .open_current(request, env, &settings, deadline)
            .unwrap();
        let checkpoint = (
            current.view.selection_hash(),
            current.view.height(),
            current.view.state_hash(),
            current.view.selected_native_anchor().unwrap(),
        );
        let metadata = current.wallet.store.metadata().unwrap().clone();
        let notes = current.wallet.store.nam_notes(None, 32).unwrap();
        let operations = current
            .wallet
            .store
            .pndr_workflow_operations(None, 32)
            .unwrap();
        let locks = current.wallet.store.inspection_locks().unwrap();
        // Private state remains in bounded wiping memory and is never printed,
        // exported or used as a checkpoint supplied to the repair consumer.
        let private =
            Zeroizing::new(serde_json::to_vec(&(metadata, notes, operations, locks)).unwrap());
        (checkpoint, <Id>::from(Sha256::digest(private.as_slice())))
    };
    let before = state();
    assert!(before.0.1 >= 1);
    let trust: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.history_trust).unwrap()).unwrap();
    let source: SocketAddr = trust["history"]["source"]["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let block_path = fixture.history.join("block-1.json");
    let block_before = fs::symlink_metadata(&block_path).unwrap();
    let block_hash: Id = Sha256::digest(
        crate::secret_store::read_private(&block_path, cec_api::checkpoints::MAX_BLOCK).unwrap(),
    )
    .into();
    let commit_path = fixture.history.join("commit-1.json");
    let commit_permissions = fs::metadata(&commit_path).unwrap().permissions();
    let commit_before =
        crate::secret_store::read_private(&commit_path, cec_api::checkpoints::MAX_COMMIT).unwrap();
    // This is the one deliberately absent leaf in this newly allocated S02
    // fixture. No retained predecessor/private file or cache tree is removed.
    fs::remove_file(&commit_path).unwrap();
    fs::File::open(&fixture.history)
        .unwrap()
        .sync_all()
        .unwrap();
    let plan = coordinator
        .prepare_public_history_repair(session, request, env, &settings, source, 1, deadline)
        .unwrap();
    let outcome = coordinator
        .repair_public_history(
            session,
            plan,
            request,
            env,
            &settings,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap();
    assert!(outcome.repaired_height == 1 && outcome.verified_height == before.0.1);
    let block_after = fs::symlink_metadata(&block_path).unwrap();
    assert!((block_before.dev(), block_before.ino()) == (block_after.dev(), block_after.ino()));
    assert!(
        block_hash
            == <Id>::from(Sha256::digest(
                crate::secret_store::read_private(&block_path, cec_api::checkpoints::MAX_BLOCK)
                    .unwrap()
            ))
    );
    assert!(
        crate::secret_store::read_private(&commit_path, cec_api::checkpoints::MAX_COMMIT).unwrap()
            == commit_before
    );
    assert!(state() == before);
    // Restore only the fixture's read-only publication mode; runtime repair
    // correctly creates a normal owner-only cache leaf. Original bytes stay
    // identical so any later public-retention reader can enforce mode0400.
    assert!(commit_permissions.mode() & 0o7777 == 0o400);
    fs::set_permissions(&commit_path, commit_permissions).unwrap();
    fs::File::open(&commit_path).unwrap().sync_all().unwrap();
}
