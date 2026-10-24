//! Genuine wallet-actor IPC and ETH-operation ownership qualification. The
//! native checkpoints and lock are genuinely signed; only EVM identity/finality
//! tags come from the owned local EVM fixture.
#![cfg(all(test, feature = "local-fault-tests"))]
use super::Result;
use super::public_composed::{self as composed, OwnedSigners};
use super::public_composed_evm::{LocalEvm, LoopbackEvmTransport};
use cec_swap_core::{
    Hash, Secret,
    adapter::*,
    engine::{BranchArtifacts, SwapEngine},
    public_policy::{PolicyVersion, PublicPolicy},
    public_store::{RoleLease, SharedRoleBudget, Usage, WriteClass},
    terms::{Agreement, Role},
};
use cec_swap_eth::{
    Terms,
    public_account::PublicAccount,
    public_adapter::{AdapterRecovery, PublicAdapterPersistence, PublicPairAdapter},
    public_evidence::{Certificates, SEPOLIA},
};
use cec_wallet::{
    runtime_daemon::{RuntimeEnvironment, RuntimeHandle, RuntimeOpenOptions},
    runtime_ipc::{self, ResponseStatus, TypedRuntimeCommand},
    swap_actor_client::{ActorCecWallet, ActorPublicAuthority},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn stage<T, E>(result: std::result::Result<T, E>, class: &'static str) -> Result<T> {
    result.map_err(|_| class.into())
}
fn swap_stage<T>(result: cec_swap_core::Result<T>, class: &'static str) -> Result<T> {
    // The core Error enum is fieldless and displays fixed reviewed classes.
    result.map_err(|error| format!("{class}: {error}").into())
}
thread_local! {
    static ACTOR_CLOCK_READS: RefCell<VecDeque<u64>> = RefCell::new(VecDeque::new());
}
fn actor_clock() -> u64 {
    // Match this original runtime's configured five-second uncertainty and
    // seconds ceiling. Read again at observation end instead of retaining the
    // earlier EVM alignment timestamp across genuine IPC round trips.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| {
            time.as_secs()
                .checked_add(u64::from(time.subsec_nanos() > 0))
                .and_then(|seconds| seconds.checked_add(5))
        })
        .unwrap_or(0); // A failed clock remains a refusal, never a fresh bound.
    ACTOR_CLOCK_READS.with(|reads| {
        let mut reads = reads.borrow_mut();
        if reads.len() == 16 {
            reads.pop_front();
        }
        reads.push_back(now);
    });
    now
}
fn align_owned_evm_clock(evm: &LocalEvm) -> Result<u64> {
    let now = actor_clock();
    let retained = evm.now().map_err(|_| "ACTOR_LOOPBACK_TIME_READ")?;
    if now < retained {
        return Err("ACTOR_LOOPBACK_WALL_BEHIND_RETAINED_TIP".into());
    }
    if now > retained {
        evm.mine_at(now).map_err(|_| "ACTOR_LOOPBACK_TIME_ALIGN")?;
    }
    composed::set_clock(now);
    Ok(now)
}
/// Serves only the fixture's genuine signed public checkpoint bytes. Neither
/// the service's frontier nor an HTTP response grants native replay authority.
struct OwnedSignedHistory {
    server: cec_api::http::LocalFaultServer,
    frontier: Arc<AtomicU64>,
    metadata: Arc<std::sync::Mutex<Vec<cec_api::checkpoints::Replay>>>,
    requests: Arc<AtomicU64>,
}
impl OwnedSignedHistory {
    fn start(
        history: PathBuf,
        initial_frontier: u64,
        replay: Vec<cec_api::checkpoints::Replay>,
    ) -> Result<Self> {
        if initial_frontier > replay.len() as u64 {
            return Err("ACTOR_SIGNED_HISTORY_METADATA".into());
        }
        let metadata = Arc::new(std::sync::Mutex::new(replay));
        let served_metadata = metadata.clone();
        let frontier = Arc::new(AtomicU64::new(initial_frontier));
        let requests = Arc::new(AtomicU64::new(0));
        let selected = frontier.clone();
        let observed = requests.clone();
        let server = cec_api::http::serve_blocking_for_local_fault(
            "127.0.0.1:0".parse()?,
            4096,
            2,
            move |request, _| {
                let history = history.clone();
                let tip = selected.load(Ordering::Acquire);
                observed.fetch_add(1, Ordering::Relaxed);
                let response = match served_metadata.try_lock() {
                    Ok(records) => signed_history_page(&history, &records, tip, request),
                    Err(_) => match cec_api::checkpoints::Operation::from_request(&request) {
                        Some(operation) => cec_api::http::ServerResponse::Checkpoints {
                            operation,
                            result: Err(cec_api::Code::Busy),
                        },
                        None => cec_api::http::ServerResponse::Json(cec_api::Response::error(
                            cec_api::Code::Busy,
                        )),
                    },
                };
                async move { response }
            },
        )
        .map_err(|_| "ACTOR_SIGNED_HISTORY_SERVICE_START")?;
        Ok(Self {
            server,
            frontier,
            metadata,
            requests,
        })
    }
    fn address(&self) -> std::net::SocketAddr {
        self.server.address()
    }
    fn advance(&self, height: u64, replay: Vec<cec_api::checkpoints::Replay>) -> Result<()> {
        let mut records = self
            .metadata
            .lock()
            .map_err(|_| "ACTOR_SIGNED_HISTORY_METADATA_LOCK")?;
        if height > i64::MAX as u64
            || height < self.frontier.load(Ordering::Acquire)
            || height > replay.len() as u64
            || !replay.starts_with(&records)
        {
            return Err("ACTOR_SIGNED_HISTORY_SERVICE_REWIND".into());
        }
        *records = replay;
        self.frontier.store(height, Ordering::Release);
        Ok(())
    }
}
fn signed_history_page(
    history: &Path,
    metadata: &[cec_api::checkpoints::Replay],
    tip: u64,
    request: cec_api::Request,
) -> cec_api::http::ServerResponse {
    use cec_api::{
        Code, Response,
        checkpoints::{Checkpoint, Operation, Page},
        http::ServerResponse,
    };
    let Some(operation) = Operation::from_request(&request) else {
        return ServerResponse::Json(Response::error(Code::Malformed));
    };
    let result = (|| {
        operation.validate()?;
        let Operation::Stream {
            from_height,
            limit: 1,
        } = operation
        else {
            return Err(Code::Malformed);
        };
        if from_height > tip.saturating_add(1) {
            return Err(Code::Malformed);
        }
        if from_height > tip {
            return Ok(Page {
                checkpoints: vec![],
                next_height: from_height,
                tip_height: tip,
            });
        }
        let read = |prefix: &str, ceiling: usize| -> cec_api::Result<Vec<u8>> {
            let path = history.join(format!("{prefix}-{from_height}.json"));
            let metadata = fs::symlink_metadata(&path).map_err(|_| Code::Unavailable)?;
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.len() > ceiling as u64
            {
                return Err(Code::Unavailable);
            }
            let bytes = fs::read(path).map_err(|_| Code::Unavailable)?;
            if bytes.len() > ceiling {
                return Err(Code::Unavailable);
            }
            Ok(bytes)
        };
        Ok(Page {
            checkpoints: vec![Checkpoint {
                height: from_height,
                block: read("block", cec_api::checkpoints::MAX_BLOCK)?.into(),
                commit: read("commit", cec_api::checkpoints::MAX_COMMIT)?.into(),
                replay: metadata
                    .get((from_height - 1) as usize)
                    .cloned()
                    .ok_or(Code::NotReady)?,
            }],
            next_height: from_height + 1,
            tip_height: tip,
        })
    })();
    ServerResponse::Checkpoints { operation, result }
}
/// Unix socket length is independent of the retained evidence-root length.
/// This private directory contains no signing or recovery state.
struct OwnedIpcDirectory(PathBuf);
impl OwnedIpcDirectory {
    fn fresh() -> Result<Self> {
        let name = format!(
            "cec-pub-actor-{}-{}",
            std::process::id(),
            &hex::encode(Secret::generate()?.hashlock())[..16]
        );
        let path = std::env::temp_dir().join(name);
        composed::private_directory(&path)?;
        Ok(Self(path))
    }
}
impl Drop for OwnedIpcDirectory {
    fn drop(&mut self) {
        // Only this freshly created directory, and only once socket owners have
        // removed all their entries. Never recursively remove retained data.
        let _ = fs::remove_dir(&self.0);
    }
}
struct OwnedRuntime(Option<RuntimeHandle>);
impl OwnedRuntime {
    fn stop(&mut self) -> Result<()> {
        if let Some(handle) = self.0.take() {
            handle.shutdown()?;
        }
        Ok(())
    }
}
impl Drop for OwnedRuntime {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            let _ = handle.shutdown();
        }
    }
}
/// This fault waits while the genuine owned scope is held, so the opaque
/// engine permit expires before the actual adapter signs or sends anything.
struct ActorLeg {
    actor: ActorCecWallet,
    expire_next_scope: bool,
    last_public_clock: Option<serde_json::Value>,
}
impl NativeCecLeg for ActorLeg {
    fn begin_public_operation(
        &mut self,
        a: &Agreement,
        b: &SharedRoleBudget,
        c: WriteClass,
    ) -> cec_swap_core::Result<Option<Box<dyn PublicNativeOperationScope>>> {
        let scope = self.actor.begin_public_operation(a, b, c)?;
        if std::mem::take(&mut self.expire_next_scope) {
            std::thread::sleep(Duration::from_secs(31));
        }
        Ok(scope)
    }
    fn refresh_native_public_census(
        &mut self,
        a: &Agreement,
        b: &SharedRoleBudget,
        c: WriteClass,
    ) -> cec_swap_core::Result<()> {
        self.actor.refresh_native_public_census(a, b, c)
    }
    fn observe_native(
        &mut self,
        a: &Agreement,
    ) -> cec_swap_core::Result<(LegState, Cursor, u64, u64)> {
        self.actor.observe_native(a)
    }
    fn observe_native_public(
        &mut self,
        a: &Agreement,
    ) -> cec_swap_core::Result<(cec_swap_core::public_policy::CecVerifiedEvidence, u64)> {
        let result = self.actor.observe_native_public(a);
        self.last_public_clock = Some(match &result {
            Ok((evidence, upper)) => serde_json::json!({
                "height":evidence.cursor.height,"native_time":evidence.time,
                "captured_at":evidence.observed_at,"common_now_latest":upper,
                "unfunded":matches!(evidence.state,LegState::Unfunded),
                "funded":matches!(evidence.state,LegState::Funded(_))
            }),
            Err(error) => serde_json::json!({"error":error.to_string()}),
        });
        result
    }
    fn validate_native_artifacts(
        &mut self,
        a: &Agreement,
        c: &[u8],
        r: &[u8],
    ) -> cec_swap_core::Result<()> {
        self.actor.validate_native_artifacts(a, c, r)
    }
    fn validate_native_lock(&mut self, a: &Agreement, l: &[u8]) -> cec_swap_core::Result<()> {
        self.actor.validate_native_lock(a, l)
    }
    fn prepare_native(
        &mut self,
        a: &Agreement,
        c: Action,
        i: Hash,
        s: &SignerRef,
        p: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.actor.prepare_native(a, c, i, s, p)
    }
    fn validate_native_effect(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
    ) -> cec_swap_core::Result<()> {
        self.actor.validate_native_effect(a, e)
    }
    fn submit_native(
        &mut self,
        e: &PreparedEffect,
        p: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<Receipt> {
        self.actor.submit_native(e, p)
    }
}
type Pair = PublicPairAdapter<ActorLeg, LoopbackEvmTransport, PublicAdapterPersistence>;
fn signed_count(adapter: &Pair) -> Result<usize> {
    let bytes = zeroize::Zeroizing::new(adapter.recovery_bytes()?);
    let recovery: AdapterRecovery = serde_json::from_slice(&bytes)?;
    Ok(recovery
        .account
        .prepared
        .values()
        .filter(|p| p.signed.is_some())
        .count())
}
fn actor(
    socket: &Path,
    quote: &cec_swap_core::terms::SignedAgreement,
    lock: &[u8],
    salt: &Secret,
    authority: &ActorPublicAuthority,
) -> Result<ActorCecWallet> {
    Ok(ActorCecWallet::new(
        socket.into(),
        quote.clone(),
        lock.to_vec(),
        Secret::from_bytes(*salt.as_bytes()),
        Role::ExternalContributor,
    )?
    .with_public_authority(authority.clone())?)
}
#[test]
fn owned_signed_history_service_preserves_bytes_frontier_and_read_only_scope() -> Result<()> {
    // Public byte fixtures test transport framing, not native verification.
    let directory = OwnedIpcDirectory::fresh()?;
    for height in 1..=2 {
        for prefix in ["block", "commit"] {
            fs::write(
                directory.0.join(format!("{prefix}-{height}.json")),
                format!("{{\"public_fixture\":\"{prefix}\",\"height\":{height}}}"),
            )?;
        }
    }
    // Structural DATA only; the genuine actor uses its producer's authenticated metadata.
    let metadata = vec![
        cec_api::checkpoints::Replay {
            state_hash: [1; 32],
            root: [2; 32],
            tree_size: 0,
            engine_block_hash: [3; 32]
        };
        2
    ];
    let service = OwnedSignedHistory::start(directory.0.clone(), 1, metadata.clone())?;
    let request = |request| {
        cec_api::http::post_checkpoints_blocking(
            service.address(),
            &request,
            1 << 20,
            Duration::from_secs(3),
        )
    };
    let first = request(cec_api::Request::StreamCheckpoints {
        from_height: 1,
        limit: 1,
    })?
    .result?;
    assert_eq!(first.tip_height, 1);
    assert_eq!(
        first.checkpoints[0].block.as_ref(),
        fs::read(directory.0.join("block-1.json"))?
    );
    assert_eq!(
        first.checkpoints[0].commit.as_ref(),
        fs::read(directory.0.join("commit-1.json"))?
    );
    assert_eq!(first.checkpoints[0].replay, metadata[0]);
    let end = request(cec_api::Request::StreamCheckpoints {
        from_height: 2,
        limit: 1,
    })?
    .result?;
    assert!(end.checkpoints.is_empty());
    assert_eq!(end.next_height, 2);
    service.advance(2, metadata.clone())?;
    assert!(service.advance(1, metadata.clone()).is_err());
    let mut changed = metadata.clone();
    changed[0].root[0] ^= 1;
    assert!(service.advance(2, changed).is_err());
    let second = request(cec_api::Request::StreamCheckpoints {
        from_height: 2,
        limit: 1,
    })?
    .result?;
    assert_eq!(second.checkpoints[0].height, 2);
    assert_eq!(
        request(cec_api::Request::StreamCheckpoints {
            from_height: 1,
            limit: 2
        })?
        .result,
        Err(cec_api::Code::Malformed)
    );
    assert_eq!(
        cec_api::http::post_blocking(
            service.address(),
            &cec_api::Request::SubmitPayment {
                payment_b64: cec_api::encode(b"no signing authority")
            },
            4096,
            Duration::from_secs(3)
        )?
        .code,
        Some(cec_api::Code::Malformed)
    );
    let address = service.address();
    drop(service);
    assert!(
        cec_api::http::post_checkpoints_blocking(
            address,
            &cec_api::Request::StreamCheckpoints {
                from_height: 1,
                limit: 1
            },
            4096,
            Duration::from_secs(1)
        )
        .is_err()
    );
    // Remove only this test's four disposable public framing objects.
    for height in 1..=2 {
        for prefix in ["block", "commit"] {
            fs::remove_file(directory.0.join(format!("{prefix}-{height}.json")))?;
        }
    }
    Ok(())
}
#[test]
#[ignore = "fresh genuine signed native replay, actual authenticated wallet actor, owned Anvil and 31-second expiry fault"]
fn genuine_actor_eth_scope_excludes_sync_and_releases_original_ownership() -> Result<()> {
    ACTOR_CLOCK_READS.with(|reads| reads.borrow_mut().clear());
    let root = composed::output("actor-eth-scope")?;
    let wall = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let evm = LocalEvm::spawn(wall.saturating_sub(30)).map_err(|_| "ACTOR_LOOPBACK_EVM_SPAWN")?;
    let t0 = evm.now().map_err(|_| "ACTOR_LOOPBACK_EVM_TIME")?;
    composed::set_clock(t0);
    let (chain, mut wallets) = stage(
        composed::fresh(&root, t0),
        "ACTOR_FIXTURE_NATIVE_INITIALIZATION",
    )?;
    let secret = Secret::generate()?;
    let quote = stage(
        composed::agreement(&chain, &evm, t0, &secret),
        "ACTOR_FIXTURE_SIGNED_AGREEMENT",
    )?;
    let salt = Secret::generate()?;
    let lock = stage(
        chain.borrow().prepare_lock(&mut wallets[0], &quote, &salt),
        "ACTOR_FIXTURE_NATIVE_LOCK",
    )?;
    let artifacts = stage(
        composed::branches(&chain, lock),
        "ACTOR_FIXTURE_NATIVE_BRANCH_PROOFS",
    )?;
    // Initial proof construction takes real wall time. Refresh the actual
    // signed unfunded prefix before admission rather than changing evidence
    // timestamps or relaxing policy freshness.
    let admission_wall = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let admission_height =
        (1 + admission_wall.saturating_sub(t0) / 15).max(chain.borrow().ledger.height());
    stage(
        chain.borrow_mut().advance_to(admission_height),
        "ACTOR_FIXTURE_FRESH_UNFUNDED_PREFIX",
    )?;
    stage(
        chain.borrow_mut().publish(),
        "ACTOR_FIXTURE_FRESH_UNFUNDED_PUBLICATION",
    )?;
    // Select the newly authenticated public prefix through the current wallet
    // before warm actor admission; startup never overrides a protected root.
    for (wallet, role) in wallets
        .iter_mut()
        .zip([Role::CecContributor, Role::ExternalContributor])
    {
        stage(
            chain.borrow().synchronize(wallet, role),
            "ACTOR_FIXTURE_CURRENT_PREFIX_SELECTION",
        )?;
    }
    let paths = chain.borrow().role(Role::ExternalContributor).clone();
    // Current initialization settles before this role declares its original
    // budget. The same selected head advances through genuine runtime Sync.
    drop(wallets);
    let history = OwnedSignedHistory::start(
        paths.history.clone(),
        admission_height,
        chain.borrow().checkpoint_replays.clone(),
    )?;
    let mut configuration: serde_json::Value = serde_json::from_slice(&fs::read(&paths.config)?)?;
    configuration["api_address"] = serde_json::json!(history.address().to_string());
    fs::write(&paths.config, serde_json::to_vec(&configuration)?)?;
    let admitted_configuration = fs::read(&paths.config)?;
    let environment = stage(
        RuntimeEnvironment::load(&paths.config),
        "ACTOR_ORIGINAL_RUNTIME_ENVIRONMENT",
    )?;
    let ipc_directory = OwnedIpcDirectory::fresh()?;
    let socket = ipc_directory.0.join("actor.sock");
    let mut runtime = OwnedRuntime(Some(stage(
        environment.start(&paths.config, &socket, RuntimeOpenOptions::default()),
        "ACTOR_ORIGINAL_UNFUNDED_JOINT_STARTUP",
    )?));
    runtime_ipc::call(&socket, TypedRuntimeCommand::Pause)?;
    let startup = runtime_ipc::call(&socket, TypedRuntimeCommand::Status)?;
    let startup = startup.payload.ok_or("ACTOR_STARTUP_STATUS_REQUIRED")?;
    if startup.verified_height != admission_height
        || startup.private_scan_height != admission_height
        || !startup.paused
    {
        return Err("ACTOR_STARTUP_ORIGINAL_JOINT_NOT_SETTLED".into());
    }
    fs::write(
        root.join("actor-original-joint-startup.json"),
        serde_json::to_vec(&serde_json::json!({
            "verified_height":startup.verified_height,
            "private_scan_height":startup.private_scan_height,
            "generation":startup.generation,"paused":startup.paused,
            "before_budget_creation":true
        }))?,
    )?;
    let agreement = &quote.terms;
    let digest = quote.verify()?;
    let address = evm.role_address(Role::ExternalContributor);
    let owner = RoleLease::acquire_for_role_root(SEPOLIA, address, &paths.root)?;
    let budget = SharedRoleBudget::create(
        &paths.root,
        &paths.root.join("actor-role-budget"),
        &paths.root.join("actor-role-budget-keys"),
        agreement.confirmation_policy,
        Usage::default(),
        owner,
        digest,
    )?;
    super::public_composed::role_authority_evidence(&budget)?;
    let authority = ActorPublicAuthority::register(
        paths.storage(),
        agreement.clone(),
        Role::ExternalContributor,
        budget.clone(),
    )?;
    // Accept through the genuine actor after startup, then retain the original
    // engine, Joint owner and account history throughout funding and ETH work.
    let policy = PublicPolicy {
        cec_genesis: agreement.cec_genesis,
        cec_network: agreement.cec_network,
        cec_configuration: agreement.cec_configuration,
        native_profile: agreement.native_profile,
        external: agreement.external.clone(),
    };
    let native_signer = SignerRef {
        provider: "owned-native-wallet".into(),
        key_reference: hex::encode(agreement.external_identity),
        scheme: SignerScheme::CecNative,
    };
    let eth_signer = SignerRef {
        provider: "public-eth-software-candidate".into(),
        key_reference: format!("0x{}", hex::encode(address)),
        scheme: SignerScheme::EvmTransaction,
    };
    let pins = evm.pins();
    let balance = evm.balance(address).map_err(|_| "ACTOR_LOOPBACK_BALANCE")?;
    let now = align_owned_evm_clock(&evm)?;
    let recovery = AdapterRecovery {
        schema: 2,
        policy: agreement.confirmation_policy,
        agreement: digest,
        pins: pins.clone(),
        terms: Terms {
            funder: address,
            recipient: evm.role_address(Role::CecContributor),
            refund_recipient: address,
            amount: agreement.external_gross,
            hashlock: agreement.hashlock,
            refund_at: agreement.external_expiry,
            nonce: agreement.nonce,
            offer: digest,
        },
        account: PublicAccount::initialize_for(
            PolicyVersion::V1_1,
            address,
            Role::ExternalContributor,
            digest,
            0,
            0,
            0,
            true,
            true,
            balance,
            balance,
            agreement.external_gross,
        )?,
        signer: eth_signer.clone(),
        public_disclosure: None,
        funding: None,
        funding_proven: false,
        initial_provision_verified: false,
        accepted_finalized: None,
        quarantined: false,
        contradictions: vec![],
        finalized_progress_at: now,
        retained_safety_high_water: now,
        scan_next: pins.deployment.number,
        events: BTreeMap::new(),
        key: Some(Secret::from_bytes(*evm.role_key(Role::ExternalContributor))),
    };
    let persistence = stage(
        PublicAdapterPersistence::create(
            &paths.root.join("actor-public-eth"),
            &paths.root.join("actor-public-eth-keys"),
            &serde_json::to_vec(&recovery)?,
            Usage::default(),
            budget.clone(),
        ),
        "ACTOR_ADAPTER_PERSISTENCE_CREATE",
    )?;
    let mut adapter = stage(
        PublicPairAdapter::qualification(
            ActorLeg {
                actor: actor(&socket, &quote, &artifacts.lock, &salt, &authority)?,
                expire_next_scope: false,
                last_public_clock: None,
            },
            evm.rpc(),
            persistence,
            recovery,
            Certificates::anchored(pins.deployment),
            actor_clock,
        ),
        "ACTOR_ADAPTER_QUALIFICATION_CREATE",
    )?;
    let mut engine = stage(
        SwapEngine::create_public_fixture(
            &paths.root.join("actor-public-engine"),
            &paths.root.join("actor-public-engine-keys"),
            policy,
            budget.clone(),
        ),
        "ACTOR_ENGINE_CREATE",
    )?;
    let acceptance = engine.accept(
        engine.version(),
        *Secret::generate()?.as_bytes(),
        quote.clone(),
        Role::ExternalContributor,
        None,
        Secret::from_bytes(*salt.as_bytes()),
        BranchArtifacts {
            lock: artifacts.lock.clone(),
            claim: artifacts.claim.clone(),
            refund: artifacts.refund.clone(),
        },
        vec![native_signer.clone(), eth_signer.clone()],
        &mut adapter,
    );
    // Use only the observation already made by accept. Never manufacture a
    // pre-admission read, suppress its census, or dump the private recovery.
    let recovery_bytes = zeroize::Zeroizing::new(adapter.recovery_bytes()?);
    let observed_recovery: AdapterRecovery = serde_json::from_slice(&recovery_bytes)?;
    let clock_reads = ACTOR_CLOCK_READS.with(|reads| reads.borrow().clone());
    let capacity = budget.exposure_capacity();
    fs::write(
        root.join("actor-admission-result.json"),
        serde_json::to_vec(&serde_json::json!({
            "result":acceptance.as_ref().err().map(ToString::to_string).unwrap_or("ACCEPTED".into()),
            "actor_classes":authority.qualification_diagnostics(),
            "native":adapter.native.last_public_clock,
            "actual_observation_clock_reads":clock_reads,
            "retained_safety_high_water":observed_recovery.retained_safety_high_water,
            "last_clock_precedes_retained_upper":clock_reads.back().is_some_and(|last|*last<observed_recovery.retained_safety_high_water),
            "clock_healthy":adapter.clock_healthy,"monitor_ready":adapter.monitor_ready,
            "storage_ready":adapter.storage_ready,"budget_exposure_capacity":capacity.as_ref().ok(),
            "budget_capacity_error":capacity.as_ref().err().map(ToString::to_string),
            "initial_provision_verified":observed_recovery.initial_provision_verified,
            "scan_next":observed_recovery.scan_next,
            "scope":"existing admission capture only; fixed classes, clock metadata and boolean gates"
        }))?,
    )?;
    drop(observed_recovery);
    drop(recovery_bytes);
    swap_stage(acceptance, "ACTOR_ENGINE_AGREEMENT_ACCEPT")?;
    let admission_monotonic = Instant::now();
    let (admission_baseline, admission_started, admission_horizon) =
        engine.public_projection_basis(digest)?;
    const FIRST_FINANCIAL_OBSERVATION_SECONDS: u64 = 60;
    fs::write(
        root.join("actor-financial-cadence-declaration.json"),
        serde_json::to_vec(&serde_json::json!({
            "first_financial_observation_seconds":FIRST_FINANCIAL_OBSERVATION_SECONDS,
            "original_admission_started":admission_started,
            "original_admission_horizon_end":admission_horizon,
            "original_admission_baseline":admission_baseline,
            "routine_files":PolicyVersion::V1_1.routine_files(),
            "scope":"actor ownership and signing at a declared 60-second cadence; no 30-second monitor or full-history support claim"
        }))?,
    )?;
    // Inspect the actual accepted observation without creating another read or
    // testing exposure before the engine installs the original native census.
    // Only fixed classes, times and predicates are exposed.
    let observation = engine.public_observation(digest)?.clone();
    let safety = observation.safety_now()?;
    let recent = |captured: u64, allowance: u64| {
        captured <= safety && safety.saturating_sub(captured) <= allowance
    };
    let native_clock = observation.cec_verified.as_ref().map(|native| {
        serde_json::json!({
            "height":native.cursor.height, "native_time":native.time,
            "captured_at":native.observed_at,
            "capture_recent_30":recent(native.observed_at,30),
            "tip_recent_90":recent(native.time.seconds,90)
        })
    });
    let eth_clock = observation.eth.as_ref().map(|eth| {
        serde_json::json!({
            "latest":{"height":eth.latest.height,"time":eth.latest.native_time},
            "safe":{"height":eth.safe.height,"time":eth.safe.native_time},
            "finalized":{"height":eth.finalized.height,"time":eth.finalized.native_time},
            "captured_at":eth.observed_at,"finalized_progress_at":eth.finalized_progress_at,
            "capture_recent_30":recent(eth.observed_at,30),
            "tip_recent_90":recent(eth.latest.native_time,90),
            "finalized_recent_1800":recent(eth.finalized.native_time,1800),
            "finalized_progress_recent_1800":recent(eth.finalized_progress_at,1800)
        })
    });
    let decision = cec_swap_core::public_policy::authorize(
        &PublicPolicy {
            cec_genesis: agreement.cec_genesis,
            cec_network: agreement.cec_network,
            cec_configuration: agreement.cec_configuration,
            native_profile: agreement.native_profile,
            external: agreement.external.clone(),
        },
        agreement,
        Role::CecContributor,
        Action::FundCec,
        &observation,
        false,
    );
    fs::write(
        root.join("actor-admission-clock-diagnostics.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema":"cec-public-actor-safe-clock-diagnostic-v1",
            "started":observation.started_at,"ended":observation.ended_at,
            "observation_allowance_seconds":5,"safety_upper":safety,
            "common_upper":observation.common_upper,
            "retained_safety_high_water":observation.retained_safety_high_water,
            "clock_healthy":observation.health.clock_healthy,
            "clock_rollback":observation.health.clock_rollback,
            "native":native_clock,"eth":eth_clock,"chain_failures":observation.chain_failures,
            "quote_expiry":agreement.quote_expiry,
            "activation_cutoff":agreement.cec_activation_cutoff,
            "latest_new_exposure":agreement.deadlines.latest_new_exposure,
            "admission_result":decision.as_ref().err().map(ToString::to_string).unwrap_or("AUTHORIZED".into())
        }))?,
    )?;
    if observation.cec_verified.is_none() || observation.eth.is_none() {
        return Err("ACTOR_ADMISSION_REQUIRED_CHAIN_EVIDENCE_MISSING".into());
    }
    swap_stage(decision, "ACTOR_ADMISSION_CLOCK_CONTRACT")?;
    drop(adapter); // release the original adapter journal before authenticating it again
    stage(
        chain.borrow_mut().fund(&artifacts.lock),
        "ACTOR_FIXTURE_NATIVE_SEAL_AND_FUND",
    )?;
    let current = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let height = 1 + current.saturating_sub(t0) / 15;
    let height = height.max(chain.borrow().ledger.height());
    stage(
        chain.borrow_mut().advance_to(height),
        "ACTOR_FIXTURE_NATIVE_FRESH_PREFIX",
    )?;
    stage(
        chain.borrow_mut().publish(),
        "ACTOR_FIXTURE_SIGNED_PUBLICATION",
    )?;
    let target = chain.borrow().ledger.height();
    // Seal and Fund each commit a genuine checkpoint fifteen seconds later.
    // The fixture transport observes its signed tip; the real actor observes
    // the workstation clock. Let these original bytes mature before crossing
    // that boundary, without changing their times or submitting another action.
    let native_time = chain.borrow().safety_seconds;
    let maturation_started = Instant::now();
    let maturation_deadline = maturation_started + Duration::from_secs(45);
    let initial_wall = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let final_wall = loop {
        let wall = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        if wall >= native_time && Instant::now() <= maturation_deadline {
            break wall;
        }
        let remaining = maturation_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            fs::write(
                root.join("actor-native-clock-maturation.json"),
                serde_json::to_vec(&serde_json::json!({
                    "target_native_time":native_time,"initial_wall":initial_wall,
                    "final_wall":wall,"waited_ms":maturation_started.elapsed().as_millis(),
                    "cap_seconds":45,"result":"WALL_MATURATION_TIMEOUT"
                }))?,
            )?;
            return Err("ACTOR_SIGNED_CHECKPOINT_WALL_MATURATION_TIMEOUT".into());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    };
    let maturation_waited_ms = maturation_started.elapsed().as_millis();
    fs::write(
        root.join("actor-native-clock-maturation.json"),
        serde_json::to_vec(&serde_json::json!({
            "target_native_time":native_time,"initial_wall":initial_wall,
            "final_wall":final_wall,"waited_ms":maturation_waited_ms,
            "cap_seconds":45,"result":"SAME_CHECKPOINT_MATURED"
        }))?,
    )?;
    history.advance(target, chain.borrow().checkpoint_replays.clone())?;
    let sync = runtime_ipc::call(&socket, TypedRuntimeCommand::Sync)?;
    if !matches!(
        sync.status,
        ResponseStatus::Accepted | ResponseStatus::Deferred
    ) {
        return Err("ACTOR_FUNDED_SUFFIX_SYNC_NOT_ACCEPTED".into());
    }
    let catchup_started = Instant::now();
    let catchup_deadline = catchup_started + Duration::from_secs(180);
    let caught_up = loop {
        if Instant::now() >= catchup_deadline {
            return Err("ACTOR_FUNDED_SUFFIX_SYNC_DEADLINE".into());
        }
        let status = runtime_ipc::call(&socket, TypedRuntimeCommand::Status)?;
        let status = status.payload.ok_or("ACTOR_FUNDED_SYNC_STATUS_REQUIRED")?;
        if Instant::now() >= catchup_deadline {
            return Err("ACTOR_FUNDED_SUFFIX_SYNC_DEADLINE".into());
        }
        if status.verified_height == target && status.private_scan_height == target {
            break status;
        }
        if status.verified_height > target || status.private_scan_height > target {
            return Err("ACTOR_FUNDED_SYNC_FRONTIER_MISMATCH".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    fs::write(
        root.join("actor-original-joint-signed-catchup.json"),
        serde_json::to_vec(&serde_json::json!({
            "original_startup_height":admission_height,"target_height":target,
            "verified_height":caught_up.verified_height,
            "private_scan_height":caught_up.private_scan_height,
            "generation":caught_up.generation,"sync_phase":caught_up.sync_phase,
            "elapsed_ms":catchup_started.elapsed().as_millis(),
            "history_http_requests":history.requests.load(Ordering::Relaxed),
            "scope":"runtime readiness; native funded proof checked by subsequent genuine IPC observation"
        }))?,
    )?;
    assert_eq!(fs::read(&paths.config)?, admitted_configuration);
    let mut missing = ActorCecWallet::new(
        socket.clone(),
        quote.clone(),
        artifacts.lock.clone(),
        Secret::from_bytes(*salt.as_bytes()),
        Role::ExternalContributor,
    )?;
    assert!(matches!(
        missing.begin_public_operation(agreement, &budget, WriteClass::Routine),
        Err(cec_swap_core::Error::ProductionDisabled)
    ));
    let mut unknown = agreement.clone();
    unknown.confirmation_policy = [0x91; 32];
    assert!(
        ActorPublicAuthority::register(
            paths.storage(),
            unknown,
            Role::ExternalContributor,
            budget.clone()
        )
        .is_err()
    );
    let mut native = actor(&socket, &quote, &artifacts.lock, &salt, &authority)?;
    let genuine = native.observe_native_public(agreement);
    fs::write(
        root.join("actor-ipc-census-diagnostics.json"),
        serde_json::to_vec(
            &serde_json::json!({"classes":authority.qualification_diagnostics(),
            "core_result":genuine.as_ref().err().map(ToString::to_string),
            "stage":"ACTOR_GENUINE_IPC_CENSUS"}),
        )?,
    )?;
    let genuine = swap_stage(genuine, "ACTOR_GENUINE_IPC_CENSUS")?;
    assert_eq!(genuine.0.cursor.height, target);
    assert!(matches!(genuine.0.state, LegState::Funded(_)));
    // Ordinary ObservePublic never retains an extra Joint lease beyond shutdown.
    stage(runtime.stop(), "ACTOR_OBSERVE_ONLY_STOP")?;
    runtime.0 = Some(stage(
        environment.start(&paths.config, &socket, RuntimeOpenOptions::default()),
        "ACTOR_ORIGINAL_RUNTIME_RESTART",
    )?);
    runtime_ipc::call(&socket, TypedRuntimeCommand::Pause)?;
    let scope = stage(
        native.begin_public_operation(agreement, &budget, WriteClass::Routine),
        "ACTOR_FIRST_SCOPE_ACQUIRE",
    )?
    .ok_or("ACTOR_SCOPE_REQUIRED")?;
    stage(scope.check(), "ACTOR_FIRST_SCOPE_CHECK")?;
    let wallet_identity = zeroize::Zeroizing::new(fs::read(paths.keyring.join("llwr-wallet-id"))?);
    let wallet_identity: Hash = wallet_identity
        .as_slice()
        .try_into()
        .map_err(|_| "ACTOR_JOINT_IDENTITY_LENGTH")?;
    assert!(matches!(
        cec_abci::joint_head::OpenedJointHead::open(
            &paths.keyring,
            &paths.wallet.join("indexed-objects-v2").join("objects"),
            cec_abci::joint_head::Context {
                network: agreement.cec_network,
                config: agreement.cec_configuration,
                genesis: agreement.cec_genesis,
                profile: agreement.native_profile
            },
            wallet_identity,
        ),
        Err(cec_abci::joint_head::Error::Busy)
    ));
    let original_cache = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(paths.history.join("cache.lock"))?;
    assert!(original_cache.try_lock().is_err());
    // A second genuine caller waits past the actual IPC ACTOR_WAIT cancellation.
    // Its late response must not cache a read lease after scope exit.
    let mut delayed = actor(&socket, &quote, &artifacts.lock, &salt, &authority)?;
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::scope(|threads| {
        threads.spawn(|| {
            let failed = delayed
                .begin_public_operation(agreement, &budget, WriteClass::Routine)
                .is_err();
            done_tx.send(failed).unwrap();
        });
        assert!(done_rx.recv_timeout(Duration::from_millis(250)).is_err());
        assert!(done_rx.recv_timeout(Duration::from_secs(3)).unwrap());
        drop(scope);
    });
    stage(
        native.observe_native_public(agreement),
        "ACTOR_CANCELED_SCOPE_DRAIN",
    )?;
    stage(runtime.stop(), "ACTOR_CANCELED_SCOPE_STOP")?;
    runtime.0 = Some(stage(
        environment.start(&paths.config, &socket, RuntimeOpenOptions::default()),
        "ACTOR_ORIGINAL_RUNTIME_RESTART",
    )?);
    runtime_ipc::call(&socket, TypedRuntimeCommand::Pause)?;
    // A real Sync command cannot complete while this exact body scope is held.
    let scope = stage(
        native.begin_public_operation(agreement, &budget, WriteClass::Routine),
        "ACTOR_SYNC_SCOPE_ACQUIRE",
    )?
    .ok_or("ACTOR_SCOPE_REQUIRED")?;
    let (sent_tx, sent_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::scope(|threads| {
        threads.spawn(|| {
            sent_tx.send(()).unwrap();
            let r = runtime_ipc::call(&socket, TypedRuntimeCommand::Sync);
            done_tx.send(r).unwrap();
        });
        sent_rx.recv().unwrap();
        assert!(done_rx.recv_timeout(Duration::from_millis(250)).is_err());
        drop(scope); // original cache releases before the blocked actor/Sync gate
        let r = done_rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
        assert!(matches!(
            r.status,
            ResponseStatus::Accepted | ResponseStatus::Deferred
        ));
    });
    stage(runtime.stop(), "ACTOR_SYNC_SCOPE_STOP")?;
    runtime.0 = Some(stage(
        environment.start(&paths.config, &socket, RuntimeOpenOptions::default()),
        "ACTOR_ORIGINAL_RUNTIME_RESTART",
    )?);
    runtime_ipc::call(&socket, TypedRuntimeCommand::Pause)?;
    fs::write(
        root.join("actor-ownership-checks.json"),
        serde_json::to_vec(&serde_json::json!({
            "genuine_funded_ipc":true,"original_joint_writer_excluded":true,
            "original_cache_excluded_while_scope_held":true,
            "canceled_late_census_released":true,"real_sync_blocked_until_scope_drop":true,
            "ordinary_observation_and_scope_restart":true,
            "scope":"native IPC and original ownership checks only; ETH financial operations not yet checked"
        }))?,
    )?;
    // Restore the original authenticated adapter journal and certificates;
    // only the native frontend changes after the original current-wallet initialization.
    let (persistence, retained) = stage(
        PublicAdapterPersistence::open(
            &paths.root.join("actor-public-eth"),
            &paths.root.join("actor-public-eth-keys"),
            budget.clone(),
        ),
        "ACTOR_ADAPTER_ORIGINAL_JOURNAL_REOPEN",
    )?;
    let recovery_bytes = zeroize::Zeroizing::new(persistence.recovery_bytes()?);
    let recovery: AdapterRecovery = serde_json::from_slice(&recovery_bytes)?;
    let certificates = stage(
        cec_swap_eth::public_adapter::restore_certificates(&recovery, &retained),
        "ACTOR_ADAPTER_ORIGINAL_CERTIFICATES",
    )?;
    let mut adapter = stage(
        PublicPairAdapter::qualification(
            ActorLeg {
                actor: native,
                expire_next_scope: false,
                last_public_clock: None,
            },
            evm.rpc(),
            persistence,
            recovery,
            certificates,
            actor_clock,
        ),
        "ACTOR_ADAPTER_ACTOR_FRONTEND_REOPEN",
    )?;
    // This fresh scenario declares its first financial observation at sixty
    // seconds from the original admission basis. No earlier projection is
    // taken or retried, and no accepted baseline or signed history changes.
    // actor11 retains the unsupported twenty-nine-second burst separately.
    let first_financial_target = admission_started
        .checked_add(FIRST_FINANCIAL_OBSERVATION_SECONDS)
        .ok_or("ACTOR_FINANCIAL_CADENCE_OVERFLOW")?;
    let cadence_deadline = admission_monotonic + Duration::from_secs(90);
    let cadence_wait_started = Instant::now();
    loop {
        if Instant::now() >= cadence_deadline {
            return Err("ACTOR_DECLARED_FINANCIAL_CADENCE_DEADLINE".into());
        }
        let observation_upper = actor_clock()
            .checked_add(5)
            .ok_or("ACTOR_FINANCIAL_OBSERVATION_CLOCK_OVERFLOW")?;
        if observation_upper >= first_financial_target {
            break;
        }
        std::thread::sleep(
            cadence_deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(100)),
        );
    }
    align_owned_evm_clock(&evm)?;
    swap_stage(
        engine.reconcile(engine.version(), digest, &mut adapter),
        "ACTOR_ENGINE_INITIAL_RECONCILE",
    )?;
    let financial_observation = engine.public_observation(digest)?;
    let first_financial_upper = financial_observation.safety_now()?;
    let first_financial_elapsed = first_financial_upper
        .checked_sub(admission_started)
        .ok_or("ACTOR_FINANCIAL_CADENCE_ROLLBACK")?;
    if first_financial_elapsed < FIRST_FINANCIAL_OBSERVATION_SECONDS {
        return Err("ACTOR_FINANCIAL_OBSERVATION_BEFORE_DECLARED_CADENCE".into());
    }
    fs::write(
        root.join("actor-first-financial-observation.json"),
        serde_json::to_vec(&serde_json::json!({
            "declared_seconds":FIRST_FINANCIAL_OBSERVATION_SECONDS,
            "actual_elapsed_seconds":first_financial_elapsed,
            "actual_upper":first_financial_upper,
            "remaining_seconds":admission_horizon.saturating_sub(first_financial_upper),
            "cadence_wait_ms":cadence_wait_started.elapsed().as_millis(),
            "retained_usage":budget.usage()?,"retained_forecast":budget.forecast()?,"role_authority_inventory":super::public_composed::role_authority_evidence(&budget)?,
            "routine_files":PolicyVersion::V1_1.routine_files(),
            "scope":"original measured counters and immutable forecast; no preliminary projection or rebasing"
        }))?,
    )?;
    let mut signers = OwnedSigners {
        evm: &evm,
        role: Role::ExternalContributor,
        native: native_signer,
        eth: eth_signer.clone(),
    };
    let before_signed = signed_count(&adapter)?;
    let before_sent = evm
        .submissions()
        .map_err(|_| "ACTOR_LOOPBACK_SUBMISSIONS")?
        .len();
    // Competing original Sync/cache owner forbids financial preparation before
    // signing or raw body; no replacement lock or new role budget is created.
    original_cache.try_lock()?;
    let cache_refusals_before = authority
        .qualification_diagnostics()
        .iter()
        .filter(|(stage, class)| {
            stage == "actor.census.original_cache" && class == "SWAP_WRITER_BUSY"
        })
        .count();
    let denied = engine.execute(
        engine.version(),
        *Secret::generate()?.as_bytes(),
        digest,
        Action::FundExternal,
        &eth_signer,
        &mut adapter,
        &mut signers,
    );
    if !matches!(
        denied,
        Err(cec_swap_core::Error::Adapter
            | cec_swap_core::Error::Busy
            | cec_swap_core::Error::Stale)
    ) {
        return Err(format!(
            "ACTOR_CACHE_REFUSAL_WRONG_CLASS: {}",
            denied
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or("UNEXPECTED_SUCCESS".into())
        )
        .into());
    }
    let cache_refusals_after = authority
        .qualification_diagnostics()
        .iter()
        .filter(|(stage, class)| {
            stage == "actor.census.original_cache" && class == "SWAP_WRITER_BUSY"
        })
        .count();
    if cache_refusals_after <= cache_refusals_before {
        return Err("ACTOR_FINANCIAL_REFUSAL_NOT_BOUND_TO_ORIGINAL_CACHE".into());
    }
    assert_eq!(signed_count(&adapter)?, before_signed);
    assert_eq!(
        evm.submissions()
            .map_err(|_| "ACTOR_LOOPBACK_SUBMISSIONS")?
            .len(),
        before_sent
    );
    original_cache.unlock()?;
    align_owned_evm_clock(&evm)?;
    engine.reconcile(engine.version(), digest, &mut adapter)?;
    adapter.native.expire_next_scope = true;
    let expired = engine.execute(
        engine.version(),
        *Secret::generate()?.as_bytes(),
        digest,
        Action::FundExternal,
        &eth_signer,
        &mut adapter,
        &mut signers,
    );
    if !matches!(expired, Err(cec_swap_core::Error::Deadline)) {
        return Err(format!(
            "ACTOR_EXPECTED_EXPIRED_SCOPE: {}",
            expired
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or("UNEXPECTED_SUCCESS".into())
        )
        .into());
    }
    assert_eq!(signed_count(&adapter)?, before_signed);
    assert_eq!(
        evm.submissions()
            .map_err(|_| "ACTOR_LOOPBACK_SUBMISSIONS")?
            .len(),
        before_sent
    );
    // Failed scopes must release both original leases while authority lives.
    stage(runtime.stop(), "ACTOR_FAILED_SCOPE_STOP")?;
    runtime.0 = Some(stage(
        environment.start(&paths.config, &socket, RuntimeOpenOptions::default()),
        "ACTOR_ORIGINAL_RUNTIME_RESTART",
    )?);
    runtime_ipc::call(&socket, TypedRuntimeCommand::Pause)?;
    align_owned_evm_clock(&evm)?;
    engine.reconcile(engine.version(), digest, &mut adapter)?;
    let receipt = engine.execute(
        engine.version(),
        *Secret::generate()?.as_bytes(),
        digest,
        Action::FundExternal,
        &eth_signer,
        &mut adapter,
        &mut signers,
    )?;
    assert_eq!(receipt.locator.len(), 32);
    assert_eq!(signed_count(&adapter)?, before_signed + 1);
    assert_eq!(
        evm.submissions()
            .map_err(|_| "ACTOR_LOOPBACK_SUBMISSIONS")?
            .len(),
        before_sent + 1
    );
    stage(runtime.stop(), "ACTOR_COMPLETED_SCOPE_STOP")?;
    runtime.0 = Some(stage(
        environment.start(&paths.config, &socket, RuntimeOpenOptions::default()),
        "ACTOR_ORIGINAL_RUNTIME_RESTART",
    )?);
    runtime_ipc::call(&socket, TypedRuntimeCommand::Pause)?;
    stage(
        adapter.native.actor.observe_native_public(agreement),
        "ACTOR_COMPLETED_SCOPE_OBSERVE",
    )?;
    stage(runtime.stop(), "ACTOR_FINAL_STOP")?;
    assert_eq!(budget.identity()?.2, digest);
    fs::write(
        root.join("actor-scope-measurement.json"),
        serde_json::to_vec(
            &serde_json::json!({"result":"PASS_LOCAL_ACTOR_COMPONENT","role_authority_inventory":super::public_composed::role_authority_evidence(&budget)?,"first_financial_observation_declared_seconds":FIRST_FINANCIAL_OBSERVATION_SECONDS,"first_financial_observation_actual_seconds":first_financial_elapsed,"joint_initialization_before_admission":true,"signed_history_http_requests":history.requests.load(Ordering::Relaxed),"native_clock_maturation_wait_ms":maturation_waited_ms,"genuine_ipc":true,"canceled_late_census":true,"sync_excluded":true,"scope_lease_restart":true,"original_cache_refusal_before_signing":true,"expired_permit_refusal_before_signing":true,"eth_raw_submissions":1,"scope":"genuine wallet actor ownership/signing at declared60s cadence with owned loopback EVM; synthetic Sepolia identity/finality; no30s monitor/full-history claim; public execution disabled"}),
        )?,
    )?;
    Ok(())
}
