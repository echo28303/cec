//! Test-only composition of the ordinary maintained role-bundle entry points.
//! Original lab actors are created before the flow; recovery never fabricates
//! actor history or renames authenticated public-journal paths at capture time.
use super::{
    ActorConfig, PublicActor, Result, check, digest, public_recovery::Counters, recovery_bundle,
};
use cec_swap_core::{
    Hash,
    engine::SwapEngine,
    public_policy::PublicPolicy,
    public_store::{
        NativeCensusDomain, NativeCensusRoot, RoleLease, SharedRoleBudget, Usage, WriteClass,
    },
    terms::SignedAgreement,
};
use cec_swap_eth::public_adapter::{AdapterRecovery, PublicAdapterPersistence};
use cec_wallet::{
    runtime_client::RuntimeClient,
    runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

pub(super) struct ComposedCapture {
    pub original_config: ActorConfig,
    pub archive: PathBuf,
    pub keyring: PathBuf,
    /// Retained directly from authoritative live keyrings after the ordinary
    /// export's legitimate census writes, separately from the archive.
    pub independent_latest_heads: Value,
    pub engine_head: Hash,
    pub engine_digest: Hash,
    pub adapter_head: Hash,
    pub adapter_digest: Hash,
    pub budget_head: (u64, Hash),
    pub budget_usage: Usage,
    pub budget_forecast: Usage,
    pub budget_allocations: Value,
    pub role_authority_inventory: Value,
    pub native_census: Value,
    pub native_report: Value,
    pub counters: Counters,
}
pub(super) struct ComposedRestored {
    pub config: ActorConfig,
    pub config_path: PathBuf,
    pub root: PathBuf,
    pub native_config: PathBuf,
    pub native_report: Value,
    pub readiness: Value,
    pub native_census: Value,
    pub engine_head: Hash,
    pub engine_digest: Hash,
    pub adapter_head: Hash,
    pub adapter_digest: Hash,
    pub budget_head: (u64, Hash),
    pub budget_usage: Usage,
    pub budget_forecast: Usage,
    pub budget_allocations: Value,
    pub role_authority_inventory: Value,
    pub complete_target_retention: Value,
    pub counters: Counters,
}
/// Unix sockets have a short pathname limit. Keep IPC in a fresh owner-only
/// directory independent of long evidence paths; daemon handles own the socket.
struct RecoveryIpcDirectory(PathBuf);
impl RecoveryIpcDirectory {
    fn create() -> Result<Self> {
        let path =
            PathBuf::from("/tmp").join(format!("cec-rec-{}", hex::encode(&super::random()?[..12])));
        private_dir(&path)?;
        Ok(Self(path))
    }
    fn socket(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for RecoveryIpcDirectory {
    fn drop(&mut self) {
        // Remove only this owned directory when the managed daemon already left
        // it empty. A retained file or live socket prevents directory removal.
        let _ = fs::remove_dir(&self.0);
    }
}
fn private_dir(path: &Path) -> Result<()> {
    check(
        path.is_absolute() && !path.try_exists()?,
        "COMPOSED_RECOVERY_FRESH_DIRECTORY",
    )?;
    fs::DirBuilder::new().mode(0o700).create(path)?;
    File::open(path.parent().ok_or("COMPOSED_RECOVERY_PARENT")?)?.sync_all()?;
    Ok(())
}
fn native_recovery_observer(
    root: &Path,
) -> Result<cec_crypto::tree_pages::PublicationObserverLease> {
    // Joining the role census does not install the low-level native callback.
    // This local lease observes publications only; an operational budget always
    // takes precedence, including a refused or expired operational authority.
    Ok(cec_wallet::swap_actor_client::register_local_publication_observer(root)?)
}
fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut measurement =
        cec_swap_core::store::retention_measurement::PathMutation::begin(&[path])?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    measurement.checkpoint()?;
    file.write_all(bytes)?;
    measurement.checkpoint()?;
    file.sync_all()?;
    File::open(path.parent().ok_or("COMPOSED_RECOVERY_PARENT")?)?.sync_all()?;
    Ok(())
}
fn relative(root: &Path, path: &Path) -> Result<PathBuf> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| "COMPOSED_RECOVERY_RELATIVE_LAYOUT")?;
    check(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
        "COMPOSED_RECOVERY_RELATIVE_LAYOUT",
    )?;
    Ok(relative.into())
}
fn configured(config: &Value, field: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(
        config[field]
            .as_str()
            .ok_or("COMPOSED_RECOVERY_CONFIGURATION")?,
    ))
}
fn policy(q: &SignedAgreement) -> PublicPolicy {
    let a = &q.terms;
    PublicPolicy {
        cec_genesis: a.cec_genesis,
        cec_network: a.cec_network,
        cec_configuration: a.cec_configuration,
        native_profile: a.native_profile,
        external: a.external.clone(),
    }
}
fn census_roots(root: &Path, config: &Value) -> Result<Vec<NativeCensusRoot>> {
    [
        ("wallet_dir", NativeCensusDomain::Native),
        ("keyring_dir", NativeCensusDomain::Metadata),
        ("history_cache", NativeCensusDomain::Native),
        ("public_pages_v2", NativeCensusDomain::Native),
    ]
    .into_iter()
    .map(|(field, domain)| {
        Ok(NativeCensusRoot {
            member: relative(root, &configured(config, field)?)?
                .to_str()
                .ok_or("COMPOSED_RECOVERY_RELATIVE_LAYOUT")?
                .into(),
            domain,
        })
    })
    .collect()
}
fn engine_paths(c: &ActorConfig) -> (PathBuf, PathBuf) {
    (
        c.engine_directory
            .clone()
            .unwrap_or_else(|| c.directory.join("engine")),
        c.engine_keyring
            .clone()
            .unwrap_or_else(|| c.directory.join("engine-keyring")),
    )
}
fn open_budget(
    c: &ActorConfig,
    q: &SignedAgreement,
    public: &PublicActor,
) -> Result<SharedRoleBudget> {
    let budget = SharedRoleBudget::open(
        &c.run,
        &c.directory.join("public-budget"),
        &c.directory.join("public-budget-keyring"),
        q.terms.confirmation_policy,
        RoleLease::acquire_for_role_root(
            cec_swap_core::public_policy::CHAIN_ID,
            public.eth_address.ok_or("COMPOSED_RECOVERY_ACCOUNT")?,
            &c.run,
        )?,
        q.verify()?,
    )?;
    super::public_composed::role_authority_evidence(&budget)?;
    Ok(budget)
}
struct Replay {
    engine_head: Hash,
    engine_digest: Hash,
    adapter_head: Hash,
    adapter_digest: Hash,
    budget_head: (u64, Hash),
    budget_usage: Usage,
    budget_forecast: Usage,
    budget_allocations: Value,
    role_authority_inventory: Value,
}
fn authenticated_replay(
    c: &ActorConfig,
    q: &SignedAgreement,
    public: &PublicActor,
    budget: &SharedRoleBudget,
) -> Result<Replay> {
    let (engine_dir, engine_keys) = engine_paths(c);
    let engine =
        SwapEngine::capture_public_recovery(&engine_dir, &engine_keys, policy(q), budget.clone())?;
    check(
        engine.swaps() == vec![q.verify()?] && engine.status(q.verify()?)?.role == c.role,
        "COMPOSED_RECOVERY_ENGINE_SCOPE",
    )?;
    let (adapter, headers) = PublicAdapterPersistence::open(
        &c.directory.join("adapter"),
        &c.directory.join("adapter-keyring"),
        budget.clone(),
    )?;
    let raw = zeroize::Zeroizing::new(adapter.recovery_bytes()?);
    let recovered: AdapterRecovery = serde_json::from_slice(&raw)?;
    cec_swap_eth::public_adapter::validate_public_recovery(
        &raw,
        &q.terms,
        &recovered.pins,
        &c.signer(),
        public.eth_address.ok_or("COMPOSED_RECOVERY_ACCOUNT")?,
    )?;
    cec_swap_eth::public_adapter::restore_certificates(&recovered, &headers)?;
    check(
        recovered.account.role == c.role,
        "COMPOSED_RECOVERY_ACCOUNT_ROLE",
    )?;
    let monitor = cec_swap_core::public_monitor::EncryptedMonitorStore::open(
        &c.directory.join("public-monitor"),
        &c.directory.join("public-monitor-keyring"),
        q.terms.confirmation_policy,
        budget.clone(),
    )?;
    check(
        monitor.plan().agreement_digest == q.verify()?
            && monitor.plan().account == public.eth_address.ok_or("COMPOSED_RECOVERY_ACCOUNT")?,
        "COMPOSED_RECOVERY_MONITOR_SCOPE",
    )?;
    monitor.check_current()?;
    engine.check_current()?;
    Ok(Replay {
        engine_head: engine.retained_head()?,
        engine_digest: engine.state_digest()?,
        adapter_head: adapter.retained_head()?,
        adapter_digest: digest(&raw),
        budget_head: budget.head()?,
        budget_usage: budget.usage()?,
        budget_forecast: budget.forecast()?,
        budget_allocations: serde_json::to_value(budget.allocations()?)?,
        role_authority_inventory: super::public_composed::role_authority_evidence(budget)?,
    })
}
fn heads(c: &ActorConfig, native: &Value) -> Result<Value> {
    let hash =
        |path: PathBuf| -> Result<Value> { Ok(serde_json::to_value(digest(&fs::read(path)?))?) };
    let mut result = json!({
        "actor":hash(c.directory.join("keyring/current-head"))?,
        "native":hash(configured(native,"keyring_dir")?.join("current-head"))?,
        "engine":hash(engine_paths(c).1.join("current-head"))?,
        "adapter":hash(c.directory.join("adapter-keyring/current-head"))?,
        "budget":hash(c.directory.join("public-budget-keyring/current-head"))?
    });
    if c.directory
        .join("public-monitor-keyring/current-head")
        .try_exists()?
    {
        result["monitor"] = hash(c.directory.join("public-monitor-keyring/current-head"))?;
    }
    Ok(result)
}
fn open_readiness_client(
    role_root: &Path,
    socket: &Path,
    authority: recovery_bundle::VerifiedRecoveryQuery,
) -> Result<(recovery_bundle::RecoveryStatusClient, PathBuf)> {
    let state = role_root.join(format!(
        "recovery-metadata/readiness-client-{}",
        hex::encode(super::random()?)
    ));
    private_dir(&state)?;
    let client = authority.open_status_client(socket, &state)?;
    Ok((client, state))
}
/// Create a fresh private client binding and debit its retained context before
/// any caller starts a daemon or dispatches a command.
pub(super) fn open_budgeted_runtime_client(
    socket: &Path,
    state: &Path,
    budget: &SharedRoleBudget,
) -> Result<RuntimeClient> {
    private_dir(state)?;
    // Opening the client persists its socket binding, without connecting or
    // dispatching any command. Its state directory must already be private.
    let client = RuntimeClient::open_public(socket, state, budget.clone())?;
    let context = state.join("context.json");
    // Retain the immutable exact hash ticket after publication. In Routine
    // mode the authenticated precharge overlaps this ticket, so only its new
    // ledger record is additional; context bytes/files are never charged twice.
    budget.register_file(
        &context,
        Usage {
            metadata_bytes: fs::metadata(&context)?.len(),
            files: 1,
            ..Default::default()
        },
        WriteClass::Routine,
    )?;
    let expected_usage = Usage {
        metadata_bytes: fs::metadata(&context)?.len(),
        files: 1,
        ..Default::default()
    };
    let member = relative(&budget.paths()?.0, &context)?
        .to_str()
        .ok_or("COMPOSED_CLIENT_CONTEXT_MEMBER")?
        .to_owned();
    let exact_hash = digest(&fs::read(&context)?);
    let matching = budget
        .allocations()?
        .into_iter()
        .filter(|entry| entry.0 == member && entry.1 == 0)
        .collect::<Vec<_>>();
    check(
        matching.len() == 1 && matching[0].2 == exact_hash && matching[0].3 == expected_usage,
        "COMPOSED_CLIENT_IMMUTABLE_CONTEXT_ALLOCATION",
    )?;
    Ok(client)
}
/// The caller first drops its actual Wallet, engine, adapter, monitor, budget and
/// role lease. The ordinary exporter reopens and authenticates original stores.
pub(super) fn qualification_export_composed_role(
    config_path: &Path,
    c: &ActorConfig,
    target_height: u64,
    artifact_root: &Path,
    operation_files: &[PathBuf],
) -> Result<ComposedCapture> {
    check(
        !artifact_root.starts_with(&c.run) && !c.run.starts_with(artifact_root),
        "COMPOSED_RECOVERY_PATH_OVERLAP",
    )?;
    cec_swap_core::store::retention_measurement::join_registered_role(&c.run, artifact_root)?;
    let _native_artifact_observer = native_recovery_observer(artifact_root)?;
    private_dir(artifact_root)?;
    let original_config_bytes = fs::read(config_path)?;
    let original_config: ActorConfig = serde_json::from_slice(&original_config_bytes)?;
    check(
        serde_json::to_value(&original_config)? == serde_json::to_value(c)?,
        "COMPOSED_RECOVERY_ORIGINAL_CONFIG",
    )?;
    let deadline = Instant::now() + Duration::from_secs(1800);
    let source_native: Value = serde_json::from_slice(&fs::read(c.wallet_config())?)?;
    let selected_joint = fs::read(configured(&source_native, "keyring_dir")?.join("current-head"))?
        .starts_with(b"CEC-WALLET-JOINT-HEAD-v2\n");
    let migration_started = Instant::now();
    let environment = RuntimeEnvironment::load_until(&c.wallet_config(), deadline)?;
    let migration_ipc = RecoveryIpcDirectory::create()?;
    let migration = environment.start_until(
        &c.wallet_config(),
        &migration_ipc.socket("migration.sock"),
        RuntimeOpenOptions {
            migrate_legacy: true,
            offline_height: (!selected_joint).then_some(target_height),
        },
        deadline,
    )?;
    let migration_shutdown = migration.shutdown()?;
    let migration_elapsed_ms = migration_started.elapsed().as_millis();
    check(
        fs::read(configured(&source_native, "keyring_dir")?.join("current-head"))?
            .starts_with(b"CEC-WALLET-JOINT-HEAD-v2\n"),
        "COMPOSED_RECOVERY_NATIVE_FORMAT",
    )?;
    // Migration changes the maintained native selection. Retain the registered
    // original configuration unchanged; a separately accounted operating
    // configuration explicitly selects Joint routing through a stopped socket.
    let mut operating = c.clone();
    operating.actor_socket = Some(migration_ipc.socket("migration.sock"));
    let operating_config_path = c.run.join(format!(
        "operating-actor-config-{}.json",
        hex::encode(super::random()?)
    ));
    let operating_config_bytes = serde_json::to_vec(&operating)?;
    {
        let (actor, state) = super::state(c)?;
        let quote = state.quote.as_ref().ok_or("COMPOSED_RECOVERY_QUOTE")?;
        let public: PublicActor =
            serde_json::from_slice(&fs::read(c.directory.join("public.json"))?)?;
        let budget = open_budget(c, quote, &public)?;
        super::public_composed::precharge_metadata_publication(
            &budget,
            &operating_config_path,
            &operating_config_bytes,
            WriteClass::EssentialRecovery,
        )?;
        save(&operating_config_path, &operating_config_bytes)?;
        budget.register_file(
            &operating_config_path,
            Usage {
                metadata_bytes: operating_config_bytes.len() as u64,
                files: 1,
                ..Default::default()
            },
            WriteClass::EssentialRecovery,
        )?;
        actor.check_current()?;
        check(
            fs::read(config_path)? == original_config_bytes,
            "COMPOSED_RECOVERY_ORIGINAL_CONFIG_CHANGED",
        )?;
    }
    let c = &operating;
    let archive = artifact_root.join("portable");
    let keyring = artifact_root.join("portable-keyring");
    let request = artifact_root.join("export-request.json");
    save(
        &request,
        &serde_json::to_vec(
            &json!({"directory":archive,"recovery_keyring":keyring,"operation_files":operation_files}),
        )?,
    )?;
    let export_started = Instant::now();
    let mut exported = recovery_bundle::export_public_bundle(&operating_config_path, c, &request)?;
    let export_elapsed_ms = export_started.elapsed().as_millis();
    exported["qualification_timings"] =
        json!({"migration_elapsed_ms":migration_elapsed_ms,"export_elapsed_ms":export_elapsed_ms});
    save(
        &artifact_root.join("export-result.json"),
        &serde_json::to_vec(&exported)?,
    )?;
    check(
        exported["public_execution_enabled"] == false,
        "COMPOSED_RECOVERY_EXECUTION_GATE",
    )?;
    let counters: Counters = serde_json::from_value(exported["counters"].clone())?;
    let native_config: Value = serde_json::from_slice(&fs::read(c.wallet_config())?)?;
    // Obtain the trusted anchors directly under authoritative original leases;
    // never decrypt a backup to decide which private history is latest.
    let mut captured_native_report = exported["native_report"].clone();
    captured_native_report["migration_shutdown"] = serde_json::to_value(migration_shutdown)?;
    captured_native_report["operating_actor_config"] = json!(operating_config_path);
    captured_native_report["operating_actor_socket"] = json!(c.actor_socket);
    captured_native_report["runtime_running_after_capture"] = json!(false);
    captured_native_report["composed_timings"] =
        json!({"migration_elapsed_ms":migration_elapsed_ms,"export_elapsed_ms":export_elapsed_ms});
    check(
        captured_native_report["verified_height"] == target_height,
        "COMPOSED_RECOVERY_NATIVE_HEIGHT",
    )?;
    let (actor, state) = super::state(c)?;
    let quote = state.quote.as_ref().ok_or("COMPOSED_RECOVERY_QUOTE")?;
    let public: PublicActor = serde_json::from_slice(&fs::read(c.directory.join("public.json"))?)?;
    // The exporter has returned and released its sealed job capability. Its
    // legitimate V1.1 reservation precedes the archive quota capture, so reopen
    // and authenticate the final ORIGINAL budget now, before reading a manifest.
    // This is an independent trust anchor, never an archive-selected latest head.
    let budget = open_budget(c, quote, &public)?;
    let replay = authenticated_replay(c, quote, &public, &budget)?;
    let independent_latest_heads = heads(c, &native_config)?;
    let independent_budget_anchor = json!({
        "schema":"cec-composed-independent-post-export-budget-anchor-v1",
        "budget_head":replay.budget_head,"budget_usage":replay.budget_usage,
        "budget_forecast":replay.budget_forecast,
        "role_authority_inventory":replay.role_authority_inventory,
        "raw_current_head_sha256":independent_latest_heads["budget"],
        "source":"reopened authenticated original stores after export job completion",
        "captured_before_archive_manifest_read":true,
        "pre_export_budget_unchanged":"NOT_REQUIRED_LEGITIMATE_EXPORT_JOB_RESERVATION",
        "archive_head_equality":"CHECKED_BY_IMPORT_AGAINST_THIS_INDEPENDENT_ANCHOR"
    });
    save(
        &artifact_root.join("independent-post-export-budget-anchor.json"),
        &serde_json::to_vec(&independent_budget_anchor)?,
    )?;
    captured_native_report["independent_post_export_budget_anchor"] = independent_budget_anchor;
    let (manifest_plaintext_bytes, manifest_ciphertext_bytes) =
        super::public_recovery::qualification_manifest_sizes(
            &archive.join(if budget.policy_version()?.recovery_version() == 3 {
                "v3"
            } else {
                "v4"
            }),
            &keyring,
            &budget,
        )?;
    captured_native_report["manifest_sizes"] = json!({
        "plaintext_bytes":manifest_plaintext_bytes,"ciphertext_bytes":manifest_ciphertext_bytes,
        "measurement":"authenticated canonical retained AGE manifest; maintained reader"
    });
    let roots = census_roots(&c.run, &native_config)?;
    let census =
        cec_swap_core::public_store::measure_live_native_census(&c.run, &roots, target_height)?;
    // The maintained census/budget APIs normalize the input roots. Compare the
    // authenticated recorded root vector to that authoritative normalized result.
    let roots = census.roots.clone();
    let native_census = serde_json::to_value(&census)?;
    save(
        &artifact_root.join("original-live-native-census.json"),
        &serde_json::to_vec(&native_census)?,
    )?;
    let original = budget
        .live_native_census()?
        .ok_or("COMPOSED_RECOVERY_CENSUS_BINDING")?;
    let context_matches = original.0 == budget.native_census_binding(&quote.terms, &roots)?;
    let roots_match = original.1 == roots;
    let highwater_covers_measured = original.2.projected(census.usage) == original.2;
    save(
        &artifact_root.join("census-binding-check.json"),
        &serde_json::to_vec(
            &json!({"context_matches":context_matches,"roots_match":roots_match,
            "highwater_covers_measured":highwater_covers_measured,"recorded_roots":original.1,
            "measured_roots":roots,"recorded_highwater":original.2,"measured_usage":census.usage}),
        )?,
    )?;
    check(
        context_matches && roots_match && highwater_covers_measured,
        "COMPOSED_RECOVERY_CENSUS_BINDING",
    )?;
    actor.check_current()?;
    check(
        independent_latest_heads == heads(c, &native_config)?
            && replay.budget_head == budget.head()?,
        "COMPOSED_RECOVERY_CAPTURE_CHANGED",
    )?;
    Ok(ComposedCapture {
        original_config: c.clone(),
        archive,
        keyring,
        independent_latest_heads,
        engine_head: replay.engine_head,
        engine_digest: replay.engine_digest,
        adapter_head: replay.adapter_head,
        adapter_digest: replay.adapter_digest,
        budget_head: replay.budget_head,
        budget_usage: replay.budget_usage,
        budget_forecast: replay.budget_forecast,
        budget_allocations: replay.budget_allocations,
        role_authority_inventory: replay.role_authority_inventory,
        native_census,
        native_report: captured_native_report,
        counters,
    })
}
/// Current restored-target coverage, independently of the combined observer.
/// Called only after the native runtime joins and the last target ledger append.
/// Named hard-link aliases count separately; lengths are not allocated blocks.
fn restored_target_current_retention(root: &Path, budget: &SharedRoleBudget) -> Result<Value> {
    check(
        root.is_absolute() && root.canonicalize()? == root,
        "COMPOSED_RECOVERY_TARGET_CANONICAL_ROOT",
    )?;
    let mut pending = vec![root.to_owned()];
    let mut regular_files = 0u64;
    let mut logical_bytes = 0u64;
    let mut directories = 0u64;
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            directories = directories
                .checked_add(1)
                .ok_or(cec_swap_core::Error::Limit)?;
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            regular_files = regular_files
                .checked_add(1)
                .ok_or(cec_swap_core::Error::Limit)?;
            logical_bytes = logical_bytes
                .checked_add(metadata.len())
                .ok_or(cec_swap_core::Error::Limit)?;
        } else {
            return Err("COMPOSED_RECOVERY_TARGET_NON_REGULAR_PATH".into());
        }
    }
    let inventory = budget.role_authority_inventory()?;
    let pair_usage = inventory.usage();
    let complete_files = regular_files
        .checked_add(pair_usage.files)
        .ok_or(cec_swap_core::Error::Limit)?;
    let complete_bytes = logical_bytes
        .checked_add(pair_usage.total_bytes()?)
        .ok_or(cec_swap_core::Error::Limit)?;
    let usage = budget.usage()?;
    let files_covered = complete_files <= usage.files;
    let bytes_covered = complete_bytes <= usage.total_bytes()?;
    Ok(
        json!({"result":if files_covered && bytes_covered {"PASS_COMPLETE_RESTORED_CURRENT_COVERAGE"} else {"FAIL_COMPLETE_RESTORED_CURRENT_COVERAGE"},
        "role_root_only":{"regular_files":regular_files,"logical_file_bytes":logical_bytes,"directories":directories},
        "current_host_authority_pair":super::public_composed::role_authority_evidence(budget)?,
        "complete_restored_target":{"regular_files":complete_files,"logical_file_bytes":complete_bytes,"host_pair_counted_once":true,
            "charged_files_cover_current_retention":files_covered,"charged_bytes_cover_current_retention":bytes_covered},
        "budget_usage":usage,"coverage_passed":files_covered && bytes_covered,
        "scope":"only stopped restored c.run regular named paths plus its exact sealed current-host authority pair; source/archive/extraction outside c.run excluded",
        "combined_role_recorder_used_as_target_only_census":false,
        "logical_file_lengths_are_st_blocks":false,
        "historical_transient_peak":"NOT_ESTABLISHED_BY_CURRENT_TREE_CENSUS"}),
    )
}
/// The source role root must be unavailable. This calls the ordinary importer
/// with separately retained expected latest heads, then genuine native startup
/// and status, with all automatic financial work disabled for the readiness check.
pub(super) fn qualification_import_composed_role(
    capture: &ComposedCapture,
    destination_root: &Path,
) -> Result<ComposedRestored> {
    let source = &capture.original_config;
    cec_swap_core::store::retention_measurement::join_registered_role(
        &source.run,
        destination_root,
    )?;
    check(
        !source.run.try_exists()?,
        "COMPOSED_RECOVERY_SOURCE_STILL_AVAILABLE",
    )?;
    check(
        !destination_root.try_exists()?,
        "COMPOSED_RECOVERY_FRESH_DIRECTORY",
    )?;
    // Extraction itself has only guarded streaming writes. Native archive
    // restoration/cache repair first publishes after extraction is relocated
    // beneath this root. Hold its callback through stopped readiness and the
    // final census, including all early-error exits.
    let _native_restore_observer = native_recovery_observer(destination_root)?;
    let mut c = source.clone();
    c.run = destination_root.into();
    c.directory = destination_root.join(relative(&source.run, &source.directory)?);
    c.wallet_configuration = Some(destination_root.join(format!(
        "recovery-metadata/operating-wallet-{}.json",
        hex::encode(super::random()?)
    )));
    c.engine_directory = source
        .engine_directory
        .as_ref()
        .map(|p| relative(&source.run, p).map(|r| destination_root.join(r)))
        .transpose()?;
    c.engine_keyring = source
        .engine_keyring
        .as_ref()
        .map(|p| relative(&source.run, p).map(|r| destination_root.join(r)))
        .transpose()?;
    check(
        source.actor_socket.is_some(),
        "COMPOSED_RECOVERY_NATIVE_FORMAT",
    )?;
    let readiness_ipc = RecoveryIpcDirectory::create()?;
    c.actor_socket = Some(readiness_ipc.socket("readiness.sock"));
    let parent = destination_root
        .parent()
        .ok_or("COMPOSED_RECOVERY_PARENT")?;
    let bootstrap_config_path = parent.join(format!(
        ".composed-restored-config-{}.json",
        hex::encode(super::random()?)
    ));
    cec_swap_core::store::retention_measurement::join_registered_role(
        destination_root,
        &bootstrap_config_path,
    )?;
    save(&bootstrap_config_path, &serde_json::to_vec(&c)?)?;
    let request_path = parent.join(format!(
        ".composed-import-request-{}.json",
        hex::encode(super::random()?)
    ));
    cec_swap_core::store::retention_measurement::join_registered_role(
        destination_root,
        &request_path,
    )?;
    save(
        &request_path,
        &serde_json::to_vec(
            &json!({"directory":capture.archive,"recovery_keyring":capture.keyring,"independently_retained_heads":capture.independent_latest_heads}),
        )?,
    )?;
    let import_started = Instant::now();
    let authenticated = recovery_bundle::import_public_bundle_authenticated(
        &bootstrap_config_path,
        &c,
        &request_path,
    )?;
    let verified = authenticated
        .verified
        .ok_or("COMPOSED_RECOVERY_READINESS_AUTHORITY")?;
    let mut imported = authenticated.report;
    let import_elapsed_ms = import_started.elapsed().as_millis();
    imported["qualification_import_elapsed_ms"] = json!(import_elapsed_ms);
    let result_path = parent.join(format!(
        ".composed-import-result-{}.json",
        hex::encode(super::random()?)
    ));
    cec_swap_core::store::retention_measurement::join_registered_role(
        destination_root,
        &result_path,
    )?;
    save(&result_path, &serde_json::to_vec(&imported)?)?;
    check(
        imported["latest_private_history_verified"] == true
            && imported["eth_signing_history_ready"] == true
            && imported["public_execution_enabled"] == false,
        "COMPOSED_RECOVERY_READINESS_GATE",
    )?;
    check(
        imported["native_report"]["public_cache"] == "VERIFIED",
        "COMPOSED_RECOVERY_NATIVE_CACHE",
    )?;
    let native_config = c.wallet_config();
    let config: Value = serde_json::from_slice(&fs::read(&native_config)?)?;
    let target = imported["native_report"]["verified_height"]
        .as_u64()
        .ok_or("COMPOSED_RECOVERY_NATIVE_HEIGHT")?;
    check(
        target
            == capture.native_report["verified_height"]
                .as_u64()
                .ok_or("COMPOSED_RECOVERY_NATIVE_HEIGHT")?,
        "COMPOSED_RECOVERY_NATIVE_HEIGHT",
    )?;
    let (actor, state) = super::state(&c)?;
    let quote = state.quote.as_ref().ok_or("COMPOSED_RECOVERY_QUOTE")?;
    let public: PublicActor = serde_json::from_slice(&fs::read(c.directory.join("public.json"))?)?;
    let budget = open_budget(&c, quote, &public)?;
    let query_authority = verified.consume(&budget)?;
    let config_path = c.run.join(format!(
        "operating-actor-config-{}.json",
        hex::encode(super::random()?)
    ));
    let actor_config_bytes = serde_json::to_vec(&c)?;
    let config_requires_precharge =
        budget.policy_version()? == cec_swap_core::public_policy::PolicyVersion::V1_1;
    super::public_composed::precharge_metadata_publication(
        &budget,
        &config_path,
        &actor_config_bytes,
        WriteClass::EssentialRecovery,
    )?;
    let config_precharge_head = budget.head()?;
    save(&config_path, &actor_config_bytes)?;
    let config_allocation = Usage {
        metadata_bytes: actor_config_bytes.len() as u64,
        files: 1,
        ..Default::default()
    };
    budget.register_file(
        &config_path,
        config_allocation,
        WriteClass::EssentialRecovery,
    )?;
    let replay = authenticated_replay(&c, quote, &public, &budget)?;
    // Every original ticket remains exact. Import reports actual additions for
    // retained generated metadata and archives, plus ledger overhead; staging
    // appears separately in the measured transient peak before verified disposal;
    // the operating ActorConfig adds its own named ticket and durable record.
    let mut expected_allocations: Vec<(String, u64, Hash, Usage)> =
        serde_json::from_value(capture.budget_allocations.clone())?;
    let additions: Vec<(String, u64, Hash, Usage)> =
        serde_json::from_value(imported["recovery_accounting"]["added_allocations"].clone())?;
    for (name, sequence, hash, usage) in &additions {
        check(
            *sequence == 0
                && usage.files == 1
                && !expected_allocations
                    .iter()
                    .any(|(old, seq, _, _)| old == name && seq == sequence)
                && fs::metadata(c.run.join(name))?.len() == usage.total_bytes()?
                && recovery_bundle::hash_private_file(&c.run.join(name), usage.total_bytes()?)?
                    == *hash,
            "COMPOSED_RECOVERY_ADDITIONAL_PATH_BINDING",
        )?;
    }
    expected_allocations.extend(additions);
    expected_allocations.push((
        relative(&c.run, &config_path)?
            .to_str()
            .ok_or("COMPOSED_RECOVERY_RELATIVE_LAYOUT")?
            .into(),
        0,
        digest(&actor_config_bytes),
        config_allocation,
    ));
    expected_allocations.sort_by(|a, b| (&a.0, a.1, a.2).cmp(&(&b.0, b.1, b.2)));
    let import_before_head: (u64, Hash) =
        serde_json::from_value(imported["recovery_accounting"]["before_head"].clone())?;
    let import_after_head: (u64, Hash) =
        serde_json::from_value(imported["recovery_accounting"]["after_head"].clone())?;
    let import_before_usage: Usage =
        serde_json::from_value(imported["recovery_accounting"]["before_usage"].clone())?;
    let import_after_usage: Usage =
        serde_json::from_value(imported["recovery_accounting"]["after_usage"].clone())?;
    let (_, budget_dir, _) = budget.paths()?;
    let record_bytes =
        fs::metadata(budget_dir.join(format!("{}.age", hex::encode(replay.budget_head.1))))?.len();
    let precharge_record_bytes = if config_requires_precharge {
        fs::metadata(budget_dir.join(format!("{}.age", hex::encode(config_precharge_head.1))))?
            .len()
    } else {
        0
    };
    let config_ledger_records = if config_requires_precharge { 2 } else { 1 };
    let expected_usage = import_after_usage
        .checked_add(config_allocation)?
        .checked_add(Usage {
            metadata_bytes: record_bytes
                .checked_add(precharge_record_bytes)
                .ok_or(cec_swap_core::Error::Limit)?,
            files: config_ledger_records,
            ..Default::default()
        })?;
    // The archive must contain the exact final source quota head independently
    // retained after the sealed export finished. Legitimate job reservation is
    // not an unchanged-before/after-export invariant.
    check(
        import_before_head == capture.budget_head && import_before_usage == capture.budget_usage,
        "COMPOSED_RECOVERY_INDEPENDENT_POST_EXPORT_BUDGET_ANCHOR",
    )?;
    check(
        replay.engine_head == capture.engine_head
            && replay.engine_digest == capture.engine_digest
            && replay.adapter_head == capture.adapter_head
            && replay.adapter_digest == capture.adapter_digest
            && config_precharge_head.0
                == import_after_head.0 + u64::from(config_requires_precharge)
            && replay.budget_head.0 == import_after_head.0 + config_ledger_records
            && replay.budget_usage == expected_usage
            && replay.budget_forecast == capture.budget_forecast
            && replay.budget_allocations == serde_json::to_value(expected_allocations)?,
        "COMPOSED_RECOVERY_ORIGINAL_REPLAY",
    )?;
    let deadline = Instant::now() + Duration::from_secs(1800);
    let readiness_started = Instant::now();
    let environment = RuntimeEnvironment::load_until(&native_config, deadline)?
        .with_observation_only(None, [0; 32]);
    let socket = c
        .actor_socket
        .as_ref()
        .ok_or("COMPOSED_RECOVERY_NATIVE_FORMAT")?;
    let (client, client_root) = open_readiness_client(&c.run, socket, query_authority)?;
    let runtime = environment.start_until(
        &native_config,
        socket,
        RuntimeOpenOptions {
            migrate_legacy: false,
            offline_height: None,
        },
        deadline,
    )?;
    let restart_elapsed_ms = readiness_started.elapsed().as_millis();
    let result = (|| -> Result<Value> {
        let status = client.status_details()?;
        check(
            status.verified_height == target
                && status.private_scan_height == target
                && !status.seed_only_guard
                && !status.contradiction_guard,
            "COMPOSED_RECOVERY_NATIVE_READINESS",
        )?;
        let mut report = serde_json::to_value(status)?;
        report["operating_actor_socket"] = json!(socket);
        report["operating_actor_config"] = json!(config_path);
        report["retained_readiness_client_state"] = json!(client_root);
        Ok(report)
    })();
    let shutdown_started = Instant::now();
    let shutdown = runtime.shutdown()?;
    let shutdown_elapsed_ms = shutdown_started.elapsed().as_millis();
    let mut readiness = result?;
    readiness["composed_timings"] = json!({"import_elapsed_ms":import_elapsed_ms,
        "restart_elapsed_ms":restart_elapsed_ms,"readiness_elapsed_ms":readiness_started.elapsed().as_millis(),
        "shutdown_elapsed_ms":shutdown_elapsed_ms});
    readiness["shutdown"] = serde_json::to_value(shutdown)?;
    readiness["runtime_running_after_readiness"] = json!(false);
    readiness["ipc_directory_scope"] =
        json!("temporary owned directory; removed only when empty after shutdown");
    let roots = census_roots(&c.run, &config)?;
    let measured = cec_swap_core::public_store::measure_live_native_census(&c.run, &roots, target)?;
    let roots = measured.roots.clone();
    let binding = budget.native_census_binding(&quote.terms, &roots)?;
    let original = budget
        .live_native_census()?
        .ok_or("COMPOSED_RECOVERY_CENSUS_BINDING")?;
    check(
        original.0 == binding && original.1 == roots,
        "COMPOSED_RECOVERY_CENSUS_BINDING",
    )?;
    budget.observe_live_native_census(
        measured.usage,
        binding,
        &roots,
        WriteClass::EssentialRecovery,
    )?;
    let native_census = serde_json::to_value(measured)?;
    actor.check_current()?;
    let complete_target_retention = restored_target_current_retention(&c.run, &budget)?;
    save(
        &capture
            .archive
            .parent()
            .ok_or("COMPOSED_RECOVERY_TARGET_REPORT_PARENT")?
            .join("restored-current-accounting.json"),
        &serde_json::to_vec(&complete_target_retention)?,
    )?;
    check(
        complete_target_retention["coverage_passed"] == json!(true),
        "COMPOSED_RECOVERY_RESTORED_CURRENT_RETENTION_UNCOVERED",
    )?;
    readiness["complete_restored_target_retention"] = complete_target_retention.clone();
    Ok(ComposedRestored {
        config: c.clone(),
        config_path,
        root: destination_root.into(),
        native_config,
        native_report: imported["native_report"].clone(),
        readiness,
        native_census,
        engine_head: replay.engine_head,
        engine_digest: replay.engine_digest,
        adapter_head: replay.adapter_head,
        adapter_digest: replay.adapter_digest,
        budget_head: budget.head()?,
        budget_usage: budget.usage()?,
        budget_forecast: budget.forecast()?,
        budget_allocations: serde_json::to_value(budget.allocations()?)?,
        role_authority_inventory: super::public_composed::role_authority_evidence(&budget)?,
        complete_target_retention,
        counters: capture.counters,
    })
}

#[test]
fn restored_target_census_detects_uncharged_metadata_and_rejects_symlink() -> Result<()> {
    use cec_swap_core::public_policy::PolicyVersion;
    let root = std::env::temp_dir().join(format!(
        "cec-restored-target-census-{}",
        hex::encode(super::random()?)
    ));
    private_dir(&root)?;
    let address: [u8; 20] = super::random()?[..20].try_into()?;
    let budget = SharedRoleBudget::create(
        &root,
        &root.join("budget"),
        &root.join("budget-keyring"),
        PolicyVersion::V1_1.digest(),
        Usage::default(),
        RoleLease::acquire_for_role_root(cec_swap_core::public_policy::CHAIN_ID, address, &root)?,
        [8; 32],
    )?;
    let initial = restored_target_current_retention(&root, &budget)?;
    assert_eq!(initial["coverage_passed"], json!(true));
    assert_eq!(
        initial["combined_role_recorder_used_as_target_only_census"],
        json!(false)
    );
    assert_eq!(
        initial["current_host_authority_pair"]["usage"]["files"],
        json!(2)
    );
    let uncharged = root.join("uncharged-retained-metadata.json");
    save(&uncharged, b"retained metadata outside native census")?;
    let uncovered = restored_target_current_retention(&root, &budget)?;
    assert_eq!(uncovered["coverage_passed"], json!(false));
    assert_eq!(
        uncovered["complete_restored_target"]["charged_files_cover_current_retention"],
        json!(false)
    );
    assert_eq!(
        budget.usage()?,
        serde_json::from_value::<Usage>(initial["budget_usage"].clone())?
    );
    std::os::unix::fs::symlink(&uncharged, root.join("untrusted-alias"))?;
    assert!(restored_target_current_retention(&root, &budget).is_err());
    Ok(())
}

#[test]
fn composed_recovery_native_publications_share_role_peak_until_observer_drop() -> Result<()> {
    use cec_crypto::tree_pages::{PagedCommitmentTree, PublicationBudget, publication_budget};
    use cec_swap_core::store::retention_measurement::{join_registered_role, register};
    let root = std::env::temp_dir().join(format!(
        "cec-recovery-native-observer-{}",
        hex::encode(super::random()?)
    ));
    let original = root.join("original");
    let artifact = root.join("artifact");
    let restored = root.join("restored");
    private_dir(&root)?;
    let measurement = register(&original)?;
    for scope in [&artifact, &restored] {
        join_registered_role(&original, scope)?;
    }
    let artifact_observer = native_recovery_observer(&artifact)?;
    let restore_observer = native_recovery_observer(&restored)?;
    for scope in [&artifact, &restored] {
        private_dir(scope)?;
        let pages = scope.join("pages");
        assert!(publication_budget(&pages, None).is_some());
        let mut tree = PagedCommitmentTree::create(&pages, 4, 8)?;
        tree.append(&[[0; 32]])?;
        assert_eq!(tree.len(), 1);
        let before_refusal = measurement.verify_current()?;
        assert!(before_refusal.current_files > 0 && before_refusal.events > 0);
        // A native page's temporary and final hard-link names coexist at one
        // event, so the same-role observer records a real transient alias peak.
        assert!(before_refusal.peak_files > before_refusal.current_files);
        let refused: PublicationBudget = std::sync::Arc::new(|_, _| Err(()));
        tree.set_publication_budget(Some(refused));
        assert!(tree.append(&[[1; 32]]).is_err());
        let after_refusal = measurement.verify_current()?;
        assert_eq!(after_refusal.current_files, before_refusal.current_files);
        assert_eq!(after_refusal.current_bytes, before_refusal.current_bytes);
        assert_eq!(after_refusal.events, before_refusal.events);
    }
    let observed = measurement.verify_current()?;
    assert!(observed.complete && observed.verified_current);
    drop(restore_observer);
    assert!(publication_budget(&restored.join("pages"), None).is_none());
    assert!(publication_budget(&artifact.join("pages"), None).is_some());
    drop(artifact_observer);
    assert!(publication_budget(&artifact.join("pages"), None).is_none());
    assert!(measurement.verify_current()?.complete);
    Ok(())
}

#[test]
fn composed_readiness_client_creates_private_state_and_charges_original_budget() -> Result<()> {
    use cec_swap_core::public_policy::PolicyVersion;
    use std::os::unix::fs::PermissionsExt;
    for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
        let root = std::env::temp_dir().join(format!(
            "cec-recovery-client-{}",
            hex::encode(super::random()?)
        ));
        private_dir(&root)?;
        private_dir(&root.join("recovery-metadata"))?;
        let address: [u8; 20] = super::random()?[..20].try_into()?;
        let budget = SharedRoleBudget::create(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            version.digest(),
            Usage::default(),
            RoleLease::acquire_for_role_root(
                cec_swap_core::public_policy::CHAIN_ID,
                address,
                &root,
            )?,
            [8; 32],
        )?;
        let original = root.join("retained-original");
        save(&original, b"original")?;
        budget.register_file(
            &original,
            Usage {
                metadata_bytes: 8,
                files: 1,
                ..Default::default()
            },
            WriteClass::EssentialRecovery,
        )?;
        let original_allocations = budget.allocations()?;
        let before = budget.usage()?;
        let head = budget.head()?;
        let ipc = RecoveryIpcDirectory::create()?;
        let socket = ipc.socket("readiness.sock");
        assert!(RuntimeClient::open(&socket, &root.join("absent-client")).is_err());
        let state = root.join("recovery-metadata/class-client");
        let (_, directory, _) = budget.paths()?;
        let original_ledger_files = fs::read_dir(&directory)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<std::collections::BTreeSet<_>>>()?;
        if version == PolicyVersion::V1 {
            // V1 has no external metadata precharge protocol. Refuse this
            // new public client before context publication, preserving its
            // original ledger; never fall back to a postwrite-only debit.
            assert!(open_budgeted_runtime_client(&socket, &state, &budget).is_err());
            assert!(!state.join("context.json").exists());
            assert_eq!(budget.head()?, head);
            assert_eq!(budget.usage()?, before);
            assert_eq!(budget.allocations()?, original_allocations);
            continue;
        }
        let _client = open_budgeted_runtime_client(&socket, &state, &budget)?;
        assert_eq!(fs::metadata(&state)?.permissions().mode() & 0o777, 0o700);
        let context = state.join("context.json");
        assert_eq!(fs::metadata(&context)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(original)?, b"original");
        let allocations = budget.allocations()?;
        assert!(
            original_allocations
                .iter()
                .all(|allocation| allocations.contains(allocation))
        );
        let current = budget.head()?;
        let ledger_records = 2;
        assert_eq!(current.0, head.0 + ledger_records);
        let new_ledger_files = fs::read_dir(&directory)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<std::collections::BTreeSet<_>>>()?
            .difference(&original_ledger_files)
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(new_ledger_files.len() as u64, ledger_records);
        let ledger_bytes = new_ledger_files.iter().try_fold(0u64, |total, path| {
            Ok::<u64, std::io::Error>(total + fs::metadata(path)?.len())
        })?;
        assert_eq!(
            budget.usage()?,
            before.checked_add(Usage {
                metadata_bytes: fs::metadata(context)?.len() + ledger_bytes,
                files: 1 + ledger_records,
                ..Default::default()
            })?
        );
        assert!(!socket.try_exists()?);
    }
    Ok(())
}

#[test]
fn composed_native_census_uses_authoritative_normalized_roots_without_rebinding() -> Result<()> {
    use cec_swap_core::{public_policy::PolicyVersion, public_store::measure_live_native_census};
    for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
        let root = std::env::temp_dir().join(format!(
            "cec-recovery-census-{}",
            hex::encode(super::random()?)
        ));
        private_dir(&root)?;
        let mut configuration = json!({});
        for (field, member) in [
            ("wallet_dir", "wallet"),
            ("keyring_dir", "keyring"),
            ("history_cache", "history"),
            ("public_pages_v2", "pages"),
        ] {
            let path = root.join(member);
            private_dir(&path)?;
            save(&path.join("retained"), member.as_bytes())?;
            configuration[field] = json!(path);
        }
        let requested = census_roots(&root, &configuration)?;
        let measured = measure_live_native_census(&root, &requested, 12)?;
        assert_ne!(requested, measured.roots);
        let address: [u8; 20] = super::random()?[..20].try_into()?;
        let budget = SharedRoleBudget::create(
            &root,
            &root.join("budget"),
            &root.join("budget-keyring"),
            version.digest(),
            Usage::default(),
            RoleLease::acquire_for_role_root(
                cec_swap_core::public_policy::CHAIN_ID,
                address,
                &root,
            )?,
            [8; 32],
        )?;
        let binding = [9; 32];
        budget.observe_live_native_census(
            measured.usage,
            binding,
            &requested,
            WriteClass::EssentialRecovery,
        )?;
        let recorded = budget.live_native_census()?.ok_or("COMPOSED_TEST_CENSUS")?;
        assert_eq!(recorded.0, binding);
        assert_eq!(recorded.1, measured.roots);
        assert_eq!(recorded.2.projected(measured.usage), recorded.2);
        let head = budget.head()?;
        budget.observe_live_native_census(
            measured.usage,
            binding,
            &measured.roots,
            WriteClass::EssentialRecovery,
        )?;
        assert_eq!(budget.head()?, head);
        let mut wrong = measured.roots.clone();
        wrong[0].domain = NativeCensusDomain::Metadata;
        assert!(
            budget
                .observe_live_native_census(
                    measured.usage,
                    binding,
                    &wrong,
                    WriteClass::EssentialRecovery,
                )
                .is_err()
        );
        assert_eq!(budget.head()?, head);
    }
    Ok(())
}

#[test]
#[ignore = "explicit private request; offline protected read-only source and fresh cache target only"]
fn public_recovery_offline_cache_repair_diagnostic() -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        configuration: PathBuf,
        source_role_root: PathBuf,
        destination: PathBuf,
        report: PathBuf,
        independently_retained_native_head: Hash,
        height: u64,
    }
    let request_path = PathBuf::from(std::env::var("CEC_PUBLIC_RECOVERY_OFFLINE_REQUEST")?);
    check(
        request_path.is_absolute(),
        "PUBLIC_RECOVERY_DIAGNOSTIC_REQUEST",
    )?;
    let request: Request = serde_json::from_slice(&fs::read(request_path)?)?;
    check(
        request.configuration.is_absolute()
            && request.source_role_root.is_absolute()
            && request.destination.is_absolute()
            && request.report.is_absolute()
            && !request.destination.try_exists()?
            && !request.report.try_exists()?
            && !request.destination.starts_with(&request.source_role_root)
            && !request.report.starts_with(&request.source_role_root),
        "PUBLIC_RECOVERY_DIAGNOSTIC_FRESH_PATH",
    )?;
    let config: Value = serde_json::from_slice(&fs::read(&request.configuration)?)?;
    let native_head = configured(&config, "keyring_dir")?.join("current-head");
    check(
        digest(&fs::read(&native_head)?) == request.independently_retained_native_head,
        "PUBLIC_RECOVERY_DIAGNOSTIC_LATEST_HEAD",
    )?;
    let roots = census_roots(&request.source_role_root, &config)?;
    let before = cec_swap_core::public_store::measure_live_native_census(
        &request.source_role_root,
        &roots,
        request.height,
    )?;
    let deadline = Instant::now() + Duration::from_secs(1800);
    let environment = RuntimeEnvironment::load_until(&request.configuration, deadline)?;
    let started = Instant::now();
    let result = environment.repair_cache(&request.configuration, &request.destination, deadline);
    let elapsed_ms = started.elapsed().as_millis();
    let after = cec_swap_core::public_store::measure_live_native_census(
        &request.source_role_root,
        &roots,
        request.height,
    )?;
    let unchanged_head =
        digest(&fs::read(&native_head)?) == request.independently_retained_native_head;
    let unchanged_source_census = serde_json::to_value(&before)? == serde_json::to_value(&after)?;
    let outcome = match &result {
        Ok(report) => json!({"state":"PASS_OFFLINE_CACHE_REPAIR","report":report}),
        Err(cec_wallet::runtime_daemon::RuntimeError::CacheRepairDiagnostic(class)) => {
            json!({"state":"FAIL_OFFLINE_CACHE_REPAIR","fixed_class":format!("{class:?}")})
        }
        Err(_) => json!({"state":"FAIL_OFFLINE_CACHE_REPAIR","fixed_class":"RuntimePreflight"}),
    };
    save(
        &request.report,
        &serde_json::to_vec(&json!({"outcome":outcome,
        "elapsed_ms":elapsed_ms,"source_head_unchanged":unchanged_head,
        "source_census_unchanged":unchanged_source_census,"before_usage":before.usage,
        "after_usage":after.usage,"fresh_cache_target":request.destination}))?,
    )?;
    check(
        unchanged_head && unchanged_source_census,
        "PUBLIC_RECOVERY_DIAGNOSTIC_SOURCE_CHANGED",
    )?;
    result?;
    Ok(())
}

#[test]
#[ignore = "explicit private request; ordinary import into a fresh target with original independent anchors"]
fn public_recovery_ordinary_import_diagnostic() -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        source_configuration: PathBuf,
        source_native_configuration: PathBuf,
        import_configuration: PathBuf,
        import_request: PathBuf,
        report: PathBuf,
        height: u64,
    }
    // Fingerprint every named source/archive member without exposing bodies.
    // Public cache files may be owner-read-only; they are never made writable.
    fn inventory(root: &Path) -> Result<std::collections::BTreeMap<PathBuf, (u64, Hash)>> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let mut pending = vec![root.to_path_buf()];
        let mut result = std::collections::BTreeMap::new();
        while let Some(directory) = pending.pop() {
            check(
                fs::symlink_metadata(&directory)?.is_dir(),
                "PUBLIC_RECOVERY_DIAGNOSTIC_SOURCE",
            )?;
            for entry in fs::read_dir(&directory)? {
                let path = entry?.path();
                let metadata = fs::symlink_metadata(&path)?;
                check(
                    !metadata.file_type().is_symlink(),
                    "PUBLIC_RECOVERY_DIAGNOSTIC_SOURCE",
                )?;
                if metadata.is_dir() {
                    pending.push(path);
                    continue;
                }
                check(
                    metadata.is_file() && result.len() < 524288,
                    "PUBLIC_RECOVERY_DIAGNOSTIC_SOURCE",
                )?;
                let mut file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&path)?;
                let mut sha = Sha256::new();
                let mut length = 0u64;
                let mut buffer = [0u8; 65536];
                loop {
                    let count = file.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    length += count as u64;
                    check(
                        length <= metadata.len(),
                        "PUBLIC_RECOVERY_DIAGNOSTIC_SOURCE_CHANGED",
                    )?;
                    sha.update(&buffer[..count]);
                }
                check(
                    length == metadata.len(),
                    "PUBLIC_RECOVERY_DIAGNOSTIC_SOURCE_CHANGED",
                )?;
                result.insert(relative(root, &path)?, (length, sha.finalize().into()));
            }
        }
        Ok(result)
    }
    let request_path = PathBuf::from(std::env::var("CEC_PUBLIC_RECOVERY_IMPORT_REQUEST")?);
    check(
        request_path.is_absolute(),
        "PUBLIC_RECOVERY_DIAGNOSTIC_REQUEST",
    )?;
    let request: Request = serde_json::from_slice(&fs::read(&request_path)?)?;
    let source: ActorConfig = serde_json::from_slice(&fs::read(&request.source_configuration)?)?;
    let source_native: Value =
        serde_json::from_slice(&fs::read(&request.source_native_configuration)?)?;
    let mut target: ActorConfig =
        serde_json::from_slice(&fs::read(&request.import_configuration)?)?;
    let import: Value = serde_json::from_slice(&fs::read(&request.import_request)?)?;
    let archive = PathBuf::from(
        import["directory"]
            .as_str()
            .ok_or("PUBLIC_RECOVERY_DIAGNOSTIC_REQUEST")?,
    );
    let keyring = PathBuf::from(
        import["recovery_keyring"]
            .as_str()
            .ok_or("PUBLIC_RECOVERY_DIAGNOSTIC_REQUEST")?,
    );
    check(
        source.run.is_absolute()
            && target.run.is_absolute()
            && archive.is_absolute()
            && request.report.is_absolute()
            && !target.run.try_exists()?
            && !request.report.try_exists()?
            && !target.run.starts_with(&source.run)
            && !request.report.starts_with(&source.run)
            && !target.run.starts_with(&archive)
            && !request.report.starts_with(&archive)
            && !target.run.starts_with(&keyring)
            && !request.report.starts_with(&keyring)
            && source.actor_socket.is_some()
            && target.actor_socket.is_some(),
        "PUBLIC_RECOVERY_DIAGNOSTIC_FRESH_PATH",
    )?;
    let expected = import
        .get("independently_retained_heads")
        .ok_or("PUBLIC_RECOVERY_DIAGNOSTIC_LATEST_HEAD")?;
    check(
        heads(&source, &source_native)? == *expected,
        "PUBLIC_RECOVERY_DIAGNOSTIC_LATEST_HEAD",
    )?;
    let source_before = inventory(&source.run)?;
    let archive_before = inventory(&archive)?;
    let keyring_before = inventory(&keyring)?;
    let roots = census_roots(&source.run, &source_native)?;
    let before = cec_swap_core::public_store::measure_live_native_census(
        &source.run,
        &roots,
        request.height,
    )?;
    let ipc = RecoveryIpcDirectory::create()?;
    target.actor_socket = Some(ipc.socket("import.sock"));
    let operating_config = request
        .report
        .parent()
        .ok_or("PUBLIC_RECOVERY_DIAGNOSTIC_REQUEST")?
        .join(format!(
            "import-operating-{}.json",
            hex::encode(super::random()?)
        ));
    save(&operating_config, &serde_json::to_vec(&target)?)?;
    let started = Instant::now();
    let result =
        recovery_bundle::import_public_bundle(&operating_config, &target, &request.import_request);
    let elapsed_ms = started.elapsed().as_millis();
    let after = cec_swap_core::public_store::measure_live_native_census(
        &source.run,
        &roots,
        request.height,
    )?;
    let source_unchanged = source_before == inventory(&source.run)?;
    let archive_unchanged =
        archive_before == inventory(&archive)? && keyring_before == inventory(&keyring)?;
    let heads_unchanged = heads(&source, &source_native)? == *expected;
    let census_unchanged = serde_json::to_value(&before)? == serde_json::to_value(&after)?;
    let fixed_class = result.as_ref().err().map(|error| {
        let text = error.to_string();
        let phases = [
            "PUBLIC_RECOVERY_NATIVE_ENVIRONMENT_LOAD",
            "PUBLIC_RECOVERY_NATIVE_ARCHIVE_RESTORE",
            "PUBLIC_RECOVERY_NATIVE_CACHE_REPAIR",
        ];
        let classes = [
            "CacheLock",
            "NativeVerifier",
            "LedgerIo",
            "LedgerCorrupt",
            "LedgerHeight",
            "LedgerLimit",
            "LedgerOther",
            "Evidence",
            "ProtectedState",
        ];
        for phase in phases {
            if text == phase {
                return phase.to_string();
            }
            for class in classes {
                let allowed = format!("{phase}_{class}");
                if text == allowed {
                    return allowed;
                }
            }
        }
        "ImportPreflight".to_string()
    });
    save(
        &request.report,
        &serde_json::to_vec(&json!({
            "state":if result.is_ok(){"PASS_ORDINARY_IMPORT"}else{"FAIL_ORDINARY_IMPORT"},
            "fixed_class":fixed_class,"elapsed_ms":elapsed_ms,"fresh_role_target":target.run,
            "operating_configuration":operating_config,"source_files":source_before.len(),
            "source_unchanged":source_unchanged,"archive_and_keyring_unchanged":archive_unchanged,
            "independent_heads_unchanged":heads_unchanged,"source_census_unchanged":census_unchanged,
            "before_usage":before.usage,"after_usage":after.usage,"import_result":result.as_ref().ok()
        }))?,
    )?;
    check(
        source_unchanged && archive_unchanged && heads_unchanged && census_unchanged,
        "PUBLIC_RECOVERY_DIAGNOSTIC_SOURCE_CHANGED",
    )?;
    if let Some(class) = fixed_class {
        return Err(class.into());
    }
    check(
        result.as_ref().ok().is_some_and(|report| {
            report["latest_private_history_verified"] == true
                && report["eth_signing_history_ready"] == true
                && report["public_execution_enabled"] == false
                && report["native_report"]["public_cache"] == "VERIFIED"
                && report["native_report"]["verified_height"] == request.height
        }),
        "PUBLIC_RECOVERY_DIAGNOSTIC_READINESS",
    )?;
    Ok(())
}

#[test]
#[ignore = "explicit private request; authenticated retained manifest sizes without source writes"]
fn public_recovery_retained_manifest_measurement() -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RoleRequest {
        source_configuration: PathBuf,
        source_native_configuration: PathBuf,
        original_independent_head_request: PathBuf,
        manifest_directory: PathBuf,
        recovery_keyring: PathBuf,
        height: u64,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        roles: Vec<RoleRequest>,
        report: PathBuf,
    }
    let request_path = PathBuf::from(std::env::var("CEC_PUBLIC_RECOVERY_MANIFEST_REQUEST")?);
    check(
        request_path.is_absolute(),
        "PUBLIC_RECOVERY_DIAGNOSTIC_REQUEST",
    )?;
    let request: Request = serde_json::from_slice(&fs::read(&request_path)?)?;
    check(
        request.report.is_absolute() && !request.report.try_exists()? && request.roles.len() == 2,
        "PUBLIC_RECOVERY_DIAGNOSTIC_FRESH_PATH",
    )?;
    let mut reports = Vec::new();
    for role in request.roles {
        let c: ActorConfig = serde_json::from_slice(&fs::read(&role.source_configuration)?)?;
        let native: Value = serde_json::from_slice(&fs::read(&role.source_native_configuration)?)?;
        let independent: Value =
            serde_json::from_slice(&fs::read(&role.original_independent_head_request)?)?;
        let expected = independent
            .get("independently_retained_heads")
            .ok_or("PUBLIC_RECOVERY_DIAGNOSTIC_LATEST_HEAD")?;
        check(
            heads(&c, &native)? == *expected,
            "PUBLIC_RECOVERY_DIAGNOSTIC_LATEST_HEAD",
        )?;
        check(
            !request.report.starts_with(&c.run)
                && !request.report.starts_with(&role.manifest_directory)
                && !request.report.starts_with(&role.recovery_keyring),
            "PUBLIC_RECOVERY_DIAGNOSTIC_FRESH_PATH",
        )?;
        let roots = census_roots(&c.run, &native)?;
        let before =
            cec_swap_core::public_store::measure_live_native_census(&c.run, &roots, role.height)?;
        let (actor, state) = super::state(&c)?;
        let quote = state.quote.as_ref().ok_or("COMPOSED_RECOVERY_QUOTE")?;
        let public: PublicActor =
            serde_json::from_slice(&fs::read(c.directory.join("public.json"))?)?;
        let budget = open_budget(&c, quote, &public)?;
        let budget_head = budget.head()?;
        let budget_usage = budget.usage()?;
        let started = Instant::now();
        let (plaintext_bytes, ciphertext_bytes) =
            super::public_recovery::qualification_manifest_sizes(
                &role.manifest_directory,
                &role.recovery_keyring,
                &budget,
            )?;
        let elapsed_ms = started.elapsed().as_millis();
        let after =
            cec_swap_core::public_store::measure_live_native_census(&c.run, &roots, role.height)?;
        actor.check_current()?;
        let heads_unchanged = heads(&c, &native)? == *expected && budget.head()? == budget_head;
        let census_unchanged = serde_json::to_value(before)? == serde_json::to_value(after)?;
        check(
            heads_unchanged && census_unchanged && budget.usage()? == budget_usage,
            "PUBLIC_RECOVERY_DIAGNOSTIC_SOURCE_CHANGED",
        )?;
        reports.push(json!({"role":c.role,"plaintext_bytes":plaintext_bytes,"ciphertext_bytes":ciphertext_bytes,
            "elapsed_ms":elapsed_ms,"independent_heads_verified_unchanged":heads_unchanged,
            "native_census_unchanged":census_unchanged,"budget_usage_unchanged":true,
            "manifest_ciphertext_sha256":digest(&fs::read(role.manifest_directory.join("manifest.age"))?)}));
    }
    save(
        &request.report,
        &serde_json::to_vec(
            &json!({"state":"PASS_RETAINED_MANIFEST_MEASUREMENT","roles":reports}),
        )?,
    )?;
    Ok(())
}

#[test]
#[ignore = "explicit retained financial sources; new ordinary portable recovery without financial dispatch"]
fn public_recovery_retained_fullheight_original_roles() -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RoleRequest {
        configuration: PathBuf,
        operation_files: Vec<PathBuf>,
        height: u64,
        artifact_root: PathBuf,
        preserved_source: PathBuf,
        restored_root: PathBuf,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        original_financial_measurement: PathBuf,
        original_financial_measurement_sha256: Hash,
        roles: Vec<RoleRequest>,
        report: PathBuf,
    }
    let request_path = PathBuf::from(std::env::var("CEC_PUBLIC_RECOVERY_RETAINED_REQUEST")?);
    check(
        request_path.is_absolute(),
        "PUBLIC_RECOVERY_DIAGNOSTIC_REQUEST",
    )?;
    let request: Request = serde_json::from_slice(&fs::read(&request_path)?)?;
    check(
        request.roles.len() == 2
            && request.report.is_absolute()
            && !request.report.try_exists()?
            && digest(&fs::read(&request.original_financial_measurement)?)
                == request.original_financial_measurement_sha256,
        "PUBLIC_RECOVERY_RETAINED_FINANCIAL_BINDING",
    )?;
    let started = Instant::now();
    let mut captures = Vec::new();
    let mut roles_seen = Vec::new();
    for role in request.roles {
        let c: ActorConfig = serde_json::from_slice(&fs::read(&role.configuration)?)?;
        check(
            !roles_seen.contains(&c.role)
                && role.height == 11521
                && role.artifact_root.is_absolute()
                && role.preserved_source.is_absolute()
                && role.restored_root.is_absolute()
                && !role.artifact_root.try_exists()?
                && !role.preserved_source.try_exists()?
                && !role.restored_root.try_exists()?
                && !request.report.starts_with(&c.run),
            "PUBLIC_RECOVERY_RETAINED_FRESH_PATH",
        )?;
        roles_seen.push(c.role);
        for file in &role.operation_files {
            check(
                file.starts_with(c.run.join("actor/requests")),
                "PUBLIC_RECOVERY_RETAINED_OPERATION",
            )?;
            let operation: super::Operation = serde_json::from_slice(&fs::read(file)?)?;
            check(
                operation.intent.is_some()
                    && operation.fault.is_none()
                    && matches!(
                        operation.action.as_str(),
                        "accept"
                            | "fund-cec"
                            | "fund-external"
                            | "claim"
                            | "refund"
                            | "withdraw"
                            | "withdraw-to"
                    ),
                "PUBLIC_RECOVERY_RETAINED_OPERATION",
            )?;
        }
        let capture = qualification_export_composed_role(
            &role.configuration,
            &c,
            role.height,
            &role.artifact_root,
            &role.operation_files,
        )?;
        // This separate original-head record is captured from authoritative live
        // stores by the helper, before the source becomes unavailable. The
        // encrypted archive is never used to decide which history is latest.
        save(
            &role
                .artifact_root
                .join("independently-retained-latest-heads.json"),
            &serde_json::to_vec(&capture.independent_latest_heads)?,
        )?;
        save(
            &role.artifact_root.join("completed-original-capture.json"),
            &serde_json::to_vec(&json!({"role":c.role,"native_report":capture.native_report,
                "archive_counters":capture.counters,"budget_usage":capture.budget_usage,"role_authority_inventory":capture.role_authority_inventory,
                "original_native_census":capture.native_census,
                "independent_original_head_set_sha256":digest(&serde_json::to_vec(&capture.independent_latest_heads)?)}))?,
        )?;
        captures.push((role, capture));
    }
    let mut results = Vec::new();
    for (role, capture) in captures {
        let source = &capture.original_config.run;
        check(
            !role.preserved_source.starts_with(source)
                && !source.starts_with(&role.preserved_source)
                && !role.restored_root.starts_with(source),
            "PUBLIC_RECOVERY_RETAINED_FRESH_PATH",
        )?;
        cec_swap_core::store::retention_measurement::join_registered_role(
            source,
            &role.preserved_source,
        )?;
        fs::rename(source, &role.preserved_source)?;
        File::open(source.parent().ok_or("COMPOSED_RECOVERY_PARENT")?)?.sync_all()?;
        File::open(
            role.preserved_source
                .parent()
                .ok_or("COMPOSED_RECOVERY_PARENT")?,
        )?
        .sync_all()?;
        let restored = qualification_import_composed_role(&capture, &role.restored_root)?;
        check(
            !source.try_exists()?
                && restored.engine_head == capture.engine_head
                && restored.engine_digest == capture.engine_digest
                && restored.adapter_head == capture.adapter_head
                && restored.adapter_digest == capture.adapter_digest,
            "PUBLIC_RECOVERY_RETAINED_HISTORY_BINDING",
        )?;
        let result = json!({"role":capture.original_config.role,"height":role.height,
            "original_source_paths_unavailable":true,"source_preserved":true,
            "independent_original_head_set_sha256":digest(&serde_json::to_vec(&capture.independent_latest_heads)?),
            "engine_retained_state_equal":true,"adapter_retained_signing_history_equal":true,
            "original_native_report":capture.native_report,"restored_native_report":restored.native_report,
            "runtime_readiness":restored.readiness,"archive_counters":capture.counters,
            "budget_usage_after_export":capture.budget_usage,"budget_usage_after_restore":restored.budget_usage,"original_role_authority_inventory":capture.role_authority_inventory,"restored_role_authority_inventory":restored.role_authority_inventory,
            "original_native_census":capture.native_census,"restored_native_census":restored.native_census,
            "complete_restored_target_retention":restored.complete_target_retention});
        save(
            &role.artifact_root.join("completed-restored-role.json"),
            &serde_json::to_vec(&result)?,
        )?;
        results.push(result);
    }
    save(
        &request.report,
        &serde_json::to_vec(&json!({
            "state":"PASS_RETAINED_FULLHEIGHT_BOTH_ROLE_PORTABLE_RESTORATION",
            "scope":"retained build23 genuine Direct financial sources; new ordinary encrypted export/import and protected Joint migration/cache repair/readiness; no financial transaction dispatched by this diagnostic",
            "full_48_hour_horizon":"NOT_ESTABLISHED","joint_financial_route":"NOT_ESTABLISHED",
            "original_financial_measurement_sha256":request.original_financial_measurement_sha256,
            "elapsed_ms":started.elapsed().as_millis(),"roles":results
        }))?,
    )?;
    Ok(())
}
