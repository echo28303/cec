//! Disposable OFFLINE current-workflow composition. Signed fixture history is
//! independently verified; no validator, RPC submission or financial network.
use crate::{
    pndr_contact_runtime::ContactRuntime,
    pndr_envelope::PinnedWorker,
    pndr_import_history::{self, HistoryPaths},
    pndr_owner_runtime::PinnedFile,
    pndr_owner_services::{
        OwnerServiceConfig, PndrOwnerServices, ProtectionJob, ProtectionNext, WorkerPin,
    },
    pndr_s17_fixture::{
        Check, EnrollmentRefs, Fixture, Receiver, need, new_dir, private_dir, read_private,
        write_private_new,
    },
    pndr_s18_capacity::Owner,
    pndr_seal::PinnedSealWorker,
    pndr_send_contact::{CheckedReceivingPolicy, PinnedContactWorker},
    pndr_send_protection as protection,
    wallet_store::{
        CurrentState, IntentState, WalletStore,
        pndr_recovery::{self, Original, PinnedArchiveWorker},
    },
    wallet_v2::{WalletV2, pndr_send::PndrBegin},
};
use cec_abci::{
    genesis::ApplicationGenesis,
    pndr_publication::Transport,
    pndr_transport::{ArchiveCodec, UnixTransport},
};
use cec_core::{
    Id,
    pndr_publication::{Capacity, Committed, S28Local, Statement},
};
use cec_crypto::pndr_contacts::RequestContext;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/capacity-recovery-01/offline";
fn checked<T>(result: Result<T, impl Sized>, class: &'static str) -> Check<T> {
    result.map_err(|_| class)
}
fn env_path(name: &str) -> Check<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or("S28_CAPACITY_ENV")
}
fn role(name: &str) -> Check<WorkerPin> {
    Ok(WorkerPin {
        path: env_path(name)?,
        sha256: checked(
            checked(
                hex::decode(
                    std::env::var(format!("{name}_SHA256")).map_err(|_| "S28_CAPACITY_ENV")?,
                ),
                "S28_CAPACITY_PIN",
            )?
            .try_into(),
            "S28_CAPACITY_PIN",
        )?,
    })
}
fn pin(path: &Path, bound: usize) -> Check<PinnedFile> {
    Ok(PinnedFile {
        path: path.into(),
        sha256_hex: hex::encode(Sha256::digest(read_private(path, bound)?.as_slice())),
    })
}
fn history_helper_pin(selected: &Path) -> Check<WorkerPin> {
    let runtime: serde_json::Value = checked(
        serde_json::from_slice(&read_private(
            &Path::new(ROOT).join("runtime.json"),
            1024 * 1024,
        )?),
        "S28_CAPACITY_RUNTIME_ROLE_MANIFEST",
    )?;
    let pinned: PinnedFile = checked(
        serde_json::from_value(runtime["roles"]["helper"].clone()),
        "S28_CAPACITY_HISTORY_HELPER_ROLE",
    )?;
    need(pinned.path == selected, "S28_CAPACITY_HISTORY_HELPER_ROLE")?;
    // Executables use the reviewed immutable-artifact pin contract: canonical
    // owner-controlled, non-writable executable bytes, bounded streamed hash.
    // Shared artifact links are supported there; private DATA still uses the
    // unchanged exact 0400/0600 reader above.
    checked(pinned.worker(), "S28_CAPACITY_HISTORY_HELPER_PIN")
}
fn write_json(path: &Path, value: &serde_json::Value) -> Check {
    write_private_new(
        path,
        &checked(serde_json::to_vec(value), "S28_CAPACITY_JSON")?,
    )
}
fn wait(path: &Path) -> Check {
    let end = Instant::now() + Duration::from_secs(420);
    while !path.exists() {
        need(Instant::now() < end, "S28_CAPACITY_SUPERVISOR_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}
fn load_genesis(source: &Path, helper: &Path) -> Check<ApplicationGenesis> {
    let metadata: serde_json::Value = checked(
        serde_json::from_slice(&read_private(&source.join("cec-fixture.json"), 16384)?),
        "S28_CAPACITY_FIXTURE",
    )?;
    let config = checked(
        checked(
            hex::decode(
                metadata["config_hash_hex"]
                    .as_str()
                    .ok_or("S28_CAPACITY_FIXTURE")?,
            ),
            "S28_CAPACITY_CONFIG",
        )?
        .try_into(),
        "S28_CAPACITY_CONFIG",
    )?;
    let engine = source.join("engine-genesis.json");
    checked(
        ApplicationGenesis::load_pndr_evaluation(
            helper,
            &engine,
            Sha256::digest(read_private(&engine, 32 * 1024 * 1024)?.as_slice()).into(),
            config,
            cec_crypto::ProfileArtifacts::embedded(),
        ),
        "S28_CAPACITY_GENESIS",
    )
}
fn load(reentry: bool) -> Check<Fixture> {
    let root = Path::new(ROOT);
    private_dir(root)?;
    let source = env_path("CEC_PNDR_S17_FIXTURE_DIRECTORY")?;
    need(source == root.join("source"), "S28_CAPACITY_EXACT_SOURCE")?;
    private_dir(&source)?;
    let helper = env_path("CEC_PNDR_S17_HISTORY_HELPER")?;
    // Refuse a wrong helper role before creating any wallet/setup paths.
    history_helper_pin(&helper)?;
    let cases = root.join("cases");
    if reentry {
        private_dir(&cases)?;
    } else {
        new_dir(&cases)?;
    }
    let envelope = role("CEC_PNDR_S17_ENVELOPE_WORKER")?;
    let binding = json!({
        "scope":"existing genuine offline signed fixture; no financial network",
        "engine_genesis_sha256":hex::encode(Sha256::digest(read_private(&source.join("engine-genesis.json"),32*1024*1024)?.as_slice())),
        "cec_fixture_sha256":hex::encode(Sha256::digest(read_private(&source.join("cec-fixture.json"),16384)?.as_slice())),
        "envelope_worker_sha256":hex::encode(envelope.sha256),
    });
    if reentry {
        let retained: serde_json::Value = checked(
            serde_json::from_slice(&read_private(&cases.join("source-binding.json"), 16384)?),
            "S28_CAPACITY_REENTRY_SOURCE",
        )?;
        need(retained == binding, "S28_CAPACITY_REENTRY_SOURCE")?;
    } else {
        write_json(&cases.join("source-binding.json"), &binding)?;
    }
    Ok(Fixture {
        genesis: load_genesis(&source, &helper)?,
        source,
        cases,
        helper,
        worker: checked(
            PinnedWorker::pin(&envelope.path, envelope.sha256),
            "S28_CAPACITY_ENVELOPE",
        )?,
    })
}
fn endpoint(owner: usize) -> PathBuf {
    Path::new(ROOT).join(["p", "q", "r"][owner])
}
fn now() -> Check<u64> {
    Ok(u64::from_be_bytes(checked(
        read_private(&Path::new(ROOT).join("clock"), 8)?
            .as_slice()
            .try_into(),
        "S28_CAPACITY_CLOCK",
    )?))
}
fn funded_until() -> Check<u64> {
    let origin = u64::from_be_bytes(checked(
        read_private(&Path::new(ROOT).join("funding-origin"), 8)?
            .as_slice()
            .try_into(),
        "S28_CAPACITY_FUNDING_ORIGIN",
    )?);
    let maximum = origin
        .checked_add(S28Local::FUNDED_SECONDS)
        .ok_or("S28_CAPACITY_HORIZON")?;
    let current = now()?;
    need(
        origin > 0 && current >= origin && current < maximum,
        "S28_CAPACITY_FUNDING_TIME",
    )?;
    Ok(maximum)
}
fn services(f: &Fixture, owners: &[Owner], owner: usize, hop: usize) -> Check<PndrOwnerServices> {
    services_selected(f, owners, owner, hop, false)
}
fn services_selected(
    f: &Fixture,
    owners: &[Owner],
    owner: usize,
    hop: usize,
    receiving: bool,
) -> Check<PndrOwnerServices> {
    need(
        owners.len() == 3
            && owners.iter().enumerate().all(|(index, owner)| {
                owner.receiver.root == f.cases.join(format!("owner-{}", index + 1))
            }),
        "S28_CAPACITY_OWNER_MAP",
    )?;
    services_at(f, owner, hop, receiving)
}
fn services_at(f: &Fixture, owner: usize, hop: usize, receiving: bool) -> Check<PndrOwnerServices> {
    need(owner < 3 && hop < 2, "S28_CAPACITY_OWNER_MAP")?;
    let ep = endpoint(owner);
    let root = Path::new(ROOT);
    let owner_root = f.cases.join(format!("owner-{}", owner + 1));
    checked(
        PndrOwnerServices::new(
            OwnerServiceConfig {
                archive_codec: ArchiveCodec::S28LocalV1,
                owner_root: root.into(),
                original: owner_root.join("original"),
                replacement_bootstrap: None,
                recovery_backend: owner_root.join("recovery/original-recovery-backend"),
                endpoint_root: ep.clone(),
                writer_context: ep.join("writer-context"),
                clock: root.join("clock"),
                recipient_key_cipher: f
                    .cases
                    .join(format!("owner-{}", (owner + 1).min(2) + 1))
                    .join("role-1/key.cipher"),
                sender_key_cipher: owner_root.join("role-2/key.cipher"),
                discovery_original: if receiving {
                    endpoint(owner.saturating_sub(1)).join("recipient-original")
                } else {
                    ep.join("sender-original")
                },
                discovery_key_cipher: owner_root.join(if receiving {
                    "role-1/key.cipher"
                } else {
                    "role-2/key.cipher"
                }),
                archive_worker: role("CEC_PNDR_S17_ARCHIVE_WORKER")?,
                archive_verifier: role("CEC_PNDR_S17_ARCHIVE_VERIFIER")?,
                envelope_worker: role("CEC_PNDR_S17_ENVELOPE_WORKER")?,
                provider_worker: role("CEC_PNDR_S17_PROVIDER_WORKER")?,
                current_discovery_worker: None,
                directory_floor: None,
                history_helper: history_helper_pin(&f.helper)?,
                engine_genesis: f.source.join("engine-genesis.json"),
                history_blocks: f.source.join(format!("offline-hop-{hop}-blocks")),
                public_pages: owner_root.join("public-pages"),
                required_until: funded_until()?
                    .checked_sub(1)
                    .ok_or("S28_CAPACITY_HORIZON")?,
                current_local_plan: Some(pin(&root.join("provider-setup-plan"), 16384)?),
            },
            Arc::new(load_genesis(&f.source, &f.helper)?),
        ),
        "S28_CAPACITY_SERVICES",
    )
}
/// Component-only direct composition keeps the existing checked enrolled lease.
/// It neither selects nor activates a transport policy. The native owner actor
/// separately exercises its genuine durable private-transport pin.
fn offline_operation_authority(
    service: &PndrOwnerServices,
    owner: &mut Owner,
) -> Check<Arc<cec_abci::pndr_publication::Authority>> {
    if checked(
        owner.receiver.wallet.store.joint_head(),
        "S28_CAPACITY_OFFLINE_HEAD",
    )?
    .requires_publication_archive()
    {
        checked(
            owner.receiver.wallet.store.check_native_writable(),
            "S28_CAPACITY_OFFLINE_CURRENT_LEASE",
        )?;
        let selected = owner.receiver.view.selection_hash();
        checked(
            owner.receiver.wallet.store.check_joint_selection(selected),
            "S28_CAPACITY_OFFLINE_SELECTED_HEAD",
        )?;
        let authority = checked(
            service.connect(),
            "S28_CAPACITY_OFFLINE_CONNECTED_AUTHORITY",
        )?;
        authority.verify_existing(selected).map_err(|error| {
            // Publication Error is a closed, payload-free enum. Preserve the
            // original refusal and never emit heads, captures or peer bytes.
            eprintln!("S28_AUTHORITY stage=SELECTED_PROVIDER_PROOF class={error:?}");
            "S28_CAPACITY_OFFLINE_SELECTED_PROVIDER_PROOF"
        })?;
        Ok(authority)
    } else {
        checked(
            service.bootstrap(&mut owner.receiver.wallet, &mut owner.receiver.view),
            "S28_CAPACITY_OPERATION_AUTHORITY",
        )
    }
}
fn make_policy(
    f: &Fixture,
    owner: &Owner,
    index: usize,
    role_id: u8,
    refs: protection::EnrolledContactReferences,
) -> Check<CheckedReceivingPolicy> {
    let key = owner.key(role_id)?;
    f.original_policy(
        [1, 2, 0][index],
        role_id,
        key.delivery_public(),
        &EnrollmentRefs {
            recovery_key: checked(
                key.recovery_public().try_into(),
                "S28_CAPACITY_RECOVERY_KEY",
            )?,
            directory: refs.directory,
            arrangement: refs.arrangement,
            policy: refs.policy,
            locator: key.digest(),
        },
        &owner.receiver.root.join(format!("policy-{role_id}")),
        now()?,
        funded_until()?,
    )
}
fn record(
    f: &Fixture,
    owner: &mut Owner,
    owner_index: usize,
    phase: &str,
    command: Option<Id>,
    publication_bound: Option<usize>,
) -> Check<usize> {
    let root = Path::new(ROOT);
    let destination = f
        .cases
        .join(format!("owner-{}-{phase}.archive", owner_index + 1));
    checked(
        pndr_recovery::export_joint(
            &mut owner.receiver.wallet.store,
            &owner.original,
            &destination,
        ),
        "S28_CAPACITY_WHOLE_ANCESTRY_EXPORT",
    )?;
    let raw = read_private(
        &destination,
        ArchiveCodec::S28LocalV1.raw_archive_limit() as usize,
    )?;
    let generation = owner.receiver.wallet.store.generation();
    need(
        generation < S28Local::MAX_PRIVATE_GENERATIONS as u64
            && owner.receiver.view.height() <= S28Local::MAX_NATIVE_HEIGHT,
        "S28_CAPACITY_WINDOW",
    )?;
    let enrollment = read_private(&endpoint(owner_index).join("enrollment"), 16384)?;
    let (pair, _, _) = checked(
        protection::enrollment_context(&enrollment),
        "S28_CAPACITY_ENROLLMENT",
    )?;
    need(
        pair.capacity == Capacity::S28LocalV1,
        "S28_CAPACITY_AUTHENTICATED_PROFILE",
    )?;
    let transport = checked(
        UnixTransport::new_for_capacity_with_archive_codec(
            &endpoint(owner_index).join("c.sock"),
            pair.capacity,
            ArchiveCodec::S28LocalV1,
        ),
        "S28_CAPACITY_TRANSPORT",
    )?;
    let publication = checked(
        transport.current_publication(),
        "S28_CAPACITY_CURRENT_PUBLICATION",
    )?;
    let statement = checked(
        Statement::parse_for_capacity(&publication.statement, pair.capacity),
        "S28_CAPACITY_STATEMENT",
    )?;
    let committed = checked(
        Committed::verify(
            &pair,
            statement,
            [
                &publication.records[0],
                &publication.records[1],
                &publication.records[2],
                &publication.records[3],
                &publication.records[4],
            ],
        ),
        "S28_CAPACITY_TWO_COPY_COMMIT",
    )?;
    let selected = checked(
        owner.receiver.wallet.store.joint_head(),
        "S28_CAPACITY_HEAD",
    )?
    .selection_hash()
    .map_err(|_| "S28_CAPACITY_HEAD")?;
    need(
        committed.statement().native.head == selected,
        "S28_CAPACITY_EXACT_SELECTED",
    )?;
    let copies = checked(
        protection::coordinator_request_for_capacity(
            &endpoint(owner_index).join("c.sock"),
            24,
            &[],
            pair.capacity,
        ),
        "S28_CAPACITY_PROVIDER_READBACK",
    )?;
    let mut decoder = pndr_recovery::Decoder::new(&copies);
    need(
        checked(decoder.take(10), "S28_CAPACITY_INVENTORY")? == b"PNDRS28IN\x01",
        "S28_CAPACITY_INVENTORY_TAG",
    )?;
    let count = u32::from_be_bytes(checked(
        checked(decoder.take(4), "S28_CAPACITY_INVENTORY")?.try_into(),
        "S28_CAPACITY_INVENTORY",
    )?) as usize;
    need(
        count <= pair.capacity.max_members(),
        "S28_CAPACITY_INVENTORY_BOUND",
    )?;
    let mut inventory = Vec::new();
    for _ in 0..count {
        let kind = checked(decoder.take(1), "S28_CAPACITY_INVENTORY")?[0];
        inventory.push((
            kind,
            checked(
                decoder.blob(S28Local::MAX_OBJECT_BYTES),
                "S28_CAPACITY_INVENTORY",
            )?
            .to_vec(),
        ));
    }
    checked(decoder.end(), "S28_CAPACITY_INVENTORY")?;
    let publications = inventory.iter().filter(|(kind, _)| *kind == 0).count();
    need(
        publications <= S28Local::MAX_PUBLICATIONS,
        "S28_CAPACITY_PUBLICATION_WINDOW",
    )?;
    let asserted_bound = publication_bound.unwrap_or([7usize, 26, 5][owner_index]);
    need(
        asserted_bound <= S28Local::MAX_PUBLICATIONS,
        "S28_CAPACITY_RECORD_BOUND",
    )?;
    need(
        publications <= asserted_bound,
        "S28_CAPACITY_DERIVED_SCHEDULE_EXCEEDED",
    )?;
    let remaining_generations = (S28Local::MAX_PRIVATE_GENERATIONS as u64)
        .checked_sub(generation + 1)
        .ok_or("S28_CAPACITY_GENERATION_WINDOW")?;
    let future_growth = remaining_generations
        .checked_mul(S28Local::GENERATION_GROWTH_BYTES)
        .ok_or("S28_CAPACITY_GROWTH_OVERFLOW")?;
    let future_objects = remaining_generations
        .checked_mul(S28Local::GENERATION_GROWTH_OBJECTS)
        .ok_or("S28_CAPACITY_GROWTH_OVERFLOW")?;
    need(
        (raw.len() as u64)
            .checked_add(future_growth)
            .is_some_and(|n| n <= S28Local::RAW_ARCHIVE_BYTES),
        "S28_CAPACITY_REMAINING_GROWTH_RESERVE",
    )?;
    if let Some(command) = command {
        let latest = inventory
            .iter()
            .rposition(|(kind, _)| *kind == 0)
            .ok_or("S28_CAPACITY_ARCHIVE_CAPSULE")?;
        let parts = inventory
            .iter()
            .skip(latest + 1)
            .take_while(|(kind, _)| *kind == 1)
            .map(|(_, bytes)| bytes.clone())
            .collect::<Vec<_>>();
        let worker = role("CEC_PNDR_S17_ARCHIVE_WORKER")?;
        let worker = checked(
            PinnedArchiveWorker::pin(&worker.path, worker.sha256),
            "S28_CAPACITY_ARCHIVE_WORKER",
        )?;
        checked(
            worker.audit_existing_sender_archive_for_codec(
                &mut owner.receiver.wallet.store,
                &owner.original,
                &owner.backend,
                command,
                &inventory[latest].1,
                &parts,
                root,
                pair.capacity,
                ArchiveCodec::S28LocalV1,
            ),
            "S28_CAPACITY_EXACT_DECRYPTED_READBACK",
        )?;
    }
    write_json(
        &f.cases
            .join(format!("owner-{}-{phase}.json", owner_index + 1)),
        &json!({
            "scope":"OFFLINE_COMPONENT_NOT_NATIVE_NETWORK","raw_whole_ancestry_bytes":raw.len(),"private_generation":generation,"height":owner.receiver.view.height(),
            "observed_publications":publications,"derived_healthy_publications_upper":([7,26,5][owner_index]),"configured_reserved_publications":S28Local::MAX_PUBLICATIONS,
            "asserted_publications_upper":asserted_bound,
            "publication_bound_basis":if phase.starts_with("successor-signed-reconciled-") || phase.starts_with("terminal-reconciled-") {"PROFILE_BOUND_OBSERVATION_ONLY_NO_WORKFLOW_ADMISSION"} else if publication_bound.is_some() {"AUTHENTICATED_RETAINED_WORKFLOW_ADMISSION"} else {"DERIVED_HEALTHY_SCHEDULE"},
            "exact_selected_two_copy_commit_verified":true,"archive_readback_verified":command.is_some(),
            "statement_bytes":publication.statement.len(),"closure_members":committed.statement().closure.each_ref().map(|c|c.members.len()),
            "closure_sets":committed.statement().closure.each_ref().map(|c|c.sets.len()),
            "remaining_raw_codec_bytes":ArchiveCodec::S28LocalV1.raw_archive_limit()-(raw.len() as u64),
            "mathematical_remaining_generation_additions_upper":future_growth,"remaining_private_generations":remaining_generations,
            "mathematical_remaining_generation_object_additions_upper":future_objects,
            "initial_ciphertext_objects_upper":S28Local::INITIAL_CIPHERTEXT_OBJECTS,"generation_growth_objects_upper":S28Local::GENERATION_GROWTH_OBJECTS,
        }),
    )?;
    Ok(publications)
}

struct Setup {
    owners: Vec<Owner>,
    contacts: Vec<Option<ContactRuntime>>,
    policies: Vec<[Option<CheckedReceivingPolicy>; 2]>,
    signed_reentry: Option<Id>,
    received_reentry_note: Option<Id>,
    successor_signed_command: Option<Id>,
    retained_protection: Option<(Arc<cec_abci::pndr_publication::Authority>, ProtectionJob)>,
}
fn reentry_capture_root() -> Check<PathBuf> {
    let capture = env_path("CEC_PNDR_S28_OFFLINE_CAPTURE_ROOT")?;
    need(
        capture.parent() == Some(Path::new(ROOT).join("continuations").as_path()),
        "S28_CAPACITY_REENTRY_CAPTURE_PARENT",
    )?;
    let name = capture
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("S28_CAPACITY_REENTRY_CAPTURE_NAME")?;
    let number = name
        .strip_prefix("signed-")
        .or_else(|| name.strip_prefix("signed"))
        .ok_or("S28_CAPACITY_REENTRY_CAPTURE_NAME")?;
    need(
        !number.is_empty() && number.len() <= 8 && number.bytes().all(|b| b.is_ascii_digit()),
        "S28_CAPACITY_REENTRY_CAPTURE_NAME",
    )?;
    private_dir(
        capture
            .parent()
            .ok_or("S28_CAPACITY_REENTRY_CAPTURE_PARENT")?,
    )?;
    private_dir(&capture)?;
    need(
        capture
            .canonicalize()
            .map_err(|_| "S28_CAPACITY_REENTRY_CAPTURE_PATH")?
            == capture,
        "S28_CAPACITY_REENTRY_CAPTURE_PATH",
    )?;
    Ok(capture)
}
fn retained_policy_root(path: &Path) -> Check<Id> {
    let bytes = read_private(path, 4096)?;
    need(
        bytes.len() == 2919 && bytes.starts_with(b"PNDRS08B\x01"),
        "S28_CAPACITY_REENTRY_POLICY_BYTES",
    )?;
    checked(bytes[11..43].try_into(), "S28_CAPACITY_REENTRY_POLICY_ROOT")
}
fn open_published_retained(
    f: &Fixture,
    root: PathBuf,
    authority: Arc<cec_abci::pndr_publication::Authority>,
) -> Check<Receiver> {
    private_dir(&root)?;
    let indexed = root.join("wallet/indexed-objects-v2");
    let keyring = root.join("keyring");
    let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?;
    let context = f.genesis.ledger().context();
    let head = cec_abci::joint_head::OpenedJointHead::open_publication(
        &keyring,
        &indexed.join("objects"),
        cec_abci::joint_head::Context {
            network: context.network,
            config: context.config,
            genesis: f.genesis.ledger().genesis_hash(),
            profile: context.profile,
        },
        checked(
            identity.as_slice().try_into(),
            "S28_CAPACITY_PUBLISHED_IDENTITY",
        )?,
        authority,
    )
    .map_err(|error| {
        // Joint Error is a closed, payload-free enum. Never print paths,
        // captures or upstream response objects at this diagnostic boundary.
        eprintln!("S28_REOPEN stage=PUBLISHED_HEAD class={error:?}");
        "S28_CAPACITY_PUBLISHED_HEAD"
    })?;
    let store = WalletStore::open_joint(&indexed, head).map_err(|error| {
        // WalletError Display contains only its fixed public error class.
        eprintln!("S28_REOPEN stage=PUBLISHED_STORE class={error}");
        "S28_CAPACITY_PUBLISHED_STORE"
    })?;
    let selected = store.joint_head().map_err(|error| {
        eprintln!("S28_REOPEN stage=PUBLISHED_SELECTED_HEAD class={error}");
        "S28_CAPACITY_PUBLISHED_SELECTED_HEAD"
    })?;
    let view = cec_abci::incremental::VerifiedIncremental::restore(
        &f.genesis,
        selected,
        &root.join("public-pages"),
    )
    .map_err(|_| {
        eprintln!("S28_REOPEN stage=PUBLISHED_VIEW class=RESTORE_REFUSED");
        "S28_CAPACITY_PUBLISHED_VIEW"
    })?;
    Ok(Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root,
    })
}
/// Observation-only continuation of the exact already-released operation. This
/// does not construct protection, an escape permit, or another delivery.
fn validate_released_publication(
    f: &Fixture,
    alice: &mut Owner,
    command: Id,
    selected: &[u8],
) -> Check {
    let service = services_at(f, 0, 0, false)?;
    let authority = offline_operation_authority(&service, alice)?;
    need(
        authority.generation() == 1 && authority.successor_anchor().is_none(),
        "S28_CAPACITY_REENTRY_RELEASED_EPOCH",
    )?;
    let enrollment = read_private(&endpoint(0).join("enrollment"), 16384)?;
    let (pair, _, _) = checked(
        protection::enrollment_context(&enrollment),
        "S28_CAPACITY_REENTRY_RELEASED_ENROLLMENT",
    )?;
    need(
        pair.capacity == Capacity::S28LocalV1,
        "S28_CAPACITY_REENTRY_RELEASED_PROFILE",
    )?;
    let transport = checked(
        UnixTransport::new_for_capacity_with_archive_codec(
            &endpoint(0).join("c.sock"),
            pair.capacity,
            ArchiveCodec::S28LocalV1,
        ),
        "S28_CAPACITY_REENTRY_RELEASED_TRANSPORT",
    )?;
    let raw = checked(
        transport.current_publication(),
        "S28_CAPACITY_REENTRY_RELEASED_CURRENT",
    )?;
    let statement = checked(
        Statement::parse_for_capacity(&raw.statement, pair.capacity),
        "S28_CAPACITY_REENTRY_RELEASED_STATEMENT",
    )?;
    let committed = checked(
        Committed::verify(
            &pair,
            statement,
            raw.records.each_ref().map(|r| r.as_slice()),
        ),
        "S28_CAPACITY_REENTRY_RELEASED_COMMIT",
    )?;
    let statement = committed.statement();
    let native = &statement.native;
    let mut selection_command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    selection_command.extend(native.parent);
    selection_command.extend(native.private_manifest);
    selection_command.extend(native.public_record);
    selection_command.push(1);
    need(
        statement.kind == cec_core::pndr_publication::PUBLISH
            && statement.generation == authority.generation()
            && statement.session == authority.session()
            && native.command_kind == 1
            && native.parent != [0; 32]
            && native.head == alice.receiver.view.selection_hash()
            && native.command == <Id>::from(Sha256::digest(&selection_command))
            && native.archive_digest == <Id>::from(Sha256::digest(selected))
            && native.archive_length == selected.len() as u64
            && checked(
                authority.escape_context(native.head),
                "S28_CAPACITY_REENTRY_RELEASED_CURRENT_PROOF",
            )?
            .0 == checked(
                statement.identity(),
                "S28_CAPACITY_REENTRY_RELEASED_IDENTITY",
            )?,
        "S28_CAPACITY_REENTRY_EXACT_PROTECTED_PUBLICATION",
    )?;
    // Search only the finite, reviewed publication slots of this same sender.
    // A local filename is not authority: its exact binding must first match the
    // authenticated current certificate, then its entire archive must match.
    let mut matches = 0;
    for serial in 1..=S28Local::MAX_PUBLICATIONS {
        let slot = endpoint(0).join(format!("send/native-{serial}"));
        if !slot
            .join("native-binding")
            .try_exists()
            .map_err(|_| "S28_CAPACITY_REENTRY_RELEASED_SLOT")?
        {
            continue;
        }
        let binding = read_private(&slot.join("native-binding"), 201)?;
        if binding.as_slice() == native.encode().as_slice() {
            need(
                read_private(&slot.join("archive"), S28Local::RAW_ARCHIVE_BYTES as usize)?
                    .as_slice()
                    == selected,
                "S28_CAPACITY_REENTRY_RELEASED_ARCHIVE",
            )?;
            matches += 1;
        }
    }
    need(matches == 1, "S28_CAPACITY_REENTRY_RELEASED_EXACT_SLOT")?;
    // Both observations preserve possible exposure. Neither is permission to
    // release; this continuation only waits for authenticated terminal history.
    let _exposure = checked(
        alice
            .receiver
            .wallet
            .store
            .pndr_recovered_exposure(&command, &authority),
        "S28_CAPACITY_REENTRY_RELEASED_EXPOSURE_OBSERVATION",
    )?;
    Ok(())
}
fn validate_signed_successor(
    f: &Fixture,
    bob: &mut Owner,
    nf: Id,
    locks: &[(Id, crate::wallet_store::LockData)],
    terminal: bool,
) -> Check<Id> {
    let operations = checked(
        bob.receiver.wallet.store.pndr_workflow_operations(None, 2),
        "S28_CAPACITY_SUCCESSOR_OPERATIONS",
    )?;
    need(
        operations.len() == 1
            && operations[0].command == [0x82; 16]
            && operations[0].quote.amount == 300,
        "S28_CAPACITY_SUCCESSOR_EXACT_OPERATION",
    )?;
    let command = operations[0].native_command;
    need(
        checked(
            bob.receiver
                .wallet
                .store
                .pndr_workflow_proof_dispatched(&command),
            "S28_CAPACITY_SUCCESSOR_PROOF_DISPATCH",
        )? && checked(
            bob.receiver
                .wallet
                .store
                .pndr_workflow_initial_protection(&command),
            "S28_CAPACITY_SUCCESSOR_INITIAL_PROTECTION",
        )? == terminal,
        "S28_CAPACITY_SUCCESSOR_SIGNED_PRE_PROTECTION",
    )?;
    let commands = checked(
        bob.receiver.wallet.store.pndr_send_commands(2),
        "S28_CAPACITY_SUCCESSOR_SEND_COMMANDS",
    )?;
    need(
        commands == vec![command],
        "S28_CAPACITY_SUCCESSOR_EXACT_SEND_COMMAND",
    )?;
    let (status, _, _) = checked(
        bob.receiver.wallet.runtime_status(),
        "S28_CAPACITY_SUCCESSOR_STATUS",
    )?;
    need(
        status.active_ordinary == u16::from(!terminal) && status.active_recovery == 0,
        "S28_CAPACITY_SUCCESSOR_SINGLE_ACTIVE_ORDINARY",
    )?;
    let request = checked(
        bob.receiver.wallet.store.pndr_send_request(&command),
        "S28_CAPACITY_SUCCESSOR_REQUEST",
    )?
    .ok_or("S28_CAPACITY_SUCCESSOR_REQUEST")?;
    let outbox = checked(
        bob.receiver.wallet.store.pndr_outbox(&command),
        "S28_CAPACITY_SUCCESSOR_OUTBOX",
    )?
    .ok_or("S28_CAPACITY_SUCCESSOR_OUTBOX")?;
    let intent = checked(
        bob.receiver.wallet.store.intent_data(&command),
        "S28_CAPACITY_SUCCESSOR_INTENT",
    )?;
    need(
        request.command == command
            && request.amount == 300
            && intent.amount == 300
            && intent.original.is_none()
            && intent.inputs == vec![nf]
            && matches!(checked(bob.receiver.wallet.store.intent_state(&command), "S28_CAPACITY_SUCCESSOR_INTENT_STATE")?, Some(IntentState::Proved {tx}) if tx == outbox.tx)
            && checked(
                bob.receiver.view.sealed_by(&nf),
                "S28_CAPACITY_SUCCESSOR_UNSEALED",
            )?
            .is_none(),
        "S28_CAPACITY_SUCCESSOR_EXACT_SIGNED_INPUT_LOCK",
    )?;
    if terminal {
        let applied = checked(
            bob.receiver.view.applied(&outbox.tx),
            "S28_CAPACITY_TERMINAL_BOB_NATIVE_HISTORY",
        )?;
        need(
            applied.is_some_and(|(height, _)| height > 6 && height <= 9)
                && checked(
                    bob.receiver.wallet.store.state_data(&outbox.tx),
                    "S28_CAPACITY_TERMINAL_BOB_STATE",
                )?
                .is_some_and(|state| state.state == CurrentState::Checkpointed)
                && locks.is_empty()
                && checked(
                    bob.receiver.view.spend(&nf),
                    "S28_CAPACITY_TERMINAL_EXACT_INPUT_SPEND",
                )? == Some(outbox.tx)
                && read_private(
                    &f.source.join("offline-hop-1-candidate.bin"),
                    outbox.bytes.len(),
                )?
                .as_slice()
                    == outbox.bytes.as_slice(),
            "S28_CAPACITY_TERMINAL_EXACT_BOB_EFFECTS",
        )?;
        read_private(&f.source.join("offline-hop-1-manifest.json"), 1024 * 1024)?;
        let (notes, _) = checked(
            bob.receiver.wallet.store.inspection_notes_and_locks(),
            "S28_CAPACITY_TERMINAL_PARTIAL_CHANGE",
        )?;
        let change: Vec<_> = notes
            .iter()
            .filter(|note| note.origin == outbox.tx)
            .collect();
        need(
            change.len() <= 1
                && change
                    .iter()
                    .all(|note| note.internal && note.value == intent.change),
            "S28_CAPACITY_TERMINAL_EXACT_PARTIAL_CHANGE",
        )?;
        if let Some(change) = change.first() {
            checked(
                bob.receiver
                    .wallet
                    .pndr_eligible(&mut bob.receiver.view, change.nullifier),
                "S28_CAPACITY_TERMINAL_PARTIAL_CHANGE_ELIGIBLE",
            )?;
        }
    } else {
        need(
            checked(
                bob.receiver.view.applied(&outbox.tx),
                "S28_CAPACITY_SUCCESSOR_NOT_APPLIED",
            )?
            .is_none()
                && locks.len() == 1
                && locks[0].0 == nf
                && locks[0].1.original == outbox.tx
                && locks[0].1.current_child.is_none()
                && checked(
                    bob.receiver.view.spend(&nf),
                    "S28_CAPACITY_SUCCESSOR_UNSPENT",
                )?
                .is_none(),
            "S28_CAPACITY_SUCCESSOR_EXACT_SIGNED_INPUT_LOCK",
        )?;
    }
    checked(
        bob.receiver.wallet.store.audit_pndr_send(),
        "S28_CAPACITY_SUCCESSOR_SEND_AUDIT",
    )?;
    checked(
        bob.receiver
            .wallet
            .store
            .check_joint_selection(bob.receiver.view.selection_hash()),
        "S28_CAPACITY_SUCCESSOR_SELECTED_HEAD",
    )?;
    // Ordinary eligibility rejects the operation's locked or already spent
    // input. Reconstruct and witness it without granting spend authority.
    let data = checked(
        bob.receiver.wallet.store.note_data(&nf),
        "S28_CAPACITY_SUCCESSOR_NOTE",
    )?
    .ok_or("S28_CAPACITY_SUCCESSOR_NOTE")?;
    let association = checked(
        bob.receiver.wallet.store.pndr_association(&nf),
        "S28_CAPACITY_SUCCESSOR_ASSOCIATION",
    )?
    .ok_or("S28_CAPACITY_SUCCESSOR_ASSOCIATION")?;
    let fvk = crate::retained_viewing_key(&checked(
        bob.receiver.wallet.spending_key(),
        "S28_CAPACITY_SUCCESSOR_NOTE_KEY",
    )?);
    let note = checked(
        crate::wallet_v2::reconstruct(&data, &fvk),
        "S28_CAPACITY_SUCCESSOR_NOTE_RECONSTRUCT",
    )?;
    let path = checked(
        bob.receiver.view.witness(association.position),
        "S28_CAPACITY_SUCCESSOR_NOTE_WITNESS",
    )?;
    let root = bob.receiver.view.root();
    need(
        data.position == Some(association.position)
            && data.origin == association.tid
            && data.commitment == association.commitment
            && data.nullifier == association.nullifier
            && checked(
                bob.receiver.view.applied(&association.tid),
                "S28_CAPACITY_SUCCESSOR_NOTE_NATIVE",
            )?
            .is_some()
            && checked(
                bob.receiver.view.commitment(association.position),
                "S28_CAPACITY_SUCCESSOR_NOTE_COMMITMENT",
            )? == data.commitment
            && u64::from(path.position()) == association.position
            && path
                .root(orchard::note::ExtractedNoteCommitment::from(
                    note.commitment(),
                ))
                .to_bytes()
                == root
            && checked(
                bob.receiver.view.accepted_root(&root),
                "S28_CAPACITY_SUCCESSOR_NOTE_ROOT",
            )?,
        "S28_CAPACITY_SUCCESSOR_RECONSTRUCTED_INPUT_WITNESS",
    )?;
    let contact = role("CEC_PNDR_S17_CONTACT_WORKER")?;
    let worker = checked(
        PinnedContactWorker::pin(&contact.path, contact.sha256),
        "S28_CAPACITY_CONTACT_WORKER",
    )?;
    for (bytes, role_id) in [(&request.recipient_policy, 1), (&request.sender_policy, 2)] {
        let policy_root = checked(
            bytes
                .get(11..43)
                .ok_or("S28_CAPACITY_SUCCESSOR_POLICY_ROOT")?
                .try_into(),
            "S28_CAPACITY_SUCCESSOR_POLICY_ROOT",
        )?;
        let selected = checked(
            bob.receiver.wallet.pndr_current_contact(
                &worker,
                policy_root,
                &crate::pndr_s18_capacity::context(
                    f,
                    cec_crypto::pndr_nd1::Purpose::Note,
                    role_id,
                )?,
                now()?,
            ),
            "S28_CAPACITY_SUCCESSOR_SAVED_POLICY",
        )?;
        need(
            selected.signed_bundle() == bytes.as_slice(),
            "S28_CAPACITY_SUCCESSOR_SAVED_POLICY",
        )?;
    }
    let frames = retained_successor_frames(bob, command)?;
    if terminal {
        need(
            frames.len() == 4,
            "S28_CAPACITY_TERMINAL_FOUR_PADDED_FRAMES",
        )?;
    }
    Ok(command)
}

fn retained_successor_frames(
    owner: &mut Owner,
    command: Id,
) -> Check<Vec<(usize, cec_crypto::pndr_nd1::Purpose, Vec<u8>)>> {
    let mut retained = Vec::new();
    for output in 0..2 {
        for purpose in [
            cec_crypto::pndr_nd1::Purpose::Note,
            cec_crypto::pndr_nd1::Purpose::LaterReference,
        ] {
            if let Some(bytes) = checked(
                owner
                    .receiver
                    .wallet
                    .store
                    .pndr_frame(&command, output, purpose),
                "S28_CAPACITY_SUCCESSOR_FRAME",
            )? {
                let parsed = checked(
                    cec_crypto::pndr_nd1::parse_frame(&bytes, purpose),
                    "S28_CAPACITY_SUCCESSOR_FRAME_PARSE",
                )?;
                need(
                    parsed.policy == cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2
                        && bytes.len() == cec_crypto::pndr_nd1::PADDED_FRAME_LEN,
                    "S28_CAPACITY_SUCCESSOR_RETAINED_PADDED_FRAME",
                )?;
                retained.push((output, purpose, bytes));
            }
        }
    }
    Ok(retained)
}

fn finish_successor_frames(owner: &mut Owner, command: Id, sealer: &PinnedSealWorker) -> Check {
    let retained = retained_successor_frames(owner, command)?;
    checked(
        owner.receiver.wallet.pndr_seal_outbox_with_policy(
            &mut owner.receiver.view,
            command,
            sealer,
            Duration::from_secs(30),
            now()?,
            cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2,
        ),
        "S28_CAPACITY_SUCCESSOR_FINISH_MISSING_PADDED_FRAMES",
    )?;
    for (output, purpose, bytes) in retained {
        need(
            checked(
                owner
                    .receiver
                    .wallet
                    .store
                    .pndr_frame(&command, output, purpose),
                "S28_CAPACITY_SUCCESSOR_FRAME_READBACK",
            )?
            .as_deref()
                == Some(bytes.as_slice()),
            "S28_CAPACITY_SUCCESSOR_FRAME_UNCHANGED",
        )?;
    }
    need(
        retained_successor_frames(owner, command)?.len() == 4,
        "S28_CAPACITY_SUCCESSOR_FOUR_PADDED_FRAMES",
    )?;
    let request = checked(
        owner.receiver.wallet.store.pndr_send_request(&command),
        "S28_CAPACITY_SUCCESSOR_REQUEST",
    )?
    .ok_or("S28_CAPACITY_SUCCESSOR_REQUEST")?;
    checked(
        owner
            .receiver
            .wallet
            .pndr_validate_saved_creation(&request, now()?),
        "S28_CAPACITY_SUCCESSOR_POST_SEAL_POLICY",
    )?;
    checked(
        owner.receiver.wallet.refresh_view(&mut owner.receiver.view),
        "S28_CAPACITY_SUCCESSOR_SEAL_REFRESH",
    )
}

/// Reconcile the completed first hop from authenticated retained effects. No
/// history installation, import, signing, or publication is repeated here.
fn reconcile_received_handoff(
    f: &Fixture,
    owners: &mut [Owner],
    command: Id,
    tx: Id,
    amount: u64,
    capture: &Path,
    successor_signed: bool,
    terminal: bool,
) -> Check<(Id, Option<Id>)> {
    let alice = &mut owners[0];
    checked(
        alice.receiver.wallet.store.audit_pndr_send(),
        "S28_CAPACITY_RECEIVED_ALICE_AUDIT",
    )?;
    need(
        checked(
            alice.receiver.wallet.store.state_data(&tx),
            "S28_CAPACITY_RECEIVED_TERMINAL",
        )?
        .is_some_and(|state| state.state == CurrentState::Checkpointed),
        "S28_CAPACITY_RECEIVED_ALICE_CHECKPOINTED",
    )?;
    let applied = checked(
        alice.receiver.view.applied(&tx),
        "S28_CAPACITY_RECEIVED_NATIVE_HISTORY",
    )?
    .ok_or("S28_CAPACITY_RECEIVED_NATIVE_HISTORY")?;
    need(
        applied.0 > 3 && applied.0 <= 6,
        "S28_CAPACITY_RECEIVED_NATIVE_HEIGHT",
    )?;
    let native_hash = checked(
        alice.receiver.view.state_hash_at(6),
        "S28_CAPACITY_RECEIVED_NATIVE_HASH",
    )?;
    let intent = checked(
        alice.receiver.wallet.store.intent_data(&command),
        "S28_CAPACITY_RECEIVED_INTENT",
    )?;
    need(
        intent.original.is_none() && intent.amount == amount,
        "S28_CAPACITY_RECEIVED_ORIGINAL_INTENT",
    )?;
    let (notes, locks) = checked(
        alice.receiver.wallet.store.inspection_notes_and_locks(),
        "S28_CAPACITY_RECEIVED_ALICE_NOTES",
    )?;
    need(locks.is_empty(), "S28_CAPACITY_RECEIVED_ALICE_NO_LOCKS")?;
    let change: Vec<_> = notes
        .iter()
        .filter(|note| note.origin == tx && note.internal)
        .collect();
    need(
        change.len() == 1 && change[0].value == intent.change,
        "S28_CAPACITY_RECEIVED_EXACT_CHANGE",
    )?;
    checked(
        alice
            .receiver
            .wallet
            .pndr_eligible(&mut alice.receiver.view, change[0].nullifier),
        "S28_CAPACITY_RECEIVED_CHANGE_ELIGIBLE",
    )?;

    let bob = &mut owners[1];
    need(
        checked(
            bob.receiver.view.applied(&tx),
            "S28_CAPACITY_RECEIVED_BOB_NATIVE_HISTORY",
        )? == Some(applied)
            && checked(
                bob.receiver.view.state_hash_at(6),
                "S28_CAPACITY_RECEIVED_BOB_NATIVE_HASH",
            )? == native_hash,
        "S28_CAPACITY_RECEIVED_SAME_SIGNED_NATIVE_HISTORY",
    )?;
    let (notes, locks) = checked(
        bob.receiver.wallet.store.inspection_notes_and_locks(),
        "S28_CAPACITY_RECEIVED_BOB_NOTES",
    )?;
    if !successor_signed {
        need(locks.is_empty(), "S28_CAPACITY_RECEIVED_BOB_NO_LOCKS")?;
    }
    let received: Vec<_> = notes.iter().filter(|note| note.origin == tx).collect();
    need(
        received.len() == 1 && !received[0].internal && received[0].value == amount,
        "S28_CAPACITY_RECEIVED_EXACT_BOB_NOTE",
    )?;
    let nf = received[0].nullifier;
    // Actual ownership, reconstructed commitment, signed-history association,
    // Merkle witness, accepted root and fresh spend/seal/lock checks.
    let successor_command = if successor_signed || terminal {
        Some(validate_signed_successor(f, bob, nf, &locks, terminal)?)
    } else {
        checked(
            bob.receiver
                .wallet
                .pndr_eligible(&mut bob.receiver.view, nf),
            "S28_CAPACITY_RECEIVED_BOB_ELIGIBLE_WITNESS",
        )?;
        None
    };
    let suffix = capture
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("S28_CAPACITY_REENTRY_CAPTURE_NAME")?;
    record(
        f,
        bob,
        1,
        &format!(
            "{}-{suffix}",
            if terminal {
                "terminal-reconciled"
            } else if successor_signed {
                "successor-signed-reconciled"
            } else {
                "received-reconciled"
            }
        ),
        None,
        if successor_signed || terminal {
            Some(S28Local::MAX_PUBLICATIONS)
        } else {
            None
        },
    )?;
    write_json(
        &capture.join(if terminal {
            "terminal-reentry-validated.json"
        } else if successor_signed {
            "successor-signed-reentry-validated.json"
        } else {
            "received-reentry-validated.json"
        }),
        &json!({"stage":if terminal {"BOB_CHECKPOINTED_AWAITING_CHANGE_COMPLETION"} else if successor_signed {"BOB_SIGNED_PRE_INITIAL_PROTECTION"} else {"RECEIVED_NOTE_BEFORE_BOB_SEND"}, "scope":"OFFLINE_COMPONENT_NOT_NATIVE_NETWORK", "alice_checkpointed":true, "alice_change_eligible":true, "alice_no_locks":true, "retained_candidate_exact":true, "same_signed_native_history":true, "bob_received_note_reconstructed_and_witnessed":true, "bob_outgoing_unstarted":!successor_signed && !terminal, "bob_exact_signed_successor":successor_signed || terminal, "bob_checkpointed":terminal, "bob_existing_change_typed_state_checked":terminal, "alice_history_or_import_repeated":false, "alice_released_again":false, "financial_networks_started":0}),
    )?;
    Ok((nf, successor_command))
}
fn setup_signed_reentry(
    f: &Fixture,
    released: bool,
    received: bool,
    successor_signed: bool,
    terminal: bool,
) -> Check<Setup> {
    let root = Path::new(ROOT);
    let capture = reentry_capture_root()?;
    need(
        read_private(&root.join("originals-ready"), 64)?.as_slice()
            == b"S28_OFFLINE_CURRENT_ORIGINALS_READY\n",
        "S28_CAPACITY_REENTRY_ORIGINALS",
    )?;
    for name in ["hop-1-complete", "result.json"] {
        need(
            !root
                .join(name)
                .try_exists()
                .map_err(|_| "S28_CAPACITY_REENTRY_STAGE")?,
            "S28_CAPACITY_REENTRY_STAGE",
        )?;
    }
    if !terminal {
        need(
            !root
                .join("source/offline-hop-1-candidate.bin")
                .try_exists()
                .map_err(|_| "S28_CAPACITY_REENTRY_STAGE")?,
            "S28_CAPACITY_REENTRY_STAGE",
        )?;
    }
    if received {
        // Existing completion DATA is optional; actual authenticated effects
        // below establish the handoff, never the absence of a marker.
        if root
            .join("hop-0-complete")
            .try_exists()
            .map_err(|_| "S28_CAPACITY_REENTRY_STAGE")?
        {
            need(
                read_private(&root.join("hop-0-complete"), 64)?.as_slice()
                    == b"S28_OFFLINE_TWO_HOP_STAGE_COMPLETE\n",
                "S28_CAPACITY_REENTRY_STAGE",
            )?;
        }
        read_private(&f.source.join("offline-hop-0-manifest.json"), 1024 * 1024)?;
    } else {
        for name in ["hop-0-complete", "source/offline-hop-0-manifest.json"] {
            need(
                !root
                    .join(name)
                    .try_exists()
                    .map_err(|_| "S28_CAPACITY_REENTRY_STAGE")?,
                "S28_CAPACITY_REENTRY_STAGE",
            )?;
        }
    }
    if !released && !received {
        need(
            !root
                .join("source/offline-hop-0-candidate.bin")
                .try_exists()
                .map_err(|_| "S28_CAPACITY_REENTRY_STAGE")?,
            "S28_CAPACITY_REENTRY_STAGE",
        )?;
    }
    let mut owners = Vec::new();
    for index in 0..3 {
        let owner_root = f.cases.join(format!("owner-{}", index + 1));
        private_dir(&owner_root)?;
        let authority = checked(
            services_at(f, index, 0, false)?.connect(),
            "S28_CAPACITY_REENTRY_AUTHORITY",
        )?;
        let receiver = if index == 0 && !released && !received {
            let indexed = owner_root.join("wallet/indexed-objects-v2");
            let keyring = owner_root.join("keyring");
            let wallet = checked(
                read_private(&keyring.join("llwr-wallet-id"), 32)?
                    .as_slice()
                    .try_into(),
                "S28_CAPACITY_REENTRY_WALLET_ID",
            )?;
            let c = f.genesis.ledger().context();
            let head = checked(
                cec_abci::joint_head::OpenedJointHead::open_initial_publication(
                    &keyring,
                    &indexed.join("objects"),
                    cec_abci::joint_head::Context {
                        network: c.network,
                        config: c.config,
                        profile: c.profile,
                        genesis: f.genesis.ledger().genesis_hash(),
                    },
                    wallet,
                    authority,
                ),
                "S28_CAPACITY_REENTRY_INITIAL_HEAD",
            )?;
            let store = checked(
                WalletStore::open_joint(&indexed, head),
                "S28_CAPACITY_REENTRY_STORE",
            )?;
            let view = checked(
                cec_abci::incremental::VerifiedIncremental::restore(
                    &f.genesis,
                    checked(store.joint_head(), "S28_CAPACITY_REENTRY_HEAD")?,
                    &owner_root.join("public-pages"),
                ),
                "S28_CAPACITY_REENTRY_VIEW",
            )?;
            Receiver {
                wallet: WalletV2::from_store(store),
                view,
                root: owner_root.clone(),
            }
        } else {
            open_published_retained(f, owner_root.clone(), authority)?
        };
        need(
            receiver.view.height()
                == if terminal && index == 1 {
                    9
                } else if received && index < 2 {
                    6
                } else {
                    3
                },
            "S28_CAPACITY_REENTRY_HEIGHT",
        )?;
        let original = Original(checked(
            read_private(&owner_root.join("original"), 160)?
                .as_slice()
                .try_into(),
            "S28_CAPACITY_REENTRY_ORIGINAL",
        )?);
        owners.push(Owner::from_s28_retained(
            receiver,
            original,
            owner_root.join("recovery/original-recovery-backend"),
        )?);
    }
    let operations = checked(
        owners[0]
            .receiver
            .wallet
            .store
            .pndr_workflow_operations(None, 2),
        "S28_CAPACITY_REENTRY_OPERATIONS",
    )?;
    need(
        operations.len() == 1
            && operations[0].command == [0x81; 16]
            && operations[0].quote.amount == 500,
        "S28_CAPACITY_REENTRY_SINGLE_EXACT_OPERATION",
    )?;
    let command = operations[0].native_command;
    let alice = &mut owners[0];
    need(
        checked(
            alice
                .receiver
                .wallet
                .store
                .pndr_workflow_proof_dispatched(&command),
            "S28_CAPACITY_REENTRY_PROOF_DISPATCH",
        )? && checked(
            alice
                .receiver
                .wallet
                .store
                .pndr_workflow_initial_protection(&command),
            "S28_CAPACITY_REENTRY_PROTECTION",
        )? == (released || received),
        "S28_CAPACITY_REENTRY_EXACT_PROTECTION_STAGE",
    )?;
    let request = checked(
        alice.receiver.wallet.store.pndr_send_request(&command),
        "S28_CAPACITY_REENTRY_REQUEST",
    )?
    .ok_or("S28_CAPACITY_REENTRY_REQUEST")?;
    let outbox = checked(
        alice.receiver.wallet.store.pndr_outbox(&command),
        "S28_CAPACITY_REENTRY_OUTBOX",
    )?
    .ok_or("S28_CAPACITY_REENTRY_OUTBOX")?;
    let frames = checked(
        alice.receiver.wallet.store.pndr_frames(&command),
        "S28_CAPACITY_REENTRY_FRAMES",
    )?
    .ok_or("S28_CAPACITY_REENTRY_FRAMES")?;
    need(
        frames.len() == 2 && request.command == command && request.amount == 500,
        "S28_CAPACITY_REENTRY_EXACT_CAPTURE",
    )?;
    for delivery in &frames {
        for (purpose, bytes) in [
            (cec_crypto::pndr_nd1::Purpose::Note, &delivery.note),
            (
                cec_crypto::pndr_nd1::Purpose::LaterReference,
                &delivery.reference,
            ),
        ] {
            let parsed = checked(
                cec_crypto::pndr_nd1::parse_frame(bytes, purpose),
                "S28_CAPACITY_REENTRY_PADDED_FRAME_PARSE",
            )?;
            need(
                parsed.policy == cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2
                    && bytes.len() == cec_crypto::pndr_nd1::PADDED_FRAME_LEN,
                "S28_CAPACITY_REENTRY_FOUR_PADDED_FRAMES",
            )?;
        }
    }
    if released || received {
        need(
            read_private(
                &f.source.join("offline-hop-0-candidate.bin"),
                outbox.bytes.len(),
            )?
            .as_slice()
                == outbox.bytes.as_slice(),
            "S28_CAPACITY_REENTRY_RELEASED_EXACT_CANDIDATE",
        )?;
    }
    if released {
        checked(
            alice.receiver.wallet.store.audit_pndr_send(),
            "S28_CAPACITY_REENTRY_SEND_AUDIT",
        )?;
        need(
            matches!(checked(alice.receiver.wallet.store.intent_state(&command), "S28_CAPACITY_REENTRY_INTENT")?,
                Some(IntentState::Proved { tx }) if tx == outbox.tx)
                && checked(
                    alice.receiver.view.applied(&outbox.tx),
                    "S28_CAPACITY_REENTRY_NOT_APPLIED",
                )?
                .is_none(),
            "S28_CAPACITY_REENTRY_RELEASED_PENDING_HISTORY",
        )?;
        let intent = checked(
            alice.receiver.wallet.store.intent_data(&command),
            "S28_CAPACITY_REENTRY_INTENT",
        )?;
        need(
            intent.original.is_none(),
            "S28_CAPACITY_REENTRY_ORIGINAL_INTENT",
        )?;
        for nf in &intent.inputs {
            need(
                checked(alice.receiver.view.spend(nf), "S28_CAPACITY_REENTRY_INPUT")?.is_none()
                    && checked(
                        alice.receiver.view.sealed_by(nf),
                        "S28_CAPACITY_REENTRY_INPUT",
                    )?
                    .is_none()
                    && checked(
                        alice.receiver.wallet.store.lock_data(nf),
                        "S28_CAPACITY_REENTRY_INPUT_LOCK",
                    )?
                    .is_some_and(|lock| lock.original == outbox.tx && lock.current_child.is_none()),
                "S28_CAPACITY_REENTRY_RETAINED_INPUT_LOCK",
            )?;
        }
    }
    let contact = role("CEC_PNDR_S17_CONTACT_WORKER")?;
    // Re-authenticate current retained selections without publishing new floors.
    for (bytes, role_id) in [(&request.recipient_policy, 1), (&request.sender_policy, 2)] {
        let policy_root = checked(
            bytes
                .get(11..43)
                .ok_or("S28_CAPACITY_REENTRY_POLICY_ROOT")?
                .try_into(),
            "S28_CAPACITY_REENTRY_POLICY_ROOT",
        )?;
        let policy = checked(
            alice.receiver.wallet.pndr_current_contact(
                &checked(
                    PinnedContactWorker::pin(&contact.path, contact.sha256),
                    "S28_CAPACITY_CONTACT_WORKER",
                )?,
                policy_root,
                &crate::pndr_s18_capacity::context(
                    f,
                    cec_crypto::pndr_nd1::Purpose::Note,
                    role_id,
                )?,
                now()?,
            ),
            "S28_CAPACITY_REENTRY_SAVED_POLICY",
        )?;
        need(
            policy.signed_bundle() == bytes.as_slice(),
            "S28_CAPACITY_REENTRY_SAVED_POLICY",
        )?;
    }
    for (index, owner) in owners.iter_mut().enumerate().skip(1) {
        if (successor_signed || terminal) && index == 1 {
            continue; // Exact signed Bob operation is checked below, never adopted.
        }
        need(
            checked(
                owner
                    .receiver
                    .wallet
                    .store
                    .pndr_workflow_operations(None, 1),
                "S28_CAPACITY_REENTRY_UNSTARTED_SUCCESSOR",
            )?
            .is_empty(),
            "S28_CAPACITY_REENTRY_UNSTARTED_SUCCESSOR",
        )?;
        if received {
            need(
                checked(
                    owner.receiver.wallet.store.pndr_send_commands(1),
                    "S28_CAPACITY_RECEIVED_SUCCESSOR_SENDS",
                )?
                .is_empty(),
                "S28_CAPACITY_RECEIVED_UNSTARTED_SUCCESSOR",
            )?;
            let (status, _, _) = checked(
                owner.receiver.wallet.runtime_status(),
                "S28_CAPACITY_RECEIVED_SUCCESSOR_STATUS",
            )?;
            need(
                status.active_ordinary == 0 && status.active_recovery == 0,
                "S28_CAPACITY_RECEIVED_UNSTARTED_SUCCESSOR",
            )?;
        }
    }
    let bob_root = retained_policy_root(
        &owners[1]
            .receiver
            .root
            .join("policy-1/signed-original-bundle.bin"),
    )?;
    let change_root = retained_policy_root(
        &owners[1]
            .receiver
            .root
            .join("policy-2/signed-original-bundle.bin"),
    )?;
    let carol_root = retained_policy_root(
        &owners[2]
            .receiver
            .root
            .join("policy-1/signed-original-bundle.bin"),
    )?;
    let c = f.genesis.ledger().context();
    let bob = ContactRuntime {
        own_root: bob_root,
        change_root,
        context: RequestContext {
            network: c.network,
            config: c.config,
            profile: c.profile,
            genesis: f.genesis.ledger().genesis_hash(),
        },
        worker: checked(
            PinnedContactWorker::pin(&contact.path, contact.sha256),
            "S28_CAPACITY_CONTACT_WORKER",
        )?,
    };
    let mut policies: Vec<[Option<CheckedReceivingPolicy>; 2]> =
        (0..3).map(|_| [None, None]).collect();
    policies[1][0] = Some(checked(
        bob.selected(&mut owners[1].receiver.wallet, bob_root, 1, now()?),
        "S28_CAPACITY_REENTRY_BOB_POLICY",
    )?);
    policies[1][1] = Some(checked(
        bob.selected(&mut owners[1].receiver.wallet, change_root, 2, now()?),
        "S28_CAPACITY_REENTRY_CHANGE_POLICY",
    )?);
    policies[2][0] = Some(checked(
        bob.selected(&mut owners[1].receiver.wallet, carol_root, 1, now()?),
        "S28_CAPACITY_REENTRY_CAROL_POLICY",
    )?);
    if received {
        let (nf, successor_signed_command) = reconcile_received_handoff(
            f,
            &mut owners,
            command,
            outbox.tx,
            request.amount,
            &capture,
            successor_signed,
            terminal,
        )?;
        return Ok(Setup {
            owners,
            contacts: vec![None, Some(bob)],
            policies,
            signed_reentry: Some(command),
            received_reentry_note: Some(nf),
            successor_signed_command,
            retained_protection: None,
        });
    }
    let exported = capture.join(if released {
        "selected-before-history.archive"
    } else {
        "selected-before-bootstrap.archive"
    });
    let alice = &mut owners[0];
    checked(
        pndr_recovery::export_joint(&mut alice.receiver.wallet.store, &alice.original, &exported),
        "S28_CAPACITY_REENTRY_EXACT_ARCHIVE_EXPORT",
    )?;
    let selected = read_private(&exported, S28Local::RAW_ARCHIVE_BYTES as usize)?;
    let retained = if released {
        validate_released_publication(f, alice, command, &selected)?;
        selected.clone()
    } else {
        let retained = read_private(
            &root.join("p/send/native-1/archive"),
            S28Local::RAW_ARCHIVE_BYTES as usize,
        )?;
        need(
            selected == retained,
            "S28_CAPACITY_REENTRY_EXACT_RETAINED_ARCHIVE",
        )?;
        retained
    };
    let enrolled = checked(
        alice.receiver.wallet.store.joint_head(),
        "S28_CAPACITY_REENTRY_HEAD",
    )?
    .requires_publication_archive();
    let retained_protection = if enrolled && !released {
        let service = services_at(f, 0, 0, false)?;
        let (authority, job, initial) = checked(
            service.prepare_retained_protection(
                &mut alice.receiver.wallet,
                &mut alice.receiver.view,
                &operations[0],
            ),
            "S28_CAPACITY_REENTRY_EXACT_BOOTSTRAP_PROTECTION",
        )?;
        need(!initial, "S28_CAPACITY_REENTRY_PRE_INITIAL_PROTECTION_ONLY")?;
        // Bind the accepted bootstrap to the exact retained producer archive.
        let enrollment = read_private(&endpoint(0).join("enrollment"), 16384)?;
        let (pair, _, _) = checked(
            protection::enrollment_context(&enrollment),
            "S28_CAPACITY_REENTRY_BOOTSTRAP_ENROLLMENT",
        )?;
        let transport = checked(
            UnixTransport::new_for_capacity_with_archive_codec(
                &endpoint(0).join("c.sock"),
                pair.capacity,
                ArchiveCodec::S28LocalV1,
            ),
            "S28_CAPACITY_REENTRY_BOOTSTRAP_TRANSPORT",
        )?;
        let raw = checked(
            transport.current_publication(),
            "S28_CAPACITY_REENTRY_BOOTSTRAP_CURRENT",
        )?;
        let statement = checked(
            Statement::parse_for_capacity(&raw.statement, pair.capacity),
            "S28_CAPACITY_REENTRY_BOOTSTRAP_STATEMENT",
        )?;
        let committed = checked(
            Committed::verify(
                &pair,
                statement,
                raw.records.each_ref().map(|r| r.as_slice()),
            ),
            "S28_CAPACITY_REENTRY_BOOTSTRAP_COMMIT",
        )?;
        let statement = committed.statement();
        need(
            statement.kind == cec_core::pndr_publication::PUBLISH
                && statement.generation == 1
                && statement.native.command_kind == 3
                && statement.native.parent == [0; 32]
                && statement.native.head == alice.receiver.view.selection_hash()
                && statement.native.archive_digest
                    == <Id>::from(Sha256::digest(retained.as_slice()))
                && statement.native.archive_length == retained.len() as u64,
            "S28_CAPACITY_REENTRY_EXACT_COMMITTED_BOOTSTRAP_ARCHIVE",
        )?;
        Some((authority, job))
    } else {
        None
    };
    if released {
        need(enrolled, "S28_CAPACITY_REENTRY_RELEASED_ENROLLED")?;
        write_json(
            &capture.join("released-reentry-validated.json"),
            &json!({"stage":"RELEASED_AWAITING_SIGNED_HISTORY", "scope":"OFFLINE_COMPONENT_NOT_NATIVE_NETWORK", "current_protected_publication_exact":true, "retained_candidate_exact":true, "four_padded_frames":true, "initial_protection_recorded":true, "original_view_height":3, "alice_reproved":false, "alice_released_again":false, "keys_or_contacts_recreated":false, "financial_networks_started":0}),
        )?;
    } else {
        write_json(
            &capture.join("signed-reentry.json"),
            &json!({"stage":if enrolled {"SIGNED_SEALED_BOOTSTRAP_COMMITTED_PRE_INITIAL_PROTECTION"}else{"SIGNED_SEALED_BEFORE_FIRST_PUBLICATION"},"original_archive_exact":true,"retained_outbox_sha256":hex::encode(Sha256::digest(&outbox.bytes)),"financial_networks_started":0,"alice_reproved":false,"keys_or_contacts_recreated":false}),
        )?;
    }
    Ok(Setup {
        owners,
        contacts: vec![None, Some(bob)],
        policies,
        signed_reentry: Some(command),
        received_reentry_note: None,
        successor_signed_command: None,
        retained_protection,
    })
}
fn setup_fresh(f: &Fixture, worker: &PinnedArchiveWorker) -> Check<Setup> {
    let root = Path::new(ROOT);
    let mut owners = vec![
        Owner::new(&f, f.fresh_sender("owner-1")?, &[2], &worker)?,
        Owner::new(&f, f.fresh("owner-2", 2, 3)?, &[1, 2], &worker)?,
        Owner::new(&f, f.fresh("owner-3", 0, 3)?, &[1], &worker)?,
    ];
    for (index, owner) in owners.iter().enumerate() {
        for &role_id in [&[2][..], &[1, 2][..], &[1][..]][index] {
            let key = owner.key(role_id)?;
            for (name, bytes) in [
                ("key.cipher", key.ciphertext()),
                ("delivery.public", key.delivery_public()),
                ("recovery.public", key.recovery_public()),
            ] {
                write_private_new(
                    &owner.receiver.root.join(format!("role-{role_id}/{name}")),
                    bytes,
                )?;
            }
        }
    }
    // Keep the provider plan's complete key layout. Alice's inherited fixture
    // parent uses role1/gen1 already; this otherwise-unused key is protected
    // DATA only and is never substituted into that retained delivery ring.
    for (index, role_id) in [(0, 1), (2, 2)] {
        let owner = &owners[index];
        let keyroot = owner.receiver.root.join(format!("role-{role_id}"));
        new_dir(&keyroot)?;
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, seed.as_mut());
        let key = checked(
            worker.protect_delivery_key(
                &owner.original,
                &owner.backend,
                &crate::pndr_s18_capacity::context(
                    &f,
                    cec_crypto::pndr_nd1::Purpose::Note,
                    role_id,
                )?,
                &crate::pndr_s18_capacity::context(
                    &f,
                    cec_crypto::pndr_nd1::Purpose::LaterReference,
                    role_id,
                )?,
                &seed,
                &keyroot,
            ),
            "S28_CAPACITY_UNUSED_KEY_PROTECTION",
        )?;
        for (name, bytes) in [
            ("key.cipher", key.ciphertext()),
            ("delivery.public", key.delivery_public()),
            ("recovery.public", key.recovery_public()),
        ] {
            write_private_new(&keyroot.join(name), bytes)?;
        }
    }
    write_private_new(
        &root.join("originals-ready"),
        b"S28_OFFLINE_CURRENT_ORIGINALS_READY\n",
    )?;
    for i in 0..3 {
        wait(&endpoint(i).join("enrollment"))?;
        wait(&endpoint(i).join("c.sock"))?;
    }
    let mut policies = Vec::new();
    for i in 0..3 {
        let own = read_private(&endpoint(i).join("enrollment"), 16384)?;
        let (_, _, sender) = checked(
            protection::enrollment_context(&own),
            "S28_CAPACITY_ENROLLMENT",
        )?;
        let prior = read_private(&endpoint(i.saturating_sub(1)).join("enrollment"), 16384)?;
        let (_, recipient, _) = checked(
            protection::enrollment_context(&prior),
            "S28_CAPACITY_ENROLLMENT",
        )?;
        policies.push([
            if i > 0 {
                Some(make_policy(&f, &owners[i], i, 1, recipient)?)
            } else {
                None
            },
            if i < 2 {
                Some(make_policy(&f, &owners[i], i, 2, sender)?)
            } else {
                None
            },
        ]);
    }
    let contact = role("CEC_PNDR_S17_CONTACT_WORKER")?;
    let c = f.genesis.ledger().context();
    let mut contacts = Vec::new();
    for i in 0..2 {
        let unused_root = checked(
            cec_crypto::pndr_contacts::ContactIssuer::generate(),
            "S28_CAPACITY_UNUSED_CONTACT_ROOT",
        )?
        .public_key()
        .contact_exchange_bytes();
        let runtime = ContactRuntime {
            own_root: policies[i][0]
                .as_ref()
                .map(|p| p.root())
                .unwrap_or(unused_root),
            change_root: policies[i][1]
                .as_ref()
                .ok_or("S28_CAPACITY_SENDER_POLICY")?
                .root(),
            context: RequestContext {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: f.genesis.ledger().genesis_hash(),
            },
            worker: checked(
                PinnedContactWorker::pin(&contact.path, contact.sha256),
                "S28_CAPACITY_CONTACT_WORKER",
            )?,
        };
        for (j, r) in [(i, 0), (i, 1), (i + 1, 0)] {
            if let Some(policy) = &policies[j][r] {
                checked(
                    runtime.verify_contact(
                        &mut owners[i].receiver.wallet,
                        &hex::encode(policy.root()),
                        "offline enrolled contact",
                        &[cec_api::encode(policy.signed_bundle())],
                        now()?,
                    ),
                    "S28_CAPACITY_CONTACT_VERIFY",
                )?;
            }
        }
        let owner = &mut owners[i];
        checked(
            owner.receiver.wallet.refresh_view(&mut owner.receiver.view),
            "S28_CAPACITY_CONTACT_REFRESH",
        )?;
        contacts.push(Some(runtime));
    }
    for i in 1..3 {
        let service = services(&f, &owners, i, 0)?;
        let owner = &mut owners[i];
        checked(
            service.bootstrap(&mut owner.receiver.wallet, &mut owner.receiver.view),
            "S28_CAPACITY_RECIPIENT_BOOTSTRAP",
        )?;
        record(&f, owner, i, "bootstrap", None, None)?;
    }
    Ok(Setup {
        owners,
        contacts,
        policies,
        signed_reentry: None,
        received_reentry_note: None,
        successor_signed_command: None,
        retained_protection: None,
    })
}

fn retained_remaining_admission(
    service: &PndrOwnerServices,
    owner: &mut Owner,
    command: Id,
    stage: &str,
) -> Check<usize> {
    need(
        matches!(stage, "successor" | "terminal"),
        "S28_CAPACITY_RETAINED_ADMISSION_STAGE",
    )?;
    let selected = owner.receiver.view.selection_hash();
    checked(
        owner.receiver.wallet.store.check_joint_selection(selected),
        "S28_CAPACITY_SUCCESSOR_ADMISSION_SELECTION",
    )?;
    let admission = if stage == "terminal" {
        service.preflight_retained_completion(
            &mut owner.receiver.wallet,
            &mut owner.receiver.view,
            command,
            S28Local::MAX_SEND_PUBLICATIONS,
        )
    } else {
        service.preflight_full_workflow(
            &mut owner.receiver.wallet,
            command,
            S28Local::MAX_SEND_PUBLICATIONS,
        )
    }
    .map_err(|error| {
        // WalletError Display is a closed, payload-free public class;
        // stage is one of the two literals checked above.
        eprintln!("S28_RETAINED_ADMISSION stage={stage} class={error}");
        "S28_CAPACITY_SUCCESSOR_AUTHENTICATED_REMAINING_ADMISSION"
    })?;
    need(
        admission.service_credit_authorization_verified
            && admission.admitted_head == Some(selected)
            && admission.admission_commitment.is_some()
            && admission
                .native_publications_observed
                .checked_add(S28Local::MAX_SEND_PUBLICATIONS)
                == Some(admission.native_publications_planned)
            && admission.native_publications_planned <= S28Local::MAX_PUBLICATIONS
            && admission
                .service_prepaid
                .iter()
                .zip(admission.service_charge_upper)
                .all(|(prepaid, charge)| *prepaid > 0 && charge <= *prepaid),
        "S28_CAPACITY_SUCCESSOR_REMAINING_CAPACITY_AND_CREDIT",
    )?;
    checked(
        owner.receiver.wallet.store.check_joint_selection(selected),
        "S28_CAPACITY_SUCCESSOR_ADMISSION_SELECTION_UNCHANGED",
    )?;
    write_json(
        &reentry_capture_root()?.join(format!("{stage}-remaining-admission.json")),
        &json!({"scope":if stage == "terminal" {"AUTHENTICATED_RETAINED_COMPLETION_ADMISSION"} else {"AUTHENTICATED_RETAINED_WORKFLOW_ADMISSION"}, "admission_contract":if stage == "terminal" {"RETAINED_COMPLETION_CAP_V3_MODE_1"} else {"FRESH_WORKFLOW_CAP_V2"}, "derived_healthy_publications_upper":26, "observed_publications":admission.native_publications_observed, "remaining_publications_reserved":S28Local::MAX_SEND_PUBLICATIONS, "planned_publications":admission.native_publications_planned, "profile_max_publications":S28Local::MAX_PUBLICATIONS, "admission_commitment":admission.admission_commitment.map(hex::encode), "selected_head_verified":true, "service_credit_authorization_verified":true, "prepaid":admission.service_prepaid, "charge_upper":admission.service_charge_upper, "sender_members_upper":admission.sender_members_upper, "sender_sets_upper":admission.sender_sets_upper, "sender_bytes_upper":admission.sender_bytes_upper, "completion_reserve":admission.completion_reserve}),
    )?;
    Ok(admission.native_publications_planned)
}

fn run() -> Check {
    let reentry = match std::env::var("CEC_PNDR_S28_OFFLINE_SIGNED_REENTRY") {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "1" => true,
        _ => return Err("S28_CAPACITY_REENTRY_SELECTION"),
    };
    let released_reentry = match std::env::var("CEC_PNDR_S28_OFFLINE_RELEASED_REENTRY") {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "1" => true,
        _ => return Err("S28_CAPACITY_RELEASED_REENTRY_SELECTION"),
    };
    let received_reentry = match std::env::var("CEC_PNDR_S28_OFFLINE_RECEIVED_REENTRY") {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "1" => true,
        _ => return Err("S28_CAPACITY_RECEIVED_REENTRY_SELECTION"),
    };
    let successor_signed_reentry =
        match std::env::var("CEC_PNDR_S28_OFFLINE_SUCCESSOR_SIGNED_REENTRY") {
            Err(std::env::VarError::NotPresent) => false,
            Ok(value) if value == "1" => true,
            _ => return Err("S28_CAPACITY_SUCCESSOR_SIGNED_REENTRY_SELECTION"),
        };
    let terminal_reentry = match std::env::var("CEC_PNDR_S28_OFFLINE_TERMINAL_REENTRY") {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "1" => true,
        _ => return Err("S28_CAPACITY_TERMINAL_REENTRY_SELECTION"),
    };
    need(
        u8::from(reentry)
            + u8::from(released_reentry)
            + u8::from(received_reentry)
            + u8::from(successor_signed_reentry)
            + u8::from(terminal_reentry)
            <= 1,
        "S28_CAPACITY_REENTRY_EXCLUSIVE_STAGE",
    )?;
    let f = load(
        reentry
            || released_reentry
            || received_reentry
            || successor_signed_reentry
            || terminal_reentry,
    )?;
    let worker = role("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let worker = checked(
        PinnedArchiveWorker::pin(&worker.path, worker.sha256),
        "S28_CAPACITY_ARCHIVE_WORKER",
    )?;
    let Setup {
        mut owners,
        contacts,
        policies,
        signed_reentry,
        received_reentry_note,
        successor_signed_command,
        mut retained_protection,
    } = if reentry
        || released_reentry
        || received_reentry
        || successor_signed_reentry
        || terminal_reentry
    {
        setup_signed_reentry(
            &f,
            released_reentry,
            received_reentry || successor_signed_reentry || terminal_reentry,
            successor_signed_reentry,
            terminal_reentry,
        )?
    } else {
        setup_fresh(&f, &worker)?
    };
    let root = Path::new(ROOT);
    let sealer = role("CEC_PNDR_S17_SEAL_WORKER")?;
    let sealer = checked(
        PinnedSealWorker::pin(&sealer.path, sealer.sha256),
        "S28_CAPACITY_SEALER",
    )?;
    let mut received = received_reentry_note;
    let mut commands = if received_reentry || successor_signed_reentry || terminal_reentry {
        vec![signed_reentry.ok_or("S28_CAPACITY_RECEIVED_ALICE_COMMAND")?]
    } else {
        Vec::new()
    };
    let mut publication_bounds = [None; 3];
    for hop in usize::from(received_reentry || successor_signed_reentry || terminal_reentry)..2 {
        let service = services(&f, &owners, hop, hop)?;
        let owner = &mut owners[hop];
        let (command, tx) = if hop == 0 && signed_reentry.is_some() {
            let command = signed_reentry.ok_or("S28_CAPACITY_REENTRY_COMMAND")?;
            let outbox = checked(
                owner.receiver.wallet.store.pndr_outbox(&command),
                "S28_CAPACITY_REENTRY_OUTBOX",
            )?
            .ok_or("S28_CAPACITY_REENTRY_OUTBOX")?;
            (command, outbox.tx)
        } else if hop == 1 && terminal_reentry {
            let command = successor_signed_command.ok_or("S28_CAPACITY_TERMINAL_BOB_COMMAND")?;
            publication_bounds[hop] = Some(retained_remaining_admission(
                &service, owner, command, "terminal",
            )?);
            let outbox = checked(
                owner.receiver.wallet.store.pndr_outbox(&command),
                "S28_CAPACITY_TERMINAL_BOB_OUTBOX",
            )?
            .ok_or("S28_CAPACITY_TERMINAL_BOB_OUTBOX")?;
            (command, outbox.tx)
        } else if hop == 1 && successor_signed_reentry {
            let command =
                successor_signed_command.ok_or("S28_CAPACITY_SUCCESSOR_SIGNED_COMMAND")?;
            finish_successor_frames(owner, command, &sealer)?;
            // Recompute after all frame completion/contact-floor changes.
            publication_bounds[hop] = Some(retained_remaining_admission(
                &service,
                owner,
                command,
                "successor",
            )?);
            let outbox = checked(
                owner.receiver.wallet.store.pndr_outbox(&command),
                "S28_CAPACITY_SUCCESSOR_OUTBOX",
            )?
            .ok_or("S28_CAPACITY_SUCCESSOR_OUTBOX")?;
            (command, outbox.tx)
        } else {
            let contact = contacts[hop]
                .as_ref()
                .ok_or("S28_CAPACITY_CONTACT_RUNTIME")?;
            let quote = checked(
                contact.quote(
                    &mut owner.receiver.wallet,
                    &owner.receiver.view,
                    &hex::encode(
                        policies[hop + 1][0]
                            .as_ref()
                            .ok_or("S28_CAPACITY_RECIPIENT_POLICY")?
                            .root(),
                    ),
                    [500, 300][hop],
                    "offline current capacity",
                    None,
                    now()?,
                ),
                "S28_CAPACITY_QUOTE",
            )?;
            let local = [0x81 + hop as u8; 16];
            let (operation, fresh) = checked(
                contact.confirm(
                    &mut owner.receiver.wallet,
                    &owner.receiver.view,
                    &hex::encode(local),
                    &quote,
                    now()?,
                ),
                "S28_CAPACITY_CONFIRM",
            )?;
            need(fresh, "S28_CAPACITY_FRESH_CONFIRM")?;
            checked(
                owner.receiver.wallet.refresh_view(&mut owner.receiver.view),
                "S28_CAPACITY_CONFIRM_REFRESH",
            )?;
            let mut proof = match checked(
                contact.begin_confirmed(
                    &mut owner.receiver.wallet,
                    &mut owner.receiver.view,
                    &operation,
                    now()?,
                ),
                "S28_CAPACITY_BEGIN",
            )? {
                PndrBegin::Proof(proof) => proof,
                _ => return Err("S28_CAPACITY_FRESH_PROOF"),
            };
            let command = operation.native_command;
            if let Some(nf) = received {
                need(
                    checked(
                        owner.receiver.wallet.store.intent_data(&command),
                        "S28_CAPACITY_INTENT",
                    )?
                    .inputs
                        == vec![nf],
                    "S28_CAPACITY_ACTUAL_RECEIVED_NOTE_INPUT",
                )?;
            }
            checked(
                owner.receiver.wallet.refresh_view(&mut owner.receiver.view),
                "S28_CAPACITY_BEGIN_REFRESH",
            )?;
            let observed = if hop == 0 {
                0
            } else {
                record(&f, owner, hop, "before-proof", None, None)?
            };
            let remaining = [7usize, 26][hop]
                .checked_sub(observed)
                .filter(|n| *n > 0)
                .ok_or("S28_CAPACITY_REMAINING_STAGES")?;
            let admission = checked(
                service.preflight_full_workflow(&mut owner.receiver.wallet, command, remaining),
                "S28_CAPACITY_AUTHENTICATED_WORKFLOW_ADMISSION",
            )?;
            need(
                admission.service_credit_authorization_verified,
                "S28_CAPACITY_SERVICE_CREDIT",
            )?;
            write_json(
                &f.cases.join(format!("owner-{}-admission.json", hop + 1)),
                &json!({
                    "observed_publications":admission.native_publications_observed,"planned_publications":admission.native_publications_planned,
                    "remaining_stage_publications_upper":remaining,"sender_members_upper":admission.sender_members_upper,
                    "sender_sets_upper":admission.sender_sets_upper,"sender_bytes_upper":admission.sender_bytes_upper,
                    "completion_reserve":admission.completion_reserve,"prepaid":admission.service_prepaid,"charge_upper":admission.service_charge_upper,
                }),
            )?;
            checked(
                owner.receiver.wallet.pndr_prepare_current_proof(
                    &mut owner.receiver.view,
                    &mut proof,
                    now()?,
                    Instant::now() + Duration::from_secs(180),
                ),
                "S28_CAPACITY_PROOF_PREFLIGHT",
            )?;
            checked(
                owner
                    .receiver
                    .wallet
                    .pndr_mark_owner_proof_dispatch(local, command),
                "S28_CAPACITY_PROOF_DISPATCH",
            )?;
            checked(
                owner.receiver.wallet.refresh_view(&mut owner.receiver.view),
                "S28_CAPACITY_DISPATCH_REFRESH",
            )?;
            let proof = checked(
                proof.prove_current(&f.genesis.crypto()),
                "S28_CAPACITY_GENUINE_PROOF",
            )?;
            let tx = checked(
                owner.receiver.wallet.pndr_commit_signed(
                    &mut owner.receiver.view,
                    &f.genesis.crypto(),
                    proof,
                ),
                "S28_CAPACITY_SIGNED_OUTBOX",
            )?;
            checked(
                owner.receiver.wallet.refresh_view(&mut owner.receiver.view),
                "S28_CAPACITY_SIGNED_REFRESH",
            )?;
            checked(
                owner.receiver.wallet.pndr_seal_outbox_with_policy(
                    &mut owner.receiver.view,
                    command,
                    &sealer,
                    Duration::from_secs(30),
                    now()?,
                    cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2,
                ),
                "S28_CAPACITY_FULL_FRAME_SEAL",
            )?;
            let frames = checked(
                owner.receiver.wallet.store.pndr_frames(&command),
                "S28_CAPACITY_PADDED_FRAME_READBACK",
            )?
            .ok_or("S28_CAPACITY_PADDED_FRAME_READBACK")?;
            need(frames.len() == 2, "S28_CAPACITY_FOUR_PADDED_FRAMES")?;
            for delivery in &frames {
                for (purpose, bytes) in [
                    (cec_crypto::pndr_nd1::Purpose::Note, &delivery.note),
                    (
                        cec_crypto::pndr_nd1::Purpose::LaterReference,
                        &delivery.reference,
                    ),
                ] {
                    let parsed = checked(
                        cec_crypto::pndr_nd1::parse_frame(bytes, purpose),
                        "S28_CAPACITY_PADDED_FRAME_PARSE",
                    )?;
                    need(
                        parsed.policy == cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2
                            && bytes.len() == cec_crypto::pndr_nd1::PADDED_FRAME_LEN,
                        "S28_CAPACITY_FOUR_PADDED_FRAMES",
                    )?;
                }
            }
            // Exercise the owner actor's post-seal policy gate as well.
            let request = checked(
                owner.receiver.wallet.store.pndr_send_request(&command),
                "S28_CAPACITY_SEND_REQUEST",
            )?
            .ok_or("S28_CAPACITY_SEND_REQUEST")?;
            checked(
                owner
                    .receiver
                    .wallet
                    .pndr_validate_saved_creation(&request, now()?),
                "S28_CAPACITY_POST_SEAL_CONTACT_FLOOR",
            )?;
            checked(
                owner.receiver.wallet.refresh_view(&mut owner.receiver.view),
                "S28_CAPACITY_FRAME_REFRESH",
            )?;
            (command, tx)
        };
        commands.push(command);
        let native = if (hop == 0 && released_reentry) || (hop == 1 && terminal_reentry) {
            // Retained candidate was already released. Do not create a new
            // protection job, escape decision, delivery or candidate file.
            offline_operation_authority(&service, owner)?
        } else {
            let (native, protection) = if hop == 0 && retained_protection.is_some() {
                retained_protection
                    .take()
                    .ok_or("S28_CAPACITY_REENTRY_PROTECTION_JOB")?
            } else {
                let native = offline_operation_authority(&service, owner)?;
                let job = checked(
                    service.prepare_protection(&mut owner.receiver.wallet, command),
                    "S28_CAPACITY_PREPARE_PROTECTION",
                )?;
                (native, job)
            };
            let result = checked(protection.run(), "S28_CAPACITY_REAL_TWO_COPY_PROTECTION")?;
            let next = checked(
                service.observe_protection(
                    &mut owner.receiver.wallet,
                    &mut owner.receiver.view,
                    result,
                    true,
                ),
                "S28_CAPACITY_PROVENANCE",
            )?;
            let refresh = match next {
                ProtectionNext::Reprotect(job) => {
                    let result = checked(job.run(), "S28_CAPACITY_REPROTECT")?;
                    match checked(
                        service.observe_protection(
                            &mut owner.receiver.wallet,
                            &mut owner.receiver.view,
                            result,
                            false,
                        ),
                        "S28_CAPACITY_PROVENANCE_READBACK",
                    )? {
                        ProtectionNext::ReleaseRefresh(job) => job,
                        _ => return Err("S28_CAPACITY_UNEXPECTED_SECOND_PROVENANCE"),
                    }
                }
                ProtectionNext::ReleaseRefresh(job) => job,
            };
            let refresh = checked(refresh.run(), "S28_CAPACITY_RELEASE_REFRESH")?;
            let mut exact = Vec::new();
            checked(
                service.release_to(
                    &mut owner.receiver.wallet,
                    &mut owner.receiver.view,
                    &native,
                    refresh,
                    &mut exact,
                ),
                "S28_CAPACITY_EXACT_OFFLINE_RELEASE",
            )?;
            let outbox = checked(
                owner.receiver.wallet.store.pndr_outbox(&command),
                "S28_CAPACITY_OUTBOX",
            )?
            .ok_or("S28_CAPACITY_OUTBOX")?;
            need(exact == outbox.bytes, "S28_CAPACITY_RELEASED_EXACT_OUTBOX")?;
            record(
                &f,
                owner,
                hop,
                "protected",
                Some(command),
                publication_bounds[hop],
            )?;
            write_private_new(
                &f.source.join(format!("offline-hop-{hop}-candidate.bin")),
                &exact,
            )?;
            native
        };
        let target = 6 + hop as u64 * 3;
        if !terminal_reentry {
            wait(&f.source.join(format!("offline-hop-{hop}-manifest.json")))?;
            checked(
                service.advance_history(
                    &mut owner.receiver.wallet,
                    &mut owner.receiver.view,
                    target,
                    Instant::now() + Duration::from_secs(180),
                ),
                "S28_CAPACITY_REAL_SIGNED_TERMINAL_HISTORY",
            )?;
        }
        need(
            checked(
                owner.receiver.wallet.store.state_data(&tx),
                "S28_CAPACITY_STATE",
            )?
            .is_some_and(|s| s.state == CurrentState::Checkpointed),
            "S28_CAPACITY_TERMINAL_RETIRED",
        )?;
        let deliveries = checked(
            service.discover(None),
            "S28_CAPACITY_CHANGE_PROVIDER_READBACK",
        )?;
        let imported = checked(
            service.import_discovered(
                &mut owner.receiver.wallet,
                &mut owner.receiver.view,
                deliveries,
            ),
            "S28_CAPACITY_CHANGE_PROVIDER_IMPORT",
        )?;
        let nf = if terminal_reentry {
            let expected: Vec<_> = imported
                .iter()
                .filter(|delivery| delivery.transaction == tx)
                .collect();
            need(
                expected.len() == 1
                    && expected[0].spendable
                    && imported
                        .iter()
                        .filter(|delivery| delivery.transaction != tx)
                        .all(|delivery| !delivery.spendable),
                "S28_CAPACITY_TERMINAL_EXACT_CHANGE_AND_HISTORICAL_DELIVERIES",
            )?;
            expected[0].nullifier.ok_or("S28_CAPACITY_CHANGE_NF")?
        } else {
            need(
                imported.len() == 1 && imported[0].transaction == tx && imported[0].spendable,
                "S28_CAPACITY_CHANGE_IMPORT_ASSOCIATION",
            )?;
            imported[0].nullifier.ok_or("S28_CAPACITY_CHANGE_NF")?
        };
        checked(
            owner
                .receiver
                .wallet
                .pndr_eligible(&mut owner.receiver.view, nf),
            "S28_CAPACITY_CHANGE_ELIGIBLE",
        )?;
        let change_note = checked(
            owner.receiver.wallet.store.note_data(&nf),
            "S28_CAPACITY_CHANGE_NOTE",
        )?
        .ok_or("S28_CAPACITY_CHANGE_NOTE")?;
        let intent = checked(
            owner.receiver.wallet.store.intent_data(&command),
            "S28_CAPACITY_TERMINAL_INTENT",
        )?;
        need(
            change_note.internal && change_note.origin == tx && change_note.value == intent.change,
            "S28_CAPACITY_EXACT_CHANGE",
        )?;
        let (_, locks) = checked(
            owner.receiver.wallet.store.inspection_notes_and_locks(),
            "S28_CAPACITY_TERMINAL_LOCKS",
        )?;
        need(locks.is_empty(), "S28_CAPACITY_TERMINAL_NO_LOCKS")?;
        let publications = record(
            &f,
            owner,
            hop,
            "terminal-change",
            Some(command),
            publication_bounds[hop],
        )?;
        let mut owner = owners.remove(hop);
        let Receiver {
            wallet,
            view,
            root: receiver_root,
        } = owner.receiver;
        drop((view, wallet));
        owner.receiver = open_published_retained(&f, receiver_root, native)?;
        checked(
            owner
                .receiver
                .wallet
                .pndr_eligible(&mut owner.receiver.view, nf),
            "S28_CAPACITY_REOPEN_CHANGE_ELIGIBLE",
        )?;
        need(
            record(
                &f,
                &mut owner,
                hop,
                "reopened",
                Some(command),
                publication_bounds[hop],
            )? == publications,
            "S28_CAPACITY_REOPEN_NO_EXTRA_PUBLICATION",
        )?;
        owners.insert(hop, owner);
        // Bob/Carol were already published: incoming history and private import
        // now exercise the same retained authority used by Bob's later send.
        let recipient_service = services_selected(&f, &owners, hop + 1, hop, true)?;
        let recipient = &mut owners[hop + 1];
        checked(
            recipient_service.advance_history(
                &mut recipient.receiver.wallet,
                &mut recipient.receiver.view,
                target,
                Instant::now() + Duration::from_secs(180),
            ),
            "S28_CAPACITY_RECIPIENT_HISTORY",
        )?;
        let deliveries = checked(
            recipient_service.discover(None),
            "S28_CAPACITY_RECIPIENT_PROVIDER_READBACK",
        )?;
        let imported = checked(
            recipient_service.import_discovered(
                &mut recipient.receiver.wallet,
                &mut recipient.receiver.view,
                deliveries,
            ),
            "S28_CAPACITY_RECIPIENT_PROVIDER_IMPORT",
        )?;
        need(
            imported.len() == 1 && imported[0].transaction == tx && imported[0].spendable,
            "S28_CAPACITY_RECEIVED_IMPORT_ASSOCIATION",
        )?;
        let nf = imported[0].nullifier.ok_or("S28_CAPACITY_RECIPIENT_NF")?;
        checked(
            recipient
                .receiver
                .wallet
                .pndr_eligible(&mut recipient.receiver.view, nf),
            "S28_CAPACITY_RECEIVED_ELIGIBLE",
        )?;
        let note = checked(
            recipient.receiver.wallet.store.note_data(&nf),
            "S28_CAPACITY_RECIPIENT_NOTE",
        )?
        .ok_or("S28_CAPACITY_RECIPIENT_NOTE")?;
        need(
            !note.internal && note.origin == tx && note.value == [500, 300][hop],
            "S28_CAPACITY_EXACT_RECIPIENT_NOTE",
        )?;
        received = Some(nf);
        record(
            &f,
            recipient,
            hop + 1,
            &format!("received-hop-{hop}"),
            None,
            publication_bounds[hop + 1],
        )?;
        write_private_new(
            &root.join(format!("hop-{hop}-complete")),
            b"S28_OFFLINE_TWO_HOP_STAGE_COMPLETE\n",
        )?;
    }
    for i in 0..3 {
        let service = services(&f, &owners, i, 1)?;
        let owner = &mut owners[i];
        if terminal_reentry && i == 1 {
            need(
                owner.receiver.view.height() == 9,
                "S28_CAPACITY_TERMINAL_RETAINED_BOB_HEIGHT",
            )?;
        } else {
            checked(
                service.advance_history(
                    &mut owner.receiver.wallet,
                    &mut owner.receiver.view,
                    9,
                    Instant::now() + Duration::from_secs(180),
                ),
                "S28_CAPACITY_FINAL_COMMON_HISTORY",
            )?;
        }
        let (status, _, _) = checked(
            owner.receiver.wallet.runtime_status(),
            "S28_CAPACITY_FINAL_RUNTIME",
        )?;
        need(
            status.active_ordinary == 0 && status.active_recovery == 0,
            "S28_CAPACITY_FINAL_NO_ACTIVE_OPERATION",
        )?;
        record(
            &f,
            owner,
            i,
            "final-common-history",
            commands.get(i).copied(),
            publication_bounds[i],
        )?;
    }
    write_json(
        &root.join("result.json"),
        &json!({"scope":"OFFLINE_COMPONENT_NOT_NATIVE_NETWORK","two_actual_offline_payment_candidates":true,"both_senders_terminal_change":true,"bob_spent_actual_received_note":true,"derived_publications_upper":[7,26,5],"retained_workflow_authenticated_publication_bounds":publication_bounds,"reserved_publications":S28Local::MAX_PUBLICATIONS,"native_height_window":S28Local::MAX_NATIVE_HEIGHT,"private_generation_window":S28Local::MAX_PRIVATE_GENERATIONS,"running_financial_networks":0,"unused_receiving_roles":"protected provider key DATA; not substituted into fixture parent delivery ring"}),
    )
}
#[test]
fn profile_constants_declaration() {
    // Executable role-binding DATA only. No environment, filesystem, wallet or
    // provider is consulted, and these values grant no admission or credit.
    let declaration = json!({
        "scope":"COMPILED_PROFILE_DATA_NOT_READINESS_OR_AUTHORITY",
        "identity_hex":hex::encode(S28Local::identity()),
        "raw_archive_bytes":S28Local::RAW_ARCHIVE_BYTES,
        "sealed_archive_bytes":S28Local::SEALED_ARCHIVE_BYTES,
        "archive_chunk_bytes":S28Local::ARCHIVE_CHUNK_BYTES,
        "ciphertext_ancestry_bytes":S28Local::CIPHERTEXT_ANCESTRY_BYTES,
        "initial_ciphertext_bytes":S28Local::INITIAL_CIPHERTEXT_BYTES,
        "generation_growth_bytes":S28Local::GENERATION_GROWTH_BYTES,
        "initial_ciphertext_objects":S28Local::INITIAL_CIPHERTEXT_OBJECTS,
        "generation_growth_objects":S28Local::GENERATION_GROWTH_OBJECTS,
        "max_send_generations":S28Local::MAX_SEND_GENERATIONS,
        "max_send_publications":S28Local::MAX_SEND_PUBLICATIONS,
        "max_publications":S28Local::MAX_PUBLICATIONS,
        "max_private_generations":S28Local::MAX_PRIVATE_GENERATIONS,
        "max_native_height":S28Local::MAX_NATIVE_HEIGHT,
        "max_members":S28Local::MAX_MEMBERS,
        "max_sets":S28Local::MAX_SETS,
        "max_statement_bytes":S28Local::MAX_STATEMENT_BYTES,
        "max_body_bytes":S28Local::MAX_BODY_BYTES,
        "max_object_bytes":S28Local::MAX_OBJECT_BYTES,
        "control_plaintext_bytes":S28Local::CONTROL_PLAINTEXT_BYTES,
        "control_sealed_bytes":S28Local::CONTROL_SEALED_BYTES,
        "metadata_bytes":S28Local::METADATA_BYTES,
        "protected_bytes":S28Local::PROTECTED_BYTES,
        "max_inventory_bytes":S28Local::MAX_INVENTORY_BYTES,
        "max_catalog_events":S28Local::MAX_CATALOG_EVENTS,
        "completion_records":S28Local::COMPLETION_RECORDS,
        "completion_bytes":S28Local::COMPLETION_BYTES,
        "completion_objects":S28Local::COMPLETION_OBJECTS,
        "max_export_marks":S28Local::MAX_EXPORT_MARKS,
        "funded_seconds":S28Local::FUNDED_SECONDS,
        "completion_seconds":S28Local::COMPLETION_SECONDS,
        "monetary_admission_margin":S28Local::MONETARY_ADMISSION_MARGIN,
        "derived_stage_publications_upper":[7,26,5],
    });
    println!("S28_PROFILE_JSON={declaration}");
}
#[test]
#[ignore = "disposable S28 exact-root current owners, authenticated providers and genuine offline signed suffix supervisor required"]
fn complete_current_two_hop_capacity_readiness() {
    let result = run();
    if let Err(class) = result {
        eprintln!("S28_OFFLINE_CAPACITY FAIL {class}");
    }
    assert!(result.is_ok(), "S28_OFFLINE_CAPACITY_FAILED");
}
