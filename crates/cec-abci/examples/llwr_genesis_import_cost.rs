//! Bounded offline public component experiment. Never opens a wallet or starts a validator.
use cec_abci::genesis::ApplicationGenesis;
use cec_crypto::{NativeCrypto, ProfileArtifacts, tree_pages::TreePageSpan};
use cec_ledger::{
    Ledger, LedgerError,
    genesis_import_observation::GenesisImportObservation,
    page_store::{Context as PageContext, Coverage, PageStore, PageStoreSpan, Work},
    paged_state::{PagedLedger, PagedStateDescriptor},
    state_view::StateView,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Barrier, atomic::AtomicBool},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, &'static str>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    genesis: Pin,
    helper: Pin,
    profile: Pin,
    crypto_lock: Pin,
    verification_key: Pin,
    cargo_lock: Pin,
    expected_config_hash: String,
    output: PathBuf,
    setup_seconds: u64,
    planned_imports: [usize; 4],
    /// Bounded single-import jobs permit alternating frozen versions. Only a
    /// fresh/reimport pair may name a destination; the original matrix and
    /// four-worker jobs retain their independent output-local stores.
    #[serde(default)]
    destination: Option<PathBuf>,
}
fn plan_scope(plan: &Plan) -> Result<()> {
    need(
        plan.schema == "cec-genesis-import-cost-plan-v1"
            && matches!(
                (plan.planned_imports, plan.destination.is_some()),
                ([3, 3, 4, 2], false)
                    | ([1, 0, 0, 0], true)
                    | ([0, 1, 0, 0], true)
                    | ([0, 0, 4, 0], false)
            )
            && plan.setup_seconds > 0
            && plan.setup_seconds <= 300,
        "PLAN_SCOPE",
    )
}
fn need(ok: bool, error: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn id(text: &str) -> Result<[u8; 32]> {
    hex::decode(text)
        .map_err(|_| "PIN_CODEC")?
        .try_into()
        .map_err(|_| "PIN_CODEC")
}
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000)
        .open(path)
        .map_err(|_| "INPUT_OPEN")?;
    let before = file.metadata().map_err(|_| "INPUT_METADATA")?;
    need(
        before.is_file() && before.len() <= limit as u64,
        "INPUT_BOUND",
    )?;
    let mut bytes = Vec::with_capacity(before.len() as usize);
    Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "INPUT_READ")?;
    let after = file.metadata().map_err(|_| "INPUT_METADATA")?;
    need(
        bytes.len() == before.len() as usize
            && before.ino() == after.ino()
            && before.dev() == after.dev()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime_nsec() == after.ctime_nsec(),
        "INPUT_CHANGED",
    )?;
    Ok(bytes)
}
fn pinned(pin: &Pin, limit: usize) -> Result<Vec<u8>> {
    let bytes = read(&pin.path, limit)?;
    need(digest(&bytes) == pin.sha256, "INPUT_PIN")?;
    Ok(bytes)
}
fn write_new(path: &Path, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| "OUTPUT_CODEC")?;
    need(bytes.len() < 128 * 1024, "OUTPUT_BOUND")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(0x20000)
        .open(path)
        .map_err(|_| "OUTPUT_CREATE")?;
    file.write_all(&bytes).map_err(|_| "OUTPUT_WRITE")?;
    file.sync_all().map_err(|_| "OUTPUT_SYNC")?;
    std::fs::File::open(path.parent().ok_or("OUTPUT_PARENT")?)
        .map_err(|_| "OUTPUT_OPEN")?
        .sync_all()
        .map_err(|_| "OUTPUT_SYNC")
}
fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos().min(u64::MAX as u128) as u64
}
// Linux CLOCK_THREAD_CPUTIME_ID. Concurrent imports never receive process CPU deltas.
fn thread_cpu_ns() -> Option<u64> {
    #[repr(C)]
    struct Timespec {
        seconds: i64,
        nanos: i64,
    }
    unsafe extern "C" {
        fn clock_gettime(clock: i32, time: *mut Timespec) -> i32;
    }
    let mut time = Timespec {
        seconds: 0,
        nanos: 0,
    };
    if unsafe { clock_gettime(3, &mut time) } != 0
        || time.seconds < 0
        || !(0..1_000_000_000).contains(&time.nanos)
    {
        return None;
    }
    (time.seconds as u64)
        .checked_mul(1_000_000_000)?
        .checked_add(time.nanos as u64)
}
fn tree_span(s: TreePageSpan) -> Value {
    json!({"calls":s.calls,"successes":s.successes,"failures":s.failures,"incomplete":s.incomplete,"wall_ns":s.wall_ns,"exclusive_ns":s.exclusive_ns})
}
fn index_span(s: PageStoreSpan) -> Value {
    json!({"calls":s.calls,"successes":s.successes,"failures":s.failures,"incomplete":s.incomplete,"wall_ns":s.wall_ns,"exclusive_ns":s.exclusive_ns})
}
fn index_work(w: Work) -> Value {
    json!({"object_reads":w.object_reads,"object_writes":w.object_writes,"temporary_files_created":w.temporary_files_created,
        "objects_published":w.objects_published,"publication_reuses":w.publication_reuses,"bytes_read":w.bytes_read,"bytes_written":w.bytes_written,
        "serialized_bytes":w.serialized_bytes,"pages_decoded":w.pages_decoded,"cache_hits":w.cache_hits,"cache_evictions":w.cache_evictions,
        "cache_encoded_bytes":w.cache_encoded_bytes,"maximum_cache_encoded_bytes":w.maximum_cache_encoded_bytes,"syncs":w.syncs,
        "file_sync_attempts":w.file_sync_attempts,"file_syncs":w.file_syncs,"directory_sync_attempts":w.directory_sync_attempts,"directory_syncs":w.directory_syncs})
}
fn work_snapshot(ledger: &PagedLedger) -> Result<Value> {
    let w = ledger.tree_work().map_err(|_| "TREE_WORK")?;
    let tree = ledger.tree_observation().map(|s| json!({"orchard_compute":tree_span(s.orchard_compute),"encode_validate":tree_span(s.encode_validate),
        "lookup_read":tree_span(s.lookup_read),"publication_write":tree_span(s.publication_write),"file_sync":tree_span(s.file_sync),"directory_sync":tree_span(s.directory_sync)}));
    let observations = ledger.index_observations();
    let indexes: Vec<_> = ledger.index_work().into_iter().enumerate().map(|(i,w)| {
        let timing = observations[i].map(|s| json!({"encode_validate":index_span(s.encode_validate),"lookup_read":index_span(s.lookup_read),
            "publication_write":index_span(s.publication_write),"file_sync":index_span(s.file_sync),"directory_sync":index_span(s.directory_sync)}));
        json!({"index":PagedStateDescriptor::index_names()[i],"work":index_work(w),"timing":timing})
    }).collect();
    Ok(
        json!({"tree":{"timing":tree,"work":{"pages_read":w.pages_read,"bytes_read":w.bytes_read,"pages_written":w.pages_written,
        "publication_reuses":w.publication_reuses,"bytes_written":w.bytes_written,"object_hash_calls":w.object_hash_calls,"orchard_hash_calls":w.orchard_hash_calls,
        "cache_hits":w.cache_hits,"cache_misses":w.cache_misses,"cache_evictions":w.cache_evictions,"synchronous_flushes":w.synchronous_flushes,
        "file_flush_attempts":w.file_flush_attempts,"file_flushes":w.file_flushes,"directory_flush_attempts":w.directory_flush_attempts,
        "directory_flushes":w.directory_flushes,"witnesses":w.witnesses}},"indexes":indexes}),
    )
}
fn error_class(error: &LedgerError) -> &'static str {
    match error {
        LedgerError::PublicStateIo => "public_state_io",
        LedgerError::PublicStateCorrupt => "public_state_corrupt",
        LedgerError::Height => "height",
        LedgerError::ResourceLimit => "resource",
        LedgerError::Capacity => "capacity",
        LedgerError::Arithmetic => "arithmetic",
        _ => "other",
    }
}
struct Imported {
    ledger: PagedLedger,
    row: Value,
}
fn import(directory: &Path, memory: &Ledger, observed: bool, origin: Instant) -> Result<Imported> {
    let mut observation = GenesisImportObservation::new();
    let cpu_before = thread_cpu_ns();
    let started_ns = ns(origin);
    let started = Instant::now();
    let imported = PagedLedger::import_genesis_reusing_objects_observed(
        directory,
        memory,
        if observed {
            Some(&mut observation)
        } else {
            None
        },
    );
    let wall_ns = ns(started);
    let finished_ns = ns(origin);
    let cpu_ns =
        thread_cpu_ns().and_then(|after| cpu_before.and_then(|before| after.checked_sub(before)));
    let mut row = json!({"schema":"cec-genesis-import-component-v1","observed":observed,"started_ns":started_ns,"finished_ns":finished_ns,
        "wall_ns":wall_ns,"thread_cpu_ns":cpu_ns,"cpu_scope":"calling_thread_import_only",
        "cost":if observed {Some(observation.snapshot())} else {None},"status":"failed","error":null,"work":null});
    match imported {
        Ok(ledger) => {
            row["status"] = json!("completed");
            // Snapshot immediately, outside timing and before validation can change counters.
            row["work"] = work_snapshot(&ledger)?;
            Ok(Imported { ledger, row })
        }
        Err(error) => {
            row["error"] = json!(error_class(&error));
            write_new(
                &directory.parent().ok_or("OUTPUT_PARENT")?.join(format!(
                    "{}-failed.json",
                    directory
                        .file_name()
                        .and_then(|s| s.to_str())
                        .ok_or("OUTPUT_NAME")?
                )),
                &row,
            )?;
            Err("IMPORT_FAILED")
        }
    }
}

/// Complete selected indexes are enumerated independently through PageStore;
/// reference maps come from the genuinely verified in-memory genesis.
fn verify(
    directory: &Path,
    paged: &mut PagedLedger,
    memory: &Ledger,
    expected_descriptor: Option<&[u8]>,
) -> Result<(Vec<u8>, Value)> {
    let started = Instant::now();
    let descriptor = paged.descriptor();
    let encoded = descriptor.encode().map_err(|_| "DESCRIPTOR_ENCODE")?;
    need(
        PagedStateDescriptor::decode(&encoded)
            .map_err(|_| "DESCRIPTOR_DECODE")?
            .encode()
            .map_err(|_| "DESCRIPTOR_ENCODE")?
            == encoded,
        "DESCRIPTOR_CANONICAL",
    )?;
    if let Some(expected) = expected_descriptor {
        need(encoded == expected, "DESCRIPTOR_EQUALITY")?;
    }
    need(
        paged.context() == memory.context()
            && descriptor.genesis() == memory.genesis_hash()
            && descriptor.recovery_digest() == memory.recovery_state_digest(),
        "CONTEXT_EQUALITY",
    )?;
    let s = paged.summary();
    need(
        s.height == 0
            && s.root == memory.root()
            && s.tree_size == memory.tree_size()
            && s.history == memory.history()
            && s.state_hash == memory.state_hash()
            && s.issued == memory.issued()
            && s.fees == memory.collected_fees()
            && s.spent_count == memory.spends().len() as u64
            && s.applied_count == 0
            && s.root_count == 1
            && s.ordinary_outcomes == 0
            && s.sealed_count == 0
            && s.seal_count == 0
            && s.control_count == 0
            && s.genesis_leaves == memory.tree_size(),
        "SUMMARY_EQUALITY",
    )?;
    let c = memory.context();
    let context = PageContext {
        network: c.network,
        config: c.config,
        profile: c.profile,
        genesis: memory.genesis_hash(),
    };
    let mut counts = Vec::new();
    for (i, name) in PagedStateDescriptor::index_names().iter().enumerate() {
        let mut seed = Vec::from(b"CEC-PUBLIC-INDEX-v1\0".as_slice());
        seed.extend(c.config);
        seed.extend(name.as_bytes());
        let mut store = PageStore::open(
            &directory.join(name),
            Sha256::digest(seed).into(),
            context,
            name,
            if (6..=8).contains(&i) {
                Coverage::DenseU64 { first: 0 }
            } else {
                Coverage::Sparse
            },
        )
        .map_err(|_| "INDEX_OPEN")?;
        let mut actual = BTreeMap::new();
        let mut cursor = None;
        loop {
            let page = store
                .page(&descriptor.index_roots()[i], &[], cursor.as_ref(), 128)
                .map_err(|_| "INDEX_ENUMERATION")?;
            for (key, value) in page.rows {
                need(actual.insert(key, value).is_none(), "INDEX_DUPLICATE")?;
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let expected: BTreeMap<Vec<u8>, Vec<u8>> = match *name {
            "spends" => memory
                .spends()
                .iter()
                .map(|(k, v)| (k.to_vec(), v.to_vec()))
                .collect(),
            "commitments" => memory
                .commitments()
                .iter()
                .enumerate()
                .map(|(i, v)| ((i as u64).to_be_bytes().to_vec(), v.to_vec()))
                .collect(),
            "root_history" => [(0u64.to_be_bytes().to_vec(), memory.root().to_vec())].into(),
            "root_membership" => [(memory.root().to_vec(), vec![1])].into(),
            _ => BTreeMap::new(),
        };
        need(
            actual == expected && actual.len() as u64 == descriptor.index_roots()[i].count(),
            "INDEX_CONTENTS",
        )?;
        let absent = if (6..=8).contains(&i) {
            (memory.tree_size() + 1).to_be_bytes().to_vec()
        } else {
            vec![0; 32]
        };
        need(!expected.contains_key(&absent), "ABSENCE_PROBE_PRESENT")?;
        need(
            store
                .get(&descriptor.index_roots()[i], &absent)
                .map_err(|_| "INDEX_ABSENCE")?
                .is_none(),
            "INDEX_ABSENCE",
        )?;
        counts.push(json!({"index":name,"rows":actual.len(),"complete":true,"absence":true}));
    }
    for (i, cm) in memory.commitments().iter().enumerate() {
        need(
            paged.commitment(i as u64).map_err(|_| "COMMITMENT")? == *cm,
            "COMMITMENT_EQUALITY",
        )?;
    }
    need(
        paged.commitment(memory.tree_size()).is_err(),
        "COMMITMENT_OUTSIDE",
    )?;
    need(
        paged.root_at(0).map_err(|_| "ROOT_HISTORY")? == memory.root() && paged.root_at(1).is_err(),
        "ROOT_HISTORY",
    )?;
    need(
        paged
            .accepted_root(&memory.root())
            .map_err(|_| "ROOT_MEMBERSHIP")?
            && !paged
                .accepted_root(&[0; 32])
                .map_err(|_| "ROOT_MEMBERSHIP")?,
        "ROOT_MEMBERSHIP",
    )?;
    let positions: BTreeSet<_> = [0, 255, 256, 511, 512, memory.tree_size() - 1]
        .into_iter()
        .filter(|p| *p < memory.tree_size())
        .collect();
    for position in &positions {
        let path = paged.witness(*position).map_err(|_| "WITNESS")?;
        let reference = memory
            .tree()
            .witness(*position)
            .map_err(|_| "REFERENCE_WITNESS")?;
        need(
            path.position() == reference.position() && path.auth_path() == reference.auth_path(),
            "WITNESS_EQUALITY",
        )?;
    }
    Ok((
        encoded.clone(),
        json!({"status":"PASS_COMPONENT","summary_and_hash":true,"descriptor_canonical":true,"descriptor_sha256":digest(&encoded),
        "complete_indexes":counts,"commitments":memory.tree_size(),"witness_positions":positions,"wall_ns":ns(started)}),
    ))
}
/// Inspect every pre-existing immutable object outside timing. Re-import may
/// re-establish fsyncs, but must not replace bytes, inode, permissions or mtime.
fn inventory(directory: &Path) -> Result<BTreeMap<PathBuf, (String, u64, u64, u32, i64, i64)>> {
    let mut files = BTreeMap::new();
    for name in PagedStateDescriptor::index_names()
        .iter()
        .copied()
        .chain(std::iter::once("orchard"))
    {
        let base = if name == "orchard" {
            directory.join(name)
        } else {
            directory.join(name).join("objects")
        };
        for entry in fs::read_dir(base).map_err(|_| "INVENTORY_DIRECTORY")? {
            let path = entry.map_err(|_| "INVENTORY_ENTRY")?.path();
            let meta = fs::symlink_metadata(&path).map_err(|_| "INVENTORY_METADATA")?;
            need(
                meta.is_file() && !meta.file_type().is_symlink() && meta.mode() & 0o222 == 0,
                "INVENTORY_IMMUTABLE",
            )?;
            files.insert(
                path.clone(),
                (
                    digest(&read(&path, 4 * 1024 * 1024)?),
                    meta.dev(),
                    meta.ino(),
                    meta.mode(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                ),
            );
        }
    }
    Ok(files)
}
fn finish(
    output: &Path,
    label: &str,
    directory: &Path,
    mut imported: Imported,
    memory: &Ledger,
    expected: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let (descriptor, verification) = verify(directory, &mut imported.ledger, memory, expected)?;
    imported.row["verification"] = verification;
    drop(imported.ledger);
    let mut reopened = PagedLedger::open(
        directory,
        memory.descriptor().bytes(),
        &PagedStateDescriptor::decode(&descriptor).map_err(|_| "DESCRIPTOR_DECODE")?,
    )
    .map_err(|_| "REOPEN")?;
    need(reopened.state_hash() == memory.state_hash(), "REOPEN_HASH")?;
    let (_, reopen) = verify(directory, &mut reopened, memory, Some(&descriptor))?;
    imported.row["reopen_verification"] = reopen;
    drop(reopened);
    write_new(&output.join(format!("{label}.json")), &imported.row)?;
    Ok(descriptor)
}
fn begin(output: &Path, label: &str, observed: bool) -> Result<()> {
    write_new(
        &output.join(format!("{label}-begin.json")),
        &json!({"schema":"cec-genesis-import-component-begin-v1","observed":observed,"status":"completion_required"}),
    )
}
fn matrix(plan: Plan) -> Result<()> {
    plan_scope(&plan)?;
    let output = &plan.output;
    let meta = fs::symlink_metadata(output).map_err(|_| "OUTPUT_DIRECTORY")?;
    need(
        meta.is_dir() && !meta.file_type().is_symlink() && meta.mode() & 0o777 == 0o700,
        "OUTPUT_DIRECTORY",
    )?;
    let setup = Instant::now();
    let setup_cpu = thread_cpu_ns();
    let raw = pinned(&plan.genesis, 16 * 1024 * 1024)?;
    need(raw.len() == 10_333_971, "GENESIS_SIZE")?;
    pinned(&plan.helper, 128 * 1024 * 1024)?;
    let profile = pinned(&plan.profile, 1024 * 1024)?;
    let lock = pinned(&plan.crypto_lock, 1024 * 1024)?;
    let vk = pinned(&plan.verification_key, 1024 * 1024)?;
    let cargo = pinned(&plan.cargo_lock, 1024 * 1024)?;
    let genesis = ApplicationGenesis::load_with_cancel(
        &plan.helper.path,
        &plan.genesis.path,
        id(&plan.genesis.sha256)?,
        id(&plan.expected_config_hash)?,
        ProfileArtifacts {
            profile: Some(&profile),
            lock: Some(&lock),
            verification_key: Some(&vk),
            cargo_lock: Some(&cargo),
        },
        Arc::new(AtomicBool::new(false)),
        setup + Duration::from_secs(plan.setup_seconds),
    )
    .map_err(|_| "AUTHENTICATED_GENESIS_SETUP")?;
    need(
        genesis.ledger().tree_size() == 1114
            && genesis.ledger().descriptor().members().len() == 9
            && genesis.ledger().descriptor().fee() == 1,
        "GENESIS_CONTRACT",
    )?;
    // Recheck every configured public pin after the maintained loader's helper.
    pinned(&plan.genesis, 16 * 1024 * 1024)?;
    pinned(&plan.helper, 128 * 1024 * 1024)?;
    for pin in [
        &plan.profile,
        &plan.crypto_lock,
        &plan.verification_key,
        &plan.cargo_lock,
    ] {
        pinned(pin, 1024 * 1024)?;
    }
    write_new(
        &output.join("setup.json"),
        &json!({"schema":"cec-genesis-import-setup-v1","status":"PASS_AUTHENTICATED_PUBLIC_GENESIS",
        "wall_ns":ns(setup),"thread_cpu_ns":thread_cpu_ns().and_then(|after|setup_cpu.and_then(|before|after.checked_sub(before))),
        "cpu_scope":"setup_calling_thread_excludes_helper","genesis_bytes":raw.len(),"commitments":genesis.ledger().tree_size(),"history_heights_replayed":0}),
    )?;
    let memory = genesis.ledger();
    let origin = Instant::now();
    let mut descriptors = Vec::new();
    for i in 0..plan.planned_imports[0] {
        let label = format!("serial-fresh-{i}");
        let directory = plan
            .destination
            .clone()
            .unwrap_or_else(|| output.join(format!("serial-{i}")));
        fs::create_dir(&directory).map_err(|_| "FRESH_DESTINATION")?;
        begin(output, &label, true)?;
        let imported = import(&directory, memory, true, origin)?;
        descriptors.push(finish(
            output,
            &label,
            &directory,
            imported,
            memory,
            descriptors.first().map(Vec::as_slice),
        )?);
    }
    for i in 0..plan.planned_imports[1] {
        let label = format!("serial-reimport-{i}");
        let directory = plan
            .destination
            .clone()
            .unwrap_or_else(|| output.join(format!("serial-{i}")));
        let before = inventory(&directory)?;
        begin(output, &label, true)?;
        let mut imported = import(&directory, memory, true, origin)?;
        let after = inventory(&directory)?;
        need(before == after, "REIMPORT_IMMUTABLE_OBJECTS_CHANGED")?;
        imported.row["immutable_objects_unchanged"] =
            json!({"status":"PASS","objects":before.len(),"bytes_inode_mode_mtime":true});
        finish(
            output,
            &label,
            &directory,
            imported,
            memory,
            descriptors.get(i).map(Vec::as_slice),
        )?;
    }
    if plan.planned_imports[2] == 4 {
        let barrier = Arc::new(Barrier::new(5));
        let batch_started = Instant::now();
        let batch_origin = ns(origin);
        let imported: Vec<_> = std::thread::scope(|scope| -> Result<Vec<_>> {
            let mut handles = Vec::new();
            for i in 0..4 {
                let label = format!("four-fresh-{i}");
                let directory = output.join(format!("four-{i}"));
                fs::create_dir(&directory).map_err(|_| "FRESH_DESTINATION")?;
                begin(output, &label, true)?;
                let barrier = barrier.clone();
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    import(&directory, memory, true, origin)
                }));
            }
            // Start before barrier release so every worker interval is enclosed.
            let started = Instant::now();
            let started_ns = ns(origin);
            barrier.wait();
            let rows: Vec<_> = handles
                .into_iter()
                .map(|handle| handle.join().map_err(|_| "WORKER_MISSING_TAIL")?)
                .collect();
            let wall_ns = ns(started);
            write_new(
                &output.join("four-parent.json"),
                &json!({"schema":"cec-genesis-import-batch-v1","started_ns":started_ns,"wall_ns":wall_ns,
            "launch_started_ns":batch_origin,"launch_and_import_wall_ns":ns(batch_started),"workers":4,"scope":"parent_calendar_including_barrier_and_join_excluding_verification"}),
            )?;
            rows.into_iter().collect()
        })?;
        for (i, row) in imported.into_iter().enumerate() {
            finish(
                output,
                &format!("four-fresh-{i}"),
                &output.join(format!("four-{i}")),
                row,
                memory,
                descriptors.first().map(Vec::as_slice),
            )?;
        }
    }
    if plan.planned_imports[3] == 2 {
        for (label, observed) in [("pair-unobserved", false), ("pair-observed", true)] {
            let directory = output.join(label);
            fs::create_dir(&directory).map_err(|_| "FRESH_DESTINATION")?;
            begin(output, label, observed)?;
            let imported = import(&directory, memory, observed, origin)?;
            finish(
                output,
                label,
                &directory,
                imported,
                memory,
                descriptors.first().map(Vec::as_slice),
            )?;
        }
    }
    write_new(
        &output.join("matrix-complete.json"),
        &json!({"schema":"cec-genesis-import-matrix-v1","status":"PASS_COMPONENT",
        "imports":plan.planned_imports.iter().sum::<usize>(),"fresh_serial":plan.planned_imports[0],"reimports":plan.planned_imports[1],
        "four_worker_imports":plan.planned_imports[2],"observer_pair":plan.planned_imports[3],"native_initializations":0,"retained_continuations":0,
        "history_heights_replayed":0,"wall_ns":ns(origin),"planned_imports":plan.planned_imports,
        "execution_order":["fresh_serial","reimports","four_fresh_concurrent","unobserved_then_observed_pair"]}),
    )
}
fn plumbing(output: &Path) -> Result<()> {
    let crypto = NativeCrypto::checked_with_profile(
        ProfileArtifacts::embedded(),
        &cec_crypto::reference_profile_id(),
    )
    .map_err(|_| "PLUMBING_PROFILE")?;
    let memory = Ledger::initialize(
        &crypto,
        include_bytes!("../../../artifacts/ledger-vectors/network-descriptor.json"),
        include_bytes!("../../../artifacts/ledger-vectors/genesis-metadata.json"),
        include_bytes!("../../../artifacts/ledger-vectors/genesis-bundles.bin"),
    )
    .map_err(|_| "PLUMBING_GENESIS")?;
    let directory = output.join("tiny");
    fs::create_dir(&directory).map_err(|_| "FRESH_DESTINATION")?;
    let imported = import(&directory, &memory, true, Instant::now())?;
    let descriptor = finish(
        output,
        "plumbing-fresh",
        &directory,
        imported,
        &memory,
        None,
    )?;
    let imported = import(&directory, &memory, true, Instant::now())?;
    finish(
        output,
        "plumbing-reimport",
        &directory,
        imported,
        &memory,
        Some(&descriptor),
    )?;
    Ok(())
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    need(args.len() == 2, "ARGUMENTS")?;
    if args[0] == "--plumbing" {
        plumbing(Path::new(&args[1]))
    } else {
        need(args[0] == "--plan", "ARGUMENTS")?;
        let plan = serde_json::from_slice(&read(Path::new(&args[1]), 64 * 1024)?)
            .map_err(|_| "PLAN_CODEC")?;
        matrix(plan)
    }
}
fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpu_clock_has_supported_thread_scope() {
        let before = thread_cpu_ns().expect("THREAD_CLOCK_REQUIRED");
        let after = thread_cpu_ns().expect("THREAD_CLOCK_REQUIRED");
        assert!(after >= before);
    }
    #[test]
    fn plan_requires_exact_matrix_and_no_unknown_fields() {
        let pin = json!({"path":"/public/input","sha256":"00".repeat(32)});
        let mut value = json!({"schema":"cec-genesis-import-cost-plan-v1","genesis":pin,"helper":pin,"profile":pin,"crypto_lock":pin,
            "verification_key":pin,"cargo_lock":pin,"expected_config_hash":"00".repeat(32),"output":"/component/output","setup_seconds":180,"planned_imports":[3,3,4,2]});
        assert!(plan_scope(&serde_json::from_value::<Plan>(value.clone()).unwrap()).is_ok());
        for imports in [[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 4, 0]] {
            let mut job = value.clone();
            job["planned_imports"] = json!(imports);
            if imports[2] != 4 {
                job["destination"] = json!("/component/fresh-store");
            }
            assert!(plan_scope(&serde_json::from_value::<Plan>(job).unwrap()).is_ok());
        }
        let mut excessive = value.clone();
        excessive["planned_imports"] = json!([2, 0, 0, 0]);
        excessive["destination"] = json!("/component/fresh-store");
        assert!(plan_scope(&serde_json::from_value::<Plan>(excessive).unwrap()).is_err());
        value["private_state"] = json!("forbidden");
        assert!(serde_json::from_value::<Plan>(value).is_err());
    }
}
