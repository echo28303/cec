//! Bound stopped-state tail capacity observer and synthetic refusal controls.
//! No financial invocation, provider Store open, socket, provisioning or signing API.
//! One fixed original rescue context; the operator must prove every provider/writer stopped.
//! This checks an authenticated visible local prefix, not missing-WAL/history completeness,
//! monetary validity, native replay, or admission of any future writer/operation.
//! The controller validates saved phase results and freezes their exact hashes before invocation.
#![allow(dead_code)]
#[path = "../src/lib.rs"]
mod mailbox;
use mailbox::{
    admission as a, catalog as c, protocol as p, publication as v,
    store::{journal as j, Limits},
    Error, Metrics,
};
// Required crate-root aliases for the existing path-included module pattern.
use mailbox::{
    admission, authority_renewal, authority_store, catalog, journal, laboratory, migration,
    migration_client, pndr_directory, pndr_private_routes, pndr_publication, private_gateway,
    private_root, protocol, publication, s23_bootstrap, store, Node, Result,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use v::wire as w;
type R<T = ()> = mailbox::Result<T>;
const ZERO: [u8; 32] = [0; 32];
fn need(value: bool) -> R {
    if value {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}
fn wire<T>(value: w::Result<T>) -> R<T> {
    value.map_err(|_| Error::Invalid)
}
const MAX_DB_FILES: usize = 256;
const MAX_DB_FILE: u64 = 64 * 1024 * 1024;
const MAX_DB_BYTES: u64 = 256 * 1024 * 1024;
const PHASES: [u8; 5] = [
    w::PREPARED_A,
    w::PREPARED_B,
    w::COMMIT,
    w::RESOLVED_COMMIT,
    w::SETTLED_COMMIT,
];

// Finite RO helper copies from publication.rs::s23_native2_readonly.
// Source SHA256 118bc0a31c471b6284cddf719dd1596360015bb7e2e6c4924b093d5067d1dd8b
// Original ranges at draft time: 2312-2509,2523-2620,2646-2943.
// io..project, inspect_with, parsing/count helpers are exact dedented copies.

fn io<T>(result: std::io::Result<T>) -> R<T> {
    result.map_err(|_| Error::StorageUnavailable)
}
fn directory(path: &Path) -> R {
    let m = io(fs::symlink_metadata(path))?;
    need(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o700,
    )?;
    need(io(path.canonicalize())? == path)
}
fn private_file(path: &Path, max: u64) -> R<File> {
    let file = io(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path))?;
    let m = io(file.metadata())?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o600
            && m.nlink() == 1
            && m.len() <= max,
    )?;
    Ok(file)
}
fn capacity_lock(control: &Path) -> R<File> {
    use std::os::fd::AsRawFd;
    let lock = private_file(&control.join("rescue-continuation.lock"), 0)?;
    need(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0)?;
    Ok(lock)
}
type InputMap = BTreeMap<PathBuf, (u64, [u8; 32])>;
thread_local! { static INPUTS: std::cell::RefCell<Option<(PathBuf, InputMap)>> = const { std::cell::RefCell::new(None) }; }
struct InputTracking;
impl Drop for InputTracking {
    fn drop(&mut self) {
        INPUTS.with(|input| {
            *input.borrow_mut() = None;
        });
    }
}
fn track_inputs(root: &Path) -> R<InputTracking> {
    INPUTS.with(|input| {
        let mut input = input.borrow_mut();
        need(input.is_none())?;
        *input = Some((root.to_path_buf(), BTreeMap::new()));
        Ok(InputTracking)
    })
}
fn remember_input(path: &Path, raw: &[u8]) -> R {
    INPUTS.with(|input| {
        let mut input = input.borrow_mut();
        if let Some((root, files)) = input.as_mut() {
            if path.starts_with(root.as_path()) {
                need(files.len() < 1024)?;
                let value = (raw.len() as u64, p::hash(raw, &Metrics::default()));
                if let Some(previous) = files.insert(path.to_path_buf(), value) {
                    need(previous == value)?;
                }
            }
        }
        Ok(())
    })
}
fn remember_special(path: &Path, kind: u64, hash: [u8; 32]) -> R {
    INPUTS.with(|input| {
        let mut input = input.borrow_mut();
        if let Some((root, files)) = input.as_mut() {
            if path.starts_with(root.as_path()) {
                need(files.len() < 1024)?;
                if let Some(previous) = files.insert(path.to_path_buf(), (kind, hash)) {
                    need(previous == (kind, hash))?;
                }
            }
        }
        Ok(())
    })
}
fn remember_directory(path: &Path) -> R {
    use std::os::unix::ffi::OsStrExt;
    let mut names = Vec::new();
    for entry in io(fs::read_dir(path))? {
        let entry = io(entry)?;
        directory(&entry.path())?;
        names.push(entry.file_name());
    }
    names.sort();
    need(names.len() <= 256)?;
    let mut raw = (names.len() as u32).to_be_bytes().to_vec();
    for name in names {
        laboratory::blob(&mut raw, name.as_os_str().as_bytes())?;
        raw.push(1);
    }
    remember_special(path, u64::MAX - 1, p::hash(&raw, &Metrics::default()))
}
fn write_read_set(
    diagnostic: &Path,
    phase: u64,
    binding: [u8; 32],
    databases: &[(&str, BTreeMap<std::ffi::OsString, (u64, [u8; 32])>)],
) -> R {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    need(matches!(phase, 19 | 20 | 21))?;
    let mut raw = b"PNDRS23CRS\x01".to_vec();
    raw.extend(phase.to_be_bytes());
    raw.extend(binding);
    raw.push(databases.len() as u8);
    for (name, files) in databases {
        laboratory::blob(&mut raw, name.as_bytes())?;
        raw.extend((files.len() as u32).to_be_bytes());
        for (name, (length, hash)) in files {
            let name = name.as_os_str().as_bytes();
            need(
                !name.is_empty()
                    && name.len() <= 512
                    && !name.contains(&b'/')
                    && name != b"."
                    && name != b"..",
            )?;
            laboratory::blob(&mut raw, name)?;
            raw.extend(length.to_be_bytes());
            raw.extend(hash);
        }
    }
    let files = INPUTS
        .with(|input| input.borrow().as_ref().map(|(_, files)| files.clone()))
        .ok_or(Error::Invalid)?;
    raw.extend((files.len() as u32).to_be_bytes());
    for (path, (length, hash)) in files {
        laboratory::blob(&mut raw, path.to_str().ok_or(Error::Invalid)?.as_bytes())?;
        raw.extend(length.to_be_bytes());
        raw.extend(hash);
    }
    need(raw.len() <= 4 * 1024 * 1024)?;
    let mut file = io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(diagnostic.join("read-set")))?;
    io(file.write_all(&raw))?;
    io(file.sync_all())?;
    io(io(File::open(diagnostic))?.sync_all())
}

fn bounded_file(path: &Path, max: u64) -> R<Vec<u8>> {
    let mut raw = Vec::new();
    io(private_file(path, max)?.take(max + 1).read_to_end(&mut raw))?;
    need(raw.len() as u64 <= max)?;
    remember_input(path, &raw)?;
    Ok(raw)
}
// Includes every original flat DB file, including WAL, LOCK, manifest,
// options and LOG. Hashes and names are compared privately, never printed.
fn fingerprint(path: &Path) -> R<BTreeMap<std::ffi::OsString, (u64, [u8; 32])>> {
    directory(path)?;
    let mut result = BTreeMap::new();
    let mut total = 0u64;
    for entry in io(fs::read_dir(path))? {
        need(result.len() < MAX_DB_FILES)?;
        let entry = io(entry)?;
        let mut file = private_file(&entry.path(), MAX_DB_FILE)?;
        let before = io(file.metadata())?;
        total = total.checked_add(before.len()).ok_or(Error::Invalid)?;
        need(total <= MAX_DB_BYTES)?;
        let mut digest = Sha256::new();
        let mut read = 0u64;
        let mut buffer = [0u8; 16384];
        loop {
            let n = io(file.read(&mut buffer))?;
            if n == 0 {
                break;
            }
            read = read.checked_add(n as u64).ok_or(Error::Invalid)?;
            need(read <= before.len())?;
            digest.update(&buffer[..n]);
        }
        let after = io(file.metadata())?;
        need(
            read == before.len()
                && before.len() == after.len()
                && before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.mtime() == after.mtime()
                && before.mtime_nsec() == after.mtime_nsec()
                && before.ctime() == after.ctime()
                && before.ctime_nsec() == after.ctime_nsec(),
        )?;
        need(
            result
                .insert(entry.file_name(), (read, digest.finalize().into()))
                .is_none(),
        )?;
    }
    Ok(result)
}
fn row(db: &rocksdb::DB, key: &[u8], maximum: usize) -> R<Option<Vec<u8>>> {
    let pinned = db.get_pinned(key).map_err(|_| Error::IntegrityFailure)?;
    pinned
        .map(|raw| {
            need(raw.len() <= maximum)?;
            Ok(raw.to_vec())
        })
        .transpose()
}
fn exact(db: &rocksdb::DB, key: &[u8], size: usize) -> R<Vec<u8>> {
    let raw = row(db, key, size)?.ok_or(Error::Invalid)?;
    need(raw.len() == size)?;
    Ok(raw)
}
fn key(tag: u8, id: &p::Id) -> Vec<u8> {
    [vec![tag, 1], id.to_vec()].concat()
}
fn counter(raw: &[u8]) -> R<u64> {
    Ok(u64::from_be_bytes(
        raw.try_into().map_err(|_| Error::Invalid)?,
    ))
}
#[derive(Default)]
struct Projection {
    present: bool,
    phases: u8,
    committed: bool,
    head_matches: bool,
    publication_matches: bool,
    pending_matches: bool,
    charge: u64,
    members: u64,
    bytes: u64,
    spent: u64,
    transactions: u64,
    record_ids: [p::Id; 5],
}
fn validate_records(
    pair: &w::Pair,
    statement: &w::Statement,
    records: &[Option<w::Record>; 5],
) -> R<bool> {
    for (i, record) in records.iter().enumerate() {
        if let Some(record) = record {
            wire(record.matches(statement, PHASES[i]))?;
            need(record.fields().domain == [0, 1, 0, 1, 0][i])?;
            if i != 0 {
                let previous = records[i - 1].as_ref().ok_or(Error::Invalid)?;
                need(record.fields().peer_record == previous.identity())?;
            }
        }
    }
    for (old, new) in [(0, 2), (2, 4), (1, 3)] {
        if let Some(new) = &records[new] {
            let old = records[old].as_ref().ok_or(Error::Invalid)?;
            need(
                new.fields().previous == old.identity()
                    && old.fields().revision.checked_add(1) == Some(new.fields().revision),
            )?;
        }
    }
    if records.iter().all(Option::is_some) {
        let raw = records
            .each_ref()
            .map(|r| r.as_ref().map(w::Record::bytes).unwrap_or(&[]));
        wire(w::Committed::verify(pair, statement.clone(), raw))?;
        Ok(true)
    } else {
        Ok(false)
    }
}
fn project(
    db: &rocksdb::DB,
    pair: &w::Pair,
    statement: &w::Statement,
    domain: usize,
) -> R<Projection> {
    need(domain < 2 && row(db, b"m\x01\x02", 32)?.is_none())?;
    let pair_bytes = wire(pair.encode())?;
    let mut marker = (pair_bytes.len() as u32).to_be_bytes().to_vec();
    marker.extend(pair_bytes);
    marker.push(domain as u8);
    need(exact(db, b"v\x01", marker.len())? == marker)?;
    let id = wire(statement.identity())?;
    let state = exact(db, b"w\x01", 208)?;
    need(counter(&state[..8])? == statement.generation && state[8..40] == statement.session)?;
    let funding = exact(db, b"h\x01", 32)?;
    let mut out = Projection {
        head_matches: state[40..72] == statement.native.head,
        publication_matches: state[72..104] == id,
        pending_matches: state[144..176] == id,
        spent: counter(&funding[..8])?,
        transactions: counter(&funding[24..])?,
        ..Projection::default()
    };
    let tx = row(db, &key(b't', &id), 184)?;
    let saved = row(db, &key(b'x', &id), pair.capacity.max_statement())?;
    let Some(tx) = tx else {
        need(saved.is_none())?;
        return Ok(out);
    };
    need(tx.len() == 184 && saved.as_deref() == Some(wire(statement.encode())?.as_slice()))?;
    let mut records: [Option<w::Record>; 5] = std::array::from_fn(|_| None);
    for (i, raw_id) in tx[..160].chunks_exact(32).enumerate() {
        if raw_id != ZERO {
            let record_id = raw_id.try_into().map_err(|_| Error::Invalid)?;
            let record = wire(w::Record::parse(
                &exact(db, &key(b'y', &record_id), 243)?,
                pair,
            ))?;
            need(record.identity() == record_id)?;
            out.phases |= 1 << i;
            out.record_ids[i] = record_id;
            records[i] = Some(record);
        }
    }
    need(match domain {
        0 => matches!(out.phases, 1 | 7 | 31),
        _ => matches!(out.phases, 3 | 15 | 31),
    })?;
    out.committed = validate_records(pair, statement, &records)?;
    out.present = true;
    out.charge = counter(&tx[160..168])?;
    out.members = counter(&tx[168..176])?;
    out.bytes = counter(&tx[176..184])?;
    Ok(out)
}

fn inspect_with<T>(
    database: &Path,
    diagnostic: &Path,
    project: impl FnOnce(&rocksdb::DB) -> R<T>,
) -> R<T> {
    directory(database.parent().ok_or(Error::Invalid)?)?;
    let before = fingerprint(database)?;
    let diagnostic_parent = diagnostic.parent().ok_or(Error::Invalid)?;
    directory(diagnostic_parent)?;
    need(!diagnostic.starts_with(database))?;
    io(fs::DirBuilder::new().mode(0o700).create(diagnostic))?;
    directory(diagnostic)?;
    let result = (|| {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(false);
        opts.create_missing_column_families(false);
        opts.set_db_log_dir(diagnostic);
        opts.set_wal_recovery_mode(rocksdb::DBRecoveryMode::AbsoluteConsistency);
        opts.set_paranoid_checks(true);
        opts.set_max_open_files(64);
        let families =
            rocksdb::DB::list_cf(&opts, database).map_err(|_| Error::IntegrityFailure)?;
        need(families == ["default"])?;
        // false reads existing WAL into the read-only view; it does not
        // recover/rewrite it. Missing whole WAL files remain UNKNOWN.
        let db = rocksdb::DB::open_for_read_only(&opts, database, false)
            .map_err(|_| Error::IntegrityFailure)?;
        project(&db)
    })();
    need(before == fingerprint(database)?)?;
    result
}

#[derive(Clone)]
struct CapacityProjection {
    accounting: [u64; 16],
    publication: [u64; 4],
    events: u64,
    objects: u64,
    bytes: u64,
    grants: Vec<(u64, u64, u64, u64)>,
    control_max_object: u32,
    policy: a::Policy,
    limits: Limits,
}
fn ids_key(tag: u8, ids: &[&p::Id]) -> Vec<u8> {
    let mut out = vec![tag, 1];
    for id in ids {
        out.extend_from_slice(*id);
    }
    out
}
fn counts12(raw: &[u8]) -> R<(u64, u64)> {
    need(raw.len() == 12)?;
    Ok((
        u64::from(u32::from_be_bytes(
            raw[..4].try_into().map_err(|_| Error::Invalid)?,
        )),
        counter(&raw[4..])?,
    ))
}
fn numbers<const N: usize>(raw: &[u8]) -> R<[u64; N]> {
    need(raw.len() == N * 8)?;
    let mut out = [0; N];
    for (dst, raw) in out.iter_mut().zip(raw.chunks_exact(8)) {
        *dst = counter(raw)?;
    }
    Ok(out)
}
fn load_catalog(r: &mut laboratory::Cursor<'_>, pair: &w::Pair, domain: usize) -> R<c::Enrollment> {
    let m = Metrics::default();
    let pin = p::Pin::new(
        pair.original[..32].try_into().map_err(|_| Error::Invalid)?,
        pair.domains[domain].key,
        &m,
    )?;
    need(
        *pin.service() == pair.domains[domain].service
            && r.array::<32>()? == *pin.network()
            && r.array::<32>()? == *pin.public_key(),
    )?;
    let namespace = r.array()?;
    let catalog = r.array()?;
    let config = r.array()?;
    let account = r.array()?;
    let policy = r.array()?;
    let max = u64::from_be_bytes(r.array()?);
    let generation = u64::from_be_bytes(r.array()?);
    let discover = c::Discover::parse(r.take(c::CAP_LEN11)?, &pin, &m)?;
    let read = p::Capability::parse_for_capacity(r.take(p::CAP_LEN)?, &pin, &m, pair.capacity)?;
    c::Enrollment::new(
        pin, namespace, catalog, config, max, account, policy, generation, discover, read, &m,
    )
}

fn catalog_material(raw: &[u8], e: &c::Enrollment) -> R<(Vec<p::Receipt>, Vec<a::Protected>)> {
    let mut r = laboratory::Cursor::new(raw);
    r.tag(b"PNDRS23OBS\x01")?;
    let mut receipts = Vec::new();
    let mut sets = Vec::new();
    let m = Metrics::default();
    // This exact probe format is an uncounted sequence of bounded blobs.
    // Cursor intentionally has no remaining method: consume by exact size.
    let mut offset = b"PNDRS23OBS\x01".len();
    while offset < raw.len() {
        need(receipts.len() + sets.len() < 256 && raw.len() - offset >= 4)?;
        let n = u32::from_be_bytes(
            raw[offset..offset + 4]
                .try_into()
                .map_err(|_| Error::Invalid)?,
        ) as usize;
        let item = r.blob(a::MAX_PROTECTED)?;
        offset = offset.checked_add(4 + n).ok_or(Error::Invalid)?;
        if item.starts_with(b"PNDRS09A\x01\x01") {
            need(sets.is_empty() && item.len() == p::RECEIPT_LEN)?;
            let object = item[170..202].try_into().map_err(|_| Error::Invalid)?;
            receipts.push(p::Receipt::verify(
                item,
                e.pin(),
                e.namespace(),
                &object,
                &m,
            )?);
        } else {
            let saved = a::Protected::parse(item, e.pin(), &m)?;
            need(saved.fields().namespace == *e.namespace() && saved.fields().step == 0)?;
            sets.push(saved);
        }
    }
    r.end()?;
    need(!receipts.is_empty() && receipts.len() <= 160 && sets.len() <= 32)?;
    Ok((receipts, sets))
}
fn validate_capacity_counts(
    actual: [u64; 16],
    expected: [u64; 16],
    publication: [u64; 4],
    events: u64,
    policy: &a::Policy,
    limits: Limits,
) -> R {
    // Exact known signed materializations account for EVERY reservation.
    // Unknown active/expired reservations, renewals, drain, or disabled
    // grants cannot be silently treated as free capacity.
    need(actual == expected && actual[1] == 0 && actual[12] == 0 && actual[14] == 0)?;
    need(
        publication[1] == 0 && publication[2] == 0 && publication[3] <= w::MAX_TRANSACTIONS as u64,
    )?;
    need(
        actual[0] <= policy.lifetime_reservations
            && actual[3] <= policy.stage_objects
            && actual[4] <= policy.stage_bytes
            && actual[5] <= policy.protected_sets
            && actual[6] <= policy.protected_members
            && actual[7] <= policy.protected_bytes
            && actual[8] <= policy.prepaid
            && sum(&[actual[9], publication[3]])? <= policy.completion_records
            && actual[10] <= available(u64::from(limits.objects), policy.completion_objects)?
            && actual[11] <= available(limits.bytes, policy.completion_bytes)?
            && events == sum(&[actual[10], actual[5]])?
            && events <= c::maximum_events(policy)?,
    )
}
fn capacity_project(
    db: &rocksdb::DB,
    e: &c::Enrollment,
    config: &[u8],
    material: &[u8],
    pair: &w::Pair,
    current: Option<(&w::Statement, &v::Transaction)>,
    domain: usize,
) -> R<CapacityProjection> {
    let m = Metrics::default();
    need(
        p::hash(config, &m) == *e.config_digest() && exact(db, b"N\x01", config.len())? == config,
    )?;
    // S23 has no admitted migration obligations. Do not project around one.
    for k in [b"m\x01\x00", b"m\x01\x01", b"m\x01\x02"] {
        need(row(db, k, 65536)?.is_none())?;
    }
    if let Some((statement, certificate)) = current {
        let selected = project(db, pair, statement, domain)?;
        need(
            selected.present
                && selected.head_matches
                && selected.publication_matches
                && !selected.pending_matches
                && if domain == 0 {
                    selected.phases == 31
                } else {
                    matches!(selected.phases, 15 | 31)
                },
        )?;
        for i in 0..5 {
            if selected.record_ids[i] != ZERO {
                need(selected.record_ids[i] == certificate.records[i].identity())?;
            }
        }
        let state = exact(db, b"w\x01", 208)?;
        let floor = &certificate.records[if domain == 0 { 4 } else { 3 }];
        need(
            state[144..176] == ZERO
                && counter(&state[104..112])? == floor.fields().revision
                && state[112..144] == floor.identity(),
        )?;
    } else {
        for key in [b"v\x01", b"w\x01", b"h\x01"] {
            need(row(db, key, 65536)?.is_none())?;
        }
    }
    let base11 = if config.starts_with(b"PNDRJ12F\x01") {
        j::config_sections(config)?.0
    } else {
        config
    };
    let (base, funding, _) = c::config_sections(base11)?;
    let (capacity, offset) = store::namespace_config_capacity(base)?;
    need(capacity == w::Capacity::S18LabV1)?;
    let mut r = laboratory::Cursor::new(&base[offset..]);
    need(
        r.array::<32>()? == *e.pin().network()
            && r.array::<32>()? == *e.namespace()
            && r.array::<32>()? == *e.pin().public_key(),
    )?;
    let limits = Limits {
        objects: u32::from_be_bytes(r.array()?),
        bytes: u64::from_be_bytes(r.array()?),
    };
    limits.validate_for_capacity(capacity)?;
    let n = usize::from(r.byte()?);
    need((2..=8).contains(&n))?;
    let mut capabilities = Vec::new();
    for _ in 0..n {
        capabilities.push(p::Capability::parse_for_capacity(
            r.take(p::CAP_LEN)?,
            e.pin(),
            &m,
            capacity,
        )?);
    }
    r.end()?;
    let funded = a::FundedConfig::parse_with_pin(funding, e.pin(), &capabilities, limits, &m)?;
    need(
        funded.encode() == funding
            && funded.policy.account == *e.account()
            && funded.policy.id == *e.policy(),
    )?;
    let (receipts, sets) = catalog_material(material, e)?;
    let mut objects = BTreeMap::new();
    let mut expected_events = std::collections::BTreeSet::new();
    let mut grant_counts = BTreeMap::<p::Id, (u64, u64)>::new();
    let mut expected = [0u64; 16];
    let publication = if current.is_some() {
        numbers::<4>(&exact(db, b"h\x01", 32)?)?
    } else {
        [0; 4]
    };
    expected[8] = publication[0];
    for receipt in &receipts {
        let f = receipt.fields();
        need(
            objects
                .insert(f.object, a::Association::from_receipt(receipt))
                .is_none(),
        )?;
        need(expected_events.insert((1u8, receipt.bytes().to_vec())))?;
        let ticket_raw = exact(
            db,
            &ids_key(b'V', &[&f.put_grant, &f.put_request]),
            a::TICKET_LEN + 16,
        )?;
        let ticket = a::Ticket::parse(&ticket_raw[..a::TICKET_LEN], e.pin(), &m)?;
        let t = ticket.fields();
        let materialized = counter(&ticket_raw[a::TICKET_LEN..a::TICKET_LEN + 8])?;
        need(
            t.namespace == f.namespace
                && t.account == *e.account()
                && t.policy == *e.policy()
                && t.stage == f.put_grant
                && t.request == f.put_request
                && t.object == f.object
                && t.length == f.length
                && t.digest == f.digest
                && t.generation == f.generation
                && materialized >= t.admitted_at
                && materialized < t.expires
                && counter(&ticket_raw[a::TICKET_LEN + 8..])? == 0,
        )?;
        expected[13] = expected[13].max(t.admitted_at).max(materialized);
        for k in [
            ids_key(b'I', &[&f.namespace, &f.object]),
            ids_key(b'R', &[&f.namespace, &f.put_grant, &f.put_request]),
        ] {
            need(exact(db, &k, p::RECEIPT_LEN)? == receipt.bytes())?;
        }
        let count = grant_counts.entry(f.put_grant).or_default();
        count.0 += 1;
        count.1 += u64::from(f.length);
        expected[11] += u64::from(f.length);
    }
    let mut protected = std::collections::BTreeSet::new();
    let mut refs = std::collections::BTreeSet::new();
    for set in &sets {
        let f = set.fields();
        need(
            f.account == *e.account()
                && f.policy == *e.policy()
                && f.generation == e.generation()
                && f.operation_grant == f.original_grant
                && f.operation_request == f.original_request,
        )?;
        need(
            exact(
                db,
                &ids_key(b'P', &[&f.operation_grant, &f.operation_request]),
                set.bytes().len(),
            )? == set.bytes(),
        )?;
        need(expected_events.insert((2u8, set.bytes().to_vec())))?;
        expected[8] = expected[8].checked_add(f.charge).ok_or(Error::Invalid)?;
        expected[13] = expected[13].max(f.recorded_at);
        for member in &f.members {
            need(objects.get(&member.object) == Some(member))?;
            protected.insert(member.object);
            let reference = ids_key(
                b'M',
                &[&member.object, &f.original_grant, &f.original_request],
            );
            need(exact(db, &reference, 1)? == [1])?;
            refs.insert(reference);
            expected[6] += 1;
            expected[7] += u64::from(member.length);
        }
    }
    expected[0] = receipts.len() as u64;
    expected[5] = sets.len() as u64;
    expected[10] = receipts.len() as u64;
    expected[15] = 1 + expected[0] + expected[5] + refs.len() as u64;
    for (id, object) in &objects {
        if !protected.contains(id) {
            expected[3] += 1;
            expected[4] += u64::from(object.length);
        }
    }
    let accounting = numbers::<16>(&exact(db, a::ACCOUNTING, 128)?)?;
    let head = exact(db, b"H\x01", 40)?;
    let events = counter(&head[..8])?;
    validate_capacity_counts(
        accounting,
        expected,
        publication,
        events,
        &funded.policy,
        limits,
    )?;
    need(row(db, a::DRAIN, 8)?.is_none())?;
    let mut previous = e.anchor(&m);
    for seq in 1..=events {
        let event = row(
            db,
            &[b"C\x01".as_slice(), &seq.to_be_bytes()].concat(),
            c::MAX_EVENT,
        )?
        .ok_or(Error::Invalid)?;
        let digest = c::test_event_hash(&event, &m)?;
        need(
            counter(&event[9..17])? == seq
                && event[17..49] == previous
                && expected_events.remove(&(event[49], event[54..].to_vec())),
        )?;
        previous = digest;
    }
    need(expected_events.is_empty() && previous == head[8..])?;
    let total = counts12(&exact(db, b"T\x01", 12)?)?;
    need(
        total == (expected[10], expected[11])
            && counts12(&exact(db, &ids_key(b'U', &[e.namespace()]), 12)?)? == total,
    )?;
    let mut grants = Vec::new();
    for cap in capabilities.iter().filter(|cap| cap.grant().right == 1) {
        let g = cap.grant();
        let actual = counts12(&exact(db, &ids_key(b'Q', &[&g.namespace, &g.id]), 12)?)?;
        need(
            g.namespace == *e.namespace()
                && actual == grant_counts.remove(&g.id).unwrap_or_default()
                && actual.0 <= u64::from(g.max_objects)
                && actual.1 <= g.max_bytes,
        )?;
        grants.push((actual.0, actual.1, u64::from(g.max_objects), g.max_bytes));
    }
    // S23's original provision_domain creates three signed PUT grants for
    // sender and delivery-only recipient namespaces; delivery_only changes
    // their limits, not their count. Every actual quota remains checked above.
    eprintln!(
        "S23_TAIL_GRANT_CHECK domain={} sender={} authenticated_put_grants={} unmatched_materialization_grants={} required_put_grants=3",
        domain,
        u8::from(current.is_some()),
        grants.len(),
        grant_counts.len()
    );
    need(grant_counts.is_empty() && grants.len() == 3)?;
    Ok(CapacityProjection {
        accounting,
        publication,
        events,
        objects: total.0,
        bytes: total.1,
        grants,
        control_max_object: if current.is_some() {
            capabilities
                .iter()
                .filter(|cap| cap.grant().right == 1)
                .nth(2)
                .ok_or(Error::Invalid)?
                .grant()
                .max_object
        } else {
            0
        },
        policy: funded.policy,
        limits,
    })
}

// New observer code below. The preceding capacity_project has only these
// deliberate generalizations: optional publication binding, original recipient
// S11 config container, zero absent publication funding, three original recipient grants,
// and separately exposing the signed control grant maximum object length.
// It retains the copied exact signed materialization/event/counter comparison.

fn all_catalogs(kit: &[u8]) -> R<(w::Pair, w::Pair, Vec<c::Enrollment>)> {
    // Same original sender-kit grammar as publication.rs:2620-2645; retain both
    // sender and recipient enrollments rather than discarding recipient values.
    let mut r = laboratory::Cursor::new(kit);
    r.tag(b"PNDRS19SK\x01")?;
    let sender = wire(w::Pair::parse_for_capacity(
        r.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient = wire(w::Pair::parse_for_capacity(r.blob(4096)?, sender.capacity))?;
    need(sender.original[..128] == recipient.original[..128])?;
    let mut out = Vec::new();
    for domain in 0..2 {
        r.array::<32>()?;
        r.path()?;
        out.push(load_catalog(&mut r, &sender, domain)?);
        r.take(444 + 2 * j::CAP_LEN12)?;
        need(r.byte()? == 3)?;
        r.take(3 * p::CAP_LEN)?;
        let count = usize::from(r.byte()?);
        need((1..=16).contains(&count))?;
        r.take(count * a::PERMISSION_LEN)?;
        r.path()?;
        out.push(load_catalog(&mut r, &recipient, domain)?);
        r.take(p::CAP_LEN + 2 * a::PERMISSION_LEN)?;
    }
    r.end()?;
    Ok((sender, recipient, out))
}

fn certificate(path: &Path, pair: &w::Pair) -> R<v::Transaction> {
    let cert = v::Transaction::parse(&bounded_file(path, pair.capacity.max_body() as u64)?, pair)?;
    need(
        cert.records.len() == 5
            && cert.statement.kind == w::PUBLISH
            && cert.statement.pair == wire(pair.identity())?,
    )?;
    wire(w::Committed::verify(
        pair,
        cert.statement.clone(),
        std::array::from_fn(|i| cert.records[i].bytes()),
    ))?;
    Ok(cert)
}

fn fixed_history(
    root: &Path,
    pair: &w::Pair,
    count: usize,
    pending: bool,
) -> R<Vec<v::Transaction>> {
    need((5..=w::MAX_TRANSACTIONS).contains(&count))?;
    let send = root.join("p/send");
    directory(&send)?;
    let mut histories = Vec::new();
    let mut leaves = BTreeSet::new();
    let mut discoveries = Vec::new();
    for (index, entry) in io(fs::read_dir(&send))?.enumerate() {
        need(index < count + 5 + usize::from(pending))?;
        let entry = io(entry)?;
        directory(&entry.path())?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid)?;
        if let Some(tail) = name.strip_prefix("discovery-") {
            need(
                tail.len() == 64
                    && tail
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            )?;
            discoveries.push(entry.path());
        } else {
            need(
                name == "admitted-delivery"
                    || (1..=count + usize::from(pending)).any(|i| name == format!("native-{i}")),
            )?;
        }
        need(leaves.insert(name))?;
    }
    need(matches!(discoveries.len(), 3 | 4) && leaves.contains("admitted-delivery"))?;
    for ordinal in 1..=count {
        let directory = root.join(format!("p/send/native-{ordinal}"));
        let cert = certificate(&directory.join("committed"), pair)?;
        if ordinal == 5 {
            need(cert.statement.native.command_kind == 2)?;
        }
        if let Some(previous) = histories.last() {
            let previous: &v::Transaction = previous;
            need(
                cert.statement.native.parent == previous.statement.native.head
                    && cert.statement.generation == previous.statement.generation
                    && cert.statement.session == previous.statement.session,
            )?;
            for domain in 0..2 {
                need(
                    previous.statement.closure[domain]
                        .members
                        .iter()
                        .all(|m| cert.statement.closure[domain].members.contains(m))
                        && previous.statement.closure[domain]
                            .sets
                            .iter()
                            .all(|s| cert.statement.closure[domain].sets.contains(s)),
                )?;
            }
        }
        histories.push(cert);
    }
    need(
        histories.len() == count
            && leaves.len() == count + 1 + discoveries.len() + usize::from(pending),
    )?;
    checked_history_discoveries(root, &discoveries, &histories[0].statement)?;
    remember_directory(&send)?;
    Ok(histories)
}

fn exact_directory_names(path: &Path, names: &[&str]) -> R {
    directory(path)?;
    let expected = names
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<BTreeSet<_>>();
    let mut actual = BTreeMap::new();
    for (index, entry) in io(fs::read_dir(path))?.enumerate() {
        need(index < names.len())?;
        let entry = io(entry)?;
        let metadata = io(fs::symlink_metadata(entry.path()))?;
        let kind = if metadata.is_dir() {
            directory(&entry.path())?;
            1
        } else {
            // Shape-only file entries do not claim content authentication.
            // Every byte used by the oracle is separately bounded_file tracked.
            let _file = private_file(&entry.path(), MAX_DB_FILE)?;
            0
        };
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::Invalid)?;
        need(name.len() <= 512 && actual.insert(name, kind).is_none())?;
    }
    need(actual.keys().cloned().collect::<BTreeSet<_>>() == expected)?;
    let mut raw = (actual.len() as u32).to_be_bytes().to_vec();
    for (name, kind) in actual {
        laboratory::blob(&mut raw, name.as_bytes())?;
        raw.push(kind);
    }
    remember_special(path, u64::MAX - 1, p::hash(&raw, &Metrics::default()))
}

fn original_discovery_matches(root: &Path, discovery: &Path, original: &w::Statement) -> R {
    exact_directory_names(discovery, &["control-0", "intent-0", "owner-0"])?;
    let owner = discovery.join("owner-0");
    exact_directory_names(
        &owner,
        &[
            "owner-5.request",
            "owner-5.stdout",
            "owner-5.stderr",
            "owner-5.exit",
        ],
    )?;
    let native = root.join("p/send/native-1");
    let control = bounded_file(&discovery.join("control-0"), 65536)?;
    let intent = bounded_file(
        &discovery.join("intent-0"),
        original.capacity.max_statement() as u64,
    )?;
    need(
        control == bounded_file(&native.join("control"), 65536)?
            && intent
                == bounded_file(
                    &native.join("intent"),
                    original.capacity.max_statement() as u64,
                )?,
    )?;
    need(
        wire(
            wire(w::Intent::parse_for_capacity(&intent, original.capacity))?
                .finish(original.intents),
        )? == *original,
    )?;
    let mut request = b"PNDRS17A\x02\x05".to_vec();
    for path in [
        root.join("originals/owner-1/original"),
        root.join("originals/owner-1/original-recovery-backend"),
        discovery.join("control-0"),
        discovery.join("intent-0"),
    ] {
        laboratory::blob(&mut request, path.as_os_str().as_encoded_bytes())?;
    }
    need(
        request.len() <= 4026
            && bounded_file(&owner.join("owner-5.request"), 4026)? == request
            && bounded_file(&owner.join("owner-5.stdout"), 4096)?
                == b"S17_ARCHIVE_OWNER_COMPLETE=5\n"
            && bounded_file(&owner.join("owner-5.stderr"), 0)?.is_empty(),
    )?;
    // Same binary success codec as the maintained coordinator. Elapsed time
    // is retained DATA and adds no new admission condition.
    let exit = bounded_file(&owner.join("owner-5.exit"), 32)?;
    let mut reader = laboratory::Cursor::new(&exit);
    reader.tag(b"PNDR-CHILD-EXIT-v1\n")?;
    let status = i32::from_be_bytes(reader.array()?);
    let _elapsed_ms = u64::from_be_bytes(reader.array()?);
    let timed_out = reader.byte()?;
    reader.end()?;
    need(status == 0 && timed_out == 0)
}

fn checked_history_discoveries(root: &Path, discoveries: &[PathBuf], original: &w::Statement) -> R {
    if discoveries.len() == 3 {
        return Ok(()); // Preserve the preceding qualified layout contract.
    }
    need(discoveries.len() == 4)?;
    // The retained startup state has two independent native1 reopen captures,
    // alongside the existing complete native4/native5 discoveries. Authenticate
    // both native1 captures rather than treating a larger count as permission.
    // Full gated restore still independently authenticates all discoveries.
    let mut originals = 0;
    let mut complete_widths = BTreeSet::new();
    for discovery in discoveries {
        directory(discovery)?;
        let mut entries = io(fs::read_dir(discovery))?;
        let mut count = 0;
        while let Some(entry) = entries.next() {
            io(entry)?;
            count += 1;
            need(count <= 15)?;
        }
        if count == 3 {
            original_discovery_matches(root, discovery, original)?;
            originals += 1;
        } else {
            need(matches!(count, 12 | 15))?;
            let width = count / 3;
            need(complete_widths.insert(width))?;
            let names = (0..width)
                .flat_map(|ordinal| {
                    ["control", "intent", "owner"].map(move |prefix| format!("{prefix}-{ordinal}"))
                })
                .collect::<Vec<_>>();
            exact_directory_names(
                discovery,
                &names.iter().map(String::as_str).collect::<Vec<_>>(),
            )?;
            for ordinal in 0..width {
                exact_directory_names(
                    &discovery.join(format!("owner-{ordinal}")),
                    &[
                        "owner-5.request",
                        "owner-5.stdout",
                        "owner-5.stderr",
                        "owner-5.exit",
                    ],
                )?;
            }
        }
    }
    need(originals == 2 && complete_widths == BTreeSet::from([4, 5]))
}

fn visible_material(db: &rocksdb::DB, e: &c::Enrollment) -> R<Vec<u8>> {
    let head = exact(db, b"H\x01", 40)?;
    let count = counter(&head[..8])?;
    need(count > 0 && count <= e.max_events() && count <= 256)?;
    let mut receipts = Vec::new();
    let mut sets = Vec::new();
    let mut previous = e.anchor(&Metrics::default());
    for sequence in 1..=count {
        let event = exact_event(db, sequence)?;
        need(
            event.len() >= 54
                && &event[..9] == b"PNDRS11E\x01"
                && counter(&event[9..17])? == sequence
                && event[17..49] == previous,
        )?;
        let length =
            u32::from_be_bytes(event[50..54].try_into().map_err(|_| Error::Invalid)?) as usize;
        need(event.len() == 54 + length)?;
        match event[49] {
            1 => receipts.push(event[54..].to_vec()),
            2 => sets.push(event[54..].to_vec()),
            _ => return Err(Error::Invalid),
        };
        previous = c::test_event_hash(&event, &Metrics::default())?;
    }
    need(previous == head[8..])?;
    let mut material = b"PNDRS23OBS\x01".to_vec();
    for raw in receipts.iter().chain(sets.iter()) {
        laboratory::blob(&mut material, raw)?;
    }
    let (receipts, sets) = catalog_material(&material, e)?;
    // Refuse unknown/expired/unmaterialized reservation rows and extra objects,
    // receipts, protections or membership references hidden outside the catalog.
    let mut expected = BTreeSet::new();
    for receipt in &receipts {
        let f = receipt.fields();
        let bytes = row(
            db,
            &ids_key(b'O', &[e.namespace(), &f.object]),
            p::MAX_OBJECT,
        )?
        .ok_or(Error::Invalid)?;
        receipt.verify_bytes(&bytes, &Metrics::default())?;
        expected.insert(ids_key(b'O', &[e.namespace(), &f.object]));
        expected.insert(ids_key(b'I', &[e.namespace(), &f.object]));
        expected.insert(ids_key(
            b'R',
            &[e.namespace(), &f.put_grant, &f.put_request],
        ));
        expected.insert(ids_key(b'V', &[&f.put_grant, &f.put_request]));
    }
    for set in &sets {
        let f = set.fields();
        expected.insert(ids_key(b'P', &[&f.operation_grant, &f.operation_request]));
        for member in &f.members {
            expected.insert(ids_key(
                b'M',
                &[&member.object, &f.original_grant, &f.original_request],
            ));
        }
    }
    let mut iterator = db.raw_iterator();
    iterator.seek_to_first();
    let mut rows = 0;
    while iterator.valid() {
        rows += 1;
        need(rows <= 4096)?;
        let key = iterator.key().ok_or(Error::IntegrityFailure)?;
        need(key.len() >= 2 && key[1] == 1)?;
        match key[0] {
            b'O' | b'I' | b'R' | b'V' | b'P' | b'M' => need(expected.remove(key))?,
            b'D' | b'Z' | b'E' | b'm' => return Err(Error::Invalid),
            _ => (),
        }
        iterator.next();
    }
    iterator.status().map_err(|_| Error::IntegrityFailure)?;
    need(expected.is_empty())?;
    Ok(material)
}
fn exact_event(db: &rocksdb::DB, sequence: u64) -> R<Vec<u8>> {
    row(
        db,
        &[b"C\x01".as_slice(), &sequence.to_be_bytes()].concat(),
        c::MAX_EVENT,
    )?
    .ok_or(Error::Invalid)
}

fn publication_totals(
    db: &rocksdb::DB,
    pair: &w::Pair,
    history: &[v::Transaction],
    domain: usize,
) -> R {
    let mut expected = BTreeMap::new();
    for cert in history {
        expected.insert(wire(cert.statement.identity())?, cert);
    }
    let mut totals = [0u64; 4];
    let mut rows = 0;
    let mut iterator = db.raw_iterator();
    iterator.seek_to_first();
    while iterator.valid() {
        rows += 1;
        need(rows <= 4096)?;
        let key = iterator.key().ok_or(Error::IntegrityFailure)?;
        let raw = iterator.value().ok_or(Error::IntegrityFailure)?;
        if key.first() == Some(&b't') {
            need(key.len() == 34 && key[1] == 1 && raw.len() == 184)?;
            let id: p::Id = key[2..].try_into().map_err(|_| Error::Invalid)?;
            let cert = expected.remove(&id).ok_or(Error::Invalid)?;
            let projection = project(db, pair, &cert.statement, domain)?;
            need(
                projection.present
                    && if domain == 0 {
                        projection.phases == 31
                    } else {
                        matches!(projection.phases, 15 | 31)
                    },
            )?;
            for i in 0..5 {
                if projection.record_ids[i] != ZERO {
                    need(projection.record_ids[i] == cert.records[i].identity())?;
                }
            }
            need(projection.members == 0 && projection.bytes == 0)?;
            let statement = &cert.statement;
            let closure = &statement.closure[domain];
            let mut charge = 1
                + wire(statement.encode())?.len().div_ceil(1024) as u64
                + closure.members.len() as u64;
            for member in &closure.members {
                charge = charge
                    .checked_add(u64::from(association_from_wire(member)?.length).div_ceil(1024))
                    .ok_or(Error::Invalid)?;
            }
            need(projection.charge == charge)?;
            totals[0] = totals[0].checked_add(charge).ok_or(Error::Invalid)?;
            totals[3] += 1;
        } else if key.first() == Some(&b'z') {
            need(
                domain == 0
                    && key.len() == 34
                    && key[1] == 1
                    && raw.len() == v::send_wire::RECORD_LEN,
            )?;
            let intent = v::send_wire::EscapeIntent::parse(&raw[9..9 + v::send_wire::INTENT_LEN])
                .map_err(|_| Error::Invalid)?;
            v::send_wire::EscapeDecision::verify(raw, pair, &intent).map_err(|_| Error::Invalid)?;
            need(
                key[2..] == intent.identity().map_err(|_| Error::Invalid)?
                    && history.iter().any(|cert| {
                        wire(cert.statement.identity()).ok() == Some(intent.publication)
                            && cert.statement.native.head == intent.native_head
                            && cert.statement.generation == intent.generation
                            && cert.statement.session == intent.session
                    }),
            )?;
            totals[0] = totals[0].checked_add(2).ok_or(Error::Invalid)?;
            totals[3] += 1;
        }
        iterator.next();
    }
    iterator.status().map_err(|_| Error::IntegrityFailure)?;
    need(expected.is_empty() && totals == numbers::<4>(&exact(db, b"h\x01", 32)?)?)
}

fn checked_closure(
    statement: &w::Statement,
    domain: usize,
    material: &[u8],
    e: &c::Enrollment,
    now: u64,
) -> R {
    let (receipts, sets) = catalog_material(material, e)?;
    let objects = receipts
        .iter()
        .map(a::Association::from_receipt)
        .collect::<Vec<_>>();
    let closure = &statement.closure[domain];
    let mut covered = BTreeSet::new();
    for member in &closure.members {
        need(objects.contains(&association_from_wire(member)?))?;
    }
    for reference in &closure.sets {
        let set = sets
            .iter()
            .find(|set| {
                reference[..32] == set.fields().operation_grant
                    && reference[32..] == set.fields().operation_request
            })
            .ok_or(Error::Invalid)?;
        set.current_at(now)?;
        for member in &set.fields().members {
            let encoded = association_bytes(member)?;
            need(closure.members.contains(&encoded))?;
            covered.insert(encoded);
        }
    }
    need(covered.len() == closure.members.len())
}
// Same finite public association grammar as admission::Association::read;
// duplicated because its decoder is intentionally module-private.
fn association_from_wire(raw: &[u8]) -> R<a::Association> {
    let mut r = laboratory::Cursor::new(raw);
    let value = a::Association {
        object: r.array()?,
        length: u32::from_be_bytes(r.array()?),
        digest: r.array()?,
        grant: r.array()?,
        generation: u64::from_be_bytes(r.array()?),
        request: r.array()?,
    };
    r.end()?;
    need(value.length > 0 && value.length as usize <= p::MAX_OBJECT && value.generation > 0)?;
    let mut encoded = Vec::new();
    value.encode(&mut encoded);
    need(encoded == raw)?;
    Ok(value)
}
fn association_bytes(member: &a::Association) -> R<[u8; 140]> {
    let mut raw = Vec::new();
    member.encode(&mut raw);
    raw.try_into().map_err(|_| Error::Invalid)
}

fn sum(values: &[u64]) -> R<u64> {
    values.iter().try_fold(0u64, |out, value| {
        out.checked_add(*value).ok_or(Error::Invalid)
    })
}
fn available(total: u64, reserved: u64) -> R<u64> {
    total.checked_sub(reserved).ok_or(Error::Invalid)
}
fn projected_ledger(
    out: &CapacityProjection,
    statement_bytes: usize,
    member_lengths: &[u64],
    set_count: usize,
    max_members: usize,
    max_sets: usize,
    domain: usize,
    now: u64,
) -> R<(u64, u64, u64)> {
    // Conservative remaining ONE cold fence; existing objects, reservations,
    // publications and escapes are already included in the authenticated ledger.
    // This projects a delta only. It neither reserves nor spends any capacity.
    const CONTROL: u64 = 65536;
    const STATEMENT: u64 = 51200;
    const TICKS: u64 = 80;
    need(domain < 2 && now > 0)?;
    need(
        statement_bytes
            .checked_add(2 * (140 + 64))
            .is_some_and(|n| n <= STATEMENT as usize),
    )?;
    need(
        member_lengths
            .len()
            .checked_add(1)
            .is_some_and(|n| n <= max_members)
            && set_count.checked_add(1).is_some_and(|n| n <= max_sets),
    )?;
    let n = &out.accounting;
    let h = &out.publication;
    let policy = &out.policy;
    let mut publication_charge = sum(&[
        1,
        STATEMENT.div_ceil(1024),
        member_lengths.len() as u64,
        1,
        CONTROL.div_ceil(1024),
    ])?;
    for length in member_lengths {
        need(*length > 0 && *length <= p::MAX_OBJECT as u64)?;
        publication_charge = sum(&[publication_charge, length.div_ceil(1024)])?;
    }
    let until = sum(&[now, TICKS])?;
    let protection_charge = a::cost(2 + CONTROL.div_ceil(1024), now, until)?;
    // One possible future A escape remains conservatively reserved. Already paid
    // escape records in h are not added again to the spend or record baseline.
    let escape = u64::from(domain == 0);
    let projected_spend = sum(&[n[8], publication_charge, protection_charge, 2 * escape])?;
    let projected_events = sum(&[out.events, 2])?;
    let projected_completion = sum(&[n[9], h[3], 1, escape])?;
    need(
        sum(&[n[0], 1])? <= policy.lifetime_reservations
            && sum(&[n[1], n[3], 1])? <= policy.stage_objects
            && sum(&[n[2], n[4], CONTROL])? <= policy.stage_bytes
            && sum(&[n[5], 1])? <= policy.protected_sets
            && sum(&[n[6], 1])? <= policy.protected_members
            && sum(&[n[7], CONTROL])? <= policy.protected_bytes
            && projected_spend <= policy.prepaid
            && projected_completion <= policy.completion_records
            && sum(&[h[3], 1, escape])? <= w::MAX_TRANSACTIONS as u64
            && sum(&[n[1], n[10], 1])?
                <= available(u64::from(out.limits.objects), policy.completion_objects)?
            && sum(&[n[2], n[11], CONTROL])?
                <= available(out.limits.bytes, policy.completion_bytes)?
            && projected_events <= c::maximum_events(policy)?
            && now < policy.new_admission_until
            && until <= policy.max_funded_until,
    )?;
    let control = out.grants.get(2).ok_or(Error::Invalid)?;
    need(
        CONTROL <= u64::from(out.control_max_object)
            && sum(&[control.0, 1])? <= control.2
            && sum(&[control.1, CONTROL])? <= control.3,
    )?;
    Ok((projected_events, projected_completion, projected_spend))
}
fn projected_fence(
    out: &CapacityProjection,
    current: &w::Statement,
    domain: usize,
    now: u64,
) -> R<(u64, u64, u64)> {
    need(domain < 2)?;
    for closure in &current.closure {
        need(
            closure
                .members
                .len()
                .checked_add(1)
                .is_some_and(|n| n <= current.capacity.max_members())
                && closure
                    .sets
                    .len()
                    .checked_add(1)
                    .is_some_and(|n| n <= current.capacity.max_sets()),
        )?;
    }
    let lengths = current.closure[domain]
        .members
        .iter()
        .map(|m| association_from_wire(m).map(|m| u64::from(m.length)))
        .collect::<R<Vec<_>>>()?;
    projected_ledger(
        out,
        wire(current.encode())?.len(),
        &lengths,
        current.closure[domain].sets.len(),
        current.capacity.max_members(),
        current.capacity.max_sets(),
        domain,
        now,
    )
}

// Produced only after the maintained controller validates saved_terminal and,
// for cold, saved_receive_accounting, their protected-command exits and sources.
// Exact SHA256 is pinned separately in the reviewed command. The binding does
// not itself award a financial gate or turn a complete marker into a receipt.
const BINDING_MAGIC: &[u8] = b"PNDRS23TCAP\x02";
const RECOVERY_BINDING_MAGIC: &[u8] = b"PNDRS23TCAP\x03";
const RECOVERY_FRESH_BINDING_MAGIC: &[u8] = b"PNDRS23TCAP\x04";
const COMPLETED_TAIL_BINDING_MAGIC: &[u8] = b"PNDRS23TCAP\x05";
struct RecoveryBinding {
    record: u64,
    attempt: u64,
    completed: u64,
    receive: u64,
    observation: u64,
    authority: PathBuf,
    authority_hash: [u8; 32],
}
impl RecoveryBinding {
    fn decode(r: &mut laboratory::Cursor<'_>) -> R<Self> {
        let record = u64::from_be_bytes(r.array()?);
        let attempt = u64::from_be_bytes(r.array()?);
        let completed = u64::from_be_bytes(r.array()?);
        let receive = u64::from_be_bytes(r.array()?);
        let observation = u64::from_be_bytes(r.array()?);
        let authority = r.path()?;
        let authority_hash = r.array()?;
        need(
            [record, attempt, observation]
                .iter()
                .all(|v| *v > 0 && *v <= u32::MAX as u64)
                && completed <= u32::MAX as u64
                && receive <= u32::MAX as u64
                && observation < attempt
                && authority_hash != ZERO,
        )?;
        Ok(Self {
            record,
            attempt,
            completed,
            receive,
            observation,
            authority,
            authority_hash,
        })
    }
    fn check_input(&self, root: &Path) -> R {
        let expected = root.join(format!(
            "control/gated-capacity-storage-recovery-{:04}/authority.json",
            self.record
        ));
        need(self.authority == expected)?;
        directory(expected.parent().ok_or(Error::Invalid)?)?;
        need(
            p::hash(
                &bounded_file(&expected, 2 * 1024 * 1024)?,
                &Metrics::default(),
            ) == self.authority_hash,
        )
    }
}
fn recovery_record() -> R<Option<u64>> {
    match std::env::var("CEC_S23_CAPACITY_RECOVERY_INDEX") {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(Error::Invalid),
        Ok(text) => {
            let index = text.parse::<u32>().map_err(|_| Error::Invalid)?;
            need(index > 0 && text == format!("{index:04}"))?;
            Ok(Some(u64::from(index)))
        }
    }
}
fn capacity_paths(control: &Path, logical: u64, record: Option<u64>) -> (PathBuf, PathBuf) {
    if let Some(record) = record {
        (
            control.join(format!(
                "s23-gated-capacity-before-storage-recovery-{record:04}.binding"
            )),
            control.join(format!(
                "publication-capacity-before-storage-recovery-{record:04}"
            )),
        )
    } else {
        (
            control.join(format!("s23-gated-capacity-before-{logical}.binding")),
            control.join(format!("publication-capacity-before-gated-{logical}")),
        )
    }
}
struct TailBinding {
    stage: u8,
    completed: u64,
    receive: u64,
    next: u64,
    work: u64,
    native_count: usize,
    hashes: [[u8; 32]; 5],
    recovery: Option<RecoveryBinding>,
    fresh_work: bool,
}
fn input_bound(index: usize) -> R<u64> {
    match index {
        0 => Ok(s23_bootstrap::MAX_BYTES as u64),
        // Exact maintained closed_result private JSON limit.
        1 | 2 => Ok(131072),
        3 => Ok(w::Capacity::S18LabV1.max_body() as u64),
        4 => Ok(1024 * 1024),
        _ => Err(Error::Invalid),
    }
}
impl TailBinding {
    fn decode(raw: &[u8]) -> R<Self> {
        let mut r = laboratory::Cursor::new(raw);
        let completed_tail = raw.starts_with(COMPLETED_TAIL_BINDING_MAGIC);
        let fresh_work = completed_tail || raw.starts_with(RECOVERY_FRESH_BINDING_MAGIC);
        let recovery = fresh_work || raw.starts_with(RECOVERY_BINDING_MAGIC);
        r.tag(if completed_tail {
            COMPLETED_TAIL_BINDING_MAGIC
        } else if fresh_work {
            RECOVERY_FRESH_BINDING_MAGIC
        } else if recovery {
            RECOVERY_BINDING_MAGIC
        } else {
            BINDING_MAGIC
        })?;
        let stage = r.byte()?;
        let completed = u64::from_be_bytes(r.array()?);
        let receive = u64::from_be_bytes(r.array()?);
        let next = u64::from_be_bytes(r.array()?);
        let work = u64::from_be_bytes(r.array()?);
        let native_count =
            usize::try_from(u64::from_be_bytes(r.array()?)).map_err(|_| Error::Invalid)?;
        let mut hashes = [[0; 32]; 5];
        for hash in &mut hashes {
            *hash = r.array()?;
        }
        let recovery = if recovery {
            Some(RecoveryBinding::decode(&mut r)?)
        } else {
            None
        };
        r.end()?;
        // This work order consumes exactly one completion after retained18.
        // Any intervening debit must be adjudicated rather than guessed free.
        need(completed == 19 && work == 19 && (5..=w::MAX_TRANSACTIONS).contains(&native_count))?;
        need(match stage {
            1 => receive == 0 && next == completed + 1 && hashes[2] == ZERO,
            2 => receive == completed + 1 && next == receive + 1 && hashes[2] != ZERO,
            _ => false,
        })?;
        need([0, 1, 3, 4].iter().all(|i| hashes[*i] != ZERO))?;
        if let Some(binding) = &recovery {
            need(
                (if completed_tail {
                    binding.completed > 0 && binding.completed < binding.observation
                } else {
                    binding.observation < binding.completed
                }) && binding.completed < binding.attempt
                    && if stage == 1 {
                        binding.receive == 0
                    } else {
                        (if completed_tail {
                            binding.observation < binding.receive
                        } else {
                            binding.completed < binding.receive
                        }) && binding.receive < binding.attempt
                    },
            )?;
        }
        Ok(Self {
            stage,
            completed,
            receive,
            next,
            work,
            native_count,
            hashes,
            recovery,
            fresh_work,
        })
    }
    fn check_inputs(&self, root: &Path) -> R {
        if let Some(binding) = &self.recovery {
            binding.check_input(root)?;
        }
        let mut files = [
            root.join("control/rescue-provider-retained-02/original-opened"),
            root.join(format!(
                "scenario-gated-completion-{:02}/result.json",
                self.completed
            )),
            root.join(format!(
                "scenario-gated-receive-accounting-{:02}/result.json",
                self.receive
            )),
            root.join(format!("p/send/native-{}/committed", self.native_count)),
            root.join(format!(
                "s23-completion-{:02}/authenticated-receipt",
                self.work
            )),
        ];
        if let Some(binding) = &self.recovery {
            files[1] = root.join(format!(
                "scenario-gated-completion-recovery-{:04}/result.json",
                binding.completed
            ));
            if self.stage == 2 {
                files[2] = root.join(format!(
                    "scenario-gated-receive-accounting-recovery-{:04}/result.json",
                    binding.receive
                ));
            }
            if self.fresh_work {
                files[4] = self.completion_work(root)?.join("authenticated-receipt");
            }
        }
        for (index, path) in files.iter().enumerate() {
            if index != 2 || self.stage == 2 {
                need(
                    p::hash(
                        &bounded_file(path, input_bound(index)?)?,
                        &Metrics::default(),
                    ) == self.hashes[index],
                )?;
            }
        }
        need(
            bounded_file(&self.completion_work(root)?.join("complete"), 128)?
                == b"S23_PHASE_COMPLETE\n",
        )?;
        if self.stage == 2 {
            need(
                bounded_file(&root.join("s23-receive/complete"), 128)? == b"S23_PHASE_COMPLETE\n",
            )?;
        }
        Ok(())
    }
    fn completion_work(&self, root: &Path) -> R<PathBuf> {
        if self.fresh_work {
            let binding = self.recovery.as_ref().ok_or(Error::Invalid)?;
            Ok(root.join(format!(
                "scenario-gated-completion-recovery-{:04}/wallet-completion",
                binding.completed
            )))
        } else {
            Ok(root.join(format!("s23-completion-{:02}", self.work)))
        }
    }
}
fn hex_digest(raw: &str) -> R<[u8; 32]> {
    need(
        raw.len() == 64
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
    )?;
    let mut out = [0; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot =
            u8::from_str_radix(&raw[index * 2..index * 2 + 2], 16).map_err(|_| Error::Invalid)?;
    }
    Ok(out)
}

#[test]
#[ignore = "Explicit stopped original S23 post-submit tail capacity inspection; independent review and frozen artifact binding required"]
fn s23_current_tail_capacity_readonly() -> R {
    // Fixed context and original bootstrap inherited from the maintained probe.
    // Stage changes only the fresh diagnostic output leaf, never any input path.
    bind_zero_allocation_source()?;
    let index = std::env::var("CEC_S23_TAIL_CAPACITY_NEXT_INDEX").map_err(|_| Error::Invalid)?;
    need(matches!(index.as_str(), "20" | "21"))?;
    let digest = hex_digest(
        &std::env::var("CEC_S23_TAIL_CAPACITY_BINDING_SHA256").map_err(|_| Error::Invalid)?,
    )?;
    let root = Path::new(laboratory::PRIVATE_S23).join("rescue-01");
    let control = root.join("control");
    directory(&control)?;
    let _lock = capacity_lock(&control)?;
    let _tracking = track_inputs(&root)?;
    let record = recovery_record()?;
    let (binding_path, diagnostic) =
        capacity_paths(&control, index.parse().map_err(|_| Error::Invalid)?, record);
    let binding_raw = bounded_file(&binding_path, if record.is_some() { 4096 } else { 512 })?;
    need(p::hash(&binding_raw, &Metrics::default()) == digest)?;
    let binding = TailBinding::decode(&binding_raw)?;
    need(
        binding.next.to_string() == index && binding.recovery.as_ref().map(|v| v.record) == record,
    )?;
    binding.check_inputs(&root)?;
    io(fs::DirBuilder::new().mode(0o700).create(&diagnostic))?;
    let original = bounded_file(
        &control.join("rescue-provider-retained-02/original-opened"),
        s23_bootstrap::MAX_BYTES as u64,
    )?;
    let bootstrap = s23_bootstrap::Bootstrap::decode(&original)?;
    let (pair, recipient, catalogs) = all_catalogs(bootstrap.original_kit())?;
    let before = ["sa", "ra", "sb", "rb"]
        .map(|name| fingerprint(&root.join("p").join(name).join("db")))
        .into_iter()
        .collect::<R<Vec<_>>>()?;
    let history = fixed_history(&root, &pair, binding.native_count, false)?;
    let terminal = history.last().ok_or(Error::Invalid)?;
    let now = counter(&bounded_file(&root.join("clock"), 8)?)?;
    need(now > 0)?;

    // A marker is only a stopped-phase precondition; all current/certificate,
    // catalog, receipt, closure and counter checks below remain mandatory.
    for (slot, name) in ["sa", "ra", "sb", "rb"].iter().enumerate() {
        let domain = slot / 2;
        let sender = slot % 2 == 0;
        let service = root.join("p").join(name);
        directory(&service)?;
        let config = bounded_file(&service.join("config"), j::MAX_CONFIG12 as u64)?;
        let e = &catalogs[slot];
        let out = inspect_with(&service.join("db"), &diagnostic.join(name), |db| {
            if !sender {
                let head = exact(db, b"H\x01", 40)?;
                eprintln!(
                    "S23_TAIL_RECIPIENT_DIAGNOSTIC namespace_slot={} catalog_events={} catalog_anchor_matches={} publication_config_present={} publication_state_present={} publication_counts_present={} three_put_grants_authenticated={}",
                    slot,
                    counter(&head[..8])?,
                    u8::from(head[8..] == e.anchor(&Metrics::default())),
                    u8::from(row(db, b"v\x01", 65536)?.is_some()),
                    u8::from(row(db, b"w\x01", 65536)?.is_some()),
                    u8::from(row(db, b"h\x01", 65536)?.is_some()),
                    u8::from(grant_plans(&config, e).is_ok())
                );
            }
            eprintln!("S23_TAIL_ORACLE_STAGE namespace_slot={slot} stage=VISIBLE_MATERIAL");
            let material = visible_material(db, e)?;
            eprintln!("S23_TAIL_ORACLE_STAGE namespace_slot={slot} stage=CAPACITY_PROJECT");
            let binding = if sender {
                Some((&terminal.statement, terminal))
            } else {
                None
            };
            let out = capacity_project(
                db,
                e,
                &config,
                &material,
                if sender { &pair } else { &recipient },
                binding,
                domain,
            )?;
            if sender {
                publication_totals(db, &pair, &history, domain)?;
                checked_closure(&terminal.statement, domain, &material, e, now)?;
                // The native5 frozen closure is a strict retained dependency;
                // fixed_history authenticates its exact descendant chain first.
                checked_closure(&history[4].statement, domain, &material, e, now)?;
                projected_fence(&out, &terminal.statement, domain, now)?;
            }
            Ok(out)
        })?;
        let (events, completion, spend) = if sender {
            projected_fence(&out, &terminal.statement, domain, now)?
        } else {
            (out.events, out.accounting[9], out.accounting[8])
        };
        println!(
            "S23_TAIL_CAPACITY namespace_slot={} domain={} sender={} visible_view_only=1 db_bytes_unchanged=1 historical_coverage_known=0 future_admission_proven=0 reservations={} unmaterialized={} expired={} stage_objects={} stage_bytes={} sets={} members={} protected_bytes={} prepaid_spent={} catalog_events={} objects={} bytes={} publication_transactions={} publication_members_held={} publication_bytes_held={} completion_occupancy={} projected_events={} projected_completion_occupancy={} projected_prepaid_spend={} recipient_additional_capacity_projection=0",
            slot,
            domain,
            u8::from(sender),
            out.accounting[0],
            out.accounting[1],
            out.accounting[12],
            out.accounting[1] + out.accounting[3],
            out.accounting[2] + out.accounting[4],
            out.accounting[5],
            out.accounting[6],
            out.accounting[7],
            out.accounting[8],
            out.events,
            out.objects,
            out.bytes,
            out.publication[3],
            out.publication[1],
            out.publication[2],
            out.accounting[9] + out.publication[3],
            events,
            completion,
            spend
        );
        println!(
            "S23_TAIL_LIMITS namespace_slot={} reservations={} stage_objects={} stage_bytes={} sets={} members={} protected_bytes={} prepaid={} completion_records={} publication_transactions={} catalog_events={} objects={} bytes={} completion_objects_reserved={} completion_bytes_reserved={}",
            slot,
            out.policy.lifetime_reservations,
            out.policy.stage_objects,
            out.policy.stage_bytes,
            out.policy.protected_sets,
            out.policy.protected_members,
            out.policy.protected_bytes,
            out.policy.prepaid,
            out.policy.completion_records,
            w::MAX_TRANSACTIONS,
            c::maximum_events(&out.policy)?,
            out.limits.objects,
            out.limits.bytes,
            out.policy.completion_objects,
            out.policy.completion_bytes
        );
        for (index, (objects, bytes, object_limit, byte_limit)) in out.grants.iter().enumerate() {
            println!(
                "S23_TAIL_GRANT namespace_slot={} index={} objects={} bytes={} object_limit={} byte_limit={}",
                slot, index, objects, bytes, object_limit, byte_limit
            );
        }
    }
    for (index, name) in ["sa", "ra", "sb", "rb"].iter().enumerate() {
        need(before[index] == fingerprint(&root.join("p").join(name).join("db"))?)?;
    }
    need(bounded_file(&root.join("clock"), 8)? == now.to_be_bytes())?;
    binding.check_inputs(&root)?;
    need(bounded_file(&binding_path, if record.is_some() { 4096 } else { 512 })? == binding_raw)?;
    let databases = ["sa", "ra", "sb", "rb"]
        .iter()
        .zip(before.iter())
        .map(|(name, files)| (*name, files.clone()))
        .collect::<Vec<_>>();
    write_read_set(&diagnostic, binding.next, digest, &databases)?;
    println!(
        "S23_TAIL_CAPACITY_READONLY PASS authenticated_visible_prefix=true current_certificate=true frozen_native5_closure=true counter_projection_only=true native_replay=NOT_RUN future_writer_admission=NOT_PROVEN"
    );
    Ok(())
}

// Binding for the exact source path audited for zero additional recipient provider
// allocations. External retained phase/artifact bindings remain mandatory; this
// assertion alone does not prove execution of receive or native financial gates.
// The private7 revision adds an enrolled publication reopen and factors exact
// completion evidence; receive() and its adapter path are unchanged. Pending7
// publication work remains separately projected by the successor capacity mode.
fn bind_zero_allocation_source() -> R {
    need(
        p::hash(
            include_bytes!("../../../crates/cec-wallet/src/pndr_s23_transport.rs"),
            &Metrics::default(),
        ) == [
            127, 131, 153, 162, 241, 17, 14, 83, 192, 166, 225, 20, 224, 46, 216, 108, 133, 94, 77,
            4, 173, 219, 116, 49, 158, 243, 141, 74, 27, 101, 46, 78,
        ],
    )?;
    need(
        p::hash(
            include_bytes!("../../../crates/cec-wallet/src/pndr_s18_local_network.rs"),
            &Metrics::default(),
        ) == [
            93, 169, 105, 17, 196, 162, 130, 156, 243, 221, 49, 33, 228, 206, 36, 186, 188, 23,
            145, 242, 160, 224, 232, 210, 91, 250, 185, 80, 60, 238, 228, 34,
        ],
    )?;
    Ok(())
}

// A finite stopped-state admission oracle. Exact retained candidate operations
// reuse their original requests. Only source-defined subsequent work is bounded.
const PRECOMPLETION_MAGIC: &[u8] = b"PNDRS23PCAP\x01";
const RECOVERY_PRECOMPLETION_MAGIC: &[u8] = b"PNDRS23PCAP\x02";
const SUCCESSOR_PRECOMPLETION_MAGIC: &[u8] = b"PNDRS23PCAP\x03";
struct PrecompletionBinding {
    observation: PathBuf,
    hashes: [[u8; 32]; 10],
    recovery: Option<RecoveryBinding>,
    successor: bool,
    selected_hashes: Option<[[u8; 32]; 3]>,
}
impl PrecompletionBinding {
    fn decode(raw: &[u8], root: &Path) -> R<Self> {
        let mut r = laboratory::Cursor::new(raw);
        let successor = raw.starts_with(SUCCESSOR_PRECOMPLETION_MAGIC);
        let recovery = successor || raw.starts_with(RECOVERY_PRECOMPLETION_MAGIC);
        r.tag(if successor {
            SUCCESSOR_PRECOMPLETION_MAGIC
        } else if recovery {
            RECOVERY_PRECOMPLETION_MAGIC
        } else {
            PRECOMPLETION_MAGIC
        })?;
        need(u64::from_be_bytes(r.array()?) == 19)?;
        let observation = r.path()?;
        need(
            observation.is_absolute()
                && (recovery || observation.starts_with(root.join("control")))
                && observation.components().all(|p| {
                    matches!(
                        p,
                        std::path::Component::RootDir | std::path::Component::Normal(_)
                    )
                }),
        )?;
        let mut hashes = [[0; 32]; 10];
        for hash in &mut hashes {
            *hash = r.array()?;
            need(*hash != ZERO)?;
        }
        let selected_hashes = if successor {
            let mut selected = [[0; 32]; 3];
            for hash in &mut selected {
                *hash = r.array()?;
                need(*hash != ZERO)?;
            }
            Some(selected)
        } else {
            None
        };
        let recovery = if recovery {
            let binding = RecoveryBinding::decode(&mut r)?;
            need(
                binding.completed == 0
                    && binding.receive == 0
                    && observation.starts_with(root.join(format!(
                        "scenario-gated-recovery-observation-recovery-{:04}",
                        binding.observation
                    ))),
            )?;
            Some(binding)
        } else {
            None
        };
        r.end()?;
        Ok(Self {
            observation,
            hashes,
            recovery,
            successor,
            selected_hashes,
        })
    }
    fn check_inputs(&self, root: &Path) -> R {
        if let Some(binding) = &self.recovery {
            binding.check_input(root)?;
        }
        directory(&self.observation)?;
        let dir = root.join(format!("p/send/native-{}", self.current_ordinal() + 1));
        let files = [
            (
                root.join("control/rescue-provider-retained-02/original-opened"),
                s23_bootstrap::MAX_BYTES as u64,
            ),
            (self.observation.join("result.json"), 65536),
            (
                self.observation.join("authenticated-current"),
                w::Capacity::S18LabV1.max_body() as u64,
            ),
            (
                root.join(format!(
                    "p/send/native-{}/committed",
                    self.current_ordinal()
                )),
                w::Capacity::S18LabV1.max_body() as u64,
            ),
            (
                dir.join("statement"),
                w::Capacity::S18LabV1.max_statement() as u64,
            ),
            (dir.join("descriptor"), 24576),
            (dir.join("archive"), 4 * 1024 * 1024),
            (
                dir.join("control-restored"),
                w::Capacity::S18LabV1.max_statement() as u64,
            ),
        ];
        for (index, (path, bound)) in files.iter().enumerate() {
            need(p::hash(&bounded_file(path, *bound)?, &Metrics::default()) == self.hashes[index])?;
        }
        if let Some(hashes) = self.selected_hashes {
            let current = root.join("p/send/native-6");
            for ((name, bound), hash) in [
                ("statement", 51200),
                ("descriptor", 24576),
                ("archive", 4 * 1024 * 1024),
            ]
            .into_iter()
            .zip(hashes)
            {
                need(
                    p::hash(
                        &bounded_file(&current.join(name), bound)?,
                        &Metrics::default(),
                    ) == hash,
                )?;
            }
        }
        Ok(())
    }
    fn current_ordinal(&self) -> usize {
        if self.successor {
            6
        } else {
            5
        }
    }
}
fn hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}
fn observed_parent(binding: &PrecompletionBinding, pair: &w::Pair, current: &v::Transaction) -> R {
    let live = certificate(&binding.observation.join("authenticated-current"), pair)?;
    need(live.statement == current.statement)?;
    let expected = format!(
        concat!(
            "{{\"schema\":\"cec-pndr-s23-provider-observation-v1\",\"status\":\"PASS\",",
            "\"current_attempted\":2,\"observe_attempted\":2,\"current_returned\":2,\"observe_returned\":2,",
            "\"selected_entry\":0,\"branch\":\"SELECTED_PARENT\",\"pair\":\"{}\",\"generation\":{},\"session\":\"{}\",",
            "\"selected_statement_sha256\":\"{}\",\"workorder_sha256\":\"{}\",\"runtime_sha256\":\"{}\",",
            "\"certificate_shared\":true,\"snapshots_authenticated\":true,\"contiguous_floors\":true,\"pending_zero\":true,\"ready\":true,",
            "\"wallet_open\":0,\"authority_attach\":0,\"provider_mutations\":0,\"native_roles\":0,\"application_retries\":0}}\n"
        ),
        hex(&wire(pair.identity())?),
        current.statement.generation,
        hex(&current.statement.session),
        hex(&p::hash(
            &wire(current.statement.encode())?,
            &Metrics::default()
        )),
        hex(&binding.hashes[8]),
        hex(&binding.hashes[9])
    );
    need(bounded_file(&binding.observation.join("result.json"), 65536)? == expected.as_bytes())
}
fn optional_file(path: &Path, maximum: u64) -> R<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(_) => bounded_file(path, maximum).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            remember_special(path, u64::MAX, ZERO)?;
            Ok(None)
        }
        Err(_) => Err(Error::StorageUnavailable),
    }
}
struct GrantPlan {
    put: p::Id,
    sponsor: p::Id,
    max_object: u32,
}
fn grant_plans(config: &[u8], e: &c::Enrollment) -> R<Vec<GrantPlan>> {
    let m = Metrics::default();
    need(p::hash(config, &m) == *e.config_digest())?;
    let (base11, _) = j::config_sections(config)?;
    let (base, funding, _) = c::config_sections(base11)?;
    let (capacity, offset) = store::namespace_config_capacity(base)?;
    need(capacity == w::Capacity::S18LabV1)?;
    let mut r = laboratory::Cursor::new(&base[offset..]);
    need(
        r.array::<32>()? == *e.pin().network()
            && r.array::<32>()? == *e.namespace()
            && r.array::<32>()? == *e.pin().public_key(),
    )?;
    let limits = Limits {
        objects: u32::from_be_bytes(r.array()?),
        bytes: u64::from_be_bytes(r.array()?),
    };
    let count = usize::from(r.byte()?);
    need((2..=8).contains(&count))?;
    let mut caps = Vec::new();
    for _ in 0..count {
        caps.push(p::Capability::parse_for_capacity(
            r.take(p::CAP_LEN)?,
            e.pin(),
            &m,
            capacity,
        )?);
    }
    r.end()?;
    let funded = a::FundedConfig::parse_with_pin(funding, e.pin(), &caps, limits, &m)?;
    let mut result = Vec::new();
    for cap in caps.iter().filter(|cap| cap.grant().right == 1) {
        let g = cap.grant();
        let sponsors = funded
            .permissions
            .iter()
            .filter(|p| p.fields().right == 2 && p.fields().stage == g.id)
            .collect::<Vec<_>>();
        need(g.namespace == *e.namespace() && sponsors.len() == 1)?;
        result.push(GrantPlan {
            put: g.id,
            sponsor: sponsors[0].fields().grant,
            max_object: g.max_object,
        });
    }
    need(result.len() == 3)?;
    Ok(result)
}
fn projection_valid(out: &CapacityProjection) -> R {
    validate_capacity_counts(
        out.accounting,
        out.accounting,
        out.publication,
        out.events,
        &out.policy,
        out.limits,
    )
}
fn new_object(out: &mut CapacityProjection, slot: usize, maximum: u32, length: u64) -> R {
    need(length > 0 && length <= u64::from(maximum))?;
    let grant = out.grants.get_mut(slot).ok_or(Error::Invalid)?;
    grant.0 = sum(&[grant.0, 1])?;
    grant.1 = sum(&[grant.1, length])?;
    need(grant.0 <= grant.2 && grant.1 <= grant.3)?;
    for index in [0, 3, 10] {
        out.accounting[index] = sum(&[out.accounting[index], 1])?;
    }
    for index in [4, 11] {
        out.accounting[index] = sum(&[out.accounting[index], length])?;
    }
    out.events = sum(&[out.events, 1])?;
    projection_valid(out)
}
fn new_protection(
    out: &mut CapacityProjection,
    lengths: &[u64],
    unprotected: &[u64],
    start: u64,
    now: u64,
) -> R {
    need(!lengths.is_empty() && lengths.len() <= 8 && start > 0 && start <= now)?;
    let until = sum(&[start, 80])?;
    need(
        now < out.policy.new_admission_until && now < until && until <= out.policy.max_funded_until,
    )?;
    let units = sum(&[
        1,
        lengths.len() as u64,
        sum(&lengths.iter().map(|n| n.div_ceil(1024)).collect::<Vec<_>>())?,
    ])?;
    out.accounting[3] = available(out.accounting[3], unprotected.len() as u64)?;
    out.accounting[4] = available(out.accounting[4], sum(unprotected)?)?;
    out.accounting[5] = sum(&[out.accounting[5], 1])?;
    out.accounting[6] = sum(&[out.accounting[6], lengths.len() as u64])?;
    out.accounting[7] = sum(&[out.accounting[7], sum(lengths)?])?;
    out.accounting[8] = sum(&[out.accounting[8], a::cost(units, start, until)?])?;
    out.events = sum(&[out.events, 1])?;
    projection_valid(out)
}
fn new_publication(out: &mut CapacityProjection, bytes: usize, lengths: &[u64]) -> R {
    need(
        bytes <= w::Capacity::S18LabV1.max_statement()
            && lengths.len() <= w::Capacity::S18LabV1.max_members(),
    )?;
    let cost = sum(&[
        1,
        (bytes as u64).div_ceil(1024),
        lengths.len() as u64,
        sum(&lengths.iter().map(|n| n.div_ceil(1024)).collect::<Vec<_>>())?,
    ])?;
    out.accounting[8] = sum(&[out.accounting[8], cost])?;
    out.publication[0] = sum(&[out.publication[0], cost])?;
    out.publication[3] = sum(&[out.publication[3], 1])?;
    projection_valid(out)
}
fn pending_identity(parent: &w::Statement, candidate: &w::Statement, successor: bool) -> R {
    need(
        candidate.kind == w::PUBLISH
            && candidate.pair == parent.pair
            && candidate.capacity == parent.capacity
            && candidate.generation == parent.generation
            && candidate.session == parent.session
            && candidate.native.parent == parent.native.head
            && candidate.native.command_kind == if successor { 1 } else { 2 },
    )?;
    if successor {
        need(
            parent.native.command_kind == 2
                && candidate.request != parent.request
                && candidate.native.head != parent.native.head
                && candidate.native.private_manifest != parent.native.private_manifest
                && candidate.native.public_record == parent.native.public_record
                && candidate.expected == [[0; 112]; 2]
                && candidate.next_session == ZERO
                && candidate.next_grants == [ZERO; 2],
        )?;
    }
    Ok(())
}
fn pending_owner_outcomes(root: &Path, dir: &Path) -> R {
    for (role, leaves) in [
        (2u8, vec!["descriptor", "archive", "capsule", "stream"]),
        (
            3,
            vec![
                "capsule",
                "stream",
                "restored-archive",
                "restored-descriptor",
            ],
        ),
        (4, vec!["intent", "control"]),
        (5, vec!["control", "control-restored"]),
    ] {
        let mut expected = b"PNDRS17A\x02".to_vec();
        expected.push(role);
        for path in [
            root.join("originals/owner-1/original"),
            root.join("originals/owner-1/original-recovery-backend"),
        ]
        .into_iter()
        .chain(leaves.iter().map(|leaf| dir.join(leaf)))
        {
            laboratory::blob(&mut expected, path.as_os_str().as_encoded_bytes())?;
        }
        need(
            bounded_file(&dir.join(format!("owner-{role}.request")), 8192)? == expected
                && bounded_file(&dir.join(format!("owner-{role}.stdout")), 128)?
                    == format!("S17_ARCHIVE_OWNER_COMPLETE={role}\n").as_bytes()
                && bounded_file(&dir.join(format!("owner-{role}.stderr")), 0)?.is_empty(),
        )?;
        let raw = bounded_file(&dir.join(format!("owner-{role}.exit")), 32)?;
        let mut exit = laboratory::Cursor::new(&raw);
        exit.tag(b"PNDR-CHILD-EXIT-v1\n")?;
        let status = i32::from_be_bytes(exit.array()?);
        let _elapsed = u64::from_be_bytes(exit.array()?);
        let timeout = exit.byte()?;
        exit.end()?;
        need(status == 0 && timeout == 0)?;
    }
    Ok(())
}
fn known_pending_plan(
    db: &rocksdb::DB,
    out: &mut CapacityProjection,
    root: &Path,
    pair: &w::Pair,
    e: &c::Enrollment,
    grants: &[GrantPlan],
    parent: &w::Statement,
    candidate: &w::Statement,
    material: &[u8],
    domain: usize,
    now: u64,
    successor: bool,
) -> R<(u64, u64)> {
    pending_identity(parent, candidate, successor)?;
    let dir = root.join(if successor {
        "p/send/native-7"
    } else {
        "p/send/native-6"
    });
    if successor {
        pending_owner_outcomes(root, &dir)?;
        need(certificate(&dir.join("parent-committed"), pair)?.statement == *parent)?;
        let writer_raw = bounded_file(&dir.join(format!("writer-{domain}")), j::CAP_LEN12 as u64)?;
        let writer = j::Capability12::parse(&writer_raw, e.pin(), &Metrics::default())?;
        let fields = writer.fields();
        need(
            fields.namespace == *e.namespace()
                && fields.account == *e.account()
                && fields.policy == *e.policy()
                && fields.right == j::WRITER
                && fields.generation == candidate.generation
                && fields.session == candidate.session
                && exact(db, b"g\x01", j::CAP_LEN12)? == writer_raw,
        )?;
        need(
            bounded_file(&dir.join("restored-descriptor"), 24576)?
                == bounded_file(&dir.join("descriptor"), 24576)?
                && bounded_file(&dir.join("restored-archive"), 4 * 1024 * 1024)?
                    == bounded_file(&dir.join("archive"), 4 * 1024 * 1024)?,
        )?;
    }
    let raw_binding = bounded_file(&dir.join("native-binding"), w::NATIVE_BINDING_BYTES as u64)?;
    need(wire(w::NativeBinding::parse(&raw_binding))? == candidate.native)?;
    need(bounded_file(&dir.join("publication-request"), 32)?.as_slice() == candidate.request)?;
    let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    command.extend(candidate.native.parent);
    command.extend(candidate.native.private_manifest);
    command.extend(candidate.native.public_record);
    command.push(candidate.native.command_kind);
    need(p::hash(&command, &Metrics::default()) == candidate.native.command)?;
    let descriptor = bounded_file(&dir.join("descriptor"), 24576)?;
    let mut decoded = laboratory::Cursor::new(&descriptor);
    decoded.tag(b"P4-JOINT-DATA-v1\0")?;
    need(decoded.array::<160>()? == pair.original)?;
    decoded.array::<8>()?;
    need(u64::from_be_bytes(decoded.array()?) > 0)?;
    decoded.array::<32>()?;
    let head = decoded.blob(4096)?;
    need(!head.is_empty() && p::hash(head, &Metrics::default()) == candidate.native.head)?;
    need(!decoded.blob(256)?.is_empty())?;
    decoded.array::<32>()?;
    decoded.array::<32>()?;
    need(decoded.array::<32>()? == candidate.native.archive_digest)?;
    decoded.array::<8>()?;
    need(u64::from_be_bytes(decoded.array()?) == candidate.native.archive_length)?;
    decoded.end()?;
    let archive = bounded_file(&dir.join("archive"), 4 * 1024 * 1024)?;
    need(
        archive.len() as u64 == candidate.native.archive_length
            && p::hash(&archive, &Metrics::default()) == candidate.native.archive_digest,
    )?;
    let intent = bounded_file(
        &dir.join("intent"),
        candidate.capacity.max_statement() as u64,
    )?;
    need(
        bounded_file(
            &dir.join("control-restored"),
            candidate.capacity.max_statement() as u64,
        )? == intent
            && wire(
                wire(w::Intent::parse_for_capacity(&intent, candidate.capacity))?
                    .finish(candidate.intents),
            )? == *candidate,
    )?;
    need(optional_file(&dir.join("committed"), candidate.capacity.max_body() as u64)?.is_none())?;
    let capsule = bounded_file(&dir.join("capsule"), 5623)?;
    let stream = bounded_file(&dir.join("stream"), 1_500_000)?;
    need(!capsule.is_empty() && !stream.is_empty())?;
    let mut blobs = vec![capsule];
    blobs.extend(stream.chunks(65536).map(<[u8]>::to_vec));
    let archive_count = blobs.len();
    let control = bounded_file(&dir.join("control"), 61129)?;
    need(!control.is_empty())?;
    blobs.push(control);
    let slot_bytes = bounded_file(&dir.join(format!("archive-slot-{domain}")), 1)?;
    need(slot_bytes.len() == 1 && slot_bytes[0] < 2)?;
    let slot = usize::from(slot_bytes[0]);
    let (receipts, sets) = catalog_material(material, e)?;
    let mut protected = sets
        .iter()
        .flat_map(|s| s.fields().members.iter().map(|m| m.object))
        .collect::<BTreeSet<_>>();
    let mut additions = Vec::new();
    let mut requests = BTreeSet::new();
    let mut missing = 0;
    for (index, bytes) in blobs.iter().enumerate() {
        let ordinal = if index == archive_count { 127 } else { index };
        let grant = if ordinal == 127 { 2 } else { slot };
        let request: p::Id = bounded_file(&dir.join(format!("request-{domain}-{ordinal:02}")), 32)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        need(request != ZERO && requests.insert(request))?;
        let association = a::Association {
            object: request,
            length: u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?,
            digest: p::hash(bytes, &Metrics::default()),
            grant: grants[grant].put,
            generation: 1,
            request,
        };
        let saved = optional_file(
            &dir.join(format!("receipt-{domain}-{ordinal:02}")),
            p::RECEIPT_LEN as u64,
        )?;
        if let Some(receipt) = receipts.iter().find(|r| r.fields().put_request == request) {
            need(
                a::Association::from_receipt(receipt) == association
                    && (if successor {
                        saved.as_deref().is_none_or(|raw| raw == receipt.bytes())
                    } else {
                        saved.as_deref() == Some(receipt.bytes())
                    }),
            )?;
            receipt.verify_bytes(bytes, &Metrics::default())?;
            if successor {
                let ticket = exact(
                    db,
                    &ids_key(b'V', &[&grants[grant].put, &request]),
                    a::TICKET_LEN + 16,
                )?;
                let ticket =
                    a::Ticket::parse(&ticket[..a::TICKET_LEN], e.pin(), &Metrics::default())?;
                need(
                    counter(&bounded_file(
                        &dir.join(format!("admission-{domain}-{ordinal:02}")),
                        8,
                    )?)? == ticket.fields().admitted_at,
                )?;
            }
        } else {
            need(saved.is_none())?; // Never debit a lost historical receipt again.
            let admitted = counter(&bounded_file(
                &dir.join(format!("admission-{domain}-{ordinal:02}")),
                8,
            )?)?;
            let expires = sum(&[admitted, 40])?;
            need(
                admitted > 0
                    && admitted <= now
                    && now < expires
                    && expires <= out.policy.new_admission_until,
            )?;
            missing += 1;
        }
        additions.push((
            association,
            grant,
            receipts.iter().any(|r| r.fields().put_request == request),
        ));
    }
    let expected_members = parent.closure[domain]
        .members
        .iter()
        .copied()
        .chain(
            additions
                .iter()
                .map(|(a, _, _)| association_bytes(a))
                .collect::<R<Vec<_>>>()?,
        )
        .collect::<Vec<_>>();
    need(
        candidate.closure[domain].members == expected_members
            && candidate.closure[domain].root == association_bytes(&additions[0].0)?
            && candidate.intents[domain] == association_bytes(&additions[archive_count].0)?
            && candidate.closure[domain].sets.len()
                == parent.closure[domain].sets.len() + archive_count.div_ceil(8) + 1
            && candidate.closure[domain].sets[..parent.closure[domain].sets.len()]
                == parent.closure[domain].sets,
    )?;
    let mut new_sets = 0;
    for (batch_index, (batch, chunk)) in additions[..archive_count]
        .chunks(8)
        .enumerate()
        .map(|(i, c)| (i, (i, c)))
        .chain(std::iter::once((
            archive_count.div_ceil(8),
            (127, &additions[archive_count..]),
        )))
    {
        for (member, grant, exists) in chunk {
            if !exists {
                new_object(
                    out,
                    *grant,
                    grants[*grant].max_object,
                    u64::from(member.length),
                )?;
            }
        }
        let request: p::Id = bounded_file(&dir.join(format!("set-{domain}-{batch}")), 32)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        need(request != ZERO)?;
        let grant = chunk[0].1;
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&grants[grant].sponsor);
        reference[32..].copy_from_slice(&request);
        need(
            candidate.closure[domain].sets[parent.closure[domain].sets.len() + batch_index]
                == reference,
        )?;
        let time = counter(&bounded_file(
            &dir.join(format!("set-time-{domain}-{batch}")),
            8,
        )?)?;
        let mut members = chunk.iter().map(|(a, _, _)| a.clone()).collect::<Vec<_>>();
        members.sort_by_key(|m| m.object);
        let units = a::set_units(&members)?;
        let fields = a::ProtectedFields {
            namespace: *e.namespace(),
            account: *e.account(),
            policy: *e.policy(),
            original_grant: grants[grant].sponsor,
            original_request: request,
            operation_grant: grants[grant].sponsor,
            operation_request: request,
            previous: ZERO,
            generation: 1,
            admitted_at: time,
            recorded_at: time,
            until: sum(&[time, 80])?,
            charge: a::cost(units, time, sum(&[time, 80])?)?,
            units,
            step: 0,
            members,
        };
        let expected = fields.expected_body(e.pin())?;
        if let Some(saved) = optional_file(
            &dir.join(format!("expected-{domain}-{batch}")),
            a::MAX_PROTECTED as u64,
        )? {
            need(saved == expected)?;
        }
        let stored = row(
            db,
            &ids_key(b'P', &[&grants[grant].sponsor, &request]),
            a::MAX_PROTECTED,
        )?;
        let local = optional_file(
            &dir.join(format!("protected-{domain}-{batch}")),
            a::MAX_PROTECTED as u64,
        )?;
        if let Some(raw) = stored {
            let saved =
                a::Protected::verify_saved_body(&raw, e.pin(), &expected, &Metrics::default())?;
            saved.current_at(now)?;
            if let Some(local) = local {
                need(local == raw)?;
            }
            need(sets.iter().any(|p| p.bytes() == raw))?;
        } else {
            need(local.is_none())?;
            let lengths = chunk
                .iter()
                .map(|(m, _, _)| u64::from(m.length))
                .collect::<Vec<_>>();
            let unprotected = chunk
                .iter()
                .filter(|(m, _, _)| !protected.contains(&m.object))
                .map(|(m, _, _)| u64::from(m.length))
                .collect::<Vec<_>>();
            new_protection(out, &lengths, &unprotected, time, now)?;
            new_sets += 1;
        }
        for (m, _, _) in chunk {
            protected.insert(m.object);
        }
    }
    let lengths = candidate.closure[domain]
        .members
        .iter()
        .map(|m| association_from_wire(m).map(|a| u64::from(a.length)))
        .collect::<R<Vec<_>>>()?;
    new_publication(out, wire(candidate.encode())?.len(), &lengths)?;
    Ok((missing, new_sets))
}
fn remaining_source_work(
    out: &mut CapacityProjection,
    current: &w::Statement,
    grants: &[GrantPlan],
    domain: usize,
    now: u64,
) -> R {
    need(
        domain < 2
            && grants.len() == 3
            && now > 0
            && now < out.policy.new_admission_until
            && sum(&[now, 80])? <= out.policy.max_funded_until,
    )?;
    // Exact maximum workload admitted by Driver::native_publish S18 class:
    // capsule5623 + stream1_500_000, split65536, protect chunks8, control61129.
    // These are sufficient bounds; failing a maximum bound never grants admission.
    let mut archive = vec![5623u64];
    let mut left = 1_500_000u64;
    while left > 0 {
        let length = left.min(65536);
        archive.push(length);
        left -= length;
    }
    need(archive.len() == 24 && sum(&archive)? == 1_505_623)?;
    let slot = [1usize, 0]
        .into_iter()
        .find(|slot| {
            let g = out.grants[*slot];
            grants[*slot].max_object >= 65536
                && g.0
                    .checked_add(archive.len() as u64)
                    .is_some_and(|v| v <= g.2)
                && g.1.checked_add(1_505_623).is_some_and(|v| v <= g.3)
        })
        .ok_or(Error::Invalid)?;
    need(grants[2].max_object >= 61129)?;
    for chunk in archive.chunks(8) {
        for length in chunk {
            new_object(out, slot, grants[slot].max_object, *length)?;
        }
        new_protection(out, chunk, chunk, now, now)?;
    }
    new_object(out, 2, grants[2].max_object, 61129)?;
    new_protection(out, &[61129], &[61129], now, now)?;
    let mut lengths = current.closure[domain]
        .members
        .iter()
        .map(|m| association_from_wire(m).map(|a| u64::from(a.length)))
        .collect::<R<Vec<_>>>()?;
    lengths.extend(&archive);
    lengths.push(61129);
    let terminal_sets = current.closure[domain]
        .sets
        .len()
        .checked_add(4)
        .ok_or(Error::Invalid)?;
    need(terminal_sets <= current.capacity.max_sets())?;
    let terminal_statement = wire(current.encode())?
        .len()
        .checked_add(2 * (25 * 140 + 4 * 64))
        .ok_or(Error::Invalid)?;
    new_publication(out, terminal_statement, &lengths)?;
    remaining_tail_work(
        out,
        current,
        grants,
        domain,
        now,
        lengths,
        terminal_sets,
        terminal_statement,
    )
}
fn remaining_tail_work(
    out: &mut CapacityProjection,
    current: &w::Statement,
    grants: &[GrantPlan],
    domain: usize,
    now: u64,
    mut lengths: Vec<u64>,
    terminal_sets: usize,
    terminal_statement: usize,
) -> R {
    need(domain < 2 && grants.len() == 3 && grants[2].max_object >= 61129)?;
    // Required cold fence adds one funded control in EACH domain. The separate
    // receive/accounting path allocates no provider objects (source hash guard).
    new_object(out, 2, grants[2].max_object, 61129)?;
    new_protection(out, &[61129], &[61129], now, now)?;
    lengths.push(61129);
    need(
        terminal_sets
            .checked_add(1)
            .is_some_and(|n| n <= current.capacity.max_sets()),
    )?;
    new_publication(
        out,
        terminal_statement
            .checked_add(2 * (140 + 64))
            .ok_or(Error::Invalid)?,
        &lengths,
    )?;
    if domain == 0 {
        out.accounting[8] = sum(&[out.accounting[8], 2])?;
        out.publication[0] = sum(&[out.publication[0], 2])?;
        out.publication[3] = sum(&[out.publication[3], 1])?;
        projection_valid(out)?;
    }
    Ok(())
}

#[test]
#[ignore = "Explicit stopped post-observer native5/native6 precompletion capacity oracle; exact binding and review required"]
fn s23_precompletion_capacity_readonly() -> R {
    bind_zero_allocation_source()?;
    bind_remaining_work_source()?;
    let root = Path::new(laboratory::PRIVATE_S23).join("rescue-01");
    let control = root.join("control");
    directory(&control)?;
    let _lock = capacity_lock(&control)?;
    let _tracking = track_inputs(&root)?;
    let record = recovery_record()?;
    let (binding_path, diagnostic) = capacity_paths(&control, 19, record);
    let raw = bounded_file(&binding_path, 4096)?;
    let hash = hex_digest(
        &std::env::var("CEC_S23_PRECOMPLETION_BINDING_SHA256").map_err(|_| Error::Invalid)?,
    )?;
    need(p::hash(&raw, &Metrics::default()) == hash)?;
    let binding = PrecompletionBinding::decode(&raw, &root)?;
    need(binding.recovery.as_ref().map(|v| v.record) == record)?;
    binding.check_inputs(&root)?;
    let bootstrap = s23_bootstrap::Bootstrap::decode(&bounded_file(
        &control.join("rescue-provider-retained-02/original-opened"),
        s23_bootstrap::MAX_BYTES as u64,
    )?)?;
    let (pair, _, catalogs) = all_catalogs(bootstrap.original_kit())?;
    eprintln!("S23_PRECOMPLETION_STAGE stage=RETAINED_HISTORY_METADATA");
    let ordinal = binding.current_ordinal();
    let history = fixed_history(&root, &pair, ordinal, true)?;
    let current = history.last().ok_or(Error::Invalid)?;
    if binding.successor {
        need(
            bounded_file(&root.join("p/send/native-6/statement"), 51200)?
                == wire(current.statement.encode())?,
        )?;
    }
    observed_parent(&binding, &pair, current)?;
    need(
        certificate(
            &root.join(format!("p/send/native-{}/parent-committed", ordinal + 1)),
            &pair,
        )?
        .statement
            == current.statement,
    )?;
    let candidate = wire(w::Statement::parse_for_capacity(
        &bounded_file(
            &root.join(format!("p/send/native-{}/statement", ordinal + 1)),
            pair.capacity.max_statement() as u64,
        )?,
        pair.capacity,
    ))?;
    let now = counter(&bounded_file(&root.join("clock"), 8)?)?;
    need(now > 0)?;
    let before = ["sa", "sb"]
        .map(|n| fingerprint(&root.join("p").join(n).join("db")))
        .into_iter()
        .collect::<R<Vec<_>>>()?;
    io(fs::DirBuilder::new().mode(0o700).create(&diagnostic))?;
    for (domain, name) in ["sa", "sb"].iter().enumerate() {
        let service = root.join("p").join(name);
        let config = bounded_file(&service.join("config"), j::MAX_CONFIG12 as u64)?;
        let e = &catalogs[domain * 2];
        inspect_with(&service.join("db"), &diagnostic.join(name), |db| {
            let material = visible_material(db, e)?;
            eprintln!("S23_PRECOMPLETION_STAGE domain={domain} stage=CURRENT_LEDGER");
            let mut out = capacity_project(
                db,
                e,
                &config,
                &material,
                &pair,
                Some((&current.statement, current)),
                domain,
            )?;
            publication_totals(db, &pair, &history, domain)?;
            checked_closure(&current.statement, domain, &material, e, now)?;
            let projection = project(db, &pair, &candidate, domain)?;
            need(
                !projection.present
                    && projection.phases == 0
                    && !projection.committed
                    && !projection.head_matches
                    && !projection.publication_matches
                    && !projection.pending_matches
                    && projection.record_ids == [ZERO; 5]
                    && row(db, &key(b'i', &candidate.request), 32)?.is_none(),
            )?;
            let initial = out.clone();
            let grants = grant_plans(&config, e)?;
            eprintln!("S23_PRECOMPLETION_STAGE domain={domain} stage=EXACT_CANDIDATE_PLAN");
            let (missing, sets) = known_pending_plan(
                db,
                &mut out,
                &root,
                &pair,
                e,
                &grants,
                &current.statement,
                &candidate,
                &material,
                domain,
                now,
                binding.successor,
            )?;
            eprintln!("S23_PRECOMPLETION_STAGE domain={domain} stage=REMAINING_SOURCE_WORK");
            if binding.successor {
                let lengths = candidate.closure[domain]
                    .members
                    .iter()
                    .map(|raw| association_from_wire(raw).map(|m| u64::from(m.length)))
                    .collect::<R<Vec<_>>>()?;
                remaining_tail_work(
                    &mut out,
                    &candidate,
                    &grants,
                    domain,
                    now,
                    lengths,
                    candidate.closure[domain].sets.len(),
                    wire(candidate.encode())?.len(),
                )?;
            } else {
                remaining_source_work(&mut out, &candidate, &grants, domain, now)?;
            }
            let candidate_label = if binding.successor {
                "current6_certificate=1 pending7_kind1=1"
            } else {
                "current5_certificate=1 uncommitted6=1"
            };
            println!(
                "S23_PRECOMPLETION_CAPACITY domain={} visible_view_only=1 db_bytes_unchanged=1 {} exact_retained_requests=1 reserved_work_reused_once=1 candidate_missing_objects={} candidate_missing_sets={} baseline_reservations={} projected_reservations={} baseline_events={} projected_events={} baseline_spent={} projected_spent={} projected_sets={} projected_members={} projected_bytes={} projected_publications={} completion_and_tails_capacity=1 future_admission_proven=0 native_replay_verified=0",
                domain,
                candidate_label,
                missing,
                sets,
                initial.accounting[0],
                out.accounting[0],
                initial.events,
                out.events,
                initial.accounting[8],
                out.accounting[8],
                out.accounting[5],
                out.accounting[6],
                out.accounting[7],
                out.publication[3]
            );
            Ok(())
        })?;
    }
    for (domain, name) in ["sa", "sb"].iter().enumerate() {
        need(before[domain] == fingerprint(&root.join("p").join(name).join("db"))?)?;
    }
    need(bounded_file(&root.join("clock"), 8)? == now.to_be_bytes())?;
    binding.check_inputs(&root)?;
    need(bounded_file(&binding_path, 4096)? == raw)?;
    let databases = ["sa", "sb"]
        .iter()
        .zip(before.iter())
        .map(|(name, files)| (*name, files.clone()))
        .collect::<Vec<_>>();
    write_read_set(&diagnostic, 19, hash, &databases)?;
    println!(
        "S23_PRECOMPLETION_CAPACITY_READONLY PASS {}=true authenticated_visible_prefix=true candidate_delta_exact=true reserved_work_reused_once=true remaining_workload_source_bound=true completion_and_tails_capacity=true native_replay=NOT_RUN future_writer_admission=NOT_PROVEN monetary_acceptance=NOT_RUN",
        if binding.successor {
            "current6_pending7_kind1"
        } else {
            "current5_uncommitted6"
        }
    );
    Ok(())
}

#[cfg(test)]
mod controls {
    use super::*;

    #[test]
    fn capacity_source_bindings_cover_zero_allocation_and_remaining_work() -> R {
        // Exercise both production pre-DB guards in the ordinary focused suite;
        // a stale receive pin must not hide behind the ignored original oracle.
        bind_zero_allocation_source()?;
        bind_remaining_work_source()
    }

    #[test]
    fn terminal_retention_descriptor_has_exact_finite_contract() -> R {
        let mut raw = laboratory::S23_TERMINAL_RETENTION_TAG.to_vec();
        raw.extend(6u32.to_be_bytes());
        for byte in 1..=8u8 {
            raw.extend([byte; 32]);
        }
        raw.push(0);
        let checked = laboratory::S23TerminalRetention::parse(&raw)?;
        need(
            checked.attempt_index == 6
                && checked.pins[4] == [5; 32]
                && !checked.allow_already_exact,
        )?;
        let mut changed = raw.clone();
        *changed.last_mut().ok_or(Error::Invalid)? = 1;
        need(laboratory::S23TerminalRetention::parse(&changed)?.allow_already_exact)?;
        for flag in [2, 255] {
            *changed.last_mut().ok_or(Error::Invalid)? = flag;
            need(laboratory::S23TerminalRetention::parse(&changed).is_err())?;
        }
        let prefix = laboratory::S23_TERMINAL_RETENTION_TAG.len();
        let mut changed = raw.clone();
        changed[prefix..prefix + 4].fill(0);
        need(laboratory::S23TerminalRetention::parse(&changed).is_err())?;
        for index in 0..8 {
            let mut changed = raw.clone();
            changed[prefix + 4 + index * 32..prefix + 4 + (index + 1) * 32].fill(0);
            need(laboratory::S23TerminalRetention::parse(&changed).is_err())?;
        }
        let mut changed = raw.clone();
        changed[0] ^= 1;
        need(laboratory::S23TerminalRetention::parse(&changed).is_err())?;
        changed = raw.clone();
        changed.push(0);
        need(laboratory::S23TerminalRetention::parse(&changed).is_err())?;
        for length in 0..raw.len() {
            need(laboratory::S23TerminalRetention::parse(&raw[..length]).is_err())?;
        }
        Ok(())
    }

    #[test]
    fn fourth_discovery_requires_two_exact_original_reopen_captures() -> R {
        use std::io::Write;
        struct Temporary(PathBuf);
        impl Drop for Temporary {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).map_err(|_| Error::StorageUnavailable)?;
        let temp = Temporary(std::env::temp_dir().join(format!(
            "s23-capacity-discovery-{}-{}",
            std::process::id(),
            u64::from_be_bytes(nonce)
        )));
        let root = &temp.0;
        let mkdir = |path: &Path| io(fs::DirBuilder::new().mode(0o700).create(path));
        let write = |path: &Path, raw: &[u8]| -> R {
            let mut file = io(OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path))?;
            io(file.write_all(raw))
        };
        mkdir(root)?;
        mkdir(&root.join("p"))?;
        let send = root.join("p/send");
        mkdir(&send)?;
        let native = send.join("native-1");
        mkdir(&native)?;
        let member = association_bytes(&a::Association {
            object: [10; 32],
            length: 1,
            digest: [11; 32],
            grant: [12; 32],
            generation: 1,
            request: [13; 32],
        })?;
        let intent_member = association_bytes(&a::Association {
            object: [20; 32],
            length: 1,
            digest: [21; 32],
            grant: [22; 32],
            generation: 1,
            request: [23; 32],
        })?;
        let template = w::Statement {
            capacity: w::Capacity::S18LabV1,
            pair: [1; 32],
            request: [2; 32],
            kind: w::PUBLISH,
            generation: 1,
            session: [3; 32],
            native: w::NativeBinding {
                parent: ZERO,
                head: [5; 32],
                private_manifest: [6; 32],
                public_record: [7; 32],
                command: [8; 32],
                command_kind: 3,
                archive_digest: [9; 32],
                archive_length: 1,
            },
            intents: [[0; w::MEMBER_BYTES]; 2],
            closure: std::array::from_fn(|_| w::Closure {
                root: member,
                members: vec![member],
                sets: vec![[14; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: ZERO,
            next_grants: [ZERO; 2],
        };
        let intent = wire(w::Intent::new(template))?;
        let intent_raw = wire(intent.encode())?;
        let original = wire(intent.finish([intent_member; 2]))?;
        // The production caller authenticates this statement through its native1
        // certificate first; this fixture exercises only the added evidence gate.
        write(&native.join("control"), b"public component control")?;
        write(&native.join("intent"), &intent_raw)?;
        let discoveries = (0..4)
            .map(|i| send.join(format!("discovery-{:064x}", i + 1)))
            .collect::<Vec<_>>();
        for (index, discovery) in discoveries.iter().enumerate() {
            mkdir(discovery)?;
            let width = [1, 1, 4, 5][index];
            for ordinal in 0..width {
                let owner = discovery.join(format!("owner-{ordinal}"));
                mkdir(&owner)?;
                write(
                    &discovery.join(format!("control-{ordinal}")),
                    b"public component control",
                )?;
                write(&discovery.join(format!("intent-{ordinal}")), &intent_raw)?;
                let mut request = b"PNDRS17A\x02\x05".to_vec();
                for path in [
                    root.join("originals/owner-1/original"),
                    root.join("originals/owner-1/original-recovery-backend"),
                    discovery.join(format!("control-{ordinal}")),
                    discovery.join(format!("intent-{ordinal}")),
                ] {
                    laboratory::blob(&mut request, path.as_os_str().as_encoded_bytes())?;
                }
                let mut exit = b"PNDR-CHILD-EXIT-v1\n".to_vec();
                exit.extend(0i32.to_be_bytes());
                exit.extend(123u64.to_be_bytes());
                exit.push(0);
                for (name, raw) in [
                    ("request", request.as_slice()),
                    ("stdout", b"S17_ARCHIVE_OWNER_COMPLETE=5\n".as_slice()),
                    ("stderr", b"".as_slice()),
                    ("exit", exit.as_slice()),
                ] {
                    write(&owner.join(format!("owner-5.{name}")), raw)?;
                }
            }
        }
        checked_history_discoveries(root, &discoveries, &original)?;
        checked_history_discoveries(root, &discoveries[..3], &original)?;
        let mut fifth = discoveries.clone();
        fifth.push(send.join("discovery-extra"));
        need(checked_history_discoveries(root, &fifth, &original).is_err())?;
        for name in [
            "control-0",
            "intent-0",
            "owner-0/owner-5.request",
            "owner-0/owner-5.stdout",
            "owner-0/owner-5.stderr",
            "owner-0/owner-5.exit",
        ] {
            let path = discoveries[1].join(name);
            let saved = io(fs::read(&path))?;
            io(fs::write(&path, b"malformed"))?;
            need(checked_history_discoveries(root, &discoveries, &original).is_err())?;
            io(fs::write(&path, saved))?;
        }
        let exit_path = discoveries[0].join("owner-0/owner-5.exit");
        let saved = io(fs::read(&exit_path))?;
        for (offset, value) in [(b"PNDR-CHILD-EXIT-v1\n".len() + 3, 1), (saved.len() - 1, 1)] {
            let mut failed = saved.clone();
            failed[offset] = value;
            io(fs::write(&exit_path, failed))?;
            need(checked_history_discoveries(root, &discoveries, &original).is_err())?;
        }
        io(fs::write(&exit_path, saved))?;
        write(&discoveries[0].join("unexpected"), b"")?;
        need(checked_history_discoveries(root, &discoveries, &original).is_err())?;
        Ok(())
    }

    fn projection() -> CapacityProjection {
        let mut accounting = [0; 16];
        accounting[0] = 10;
        accounting[5] = 10;
        accounting[6] = 10;
        accounting[7] = 10240;
        accounting[8] = 1000;
        accounting[9] = 2;
        accounting[10] = 10;
        accounting[11] = 10240;
        CapacityProjection {
            accounting,
            publication: [500, 0, 0, 7],
            events: 20,
            objects: 10,
            bytes: 10240,
            grants: vec![
                (2, 1024, 128, 8 * 1048576),
                (2, 1024, 128, 8 * 1048576),
                (2, 1024, 128, 1048576),
            ],
            control_max_object: 65536,
            policy: a::Policy::s18_laboratory([1; 32], [2; 32]),
            limits: Limits {
                objects: 256,
                bytes: 32 * 1048576,
            },
        }
    }
    fn project(out: &CapacityProjection, domain: usize, now: u64) -> R<(u64, u64, u64)> {
        projected_ledger(out, 1000, &[1024, 65536], 2, 160, 32, domain, now)
    }
    #[test]
    fn projected_delta_counts_existing_ledger_once() -> R {
        let out = projection();
        let before = (out.accounting, out.publication, out.grants.clone());
        need(project(&out, 0, 100)? == (22, 11, 6465))?;
        need(project(&out, 1, 100)? == (22, 10, 6463))?;
        need(before == (out.accounting, out.publication, out.grants.clone()))?;
        // The precompletion simulator must reuse old counters once, then debit
        // only an exact remaining object/protection/publication sequence.
        let mut next = out.clone();
        new_object(&mut next, 2, 65536, 1024)?;
        new_protection(&mut next, &[1024], &[1024], 100, 100)?;
        new_publication(&mut next, 1000, &[1024])?;
        need(
            next.accounting[0] == out.accounting[0] + 1
                && next.accounting[3] == out.accounting[3]
                && next.accounting[5] == out.accounting[5] + 1
                && next.publication[3] == out.publication[3] + 1
                && next.accounting[8] == out.accounting[8] + 240 + 4,
        )?;
        bind_remaining_work_source()?;
        let member = association_bytes(&a::Association {
            object: [10; 32],
            length: 1024,
            digest: [11; 32],
            grant: [12; 32],
            generation: 1,
            request: [13; 32],
        })?;
        let current = w::Statement {
            capacity: w::Capacity::S18LabV1,
            pair: [1; 32],
            request: [2; 32],
            kind: w::PUBLISH,
            generation: 1,
            session: [3; 32],
            native: w::NativeBinding {
                parent: [4; 32],
                head: [5; 32],
                private_manifest: [6; 32],
                public_record: [7; 32],
                command: [8; 32],
                command_kind: 2,
                archive_digest: [9; 32],
                archive_length: 1,
            },
            intents: [member; 2],
            closure: std::array::from_fn(|_| w::Closure {
                root: member,
                members: vec![member],
                sets: vec![[14; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: ZERO,
            next_grants: [ZERO; 2],
        };
        let grants = (0..3)
            .map(|_| GrantPlan {
                put: [15; 32],
                sponsor: [16; 32],
                max_object: 65536,
            })
            .collect::<Vec<_>>();
        let mut remaining = out.clone();
        remaining_source_work(&mut remaining, &current, &grants, 0, 100)?;
        need(
            remaining.accounting[0] == out.accounting[0] + 26
                && remaining.accounting[3] == out.accounting[3]
                && remaining.accounting[5] == out.accounting[5] + 5
                && remaining.accounting[6] == out.accounting[6] + 26
                && remaining.accounting[7] == out.accounting[7] + 1_627_881
                && remaining.events == out.events + 31
                && remaining.publication[3] == out.publication[3] + 3,
        )?;
        let mut pending = current.clone();
        pending.request = [30; 32];
        pending.native.parent = current.native.head;
        pending.native.head = [31; 32];
        pending.native.private_manifest = [32; 32];
        pending.native.command_kind = 1;
        pending_identity(&current, &pending, true)?;
        need(pending_identity(&current, &pending, false).is_err())?;
        for field in 0..7 {
            let mut changed = pending.clone();
            match field {
                0 => changed.native.parent = ZERO,
                1 => changed.native.public_record = ZERO,
                2 => changed.native.command_kind = 2,
                3 => changed.native.private_manifest = current.native.private_manifest,
                4 => changed.request = current.request,
                5 => changed.session = ZERO,
                _ => changed.next_session = [1; 32],
            }
            need(pending_identity(&current, &changed, true).is_err())?;
        }
        // Pending kind1 is already the terminal publication. Only the unchanged
        // cold fence/accounting tail remains; do not allocate another archive.
        let mut successor = out.clone();
        remaining_tail_work(
            &mut successor,
            &pending,
            &grants,
            0,
            100,
            vec![1024],
            pending.closure[0].sets.len(),
            wire(pending.encode())?.len(),
        )?;
        need(
            successor.accounting[0] == out.accounting[0] + 1
                && successor.accounting[5] == out.accounting[5] + 1
                && successor.accounting[6] == out.accounting[6] + 1
                && successor.accounting[7] == out.accounting[7] + 61129
                && successor.events == out.events + 2
                && successor.publication[3] == out.publication[3] + 2,
        )?;
        let mut exhausted = out.clone();
        exhausted.grants[0].0 = 128;
        exhausted.grants[1].0 = 128;
        need(remaining_source_work(&mut exhausted, &current, &grants, 0, 100).is_err())
    }
    #[test]
    fn rejects_exhausted_control_grant_without_expansion() -> R {
        let mut out = projection();
        out.grants[2].0 = 128;
        need(project(&out, 0, 100).is_err())?;
        out.grants[2].0 = 127;
        need(project(&out, 0, 100).is_ok())?;
        out.grants[2].1 = out.grants[2].3 - 65535;
        need(project(&out, 0, 100).is_err())?;
        out.grants[2].1 -= 1;
        need(project(&out, 0, 100).is_ok())
    }
    #[test]
    fn rejects_funding_record_capacity_and_lifetime_exhaustion() -> R {
        for field in [0, 3, 4, 5, 6, 7, 8, 9, 10, 11] {
            let mut out = projection();
            out.accounting[field] = u64::MAX;
            need(project(&out, 0, 100).is_err())?;
        }
        let mut out = projection();
        out.publication[3] = w::MAX_TRANSACTIONS as u64;
        need(project(&out, 0, 100).is_err())?;
        need(project(&projection(), 0, 200).is_err())?;
        need(project(&projection(), 0, 0).is_err())?;
        need(project(&projection(), 0, u64::MAX).is_err())?;
        need(project(&projection(), 2, 100).is_err())
    }
    #[test]
    fn rejects_statement_closure_and_invalid_reserved_limits() -> R {
        let mut out = projection();
        need(projected_ledger(&out, 51200 - 408, &[1], 1, 2, 2, 0, 100).is_ok())?;
        need(projected_ledger(&out, 51200 - 407, &[1], 1, 2, 2, 0, 100).is_err())?;
        need(projected_ledger(&out, usize::MAX, &[1], 1, 2, 2, 0, 100).is_err())?;
        need(projected_ledger(&out, 1000, &[1], 1, 1, 2, 0, 100).is_err())?;
        need(projected_ledger(&out, 1000, &[1], 2, 2, 2, 0, 100).is_err())?;
        need(projected_ledger(&out, 1000, &[65537], 1, 2, 2, 0, 100).is_err())?;
        out.limits.objects = 0;
        need(project(&out, 0, 100).is_err())?;
        out.limits.objects = 256;
        out.limits.bytes = 1;
        need(project(&out, 0, 100).is_err())
    }
    #[test]
    fn refuses_unknown_or_unmaterialized_reservation_and_count_mismatch() -> R {
        let out = projection();
        validate_capacity_counts(
            out.accounting,
            out.accounting,
            out.publication,
            out.events,
            &out.policy,
            out.limits,
        )?;
        for index in [1, 12, 14] {
            let mut actual = out.accounting;
            actual[index] = 1;
            need(
                validate_capacity_counts(
                    actual,
                    actual,
                    out.publication,
                    out.events,
                    &out.policy,
                    out.limits,
                )
                .is_err(),
            )?;
        }
        let mut actual = out.accounting;
        actual[0] += 1;
        need(
            validate_capacity_counts(
                actual,
                out.accounting,
                out.publication,
                out.events,
                &out.policy,
                out.limits,
            )
            .is_err(),
        )?;
        need(
            validate_capacity_counts(
                out.accounting,
                out.accounting,
                out.publication,
                out.events + 1,
                &out.policy,
                out.limits,
            )
            .is_err(),
        )
    }
    fn binding_bytes(stage: u8) -> Vec<u8> {
        let mut out = BINDING_MAGIC.to_vec();
        out.push(stage);
        for value in [
            19u64,
            if stage == 2 { 20 } else { 0 },
            if stage == 2 { 21 } else { 20 },
            19,
            7,
        ] {
            out.extend(value.to_be_bytes());
        }
        for index in 0..5 {
            out.extend(
                [if index == 2 && stage == 1 {
                    0
                } else {
                    index as u8 + 1
                }; 32],
            );
        }
        out
    }
    #[test]
    fn actual_successor_indices_require_exact_saved_predecessors() -> R {
        let receive = TailBinding::decode(&binding_bytes(1))?;
        let cold = TailBinding::decode(&binding_bytes(2))?;
        need((receive.completed, receive.receive, receive.next) == (19, 0, 20))?;
        need((cold.completed, cold.receive, cold.next) == (19, 20, 21))?;
        for field in 0..5 {
            let mut raw = binding_bytes(2);
            let start = BINDING_MAGIC.len() + 1 + field * 8;
            raw[start..start + 8].copy_from_slice(&99u64.to_be_bytes());
            need(TailBinding::decode(&raw).is_err())?;
        }
        let mut raw = binding_bytes(1);
        raw.push(0);
        need(TailBinding::decode(&raw).is_err())?;
        raw = binding_bytes(1);
        let offset = BINDING_MAGIC.len() + 1 + 40 + 2 * 32;
        raw[offset] = 1;
        need(TailBinding::decode(&raw).is_err())
    }
    fn recovery_suffix(raw: &mut Vec<u8>, root: &Path, completed: u64, received: u64) -> R {
        for index in [41u64, 5, completed, received, 2] {
            raw.extend(index.to_be_bytes());
        }
        laboratory::blob(
            raw,
            root.join("control/gated-capacity-storage-recovery-0041/authority.json")
                .to_str()
                .ok_or(Error::Invalid)?
                .as_bytes(),
        )?;
        raw.extend([88; 32]);
        Ok(())
    }
    #[test]
    fn recovery_capacity_binding_separates_attempts_from_logical_phase_and_legacy() -> R {
        let root_path = Path::new(laboratory::PRIVATE_S23).join("rescue-01");
        let root = root_path.as_path();
        for stage in [1, 2] {
            let mut raw = binding_bytes(stage);
            raw[..BINDING_MAGIC.len()].copy_from_slice(RECOVERY_BINDING_MAGIC);
            let offset = raw.len();
            recovery_suffix(&mut raw, root, 3, if stage == 2 { 4 } else { 0 })?;
            let decoded = TailBinding::decode(&raw)?;
            need(
                decoded.completed == 19
                    && decoded.work == 19
                    && decoded.next == if stage == 2 { 21 } else { 20 },
            )?;
            let recovered = decoded.recovery.ok_or(Error::Invalid)?;
            need(recovered.record == 41 && recovered.attempt == 5 && recovered.completed == 3)?;
            for (field, invalid) in [(0, 0u64), (1, 3), (2, 0), (4, 3)] {
                let mut changed = raw.clone();
                changed[offset + field * 8..offset + (field + 1) * 8]
                    .copy_from_slice(&invalid.to_be_bytes());
                need(TailBinding::decode(&changed).is_err())?;
            }
            // New fields cannot reinterpret an old v2 binding's fixed paths.
            raw[..BINDING_MAGIC.len()].copy_from_slice(BINDING_MAGIC);
            need(TailBinding::decode(&raw).is_err())?;
            raw[..BINDING_MAGIC.len()].copy_from_slice(RECOVERY_FRESH_BINDING_MAGIC);
            let fresh = TailBinding::decode(&raw)?;
            need(
                fresh.completion_work(root)?
                    == root.join("scenario-gated-completion-recovery-0003/wallet-completion"),
            )?;
            raw[..BINDING_MAGIC.len()].copy_from_slice(RECOVERY_BINDING_MAGIC);
            need(
                TailBinding::decode(&raw)?.completion_work(root)? == root.join("s23-completion-19"),
            )?;
            // V5 keeps the current adoption's fresh observation after an older
            // completed wallet operation; old v3/v4 must still reject this order.
            raw[..BINDING_MAGIC.len()].copy_from_slice(COMPLETED_TAIL_BINDING_MAGIC);
            for (field, value) in [
                (1, if stage == 2 { 15u64 } else { 14 }),
                (2, 8),
                (3, if stage == 2 { 14 } else { 0 }),
                (4, 13),
            ] {
                raw[offset + field * 8..offset + (field + 1) * 8]
                    .copy_from_slice(&value.to_be_bytes());
            }
            let completed_tail = TailBinding::decode(&raw)?;
            need(
                completed_tail.completion_work(root)?
                    == root.join("scenario-gated-completion-recovery-0008/wallet-completion"),
            )?;
            for magic in [RECOVERY_BINDING_MAGIC, RECOVERY_FRESH_BINDING_MAGIC] {
                let mut old = raw.clone();
                old[..BINDING_MAGIC.len()].copy_from_slice(magic);
                need(TailBinding::decode(&old).is_err())?;
            }
            for (field, invalid) in [(2, 0u64), (4, 8), (4, if stage == 2 { 15 } else { 14 })] {
                let mut changed = raw.clone();
                changed[offset + field * 8..offset + (field + 1) * 8]
                    .copy_from_slice(&invalid.to_be_bytes());
                need(TailBinding::decode(&changed).is_err())?;
            }
            if stage == 2 {
                let mut changed = raw.clone();
                changed[offset + 3 * 8..offset + 4 * 8].copy_from_slice(&12u64.to_be_bytes());
                need(TailBinding::decode(&changed).is_err())?;
            }
        }
        let observation = root.join("scenario-gated-recovery-observation-recovery-0002/observer");
        let mut raw = RECOVERY_PRECOMPLETION_MAGIC.to_vec();
        raw.extend(19u64.to_be_bytes());
        laboratory::blob(
            &mut raw,
            observation.to_str().ok_or(Error::Invalid)?.as_bytes(),
        )?;
        for index in 1..=10 {
            raw.extend([index; 32]);
        }
        let hash_end = raw.len();
        recovery_suffix(&mut raw, root, 0, 0)?;
        need(PrecompletionBinding::decode(&raw, root)?.recovery.is_some())?;
        need(PrecompletionBinding::decode(&raw, root)?.current_ordinal() == 5)?;
        raw[..PRECOMPLETION_MAGIC.len()].copy_from_slice(SUCCESSOR_PRECOMPLETION_MAGIC);
        raw.splice(hash_end..hash_end, [42; 96]);
        let successor = PrecompletionBinding::decode(&raw, root)?;
        need(successor.successor && successor.current_ordinal() == 6)?;
        let mut missing_authority = raw.clone();
        missing_authority.truncate(missing_authority.len() - 32);
        need(PrecompletionBinding::decode(&missing_authority, root).is_err())?;
        let other = Path::new("/different/private-capacity-root");
        need(PrecompletionBinding::decode(&raw, other).is_err())?;
        Ok(())
    }
    #[test]
    fn digest_binding_refuses_malformed_or_changed_input() -> R {
        need(hex_digest(&"00".repeat(32))? == ZERO)?;
        for raw in ["0".repeat(63), "g".repeat(64), "AA".repeat(32)] {
            need(hex_digest(&raw).is_err())?;
        }
        let raw = binding_bytes(1);
        let digest = p::hash(&raw, &Metrics::default());
        let mut changed = raw;
        changed[0] ^= 1;
        need(p::hash(&changed, &Metrics::default()) != digest)?;
        // Exercise the actual private read boundary with a disposable result
        // larger than a bootstrap, including its exact controller maximum.
        use std::io::Write;
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).map_err(|_| Error::StorageUnavailable)?;
        let root = std::env::temp_dir().join(format!(
            "s23-capacity-boundary-{}-{}",
            std::process::id(),
            u64::from_be_bytes(nonce)
        ));
        io(fs::DirBuilder::new().mode(0o700).create(&root))?;
        let path = root.join("result.json");
        for length in [s23_bootstrap::MAX_BYTES + 1, 131072, 131073] {
            let mut file = io(OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&path))?;
            io(file.write_all(&vec![b' '; length]))?;
            drop(file);
            let actual = bounded_file(&path, input_bound(1)?);
            need(if length <= 131072 {
                actual?.len() == length
            } else {
                actual.is_err()
            })?;
        }
        io(fs::remove_file(path))?;
        // Qualify the actual Rust read-set writer against the maintained Python
        // pre-debit checker using only this disposable private tree.
        let create = |path: &Path, raw: &[u8]| -> R {
            let mut file = io(OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path))?;
            io(file.write_all(raw))
        };
        let mkdir = |path: &Path| io(fs::DirBuilder::new().mode(0o700).create(path));
        mkdir(&root.join("control"))?;
        let diagnostic = root.join("control/publication-capacity-before-gated-19");
        mkdir(&diagnostic)?;
        mkdir(&root.join("p"))?;
        let mut databases = Vec::new();
        for name in ["sa", "sb"] {
            let service = root.join("p").join(name);
            mkdir(&service)?;
            mkdir(&service.join("db"))?;
            create(&service.join("db/000001.log"), b"synthetic database bytes")?;
            databases.push((name, fingerprint(&service.join("db"))?));
        }
        for index in 0..4 {
            create(
                &root.join(format!("source-{index}")),
                b"synthetic source pin",
            )?;
        }
        let binding = root.join("control/s23-gated-capacity-before-19.binding");
        create(&binding, b"synthetic component binding")?;
        let input = root.join("frozen-input");
        create(&input, b"exact consumed bytes")?;
        let mixed = root.join("discovery-component");
        mkdir(&mixed)?;
        create(&mixed.join("control-0"), b"shape-only component file")?;
        mkdir(&mixed.join("owner-0"))?;
        create(
            &mixed.join("owner-0/owner-5.exit"),
            b"shape-only component exit",
        )?;
        let tracking = track_inputs(&root)?;
        let digest = p::hash(&bounded_file(&binding, 512)?, &Metrics::default());
        bounded_file(&input, 128)?;
        remember_special(&root.join("absent"), u64::MAX, ZERO)?;
        exact_directory_names(&mixed, &["control-0", "owner-0"])?;
        exact_directory_names(&mixed.join("owner-0"), &["owner-5.exit"])?;
        write_read_set(&diagnostic, 19, digest, &databases)?;
        drop(tracking);
        let helper = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../cec-support/programs/CEC-PNDR/conformance/s23");
        let script = r#"import sys
from pathlib import Path
root=Path(sys.argv[1]);sys.path.insert(0,sys.argv[2]);import gated_capacity as c
sources={str(root/f'source-{i}'):c.digest((root/f'source-{i}').read_bytes()) for i in range(4)}
binding={'next_index':19,'binding_sha256':c.digest((root/'control/s23-gated-capacity-before-19.binding').read_bytes())}
plan={'expected_binding':binding,'source_hashes':sources}
receipt={'readset_sha256':c.digest((root/'control/publication-capacity-before-gated-19/read-set').read_bytes())}
assert c.recheck_binding(root,'completion',plan,receipt)
def refused():
 try:c.recheck_binding(root,'completion',plan,receipt)
 except ValueError:return
 raise AssertionError('changed nested directory accepted')
nested=root/'discovery-component/owner-0'
extra=nested/'unexpected';extra.write_bytes(b'');extra.chmod(0o600)
refused();extra.unlink()
leaf=nested/'owner-5.exit';saved=leaf.read_bytes();leaf.unlink()
refused();leaf.write_bytes(saved);leaf.chmod(0o600)
assert c.recheck_binding(root,'completion',plan,receipt)
(root/'frozen-input').write_bytes(b'changed')
try:c.recheck_binding(root,'completion',plan,receipt)
except ValueError:pass
else:raise AssertionError('changed original input accepted')
assert c.validate_captured_readset(root,'completion',plan,receipt)
"#;
        let result = io(std::process::Command::new("python3")
            .args(["-B", "-c", script])
            .arg(&root)
            .arg(helper)
            .output())?;
        need(result.status.success())?;
        io(fs::remove_dir_all(root))
    }
}

fn bind_remaining_work_source() -> R {
    need(
        p::hash(
            include_bytes!("../../../experiments/pndr-mailbox/src/bin/s17_coordinator/mod.rs"),
            &Metrics::default(),
        ) == [
            17, 138, 32, 241, 23, 117, 128, 98, 219, 84, 71, 141, 112, 108, 229, 180, 125, 70, 70,
            102, 83, 108, 46, 46, 210, 68, 248, 230, 21, 202, 131, 62,
        ],
    )?;
    need(
        p::hash(
            include_bytes!(
                "../../../experiments/pndr-mailbox/src/bin/s17_coordinator/publication.rs"
            ),
            &Metrics::default(),
        ) == [
            13, 151, 13, 72, 25, 215, 61, 77, 180, 102, 16, 51, 131, 110, 120, 2, 104, 97, 196,
            176, 118, 17, 211, 2, 100, 217, 146, 158, 156, 117, 243, 33,
        ],
    )?;
    need(
        p::hash(
            include_bytes!("../../../experiments/pndr-mailbox/src/s23_retained_upload.rs"),
            &Metrics::default(),
        ) == [
            187, 156, 116, 145, 75, 33, 222, 245, 225, 45, 152, 126, 112, 208, 8, 37, 239, 28, 189,
            37, 97, 183, 185, 88, 227, 46, 147, 118, 68, 93, 54, 86,
        ],
    )?;
    need(
        p::hash(
            include_bytes!("../../../crates/cec-wallet/src/pndr_s23_gated_completion.rs"),
            &Metrics::default(),
        ) == [
            226, 195, 22, 147, 77, 158, 0, 33, 124, 37, 136, 214, 243, 159, 52, 215, 68, 131, 138,
            110, 123, 88, 129, 49, 95, 54, 143, 71, 140, 205, 206, 178,
        ],
    )?;
    Ok(())
}
